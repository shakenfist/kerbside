#!/usr/bin/env python3
"""Measure keypress-to-draw latency of the keydraw guest's key box.

Drives ryll's control socket like loadtests/latency/orchestrator.py, but
pairs each key press with the first `surface_drawn` event whose rect
intersects the guest's key box, rather than with the first draw of any
kind. With screen activity running, the first draw after a key press is
almost always an activity frame, so the unfiltered metric measures the
activity's frame interval rather than the key's latency.

The `rect` field of `surface_drawn` is not in the ryll control socket
protocol (v1.2); it comes from ryll-surface-drawn-rect.patch, which
build-ryll.sh applies. This script refuses to run without it: an
unmeasured probe press after warmup must produce a key-box draw.

One key press is outstanding at a time: press, wait for its draw (or
time out), then pause a random interval so presses do not phase-lock
with qemu's 30 ms display refresh timer.

Outputs, under --output-prefix:
  <prefix>.csv   one latency per line, in seconds (the loadtest format)
  <prefix>.json  counts, timeouts, dropped events, draw event totals

Exit codes, which run-matrix.sh turns into a marker in the repeat's
directory, because the two probe failures below mean opposite things:
  3  the rig is wrong: ryll has no rect patch, so every repeat in the
     run is invalid
  4  the probe key press went unanswered, which on a slow link is
     usually a measurement of the link rather than a fault
  1  anything else
"""

# audit-allow-print: this is a measurement CLI -- run-matrix.sh captures
# its progress lines and JSON summary on stdout into keydraw.log.

import argparse
import json
import os
import random
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '..', 'lib'))

from ryll_client import (  # noqa: E402
    RyllConnectionClosed,
    frame_request,
    hello_params,
    read_frame,
)


# Exit codes run-matrix.sh reads; it carries its own copy of these numbers
# and test_shaped_link_tools.py holds the two in step.
EXIT_RIG_FAULT = 3
EXIT_PROBE_UNANSWERED = 4


def _die(code, message):
    """Say why on stderr and exit with `code`, which run-matrix.sh reads."""
    print(message, file=sys.stderr)
    sys.exit(code)


def _parse_args():
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    p.add_argument('--socket', required=True, help='ryll control socket')
    p.add_argument('--output-prefix', required=True)
    p.add_argument('--samples', type=int, default=60)
    p.add_argument('--box', default='16,16,112,112',
                   help='key box as left,top,right,bottom')
    p.add_argument('--interval-min', type=float, default=0.4)
    p.add_argument('--interval-max', type=float, default=1.2)
    p.add_argument('--timeout', type=float, default=15.0,
                   help='seconds to wait for one key draw')
    p.add_argument('--warmup', type=float, default=5.0,
                   help='seconds of activity before the first press')
    p.add_argument('--scancode', type=lambda s: int(s, 0), default=0x39)
    return p.parse_args()


class Client:
    """The rig's own threading around the shared protocol framing.

    RyllClient is single-threaded by contract -- one unsynchronised
    receive buffer -- and this rig sends key presses from the main
    thread while a reader thread drains surface_drawn events, so it
    keeps its own locking and shares only the framing (#679).
    """

    def __init__(self, path, box):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(path)
        # Owned by whichever thread is reading: the main thread until the
        # reader starts, which is after the last request() returns.
        self.buf = bytearray()
        self.box = box
        self.next_id = 0
        self.send_lock = threading.Lock()
        self.cond = threading.Condition()
        self.box_draws = []          # wallclock_us of key-box draws
        self.draw_events = 0
        self.draw_pixels = 0
        self.dropped = 0
        self.missing_rect = 0
        self.eof = False

    def send(self, method, params):
        with self.send_lock:
            self.next_id += 1
            self.sock.sendall(
                frame_request(self.next_id, method, params))
            return self.next_id

    def request(self, method, params):
        req = self.send(method, params)
        while True:
            msg = read_frame(self.sock, self.buf)
            if msg.get('id') == req:
                return msg

    def _intersects(self, r):
        bl, bt, br, bb = self.box
        return r[0] < br and r[2] > bl and r[1] < bb and r[3] > bt

    def reader(self):
        while True:
            try:
                msg = read_frame(self.sock, self.buf)
            except RyllConnectionClosed:
                break
            ev = msg.get('event')
            if ev == 'surface_drawn':
                data = msg['data']
                rect = data.get('rect')
                if rect is None:
                    self.missing_rect += 1
                    continue
                self.draw_events += 1
                self.draw_pixels += (rect[2] - rect[0]) * (rect[3] - rect[1])
                if data.get('surface_id') == 0 and self._intersects(rect):
                    with self.cond:
                        self.box_draws.append(data['wallclock_us'])
                        self.cond.notify_all()
            elif ev == 'dropped':
                self.dropped += msg.get('data', {}).get('count', 1)
        with self.cond:
            self.eof = True
            self.cond.notify_all()

    def wait_box_draw_after(self, t_us, timeout):
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                for ts in self.box_draws:
                    if ts >= t_us:
                        return ts
                left = deadline - time.monotonic()
                if left <= 0 or self.eof:
                    return None
                self.cond.wait(left)


def press(c, scancode):
    """Press and release a key; return the press time in microseconds."""
    press_us = int(time.time() * 1_000_000)
    c.send('send_key', {'scancode': scancode, 'state': 'down'})
    time.sleep(0.05)
    c.send('send_key', {'scancode': scancode, 'state': 'up'})
    return press_us


def main():
    args = _parse_args()
    box = tuple(int(v) for v in args.box.split(','))
    c = Client(args.socket, box)

    # The shared CLIENT_PROTOCOL_VERSION, which must stay at or above
    # 1.1: that is the oldest protocol with surface_drawn, the only event
    # this rig needs. A minor mismatch either way is valid, so a server
    # ahead of it is not a problem.
    resp = c.request('hello', hello_params('kerbside-shaped-link'))
    if not resp.get('ok'):
        sys.exit(f'hello failed: {resp}')
    resp = c.request('subscribe', {'events': ['surface_drawn', 'dropped']})
    if 'surface_drawn' not in resp.get('result', {}).get('subscribed', []):
        sys.exit(f'surface_drawn subscription refused: {resp}')
    threading.Thread(target=c.reader, daemon=True).start()

    time.sleep(args.warmup)
    # Probe with one unmeasured press: its key-box draw is the only event
    # guaranteed to arrive whatever the activity, so it is what proves the
    # rect patch is present (an idle guest draws nothing during warmup).
    probe_us = press(c, args.scancode)
    if c.wait_box_draw_after(probe_us, args.timeout) is None:
        if c.missing_rect:
            _die(EXIT_RIG_FAULT,
                 'surface_drawn has no rect field: ryll lacks '
                 'ryll-surface-drawn-rect.patch (see build-ryll.sh)')
        _die(EXIT_PROBE_UNANSWERED,
             f'the probe key press drew nothing in the key box within '
             f'{args.timeout:.0f}s; the link may be too slow to deliver its '
             f'draw, or the keydraw guest is not running')
    time.sleep(random.uniform(args.interval_min, args.interval_max))

    samples = []
    timeouts = 0
    ev0, px0 = c.draw_events, c.draw_pixels
    t_start = time.monotonic()
    while len(samples) < args.samples and not c.eof:
        with c.cond:
            c.box_draws.clear()
        press_us = press(c, args.scancode)
        drawn = c.wait_box_draw_after(press_us, args.timeout)
        if drawn is None:
            timeouts += 1
            print(f'[keydraw] press {len(samples) + timeouts}: timeout',
                  file=sys.stderr)
            if timeouts > max(5, args.samples // 4):
                break
            # Let a late draw land before the next press can claim it.
            time.sleep(args.timeout)
        else:
            samples.append((drawn - press_us) / 1e6)
        time.sleep(random.uniform(args.interval_min, args.interval_max))
    elapsed = time.monotonic() - t_start

    with open(args.output_prefix + '.csv', 'w') as f:
        for s in samples:
            f.write(f'{s:.6f}\n')
    summary = {
        'samples': len(samples),
        'timeouts': timeouts,
        'dropped_events': c.dropped,
        'draw_events': c.draw_events - ev0,
        'draw_megapixels': (c.draw_pixels - px0) / 1e6,
        'elapsed_s': elapsed,
    }
    with open(args.output_prefix + '.json', 'w') as f:
        json.dump(summary, f, indent=2)
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
