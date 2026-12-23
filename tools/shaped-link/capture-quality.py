#!/usr/bin/env python3
"""Take the shaped-link rig's quality screenshots through ryll's control socket.

run-matrix.sh runs this with QUALITY=1, after keydraw-latency.py has taken
every latency sample, so the latency samples see the activity running and
only these screenshots see it frozen:

1. mid.png, at once, while the activity is still running. Only its static
   background is compared with the reference.
2. Press F12, which makes the keydraw guest draw its final frame (kd.frames)
   and stop. With --wait-frozen, wait for the guest's KEYDRAW FROZEN line on
   the serial console.
3. Wait --settle-min seconds, which must be longer than the transcoder's
   lossless delay, then take a screenshot every --stable seconds until two
   in a row are identical and the proxy's client-leg sockets have nothing
   unacknowledged at both, or --settle-max seconds have passed since the
   freeze. The last one is frozen.png.

ryll's `screenshot` verb returns a lossless PNG of the surface the client
holds. Timings and whether the display settled go to screenshots.json.
quality.py scores the PNGs.
"""

# audit-allow-print: this is a measurement CLI -- run-matrix.sh captures its
# progress lines on stdout into quality-capture.log.

import argparse
import base64
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '..', 'lib'))

from ryll_client import RyllClient, RyllError  # noqa: E402


def _parse_args():
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    p.add_argument('--socket', required=True, help='ryll control socket')
    p.add_argument('--out-dir', required=True)
    p.add_argument('--serial', required=True, help="the guest's serial log")
    p.add_argument('--wait-frozen', action='store_true',
                   help='wait for the guest to report its activity frozen')
    p.add_argument('--frozen-timeout', type=float, default=30.0)
    p.add_argument('--settle-min', type=float, default=2.0)
    p.add_argument('--settle-max', type=float, default=60.0)
    p.add_argument('--stable', type=float, default=1.0)
    p.add_argument('--client-port', type=int, default=5900,
                   help="the proxy's client-facing port, whose Send-Q must drain")
    p.add_argument('--freeze-scancode', type=lambda s: int(s, 0), default=0x58,
                   help='the scancode that freezes the activity (F12)')
    return p.parse_args()


# Generous: the socket is local to ryll, but the most heavily shaped matrix cell
# can leave the guest slow to repaint.
SCREENSHOT_TIMEOUT = 120.0
KEY_TIMEOUT = 30.0


def screenshot(client):
    """The surface as PNG bytes, from the shared client's screenshot verb."""
    result = client.call('screenshot', {'format': 'png'}, timeout=SCREENSHOT_TIMEOUT)
    return base64.b64decode(result['data_base64'])


def press(client, scancode):
    """Press and release one key, 50 ms apart as the guest expects."""
    client.send_key(scancode, state='down', timeout=KEY_TIMEOUT)
    time.sleep(0.05)
    client.send_key(scancode, state='up', timeout=KEY_TIMEOUT)


def serial_has(path, text):
    try:
        with open(path, errors='replace') as f:
            return text in f.read()
    except OSError:
        return False


def client_sendq(port):
    """Bytes the proxy has written to its clients that are not yet acknowledged."""
    out = subprocess.run(['ss', '-tnH', 'state', 'established', f'( sport = :{port} )'],
                         capture_output=True, text=True, check=False).stdout
    total = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            total += int(parts[1])
    return total


def main():
    args = _parse_args()
    client = RyllClient(args.socket)
    try:
        client.connect()
        client.hello(client_name='kerbside-shaped-link-quality')
    except RyllError as exc:
        sys.exit(f'control socket failed: {exc}')
    try:
        capture(client, args)
    except RyllError as exc:
        sys.exit(f'capture failed: {exc}')
    finally:
        client.close()


def capture(client, args):
    record = {}

    record['mid_ts'] = time.time()
    with open(os.path.join(args.out_dir, 'mid.png'), 'wb') as f:
        f.write(screenshot(client))

    record['freeze_key_ts'] = time.time()
    press(client, args.freeze_scancode)
    frozen_at = time.time()
    if args.wait_frozen:
        deadline = time.monotonic() + args.frozen_timeout
        while not serial_has(args.serial, 'KEYDRAW FROZEN'):
            if time.monotonic() > deadline:
                sys.exit(f'the guest did not report its activity frozen within {args.frozen_timeout:.0f}s')
            time.sleep(0.1)
        frozen_at = time.time()
        record['frozen_ts'] = frozen_at

    time.sleep(args.settle_min)
    prev, prev_q = None, None
    settled = False
    while True:
        shot = screenshot(client)
        sendq = client_sendq(args.client_port)
        if shot == prev and sendq == 0 and prev_q == 0:
            settled = True
            break
        if time.time() - frozen_at > args.settle_max:
            break
        prev, prev_q = shot, sendq
        time.sleep(args.stable)
    record['frozen_shot_ts'] = time.time()
    record['settled'] = settled
    record['settle_s'] = record['frozen_shot_ts'] - frozen_at
    with open(os.path.join(args.out_dir, 'frozen.png'), 'wb') as f:
        f.write(shot)
    with open(os.path.join(args.out_dir, 'screenshots.json'), 'w') as f:
        json.dump(record, f, indent=2)
    print(json.dumps(record))
    if not settled:
        print(f'the display had not settled {args.settle_max:.0f}s after the freeze', file=sys.stderr)


if __name__ == '__main__':
    main()
