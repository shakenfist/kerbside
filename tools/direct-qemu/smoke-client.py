#!/usr/bin/env python3
"""Smoke-test client for the kerbside direct-qemu CI lane.

Connects to a ryll headless control socket, performs a minimal
hello / status / screenshot sequence, and asserts that:

  - The ryll server speaks protocol major version 1 (any minor).
  - `surfaces` is a non-empty list within 30 seconds.
  - A screenshot of surface 0 returns a valid (non-empty) PNG.
  - With --require-agent, `agent_connected` becomes true as well.

`agent_connected` is not asserted by default, and that default is
not timidity: the Sextant fixture intentionally ships without a
guest-side vdagent (see uncalibrated-sextant/README.md and the
dedicated `spice-ryll.sh` recipe for testing without an agent), so
the field never flips to true in the direct-qemu, sf-e2e or Proxmox
lanes and requiring it there would fail every one of them.

The oVirt lane is the one with a real agent, so it passes
--require-agent (tools/ovirt-e2e/drive-console.py). Without it no
lane asserted that the agent channel survives the SPICE firewall end
to end against a real vdagent, so a regression in the allowlist for
agent messages passed every lane. Issue #757.

Exits 0 on success, 1 on assertion failure, 2 on socket/RPC error.

References:
  - Protocol: ryll/docs/control-socket-protocol.md
  - Framing helpers lifted from loadtests/latency/orchestrator.py

Usage:
    python3 smoke-client.py [--require-agent [--agent-timeout S]] \
        /path/to/ryll-ci.sock
"""

import argparse
import base64
import json
import socket
import sys
import time
import threading


# ── Protocol framing (lifted from loadtests/latency/orchestrator.py) ─────────

_next_id = 0
_id_lock = threading.Lock()


def _new_id() -> int:
    """Return a monotonically-increasing request id (thread-safe)."""
    global _next_id
    with _id_lock:
        _next_id += 1
        return _next_id


def _send(sock: socket.socket, method: str, params: dict) -> int:
    """Serialise and write one NDJSON request; return the request id."""
    req_id = _new_id()
    line = json.dumps({'id': req_id, 'method': method, 'params': params}) + '\n'
    sock.sendall(line.encode('utf-8'))
    return req_id


def _recv_line(buf: bytearray, sock: socket.socket) -> dict:
    """Read bytes from sock until a newline arrives, then parse and return the JSON object."""
    while b'\n' not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError('server closed the connection')
        buf.extend(chunk)
    nl = buf.index(b'\n')
    line = buf[:nl].decode('utf-8')
    del buf[:nl + 1]
    return json.loads(line)


def _request(sock: socket.socket, buf: bytearray, method: str, params: dict,
             timeout: float = 10.0) -> dict:
    """Send a request and read responses until the matching one arrives."""
    req_id = _send(sock, method, params)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        msg = _recv_line(buf, sock)
        if msg.get('id') == req_id:
            return msg
    raise TimeoutError(f'no response to request {req_id!r} within {timeout:.0f}s')


# ── Smoke checks ──────────────────────────────────────────────────────────────

_PNG_MAGIC = b'\x89PNG\r\n\x1a\n'


def _check_hello(sock: socket.socket, buf: bytearray) -> None:
    """Assert hello succeeds and the server speaks protocol major version 1.

    The control-socket protocol negotiates at the major-version level:
    the server replies with its own version, and a v1.0 client remains
    valid against any v1.x server (ryll is at 1.1).
    Asserting the exact minor version here would break the lane on
    every compatible minor bump.
    """
    resp = _request(sock, buf, 'hello', {
        'client_name': 'kerbside-ci-smoke',
        'protocol_version': '1.0',
    })
    if not resp.get('ok'):
        print(f'[smoke] ERROR: hello failed: {resp.get("error", resp)}', file=sys.stderr)
        sys.exit(1)
    proto = resp.get('result', {}).get('protocol_version', '')
    if not proto.startswith('1.'):
        print(
            f'[smoke] ASSERT FAIL: expected protocol major version 1, got {proto!r}',
            file=sys.stderr,
        )
        sys.exit(1)
    print(f'[smoke] hello ok (server protocol {proto})', file=sys.stderr)


SURFACE_BUDGET = 30.0

# The agent gets its own, longer budget rather than sharing the surface
# one, and it is measured from the moment the surfaces appear. vdagent
# is a guest-side daemon started by the desktop session, so it connects
# after the display does -- a surface is up well before the session is
# -- and folding it into 30 seconds would either flake or force the
# surface assertion to wait longer than it needs to. The worst case is
# therefore SURFACE_BUDGET + AGENT_BUDGET, which is the point: the two
# waits are sequential in the guest, so making them share a wall clock
# would charge the agent for the display's slowness.
AGENT_BUDGET = 90.0


def _check_status(sock: socket.socket, buf: bytearray,
                  require_agent: bool = False,
                  agent_budget: float = AGENT_BUDGET) -> None:
    """Poll status; assert non-empty surfaces, and the agent if asked.

    Without --require-agent, `agent_connected` is logged and not
    asserted: the Sextant fixture has no guest-side vdagent, so the
    field never flips to true in those lanes.

    With it, both must hold, and each has its own deadline. The
    surfaces deadline is not extended by the agent one -- an empty
    surface list after 30 seconds is the same failure it always was,
    and reporting it as "waiting for the agent" would name the wrong
    thing.

    The agent's budget starts when the surfaces appear, not when
    polling does. vdagent connects after the display, so the question
    the budget bounds is "how long after the display", and measuring it
    from entry would silently shorten it by however long the surfaces
    took: a guest whose display came up at 25s would get 65 seconds for
    the agent rather than 90, and the lane's failure mode would be a
    flake blamed on the firewall allowlist.
    """
    surface_deadline = time.monotonic() + SURFACE_BUDGET
    # Set when surfaces_ok flips, below. None until then, which is also
    # the guard that the agent deadline is never consulted before the
    # display is up.
    agent_deadline = None
    surfaces_ok = False
    while True:
        resp = _request(sock, buf, 'status', {}, timeout=5.0)
        if not resp.get('ok'):
            print(
                f'[smoke] ERROR: status RPC failed: {resp.get("error", resp)}',
                file=sys.stderr,
            )
            sys.exit(2)
        result = resp.get('result', {})
        agent_connected = result.get('agent_connected', False)
        surfaces = result.get('surfaces', [])
        print(
            f'[smoke] status: agent_connected={agent_connected}, surfaces={surfaces}',
            file=sys.stderr,
        )
        if surfaces and not surfaces_ok:
            surfaces_ok = True
            agent_deadline = time.monotonic() + agent_budget
            print('[smoke] surfaces populated — ok', file=sys.stderr)
        if surfaces_ok and not require_agent:
            return
        if surfaces_ok and agent_connected:
            print('[smoke] agent connected — ok', file=sys.stderr)
            return
        if not surfaces_ok and time.monotonic() >= surface_deadline:
            print(
                f'[smoke] ASSERT FAIL: after {SURFACE_BUDGET:.0f}s surfaces still empty',
                file=sys.stderr,
            )
            sys.exit(1)
        if agent_deadline is not None and time.monotonic() >= agent_deadline:
            # Named as the agent channel and not as "the guest is
            # broken", because the realistic cause is this proxy: the
            # firewall's allowlist for agent messages is what this
            # assertion exists to cover. The other cause is the lane's
            # desktop snapshot losing spice-vdagent, which the
            # published image name (debian-gnome-agents) promises it
            # carries -- see #442, which moves that snapshot.
            print(
                f'[smoke] ASSERT FAIL: {agent_budget:.0f}s after the '
                'display came up, agent_connected is still false; the '
                'SPICE agent channel did not come up through the proxy',
                file=sys.stderr,
            )
            sys.exit(1)
        time.sleep(1.0)


def _check_screenshot(sock: socket.socket, buf: bytearray) -> None:
    """Take a screenshot of surface 0 and assert non-empty PNG."""
    resp = _request(sock, buf, 'screenshot', {'surface_id': 0, 'format': 'png'}, timeout=30.0)
    if not resp.get('ok'):
        print(
            f'[smoke] ERROR: screenshot RPC failed: {resp.get("error", resp)}',
            file=sys.stderr,
        )
        sys.exit(2)
    result = resp.get('result', {})
    b64_data = result.get('data_base64', '')
    if not b64_data:
        print('[smoke] ASSERT FAIL: screenshot returned empty data_base64', file=sys.stderr)
        sys.exit(1)
    png_bytes = base64.b64decode(b64_data)
    if len(png_bytes) == 0:
        print('[smoke] ASSERT FAIL: decoded screenshot is zero bytes', file=sys.stderr)
        sys.exit(1)
    if not png_bytes.startswith(_PNG_MAGIC):
        print(
            f'[smoke] ASSERT FAIL: screenshot does not start with PNG magic; '
            f'got {png_bytes[:8]!r}',
            file=sys.stderr,
        )
        sys.exit(1)
    print(f'[smoke] screenshot: {len(png_bytes)} bytes, PNG magic ok', file=sys.stderr)


# ── Entry point ───────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description='Smoke-test client for the kerbside direct-qemu CI lane.',
    )
    parser.add_argument(
        'socket_path',
        metavar='SOCKET',
        help='Path to the ryll Unix-domain control socket',
    )
    parser.add_argument(
        '--require-agent',
        action='store_true',
        help='also assert that agent_connected becomes true. Opt-in, '
             'because the Sextant fixture the direct-qemu, sf-e2e and '
             'Proxmox lanes boot has no guest-side vdagent; the oVirt '
             'lane does, and passes this.',
    )
    parser.add_argument(
        '--agent-timeout',
        type=float,
        default=AGENT_BUDGET,
        metavar='SECONDS',
        help='how long to wait for the agent with --require-agent '
             '(default: %(default)s)',
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()

    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(args.socket_path)
    except (FileNotFoundError, ConnectionRefusedError, OSError) as exc:
        print(f'[smoke] ERROR: could not connect to {args.socket_path}: {exc}', file=sys.stderr)
        sys.exit(2)

    buf: bytearray = bytearray()

    try:
        _check_hello(sock, buf)
        _check_status(sock, buf, require_agent=args.require_agent,
                      agent_budget=args.agent_timeout)
        _check_screenshot(sock, buf)
    except (EOFError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(f'[smoke] ERROR: protocol error: {exc}', file=sys.stderr)
        sys.exit(2)
    except OSError as exc:
        print(f'[smoke] ERROR: socket error: {exc}', file=sys.stderr)
        sys.exit(2)
    except TimeoutError as exc:
        print(f'[smoke] ERROR: timeout: {exc}', file=sys.stderr)
        sys.exit(2)
    finally:
        sock.close()

    print('[smoke] all checks passed', file=sys.stderr)
    sys.exit(0)


if __name__ == '__main__':
    main()
