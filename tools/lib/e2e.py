"""Helpers shared by the end-to-end lane drivers under tools/.

The drivers -- ``tools/ovirt-e2e/drive-console.py``,
``tools/proxmox-e2e/drive-console.py``, ``tools/sf-e2e/drive-happy-path.py``
and ``tools/sf-e2e/drive-adversarial.py`` -- each carried their own copy of
these: four of ``load_env_file``, three of the JWT mint, two of the tail and
the ANSI strip, and two near-identical ryll launchers. A copy that drifted
produced no symptom until a lane failed for a reason the other lanes had
already fixed (#657).

What stays in each driver is what makes its lane that lane: the verdict
logic, the log oracles, the PVE access-log parsing and the artifact
redaction. This module holds only what every lane does the same way.

Imported through a path shim, as ``tools/lib/ryll_client.py`` is::

    sys.path.insert(0, os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', 'lib'))
    from e2e import load_env_file, make_logger

Stdlib only, apart from PyJWT, which is imported inside the mint so a
driver that never mints a token does not need it.
"""

import os
import re
import subprocess
import sys
import time
import uuid as uuidlib


_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')


def strip_ansi(text):
    """Remove SGR escape sequences from captured tracing output."""
    return _ANSI_RE.sub('', text)


def load_env_file(path):
    """Load a KEY=VALUE env file into os.environ (skipping blanks)."""
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, value = line.split('=', 1)
            os.environ[key] = value


def make_logger(prefix):
    """Return the driver's progress logger, writing to stderr.

    Stderr and not stdout: the Proxmox lane's scan mode writes its JSON
    verdict to stdout, and a workflow step reads it.
    """
    def log(msg):
        print('[%s] %s' % (prefix, msg), file=sys.stderr)
    return log


def tail(path, lines, transform=None):
    """The last `lines` lines of a file, or a note if unreadable.

    ``transform`` is applied to the text before returning it: the Proxmox
    lane passes its redaction, because everything it prints may carry a
    ticket or a token.
    """
    try:
        with open(path, 'r', errors='replace') as f:
            text = ''.join(f.readlines()[-lines:])
    except OSError as exc:
        return '(could not read %s: %s)\n' % (path, exc)
    return transform(text) if transform is not None else text


def mint_auth_jwt(seed_path, subject, lifetime=3600, admin=False):
    """Mint an HS256 API JWT from the auth seed (never printed).

    Mirrors lane-up.sh: kerbside's verify_token decorator only checks the
    signature and expiry, so any string identity is fine. ``admin`` adds
    the ``kerbside_admin`` claim, which must be literally True for the
    direct console handler to get past its administrator check.
    """
    import jwt as pyjwt

    with open(seed_path) as f:
        seed = f.read().strip()
    now = int(time.time())
    payload = {
        'fresh': False,
        'iat': now,
        'nbf': now,
        'jti': uuidlib.uuid4().hex,
        'type': 'access',
        'sub': subject,
        'exp': now + lifetime,
    }
    if admin:
        payload['kerbside_admin'] = True
    token = pyjwt.encode(payload, seed, algorithm='HS256')
    if isinstance(token, bytes):
        token = token.decode('utf-8')
    return token


# How long to wait for ryll's control socket to appear, in seconds.
RYLL_SOCKET_TIMEOUT = 30.0


def launch_ryll(ryll_bin, vv_path, sock_path, stdout_path, stderr_path, log,
                label='ryll', extra_args=(), on_failure=None,
                timeout=RYLL_SOCKET_TIMEOUT):
    """Launch ryll headless and wait for its control socket.

    Returns ``(proc, logs)``, where ``logs`` are the parent's copies of the
    child's output files. A driver that launches one ryll and exits may
    ignore them; one that launches several closes them when it reaps ryll.

    ryll exits its event loop the moment the SPICE connection task
    finishes, which also unlinks the control socket, so a missing socket
    may mean "never connected" or "connected and died". ``on_failure`` is
    called as ``on_failure(proc, reason)`` -- ``'exited'`` or
    ``'timeout'`` -- before SystemExit, and is where each lane dumps its
    diagnostics and stops the process, which they do differently enough
    that this function does neither. The parent's log handles are closed
    before it is called, so a caller that owns them on success does not
    hold a half-open one it never received.
    """
    logs = [open(stdout_path, 'wb'), open(stderr_path, 'wb')]
    log('launching %s headless' % label)
    proc = subprocess.Popen(
        [ryll_bin, '--verbose', '--headless', '--file', vv_path,
         '--control-socket', sock_path] + list(extra_args),
        stdout=logs[0], stderr=logs[1])

    def fail(reason, message):
        for handle in logs:
            handle.close()
        if on_failure is not None:
            on_failure(proc, reason)
        raise SystemExit(message)

    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(sock_path):
            log('%s control socket is ready' % label)
            return proc, logs
        if proc.poll() is not None:
            fail('exited',
                 '%s exited (code %s) before its control socket appeared'
                 % (label, proc.returncode))
        time.sleep(0.5)

    fail('timeout',
         '%s control socket did not appear within %ds' % (label, timeout))


def run_smoke_client(smoke_client, sock_path, log, require_agent=False,
                     log_file=None, timeout=None, label=None,
                     transform=None):
    """Run the direct-qemu smoke client against a ryll control socket.

    With ``require_agent`` it also asserts that the SPICE agent channel
    came up; only the oVirt lane's guest has a vdagent, so only that lane
    passes it (#757).

    ``timeout`` bounds the client, which every lane that passes one needs
    to be above every deadline the client enforces on itself: a client
    that outran its own deadlines is a harness fault, and saying so stops
    the reader diagnosing a SPICE session that was fine. Without a
    timeout the call waits as long as the job allows.
    """
    what = 'surfaces + agent + screenshot' if require_agent \
        else 'surfaces + screenshot'
    where = ' against %s' % label if label else ''
    arguments = [sys.executable, smoke_client, sock_path]
    if require_agent:
        arguments.insert(2, '--require-agent')
    log('running smoke-client.py (%s)%s' % (what, where))

    try:
        result = subprocess.run(
            arguments, timeout=timeout,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except subprocess.TimeoutExpired as exc:
        # text=True above, so partial output is already str.
        if log_file is not None:
            with open(log_file, 'w') as f:
                f.write(exc.output or '')
        log('  smoke-client.py output:\n%s' % _shown(exc.output, transform))
        raise SystemExit(
            'smoke-client.py did not finish within %ds, which is longer '
            'than every deadline it enforces on itself: the client or '
            'the control socket is wedged, not the SPICE session'
            % timeout)

    if log_file is not None:
        with open(log_file, 'w') as f:
            f.write(result.stdout or '')
    if result.returncode != 0:
        log('  smoke-client.py output:\n%s'
            % _shown(result.stdout, transform))
        raise SystemExit(
            'smoke-client.py failed%s (exit %d)' % (where, result.returncode))
    log('smoke-client.py passed%s%s'
        % (where, ' (output in %s)' % log_file if log_file else ''))


def _shown(text, transform):
    """Captured output as it may be printed, redaction applied."""
    text = text or ''
    return transform(text) if transform is not None else text
