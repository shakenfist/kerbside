#!/usr/bin/env python3
"""Mock KerbsideProxy gRPC service for standalone Rust-proxy verification.

Implements the same wire contract as kerbside/rpc/servicer.py
(KerbsideProxyServicer) against the generated stubs in kerbside/rpc/, but
with every RPC's answer canned instead of backed by a MariaDB database.
This lets tools/direct-qemu/verify-rust-proxy.sh exercise the built
kerbside-proxy Rust binary end to end -- gRPC authorization, channel
bookkeeping, and audit events -- without a running kerbside daemon or
database.

AuthorizeConnection authorizes ANY token unconditionally by default and
answers with the same Target, built from this script's --hypervisor-ip /
--insecure-port / --secure-port / --ticket / --source / --uuid /
--session-id arguments (typically pointed at the qemu SPICE server the
verification harness also starts). Two behaviours make it a full
firewall/denial test rig:

  * --firewall-mode {enforce,warn} + --permitted-channels CSV attach a
    FirewallPolicy to every SUCCESS reply, so the proxy can be launched in
    warn-only mode for a safe capture run (blocking verdicts downgraded to
    forward+log, recorded as metric action=observed). The policy is built
    exactly like kerbside/rpc/servicer.py's build_firewall_policy (channel
    NAMES -> ChannelType discriminants); the small mapping is copied here to
    keep this script standalone.
  * --deny-token TOKEN (repeatable) / --deny-all make AuthorizeConnection
    return a Denied reply instead of a Target, driving the proxy's
    send_auth_result(PermissionDenied) path end to end. Denied replies carry
    NO firewall_policy.

--tunnel-proxy-uri URI and --tunnel-connect-host-file PATH, given together,
make the Target a tunnelled one, as kerbside sends for a console which is
only reachable through an HTTP CONNECT proxy: it carries a Tunnel naming the
proxy and the host to CONNECT to, its secure_port (which must be set) is the
TLS port behind the tunnel, and its insecure_port is 0, so --insecure-port
is not needed. The connect host is a credential, so it is read once at
startup from a file rather than taken as an argument, which would put it in
`ps` and the CI log. This script never logs it. RecordAuditEvent still logs
each audit message verbatim, as the proxy sent it, so a connect host the
proxy leaked into an audit event shows up in this script's log.

RegisterChannel, RecordAuditEvent, DeregisterChannel, and ClearNodeChannels
all log their request and reply with StatusReply(success=True). ProxyControl
mirrors the real servicer: it opens the stream, emits an immediate
Heartbeat, then keeps emitting heartbeats until the peer (the Rust proxy)
disconnects.

Because this speaks the identical protobuf/gRPC contract as the real
servicer, the Rust proxy under test cannot distinguish this mock from the
production KerbsideProxy service -- it is a faithful stand-in, not a
special test mode.

Usage:
    mock-grpc-server.py --socket /tmp/kerbside-rust-proxy-verify/mock-grpc.sock \\
        --insecure-port 5910 --ticket ci-ticket-vm-1

    mock-grpc-server.py --socket /tmp/kerbside-rust-proxy-verify/mock-grpc.sock \\
        --hypervisor-ip 192.0.2.1 --secure-port 5911 --ticket ci-ticket-vm-1 \\
        --tunnel-proxy-uri http://127.0.0.1:3128 \\
        --tunnel-connect-host-file /tmp/kerbside-rust-proxy-verify/connect-host

Requires: grpcio (pinned to the same version kerbside uses, see
pyproject.toml) and the kerbside package importable (either `pip install
-e .` from the repo root into a venv, or PYTHONPATH pointing at the repo
root) so `from kerbside.rpc import kerbside_pb2, kerbside_pb2_grpc`
resolves to the checked-in generated stubs.
"""

import argparse
import logging
import os
import signal
import sys
import threading
import time
from concurrent import futures

import grpc

from kerbside.rpc import kerbside_pb2
from kerbside.rpc import kerbside_pb2_grpc


LOG = logging.getLogger('mock-grpc-server')

# SPICE ChannelType name -> discriminant. Copied verbatim from
# kerbside/rpc/servicer.py's CHANNEL_NAME_TO_DISCRIMINANT so this mock stays
# standalone (importing only the generated kerbside_pb2). Matches ryll's
# ChannelType and the FirewallPolicy.permitted_channels contract in
# kerbside.proto: an empty permitted set means the shipped default set.
CHANNEL_NAME_TO_DISCRIMINANT = {
    'main': 1,
    'display': 2,
    'inputs': 3,
    'cursor': 4,
    'playback': 5,
    'record': 6,
    'tunnel': 7,
    'smartcard': 8,
    'usbredir': 9,
    'port': 10,
    'webdav': 11,
}

# Interval between keepalive heartbeats on the ProxyControl stream. Mirrors
# kerbside/rpc/servicer.py's PROXY_CONTROL_HEARTBEAT_SECONDS; kept short here
# because verification runs are short-lived and we would rather see a couple
# of heartbeats in the log than wait 30s for the first one to confirm the
# stream is alive.
PROXY_CONTROL_HEARTBEAT_SECONDS = 5


class MockKerbsideProxyServicer(kerbside_pb2_grpc.KerbsideProxyServicer):
    """Canned-response implementation of the KerbsideProxy service.

    Every field the real servicer would normally resolve from MariaDB
    (kerbside/db.py) is instead a fixed value supplied on the command line,
    stashed on `self` at construction time.
    """

    def __init__(self, hypervisor, hypervisor_ip, insecure_port, secure_port,
                 ticket, ca_cert, host_subject, source, uuid, session_id,
                 firewall_mode, permitted_channels, deny_tokens, deny_all,
                 terminate_after=0, tunnel_proxy_uri=None,
                 tunnel_connect_host=None):
        self.hypervisor = hypervisor
        self.hypervisor_ip = hypervisor_ip
        self.insecure_port = insecure_port
        self.secure_port = secure_port
        self.ticket = ticket
        self.ca_cert = ca_cert
        self.host_subject = host_subject
        self.source = source
        self.uuid = uuid
        self.session_id = session_id
        # The HTTP CONNECT tunnel to the backend, or None to dial it directly.
        # The connect host is a credential: it goes into the Target and
        # nowhere else, and in particular into no log line.
        self.tunnel = None
        if tunnel_proxy_uri:
            self.tunnel = kerbside_pb2.Tunnel(
                proxy_uri=tunnel_proxy_uri, connect_host=tunnel_connect_host)
        # Firewall / denial behaviour. firewall_mode is 'enforce' or
        # 'warn'; permitted_channels is a list of ChannelType discriminants
        # (empty => shipped default set); deny_tokens is a set of decrypted plaintext
        # tokens to reject; deny_all rejects every token.
        self.firewall_mode = firewall_mode
        self.permitted_channels = list(permitted_channels)
        self.deny_tokens = set(deny_tokens)
        self.deny_all = deny_all
        # If > 0, the ProxyControl stream emits a one-shot
        # TerminateSession(session_id) this many seconds AFTER THE FIRST client
        # authorization (so the client is reliably connected when it fires),
        # to drive a live "termination drops the in-flight connection" test.
        self.terminate_after = terminate_after
        # Wall-clock of the first successful AuthorizeConnection (a client
        # connected), or None. Written by AuthorizeConnection, read by the
        # ProxyControl stream thread; a float assignment is atomic under the GIL.
        self._first_auth_time = None

    def _build_firewall_policy(self):
        """Build the FirewallPolicy attached to a SUCCESS reply.

        Mirrors kerbside/rpc/servicer.py's build_firewall_policy: the mode maps
        to the FirewallPolicy.Mode enum and the (already-resolved) permitted
        channel discriminants are carried as-is. An empty list is sent as-is
        and the proxy reads it as the shipped default.
        """
        if self.firewall_mode == 'warn':
            proto_mode = kerbside_pb2.FirewallPolicy.WARN_ONLY
        else:
            proto_mode = kerbside_pb2.FirewallPolicy.ENFORCE
        return kerbside_pb2.FirewallPolicy(
            mode=proto_mode, permitted_channels=self.permitted_channels)

    def AuthorizeConnection(self, request, context):
        deny = self.deny_all or (request.token in self.deny_tokens)
        LOG.info(
            'AuthorizeConnection: connection_ref=%s client=%s:%s connection_id=%s '
            'channel_type=%s channel_id=%s token=%s decision=%s',
            request.connection_ref, request.client_ip, request.client_port,
            request.connection_id, request.channel_type, request.channel_id,
            '<redacted, len=%d>' % len(request.token),
            'DENIED' if deny else 'AUTHORIZED')

        if deny:
            reason = ('all connections denied (--deny-all)' if self.deny_all
                      else 'token on --deny-token deny list')
            LOG.info('AuthorizeConnection: returning Denied(reason=%r)', reason)
            return kerbside_pb2.AuthorizeConnectionReply(
                denied=kerbside_pb2.Denied(reason=reason))

        # Record the first authorization time so a --terminate-after-seconds
        # countdown starts from a reliably-connected client.
        if self._first_auth_time is None:
            self._first_auth_time = time.time()

        # A tunnelled target has no plaintext port, as in the real servicer.
        target = kerbside_pb2.Target(
            hypervisor=self.hypervisor,
            hypervisor_ip=self.hypervisor_ip,
            insecure_port=0 if self.tunnel else self.insecure_port,
            secure_port=self.secure_port,
            ticket=self.ticket,
            ca_cert=self.ca_cert,
            host_subject=self.host_subject,
            source=self.source,
            uuid=self.uuid,
            session_id=self.session_id,
            tunnel=self.tunnel)
        policy = self._build_firewall_policy()
        LOG.info(
            'AuthorizeConnection: returning Target (%s) + FirewallPolicy(mode=%s, '
            'permitted_channels=%s)',
            'tunnelled via %s' % self.tunnel.proxy_uri if self.tunnel else 'direct',
            'WARN_ONLY' if self.firewall_mode == 'warn' else 'ENFORCE',
            self.permitted_channels or '<default>')
        return kerbside_pb2.AuthorizeConnectionReply(
            target=target, firewall_policy=policy)

    def RegisterChannel(self, request, context):
        LOG.info(
            'RegisterChannel: node=%s connection_ref=%s client=%s:%s connection_id=%s '
            'channel_type=%s channel_id=%s',
            request.node, request.connection_ref, request.client_ip, request.client_port,
            request.connection_id, request.channel_type, request.channel_id)
        return kerbside_pb2.StatusReply(success=True)

    def RecordAuditEvent(self, request, context):
        # The message is logged as the proxy sent it, never scrubbed: a
        # credential the proxy leaked into an audit event must show up here.
        LOG.info(
            'RecordAuditEvent: source=%s uuid=%s session_id=%s channel=%s node=%s '
            'connection_ref=%s message=%r',
            request.source, request.uuid, request.session_id, request.channel,
            request.node, request.connection_ref, request.message)
        return kerbside_pb2.StatusReply(success=True)

    def DeregisterChannel(self, request, context):
        LOG.info(
            'DeregisterChannel: node=%s connection_ref=%s', request.node, request.connection_ref)
        return kerbside_pb2.StatusReply(success=True)

    def ClearNodeChannels(self, request, context):
        LOG.info('ClearNodeChannels: node=%s', request.node)
        return kerbside_pb2.StatusReply(success=True)

    def ProxyControl(self, request, context):
        """Server-streaming control channel; mirrors servicer.py's stub.

        Opens the stream, emits an immediate Heartbeat so the caller knows the
        stream is live, then keeps emitting heartbeats until the peer
        disconnects (context goes inactive). The Rust proxy's ProxyControl
        consumer only logs events, so heartbeats are all this needs to send to
        be indistinguishable from the real service.
        """
        LOG.info('ProxyControl: stream opened for node=%s', request.node)
        try:
            yield kerbside_pb2.ProxyControlEvent(heartbeat=kerbside_pb2.Heartbeat())
            last_heartbeat = time.time()
            terminated = False
            # Poll on a short interval so the one-shot terminate fires promptly;
            # emit heartbeats on their own cadence. The terminate deadline is
            # relative to the FIRST client authorization (self._first_auth_time),
            # so it fires while a client is reliably connected regardless of
            # when the client connects relative to the proxy starting.
            while context.is_active():
                if (self.terminate_after > 0 and not terminated
                        and self._first_auth_time is not None
                        and time.time() >= self._first_auth_time + self.terminate_after):
                    LOG.info('ProxyControl: emitting TerminateSession(session_id=%s) '
                             '(%ss after first authorization)',
                             self.session_id, self.terminate_after)
                    yield kerbside_pb2.ProxyControlEvent(
                        terminate_session=kerbside_pb2.TerminateSession(
                            session_id=self.session_id))
                    terminated = True
                if time.time() - last_heartbeat >= PROXY_CONTROL_HEARTBEAT_SECONDS:
                    yield kerbside_pb2.ProxyControlEvent(heartbeat=kerbside_pb2.Heartbeat())
                    last_heartbeat = time.time()
                time.sleep(1)
        except Exception as e:
            LOG.error('ProxyControl stream failed: %s', e)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details('ProxyControl stream failed (see server logs)')
        LOG.info('ProxyControl: stream closed for node=%s', request.node)


def _parse_args():
    parser = argparse.ArgumentParser(
        description='Mock KerbsideProxy gRPC server for standalone rust-proxy verification.')
    parser.add_argument(
        '--socket', default=os.environ.get('MOCK_GRPC_SOCKET'),
        help='Unix domain socket path to bind (matches the proxy binary\'s --api-socket). '
             'May also be set via MOCK_GRPC_SOCKET. Required (via flag or env var).')
    parser.add_argument(
        '--hypervisor', default=os.environ.get('MOCK_GRPC_HYPERVISOR', 'mock-hypervisor'),
        help='Target.hypervisor value (display name only; the proxy prefers hypervisor_ip '
             'when set).')
    parser.add_argument(
        '--hypervisor-ip', default=os.environ.get('MOCK_GRPC_HYPERVISOR_IP', '127.0.0.1'),
        help='Target.hypervisor_ip -- the address of the qemu SPICE server.')
    parser.add_argument(
        '--insecure-port', type=int, default=_int_env('MOCK_GRPC_INSECURE_PORT'),
        help='Target.insecure_port -- the qemu SPICE server\'s plaintext port. Required '
             '(via flag or env var) unless the target is tunnelled: the backend leg in this '
             'harness otherwise connects to qemu in plaintext first. Ignored for a tunnelled '
             'target, which is sent an insecure_port of 0.')
    parser.add_argument(
        '--secure-port', type=int, default=_int_env('MOCK_GRPC_SECURE_PORT', 0),
        help='Target.secure_port. Defaults to 0 (no TLS leg to qemu in this harness); the '
             'Rust proxy only retries over TLS if the plaintext leg returns NeedSecured, '
             'which qemu never does here.')
    parser.add_argument(
        '--ticket', default=os.environ.get('MOCK_GRPC_TICKET'),
        help='Target.ticket -- the qemu SPICE password/ticket (must match the --ticket '
             'passed to start-qemu.sh). Required (via flag or env var).')
    parser.add_argument(
        '--ca-cert', default=os.environ.get('MOCK_GRPC_CA_CERT', ''),
        help='Target.ca_cert. Left empty by default: the qemu side of this harness is '
             'plaintext, so the backend leg never needs a CA to verify qemu\'s TLS cert.')
    parser.add_argument(
        '--host-subject', default=os.environ.get('MOCK_GRPC_HOST_SUBJECT', ''),
        help='Target.host_subject. Left empty by default (see --ca-cert).')
    parser.add_argument(
        '--source', default=os.environ.get('MOCK_GRPC_SOURCE', 'rust-proxy-verify'),
        help='Target.source -- a fixed test source name, used only for audit logging.')
    parser.add_argument(
        '--uuid', default=os.environ.get(
            'MOCK_GRPC_UUID', '6f4e2c1a-0000-0000-0000-0000000000f3'),
        help='Target.uuid -- a fixed test console UUID, used only for audit logging.')
    parser.add_argument(
        '--session-id', default=os.environ.get('MOCK_GRPC_SESSION_ID', 'rust-proxy-verify-session'),
        help='Target.session_id -- a fixed test session id, used only for audit logging.')
    parser.add_argument(
        '--firewall-mode', choices=('enforce', 'warn'),
        default=(os.environ.get('MOCK_GRPC_FIREWALL_MODE', 'enforce') or 'enforce').strip().lower(),
        help='FirewallPolicy.mode attached to every SUCCESS reply: enforce (blocking '
             'verdicts applied, action=enforced) or warn (blocking verdicts downgraded to '
             'forward+log, action=observed -- the safe capture-run mode). May also be set '
             'via MOCK_GRPC_FIREWALL_MODE. Default enforce.')
    parser.add_argument(
        '--permitted-channels', default=os.environ.get('MOCK_GRPC_PERMITTED_CHANNELS', ''),
        help='Comma-separated SPICE channel NAMES (main,display,inputs,cursor,playback,'
             'record,tunnel,smartcard,usbredir,port,webdav) permitted by the FirewallPolicy. '
             'Empty (default) => empty permitted_channels, which the proxy reads as its '
             'shipped default set (every channel except record, tunnel and smartcard). '
             'May also be set via MOCK_GRPC_PERMITTED_CHANNELS.')
    parser.add_argument(
        '--deny-token', action='append', default=None, dest='deny_tokens', metavar='TOKEN',
        help='Decrypted plaintext token to DENY (return Denied instead of a Target). '
             'Repeatable. The token is the client.vv password after the proxy RSA-decrypts '
             'it. May also be seeded from MOCK_GRPC_DENY_TOKEN (comma-separated).')
    parser.add_argument(
        '--deny-all', action='store_true',
        default=bool(os.environ.get('MOCK_GRPC_DENY_ALL')),
        help='Deny EVERY AuthorizeConnection (return Denied), to exercise the proxy denial '
             'path unconditionally. May also be set via MOCK_GRPC_DENY_ALL.')
    parser.add_argument(
        '--terminate-after-seconds', type=int,
        default=int(os.environ.get('MOCK_GRPC_TERMINATE_AFTER', '0')),
        help='If > 0, the ProxyControl stream emits a one-shot '
             'TerminateSession(session_id) this many seconds after the proxy '
             'opens it, to drive a live "termination drops the in-flight '
             'connection" test. May also be set via MOCK_GRPC_TERMINATE_AFTER. '
             'Default 0 (disabled).')
    parser.add_argument(
        '--tunnel-proxy-uri', default=os.environ.get('MOCK_GRPC_TUNNEL_PROXY_URI'),
        help='Target.tunnel.proxy_uri -- the HTTP CONNECT proxy the backend leg dials, as '
             'http://host[:port]. Requires --tunnel-connect-host-file, and --secure-port '
             'for the TLS port behind the tunnel. May also be set via '
             'MOCK_GRPC_TUNNEL_PROXY_URI.')
    parser.add_argument(
        '--tunnel-connect-host-file', default=os.environ.get('MOCK_GRPC_TUNNEL_CONNECT_HOST_FILE'),
        help='A file holding Target.tunnel.connect_host, the host the CONNECT request names. '
             'It is a credential, so it is read from a file once at startup and never logged. '
             'Requires --tunnel-proxy-uri. May also be set via '
             'MOCK_GRPC_TUNNEL_CONNECT_HOST_FILE.')
    parser.add_argument(
        '--workers', type=int, default=int(os.environ.get('MOCK_GRPC_WORKERS', '8')),
        help='gRPC server ThreadPoolExecutor size.')
    parser.add_argument(
        '--verbose', action='store_true', default=bool(os.environ.get('MOCK_GRPC_VERBOSE')),
        help='Enable DEBUG-level logging.')
    args = parser.parse_args()

    # A tunnel is both of its halves or neither.
    if bool(args.tunnel_proxy_uri) != bool(args.tunnel_connect_host_file):
        parser.error('--tunnel-proxy-uri and --tunnel-connect-host-file must be given together')
    tunnelled = bool(args.tunnel_proxy_uri)

    # A tunnelled target is dialled over TLS only, so it needs no plaintext
    # port, and must have a TLS one.
    missing = [
        name for name, value in (
            ('--socket (or MOCK_GRPC_SOCKET)', args.socket),
            ('--insecure-port (or MOCK_GRPC_INSECURE_PORT)',
             0 if tunnelled else args.insecure_port),
            ('--ticket (or MOCK_GRPC_TICKET)', args.ticket),
        )
        if value is None
    ]
    if missing:
        parser.error('missing required argument(s): %s' % ', '.join(missing))
    if tunnelled and not args.secure_port:
        parser.error('a tunnel needs --secure-port (or MOCK_GRPC_SECURE_PORT), the TLS port '
                     'behind it')

    # Read the connect host once. Errors name the file, never what is in it.
    args.tunnel_connect_host = None
    if tunnelled:
        try:
            with open(args.tunnel_connect_host_file) as f:
                connect_host = f.read()
        except OSError as e:
            parser.error('cannot read --tunnel-connect-host-file %s: %s'
                         % (args.tunnel_connect_host_file, e.strerror))
        if connect_host.endswith('\n'):
            connect_host = connect_host[:-1]
        if not connect_host:
            parser.error('--tunnel-connect-host-file %s is empty'
                         % args.tunnel_connect_host_file)
        args.tunnel_connect_host = connect_host

    # Resolve --permitted-channels NAMES to ChannelType discriminants, the same
    # way servicer.build_firewall_policy does; unknown names are a hard error
    # here (a verification harness should fail loudly on a typo).
    permitted = []
    for name in (args.permitted_channels or '').split(','):
        name = name.strip().lower()
        if not name:
            continue
        discriminant = CHANNEL_NAME_TO_DISCRIMINANT.get(name)
        if discriminant is None:
            parser.error(
                'unknown --permitted-channels name %r (known: %s)'
                % (name, ', '.join(sorted(CHANNEL_NAME_TO_DISCRIMINANT))))
        permitted.append(discriminant)
    args.permitted_channel_ids = permitted

    # Seed deny tokens from the env var (comma-separated) in addition to any
    # repeated --deny-token flags.
    deny_tokens = list(args.deny_tokens or [])
    for token in (os.environ.get('MOCK_GRPC_DENY_TOKEN', '') or '').split(','):
        token = token.strip()
        if token:
            deny_tokens.append(token)
    args.deny_tokens = deny_tokens

    return args


def _int_env(name, default=None):
    value = os.environ.get(name)
    if value is None:
        return default
    return int(value)


def _bind(socket_path, workers):
    """Build and bind the gRPC server on socket_path, mirroring kerbside/rpc/server.py.

    Removes any stale socket file first, ensures the containing directory
    exists, and locks the socket down to 0600 after bind -- the same
    filesystem-permission trust model the real server uses (a same-UID
    trusted local peer).
    """
    socket_dir = os.path.dirname(socket_path)
    if socket_dir:
        os.makedirs(socket_dir, mode=0o700, exist_ok=True)
    if os.path.exists(socket_path):
        os.unlink(socket_path)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=workers))
    return server, socket_dir


def main():
    args = _parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format='%(asctime)s %(levelname)s %(name)s: %(message)s',
        stream=sys.stderr)

    servicer = MockKerbsideProxyServicer(
        hypervisor=args.hypervisor,
        hypervisor_ip=args.hypervisor_ip,
        insecure_port=args.insecure_port,
        secure_port=args.secure_port,
        ticket=args.ticket,
        ca_cert=args.ca_cert,
        host_subject=args.host_subject,
        source=args.source,
        uuid=args.uuid,
        session_id=args.session_id,
        firewall_mode=args.firewall_mode,
        permitted_channels=args.permitted_channel_ids,
        deny_tokens=args.deny_tokens,
        deny_all=args.deny_all,
        terminate_after=args.terminate_after_seconds,
        tunnel_proxy_uri=args.tunnel_proxy_uri,
        tunnel_connect_host=args.tunnel_connect_host)

    server, _ = _bind(args.socket, args.workers)
    kerbside_pb2_grpc.add_KerbsideProxyServicer_to_server(servicer, server)
    server.add_insecure_port('unix:%s' % args.socket)
    server.start()
    os.chmod(args.socket, 0o600)
    if args.deny_all:
        auth_desc = 'DENYING every token (--deny-all)'
    elif args.deny_tokens:
        auth_desc = 'authorizing every token except %d on the deny list' % len(args.deny_tokens)
    else:
        auth_desc = 'authorizing every token'
    if args.tunnel_proxy_uri:
        target_desc = 'tunnelled via %s to secure_port=%s' % (
            args.tunnel_proxy_uri, args.secure_port)
    else:
        target_desc = 'hypervisor_ip=%s insecure_port=%s secure_port=%s' % (
            args.hypervisor_ip, args.insecure_port, args.secure_port)
    LOG.info(
        'mock KerbsideProxy gRPC server listening on unix:%s (%s; firewall_mode=%s '
        'permitted_channels=%s; target %s)',
        args.socket, auth_desc, args.firewall_mode,
        args.permitted_channel_ids or '<default>', target_desc)

    stop_event = threading.Event()

    def _handle_signal(signum, _frame):
        LOG.info('received signal %s; shutting down', signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    stop_event.wait()
    server.stop(grace=1.0).wait()
    if os.path.exists(args.socket):
        os.unlink(args.socket)
    LOG.info('mock KerbsideProxy gRPC server stopped')


if __name__ == '__main__':
    main()
