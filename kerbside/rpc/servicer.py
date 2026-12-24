import time

import grpc
from sqlalchemy import exc as sqlalchemy_exc

from shakenfist_utilities import logs

from kerbside.config import config
from kerbside import db
from kerbside import sources
from kerbside import util
from kerbside.rpc import kerbside_pb2, kerbside_pb2_grpc
from kerbside.sources import base as source_base
from kerbside.sources import minting


LOG, _ = logs.setup(__name__, **util.configure_logging())

# Interval between keepalive heartbeats on the ProxyControl stream.
PROXY_CONTROL_HEARTBEAT_SECONDS = 30

# How often the ProxyControl stream polls the database for terminations that
# apply to this node. Short so API-driven termination reaches the proxy
# promptly; the trade-off is termination latency vs DB load.
PROXY_CONTROL_POLL_SECONDS = 2

# How many seconds a minted backend ticket is asked to outlive the client's
# token. No channel is authorized once the token has expired, so the ticket
# is never handed out after that; but a channel authorized in the token's
# last moment still has to complete its SPICE link to the hypervisor with
# the ticket, and this covers that.
TICKET_SLACK = 30

# A stored backend ticket is handed to another channel only while at least
# this many seconds of it remain. A channel given a ticket on the point of
# expiring could reach the hypervisor after it has, so such a ticket is
# replaced instead. Replacing it revokes the old ticket for new connections
# only; channels already linked with it stay up.
REUSE_MARGIN = 10

# SPICE ChannelType name -> discriminant (matches ryll's ChannelType and the
# FirewallPolicy.permitted_channels contract in kerbside.proto). Used to map the
# FIREWALL_PERMITTED_CHANNELS config names to the wire discriminants.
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


def build_firewall_policy():
    """Build the FirewallPolicy delivered in an AuthorizeConnection success.

    Python owns policy; the proxy enforces it. For v1 the value is
    deployment-wide (built from config, identical on every reply); the
    per-connection delivery mechanism lets per-console policy become a
    Python-only change later. Only the knobs with a config surface are set --
    size caps and the rate ceiling keep the proxy's compiled defaults.
    """
    mode = (config.FIREWALL_MODE or '').strip().lower()
    if mode == 'warn':
        proto_mode = kerbside_pb2.FirewallPolicy.WARN_ONLY
    elif mode in ('', 'enforce'):
        proto_mode = kerbside_pb2.FirewallPolicy.ENFORCE
    else:
        LOG.warning(
            'Unknown FIREWALL_MODE %r, defaulting to enforce' % config.FIREWALL_MODE)
        proto_mode = kerbside_pb2.FirewallPolicy.ENFORCE

    # Empty config -> empty permitted_channels, which the proxy reads as its
    # shipped default: every channel it models a grammar for, which excludes
    # record, tunnel and smartcard (issue #137). A named channel maps to its
    # ChannelType discriminant. An UNKNOWN name is a hard error, not a skip:
    # silently dropping a typo'd name would narrow the permitted set (or, if
    # every name is invalid, leave it empty == the default set) -- turning a
    # policy meant to RESTRICT channels into a different one than was written,
    # and in the all-invalid case re-permitting channels an operator had
    # deliberately left out. Fail closed and loud instead so the
    # misconfiguration is caught rather than silently disabling the gate.
    permitted = []
    for name in (config.FIREWALL_PERMITTED_CHANNELS or '').split(','):
        name = name.strip().lower()
        if not name:
            continue
        discriminant = CHANNEL_NAME_TO_DISCRIMINANT.get(name)
        if discriminant is None:
            raise ValueError(
                'FIREWALL_PERMITTED_CHANNELS contains unknown channel name %r; '
                'valid names: %s' % (
                    name, ', '.join(sorted(CHANNEL_NAME_TO_DISCRIMINANT))))
        permitted.append(discriminant)

    return kerbside_pb2.FirewallPolicy(
        mode=proto_mode, permitted_channels=permitted)


def _error_summary(e):
    """Name an exception without quoting its text.

    For a database error the driver's numeric error code is added, such as
    1205 for MariaDB's lock wait timeout, so that an operator can tell the
    expected database failures apart without the message, which can quote
    the statement.
    """
    summary = type(e).__name__
    if isinstance(e, sqlalchemy_exc.DBAPIError):
        args = getattr(e.orig, 'args', ())
        if args and isinstance(args[0], int):
            summary += ' (database error %d)' % args[0]
    return summary


def _client_log(request, node):
    """A logger which names the client connection a request is about.

    The fields are chosen one by one because the request also carries the
    client's token, which must never be logged. connection_ref is what the
    proxy's own log lines and the audit trail call this connection.
    """
    return LOG.with_fields({
        'node': node,
        'connection_ref': request.connection_ref,
        'client_ip': request.client_ip,
        'client_port': request.client_port,
        'connection_id': request.connection_id,
        'channel_type': request.channel_type,
        'channel_id': request.channel_id
    })


def _mint_backend_ticket(driver, source_name, uuid, lifetime):
    """Mint a backend ticket for a console with its source's driver.

    The source's credentials are fetched here, so that only a channel which
    actually mints holds them, and the driver gets at most
    minting.MINT_DEADLINE seconds to build itself and mint. A minted tunnel
    missing its proxy, connect host or port raises ConsoleTicketUnavailable,
    and so does a minted host subject that is not a subject -- both come
    from a source's management plane and become something the proxy acts
    on, exactly as a stored connect target does.
    """
    authed = db.get_source(source_name, include_secrets=True)
    if not authed:
        raise source_base.ConsoleTicketUnavailable(
            'source %s no longer exists' % source_name)
    minted = minting.mint_with_deadline(
        driver, authed, uuid, lifetime, minting.MINT_DEADLINE)
    # Refused here, before it is stored: the proxy could not dial it, and
    # would only find out on every channel of the session.
    if minted.tunnel is not None and not source_base.tunnel_complete(minted.tunnel):
        raise source_base.ConsoleTicketUnavailable(
            'source %s minted an incomplete tunnel' % source_name)
    try:
        db.check_console_target(host_subject=minted.host_subject)
    except db.InvalidConsole:
        raise source_base.ConsoleTicketUnavailable(
            'source %s minted an unusable host subject' % source_name)
    return minted


class KerbsideProxyServicer(kerbside_pb2_grpc.KerbsideProxyServicer):
    """gRPC servicer implementing the unary control-plane RPCs.

    Each RPC maps to one or more db.py operations, preserving today's
    semantics (token expiry filter, audit events, channel bookkeeping).
    ProxyControl is intentionally not implemented here; it is added in a
    later phase and remains inherited (UNIMPLEMENTED).
    """

    def AuthorizeConnection(self, request, context):
        """Authorize a channel, and tell the proxy where it goes.

        The Target carries the ticket the proxy presents to the hypervisor's
        SPICE server. For a source which mints tickets, that is the session's
        backend ticket, minted for its first channel and reused by the rest
        (see db.session_ticket()); a channel is denied if no ticket can be
        minted. Any other source's ticket is the one on the console row.

        A minted ticket can come with a tunnel, for a console which is only
        reachable through an HTTP CONNECT proxy. The Target then carries the
        tunnel, and the TLS port the tunnel was minted for, and no plaintext
        port.

        The stored row's connect target is checked before any of that, so
        the proxy is never handed one it should not dial, however long ago
        the row was written.
        """
        log = _client_log(request, config.NODE_NAME)
        try:
            token = db.get_token_by_token(request.token)
            if not token:
                log.warning('Client token is invalid, denying connection')
                return kerbside_pb2.AuthorizeConnectionReply(
                    denied=kerbside_pb2.Denied(reason='client token invalid'))

            log = log.with_fields({
                'source': token['source'],
                'uuid': token['uuid'],
                'session_id': token['session_id']
            })

            source = db.get_source(token['source'])
            if not source:
                log.warning('Requested source is invalid, denying connection')
                return kerbside_pb2.AuthorizeConnectionReply(
                    denied=kerbside_pb2.Denied(reason='source invalid'))

            # The proxy presents this console's ticket to the SPICE
            # server on the hypervisor, so the data plane is entitled
            # to the secret and asks for it explicitly.
            console = db.get_console(
                token['source'], token['uuid'], include_secrets=True)
            if not console:
                log.warning('Requested console is invalid, denying connection')
                db.add_audit_event(
                    token['source'], token['uuid'], token['session_id'],
                    request.channel_type, config.NODE_NAME,
                    request.connection_ref, 'Invalid console requested')
                return kerbside_pb2.AuthorizeConnectionReply(
                    denied=kerbside_pb2.Denied(reason='invalid console'))

            # db.add_console() checks a connect target before storing it, but
            # a row can outlive that check. An OpenStack source's consoles are
            # never re-scraped, so they are never swept by main.py's
            # extra_consoles pass either, and a row written by a Kerbside
            # older than the check has nothing to re-validate it. So the row
            # is checked here too, before anything is minted, and a target
            # the proxy should never dial is refused rather than handed to
            # it. The fields are checked as stored: the substitutions below
            # -- an absent port to 0, a tunnel's own host and port -- are
            # this method's own and are valid by construction.
            try:
                db.check_console_target(
                    console['hypervisor'], console['hypervisor_ip'],
                    console['insecure_port'], console['secure_port'],
                    console['host_subject'])
            except db.InvalidConsole as e:
                # The field name only, never the value: it came from a
                # source's management plane, as InvalidConsole says.
                log.with_fields({'field': e.field}).warning(
                    'Stored console target is not dialable, denying connection')
                db.add_audit_event(
                    console['source'], console['uuid'], token['session_id'],
                    request.channel_type, config.NODE_NAME,
                    request.connection_ref,
                    'Stored console target is not dialable: %s' % e.field)
                return kerbside_pb2.AuthorizeConnectionReply(
                    denied=kerbside_pb2.Denied(reason='invalid console'))

            try:
                driver = sources.driver_class(source['type'])
            except KeyError:
                # openstack has no driver, and mints nothing.
                driver = None

            ticket = console['ticket'] or ''
            insecure_port = console['insecure_port'] or 0
            secure_port = console['secure_port'] or 0
            host_subject = console['host_subject'] or ''
            tunnel = None
            if driver and driver.MINTS_TICKETS:
                # The ticket has to last for as long as the client's token
                # can still authorize a channel, plus TICKET_SLACK.
                lifetime = (max(token['expires'] - int(time.time()), 0) +
                            TICKET_SLACK)

                # db.session_ticket() calls mint only if the session has no
                # ticket worth reusing, so mint records what it did: whether
                # a ticket was minted, and for how long, or why not.
                minted_for = None
                mint_error = None

                def mint(lifetime):
                    nonlocal minted_for, mint_error
                    started = int(time.time())
                    try:
                        minted = _mint_backend_ticket(
                            driver, token['source'], console['uuid'],
                            lifetime)
                    except Exception as e:
                        mint_error = e
                        raise
                    minted_for = int(minted.expires) - started
                    return minted

                try:
                    backend = db.session_ticket(
                        token['session_id'], mint, lifetime, REUSE_MARGIN)
                except db.UnknownSession:
                    # The session was terminated or reaped after its token
                    # was looked up above.
                    log.warning('Client token is invalid, denying connection')
                    return kerbside_pb2.AuthorizeConnectionReply(
                        denied=kerbside_pb2.Denied(
                            reason='client token invalid'))
                except Exception:
                    if mint_error is None:
                        raise

                    # The class name only, here and in the audit trail: an
                    # API client's exception can quote the request it failed
                    # on. Nothing was stored, so the next channel tries again.
                    error = type(mint_error).__name__
                    log.with_fields({'error': error}).warning(
                        'Backend console ticket mint failed, denying connection')
                    db.add_audit_event(
                        console['source'], console['uuid'],
                        token['session_id'], request.channel_type,
                        config.NODE_NAME, request.connection_ref,
                        'Backend console ticket mint failed: %s' % error)
                    return kerbside_pb2.AuthorizeConnectionReply(
                        denied=kerbside_pb2.Denied(
                            reason='console ticket unavailable'))

                if minted_for is not None:
                    db.add_audit_event(
                        console['source'], console['uuid'],
                        token['session_id'], request.channel_type,
                        config.NODE_NAME, request.connection_ref,
                        'Minted backend console ticket for %d seconds'
                        % minted_for)
                ticket = backend.ticket

                # The subject of the host the ticket was minted on, where
                # the source reported one. It replaces the console row's,
                # which is the host the console was discovered on and may
                # not be where it is now: a Proxmox VM which has migrated
                # mints on its new node, and pinning the backend leg
                # against the old node's certificate would fail every
                # channel until the next scrape caught up.
                if backend.host_subject:
                    host_subject = backend.host_subject

                # The tunnel's connect host is a credential like the ticket:
                # it goes to the proxy in the Target, and nowhere else.
                if backend.tunnel:
                    tunnel = kerbside_pb2.Tunnel(
                        proxy_uri=backend.tunnel.proxy_uri,
                        connect_host=backend.tunnel.connect_host)
                    secure_port = backend.tunnel.port
                    insecure_port = 0

            # An empty subject makes the proxy's build_config pin against
            # nothing: the backend TLS handshake then checks the CA chain
            # and no identity, so any host holding a certificate from that
            # CA satisfies it. A source which requires a pin refuses the
            # connection instead (issue #677).
            #
            # Checked here rather than before the mint because the mint is
            # one of the places a subject comes from: a Proxmox VM which
            # has migrated mints on its new node and reports that node's
            # subject, where the console row still names the old one. A
            # source which mints has therefore already minted by the time
            # this refuses, so the ticket it minted goes unused -- the
            # alternative, refusing on the console row alone, would refuse
            # the migrated VM whose mint was about to supply the subject.
            if source.get('require_host_subject') and not host_subject:
                log.warning('Backend has no certificate subject to pin '
                            'against, denying connection')
                db.add_audit_event(
                    console['source'], console['uuid'], token['session_id'],
                    request.channel_type, config.NODE_NAME,
                    request.connection_ref,
                    'Refused a backend with no certificate subject to pin '
                    'against')
                return kerbside_pb2.AuthorizeConnectionReply(
                    denied=kerbside_pb2.Denied(
                        reason='backend is not certificate-subject pinned'))

            db.record_channel_info_by_ref(
                config.NODE_NAME, request.connection_ref,
                session_id=token['session_id'])
            db.add_audit_event(
                console['source'], console['uuid'], token['session_id'],
                request.channel_type, config.NODE_NAME,
                request.connection_ref, 'Channel created')

            return kerbside_pb2.AuthorizeConnectionReply(
                target=kerbside_pb2.Target(
                    hypervisor=console['hypervisor'],
                    hypervisor_ip=console['hypervisor_ip'] or '',
                    insecure_port=insecure_port,
                    secure_port=secure_port,
                    ticket=ticket,
                    ca_cert=source['ca_cert'] or '',
                    host_subject=host_subject,
                    source=console['source'],
                    uuid=console['uuid'],
                    session_id=token['session_id'],
                    tunnel=tunnel),
                firewall_policy=build_firewall_policy())

        except Exception as e:
            # The class name only: a source driver's API client, or
            # requests, can quote the request it failed on, and that
            # request can carry a credential.
            log.error('AuthorizeConnection failed: %s' % _error_summary(e))
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details('AuthorizeConnection failed (see server logs)')
            return kerbside_pb2.AuthorizeConnectionReply()

    def RegisterChannel(self, request, context):
        log = _client_log(request, request.node)
        try:
            db.record_channel_info_by_ref(
                request.node, request.connection_ref,
                client_ip=request.client_ip or None,
                client_port=request.client_port or None,
                connection_id=request.connection_id or None,
                channel_type=request.channel_type or None,
                channel_id=request.channel_id or None)
            return kerbside_pb2.StatusReply(success=True)

        except Exception as e:
            log.error('RegisterChannel failed: %s' % e)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details('RegisterChannel failed (see server logs)')
            return kerbside_pb2.StatusReply()

    def RecordAuditEvent(self, request, context):
        log = LOG.with_fields({
            'node': request.node,
            'connection_ref': request.connection_ref,
            'channel_type': request.channel,
            'source': request.source,
            'uuid': request.uuid,
            'session_id': request.session_id
        })
        try:
            db.add_audit_event(
                request.source, request.uuid, request.session_id,
                request.channel, request.node, request.connection_ref,
                request.message)
            return kerbside_pb2.StatusReply(success=True)

        except Exception as e:
            log.error('RecordAuditEvent failed: %s' % e)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details('RecordAuditEvent failed (see server logs)')
            return kerbside_pb2.StatusReply()

    def DeregisterChannel(self, request, context):
        log = LOG.with_fields({
            'node': request.node,
            'connection_ref': request.connection_ref
        })
        try:
            db.remove_channel_by_ref(request.connection_ref)
            return kerbside_pb2.StatusReply(success=True)

        except Exception as e:
            log.error('DeregisterChannel failed: %s' % e)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details('DeregisterChannel failed (see server logs)')
            return kerbside_pb2.StatusReply()

    def ClearNodeChannels(self, request, context):
        log = LOG.with_fields({'node': request.node})
        try:
            db.remove_node_channels(request.node)
            return kerbside_pb2.StatusReply(success=True)

        except Exception as e:
            log.error('ClearNodeChannels failed: %s' % e)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details('ClearNodeChannels failed (see server logs)')
            return kerbside_pb2.StatusReply()

    def ProxyControl(self, request, context):
        """Server-streaming control channel from the daemon to the proxy.

        Each poll it emits a TerminateSession for every session that is BOTH
        marked for termination AND live on this node (scoped to NODE_NAME),
        skipping ids already sent on this stream, and interleaves Heartbeat
        keepalives. Natural token expiry is NOT a termination (matching the
        Python proxy); only an explicit session_terminations row is. The
        stream is local (this daemon and the single proxy it supervises); the
        database is the only bus that reaches proxies on other machines.

        The logged node is request.node, while the poll is scoped to
        NODE_NAME; they coincide because the daemon launches its proxy with
        --node-name NODE_NAME.
        """
        log = LOG.with_fields({'node': request.node})
        log.info('ProxyControl stream opened')
        # session_ids already pushed on THIS stream, so a still-present intent
        # row is not re-sent every poll. The Rust side is idempotent anyway.
        sent = set()
        try:
            # Emit an immediate heartbeat so the client knows the stream is
            # live, then poll+heartbeat until the peer goes away.
            yield kerbside_pb2.ProxyControlEvent(
                heartbeat=kerbside_pb2.Heartbeat())
            last_heartbeat = time.time()

            while context.is_active():
                try:
                    current = set(db.get_terminations_for_node(config.NODE_NAME))
                    for session_id in current:
                        if session_id in sent:
                            continue
                        sent.add(session_id)
                        log.with_fields({
                            'session_id': session_id
                        }).info('ProxyControl terminating session')
                        yield kerbside_pb2.ProxyControlEvent(
                            terminate_session=kerbside_pb2.TerminateSession(
                                session_id=session_id))
                    # Bound `sent` to what is still an active intent so it does
                    # not grow for the life of a long-lived stream: once a row
                    # is reaped it drops out here. Re-sending an id that later
                    # reappears is a harmless idempotent no-op on the proxy.
                    sent &= current
                except Exception as e:
                    # A transient DB error must not kill the stream: log and
                    # keep polling/heartbeating so the proxy stays connected.
                    log.error('ProxyControl termination poll failed: %s' % e)

                if time.time() - last_heartbeat >= PROXY_CONTROL_HEARTBEAT_SECONDS:
                    yield kerbside_pb2.ProxyControlEvent(
                        heartbeat=kerbside_pb2.Heartbeat())
                    last_heartbeat = time.time()

                # Sleep the poll interval each iteration so we do not spin.
                time.sleep(PROXY_CONTROL_POLL_SECONDS)
        except Exception as e:
            log.error('ProxyControl stream failed: %s' % e)
            context.set_code(grpc.StatusCode.INTERNAL)
            context.set_details('ProxyControl stream failed (see server logs)')
