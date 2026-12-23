from unittest import mock
import logging
import shutil
import tempfile
import threading
import time

import grpc
from sqlalchemy import create_engine
from sqlalchemy import exc as sqlalchemy_exc
from sqlalchemy.orm import Session
import testtools

from kerbside import db
from kerbside.rpc import kerbside_pb2
from kerbside.rpc import kerbside_pb2_grpc
from kerbside.rpc import server as rpc_server
from kerbside.rpc import servicer as servicer_module
from kerbside.sources import base as source_base
from kerbside.sources import minting


SERVICER_LOGGER = 'kerbside.rpc.servicer'

SESSION = {'source': 'src', 'uuid': 'u', 'session_id': 's'}


def log_fields(captured, message):
    """The structured fields of the one captured record starting message."""
    records = [r for r in captured.records
               if r.getMessage().startswith(message)]
    if len(records) != 1:
        raise AssertionError('expected one %r record, got %r'
                             % (message, captured.output))
    fields = dict(records[0].extra_fields)
    # Added to every record by shakenfist_utilities, not by the servicer.
    fields.pop('program', None)
    return fields


class KerbsideProxyRpcTestCase(testtools.TestCase):
    """Drive the KerbsideProxy servicer over a real gRPC channel.

    A server is started on a temporary unix socket and a client stub talks
    to it, so the request/response translation and the servicer's calls into
    db.py are exercised end to end. The db.py layer is mocked per-test so no
    real database is required.
    """

    def setUp(self):
        super().setUp()

        # Temporary socket for the server; cleaned up after the test.
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)
        self.sock = self.tmpdir + '/api.sock'

        # Start the server and ensure it is stopped and its socket removed.
        self.server = rpc_server.serve(socket_path=self.sock, workers=2)
        self.addCleanup(rpc_server.stop, self.server, socket_path=self.sock)

        # Client channel over the unix socket.
        self.channel = grpc.insecure_channel('unix:%s' % self.sock)
        self.addCleanup(self.channel.close)
        grpc.channel_ready_future(self.channel).result(timeout=5)
        self.stub = kerbside_pb2_grpc.KerbsideProxyStub(self.channel)

        # Pin NODE_NAME on the config object the servicer actually references
        # (servicer_module.config is the kerbside.config.config singleton) so
        # audit-node assertions are deterministic.
        node_patch = mock.patch.object(
            servicer_module.config, 'NODE_NAME', 'test-node')
        node_patch.start()
        self.addCleanup(node_patch.stop)

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.record_channel_info_by_ref')
    @mock.patch('kerbside.db.get_console')
    @mock.patch('kerbside.db.get_source')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_success(self, mock_get_token, mock_get_source,
                               mock_get_console, mock_record, mock_audit):
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}
        mock_get_source.return_value = {
            'ca_cert': 'CA', 'type': 'static',
            'require_host_subject': False}
        mock_get_console.return_value = {
            'hypervisor': 'hv', 'hypervisor_ip': '10.0.0.1',
            'insecure_port': 5901, 'secure_port': 5900, 'ticket': 'tkt',
            'host_subject': 'HS', 'source': 'src', 'uuid': 'u', 'name': 'n',
            'discovered': None}

        reply = self.stub.AuthorizeConnection(
            kerbside_pb2.AuthorizeConnectionRequest(
                token='T', connection_ref='cr', channel_type='main'),
            timeout=5)

        self.assertEqual('target', reply.WhichOneof('result'))
        target = reply.target
        self.assertEqual('hv', target.hypervisor)
        self.assertEqual('10.0.0.1', target.hypervisor_ip)
        self.assertEqual(5901, target.insecure_port)
        self.assertEqual(5900, target.secure_port)
        self.assertEqual('tkt', target.ticket)
        self.assertEqual('CA', target.ca_cert)
        self.assertEqual('HS', target.host_subject)
        self.assertEqual('src', target.source)
        self.assertEqual('u', target.uuid)
        self.assertEqual('s', target.session_id)

        # A success reply carries the firewall policy the proxy enforces. With
        # the default config that is enforce mode and an empty permitted list
        # (which the proxy reads as "shipped default").
        self.assertTrue(reply.HasField('firewall_policy'))
        self.assertEqual(
            kerbside_pb2.FirewallPolicy.ENFORCE, reply.firewall_policy.mode)
        self.assertEqual([], list(reply.firewall_policy.permitted_channels))

        mock_record.assert_called_once_with(
            'test-node', 'cr', session_id='s')
        mock_audit.assert_called_once_with(
            'src', 'u', 's', 'main', 'test-node', 'cr', 'Channel created')

    @mock.patch('kerbside.db.get_source')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_denied_invalid_token(self, mock_get_token,
                                            mock_get_source):
        mock_get_token.return_value = None

        reply = self.stub.AuthorizeConnection(
            kerbside_pb2.AuthorizeConnectionRequest(
                token='T', connection_ref='cr', channel_type='main'),
            timeout=5)

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('client token invalid', reply.denied.reason)
        # A denied reply carries no firewall policy.
        self.assertFalse(reply.HasField('firewall_policy'))
        mock_get_source.assert_not_called()

    @mock.patch('kerbside.db.get_source')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_denied_invalid_source(self, mock_get_token,
                                             mock_get_source):
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}
        mock_get_source.return_value = None

        reply = self.stub.AuthorizeConnection(
            kerbside_pb2.AuthorizeConnectionRequest(
                token='T', connection_ref='cr', channel_type='main'),
            timeout=5)

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('source invalid', reply.denied.reason)

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.get_console')
    @mock.patch('kerbside.db.get_source')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_denied_invalid_console(self, mock_get_token,
                                              mock_get_source,
                                              mock_get_console, mock_audit):
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}
        mock_get_source.return_value = {
            'ca_cert': 'CA', 'type': 'static',
            'require_host_subject': False}
        mock_get_console.return_value = None

        reply = self.stub.AuthorizeConnection(
            kerbside_pb2.AuthorizeConnectionRequest(
                token='T', connection_ref='cr', channel_type='main'),
            timeout=5)

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('invalid console', reply.denied.reason)
        # The audit event must use the TOKEN's source/uuid/session_id (the
        # console is None here, so a None-deref bug would surface).
        mock_audit.assert_called_once_with(
            'src', 'u', 's', 'main', 'test-node', 'cr',
            'Invalid console requested')

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.get_console')
    @mock.patch('kerbside.db.get_source')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_denied_undialable_stored_target(
            self, mock_get_token, mock_get_source, mock_get_console,
            mock_audit):
        """A stored row the proxy should never dial is refused on the read
        path, not handed over because it passed a check when it was
        written."""
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}
        mock_get_source.return_value = {
            'ca_cert': 'CA', 'type': 'static',
            'require_host_subject': False}
        mock_get_console.return_value = {
            'hypervisor': 'hv', 'hypervisor_ip': '10.0.0.1',
            'insecure_port': 5901, 'secure_port': 70000, 'ticket': 'tkt',
            'host_subject': 'HS', 'source': 'src', 'uuid': 'u', 'name': 'n',
            'discovered': None}

        with self.assertLogs(SERVICER_LOGGER, 'WARNING') as captured:
            reply = self.stub.AuthorizeConnection(
                kerbside_pb2.AuthorizeConnectionRequest(
                    token='T', connection_ref='cr', channel_type='main'),
                timeout=5)
        self.assertEqual(
            dict(SESSION, node='test-node', connection_ref='cr', client_ip='',
                 client_port=0, connection_id=0, channel_type='main',
                 channel_id=0, field='secure_port'),
            log_fields(captured, 'Stored console target is not dialable'))

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('invalid console', reply.denied.reason)
        self.assertFalse(reply.HasField('firewall_policy'))
        mock_audit.assert_called_once_with(
            'src', 'u', 's', 'main', 'test-node', 'cr',
            'Stored console target is not dialable: secure_port')
        # The field is named, the value never is.
        self.assertNotIn('70000', mock_audit.call_args.args[6])

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.record_channel_info_by_ref')
    @mock.patch('kerbside.db.get_console')
    @mock.patch('kerbside.db.get_source')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_allows_a_target_with_no_plaintext_port(
            self, mock_get_token, mock_get_source, mock_get_console,
            mock_record, mock_audit):
        """A console an engine reports with a TLS port only is a legitimate
        target, so the read-path check must not refuse it: an absent port is
        absent, not out of range."""
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}
        mock_get_source.return_value = {
            'ca_cert': 'CA', 'type': 'static',
            'require_host_subject': False}
        mock_get_console.return_value = {
            'hypervisor': 'hv', 'hypervisor_ip': '10.0.0.1',
            'insecure_port': None, 'secure_port': 5901, 'ticket': 'tkt',
            'host_subject': 'HS', 'source': 'src', 'uuid': 'u', 'name': 'n',
            'discovered': None}

        reply = self.stub.AuthorizeConnection(
            kerbside_pb2.AuthorizeConnectionRequest(
                token='T', connection_ref='cr', channel_type='main'),
            timeout=5)

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual(0, reply.target.insecure_port)
        self.assertEqual(5901, reply.target.secure_port)

    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_internal_error(self, mock_get_token):
        mock_get_token.side_effect = RuntimeError('boom')

        try:
            self.stub.AuthorizeConnection(
                kerbside_pb2.AuthorizeConnectionRequest(
                    token='T', connection_ref='cr', channel_type='main'),
                timeout=5)
            self.fail('expected grpc.RpcError')
        except grpc.RpcError as e:
            self.assertEqual(grpc.StatusCode.INTERNAL, e.code())

    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_internal_error_logs_only_the_class_name(
            self, mock_get_token):
        # An API client's exception can quote the request it failed on,
        # and that request can carry a ticket, so the catch-all logs the
        # exception's class and not its text.
        mock_get_token.side_effect = RuntimeError(
            'request carried ticket=sekrit-backend-ticket')

        with mock.patch.object(servicer_module, 'LOG') as mock_log:
            try:
                self.stub.AuthorizeConnection(
                    kerbside_pb2.AuthorizeConnectionRequest(
                        token='T', connection_ref='cr', channel_type='main'),
                    timeout=5)
                self.fail('expected grpc.RpcError')
            except grpc.RpcError as e:
                self.assertEqual(grpc.StatusCode.INTERNAL, e.code())
                self.assertNotIn('sekrit-backend-ticket', e.details())

        logged = repr(mock_log.mock_calls)
        self.assertNotIn('sekrit-backend-ticket', logged)
        self.assertIn('RuntimeError', logged)

    @mock.patch('kerbside.db.get_token_by_token')
    def test_authorize_database_error_logs_its_code(self, mock_get_token):
        # A lock wait timeout is an expected failure, so its driver error
        # code is logged; its message, which can quote the statement, is
        # not.
        mock_get_token.side_effect = sqlalchemy_exc.OperationalError(
            'SELECT ... sekrit-backend-ticket', {},
            Exception(1205, 'Lock wait timeout; sekrit-backend-ticket'))

        with mock.patch.object(servicer_module, 'LOG') as mock_log:
            try:
                self.stub.AuthorizeConnection(
                    kerbside_pb2.AuthorizeConnectionRequest(
                        token='T', connection_ref='cr', channel_type='main'),
                    timeout=5)
                self.fail('expected grpc.RpcError')
            except grpc.RpcError as e:
                self.assertEqual(grpc.StatusCode.INTERNAL, e.code())

        logged = repr(mock_log.mock_calls)
        self.assertNotIn('sekrit-backend-ticket', logged)
        self.assertIn('OperationalError (database error 1205)', logged)

    @mock.patch('kerbside.db.record_channel_info_by_ref')
    def test_register_channel(self, mock_record):
        reply = self.stub.RegisterChannel(
            kerbside_pb2.RegisterChannelRequest(
                node='n', connection_ref='cr', client_ip='1.2.3.4',
                client_port=5, connection_id=6, channel_type='main',
                channel_id=0),
            timeout=5)

        self.assertTrue(reply.success)
        # channel_id of 0 is coerced to None via `or None`.
        mock_record.assert_called_once_with(
            'n', 'cr', client_ip='1.2.3.4', client_port=5,
            connection_id=6, channel_type='main', channel_id=None)

    @mock.patch('kerbside.db.add_audit_event')
    def test_record_audit_event(self, mock_audit):
        reply = self.stub.RecordAuditEvent(
            kerbside_pb2.AuditEventRequest(
                source='src', uuid='u', session_id='s', channel='main',
                node='n', connection_ref='cr', message='msg'),
            timeout=5)

        self.assertTrue(reply.success)
        mock_audit.assert_called_once_with(
            'src', 'u', 's', 'main', 'n', 'cr', 'msg')

    @mock.patch('kerbside.db.remove_channel_by_ref')
    def test_deregister_channel(self, mock_remove):
        reply = self.stub.DeregisterChannel(
            kerbside_pb2.DeregisterChannelRequest(
                node='n', connection_ref='cr'),
            timeout=5)

        self.assertTrue(reply.success)
        mock_remove.assert_called_once_with('cr')

    @mock.patch('kerbside.db.remove_node_channels')
    def test_clear_node_channels(self, mock_remove):
        reply = self.stub.ClearNodeChannels(
            kerbside_pb2.ClearNodeChannelsRequest(node='n'),
            timeout=5)

        self.assertTrue(reply.success)
        mock_remove.assert_called_once_with('n')

    @mock.patch('kerbside.db.add_audit_event')
    def test_record_audit_event_internal_error(self, mock_add):
        mock_add.side_effect = RuntimeError('boom')

        try:
            self.stub.RecordAuditEvent(
                kerbside_pb2.AuditEventRequest(
                    source='s', uuid='u', session_id='sid', channel='main',
                    node='n', connection_ref='cr', message='m'),
                timeout=5)
            self.fail('expected grpc.RpcError')
        except grpc.RpcError as e:
            self.assertEqual(grpc.StatusCode.INTERNAL, e.code())

    @mock.patch('kerbside.db.remove_channel_by_ref')
    def test_deregister_channel_internal_error(self, mock_remove):
        mock_remove.side_effect = RuntimeError('boom')

        try:
            self.stub.DeregisterChannel(
                kerbside_pb2.DeregisterChannelRequest(
                    node='n', connection_ref='cr'),
                timeout=5)
            self.fail('expected grpc.RpcError')
        except grpc.RpcError as e:
            self.assertEqual(grpc.StatusCode.INTERNAL, e.code())

    @mock.patch('kerbside.db.remove_node_channels')
    def test_clear_node_channels_internal_error(self, mock_remove):
        mock_remove.side_effect = RuntimeError('boom')

        try:
            self.stub.ClearNodeChannels(
                kerbside_pb2.ClearNodeChannelsRequest(node='n'),
                timeout=5)
            self.fail('expected grpc.RpcError')
        except grpc.RpcError as e:
            self.assertEqual(grpc.StatusCode.INTERNAL, e.code())

    def test_proxy_control_heartbeat(self):
        call = self.stub.ProxyControl(
            kerbside_pb2.ProxyControlRequest(node='n'))
        # The stream yields an immediate heartbeat, so reading one returns
        # quickly without hitting the 30s keepalive sleep.
        event = next(call)
        self.assertEqual('heartbeat', event.WhichOneof('event'))
        # Cancel so we do not block on the loop's sleep.
        call.cancel()

    @mock.patch('kerbside.db.get_terminations_for_node')
    def test_proxy_control_terminate_session(self, mock_get):
        # A session that is terminated AND live on this node yields a
        # TerminateSession, exactly once, interleaved with heartbeats.
        mock_get.return_value = ['sess-1']

        with mock.patch.object(servicer_module, 'PROXY_CONTROL_POLL_SECONDS',
                               0.05), \
             mock.patch.object(servicer_module,
                               'PROXY_CONTROL_HEARTBEAT_SECONDS', 0.05):
            call = self.stub.ProxyControl(
                kerbside_pb2.ProxyControlRequest(node='n'))
            events = [next(call) for _ in range(6)]
            call.cancel()

        # The stream polled this node's terminations.
        mock_get.assert_called_with('test-node')

        terminates = [
            e for e in events if e.WhichOneof('event') == 'terminate_session']
        # Sent once, not repeated every poll despite the intent persisting.
        self.assertEqual(1, len(terminates))
        self.assertEqual('sess-1', terminates[0].terminate_session.session_id)
        # Heartbeats still flow.
        self.assertTrue(
            any(e.WhichOneof('event') == 'heartbeat' for e in events))

    @mock.patch('kerbside.db.get_terminations_for_node')
    def test_proxy_control_db_error_does_not_kill_stream(self, mock_get):
        # A transient DB error is logged and swallowed; the stream keeps
        # heartbeating rather than tearing down.
        mock_get.side_effect = RuntimeError('boom')

        with mock.patch.object(servicer_module, 'PROXY_CONTROL_POLL_SECONDS',
                               0.05), \
             mock.patch.object(servicer_module,
                               'PROXY_CONTROL_HEARTBEAT_SECONDS', 0.05):
            call = self.stub.ProxyControl(
                kerbside_pb2.ProxyControlRequest(node='n'))
            events = [next(call) for _ in range(3)]
            call.cancel()

        self.assertTrue(
            all(e.WhichOneof('event') == 'heartbeat' for e in events))


class AuthorizeConnectionRealDbTestCase(testtools.TestCase):
    """AuthorizeConnection against the real database layer.

    Every other test in this file mocks db.get_source() and
    db.get_console(), so they keep passing whatever those functions
    return. That hides the data plane's dependence on the public/secret
    split: the proxy needs ca_cert to stay in SOURCE_PUBLIC_FIELDS and
    needs the servicer to be one of the callers which opts in to the
    console ticket. Narrow either and every proxy connection breaks,
    with no gRPC test to say so. This one says so.

    The source is a static one, which keeps its ticket on the console
    row. A source which mints tickets is covered by
    AuthorizeConnectionMintingTestCase.

    A file backed sqlite database rather than :memory: because the
    servicer answers on a gRPC worker thread, and an in-memory sqlite
    engine hands each thread its own empty database.
    """

    def setUp(self):
        super().setUp()

        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)

        self.engine = create_engine('sqlite:///%s/test.db' % self.tmpdir)
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.Source.__table__, db.Console.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        db.add_source(
            'src', 'static', None, 'admin', 'sekrit-source-password',
            ca_cert='CA-CERT-MARKER')
        db.add_console(
            source='src', uuid='u', hypervisor='hv', hypervisor_ip='10.0.0.1',
            insecure_port=5901, secure_port=5900, name='n',
            host_subject='HS', ticket='sekrit-hypervisor-ticket')

        self.sock = self.tmpdir + '/api.sock'
        self.server = rpc_server.serve(socket_path=self.sock, workers=2)
        self.addCleanup(rpc_server.stop, self.server, socket_path=self.sock)

        self.channel = grpc.insecure_channel('unix:%s' % self.sock)
        self.addCleanup(self.channel.close)
        grpc.channel_ready_future(self.channel).result(timeout=5)
        self.stub = kerbside_pb2_grpc.KerbsideProxyStub(self.channel)

        node_patch = mock.patch.object(
            servicer_module.config, 'NODE_NAME', 'test-node')
        node_patch.start()
        self.addCleanup(node_patch.stop)

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.record_channel_info_by_ref')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_target_carries_the_ca_cert_and_ticket(
            self, mock_get_token, mock_record, mock_audit):
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}

        reply = self.stub.AuthorizeConnection(
            kerbside_pb2.AuthorizeConnectionRequest(
                token='T', connection_ref='cr', channel_type='main'),
            timeout=5)

        self.assertEqual('target', reply.WhichOneof('result'))
        # ca_cert is public, and the proxy validates the backend's TLS
        # identity with it.
        self.assertEqual('CA-CERT-MARKER', reply.target.ca_cert)
        # The ticket is secret, and the servicer is entitled to it: it
        # is what the proxy presents to the SPICE server.
        self.assertEqual('sekrit-hypervisor-ticket', reply.target.ticket)
        # The source password is not, and is in no field of the reply.
        self.assertNotIn('sekrit-source-password', str(reply))

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.record_channel_info_by_ref')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_the_source_lookup_stays_public(
            self, mock_get_token, mock_record, mock_audit):
        """The servicer opts in for the console, and only for the console.

        Asserting the password is absent from the reply is the
        important half but not the whole of it: the servicer could
        fetch the secret-bearing source, never put it in the reply, and
        still hold a credential it has no use for -- one log line away
        from the bug this change exists to close. The proxy
        authenticates to the SPICE server with the console ticket and
        never with the source password, so the opt-in count here is
        exactly one. Only minting a ticket needs the source's
        credentials, and a static source never mints.
        """
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}

        with mock.patch('kerbside.db.get_source',
                        wraps=db.get_source) as spy_source, \
                mock.patch('kerbside.db.get_console',
                           wraps=db.get_console) as spy_console:
            reply = self.stub.AuthorizeConnection(
                kerbside_pb2.AuthorizeConnectionRequest(
                    token='T', connection_ref='cr', channel_type='main'),
                timeout=5)

        self.assertEqual('target', reply.WhichOneof('result'))

        spy_source.assert_called_once()
        self.assertNotIn('include_secrets', spy_source.call_args.kwargs)

        spy_console.assert_called_once()
        self.assertTrue(spy_console.call_args.kwargs['include_secrets'])


class AuthorizeConnectionMintingTestCase(testtools.TestCase):
    """AuthorizeConnection for a source which mints backend tickets.

    The database is real, and file backed for the reason given above, so
    db.session_ticket() really stores, reuses and replaces the session's
    ticket on its token row. The oVirt driver is replaced by a fake which
    records its mints, and is reached through the real driver registry.
    SQLite ignores FOR UPDATE, so these tests show what a channel mints and
    stores, not that concurrent channels wait for each other.
    """

    def setUp(self):
        super().setUp()

        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)

        self.engine = create_engine('sqlite:///%s/test.db' % self.tmpdir)
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.Source.__table__, db.Console.__table__,
                    db.ConsoleToken.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        db.add_source(
            'src', 'ovirt', 'https://ovirt.example.com/ovirt-engine/api',
            'admin@internal', 'sekrit-source-password', ca_cert='CA')
        # A ticket left on the row, which a minting source must never
        # hand out.
        db.add_console(
            source='src', uuid='u', hypervisor='hv', hypervisor_ip='10.0.0.1',
            insecure_port=5901, secure_port=5900, name='n',
            host_subject='HS', ticket='stale-row-ticket')
        self.token_remaining = 60
        db.add_token('T', 's', 'src', 'u', int(time.time()),
                     int(time.time()) + self.token_remaining)

        self.sock = self.tmpdir + '/api.sock'
        self.server = rpc_server.serve(socket_path=self.sock, workers=2)
        self.addCleanup(rpc_server.stop, self.server, socket_path=self.sock)

        self.channel = grpc.insecure_channel('unix:%s' % self.sock)
        self.addCleanup(self.channel.close)
        grpc.channel_ready_future(self.channel).result(timeout=5)
        self.stub = kerbside_pb2_grpc.KerbsideProxyStub(self.channel)

        node_patch = mock.patch.object(
            servicer_module.config, 'NODE_NAME', 'test-node')
        node_patch.start()
        self.addCleanup(node_patch.stop)

        # The audit table's server default is MariaDB only, so audit
        # events are captured rather than stored.
        self.audit = mock.MagicMock()
        audit_patch = mock.patch.object(db, 'add_audit_event', self.audit)
        audit_patch.start()
        self.addCleanup(audit_patch.stop)

        self.record = mock.MagicMock()
        record_patch = mock.patch.object(
            db, 'record_channel_info_by_ref', self.record)
        record_patch.start()
        self.addCleanup(record_patch.stop)

        # Each mint is recorded as (driver kwargs, uuid, lifetime, thread),
        # and each close as the thread which closed the driver.
        self.mints = []
        self.closes = []
        self.mint = self._mint_ok
        test = self

        class FakeMintingSource(source_base.BaseSource):
            MINTS_TICKETS = True

            def __init__(self, **kwargs):
                self.kwargs = kwargs

            def mint_console_ticket(self, uuid, lifetime, remaining):
                test.mints.append(
                    (self.kwargs, uuid, lifetime, threading.current_thread()))
                return test.mint(uuid, lifetime)

            def close(self):
                test.closes.append(threading.current_thread())

        driver_patch = mock.patch(
            'kerbside.sources.ovirt.oVirtSource', FakeMintingSource)
        driver_patch.start()
        self.addCleanup(driver_patch.stop)

    def _mint_ok(self, uuid, lifetime):
        return source_base.MintedTicket(
            'minted-%d' % len(self.mints), int(time.time()) + lifetime)

    def _authorize(self, connection_ref='cr', channel_type='main',
                   token='T'):
        return self.stub.AuthorizeConnection(
            kerbside_pb2.AuthorizeConnectionRequest(
                token=token, connection_ref=connection_ref,
                channel_type=channel_type),
            timeout=10)

    def _messages(self):
        return [c.args[6] for c in self.audit.call_args_list]

    def _minted_messages(self):
        return [m for m in self._messages()
                if m.startswith('Minted backend console ticket')]

    def _stored(self):
        with Session(self.engine) as session:
            token = session.query(db.ConsoleToken).filter(
                db.ConsoleToken.session_id == 's').one()
            return token.backend_ticket, token.backend_ticket_expires

    def _store(self, ticket, expires, tunnel=None, host_subject=None):
        with Session(self.engine) as session:
            token = session.query(db.ConsoleToken).filter(
                db.ConsoleToken.session_id == 's').one()
            token.backend_ticket = ticket
            token.backend_ticket_expires = expires
            token.backend_host_subject = host_subject
            if tunnel:
                token.backend_proxy_uri = tunnel.proxy_uri
                token.backend_connect_host = tunnel.connect_host
                token.backend_port = tunnel.port
            session.commit()

    def _stored_host_subject(self):
        with Session(self.engine) as session:
            token = session.query(db.ConsoleToken).filter(
                db.ConsoleToken.session_id == 's').one()
            return token.backend_host_subject

    def _mint_on_host(self, host_subject):
        """Mint like _mint_ok, but reporting the host minted on."""
        def mint(uuid, lifetime):
            return source_base.MintedTicket(
                'minted-%d' % len(self.mints), int(time.time()) + lifetime,
                None, host_subject)
        return mint

    def _stored_tunnel(self):
        with Session(self.engine) as session:
            token = session.query(db.ConsoleToken).filter(
                db.ConsoleToken.session_id == 's').one()
            return (token.backend_proxy_uri, token.backend_connect_host,
                    token.backend_port)

    def _mint_tunnelled(self, connect_host):
        """Mint like _mint_ok, but with a tunnel to connect_host."""
        def mint(uuid, lifetime):
            return source_base.MintedTicket(
                'minted-%d' % len(self.mints), int(time.time()) + lifetime,
                source_base.Tunnel('http://pve1.example:3128', connect_host,
                                   61000))
        return mint

    def _capture_logs(self):
        """Capture every log record emitted while the test runs.

        The handler sits on the root logger, so it sees the servicer's,
        db.py's and the minting helper's loggers alike. Each record is kept
        as its rendered message and every attribute it carries, which
        includes the structured fields with_fields() attaches.
        """
        records = []

        class Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())
                records.append(repr(vars(record)))

        handler = Capture(level=logging.DEBUG)
        root = logging.getLogger()
        root.addHandler(handler)
        self.addCleanup(root.removeHandler, handler)
        self.addCleanup(root.setLevel, root.level)
        root.setLevel(logging.DEBUG)
        return records

    def test_mints_once_for_every_channel_of_a_session(self):
        replies = [
            self._authorize(connection_ref='cr-%s' % channel,
                            channel_type=channel)
            for channel in ('main', 'display', 'inputs')]

        for reply in replies:
            self.assertEqual('target', reply.WhichOneof('result'))
            self.assertEqual('minted-1', reply.target.ticket)

        self.assertEqual(1, len(self.mints))
        kwargs, uuid, _, _ = self.mints[0]
        self.assertEqual('u', uuid)
        # The driver is built from the secret-bearing source.
        self.assertEqual('sekrit-source-password', kwargs['password'])
        self.assertEqual(1, len(self.closes))

        self.assertEqual('minted-1', self._stored()[0])
        self.assertEqual(1, len(self._minted_messages()))
        self.assertEqual(3, self._messages().count('Channel created'))
        # The ticket is audited as minted, but never quoted.
        for message in self._messages():
            self.assertNotIn('minted-1', message)

    def test_undialable_stored_target_is_denied_before_minting(self):
        """A row that fails the read-path check costs no mint: a mint sets
        the console's password on the hypervisor, so a target which will
        never be dialled must not reach the source at all."""
        with Session(self.engine) as session:
            console = session.query(db.Console).filter(
                db.Console.uuid == 'u').one()
            # A control character, which add_console() would have refused.
            console.host_subject = 'CN=hv\nO=evil'
            session.commit()

        reply = self._authorize()

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('invalid console', reply.denied.reason)
        self.assertEqual([], self.mints)
        self.assertIn('Stored console target is not dialable: host_subject',
                      self._messages())

    def test_lifetime_is_the_token_remaining_plus_slack(self):
        reply = self._authorize()

        self.assertEqual('target', reply.WhichOneof('result'))
        expected = self.token_remaining + servicer_module.TICKET_SLACK
        # A second may tick over between creating the token and the
        # authorize computing what is left of it.
        lifetime = self.mints[0][2]
        self.assertIn(lifetime, (expected - 1, expected))
        # The audit event gives the lifetime the ticket was minted with,
        # timed from the start of the mint, so it too may be a second out.
        self.assertIn(
            self._minted_messages(),
            [['Minted backend console ticket for %d seconds' % seconds]
             for seconds in (lifetime, lifetime + 1)])

    def test_reuses_a_stored_ticket_within_the_margin(self):
        expires = int(time.time()) + servicer_module.REUSE_MARGIN + 20
        self._store('stored-ticket', expires)

        with mock.patch('kerbside.db.get_source',
                        wraps=db.get_source) as spy_source:
            reply = self._authorize()

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual('stored-ticket', reply.target.ticket)
        self.assertEqual([], self.mints)
        self.assertEqual([], self._minted_messages())
        self.assertEqual(('stored-ticket', expires), self._stored())
        # A channel which reuses a ticket never holds the source's
        # credentials.
        for call in spy_source.call_args_list:
            self.assertNotIn('include_secrets', call.kwargs)

    def test_replaces_a_stored_ticket_past_the_margin(self):
        self._store('old-ticket',
                    int(time.time()) + servicer_module.REUSE_MARGIN - 5)

        reply = self._authorize()

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual('minted-1', reply.target.ticket)
        self.assertEqual(1, len(self.mints))
        self.assertEqual('minted-1', self._stored()[0])
        self.assertEqual(1, len(self._minted_messages()))

    def test_mint_failure_denies_audits_and_stores_nothing(self):
        def fail(uuid, lifetime):
            raise RuntimeError('engine refused ticket=sekrit-backend-ticket')
        self.mint = fail

        with mock.patch.object(servicer_module, 'LOG') as mock_log:
            reply = self._authorize()

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('console ticket unavailable', reply.denied.reason)
        self.assertFalse(reply.HasField('firewall_policy'))
        # Only the class name is audited, and a channel which was denied
        # was never created.
        self.assertEqual(
            ['Backend console ticket mint failed: RuntimeError'],
            self._messages())
        self.record.assert_not_called()
        self.assertEqual((None, None), self._stored())
        self.assertEqual(1, len(self.closes))
        self.assertNotIn('sekrit-backend-ticket', repr(mock_log.mock_calls))

        # Nothing was stored, so the next channel tries again.
        self.mint = self._mint_ok
        reply = self._authorize(connection_ref='cr-2')

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual('minted-2', reply.target.ticket)
        self.assertEqual('minted-2', self._stored()[0])

    def test_ticket_unavailable_denies(self):
        def unavailable(uuid, lifetime):
            raise source_base.ConsoleTicketUnavailable('VM u has no console')
        self.mint = unavailable

        with self.assertLogs(SERVICER_LOGGER, 'WARNING') as captured:
            reply = self._authorize()

        fields = log_fields(captured, 'Backend console ticket mint failed')
        self.assertEqual('cr', fields['connection_ref'])
        self.assertEqual('u', fields['uuid'])
        self.assertEqual('ConsoleTicketUnavailable', fields['error'])
        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('console ticket unavailable', reply.denied.reason)
        self.assertEqual(
            ['Backend console ticket mint failed: ConsoleTicketUnavailable'],
            self._messages())
        self.assertEqual((None, None), self._stored())

    def test_mint_past_the_deadline_denies_promptly(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def stall(uuid, lifetime):
            release.wait(30)
            return source_base.MintedTicket(
                'late-ticket', int(time.time()) + lifetime)
        self.mint = stall

        with mock.patch.object(minting, 'MINT_DEADLINE', 0.2):
            started = time.monotonic()
            reply = self._authorize()
            elapsed = time.monotonic() - started

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('console ticket unavailable', reply.denied.reason)
        self.assertLess(elapsed, 5)
        self.assertEqual(
            ['Backend console ticket mint failed: MintDeadlineExceeded'],
            self._messages())
        self.assertEqual((None, None), self._stored())
        # The worker still owns the driver, so nothing else closed it.
        self.assertEqual([], self.closes)

        # Let the abandoned worker finish. It closes its own driver, and
        # its ticket is discarded rather than stored.
        release.set()
        worker = self.mints[0][3]
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertTrue(worker.daemon)
        self.assertEqual([worker], self.closes)
        self.assertEqual((None, None), self._stored())
        for message in self._messages():
            self.assertNotIn('late-ticket', message)

    def test_vanished_session_is_denied_without_minting(self):
        # The session's token row went between the token lookup and the
        # ticket, as when it is terminated mid-authorize.
        with mock.patch('kerbside.db.get_token_by_token',
                        return_value={
                            'session_id': 'gone', 'source': 'src',
                            'uuid': 'u', 'created': 0,
                            'expires': int(time.time()) + 60}), \
             self.assertLogs(SERVICER_LOGGER, 'WARNING') as captured:
            reply = self._authorize()

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('client token invalid', reply.denied.reason)
        fields = log_fields(captured, 'Client token is invalid')
        self.assertEqual('cr', fields['connection_ref'])
        self.assertEqual('gone', fields['session_id'])
        self.assertEqual([], self.mints)
        self.record.assert_not_called()

    def test_database_error_is_not_a_mint_failure(self):
        # Only the mint's own failures deny with an audit event. The
        # database failing around it is an internal error, as anywhere
        # else in the authorize path.
        with mock.patch('kerbside.db.session_ticket',
                        side_effect=RuntimeError('lock wait timeout')):
            try:
                self._authorize()
                self.fail('expected grpc.RpcError')
            except grpc.RpcError as e:
                self.assertEqual(grpc.StatusCode.INTERNAL, e.code())

        self.assertEqual([], self.mints)
        self.assertEqual([], self._messages())

    def test_non_minting_sources_keep_their_row_ticket(self):
        db.add_source('static1', 'static', None, None, None, ca_cert=None)
        db.add_source(
            'os1', 'openstack', 'https://keystone.example.com/v3', 'kerbside',
            'sekrit-openstack-password', ca_cert=None)
        for source, ticket in (('static1', 'static-ticket'), ('os1', None)):
            db.add_console(
                source=source, uuid='v', hypervisor='hv',
                hypervisor_ip='10.0.0.2', insecure_port=5901,
                secure_port=5900, name='n', host_subject='HS',
                ticket=ticket)
            db.add_token('T-' + source, 's-' + source, source, 'v',
                         int(time.time()), int(time.time()) + 60)

        static_reply = self._authorize(token='T-static1')
        openstack_reply = self._authorize(token='T-os1')

        self.assertEqual('target', static_reply.WhichOneof('result'))
        self.assertEqual('static-ticket', static_reply.target.ticket)
        # openstack has no driver at all, and its console no ticket.
        self.assertEqual('target', openstack_reply.WhichOneof('result'))
        self.assertEqual('', openstack_reply.target.ticket)
        self.assertEqual([], self.mints)
        self.assertEqual([], self._minted_messages())
        # Neither is tunnelled: both are dialled on their console's ports.
        for reply in (static_reply, openstack_reply):
            self.assertFalse(reply.target.HasField('tunnel'))
            self.assertEqual(5901, reply.target.insecure_port)
            self.assertEqual(5900, reply.target.secure_port)
            self.assertEqual('10.0.0.2', reply.target.hypervisor_ip)

    def test_a_minted_tunnel_reaches_every_channel_of_a_session(self):
        self.mint = self._mint_tunnelled('opaque-connect-host')

        replies = [
            self._authorize(connection_ref='cr-%s' % channel,
                            channel_type=channel)
            for channel in ('main', 'display', 'inputs')]

        # One mint, and every channel gets its tunnel: the first from the
        # mint, the rest from the session's token row.
        self.assertEqual(1, len(self.mints))
        for reply in replies:
            self.assertEqual('target', reply.WhichOneof('result'))
            target = reply.target
            self.assertEqual('minted-1', target.ticket)
            self.assertTrue(target.HasField('tunnel'))
            self.assertEqual('http://pve1.example:3128',
                             target.tunnel.proxy_uri)
            self.assertEqual('opaque-connect-host',
                             target.tunnel.connect_host)
            # TLS on the port the tunnel was minted for, and no plaintext
            # port at all.
            self.assertEqual(61000, target.secure_port)
            self.assertEqual(0, target.insecure_port)
            # The rest of the Target is the console's, as for any other
            # minted ticket: hypervisor names the node, never the connect
            # host.
            self.assertEqual('hv', target.hypervisor)
            self.assertEqual('10.0.0.1', target.hypervisor_ip)
            self.assertEqual('HS', target.host_subject)
            self.assertEqual('CA', target.ca_cert)
            self.assertEqual('s', target.session_id)
        self.assertEqual(
            ('http://pve1.example:3128', 'opaque-connect-host', 61000),
            self._stored_tunnel())

    def test_a_minted_host_subject_replaces_the_console_rows(self):
        """A source which reports the host it minted on is pinned against
        that host, not the one the console was discovered on.

        The console row says HS throughout. A Proxmox VM which has
        live-migrated mints on its new node, and pinning the backend leg
        against the old node's certificate fails every channel of the
        session until the next scrape rewrites the row.
        """
        self.mint = self._mint_on_host('CN=pve2.example')

        replies = [
            self._authorize(connection_ref='cr-%s' % channel,
                            channel_type=channel)
            for channel in ('main', 'display')]

        # One mint, and the subject reaches the second channel too, which
        # reused the stored ticket rather than minting its own.
        self.assertEqual(1, len(self.mints))
        for reply in replies:
            self.assertEqual('target', reply.WhichOneof('result'))
            self.assertEqual('CN=pve2.example', reply.target.host_subject)
        self.assertEqual('CN=pve2.example', self._stored_host_subject())

    def test_a_reused_ticket_keeps_the_subject_it_was_minted_with(self):
        expires = int(time.time()) + servicer_module.REUSE_MARGIN + 20
        self._store('stored-ticket', expires, host_subject='CN=pve3.example')

        reply = self._authorize()

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual([], self.mints)
        self.assertEqual('stored-ticket', reply.target.ticket)
        self.assertEqual('CN=pve3.example', reply.target.host_subject)

    def test_a_mint_reporting_no_host_leaves_the_rows_subject(self):
        # _mint_ok reports no host, as the oVirt driver does: the row's
        # subject is what the leg is pinned against, as before.
        reply = self._authorize()

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual('HS', reply.target.host_subject)
        self.assertIsNone(self._stored_host_subject())

    def test_an_unusable_minted_host_subject_is_denied(self):
        """A minted subject is a management-plane value which becomes the
        proxy's certificate pin, so it is checked like a stored one."""
        self.mint = self._mint_on_host('CN=pve2\nO=evil')

        reply = self._authorize()

        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('console ticket unavailable', reply.denied.reason)
        self.assertIsNone(self._stored_host_subject())
        self.assertIsNone(self._stored()[0])
        # Audited by the exception class, never with the subject in it.
        for message in self._messages():
            self.assertNotIn('evil', message)

    def test_reuses_a_stored_tunnel_without_minting(self):
        expires = int(time.time()) + servicer_module.REUSE_MARGIN + 20
        self._store('stored-ticket', expires,
                    tunnel=source_base.Tunnel(
                        'http://pve2.example:8080', 'stored-connect-host',
                        61001))

        reply = self._authorize()

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual([], self.mints)
        self.assertEqual('stored-ticket', reply.target.ticket)
        self.assertEqual('http://pve2.example:8080',
                         reply.target.tunnel.proxy_uri)
        self.assertEqual('stored-connect-host',
                         reply.target.tunnel.connect_host)
        self.assertEqual(61001, reply.target.secure_port)
        self.assertEqual(0, reply.target.insecure_port)

    def test_an_incomplete_minted_tunnel_is_denied_and_not_stored(self):
        for tunnel in (
                source_base.Tunnel('http://pve1.example:3128', 'host', None),
                source_base.Tunnel('http://pve1.example:3128', 'host', 0),
                source_base.Tunnel('http://pve1.example:3128', 'host', 65536),
                source_base.Tunnel('http://pve1.example:3128', '', 61000),
                source_base.Tunnel(None, 'host', 61000)):
            def mint(uuid, lifetime, tunnel=tunnel):
                return source_base.MintedTicket(
                    'minted', int(time.time()) + lifetime, tunnel)
            self.mint = mint
            self.audit.reset_mock()

            reply = self._authorize()

            self.assertEqual('denied', reply.WhichOneof('result'), tunnel)
            self.assertEqual('console ticket unavailable',
                             reply.denied.reason)
            self.assertEqual((None, None), self._stored())
            self.assertEqual((None, None, None), self._stored_tunnel())
            self.assertIn(
                'Backend console ticket mint failed: '
                'ConsoleTicketUnavailable', repr(self.audit.call_args_list))

    def test_a_partly_stored_tunnel_is_reminted(self):
        expires = int(time.time()) + servicer_module.REUSE_MARGIN + 20
        self._store('stored-ticket', expires,
                    tunnel=source_base.Tunnel(
                        'http://pve2.example:8080', 'stored-connect-host',
                        None))
        self.mint = self._mint_tunnelled('fresh-connect-host')

        reply = self._authorize()

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual(1, len(self.mints))
        self.assertEqual('fresh-connect-host',
                         reply.target.tunnel.connect_host)
        self.assertEqual(61000, reply.target.secure_port)
        self.assertEqual(
            ('http://pve1.example:3128', 'fresh-connect-host', 61000),
            self._stored_tunnel())

    def test_a_minted_ticket_without_a_tunnel_is_dialled_directly(self):
        reply = self._authorize()

        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual('minted-1', reply.target.ticket)
        self.assertFalse(reply.target.HasField('tunnel'))
        self.assertEqual(5901, reply.target.insecure_port)
        self.assertEqual(5900, reply.target.secure_port)
        self.assertEqual('10.0.0.1', reply.target.hypervisor_ip)
        self.assertEqual((None, None, None), self._stored_tunnel())

    def test_the_connect_host_is_never_logged_or_audited(self):
        sentinel = 'sentinel-connect-host-3f9c1d'
        records = self._capture_logs()

        # A tunnel minted, then reused by a second channel.
        self.mint = self._mint_tunnelled(sentinel)
        for ref in ('cr-1', 'cr-2'):
            reply = self._authorize(connection_ref=ref)
            self.assertEqual(sentinel, reply.target.tunnel.connect_host)

        # A minted tunnel which fails after the mint, in the catch-all.
        self._store(None, None)
        with mock.patch('kerbside.db.record_channel_info_by_ref',
                        side_effect=RuntimeError(
                            'channel row for %s is locked' % sentinel)):
            try:
                self._authorize(connection_ref='cr-3')
                self.fail('expected grpc.RpcError')
            except grpc.RpcError as e:
                self.assertEqual(grpc.StatusCode.INTERNAL, e.code())
                self.assertNotIn(sentinel, e.details())

        # A driver whose failure quotes the connect host, both as an
        # exception the driver diagnosed and one it let through.
        for error in (source_base.ConsoleTicketUnavailable,
                      RuntimeError):
            def fail(uuid, lifetime, error=error):
                raise error('CONNECT %s:61000 refused' % sentinel)
            self.mint = fail
            self._store(None, None)

            reply = self._authorize(connection_ref='cr-%s' % error.__name__)

            self.assertEqual('denied', reply.WhichOneof('result'))
            self.assertNotIn(sentinel, reply.denied.reason)

        # The capture saw the authorize path's logging, failures included,
        # so its silence about the sentinel means something.
        logged = '\n'.join(records)
        self.assertIn('AuthorizeConnection failed: RuntimeError', logged)
        self.assertIn('Backend console ticket mint failed', logged)
        self.assertIn('ConsoleTicketUnavailable', logged)
        self.assertNotIn(sentinel, logged)

        audited = repr(self.audit.call_args_list)
        self.assertIn('Backend console ticket mint failed: RuntimeError',
                      audited)
        self.assertNotIn(sentinel, audited)


class BuildFirewallPolicyTestCase(testtools.TestCase):
    """Unit-test the config -> FirewallPolicy mapping in isolation.

    No gRPC server is needed: build_firewall_policy reads the config
    singleton and returns a proto message.
    """

    def test_defaults_to_enforce_and_the_shipped_default_channels(self):
        with mock.patch.object(servicer_module.config, 'FIREWALL_MODE',
                               'enforce'), \
             mock.patch.object(servicer_module.config,
                               'FIREWALL_PERMITTED_CHANNELS', ''):
            fp = servicer_module.build_firewall_policy()
        self.assertEqual(kerbside_pb2.FirewallPolicy.ENFORCE, fp.mode)
        # Empty config -> empty list, which the proxy reads as "shipped default".
        self.assertEqual([], list(fp.permitted_channels))

    def test_warn_mode_and_named_channels_map_to_discriminants(self):
        with mock.patch.object(servicer_module.config, 'FIREWALL_MODE',
                               'WARN'), \
             mock.patch.object(servicer_module.config,
                               'FIREWALL_PERMITTED_CHANNELS', 'main, inputs'):
            fp = servicer_module.build_firewall_policy()
        self.assertEqual(kerbside_pb2.FirewallPolicy.WARN_ONLY, fp.mode)
        self.assertEqual([1, 3], list(fp.permitted_channels))

    def test_unknown_mode_falls_back_to_enforce(self):
        with mock.patch.object(servicer_module.config, 'FIREWALL_MODE',
                               'bogus'), \
             mock.patch.object(servicer_module.config,
                               'FIREWALL_PERMITTED_CHANNELS', ''):
            fp = servicer_module.build_firewall_policy()
        self.assertEqual(kerbside_pb2.FirewallPolicy.ENFORCE, fp.mode)

    def test_unknown_channel_name_is_rejected(self):
        # A typo'd channel name must fail closed and loud, not be silently
        # dropped (which would weaken a restrictive policy, or -- if every
        # name is invalid -- leave permitted empty == permit-all).
        with mock.patch.object(servicer_module.config, 'FIREWALL_MODE',
                               'enforce'), \
             mock.patch.object(servicer_module.config,
                               'FIREWALL_PERMITTED_CHANNELS',
                               'main, bogus, display'):
            self.assertRaises(ValueError, servicer_module.build_firewall_policy)


class RequireHostSubjectTestCase(testtools.TestCase):
    """A source can refuse a backend with no certificate subject (#677).

    Against the real database layer, because the flag travels from
    add_source() through SOURCE_PUBLIC_FIELDS to the servicer: a column
    the public export dropped would leave the refusal unreachable with
    every mocked test still passing.

    A static source, so the subject on the console row is the final one
    and no mint can supply a different answer.
    """

    def setUp(self):
        super().setUp()

        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)

        self.engine = create_engine('sqlite:///%s/test.db' % self.tmpdir)
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.Source.__table__, db.Console.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        self.sock = self.tmpdir + '/api.sock'
        self.server = rpc_server.serve(socket_path=self.sock, workers=2)
        self.addCleanup(rpc_server.stop, self.server, socket_path=self.sock)

        self.channel = grpc.insecure_channel('unix:%s' % self.sock)
        self.addCleanup(self.channel.close)
        grpc.channel_ready_future(self.channel).result(timeout=5)
        self.stub = kerbside_pb2_grpc.KerbsideProxyStub(self.channel)

        node_patch = mock.patch.object(
            servicer_module.config, 'NODE_NAME', 'test-node')
        node_patch.start()
        self.addCleanup(node_patch.stop)

    def _lane(self, *, require, host_subject):
        db.add_source('src', 'static', None, 'admin', 'p',
                      ca_cert='CA', require_host_subject=require)
        db.add_console(
            source='src', uuid='u', hypervisor='hv', hypervisor_ip='10.0.0.1',
            insecure_port=5901, secure_port=5900, name='n',
            host_subject=host_subject, ticket='t')

    def _authorize(self):
        return self.stub.AuthorizeConnection(
            kerbside_pb2.AuthorizeConnectionRequest(
                token='T', connection_ref='cr', channel_type='main'),
            timeout=5)

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.record_channel_info_by_ref')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_an_unpinned_backend_is_relayed_by_default(
            self, mock_get_token, mock_record, mock_audit):
        # What every release before the flag did, and what a deployment
        # which has not set it keeps doing.
        self._lane(require=False, host_subject='')
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}

        reply = self._authorize()
        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual('', reply.target.host_subject)

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.record_channel_info_by_ref')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_an_unpinned_backend_is_refused_when_required(
            self, mock_get_token, mock_record, mock_audit):
        self._lane(require=True, host_subject='')
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}

        with self.assertLogs(SERVICER_LOGGER, 'WARNING') as captured:
            reply = self._authorize()
        fields = log_fields(captured, 'Backend has no certificate subject')
        self.assertEqual('cr', fields['connection_ref'])
        self.assertEqual('s', fields['session_id'])
        self.assertEqual('denied', reply.WhichOneof('result'))
        self.assertEqual('backend is not certificate-subject pinned',
                         reply.denied.reason)
        # The refusal is auditable, and the channel was never recorded as
        # created.
        self.assertIn(
            'Refused a backend with no certificate subject to pin against',
            [call.args[6] for call in mock_audit.call_args_list])
        mock_record.assert_not_called()

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.record_channel_info_by_ref')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_a_pinned_backend_is_relayed_when_required(
            self, mock_get_token, mock_record, mock_audit):
        self._lane(require=True, host_subject='CN=hv')
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}

        reply = self._authorize()
        self.assertEqual('target', reply.WhichOneof('result'))
        self.assertEqual('CN=hv', reply.target.host_subject)

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.record_channel_info_by_ref')
    @mock.patch('kerbside.db.get_token_by_token')
    def test_turning_the_flag_on_for_an_existing_source_takes_effect(
            self, mock_get_token, mock_record, mock_audit):
        # add_source() updates a source it already has rather than
        # inserting, and _parse_sources() reaches that branch whenever
        # sources.yaml changes. A flag written only on insert would leave
        # an operator who edited an existing source still relaying.
        self._lane(require=False, host_subject='')
        mock_get_token.return_value = {
            'session_id': 's', 'source': 'src', 'uuid': 'u',
            'created': 0, 'expires': 9999999999}
        self.assertEqual('target', self._authorize().WhichOneof('result'))

        db.add_source('src', 'static', None, 'admin', 'p',
                      ca_cert='CA', require_host_subject=True)

        self.assertIs(True, db.get_source('src')['require_host_subject'])
        self.assertEqual('denied', self._authorize().WhichOneof('result'))

    def test_the_flag_survives_the_public_export(self):
        # SOURCE_PUBLIC_FIELDS is an allowlist, and the servicer reads the
        # public export, so a flag left out of it would never refuse
        # anything while every mocked test still passed.
        self._lane(require=True, host_subject='')
        self.assertIn('require_host_subject', db.SOURCE_PUBLIC_FIELDS)
        self.assertIs(True, db.get_source('src')['require_host_subject'])
