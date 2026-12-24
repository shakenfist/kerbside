from unittest import mock
import shutil
import tempfile

import grpc
import testtools

from kerbside import db
from kerbside.rpc import kerbside_pb2
from kerbside.rpc import kerbside_pb2_grpc
from kerbside.rpc import server as rpc_server
from kerbside.rpc import servicer as servicer_module
from kerbside.tests.unit.kerbside import test_rpc


# What a request built from CLIENT must put on every log line about it.
CLIENT = {
    'connection_ref': 'cr', 'client_ip': '192.0.2.7', 'client_port': 40001,
    'connection_id': 6, 'channel_type': 'main', 'channel_id': 3}
TOKEN = dict(test_rpc.SESSION, created=0, expires=9999999999)


class RequestLogContextTestCase(testtools.TestCase):
    """The servicer's log lines say which client a request was about.

    The denials which need a real database are asserted on in test_rpc.py,
    by the tests which already reach them.
    """

    def setUp(self):
        super().setUp()

        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)
        sock = self.tmpdir + '/api.sock'
        server = rpc_server.serve(socket_path=sock, workers=2)
        self.addCleanup(rpc_server.stop, server, socket_path=sock)

        channel = grpc.insecure_channel('unix:%s' % sock)
        self.addCleanup(channel.close)
        grpc.channel_ready_future(channel).result(timeout=5)
        self.stub = kerbside_pb2_grpc.KerbsideProxyStub(channel)

        node_patch = mock.patch.object(
            servicer_module.config, 'NODE_NAME', 'test-node')
        node_patch.start()
        self.addCleanup(node_patch.stop)

    def _denied_log_fields(self, message):
        with self.assertLogs(test_rpc.SERVICER_LOGGER, 'WARNING') as captured:
            reply = self.stub.AuthorizeConnection(
                kerbside_pb2.AuthorizeConnectionRequest(
                    token='sekrit-token', **CLIENT), timeout=5)
        self.assertEqual('denied', reply.WhichOneof('result'))
        # repr() flattens each list so assertNotIn is a substring search, not element equality.
        self.assertNotIn('sekrit-token', repr(captured.output))
        self.assertNotIn(
            'sekrit-token', repr([r.__dict__ for r in captured.records]))
        return test_rpc.log_fields(captured, message)

    @mock.patch('kerbside.db.get_token_by_token', return_value=None)
    def test_invalid_token_log_names_the_client(self, mock_get_token):
        # No token means no session or console to name, only the client.
        self.assertEqual(
            dict(CLIENT, node='test-node'),
            self._denied_log_fields('Client token is invalid'))

    @mock.patch('kerbside.db.get_source', return_value=None)
    @mock.patch('kerbside.db.get_token_by_token', return_value=TOKEN)
    def test_invalid_source_log_names_client_and_session(
            self, mock_get_token, mock_get_source):
        self.assertEqual(
            dict(CLIENT, node='test-node', **test_rpc.SESSION),
            self._denied_log_fields('Requested source is invalid'))

    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.get_console', return_value=None)
    @mock.patch('kerbside.db.get_source', return_value={'type': 'static'})
    @mock.patch('kerbside.db.get_token_by_token', return_value=TOKEN)
    def test_invalid_console_log_names_client_and_session(
            self, mock_get_token, mock_get_source, mock_get_console,
            mock_audit):
        self.assertEqual(
            dict(CLIENT, node='test-node', **test_rpc.SESSION),
            self._denied_log_fields('Requested console is invalid'))

    def _failed_log_fields(self, rpc, request, db_function):
        with mock.patch.object(db, db_function,
                               side_effect=RuntimeError('boom')), \
             self.assertLogs(test_rpc.SERVICER_LOGGER, 'ERROR') as captured:
            try:
                getattr(self.stub, rpc)(request, timeout=5)
                self.fail('expected grpc.RpcError')
            except grpc.RpcError as e:
                self.assertEqual(grpc.StatusCode.INTERNAL, e.code())
        return test_rpc.log_fields(captured, '%s failed' % rpc)

    def test_authorize_failure_log_names_the_client(self):
        self.assertEqual(
            dict(CLIENT, node='test-node'),
            self._failed_log_fields(
                'AuthorizeConnection',
                kerbside_pb2.AuthorizeConnectionRequest(token='T', **CLIENT),
                'get_token_by_token'))

    def test_register_failure_log_names_the_client(self):
        self.assertEqual(
            dict(CLIENT, node='n'),
            self._failed_log_fields(
                'RegisterChannel',
                kerbside_pb2.RegisterChannelRequest(node='n', **CLIENT),
                'record_channel_info_by_ref'))

    def test_audit_failure_log_names_the_connection(self):
        self.assertEqual(
            dict(test_rpc.SESSION, node='n', connection_ref='cr',
                 channel_type='main'),
            self._failed_log_fields(
                'RecordAuditEvent',
                kerbside_pb2.AuditEventRequest(
                    node='n', connection_ref='cr', channel='main',
                    message='m', **test_rpc.SESSION),
                'add_audit_event'))

    def test_deregister_failure_log_names_the_connection(self):
        self.assertEqual(
            {'node': 'n', 'connection_ref': 'cr'},
            self._failed_log_fields(
                'DeregisterChannel',
                kerbside_pb2.DeregisterChannelRequest(
                    node='n', connection_ref='cr'),
                'remove_channel_by_ref'))

    def test_clear_node_failure_log_names_the_node(self):
        self.assertEqual(
            {'node': 'n'},
            self._failed_log_fields(
                'ClearNodeChannels',
                kerbside_pb2.ClearNodeChannelsRequest(node='n'),
                'remove_node_channels'))

    def _stream_log_fields(self, message, events, heartbeat=0.05):
        with mock.patch.object(servicer_module, 'PROXY_CONTROL_POLL_SECONDS',
                               0.05), \
             mock.patch.object(servicer_module,
                               'PROXY_CONTROL_HEARTBEAT_SECONDS', heartbeat), \
             self.assertLogs(test_rpc.SERVICER_LOGGER, 'INFO') as captured:
            call = self.stub.ProxyControl(
                kerbside_pb2.ProxyControlRequest(node='n'))
            try:
                for _ in range(events):
                    next(call)
            except grpc.RpcError as e:
                self.assertEqual(grpc.StatusCode.INTERNAL, e.code())
            call.cancel()
        # A failing poll is logged every time round, so keep only the first.
        captured.records[:] = [
            r for r in captured.records
            if r.getMessage().startswith(message)][:1]
        return test_rpc.log_fields(captured, message)

    @mock.patch('kerbside.db.get_terminations_for_node',
                return_value=['sess-1'])
    def test_proxy_control_logs_name_the_node_and_session(self, mock_get):
        self.assertEqual(
            {'node': 'n'},
            self._stream_log_fields('ProxyControl stream opened', 1))
        self.assertEqual(
            {'node': 'n', 'session_id': 'sess-1'},
            self._stream_log_fields('ProxyControl terminating session', 2))

    @mock.patch('kerbside.db.get_terminations_for_node',
                side_effect=RuntimeError('boom'))
    def test_proxy_control_failure_logs_name_the_node(self, mock_get):
        self.assertEqual(
            {'node': 'n'},
            self._stream_log_fields(
                'ProxyControl termination poll failed', 2))
        # An interval which cannot be compared fails outside the poll's own
        # handler, which ends the stream.
        self.assertEqual(
            {'node': 'n'},
            self._stream_log_fields(
                'ProxyControl stream failed', 2, heartbeat=None))
