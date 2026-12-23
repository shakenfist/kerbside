import testtools

from kerbside.sources import base


class TunnelCompleteTestCase(testtools.TestCase):
    """Only a tunnel the proxy could actually dial counts as complete."""

    def _tunnel(self, **overrides):
        return base.Tunnel('http://node1.example:3128', 'connect-host', 61000)._replace(**overrides)

    def test_complete_tunnels(self):
        for port in (1, 61000, 65535):
            self.assertIs(True, base.tunnel_complete(self._tunnel(port=port)), port)

    def test_names_must_be_non_empty_strings(self):
        for field in ('proxy_uri', 'connect_host'):
            for value in (None, '', b'bytes', 7):
                self.assertIs(False, base.tunnel_complete(self._tunnel(**{field: value})), (field, value))

    def test_port_must_be_an_integer_in_range(self):
        for port in (None, '61000', 61000.0, True, -1, 0, 65536):
            self.assertIs(False, base.tunnel_complete(self._tunnel(port=port)), port)
