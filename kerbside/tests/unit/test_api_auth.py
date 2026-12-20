from unittest import mock

import testtools

from kerbside import api


class KeystoneLoginFixture(testtools.TestCase):
    """A login against a mocked Keystone, with JWT minting captured.

    Keystone is mocked at the lazily imported module globals, so the calls
    Kerbside makes to it can be read back, and a login succeeds without one.
    """

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        self.keystone_exceptions = mock.MagicMock()
        self.keystone_exceptions.http.NotFound = type(
            'NotFound', (Exception,), {})
        self.keystone_exceptions.http.Unauthorized = type(
            'Unauthorized', (Exception,), {})
        self.keystone_exceptions.connection.SSLError = type(
            'SSLError', (Exception,), {})

        self.keystone = mock.MagicMock()
        group = mock.MagicMock()
        group.name = 'kerbside'
        group.id = 'kerbside-id'
        self.keystone.groups.list.return_value = [group]
        keystone_client = mock.MagicMock()
        keystone_client.Client.return_value = self.keystone

        self.keystone_session = mock.MagicMock()
        self.keystone_session.Session.return_value.get_user_id.return_value = (
            'user-id')
        self.keystone_session.Session.return_value.get_token.return_value = (
            'os-token')
        self.keystone_v3 = mock.MagicMock()

        for name, value in [
                ('KEYSTONE_V3', self.keystone_v3),
                ('KEYSTONE_CLIENT', keystone_client),
                ('KEYSTONE_EXCEPTIONS', self.keystone_exceptions),
                ('KEYSTONE_SESSION', self.keystone_session)]:
            self._patch(api, name, value)
        self._patch(api.config, 'KEYSTONE_ACCESS_GROUP', 'kerbside')

        self.create_token = mock.MagicMock(return_value='a-jwt')
        self._patch(api, 'create_access_token', self.create_token)

    def _patch(self, target, name, value):
        patch = mock.patch.object(target, name, value)
        patch.start()
        self.addCleanup(patch.stop)

    def _login(self, username='alice', password='pw'):
        return self.client.post(
            '/auth', json={'username': username, 'password': password})

    def _user_auth_kwargs(self):
        """The arguments of the Password plugin built for the user."""
        user_calls = [
            c for c in self.keystone_v3.Password.call_args_list
            if c.kwargs.get('username') == 'alice']
        self.assertEqual(1, len(user_calls))
        return user_calls[0].kwargs


class KeystoneLoginScopeTestCase(KeystoneLoginFixture):
    """A user's login is not scoped to a project (issue #612).

    The authorisation decision is membership of KEYSTONE_ACCESS_GROUP, so
    a project scope only refused users with no role on that project.
    """

    def test_login_asks_for_no_project(self):
        self.assertEqual(200, self._login().status_code)

        kwargs = self._user_auth_kwargs()
        for key in ('project_name', 'project_id', 'project_domain_id',
                    'project_domain_name', 'domain_id', 'domain_name'):
            self.assertNotIn(key, kwargs)

    def test_user_domain_defaults_to_default(self):
        self.assertEqual('default', api.config.KEYSTONE_USER_DOMAIN_ID)
        self._login()
        self.assertEqual('default', self._user_auth_kwargs()['user_domain_id'])

    def test_user_domain_is_the_setting(self):
        self._patch(api.config, 'KEYSTONE_USER_DOMAIN_ID', 'corp')
        self._login()
        self.assertEqual('corp', self._user_auth_kwargs()['user_domain_id'])

    def test_service_account_keeps_its_own_scope(self):
        # Only the user's login changed: the service account still needs a
        # scoped token to list groups.
        self._patch(api.config, 'KEYSTONE_SERVICE_AUTH_PROJECT', 'service')
        self._login()

        service_calls = [
            c for c in self.keystone_v3.Password.call_args_list
            if c.kwargs.get('username') != 'alice']
        self.assertEqual(1, len(service_calls))
        self.assertEqual('service', service_calls[0].kwargs['project_name'])

    def test_session_jwt_carries_no_keystone_token(self):
        self.assertEqual(200, self._login().status_code)

        claims = self.create_token.call_args.kwargs['additional_claims']
        self.assertNotIn('openstack_token', claims)
        self.assertNotIn('os-token', claims.values())
