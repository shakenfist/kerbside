from unittest import mock
import urllib.parse

import flask_jwt_extended
import testtools

from kerbside import api
from kerbside import localauth
from kerbside.config import UNCONFIGURED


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

        self._patch(api.config, 'KEYSTONE_AUTH_URL', 'https://keystone.example.com:5000')

        # Wrapped rather than replaced, so a login still sets real cookies
        # and the claims can be read back from the call.
        self.create_token = mock.MagicMock(wraps=api.create_access_token)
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


class AuthAdminClaimTestCase(KeystoneLoginFixture):
    """Login stamps kerbside_admin into the session JWT from membership of
    KEYSTONE_ADMIN_GROUP, which gates /console/direct (issue #134).

    Keystone is mocked at the lazily imported module globals, and the JWT
    minting is captured rather than performed, so the claims can be read
    directly.
    """

    def setUp(self):
        super().setUp()
        self.not_found = self.keystone_exceptions.http.NotFound

        self.logged = []
        recorder = self

        class RecordingLog:
            def with_fields(self, fields):
                recorder.logged.append(fields)
                return self

            def info(self, *args, **kwargs):
                ...

            def error(self, *args, **kwargs):
                ...

        self._patch(api, 'LOG', RecordingLog())

    def _groups(self, *names):
        groups = []
        for name in names:
            group = mock.MagicMock()
            group.name = name
            group.id = '%s-id' % name
            groups.append(group)
        self.keystone.groups.list.return_value = groups

    def _admin_group(self, name):
        self._patch(api.config, 'KEYSTONE_ADMIN_GROUP', name)

    def _claims(self):
        self.assertEqual(200, self._login().status_code)
        return self.create_token.call_args.kwargs['additional_claims']

    def test_member_of_admin_group_is_admin(self):
        self._admin_group('kerbside-admins')
        self._groups('kerbside', 'kerbside-admins')

        self.assertIs(True, self._claims()['kerbside_admin'])
        self.keystone.users.check_in_group.assert_any_call(
            'user-id', 'kerbside-admins-id')

    def test_non_member_is_not_admin(self):
        self._admin_group('kerbside-admins')
        self._groups('kerbside', 'kerbside-admins')

        def check_in_group(user_id, group_id):
            if group_id == 'kerbside-admins-id':
                raise self.not_found()

        self.keystone.users.check_in_group.side_effect = check_in_group
        self.assertIs(False, self._claims()['kerbside_admin'])

    def test_unset_admin_group_makes_nobody_admin(self):
        self._admin_group('')
        self._groups('kerbside', 'kerbside-admins')

        self.assertIs(False, self._claims()['kerbside_admin'])
        # Only the access group membership was checked.
        self.keystone.users.check_in_group.assert_called_once_with(
            'user-id', 'kerbside-id')

    def test_missing_admin_group_withholds_admin_and_logs(self):
        self._admin_group('kerbside-admins')
        self._groups('kerbside')

        self.assertIs(False, self._claims()['kerbside_admin'])
        self.assertIn({'group': 'kerbside-admins'}, self.logged)

    def test_ssl_error_checking_admin_group_fails_login(self):
        self._admin_group('kerbside-admins')
        self._groups('kerbside', 'kerbside-admins')

        def check_in_group(user_id, group_id):
            if group_id == 'kerbside-admins-id':
                raise self.keystone_exceptions.connection.SSLError()

        self.keystone.users.check_in_group.side_effect = check_in_group
        self.assertEqual(500, self._login().status_code)
        self.create_token.assert_not_called()


class SessionCookieTestCase(KeystoneLoginFixture):
    """The session cookies login sets carry Secure unless told otherwise.

    The web interface authenticates with a cookie, so without the Secure
    attribute a browser will send the session JWT over plain HTTP if
    anything ever points it at an http:// URL for the same host (issue
    #759). API_COOKIE_SECURE defaults on and configure_session_cookies()
    is what carries it to the cookie.

    """

    def _cookie_login(self):
        resp = self.client.post(
            '/auth',
            json={'username': 'alice', 'password': 'pw', 'as_cookie': True})
        self.assertEqual(200, resp.status_code)
        cookies = resp.headers.getlist('Set-Cookie')
        # Both the session JWT and its CSRF double-submit value are set.
        self.assertEqual(2, len(cookies), cookies)
        return cookies

    def _set_setting(self, value):
        # The Flask configuration is built from the setting at import, so
        # a test of the other value has to rebuild it, and put back what
        # the rest of the suite expects afterwards. Cleanups run last in
        # first out, so the rebuild is registered first: it has to happen
        # after the setting is restored, not before, or the Flask
        # configuration is left holding this test's value.
        self.addCleanup(api.configure_session_cookies, api.app)
        self._patch(api.config, 'API_COOKIE_SECURE', value)
        api.configure_session_cookies(api.app)

    def test_cookies_are_secure_by_default(self):
        # Deliberately configures nothing: this is the setting's default
        # reaching the cookie, so flipping that default fails here rather
        # than only in the example configuration's coverage test.
        self.assertTrue(api.config.API_COOKIE_SECURE)

        for cookie in self._cookie_login():
            self.assertIn('Secure', cookie)

    def test_cookies_are_not_secure_when_the_setting_is_off(self):
        # A deployment served over plain HTTP: a browser would not return
        # a Secure cookie to an http:// origin, so insisting on it there
        # means nobody can log in at all.
        self._set_setting(False)

        for cookie in self._cookie_login():
            self.assertNotIn('Secure', cookie)

    def test_the_warning_is_silent_when_the_setting_is_off(self):
        # Nothing to warn about: the cookie is not Secure, so a browser
        # on an http:// origin returns it.
        self._set_setting(False)

        with mock.patch.object(api, 'LOG') as mock_log:
            self._cookie_login()

        self.assertEqual(
            [], mock_log.with_fields.return_value.warning.call_args_list)

    def test_a_plain_http_cookie_login_says_so(self):
        # The failure this setting causes is invisible from the browser:
        # the login succeeds, the cookie is discarded, the next request
        # arrives unauthenticated and the login page comes back. One
        # journal line turns that into a self service fix.
        with mock.patch.object(api, 'LOG') as mock_log:
            self._cookie_login()

        warnings = ' '.join(
            str(call) for call
            in mock_log.with_fields.return_value.warning.call_args_list)
        self.assertIn('api_cookie_secure', warnings)
        self.assertIn('plain HTTP', warnings)

    def test_an_https_cookie_login_is_silent(self):
        with mock.patch.object(api, 'LOG') as mock_log:
            resp = self.client.post(
                '/auth',
                json={'username': 'alice', 'password': 'pw',
                      'as_cookie': True},
                base_url='https://kerbside.example.com')
        self.assertEqual(200, resp.status_code)

        self.assertEqual(
            [], mock_log.with_fields.return_value.warning.call_args_list)

    def test_the_reverse_proxy_case_is_silent(self):
        # The normal deployment: the browser spoke HTTPS to the proxy
        # and kerbside was handed plain HTTP, so the cookie is returned
        # and there is nothing to warn about. The header is read here
        # and deliberately not by configure_session_cookies, which
        # must not let a client header decide whether the cookie is
        # protected at all.
        with mock.patch.object(api, 'LOG') as mock_log:
            resp = self.client.post(
                '/auth',
                json={'username': 'alice', 'password': 'pw',
                      'as_cookie': True},
                headers={'X-Forwarded-Proto': 'https'})
        self.assertEqual(200, resp.status_code)

        self.assertEqual(
            [], mock_log.with_fields.return_value.warning.call_args_list)

    def test_a_token_login_is_silent(self):
        # No cookie is set, so there is no cookie to be discarded.
        with mock.patch.object(api, 'LOG') as mock_log:
            resp = self.client.post(
                '/auth', json={'username': 'alice', 'password': 'pw'})
        self.assertEqual(200, resp.status_code)

        self.assertEqual(
            [], mock_log.with_fields.return_value.warning.call_args_list)


class KeystoneAuthVerifyTestCase(KeystoneLoginFixture):
    """Both Keystone sessions made during login honour KEYSTONE_AUTH_VERIFY.

    The service session used for the group check used to take the
    keystoneauth default, so a private CA made login half-work (#456).
    """

    def setUp(self):
        super().setUp()
        self._patch(api.config, 'KEYSTONE_AUTH_VERIFY', '/etc/kerbside/ca.pem')

    def test_both_sessions_use_the_configured_verify(self):
        self._login()
        calls = self.keystone_session.Session.call_args_list
        self.assertEqual(2, len(calls))
        for call in calls:
            self.assertEqual('/etc/kerbside/ca.pem', call.kwargs['verify'])

    def test_ssl_error_listing_groups_is_reported(self):
        self.keystone.groups.list.side_effect = \
            self.keystone_exceptions.connection.SSLError('bad cert')
        resp = self._login()
        self.assertEqual(500, resp.status_code)
        self.assertIn('Keystone SSL error', resp.get_data(as_text=True))


class LocalAdminLoginTestCase(KeystoneLoginFixture):
    """The local administrator logs in without Keystone (issue #300)."""

    def setUp(self):
        super().setUp()
        self._patch(api.config, 'LOCAL_ADMIN_USERNAME', 'operator')
        self._patch(api.config, 'LOCAL_ADMIN_PASSWORD_HASH',
                    localauth.hash_password('correct horse'))

    def _no_keystone(self):
        self._patch(api.config, 'KEYSTONE_AUTH_URL', UNCONFIGURED)

    def test_logs_in_without_keystone(self):
        self._no_keystone()
        resp = self._login('operator', 'correct horse')

        self.assertEqual(200, resp.status_code)
        self.assertIn('access_token', resp.get_json())
        self.keystone_v3.Password.assert_not_called()

    def test_is_an_administrator(self):
        self._login('operator', 'correct horse')
        claims = self.create_token.call_args.kwargs['additional_claims']
        self.assertIs(True, claims['kerbside_admin'])
        self.assertEqual('operator', self.create_token.call_args.kwargs['identity'])

    def test_a_wrong_password_is_refused_without_asking_keystone(self):
        # A Keystone user of the same name must not be a second way in to
        # the local account's name.
        resp = self._login('operator', 'correct horsf')

        self.assertEqual(401, resp.status_code)
        self.create_token.assert_not_called()
        self.keystone_v3.Password.assert_not_called()

    def test_another_user_still_logs_in_through_keystone(self):
        resp = self._login('alice', 'pw')

        self.assertEqual(200, resp.status_code)
        self.assertEqual('default', self._user_auth_kwargs()['user_domain_id'])
        claims = self.create_token.call_args.kwargs['additional_claims']
        self.assertIs(False, claims['kerbside_admin'])

    def test_another_user_is_refused_where_there_is_no_keystone(self):
        self._no_keystone()
        resp = self._login('alice', 'pw')

        self.assertEqual(401, resp.status_code)
        self.keystone_v3.Password.assert_not_called()

    def test_the_hash_is_checked_for_every_username(self):
        # Otherwise a refusal for the local account's name takes an scrypt
        # longer than one for any other, which says the account exists.
        with mock.patch.object(api.localauth, 'verify_password',
                               wraps=localauth.verify_password) as verify:
            self._login('alice', 'pw')
        verify.assert_called_once()

    def test_a_non_string_credential_is_a_bad_request(self):
        for body in [{'username': 1, 'password': 'x'},
                     {'username': 'admin', 'password': ['x']}]:
            resp = self.client.post('/auth', json=body)
            self.assertEqual(400, resp.status_code, body)

    def test_a_cookie_login_works(self):
        self._no_keystone()
        resp = self.client.post(
            '/auth', json={'username': 'operator', 'password': 'correct horse',
                           'as_cookie': True})
        self.assertEqual(200, resp.status_code)
        self.assertEqual(2, len(resp.headers.getlist('Set-Cookie')))


class NoLocalAdminTestCase(KeystoneLoginFixture):
    def test_nothing_is_verified_without_a_local_account(self):
        self.assertEqual('', api.config.LOCAL_ADMIN_USERNAME)
        with mock.patch.object(api.localauth, 'verify_password') as verify:
            self.assertEqual(200, self._login().status_code)
        verify.assert_not_called()


class NextAfterLoginTestCase(testtools.TestCase):
    """Logging in returns the operator to the page they asked for (#786).

    ?next= must never be an open redirect, so most of this is the shapes
    it refuses.
    """

    HOSTILE = [
        # urlsplit() finds no host in ///evil.example, but a browser does.
        'https://evil.example/', 'http:/evil.example', '//evil.example', '///evil.example',
        '/\\evil.example', '\\\\evil.example', '/\t/evil.example',
        '/\n/evil.example', '/ /evil.example', 'javascript:alert(1)',
        'evil.example', '', None]

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

    def test_paths_on_this_site_are_kept(self):
        for value in ['/console', '/console/sf1/u-1234/audit',
                      '/session?x=1&y=2', '/source#top']:
            self.assertEqual(value, api.safe_next(value))

    def test_anything_else_is_refused(self):
        for value in self.HOSTILE:
            self.assertIsNone(api.safe_next(value), repr(value))

    def test_a_page_redirect_keeps_its_query_string(self):
        resp = self.client.get('/console?filter=abc&x=1',
                               headers={'Accept': 'text/html'})
        self.assertEqual(302, resp.status_code)
        location = urllib.parse.urlsplit(resp.headers['Location'])
        self.assertEqual({'next': ['/console?filter=abc&x=1']},
                         urllib.parse.parse_qs(location.query))

    def test_a_trailing_question_mark_in_a_query_value_is_kept(self):
        resp = self.client.get('/console?filter=a?',
                               headers={'Accept': 'text/html'})
        location = urllib.parse.urlsplit(resp.headers['Location'])
        self.assertEqual({'next': ['/console?filter=a?']},
                         urllib.parse.parse_qs(location.query))

    def test_a_post_is_not_returned_to(self):
        resp = self.client.post('/console/sf1/u-1234/terminate',
                                headers={'Accept': 'text/html'})
        self.assertEqual(302, resp.status_code)
        self.assertNotIn('next=', resp.headers['Location'])

    def test_the_login_page_carries_next(self):
        resp = self.client.get('/?next=/console/sf1/u-1234/audit',
                               headers={'Accept': 'text/html'})
        self.assertIn('/console/sf1/u-1234/audit', resp.get_data(as_text=True))

    def test_the_login_page_drops_a_hostile_next(self):
        for value in self.HOSTILE[:-1]:
            resp = self.client.get('/', query_string={'next': value},
                                   headers={'Accept': 'text/html'})
            body = resp.get_data(as_text=True)
            self.assertNotIn('evil.example', body, repr(value))
            self.assertNotIn('javascript:', body, repr(value))

    def _logged_in(self):
        with api.app.app_context():
            token = api.create_access_token(identity='alice')
        self.client.set_cookie('access_token_cookie', token)

    def test_a_logged_in_visit_goes_to_next(self):
        self._logged_in()
        resp = self.client.get('/?next=/session', headers={'Accept': 'text/html'})
        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].endswith('/session'))

    def test_a_logged_in_visit_ignores_a_hostile_next(self):
        self._logged_in()
        resp = self.client.get('/', query_string={'next': '//evil.example'},
                               headers={'Accept': 'text/html'})
        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].endswith('/source'))


class ProxyVvCsrfTestCase(testtools.TestCase):
    """The proxied .vv mints a console token, so a cookie alone is not
    enough to fetch it (issue #319).

    A GET answers only a Bearer token; a cookie session must POST with
    the CSRF header. A real token goes through the real verifier, as in
    CsrfEnforcementTestCase, with the db layer mocked.
    """

    ROUTE = '/console/proxy/src/u/console.vv'

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True

        for target, value in [
                ('kerbside.api.db.get_source', {'name': 'src', 'type': 'static'}),
                ('kerbside.api.db.get_console', {'name': 'a console'}),
                ('kerbside.api._vv_ca_cert', None)]:
            patch = mock.patch(target, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)
        self.create_token = mock.MagicMock(return_value={
            'token': 'a-proxy-token', 'session_id': 'sess', 'expires': 1730500000})
        patch = mock.patch('kerbside.consoletoken.create_token', self.create_token)
        patch.start()
        self.addCleanup(patch.stop)

        with api.app.app_context():
            self.token = api.create_access_token(identity='alice')
            self.csrf = flask_jwt_extended.get_csrf_token(self.token)

    def _request(self, method, cookie=False, bearer=False, csrf=None,
                 accept='application/json'):
        headers = {'Accept': accept}
        if bearer:
            headers['Authorization'] = 'Bearer %s' % self.token
        if csrf is not None:
            headers['X-CSRF-TOKEN'] = csrf
        client = api.app.test_client()
        if cookie:
            client.set_cookie('access_token_cookie', self.token)
        return client.open(self.ROUTE, method=method, headers=headers)

    def test_a_bearer_get_mints(self):
        # Every CI lane, the demo and the e2e drivers fetch it this way.
        resp = self._request('GET', bearer=True)
        self.assertEqual(200, resp.status_code)
        self.assertIn('password=a-proxy-token', resp.get_data(as_text=True))

    def test_a_cookie_get_does_not_mint(self):
        # What a cross-site link or window.open carries under SameSite=Lax.
        for accept in ('application/json', 'text/html'):
            resp = self._request('GET', cookie=True, accept=accept)
            self.assertEqual(401, resp.status_code, accept)
        self.create_token.assert_not_called()

    def test_a_cookie_get_does_not_log_the_operator_out(self):
        # Sending it to the login page would clear the cookie, which would
        # let another site log an operator out.
        resp = self._request('GET', cookie=True, accept='text/html')
        self.assertEqual([], resp.headers.getlist('Set-Cookie'))
        self.assertNotIn('Location', resp.headers)

    def test_a_cookie_post_without_csrf_does_not_mint(self):
        resp = self._request('POST', cookie=True)
        self.assertEqual(401, resp.status_code)
        self.assertIn('CSRF', resp.get_data(as_text=True))
        self.create_token.assert_not_called()

    def test_a_cookie_post_with_csrf_mints(self):
        # What the consoles page's Proxy button sends.
        resp = self._request('POST', cookie=True, csrf=self.csrf)
        self.assertEqual(200, resp.status_code)
        self.assertIn('password=a-proxy-token', resp.get_data(as_text=True))
        self.create_token.assert_called_once_with('src', 'u')

    def test_a_bearer_post_mints(self):
        self.assertEqual(200, self._request('POST', bearer=True).status_code)


class DirectVvCsrfTestCase(testtools.TestCase):
    """The direct .vv rotates a minting source's SPICE password, so a
    cookie alone is not enough to fetch it (issue #865).

    Same split as ProxyVvCsrfTestCase: a GET answers only a Bearer token,
    a cookie session must POST with the CSRF header. The session is an
    administrator's, because that is the only session the route answers
    at all (issue #134), and the source mints tickets so that the mint is
    reached and can be asserted not to have happened.
    """

    ROUTE = '/console/direct/src/u/console.vv'

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True

        console = {
            'source': 'src', 'uuid': 'u', 'name': 'a console',
            'hypervisor': 'hv', 'hypervisor_ip': '192.0.2.1',
            'insecure_port': 5900, 'secure_port': 5901,
            'host_subject': 'CN=hv', 'ticket': 'a-ticket',
        }
        for target, value in [
                ('kerbside.api.db.get_source',
                 {'name': 'src', 'type': 'ovirt'}),
                ('kerbside.api.db.get_console', console),
                ('kerbside.api.db.add_audit_event', None),
                ('kerbside.api._vv_ca_cert', None)]:
            patch = mock.patch(target, return_value=value)
            patch.start()
            self.addCleanup(patch.stop)

        # oVirt is the ticket-minting type, and minting is what this route
        # does that a cross-site navigation must not be able to trigger.
        driver = mock.MagicMock()
        driver.DIRECT_CONSOLES = True
        driver.MINTS_TICKETS = True
        patch = mock.patch('kerbside.api.driver_class', return_value=driver)
        patch.start()
        self.addCleanup(patch.stop)

        self.mint = mock.MagicMock(
            return_value=mock.MagicMock(ticket='a-fresh-ticket'))
        patch = mock.patch('kerbside.api.minting.mint_with_deadline', self.mint)
        patch.start()
        self.addCleanup(patch.stop)

        with api.app.app_context():
            self.token = api.create_access_token(
                identity='alice',
                additional_claims={'kerbside_admin': True})
            self.csrf = flask_jwt_extended.get_csrf_token(self.token)

    def _request(self, method, cookie=False, bearer=False, csrf=None,
                 accept='application/json'):
        headers = {'Accept': accept}
        if bearer:
            headers['Authorization'] = 'Bearer %s' % self.token
        if csrf is not None:
            headers['X-CSRF-TOKEN'] = csrf
        client = api.app.test_client()
        if cookie:
            client.set_cookie('access_token_cookie', self.token)
        return client.open(self.ROUTE, method=method, headers=headers)

    def test_a_bearer_get_mints(self):
        # How tools/proxmox-e2e/drive-console.py and any API client fetch it.
        resp = self._request('GET', bearer=True)
        self.assertEqual(200, resp.status_code)
        self.assertIn('password=a-fresh-ticket', resp.get_data(as_text=True))

    def test_a_cookie_get_does_not_mint(self):
        # What a cross-site link or window.open carries under SameSite=Lax.
        # Minting would replace the console's SPICE password and drop every
        # live session on it.
        for accept in ('application/json', 'text/html'):
            resp = self._request('GET', cookie=True, accept=accept)
            self.assertEqual(401, resp.status_code, accept)
        self.mint.assert_not_called()

    def test_a_cookie_get_does_not_log_the_operator_out(self):
        # Sending it to the login page would clear the cookie, which would
        # let another site log an operator out.
        resp = self._request('GET', cookie=True, accept='text/html')
        self.assertEqual([], resp.headers.getlist('Set-Cookie'))
        self.assertNotIn('Location', resp.headers)

    def test_a_cookie_post_without_csrf_does_not_mint(self):
        resp = self._request('POST', cookie=True)
        self.assertEqual(401, resp.status_code)
        self.assertIn('CSRF', resp.get_data(as_text=True))
        self.mint.assert_not_called()

    def test_a_cookie_post_with_csrf_mints(self):
        # What the consoles page's Direct button sends.
        resp = self._request('POST', cookie=True, csrf=self.csrf)
        self.assertEqual(200, resp.status_code)
        self.assertIn('password=a-fresh-ticket', resp.get_data(as_text=True))
        self.assertEqual(1, self.mint.call_count)

    def test_a_bearer_post_mints(self):
        self.assertEqual(200, self._request('POST', bearer=True).status_code)

    def test_a_non_admin_cookie_post_is_refused(self):
        # The administrator gate still applies on the new method, so the
        # POST cannot become a way around issue #134.
        with api.app.app_context():
            token = api.create_access_token(
                identity='bob', additional_claims={'kerbside_admin': False})
            csrf = flask_jwt_extended.get_csrf_token(token)
        client = api.app.test_client()
        client.set_cookie('access_token_cookie', token)
        resp = client.open(
            self.ROUTE, method='POST',
            headers={'Accept': 'application/json', 'X-CSRF-TOKEN': csrf})
        self.assertEqual(403, resp.status_code)
        self.mint.assert_not_called()
