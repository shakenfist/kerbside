import copy
import datetime
import flask
import os
import re
import urllib.parse
from unittest import mock
import testtools

from kerbside import api


NOW = datetime.datetime(2024, 1, 1, 12, 0, 0)

CONSOLE = {
    'name': 'testvm', 'source': 'sf1', 'uuid': 'u-1234',
    'hypervisor': 'hv1', 'hypervisor_ip': '192.0.2.1',
    'insecure_port': 5900, 'secure_port': 5901,
    'token_count': 2, 'sessions': ['sess-1'],
    'audit': [{'timestamp': NOW, 'session_id': 'sess-1',
               'channel': 'main',
               'message': 'audit-marker-event'}],
    'ticket': 'sekrit-hypervisor-ticket',
}
SESSIONS = {'sess-1': {
    'name': 'testvm', 'source': 'sf1',
    'channels': [{'node': 'node1', 'pid': 123,
                  'created': NOW,
                  'client_ip': '198.51.100.7',
                  'client_port': 40000,
                  'connection_id': 77,
                  'channel_type': 'main'}],
}}
SOURCE = {
    'name': 'sf1', 'type': 'shakenfist',
    'last_seen': NOW, 'seen_by': 'node1',
    'errored': False, 'ca_cert': 'CA-CERT-MARKER',
    'password': 'sekrit-source-password',
}
AUDIT_EVENT = {
    'timestamp': NOW, 'session_id': 'sess-1',
    'channel': 'main', 'node': 'node1', 'pid': 123,
    'message': 'audit-marker-event',
}


class LoginPageTestCase(testtools.TestCase):
    """Smoke test for the unauthenticated login page.

    These assertions must only ever look for fixture data markers (words,
    ids, sentinel strings), never for markup (tags, CSS classes, element
    ids). The sfui conversion did rewrite every template, and a test tied
    to markup would have broken on every rewrite, defeating the point of
    having a safety net that spanned the conversion. The rule stands for
    the rewrites that come after it.
    """

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

    def test_unauthenticated_root_renders_login(self):
        # Root.get() calls verify_jwt_in_request itself and only falls back
        # to login.html when that raises NoAuthorizationError, which an
        # unauthenticated request triggers naturally -- no JWT patch needed.
        resp = self.client.get('/', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        self.assertIn('text/html', resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn('Username', body)
        self.assertIn('Password', body)

    def test_login_page_offers_no_navigation(self):
        # Root.get() passes navitems=[] for the login branch, so
        # base.html's {% if navitems %} guard renders neither the nav
        # strip nor the logout control. '/console' and '/session' would only
        # appear as navitem hrefs, so their absence is the signal that no
        # navigation was offered to an unauthenticated user.
        #
        # '/source' is deliberately NOT asserted here: it is legitimately
        # present regardless, as where a sign-in goes when no ?next= says
        # otherwise.
        resp = self.client.get('/', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertNotIn('/console', body)
        self.assertNotIn('/session', body)

    def test_login_page_does_not_poll(self):
        # base.html renders refresh=False for the login branch, so
        # neither the old meta refresh nor the morphdom poll's status span
        # appears. These are behavioural absences tied to whether the page
        # polls, not to markup cosmetics, so they survive a future rewrite
        # of the login template the same way the fixture-marker assertions
        # above do.
        resp = self.client.get('/', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertNotIn('http-equiv="refresh"', body)
        self.assertNotIn('kb-refresh-status', body)


class ExpiredSessionTestCase(testtools.TestCase):
    """A session which is gone sends a browser to the login page.

    Three ways a session can be unusable -- expired, missing, and a
    cookie which is not a token at all -- must all put an operator who
    asked for a page on the login page, and must all still answer an API
    client with the JSON refusal it has always had (issue #762).

    `shakenfist_utilities`' generic_wrapper, which wraps every resource
    method, already redirected the expired and malformed cases for an
    HTML request, so those two are pinned here rather than fixed. The
    missing case it answers with JSON whatever was asked for, which is
    what an operator meets by navigating to a page after their session
    went: that is the one that moves.

    These go through the real verifier, since the point is which refusal
    the library raises and what kerbside does with it. No db mock is
    needed for the HTML cases: the redirect happens before any view
    runs, which is also why the audit page costs nothing to include.
    """

    PAGES = ('/console', '/session', '/source',
             '/console/sf1/u-1234/audit')

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        with api.app.app_context():
            self.expired = api.create_access_token(
                identity='alice',
                expires_delta=datetime.timedelta(seconds=-10))

    def _client(self, cookie=None):
        client = api.app.test_client()
        if cookie is not None:
            client.set_cookie('access_token_cookie', cookie)
        return client

    def _assert_sent_to_login(self, resp, page, cleared=True):
        self.assertEqual(302, resp.status_code, page)
        # The login page is told where the operator was going (#786).
        location = urllib.parse.urlsplit(resp.headers['Location'])
        self.assertEqual('/', location.path, resp.headers)
        self.assertEqual({'next': [page]}, urllib.parse.parse_qs(location.query))
        cookies = ';'.join(
            resp.headers.getlist('Set-Cookie')).replace('"', '')
        if cleared:
            # The refused session is cleared on the way out, so the next
            # navigation is not refused for the same reason.
            self.assertIn('access_token_cookie=;', cookies)
        else:
            # Nothing was presented, so there is nothing to clear, and
            # clearing anyway would let a cross site navigation -- which
            # SameSite=Lax strips the cookie from, so it arrives here --
            # log an operator out of a session it never saw.
            self.assertEqual([], resp.headers.getlist('Set-Cookie'), page)

    def test_expired_session_redirects_a_page_to_the_login_page(self):
        for page in self.PAGES:
            resp = self._client(self.expired).get(
                page, headers={'Accept': 'text/html'})

            self._assert_sent_to_login(resp, page)

    def test_missing_session_redirects_a_page_to_the_login_page(self):
        for page in self.PAGES:
            resp = self._client().get(page, headers={'Accept': 'text/html'})

            self._assert_sent_to_login(resp, page, cleared=False)

    def test_unusable_session_redirects_a_page_to_the_login_page(self):
        # Not expired but not a token either, which the library reports
        # as invalid rather than missing, and answers with a 422 by
        # default -- an even worse page to land on than the 401.
        for page in self.PAGES:
            resp = self._client('not-a-jwt').get(
                page, headers={'Accept': 'text/html'})

            self._assert_sent_to_login(resp, page)

    def test_a_dead_session_on_root_renders_the_login_page(self):
        # The destination of that redirect. "/" asks about a session
        # rather than requiring one, and recognised only the missing
        # case: an expired or malformed cookie fell through to the
        # generic wrapper, which redirected back to "/" again, so the
        # login page took a second round trip and arrived only because
        # that redirect had cleared the cookie first.
        for cookie in (self.expired, None, 'not-a-jwt'):
            resp = self._client(cookie).get(
                '/', headers={'Accept': 'text/html'})

            self.assertEqual(200, resp.status_code, repr(cookie))
            self.assertIn('text/html', resp.content_type)
            self.assertIn('Login', resp.get_data(as_text=True))
            cookies = ';'.join(
                resp.headers.getlist('Set-Cookie')).replace('"', '')
            if cookie is None:
                # Nothing presented, nothing to clear: this is the
                # ordinary first visit to the login page.
                self.assertEqual(
                    [], resp.headers.getlist('Set-Cookie'), repr(cookie))
            else:
                # The dead cookies are cleared with it, or every later
                # navigation starts with the same refusal.
                self.assertIn('access_token_cookie=;', cookies)

    def test_an_api_client_still_gets_a_json_refusal(self):
        # The other half of the fix, and the reason it is conditional on
        # what was asked for: an API client must still be refused in
        # JSON, with the 401 the consumers and the CI lanes are written
        # against, for all three cases.
        for cookie in (self.expired, None, 'not-a-jwt'):
            resp = self._client(cookie).get(
                '/console', headers={'Accept': 'application/json'})

            self.assertEqual(401, resp.status_code, repr(cookie))
            self.assertIn('application/json', resp.content_type)


class HtmlPagesTestCase(testtools.TestCase):
    """Smoke tests for the authenticated HTML pages and the HTML-mode
    terminate redirects.

    These assertions must only ever look for fixture data markers (words,
    ids, sentinel strings), never for markup (tags, CSS classes, element
    ids). The sfui conversion did rewrite every template, and a test tied
    to markup would have broken on every rewrite, defeating the point of
    having a safety net that spanned the conversion. The rule stands for
    the rewrites that come after it.

    Two of these tests (consoles, sources) also double as leak guards.
    db.get_consoles() and db.get_sources() now return only their
    *_PUBLIC_FIELDS, so neither 'ticket' nor 'password' reaches a template
    any more; these fixtures deliberately over-supply both, which proves
    the templates render neither even when they are handed one. That is
    the property worth pinning, because it is what stops a future change
    to the db layer -- or a view which fetches with include_secrets -- from
    quietly putting a credential on a page.
    """

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()
        jwt_patch = mock.patch(
            'kerbside.api.verify_jwt_in_request', return_value=(None, {}))
        jwt_patch.start()
        self.addCleanup(jwt_patch.stop)
        # The consoles page asks which sources refuse direct consoles.
        # Tests of the sources page patch this again for themselves.
        sources_patch = mock.patch(
            'kerbside.api.db.get_sources',
            return_value=[copy.deepcopy(SOURCE)])
        sources_patch.start()
        self.addCleanup(sources_patch.stop)

    def test_authenticated_root_redirects_to_source(self):
        resp = self.client.get('/', headers={'Accept': 'text/html'})

        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].endswith('/source'))

    @mock.patch('kerbside.api.db.get_consoles')
    def test_consoles_page_renders_and_hides_ticket(self, mock_get_consoles):
        mock_get_consoles.return_value = [copy.deepcopy(CONSOLE)]

        resp = self.client.get('/console', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        self.assertIn('text/html', resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn('testvm', body)
        self.assertNotIn('sekrit-hypervisor-ticket', body)

    @mock.patch('kerbside.api.db.get_consoles')
    def test_polling_page_carries_poll_not_meta_refresh(
            self, mock_get_consoles):
        # A behavioural absence/presence pair, not a markup check: this
        # proves the consoles page (rendered with refresh=True) polls via
        # the morphdom include rather than the old meta refresh, which
        # survives a future rewrite of the consoles template the same way
        # the fixture-marker assertions elsewhere in this file do.
        mock_get_consoles.return_value = [copy.deepcopy(CONSOLE)]

        resp = self.client.get('/console', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertNotIn('http-equiv="refresh"', body)
        self.assertIn('kb-refresh-status', body)

    @mock.patch('kerbside.api.db.get_consoles')
    def test_consoles_page_renders_without_sessions(
            self, mock_get_consoles):
        # The no-sessions branch renders a dim zero badge and no
        # terminate disclosure instead of the dropdown the sessions case
        # exercises above -- a distinct fixture proves that branch
        # renders too, not just that it exists in the template.
        quiet_console = copy.deepcopy(CONSOLE)
        quiet_console.update({
            'name': 'quietvm', 'sessions': [], 'token_count': 0, 'audit': [],
        })
        mock_get_consoles.return_value = [quiet_console]

        resp = self.client.get('/console', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        self.assertIn('text/html', resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn('quietvm', body)
        self.assertNotIn('sekrit-hypervisor-ticket', body)

    @mock.patch('kerbside.api.db.get_consoles')
    def test_consoles_page_counts_one_token_in_the_singular(
            self, mock_get_consoles):
        # The count appears twice on the page -- in the disclosure's
        # accessible label and in the sentence inside it -- and both read
        # "1 active authentication tokens" before #763. Asserting the
        # absence of the plural phrase covers both without naming either
        # piece of markup.
        one_token = copy.deepcopy(CONSOLE)
        one_token['token_count'] = 1
        mock_get_consoles.return_value = [one_token]

        resp = self.client.get('/console', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('There is', body)
        self.assertIn('1 active authentication token', body)
        self.assertNotIn('active authentication tokens', body)

    @mock.patch('kerbside.api.db.get_consoles')
    def test_consoles_page_counts_two_tokens_in_the_plural(
            self, mock_get_consoles):
        # The pair to the test above: the singular fix must not make
        # every count singular. CONSOLE carries token_count 2.
        mock_get_consoles.return_value = [copy.deepcopy(CONSOLE)]

        resp = self.client.get('/console', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('There are', body)
        self.assertIn('2 active authentication tokens', body)
        self.assertNotIn('There is', body)

    @mock.patch('kerbside.api.db.get_sessions')
    def test_sessions_page_renders(self, mock_get_sessions):
        mock_get_sessions.return_value = copy.deepcopy(SESSIONS)

        resp = self.client.get('/session', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        self.assertIn('text/html', resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn('sess-1', body)
        self.assertIn('testvm', body)

    @mock.patch('kerbside.api.db.get_sessions')
    def test_sessions_page_renders_empty(self, mock_get_sessions):
        mock_get_sessions.return_value = {}

        resp = self.client.get('/session', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        self.assertIn('text/html', resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn('There are no active sessions', body)

    @mock.patch('kerbside.api.db.get_sources')
    def test_sources_page_renders_and_hides_password(self, mock_get_sources):
        mock_get_sources.return_value = [copy.deepcopy(SOURCE)]

        resp = self.client.get('/source', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        self.assertIn('text/html', resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn('sf1', body)
        self.assertIn('CA-CERT-MARKER', body)
        self.assertNotIn('sekrit-source-password', body)

    @mock.patch('kerbside.api.db.get_sources')
    def test_sources_page_renders_without_ca_cert(self, mock_get_sources):
        source = copy.deepcopy(SOURCE)
        source.update({'name': 'no-ca-source', 'ca_cert': None})
        mock_get_sources.return_value = [source]

        resp = self.client.get('/source', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        self.assertIn('text/html', resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn('no-ca-source', body)
        self.assertNotIn('sekrit-source-password', body)

    @mock.patch('kerbside.api.db.get_audit_events')
    @mock.patch('kerbside.api.db.count_audit_events')
    @mock.patch('kerbside.api.db.get_console')
    def test_audit_page_renders(
            self, mock_get_console, mock_count_events, mock_get_events):
        mock_get_console.return_value = copy.deepcopy(CONSOLE)
        # count_audit_events feeds total_events, which the current template
        # never renders; the value is set here for realism but deliberately
        # not asserted on.
        mock_count_events.return_value = 42
        mock_get_events.return_value = [copy.deepcopy(AUDIT_EVENT)]

        resp = self.client.get(
            '/console/sf1/u-1234/audit', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        self.assertIn('text/html', resp.content_type)
        body = resp.get_data(as_text=True)
        self.assertIn('audit-marker-event', body)
        self.assertIn('testvm', body)

    @mock.patch('kerbside.api.db.get_audit_events')
    @mock.patch('kerbside.api.db.count_audit_events')
    @mock.patch('kerbside.api.db.get_console')
    def test_audit_page_hides_ticket_and_shows_total(
            self, mock_get_console, mock_count_events, mock_get_events):
        mock_get_console.return_value = copy.deepcopy(CONSOLE)
        mock_count_events.return_value = 4242
        mock_get_events.return_value = [copy.deepcopy(AUDIT_EVENT)]

        resp = self.client.get(
            '/console/sf1/u-1234/audit', headers={'Accept': 'text/html'})

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('audit-marker-event', body)
        self.assertIn('4242', body)
        self.assertNotIn('sekrit-hypervisor-ticket', body)

    @mock.patch('kerbside.api.db.request_session_termination')
    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.db.remove_session')
    @mock.patch('kerbside.api.db.get_tokens_by_console')
    def test_consoles_terminate_redirects_to_console(
            self, mock_get_tokens, mock_remove, mock_audit, mock_request):
        mock_get_tokens.return_value = [{
            'token': 'tok', 'session_id': 'sess-1', 'source': 'src',
            'uuid': 'u'}]

        resp = self.client.post(
            '/console/src/u/terminate', headers={'Accept': 'text/html'})

        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].endswith('/console'))

    @mock.patch('kerbside.api.db.request_session_termination')
    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.db.remove_session')
    @mock.patch('kerbside.api.db.get_token_by_session_id')
    def test_session_terminate_redirects_to_session(
            self, mock_get_token, mock_remove, mock_audit, mock_request):
        mock_get_token.return_value = {
            'token': 'tok', 'session_id': 'sess-2', 'source': 'src',
            'uuid': 'u'}

        resp = self.client.post(
            '/session/sess-2/terminate', headers={'Accept': 'text/html'})

        self.assertEqual(302, resp.status_code)
        self.assertTrue(resp.headers['Location'].endswith('/session'))


class StaticAssetReferenceTestCase(testtools.TestCase):
    """Every /static/ reference a rendered page makes resolves to a file.

    This class is deliberately exempt from the markup rule the two
    classes above state, and the exemption is a narrow one. Those
    assertions avoid markup because a test naming particular tags or
    classes breaks on every template rewrite. This test names no markup:
    it asserts a referential invariant between whatever markup exists
    and the filesystem, so a rewrite that changes which assets a page
    loads passes it unchanged, while one that points a page at an asset
    that is not there fails it.

    It exists because deleting the Bootstrap era static assets had no
    such safety net: nothing but a human loading the page would have
    noticed a template left referencing a file that had been removed.
    """

    # Deliberately not an HTML parser. The invariant is about the
    # reference strings the template emits, and a regex over the body
    # cannot be fooled into resolving a path the browser would not see.
    STATIC_REF_RE = re.compile(r'(?:src|href)="(/static/[^"]*)"')

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()
        # The consoles page asks which sources refuse direct consoles.
        # Tests of the sources page patch this again for themselves.
        sources_patch = mock.patch(
            'kerbside.api.db.get_sources',
            return_value=[copy.deepcopy(SOURCE)])
        sources_patch.start()
        self.addCleanup(sources_patch.stop)

    def _authenticate(self):
        jwt_patch = mock.patch(
            'kerbside.api.verify_jwt_in_request', return_value=(None, {}))
        jwt_patch.start()
        self.addCleanup(jwt_patch.stop)

    def _assert_static_references_resolve(self, resp):
        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        refs = set(self.STATIC_REF_RE.findall(body))

        # A page that referenced no assets at all would otherwise pass
        # vacuously, which is the failure this test is here to catch.
        self.assertNotEqual(set(), refs)

        # app.static_folder is built from kerbside/api.py's __file__, so
        # this resolves the same way whatever the test's cwd is.
        for ref in refs:
            path = ref[len('/static/'):].split('?')[0].split('#')[0]
            candidate = os.path.join(api.app.static_folder, path)
            self.assertTrue(
                os.path.isfile(candidate),
                '%s does not resolve to a file (looked for %s)'
                % (ref, candidate))

    def test_login_page_assets_resolve(self):
        self._assert_static_references_resolve(
            self.client.get('/', headers={'Accept': 'text/html'}))

    @mock.patch('kerbside.api.db.get_consoles')
    def test_consoles_page_assets_resolve(self, mock_get_consoles):
        self._authenticate()
        mock_get_consoles.return_value = [copy.deepcopy(CONSOLE)]

        self._assert_static_references_resolve(
            self.client.get('/console', headers={'Accept': 'text/html'}))

    @mock.patch('kerbside.api.db.get_sessions')
    def test_sessions_page_assets_resolve(self, mock_get_sessions):
        self._authenticate()
        mock_get_sessions.return_value = copy.deepcopy(SESSIONS)

        self._assert_static_references_resolve(
            self.client.get('/session', headers={'Accept': 'text/html'}))

    @mock.patch('kerbside.api.db.get_sources')
    def test_sources_page_assets_resolve(self, mock_get_sources):
        self._authenticate()
        mock_get_sources.return_value = [copy.deepcopy(SOURCE)]

        self._assert_static_references_resolve(
            self.client.get('/source', headers={'Accept': 'text/html'}))

    @mock.patch('kerbside.api.db.get_audit_events')
    @mock.patch('kerbside.api.db.count_audit_events')
    @mock.patch('kerbside.api.db.get_console')
    def test_audit_page_assets_resolve(
            self, mock_get_console, mock_count_events, mock_get_events):
        self._authenticate()
        mock_get_console.return_value = copy.deepcopy(CONSOLE)
        mock_count_events.return_value = 42
        mock_get_events.return_value = [copy.deepcopy(AUDIT_EVENT)]

        self._assert_static_references_resolve(
            self.client.get('/console/sf1/u-1234/audit',
                            headers={'Accept': 'text/html'}))


class SecurityHeaderTestCase(testtools.TestCase):
    """Every response carries a CSP, and every inline block is nonced.

    The pages carried no security headers at all before #761. They
    render strings which come from the clouds -- console and source
    names, audit messages -- so Jinja's autoescaping was the only thing
    between a hostile name and markup injection, and nothing stopped an
    authenticated page being framed by another origin.

    This class is exempt from the markup rule the page tests follow, on
    the same terms as StaticAssetReferenceTestCase: it names no
    particular tag or class, and asserts a referential invariant between
    whatever markup exists and the policy in the header. A rewrite which
    moves or rewrites a script passes it unchanged; one which adds an
    inline script a browser would then refuse to run fails it, which is
    the whole reason a policy with nonces in it can be trusted in a tree
    with no browser in CI (#764).
    """

    # Deliberately not an HTML parser, for the reason
    # StaticAssetReferenceTestCase gives: the invariant is about the
    # bytes the browser is handed.
    # Comments first: a browser executes nothing inside one, so a
    # template which mentions a tag in a comment -- base.html explains
    # lit's style element fallback in one -- is not a page with an
    # un-nonced block on it.
    COMMENT_RE = re.compile(r'<!--.*?-->', re.DOTALL)
    INLINE_RE = re.compile(r'<(script|style)([^>]*)>', re.IGNORECASE)
    NONCE_RE = re.compile(r"'nonce-([A-Za-z0-9_-]+)'")
    # A nonce cannot rescue either of these: the policy has no
    # 'unsafe-inline' and no 'unsafe-hashes', so an inline handler or a
    # style attribute is refused outright, nonce or no nonce.
    HANDLER_RE = re.compile(r'\son[a-z]+\s*=', re.IGNORECASE)
    STYLE_ATTR_RE = re.compile(r'\sstyle\s*=', re.IGNORECASE)

    PAGES = ('/console', '/session', '/source',
             '/console/sf1/u-1234/audit')

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()
        sources_patch = mock.patch(
            'kerbside.api.db.get_sources',
            return_value=[copy.deepcopy(SOURCE)])
        sources_patch.start()
        self.addCleanup(sources_patch.stop)
        consoles_patch = mock.patch(
            'kerbside.api.db.get_consoles',
            return_value=[copy.deepcopy(CONSOLE)])
        consoles_patch.start()
        self.addCleanup(consoles_patch.stop)
        sessions_patch = mock.patch(
            'kerbside.api.db.get_sessions',
            return_value=copy.deepcopy(SESSIONS))
        sessions_patch.start()
        self.addCleanup(sessions_patch.stop)
        # The audit page is the fifth HTML route, and renders
        # refresh=True, so it carries base.html's and poll.html's
        # inline blocks like the rest.
        console_patch = mock.patch(
            'kerbside.api.db.get_console', return_value=copy.deepcopy(CONSOLE))
        console_patch.start()
        self.addCleanup(console_patch.stop)
        count_patch = mock.patch(
            'kerbside.api.db.count_audit_events', return_value=42)
        count_patch.start()
        self.addCleanup(count_patch.stop)
        events_patch = mock.patch(
            'kerbside.api.db.get_audit_events',
            return_value=[copy.deepcopy(AUDIT_EVENT)])
        events_patch.start()
        self.addCleanup(events_patch.stop)

    def _authenticate(self):
        # Not in setUp: the login page is the one page which must be
        # fetched without a session, and it carries inline blocks too.
        jwt_patch = mock.patch(
            'kerbside.api.verify_jwt_in_request', return_value=(None, {}))
        jwt_patch.start()
        self.addCleanup(jwt_patch.stop)

    def _nonce(self, resp):
        policy = resp.headers['Content-Security-Policy']
        nonces = set(self.NONCE_RE.findall(policy))
        # One value, used for both script-src and style-src.
        self.assertEqual(1, len(nonces), policy)
        return nonces.pop()

    def _assert_inline_blocks_are_nonced(self, page, resp):
        self.assertEqual(200, resp.status_code, page)

        nonce = self._nonce(resp)
        body = self.COMMENT_RE.sub('', resp.get_data(as_text=True))
        inline = [(tag, attrs) for tag, attrs
                  in self.INLINE_RE.findall(body)
                  if ' src=' not in attrs]

        # A page with no inline blocks would pass vacuously; every page
        # includes at least base.html's.
        self.assertNotEqual([], inline, page)
        for tag, attrs in inline:
            self.assertIn(
                'nonce="%s"' % nonce, attrs,
                'an inline <%s> on %s is not nonced, so a browser '
                'enforcing the policy would refuse to run it'
                % (tag, page))

        # Both of these the policy refuses outright. The templates carry
        # neither today; this is what keeps it that way, since the
        # nonce assertion above cannot see them.
        self.assertEqual(
            [], self.HANDLER_RE.findall(body),
            'an inline event handler on %s would be refused by the '
            'policy, and no nonce can permit one: delegate a listener '
            'from a nonced <script> instead' % page)
        self.assertEqual(
            [], self.STYLE_ATTR_RE.findall(body),
            'a style attribute on %s would be refused by the policy, '
            'and no nonce can permit one: put the rule in a nonced '
            '<style> block or in sfui' % page)

    def _assert_lit_has_the_nonce(self, page, resp):
        # A lit component styles itself through a constructed
        # stylesheet, which style-src does not police -- except on a
        # browser with no adoptedStyleSheets, where lit injects a
        # <style> element into the shadow root and nonces it from
        # window.litNonce. Without this the policy blocks that
        # fallback and sf-theme-toggle renders unstyled, on exactly
        # the engines a Chromium check cannot see.
        self.assertEqual(200, resp.status_code, page)
        self.assertIn(
            "window.litNonce = '%s';" % self._nonce(resp),
            resp.get_data(as_text=True), page)

    def test_the_lit_fallback_nonce_is_set_on_the_login_page(self):
        self._assert_lit_has_the_nonce(
            '/', self.client.get('/', headers={'Accept': 'text/html'}))

    def test_the_lit_fallback_nonce_is_set_on_every_page(self):
        self._authenticate()
        for page in self.PAGES:
            self._assert_lit_has_the_nonce(
                page, self.client.get(page, headers={'Accept': 'text/html'}))

    def test_the_login_page_blocks_are_nonced(self):
        self._assert_inline_blocks_are_nonced(
            '/', self.client.get('/', headers={'Accept': 'text/html'}))

    def test_every_authenticated_page_blocks_are_nonced(self):
        self._authenticate()
        for page in self.PAGES:
            self._assert_inline_blocks_are_nonced(
                page,
                self.client.get(page, headers={'Accept': 'text/html'}))

    def test_the_nonce_is_minted_even_without_a_request_hook(self):
        # The header and the markup read the same value through
        # csp_nonce(), and it has no empty default: a request which
        # reached the response before anything asked for a nonce --
        # which is what a before_request short-circuiting with a
        # response looks like -- would otherwise be served a policy
        # saying 'nonce-' and markup saying nonce="", refusing every
        # inline block on the page with nothing said anywhere.
        with api.app.test_request_context('/'):
            rendered = api.template_csp_nonce()['csp_nonce']
            self.assertNotEqual('', rendered)

        with api.app.test_request_context('/'):
            policy = api.add_security_headers(
                flask.Response('')).headers['Content-Security-Policy']
            self.assertNotIn("'nonce-'", policy)
            self.assertEqual(1, len(set(self.NONCE_RE.findall(policy))),
                             policy)

    def test_the_nonce_is_fresh_on_every_response(self):
        # A nonce reused across responses is no better than
        # 'unsafe-inline' for a page an attacker can see once.
        first = self._nonce(self.client.get(
            '/', headers={'Accept': 'text/html'}))
        second = self._nonce(self.client.get(
            '/', headers={'Accept': 'text/html'}))

        self.assertNotEqual(first, second)

    def test_the_policy_allows_only_first_party_subresources(self):
        self._authenticate()
        resp = self.client.get('/console', headers={'Accept': 'text/html'})
        policy = resp.headers['Content-Security-Policy']

        self.assertIn("default-src 'none'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertNotIn("'unsafe-inline'", policy)
        self.assertNotIn("'unsafe-eval'", policy)
        self.assertNotIn('*', policy)

    def test_the_other_security_headers_are_present(self):
        # Including on a JSON answer and on a static file, neither of
        # which renders a template: the headers are added to every
        # response rather than to the pages only.
        self._authenticate()
        for path, accept in (('/console', 'text/html'),
                             ('/console', 'application/json'),
                             ('/static/sfui/sf.css', '*/*')):
            resp = self.client.get(path, headers={'Accept': accept})

            self.assertEqual('DENY', resp.headers['X-Frame-Options'], path)
            self.assertEqual(
                'nosniff', resp.headers['X-Content-Type-Options'], path)
            self.assertEqual(
                'no-referrer', resp.headers['Referrer-Policy'], path)
            self.assertIn('Content-Security-Policy', resp.headers, path)
