import flask_jwt_extended
from flask_jwt_extended import exceptions as jwt_exceptions
import inspect
import json
import os
from sqlalchemy import create_engine
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import testtools

from kerbside import api
from kerbside import config as kerbside_config
from kerbside import db
from kerbside import sf_token
from kerbside.sources import base as source_base
from kerbside.sources import minting
from kerbside.sources import proxmox


try:
    import gi
    gi.require_version('GLib', '2.0')
    from gi.repository import GLib
except (ImportError, ValueError):
    GLib = None


# A console uuid as the Proxmox VE driver gives one.
PROXMOX_UUID = proxmox.console_uuid(100, '3f0c9a52-1b7e-4d8a-9c2f-5e6d7a8b9c0d')

# A console token's expiry, as consoletoken.create_token() returns it on the
# row it made. A fake token row needs one: the proxy .vv reports it as
# ticket-valid-until. Fixed rather than computed, so the rendered file a
# test compares against is stable.
TOKEN_EXPIRES = 1730500000


class GetNavItemsTestCase(testtools.TestCase):
    """Unit tests for api.get_nav_items(), a pure function with no Flask
    or database dependency, so it is exercised directly rather than
    through the test client the other classes here use.

    This is the guard for a defect the sfui conversion fixed:
    ConsolesAudit.get() used to pass 'Audit', a name that never appears
    in base_navitems, so nothing was ever marked active on the audit
    page. A name that is not in the list must leave every item
    inactive rather than silently matching nothing -- these tests would
    have caught that.
    """

    def test_named_section_is_the_only_one_active(self):
        for current in ('Sources', 'Consoles', 'Sessions'):
            navitems = api.get_nav_items(current)

            active = [item['name'] for item in navitems if item['active']]
            self.assertEqual([current], active)

    def test_unknown_name_leaves_every_item_inactive(self):
        navitems = api.get_nav_items('Audit')

        self.assertEqual(
            [], [item['name'] for item in navitems if item['active']])

    def test_none_leaves_every_item_inactive(self):
        navitems = api.get_nav_items(None)

        self.assertEqual(
            [], [item['name'] for item in navitems if item['active']])


class RequireConfiguredAuthSecretSeedTestCase(testtools.TestCase):
    """The API must refuse to start with a JWT signing key anyone can know.

    api.py calls this at import, so a refusal is what stops gunicorn
    booting a worker that would accept forged sessions (issue #131).
    """

    def test_refuses_the_sentinel(self):
        e = self.assertRaises(
            RuntimeError, api.require_configured_auth_secret_seed,
            kerbside_config.UNCONFIGURED)
        self.assertIn('AUTH_SECRET_SEED', str(e))

    def test_refuses_blank(self):
        for seed in ('', '   ', '\n'):
            self.assertRaises(
                RuntimeError, api.require_configured_auth_secret_seed, seed)

    def test_refuses_the_sentinel_with_whitespace(self):
        """configparser strips values but an environment variable does not."""
        for seed in (' ~~unconfigured~~', '~~unconfigured~~\n'):
            self.assertRaises(
                RuntimeError, api.require_configured_auth_secret_seed, seed)

    def test_accepts_a_real_seed(self):
        api.require_configured_auth_secret_seed(
            'e6b1c0dd9a2f4b3c8e7d5a1f0b9c2d3e')

    def test_the_sentinel_is_the_config_default(self):
        """The guard is only as good as the default it compares against."""
        self.assertEqual(
            kerbside_config.UNCONFIGURED,
            kerbside_config.Config.model_fields['AUTH_SECRET_SEED'].default)

    def _import_api(self, seed):
        """Import kerbside.api in a fresh interpreter with the given seed.

        A subprocess, because reloading api here would rebuild the
        module-global Flask app every other test in this worker uses.
        Every other KERBSIDE_ variable is dropped so the outcome depends
        on the seed alone; the environment still wins over any INI file
        on the machine running the tests.
        """
        env = {k: v for k, v in os.environ.items()
               if not k.startswith('KERBSIDE_')}
        env['KERBSIDE_AUTH_SECRET_SEED'] = seed
        return subprocess.run(
            [sys.executable, '-c', 'import kerbside.api'],
            env=env, capture_output=True, text=True, timeout=120)

    def test_importing_the_api_with_the_sentinel_fails(self):
        """The guard must run at import, not merely exist.

        Importing is what gunicorn does to boot a worker, so this is the
        property issue #131 needs: deleting or making conditional the
        module-level call in api.py has to fail here.
        """
        result = self._import_api(kerbside_config.UNCONFIGURED)
        self.assertNotEqual(0, result.returncode, result.stderr)
        self.assertIn(
            'Refusing to start: AUTH_SECRET_SEED is unset', result.stderr)

    def test_importing_the_api_with_a_real_seed_succeeds(self):
        """The control for the test above: the refusal is the seed's doing."""
        result = self._import_api('e6b1c0dd9a2f4b3c8e7d5a1f0b9c2d3e')
        self.assertEqual(0, result.returncode, result.stderr)


class TerminateApiTestCase(testtools.TestCase):
    """The terminate endpoints must ADD a session-termination intent alongside
    removing the token, so in-flight connections get dropped.

    Driven through the Flask test client with JWT verification stubbed and the
    db layer mocked, so no real database or auth is required.
    """

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()
        jwt_patch = mock.patch(
            'kerbside.api.verify_jwt_in_request', return_value=(None, {}))
        jwt_patch.start()
        self.addCleanup(jwt_patch.stop)

    @mock.patch('kerbside.db.request_session_termination')
    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.remove_session')
    @mock.patch('kerbside.db.get_tokens_by_console')
    def test_consoles_terminate_writes_intent(
            self, mock_get_tokens, mock_remove, mock_audit, mock_request):
        mock_get_tokens.return_value = [{
            'token': 'tok', 'session_id': 'sess-1', 'source': 'src',
            'uuid': 'u'}]

        resp = self.client.post(
            '/console/src/u/terminate',
            headers={'Accept': 'application/json'})

        self.assertEqual(200, resp.status_code)
        # The token is removed (blocks new connections)...
        mock_remove.assert_called_once_with('sess-1')
        # ...and an intent row is written for the terminated session (drops
        # in-flight connections).
        mock_request.assert_called_once_with('sess-1', reason=mock.ANY)

    @mock.patch('kerbside.db.request_session_termination')
    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.remove_session')
    @mock.patch('kerbside.db.get_token_by_session_id')
    def test_session_terminate_writes_intent(
            self, mock_get_token, mock_remove, mock_audit, mock_request):
        mock_get_token.return_value = {
            'token': 'tok', 'session_id': 'sess-2', 'source': 'src',
            'uuid': 'u'}

        resp = self.client.post(
            '/session/sess-2/terminate',
            headers={'Accept': 'application/json'})

        self.assertEqual(200, resp.status_code)
        mock_remove.assert_called_once_with('sess-2')
        mock_request.assert_called_once_with('sess-2', reason=mock.ANY)

    # These two are the falsifiable proof that the terminate verbs actually
    # moved. A GET carrying a cookie borne JWT is not covered by
    # flask-jwt-extended's CSRF check, which is the blind CSRF of issue #133,
    # so the routes must refuse GET outright rather than merely also accepting
    # POST. The db calls are mocked so that a regression fails as 200 != 405
    # rather than as a database error.
    @mock.patch('kerbside.db.request_session_termination')
    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.remove_session')
    @mock.patch('kerbside.db.get_tokens_by_console')
    def test_consoles_terminate_rejects_get(
            self, mock_get_tokens, mock_remove, mock_audit, mock_request):
        mock_get_tokens.return_value = [{
            'token': 'tok', 'session_id': 'sess-1', 'source': 'src',
            'uuid': 'u'}]

        resp = self.client.get(
            '/console/src/u/terminate',
            headers={'Accept': 'application/json'})

        self.assertEqual(405, resp.status_code)
        mock_request.assert_not_called()

    @mock.patch('kerbside.db.request_session_termination')
    @mock.patch('kerbside.db.add_audit_event')
    @mock.patch('kerbside.db.remove_session')
    @mock.patch('kerbside.db.get_token_by_session_id')
    def test_session_terminate_rejects_get(
            self, mock_get_token, mock_remove, mock_audit, mock_request):
        mock_get_token.return_value = {
            'token': 'tok', 'session_id': 'sess-2', 'source': 'src',
            'uuid': 'u'}

        resp = self.client.get(
            '/session/sess-2/terminate',
            headers={'Accept': 'application/json'})

        self.assertEqual(405, resp.status_code)
        mock_request.assert_not_called()


class CsrfEnforcementTestCase(testtools.TestCase):
    """The terminate POSTs must refuse a cookie session with no CSRF token.

    Protection against the blind CSRF of #133 rests on
    flask-jwt-extended's double-submit check: a browser authenticates
    with the JWT cookie, so a cross-site POST cannot also carry the
    matching X-CSRF-TOKEN header. Every other test in this file stubs
    verify_jwt_in_request out, so until now that behaviour was proven
    only by a throwaway probe against flask-jwt-extended 4.7.4 in August
    2026, and nothing would notice kerbside's own wiring changing -- the
    locations passed to verify_jwt_in_request, the cookie names, or the
    library's semantics moving under Renovate (#760).

    This class therefore mints a real token with create_access_token and
    goes through the real verifier. The matrix is the one recorded in
    docs/development.md under "Destructive actions". The db layer is
    still mocked, so a regression fails as a status code mismatch rather
    than as a database error.

    Every row runs for both content types. A browser is the only client
    the CSRF check applies to, so the Accept: text/html case is the one
    that matters most, and it is the one a catch of the library's
    exception base class quietly turned into a login redirect and a
    logout: refused either way, but indistinguishable from a session
    which had gone, and an operator carrying a stale csrf_access_token
    cookie logged out rather than told why.
    """

    ROUTES = (
        ('/console/src/u/terminate', 'kerbside.db.get_tokens_by_console',
         [{'token': 'tok', 'session_id': 'sess-1', 'source': 'src',
           'uuid': 'u'}]),
        ('/session/sess-2/terminate', 'kerbside.db.get_token_by_session_id',
         {'token': 'tok', 'session_id': 'sess-2', 'source': 'src',
          'uuid': 'u'}),
    )

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        for target in ('kerbside.db.request_session_termination',
                       'kerbside.db.add_audit_event',
                       'kerbside.db.remove_session'):
            patch = mock.patch(target)
            patch.start()
            self.addCleanup(patch.stop)

        with api.app.app_context():
            self.token = api.create_access_token(
                identity='alice', additional_claims={'kerbside_admin': True})
            self.csrf = flask_jwt_extended.get_csrf_token(self.token)

    def _post(self, route, cookie=False, csrf_header=None, bearer=False,
              accept='application/json'):
        headers = {'Accept': accept}
        if csrf_header is not None:
            headers['X-CSRF-TOKEN'] = csrf_header
        if bearer:
            headers['Authorization'] = 'Bearer %s' % self.token

        client = api.app.test_client()
        if cookie:
            client.set_cookie('access_token_cookie', self.token)
        return client.post(route, headers=headers)

    def test_cookie_post_without_csrf_header_is_refused(self):
        for accept in ('application/json', 'text/html'):
            for route, db_call, value in self.ROUTES:
                with mock.patch(db_call, return_value=value):
                    resp = self._post(route, cookie=True, accept=accept)
                where = '%s as %s' % (route, accept)
                self.assertEqual(401, resp.status_code, where)
                self.assertIn('CSRF', resp.get_data(as_text=True), where)

    def test_cookie_post_with_the_right_csrf_header_is_allowed(self):
        # The HTML answer to an accepted terminate is the redirect back
        # to the page the operator was on, not a 200 body: what is being
        # asserted here is that the check passed, which either status
        # says and a 401 does not.
        for accept, allowed in (('application/json', 200), ('text/html', 302)):
            for route, db_call, value in self.ROUTES:
                with mock.patch(db_call, return_value=value):
                    resp = self._post(route, cookie=True,
                                      csrf_header=self.csrf, accept=accept)
                self.assertEqual(allowed, resp.status_code,
                                 '%s as %s' % (route, accept))

    def test_cookie_post_with_a_wrong_csrf_header_is_refused(self):
        for accept in ('application/json', 'text/html'):
            for route, db_call, value in self.ROUTES:
                with mock.patch(db_call, return_value=value):
                    resp = self._post(
                        route, cookie=True, csrf_header='not-the-csrf-token',
                        accept=accept)
                where = '%s as %s' % (route, accept)
                self.assertEqual(401, resp.status_code, where)
                self.assertIn('CSRF', resp.get_data(as_text=True), where)

    def test_a_refused_csrf_does_not_clear_the_session(self):
        # The session authenticated; the request did not. Clearing the
        # cookies here would log out an operator whose csrf_access_token
        # cookie had gone stale, on a page which then offers them a
        # login form instead of saying what was wrong.
        for route, db_call, value in self.ROUTES:
            with mock.patch(db_call, return_value=value):
                resp = self._post(route, cookie=True, accept='text/html')
            self.assertEqual([], resp.headers.getlist('Set-Cookie'), route)

    def test_bearer_post_needs_no_csrf_header(self):
        # An API client sending the JWT in a header is not a browser
        # attached to a cookie, so the double-submit check does not apply
        # and must not be made to apply: the CI lanes and the client
        # library POST this way.
        for route, db_call, value in self.ROUTES:
            with mock.patch(db_call, return_value=value):
                resp = self._post(route, bearer=True)
            self.assertEqual(200, resp.status_code, route)


class NoSessionTaxonomyTestCase(testtools.TestCase):
    """Every JWT refusal is either a dead session or is not.

    api.NO_SESSION is what decides whether a refusal becomes a login
    page or the JSON 401 the API consumers and the CI lanes are written
    against, so the membership is behaviour, not housekeeping. It was
    the library's exception base class until a review pointed out that
    this swept up CSRFError with it.

    The second test is the one with a future: it fails when a
    flask-jwt-extended upgrade introduces an exception that neither list
    has considered, which is the only moment at which anybody will.
    """

    # Refusals which are about this request rather than about the
    # session, and so must reach generic_wrapper's 401 rather than the
    # login page. CSRFError is the live one; the rest need a blocklist,
    # a fresh-token requirement, a user loader, a claims verifier or a
    # query string token location, none of which kerbside configures.
    NOT_A_DEAD_SESSION = {
        'CSRFError',
        'FreshTokenRequired',
        'InvalidQueryParamError',
        'RevokedTokenError',
        'UserClaimsVerificationError',
        'UserLookupError',
    }

    def test_a_csrf_refusal_is_not_a_dead_session(self):
        self.assertFalse(
            issubclass(jwt_exceptions.CSRFError, api.NO_SESSION),
            'a CSRF refusal would become a login redirect and a logout')
        # The cases which are, including the one #762 was about.
        for exc in (jwt_exceptions.NoAuthorizationError,
                    jwt_exceptions.JWTDecodeError,
                    jwt_exceptions.InvalidHeaderError,
                    jwt_exceptions.WrongTokenError):
            self.assertTrue(issubclass(exc, api.NO_SESSION), exc.__name__)

    def test_every_library_exception_is_classified(self):
        library = {
            name for name, obj in vars(jwt_exceptions).items()
            if inspect.isclass(obj)
            and issubclass(obj, jwt_exceptions.JWTExtendedException)
            and obj is not jwt_exceptions.JWTExtendedException}
        dead = {cls.__name__ for cls in api.NO_SESSION}

        self.assertEqual(
            set(), library - (dead | self.NOT_A_DEAD_SESSION),
            'flask-jwt-extended has an exception kerbside has not decided '
            'about: either it means the session is unusable, and belongs in '
            'api.NO_SESSION, or it does not, and belongs in '
            'NOT_A_DEAD_SESSION here')
        self.assertEqual(
            set(), dead & self.NOT_A_DEAD_SESSION,
            'an exception is in both lists')


class SfTokenApiTestCase(testtools.TestCase):
    """Endpoint-level tests for /sf-console.vv (matrix cells 8-10: replay,
    unscraped console, and a genuine end-to-end valid exchange).

    sf_token.verify_sf_token's own adversarial matrix (valid/expired/wrong
    aud/forged signature/unknown kid) is covered in isolation by
    test_sf_token.py; here it is mocked to a fixed claims dict so these
    tests are only about the endpoint's replay/lookup/issuance logic, driven
    through the Flask test client as TerminateApiTestCase above does.
    """

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        # SfToken.get() reads config.CACERT_PATH when it is set, to embed in
        # the .vv; point it at a temp file so that read succeeds.
        cacert_file = tempfile.NamedTemporaryFile(
            mode='w', suffix='.pem', delete=False)
        cacert_file.write(
            '-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n')
        cacert_file.close()
        self.addCleanup(os.unlink, cacert_file.name)
        cacert_patch = mock.patch.object(
            api.config, 'CACERT_PATH', cacert_file.name)
        cacert_patch.start()
        self.addCleanup(cacert_patch.stop)

        self.claims = {
            'source': 'sf1', 'sub': 'console-uuid', 'jti': 'jti-1',
            'exp': int(time.time()) + 300,
        }
        verify_patch = mock.patch(
            'kerbside.api.sf_token.verify_sf_token', return_value=self.claims)
        self.mock_verify = verify_patch.start()
        self.addCleanup(verify_patch.stop)

    # --- 8. replay -----------------------------------------------------

    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.db.sf_token_jti_exists', return_value=True)
    def test_replayed_jti_rejected(self, mock_exists, mock_audit):
        resp = self.client.get('/sf-console.vv?token=some.jwt.value')

        self.assertEqual(401, resp.status_code)
        self.assertEqual(
            'token already used', resp.get_json()['error'])
        mock_exists.assert_called_once_with('jti-1')

    # --- 9. unscraped console --------------------------------------------

    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.db.get_console', return_value=None)
    @mock.patch('kerbside.api.db.add_sf_token_jti')
    @mock.patch('kerbside.api.db.sf_token_jti_exists', return_value=False)
    def test_unscraped_console_returns_404(
            self, mock_exists, mock_add_jti, mock_get_console, mock_audit):
        resp = self.client.get('/sf-console.vv?token=some.jwt.value')

        self.assertEqual(404, resp.status_code)
        self.assertEqual('console not found', resp.get_json()['error'])
        mock_get_console.assert_called_once_with('sf1', 'console-uuid')
        # The single-use jti must NOT be consumed on the 404 path, so a retry
        # after the console is scraped can still succeed.
        mock_add_jti.assert_not_called()

    # --- 10. valid end-to-end exchange -----------------------------------

    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.consoletoken.create_token')
    @mock.patch('kerbside.api.db.get_console')
    @mock.patch('kerbside.api.db.add_sf_token_jti')
    @mock.patch('kerbside.api.db.sf_token_jti_exists', return_value=False)
    def test_valid_exchange_returns_vv_with_consoletoken(
            self, mock_exists, mock_add_jti, mock_get_console,
            mock_create_token, mock_audit):
        mock_get_console.return_value = {
            'source': 'sf1', 'uuid': 'console-uuid'}
        mock_create_token.return_value = {
            'token': 'minted-consoletoken-not-the-jwt',
            'session_id': 'sess-1', 'expires': TOKEN_EXPIRES}

        resp = self.client.get('/sf-console.vv?token=some.jwt.value')

        self.assertEqual(200, resp.status_code)
        self.assertEqual(
            'application/x-virt-viewer;charset=UTF-8', resp.content_type)

        body = resp.get_data(as_text=True)
        self.assertTrue(body.startswith('[virt-viewer]'))
        # The password is the freshly minted kerbside consoletoken, NOT the
        # JWT that was exchanged for it.
        self.assertIn('password=minted-consoletoken-not-the-jwt', body)
        self.assertNotIn('some.jwt.value', body)
        # And the file says when that password stops working, which is the
        # token row's own expiry: Kerbside is what will refuse it.
        self.assertIn('ticket-valid-until=%d' % TOKEN_EXPIRES, body)

        # The jti is now recorded as used.
        mock_add_jti.assert_called_once_with('jti-1', self.claims['exp'])
        mock_create_token.assert_called_once_with('sf1', 'console-uuid')

    # --- 12. pre-verification rejections are logged, never audited -------

    @mock.patch('kerbside.api.db.add_audit_event')
    def test_malformed_token_writes_no_audit_event(self, mock_audit):
        # /sf-console.vv is unauthenticated by design and this rejection
        # happens before any signature check, so anyone can drive it with a
        # single round trip. An audit row here is an unbounded
        # unauthenticated write into a table nothing reaps.
        self.mock_verify.side_effect = sf_token.Malformed('nope')

        resp = self.client.get('/sf-console.vv?token=not-a-jwt')

        self.assertEqual(401, resp.status_code)
        self.assertEqual('malformed token', resp.get_json()['error'])
        mock_audit.assert_not_called()

    @mock.patch('kerbside.api.db.add_audit_event')
    def test_no_pre_verification_rejection_writes_an_audit_event(
            self, mock_audit):
        # Every arm of the verification try/except, not just the malformed
        # one -- they are all reachable without a credential.
        for error, message in [
                (sf_token.Malformed, 'malformed token'),
                (sf_token.UnknownKid, 'unknown signing key'),
                (sf_token.BadSignature, 'invalid token signature'),
                (sf_token.Expired, 'token expired'),
                (sf_token.WrongAudience, 'token audience rejected'),
                # A clock disagreement has its own message rather than
                # arriving as 'invalid token signature' (#619), which
                # sent an operator looking for a stale cached key.
                (sf_token.NotYetValid, 'token is not valid yet'),
                (sf_token.SfTokenError, 'token rejected')]:
            self.mock_verify.side_effect = error('nope')

            resp = self.client.get('/sf-console.vv?token=some.jwt.value')

            self.assertEqual(401, resp.status_code)
            self.assertEqual(message, resp.get_json()['error'])

        mock_audit.assert_not_called()

    def test_every_token_error_subclass_has_its_own_message(self):
        """No SfTokenError subclass reaches the generic safety net.

        The catch-all arm exists so a future subclass cannot 500, not as
        a resting place: a rejection landing there tells the caller only
        'token rejected'. #619 was the same failure one level down, where
        ImmatureSignatureError reached a PyJWT catch-all and was reported
        as a bad signature. This fails when a subclass is added without
        an arm of its own, which is the moment to decide its message.
        """
        subclasses = set()
        pending = [sf_token.SfTokenError]
        while pending:
            for child in pending.pop().__subclasses__():
                subclasses.add(child)
                pending.append(child)

        # The subclass list itself must not be empty, or this passes
        # vacuously.
        self.assertIn(sf_token.BadSignature, subclasses)

        for error in sorted(subclasses, key=lambda c: c.__name__):
            self.mock_verify.side_effect = error('nope')
            resp = self.client.get('/sf-console.vv?token=some.jwt.value')
            self.assertEqual(401, resp.status_code)
            self.assertNotEqual(
                'token rejected', resp.get_json()['error'],
                '%s falls through to the generic arm; give it a message '
                'naming its own cause.' % error.__name__)

    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.db.sf_token_jti_exists', return_value=True)
    def test_replayed_jti_still_writes_an_audit_event(
            self, mock_exists, mock_audit):
        # The other half of the contract: a POST-verification rejection has
        # a verified source and console uuid to attribute, and costs an
        # attacker a validly signed single-use token to provoke, so it
        # stays audited.
        resp = self.client.get('/sf-console.vv?token=some.jwt.value')

        self.assertEqual(401, resp.status_code)
        mock_audit.assert_called_once_with(
            'sf1', 'console-uuid', None, None, None, None,
            'Rejected Shaken Fist console token: token already used')

    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.db.get_console', return_value=None)
    @mock.patch('kerbside.api.db.add_sf_token_jti')
    @mock.patch('kerbside.api.db.sf_token_jti_exists', return_value=False)
    def test_unknown_console_still_writes_an_audit_event(
            self, mock_exists, mock_add_jti, mock_get_console, mock_audit):
        resp = self.client.get('/sf-console.vv?token=some.jwt.value')

        self.assertEqual(404, resp.status_code)
        mock_audit.assert_called_once_with(
            'sf1', 'console-uuid', None, None, None, None,
            'Rejected Shaken Fist console token: console not found')

    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.consoletoken.create_token')
    @mock.patch('kerbside.api.db.get_console')
    @mock.patch('kerbside.api.db.add_sf_token_jti',
                side_effect=db.ReusedJti('raced'))
    @mock.patch('kerbside.api.db.sf_token_jti_exists', return_value=False)
    def test_lost_exchange_race_is_rejected_and_audited(
            self, mock_exists, mock_add_jti, mock_get_console,
            mock_create_token, mock_audit):
        # Issue #409. A concurrent exchange of the same token passes the
        # replay fast-path, then loses on the jti insert. It must get the
        # designed 401 and an audit event, and no console token.
        mock_get_console.return_value = {
            'source': 'sf1', 'uuid': 'console-uuid'}

        resp = self.client.get('/sf-console.vv?token=some.jwt.value')

        self.assertEqual(401, resp.status_code)
        self.assertEqual('token already used', resp.get_json()['error'])
        mock_create_token.assert_not_called()
        mock_audit.assert_called_once_with(
            'sf1', 'console-uuid', None, None, None, None,
            'Rejected Shaken Fist console token: token already used')

    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.consoletoken.create_token')
    @mock.patch('kerbside.api.db.get_console')
    @mock.patch('kerbside.api.db.add_sf_token_jti')
    @mock.patch('kerbside.api.db.sf_token_jti_exists', return_value=False)
    def test_unreadable_cacert_does_not_burn_jti(
            self, mock_exists, mock_add_jti, mock_get_console,
            mock_create_token, mock_audit):
        # Issue #409. The CA certificate is read before the jti is consumed,
        # so a missing or unreadable file fails the exchange without spending
        # the single-use token: once the file is fixed, the same token works.
        mock_get_console.return_value = {
            'source': 'sf1', 'uuid': 'console-uuid'}
        mock_create_token.return_value = {
            'token': 'minted-consoletoken', 'session_id': 'sess-1',
            'expires': TOKEN_EXPIRES}

        with mock.patch.object(
                api.config, 'CACERT_PATH', '/nonexistent/ca-cert.pem'):
            resp = self.client.get('/sf-console.vv?token=some.jwt.value')
        self.assertEqual(500, resp.status_code)
        mock_add_jti.assert_not_called()
        mock_create_token.assert_not_called()

        resp = self.client.get('/sf-console.vv?token=some.jwt.value')
        self.assertEqual(200, resp.status_code)
        mock_add_jti.assert_called_once_with('jti-1', self.claims['exp'])

    # --- 11. 404 does not burn the jti; a later retry succeeds -----------

    @mock.patch('kerbside.api.db.add_audit_event')
    @mock.patch('kerbside.api.consoletoken.create_token')
    @mock.patch('kerbside.api.db.get_console')
    @mock.patch('kerbside.api.db.add_sf_token_jti')
    @mock.patch('kerbside.api.db.sf_token_jti_exists', return_value=False)
    def test_404_does_not_burn_jti_retry_succeeds(
            self, mock_exists, mock_add_jti, mock_get_console,
            mock_create_token, mock_audit):
        mock_create_token.return_value = {
            'token': 'minted-consoletoken', 'session_id': 'sess-1',
            'expires': TOKEN_EXPIRES}

        # First attempt: console not yet scraped -> 404, jti NOT consumed.
        mock_get_console.return_value = None
        resp = self.client.get('/sf-console.vv?token=some.jwt.value')
        self.assertEqual(404, resp.status_code)
        mock_add_jti.assert_not_called()

        # Second attempt after the next scrape lands the console: the same
        # token now exchanges successfully because its jti was never burned.
        mock_get_console.return_value = {
            'source': 'sf1', 'uuid': 'console-uuid'}
        resp = self.client.get('/sf-console.vv?token=some.jwt.value')
        self.assertEqual(200, resp.status_code)
        mock_add_jti.assert_called_once_with('jti-1', self.claims['exp'])


class SourceApiSecretsTestCase(testtools.TestCase):
    """The source endpoints must never disclose a backend credential.

    Issue #132: the list endpoint stripped the password in the handler
    and the single source endpoint forgot to, so any JWT holder could
    read the management plane credentials of any configured source.
    The strip now lives in db.get_source()/db.get_sources(), so these
    tests drive the real database layer through the Flask client rather
    than mocking it -- a mocked db would only prove the handler passes
    through whatever it is handed, which is exactly the thing that went
    wrong.
    """

    def setUp(self):
        super().setUp()

        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine, tables=[db.Source.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        db.add_source(
            'sf1', 'shakenfist', 'https://sf.example.com/api', 'sfvdi',
            'sekrit-source-password', ca_cert='CA-CERT-MARKER')

        api.app.config['TESTING'] = True
        self.client = api.app.test_client()
        jwt_patch = mock.patch(
            'kerbside.api.verify_jwt_in_request', return_value=(None, {}))
        jwt_patch.start()
        self.addCleanup(jwt_patch.stop)

    def test_single_source_does_not_disclose_the_password(self):
        resp = self.client.get(
            '/source/sf1', headers={'Accept': 'application/json'})

        self.assertEqual(200, resp.status_code)
        self.assertNotIn('sekrit-source-password', resp.get_data(as_text=True))
        source = json.loads(resp.get_data(as_text=True))
        self.assertNotIn('password', source)
        # ...but the source is still described.
        self.assertEqual('sf1', source['name'])
        self.assertEqual('shakenfist', source['type'])

    def test_source_list_does_not_disclose_the_password(self):
        resp = self.client.get(
            '/source', headers={'Accept': 'application/json'})

        self.assertEqual(200, resp.status_code)
        self.assertNotIn('sekrit-source-password', resp.get_data(as_text=True))
        sources = json.loads(resp.get_data(as_text=True))
        self.assertEqual(1, len(sources))
        self.assertNotIn('password', sources[0])

    def test_both_endpoints_return_the_same_fields(self):
        # The two handlers drifting apart is the bug, so assert they
        # cannot: whatever one of them exposes, the other exposes too.
        # This is about the shape of a source, not about which sources
        # each endpoint returns -- see the soft delete test below.
        single = json.loads(self.client.get(
            '/source/sf1',
            headers={'Accept': 'application/json'}).get_data(as_text=True))
        listed = json.loads(self.client.get(
            '/source',
            headers={'Accept': 'application/json'}).get_data(as_text=True))

        self.assertEqual(sorted(single.keys()), sorted(listed[0].keys()))

    def test_unknown_source_is_a_404(self):
        resp = self.client.get(
            '/source/nosuch', headers={'Accept': 'application/json'})

        self.assertEqual(404, resp.status_code)

    def test_soft_deleted_source_is_described_but_not_listed(self):
        # The two endpoints agree on what a source looks like but not
        # on which sources exist: a source dropped from sources.yaml is
        # soft deleted, which removes it from the list and leaves it
        # readable by name. Pinned because it is surprising, and
        # because the thing which must not vary -- the password staying
        # out of the response -- is asserted for this row too.
        db.delete_source('sf1')

        listed = json.loads(self.client.get(
            '/source',
            headers={'Accept': 'application/json'}).get_data(as_text=True))
        self.assertEqual([], listed)

        resp = self.client.get(
            '/source/sf1', headers={'Accept': 'application/json'})
        self.assertEqual(200, resp.status_code)
        self.assertNotIn('sekrit-source-password', resp.get_data(as_text=True))
        source = json.loads(resp.get_data(as_text=True))
        self.assertTrue(source['deleted'])
        self.assertNotIn('password', source)


class VirtViewerSecretsTestCase(testtools.TestCase):
    """The .vv handlers hold a credential only when they spend one.

    ConsolesDirectVirtViewer.get() used to log the whole source dict,
    password included, on every request. It now fetches the public
    source and re-fetches with include_secrets=True only in the branch
    which mints a ticket, the only one that authenticates to a backend,
    so there is nothing to remember to scrub on the way out. The proxied
    handler spends no ticket, so it never holds the credentials at all.
    """

    def setUp(self):
        super().setUp()

        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine, tables=[db.Source.__table__, db.Console.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        db.add_source(
            'sf1', 'shakenfist', 'https://sf.example.com/api', 'sfvdi',
            'sekrit-source-password', ca_cert='CA-CERT-MARKER')
        db.add_console(
            source='sf1', uuid='console-1', hypervisor='hv1',
            hypervisor_ip='10.0.0.1', insecure_port=5900, secure_port=5901,
            name='a console', host_subject='CN=hv1')

        api.app.config['TESTING'] = True
        self.client = api.app.test_client()
        # The direct handler is for administrators only (issue #134).
        jwt_patch = mock.patch(
            'kerbside.api.verify_jwt_in_request',
            return_value=(None, {'sub': 'admin', 'kerbside_admin': True}))
        jwt_patch.start()
        self.addCleanup(jwt_patch.stop)

        audit_patch = mock.patch.object(db, 'add_audit_event')
        audit_patch.start()
        self.addCleanup(audit_patch.stop)

        config_patch = mock.patch.object(api.config, 'CACERT_PATH', None)
        config_patch.start()
        self.addCleanup(config_patch.stop)

        # A real file, for the tests which set CACERT_PATH; setUp leaves
        # it unset, which every .vv handler tolerates.
        cacert = tempfile.NamedTemporaryFile(suffix='.pem', delete=False)
        cacert.write(b'CA-CERT-MARKER\n')
        cacert.close()
        self.cacert_path = cacert.name
        self.addCleanup(os.unlink, self.cacert_path)

        self.logged = []
        log_patch = mock.patch.object(api, 'LOG', self._recording_log())
        log_patch.start()
        self.addCleanup(log_patch.stop)

    def _recording_log(self):
        """A LOG stand in which remembers every field it is given."""
        recorder = self

        class RecordingLog:
            def with_fields(self, fields):
                recorder.logged.append(fields)
                return self

            def info(self, *args, **kwargs):
                ...

            def warning(self, *args, **kwargs):
                ...

            def error(self, *args, **kwargs):
                ...

        return RecordingLog()

    @mock.patch('kerbside.consoletoken.create_token',
                return_value={'token': 'a-proxy-token', 'session_id': 'sess',
                              'expires': TOKEN_EXPIRES})
    def test_proxy_vv_without_a_configured_ca_has_no_ca_key(
            self, mock_create_token):
        # setUp leaves CACERT_PATH unset. The direct handler always
        # tolerated that and the proxy handlers opened it regardless
        # (issue #411), so the same deployment issued one kind of .vv
        # and failed the other with a 500.
        resp = self.client.get('/console/proxy/sf1/console-1/console.vv')

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('password=a-proxy-token', body)
        self.assertNotIn('\nca=', body)

    def test_direct_vv_does_not_log_the_password(self):
        resp = self.client.get('/console/direct/sf1/console-1/console.vv')

        self.assertEqual(200, resp.status_code)
        self.assertNotIn('sekrit-source-password', resp.get_data(as_text=True))
        for fields in self.logged:
            self.assertNotIn('password', fields)
            self.assertNotIn('sekrit-source-password', repr(fields))

    def test_direct_vv_does_not_log_the_console_ticket(self):
        # The same log line carries the console dict, and for a static
        # source the ticket in it is the SPICE password this handler is
        # about to write into the .vv file. It legitimately appears in
        # the response body, so only the log fields are asserted on.
        db.add_source(
            'static1', 'static', None, None, None, ca_cert=None)
        db.add_console(
            source='static1', uuid='console-3', hypervisor='hv3',
            hypervisor_ip='10.0.0.3', insecure_port=5900, secure_port=5901,
            name='a static console', host_subject='CN=hv3',
            ticket='sekrit-hypervisor-ticket')

        resp = self.client.get(
            '/console/direct/static1/console-3/console.vv')

        self.assertEqual(200, resp.status_code)
        # The ticket is spent, so it is in the file...
        self.assertIn(
            'password=sekrit-hypervisor-ticket', resp.get_data(as_text=True))
        # ...and nowhere in the log.
        for fields in self.logged:
            self.assertNotIn('ticket', fields)
            self.assertNotIn('sekrit-hypervisor-ticket', repr(fields))

    def test_direct_vv_log_line_names_its_fields(self):
        """The log line is built from named fields, not from the dicts.

        Both dicts are public, so splatting them would disclose
        nothing -- but the source dict carries ca_cert, a multi
        kilobyte PEM, and this line is emitted on every request. The
        assertion is on the marker rather than the key, so it fails
        whichever way the line regresses.
        """
        resp = self.client.get('/console/direct/sf1/console-1/console.vv')

        self.assertEqual(200, resp.status_code)
        for fields in self.logged:
            self.assertNotIn('CA-CERT-MARKER', repr(fields))

        # The console is still identifiable in the log, or the
        # trimming has cost an operator the ability to find it.
        vv_lines = [fields for fields in self.logged
                    if fields.get('uuid') == 'console-1']
        self.assertEqual(1, len(vv_lines))
        self.assertEqual('sf1', vv_lines[0]['source'])
        self.assertEqual('hv1', vv_lines[0]['hypervisor'])
        self.assertEqual('shakenfist', vv_lines[0]['type'])

    def test_static_console_without_a_ticket_serves_an_empty_password(self):
        """A static console row may have a NULL ticket.

        db.add_console() defaults ticket to None, so a static source
        whose row predates a ticket, or whose yaml omitted one, reaches
        the `authed_console.get('ticket') or \'\'` guard. Without it the
        template renders password=None, which a SPICE client would send
        as the literal string.
        """
        db.add_source('static2', 'static', None, None, None, ca_cert=None)
        db.add_console(
            source='static2', uuid='console-5', hypervisor='hv5',
            hypervisor_ip='10.0.0.5', insecure_port=5900, secure_port=5901,
            name='a ticketless console', host_subject='CN=hv5', ticket=None)

        resp = self.client.get(
            '/console/direct/static2/console-5/console.vv')

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)
        self.assertIn('password=\n', body)
        self.assertNotIn('password=None', body)

    def test_static_vv_is_built_from_one_read_of_the_row(self):
        """Every field in the file comes from the secret-bearing read.

        The handler reads the console twice for a static source. If the
        .vv body mixes the two, a discovery pass interleaving between
        them yields a file pairing a fresh ticket with stale ports. The
        second read is patched to return different ports so that a
        mixed build is visible in the output.
        """
        db.add_source('static3', 'static', None, None, None, ca_cert=None)
        db.add_console(
            source='static3', uuid='console-6', hypervisor='hv6',
            hypervisor_ip='10.0.0.6', insecure_port=5900, secure_port=5901,
            name='a moving console', host_subject='CN=old',
            ticket='sekrit-hypervisor-ticket')

        public = db.get_console('static3', 'console-6')
        moved = dict(public,
                     insecure_port=5910, secure_port=5911,
                     host_subject='CN=new', name='a moved console',
                     ticket='sekrit-hypervisor-ticket')

        with mock.patch.object(db, 'get_console',
                               side_effect=[public, moved]):
            resp = self.client.get(
                '/console/direct/static3/console-6/console.vv')

        self.assertEqual(200, resp.status_code)
        body = resp.get_data(as_text=True)

        # The ticket came from the second read, so every other field
        # in the file must have come from it too.
        self.assertIn('password=sekrit-hypervisor-ticket', body)
        self.assertIn('port=5910', body)
        self.assertIn('tls-port=5911', body)
        self.assertIn('host-subject=CN=new', body)
        self.assertNotIn('port=5900', body)
        self.assertNotIn('CN=old', body)

    def test_console_endpoints_do_not_disclose_the_ticket(self):
        db.add_console(
            source='sf1', uuid='console-4', hypervisor='hv4',
            hypervisor_ip='10.0.0.4', insecure_port=5900, secure_port=5901,
            name='another console', host_subject='CN=hv4',
            ticket='sekrit-hypervisor-ticket')

        # The single console endpoint uses detailed=True, which needs
        # the token and channel tables.
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.ConsoleToken.__table__, db.ProxyChannel.__table__])

        single = self.client.get('/console/sf1/console-4')
        self.assertEqual(200, single.status_code)
        self.assertNotIn(
            'sekrit-hypervisor-ticket', single.get_data(as_text=True))
        self.assertNotIn('ticket', json.loads(single.get_data(as_text=True)))

        listed = self.client.get(
            '/console', headers={'Accept': 'application/json'})
        self.assertEqual(200, listed.status_code)
        self.assertNotIn(
            'sekrit-hypervisor-ticket', listed.get_data(as_text=True))
        for console in json.loads(listed.get_data(as_text=True)):
            self.assertNotIn('ticket', console)

    def test_direct_vv_404s_when_the_source_vanishes_mid_request(self):
        # Fetching the public source and then re-fetching it with the
        # secrets opens a window the single fetch did not have: a hard
        # delete between the two used to reach oVirtSource(**None) and
        # return a 500. The handler now 404s, which is what the first
        # fetch would have done.
        db.add_source(
            'ovirt1', 'ovirt', 'https://ovirt.example.com/ovirt-engine/api',
            'admin@internal', 'sekrit-ovirt-password', ca_cert='CA')
        db.add_console(
            source='ovirt1', uuid='console-6', hypervisor='hv6',
            hypervisor_ip='10.0.0.6', insecure_port=5900, secure_port=5901,
            name='an ovirt console', host_subject='CN=hv6')
        public = db.get_source('ovirt1')

        with mock.patch('kerbside.api.db.get_source',
                        side_effect=[public, None]):
            resp = self.client.get(
                '/console/direct/ovirt1/console-6/console.vv')
        self.assertEqual(404, resp.status_code)

    def test_direct_vv_404s_when_the_console_vanishes_mid_request(self):
        # The same window, for the static branch's ticket re-fetch.
        db.add_source('static1', 'static', None, None, None, ca_cert=None)
        db.add_console(
            source='static1', uuid='console-7', hypervisor='hv7',
            hypervisor_ip='10.0.0.7', insecure_port=5900, secure_port=5901,
            name='a static console', host_subject='CN=hv7',
            ticket='sekrit-hypervisor-ticket')
        public = db.get_console('static1', 'console-7')

        with mock.patch('kerbside.api.db.get_console',
                        side_effect=[public, None]):
            resp = self.client.get(
                '/console/direct/static1/console-7/console.vv')

        self.assertEqual(404, resp.status_code)

    @mock.patch('kerbside.consoletoken.create_token',
                return_value={'token': 'a-proxy-token', 'session_id': 'sess',
                              'expires': TOKEN_EXPIRES})
    @mock.patch('kerbside.sources.ovirt.oVirtSource')
    def test_proxy_vv_touches_no_ticket(self, mock_ovirt, mock_create_token):
        # A proxied .vv carries the session token, and the ticket is
        # fetched when a channel connects, so the GET neither mints nor
        # writes one for any type of source, and never asks for the
        # source's credentials. Each console starts with a ticket on its
        # row, so a handler which wrote any value there, even an empty
        # one, would show.
        db.add_source(
            'ovirt1', 'ovirt', 'https://ovirt.example.com/ovirt-engine/api',
            'admin@internal', 'sekrit-ovirt-password', ca_cert='CA')
        db.add_source('static1', 'static', None, None, None, ca_cert=None)
        consoles = [('ovirt1', 'console-5'), ('static1', 'console-8'),
                    ('sf1', 'console-9')]
        for source, uuid in consoles:
            db.add_console(
                source=source, uuid=uuid, hypervisor='hv',
                hypervisor_ip='10.0.0.5', insecure_port=5900,
                secure_port=5901, name='a console', host_subject='CN=hv',
                ticket='sekrit-hypervisor-ticket')

        for source, uuid in consoles:
            mock_create_token.reset_mock()
            with mock.patch('kerbside.api.db.get_source',
                            wraps=db.get_source) as spy_source, \
                    mock.patch.object(
                        api.config, 'CACERT_PATH', self.cacert_path):
                resp = self.client.get(
                    '/console/proxy/%s/%s/console.vv' % (source, uuid))

            self.assertEqual(200, resp.status_code, source)
            body = resp.get_data(as_text=True)
            self.assertIn('password=a-proxy-token', body)
            self.assertNotIn('sekrit-hypervisor-ticket', body)
            mock_create_token.assert_called_once_with(source, uuid)
            for call in spy_source.call_args_list:
                self.assertNotIn('include_secrets', call.kwargs, source)
            self.assertEqual(
                'sekrit-hypervisor-ticket',
                db.get_console(source, uuid, include_secrets=True)['ticket'],
                source)

        mock_ovirt.assert_not_called()

    def _ovirt_direct_console(self):
        db.add_source(
            'ovirt1', 'ovirt', 'https://ovirt.example.com/ovirt-engine/api',
            'admin@internal', 'sekrit-ovirt-password', ca_cert='CA')
        db.add_console(
            source='ovirt1', uuid='console-2', hypervisor='hv2',
            hypervisor_ip='10.0.0.2', insecure_port=5900, secure_port=5901,
            name='an ovirt console', host_subject='CN=hv2')

    @mock.patch('kerbside.sources.ovirt.oVirtSource')
    def test_ovirt_direct_vv_is_given_the_password(self, mock_ovirt):
        # The opt in is load bearing rather than decorative: oVirt
        # cannot acquire a ticket without the credential, so assert it
        # arrives, and that it still does not reach the log.
        self._ovirt_direct_console()
        mock_ovirt.MINTS_TICKETS = True
        mock_ovirt.return_value.errored = False
        mock_ovirt.return_value.mint_console_ticket.return_value = (
            source_base.MintedTicket('a-ticket', 0))

        resp = self.client.get('/console/direct/ovirt1/console-2/console.vv')

        self.assertEqual(200, resp.status_code)
        self.assertEqual(
            'sekrit-ovirt-password', mock_ovirt.call_args.kwargs['password'])
        self.assertIn('a-ticket', resp.get_data(as_text=True))
        for fields in self.logged:
            self.assertNotIn('password', fields)
            self.assertNotIn('sekrit-ovirt-password', repr(fields))
        mock_ovirt.return_value.close.assert_called_once_with()

    @mock.patch('kerbside.sources.ovirt.oVirtSource')
    def test_ovirt_direct_vv_ticket_lasts_as_long_as_a_token(self, mock_ovirt):
        # A direct .vv's ticket covers the same download-to-connect gap
        # as a proxied .vv's token, so it asks for the token's lifetime
        # rather than taking the engine's two hour default.
        self._ovirt_direct_console()
        mock_ovirt.MINTS_TICKETS = True
        mock_ovirt.return_value.errored = False
        mock_ovirt.return_value.mint_console_ticket.return_value = (
            source_base.MintedTicket('a-ticket', 0))

        with mock.patch.object(api.config, 'CONSOLE_TOKEN_DURATION', 5):
            resp = self.client.get(
                '/console/direct/ovirt1/console-2/console.vv')

        self.assertEqual(200, resp.status_code)
        mock_ovirt.return_value.mint_console_ticket.assert_called_once_with(
            'console-2', 300, mock.ANY)

    @mock.patch('kerbside.sources.ovirt.oVirtSource')
    def test_ovirt_direct_vv_mint_failure_is_a_502(self, mock_ovirt):
        self._ovirt_direct_console()
        mock_ovirt.MINTS_TICKETS = True
        mock_ovirt.return_value.errored = False
        mock_ovirt.return_value.mint_console_ticket.side_effect = (
            RuntimeError('request carried sekrit-ovirt-password'))

        resp = self.client.get('/console/direct/ovirt1/console-2/console.vv')

        self.assertEqual(502, resp.status_code)
        mock_ovirt.return_value.close.assert_called_once_with()
        # Only the exception's class name is logged.
        for fields in self.logged:
            self.assertNotIn('sekrit-ovirt-password', repr(fields))
        self.assertIn(
            'RuntimeError', [f.get('error') for f in self.logged])

    @mock.patch('kerbside.sources.ovirt.oVirtSource')
    def test_ovirt_direct_vv_mint_past_the_deadline_is_a_502(self, mock_ovirt):
        # A source which stalls, as an SSO login with no timeout can, is
        # given up on rather than allowed to hold the web worker.
        self._ovirt_direct_console()
        mock_ovirt.MINTS_TICKETS = True
        mock_ovirt.return_value.errored = False
        release = threading.Event()
        self.addCleanup(release.set)
        workers = []

        def stall(uuid, lifetime, remaining):
            workers.append(threading.current_thread())
            release.wait(30)
            return source_base.MintedTicket('late-ticket', 0)
        mock_ovirt.return_value.mint_console_ticket.side_effect = stall

        with mock.patch.object(minting, 'MINT_DEADLINE', 0.2):
            started = time.monotonic()
            resp = self.client.get(
                '/console/direct/ovirt1/console-2/console.vv')
            elapsed = time.monotonic() - started

        self.assertEqual(502, resp.status_code)
        self.assertLess(elapsed, 5)
        self.assertIn(
            'MintDeadlineExceeded', [f.get('error') for f in self.logged])
        # The abandoned worker still owns the driver, and closes it itself
        # once it finishes; its ticket goes nowhere.
        mock_ovirt.return_value.close.assert_not_called()
        release.set()
        workers[0].join(timeout=5)
        self.assertFalse(workers[0].is_alive())
        mock_ovirt.return_value.close.assert_called_once_with()
        self.assertNotIn('late-ticket', resp.get_data(as_text=True))

    @mock.patch('kerbside.sources.ovirt.oVirtSource')
    def test_ovirt_direct_vv_unreadable_ca_mints_nothing(self, mock_ovirt):
        # Minting replaces the console's SPICE password, so the CA is read
        # first: a deployment whose CA file is broken fails the request
        # without having changed the password a session may be using.
        self._ovirt_direct_console()
        mock_ovirt.MINTS_TICKETS = True
        mock_ovirt.return_value.errored = False
        mock_ovirt.return_value.mint_console_ticket.return_value = (
            source_base.MintedTicket('a-ticket', 0))

        with mock.patch.object(
                api.config, 'CACERT_PATH', '/nonexistent/ca-cert.pem'):
            resp = self.client.get(
                '/console/direct/ovirt1/console-2/console.vv')

        self.assertEqual(500, resp.status_code)
        mock_ovirt.return_value.mint_console_ticket.assert_not_called()

    @mock.patch('kerbside.consoletoken.create_token',
                return_value={'token': 'a-proxy-token', 'session_id': 'sess',
                              'expires': TOKEN_EXPIRES})
    def test_a_hostile_stored_name_adds_no_key_to_either_vv(
            self, mock_create_token):
        # A console's name is not a connect target, so add_console()
        # stores it as its source reported it; the .vv routes' escaping
        # is the only thing keeping it from adding a key (issue #661).
        db.add_console(
            source='sf1', uuid='console-9', hypervisor='hv1',
            hypervisor_ip='10.0.0.1', insecure_port=5900, secure_port=5901,
            name='desktop\nproxy=http://attacker.example.com:3128',
            host_subject='CN=hv1')

        for route in ('direct', 'proxy'):
            resp = self.client.get(
                '/console/%s/sf1/console-9/console.vv' % route)

            self.assertEqual(200, resp.status_code, route)
            values = VirtViewerFileTestCase._gkeyfile_values(
                resp.get_data(as_text=True))
            self.assertNotIn('proxy', values, route)
            self.assertTrue(
                values['title'].startswith(
                    'desktop\nproxy=http://attacker.example.com:3128'),
                route)

    def test_direct_vv_for_a_tls_only_console_has_no_plain_port(self):
        # A console may have only a TLS port, and virt-viewer connects to
        # one named by tls-port alone.
        db.add_console(
            source='sf1', uuid='console-tls', hypervisor='hv1',
            hypervisor_ip='10.0.0.1', insecure_port=None, secure_port=5901,
            name='a tls console', host_subject='CN=hv1')

        resp = self.client.get('/console/direct/sf1/console-tls/console.vv')

        self.assertEqual(200, resp.status_code)
        values = VirtViewerFileTestCase._gkeyfile_values(
            resp.get_data(as_text=True))
        self.assertEqual('5901', values['tls-port'])
        self.assertNotIn('port', values)

    @mock.patch('kerbside.sources.ovirt.oVirtSource')
    def test_direct_vv_with_nothing_to_dial_is_refused_before_minting(
            self, mock_ovirt):
        # Once a .vv with no port, which virt-viewer fails on where the
        # operator cannot see it; the template it replaced raised instead.
        self._ovirt_direct_console()
        mock_ovirt.MINTS_TICKETS = True
        mock_ovirt.return_value.errored = False
        mock_ovirt.return_value.mint_console_ticket.return_value = (
            source_base.MintedTicket('a-ticket', 0))

        for uuid, fields in (
                ('no-ports', {'hypervisor': 'hv2', 'hypervisor_ip': '10.0.0.2',
                              'insecure_port': None, 'secure_port': None}),
                ('no-host', {'hypervisor': '', 'hypervisor_ip': '',
                             'insecure_port': 5900, 'secure_port': 5901})):
            db.add_console(source='ovirt1', uuid=uuid, name=uuid, **fields)

            resp = self.client.get(
                '/console/direct/ovirt1/%s/console.vv' % uuid)

            self.assertEqual(409, resp.status_code, uuid)
        mock_ovirt.return_value.mint_console_ticket.assert_not_called()

    @mock.patch('kerbside.sources.ovirt.oVirtSource')
    def test_ovirt_direct_vv_errored_source_is_closed(self, mock_ovirt):
        self._ovirt_direct_console()
        mock_ovirt.MINTS_TICKETS = True
        mock_ovirt.return_value.errored = True

        resp = self.client.get('/console/direct/ovirt1/console-2/console.vv')

        self.assertEqual(404, resp.status_code)
        mock_ovirt.return_value.mint_console_ticket.assert_not_called()
        mock_ovirt.return_value.close.assert_called_once_with()


class NovaTokenInterfaceTestCase(testtools.TestCase):
    """The /nova-console.vv exchange resolves every service on the source's
    catalogue interface: internal unless the source names another."""

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        # Mock the lazily imported OpenStack and Keystone modules. The
        # validation answers None, a clean "not mine", so the exchange ends
        # as a 404 without reaching the console row or the .vv.
        self.openstack = mock.MagicMock()
        self.openstack.exceptions.NotFoundException = type(
            'NotFoundException', (Exception,), {})
        self.openstack.connection.Connection.return_value.compute.\
            validate_console_auth_token.return_value = None
        self.keystone_exceptions = mock.MagicMock()
        self.keystone_exceptions.connection.SSLError = type(
            'SSLError', (Exception,), {})
        for name, value in [
                ('OPENSTACK_CLIENT', self.openstack),
                ('KEYSTONE_V3', mock.MagicMock()),
                ('KEYSTONE_EXCEPTIONS', self.keystone_exceptions),
                ('KEYSTONE_SESSION', mock.MagicMock())]:
            patch = mock.patch.object(api, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def _sources(self, **extra):
        source = {
            'source': 'os1', 'type': 'openstack',
            'url': 'https://keystone.example.com:5000', 'username': 'kerbside',
            'password': 'sekrit', 'project_name': 'admin',
            'user_domain_id': 'default', 'project_domain_id': 'default',
        }
        source.update(extra)
        f = tempfile.NamedTemporaryFile(
            mode='w', suffix='.yaml', delete=False)
        json.dump([source], f)
        f.close()
        self.addCleanup(os.unlink, f.name)
        patch = mock.patch.object(api.config, 'SOURCES_PATH', f.name)
        patch.start()
        self.addCleanup(patch.stop)

    def test_defaults_to_internal(self):
        self._sources()
        resp = self.client.get('/nova-console.vv?token=abc')
        self.assertEqual(404, resp.status_code)
        self.assertEqual(
            'internal',
            self.openstack.connection.Connection.call_args.kwargs['interface'])

    def test_source_can_choose_public(self):
        self._sources(interface='public')
        resp = self.client.get('/nova-console.vv?token=abc')
        self.assertEqual(404, resp.status_code)
        self.assertEqual(
            'public',
            self.openstack.connection.Connection.call_args.kwargs['interface'])

    def test_unknown_interface_is_a_configuration_error(self):
        self._sources(interface='intenral')
        resp = self.client.get('/nova-console.vv?token=abc')
        self.assertEqual(500, resp.status_code)
        self.openstack.connection.Connection.assert_not_called()

    @mock.patch('kerbside.api.consoletoken.create_token')
    @mock.patch('kerbside.api.db.add_console',
                side_effect=db.InvalidConsole('hypervisor'))
    def test_an_invalid_connect_target_is_a_502(
            self, mock_add_console, mock_create_token):
        self._sources()
        patch = mock.patch.object(api.config, 'CACERT_PATH', None)
        patch.start()
        self.addCleanup(patch.stop)
        details = mock.MagicMock(instance_uuid='instance-1')
        self.openstack.connection.Connection.return_value.compute.\
            validate_console_auth_token.return_value = details

        resp = self.client.get('/nova-console.vv?token=abc')

        self.assertEqual(502, resp.status_code)
        mock_add_console.assert_called_once()
        mock_create_token.assert_not_called()


class AuthAdminClaimTestCase(testtools.TestCase):
    """Login stamps kerbside_admin into the session JWT from membership of
    KEYSTONE_ADMIN_GROUP, which gates /console/direct (issue #134).

    Keystone is mocked at the lazily imported module globals, and the JWT
    minting is captured rather than performed, so the claims can be read
    directly.
    """

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        self.not_found = type('NotFound', (Exception,), {})
        self.keystone_exceptions = mock.MagicMock()
        self.keystone_exceptions.http.NotFound = self.not_found
        self.keystone_exceptions.http.Unauthorized = type(
            'Unauthorized', (Exception,), {})
        self.keystone_exceptions.connection.SSLError = type(
            'SSLError', (Exception,), {})

        self.keystone = mock.MagicMock()
        keystone_client = mock.MagicMock()
        keystone_client.Client.return_value = self.keystone
        keystone_session = mock.MagicMock()
        keystone_session.Session.return_value.get_user_id.return_value = (
            'user-id')
        keystone_session.Session.return_value.get_token.return_value = (
            'os-token')

        for name, value in [
                ('KEYSTONE_V3', mock.MagicMock()),
                ('KEYSTONE_CLIENT', keystone_client),
                ('KEYSTONE_EXCEPTIONS', self.keystone_exceptions),
                ('KEYSTONE_SESSION', keystone_session)]:
            patch = mock.patch.object(api, name, value)
            patch.start()
            self.addCleanup(patch.stop)

        self.create_token = mock.MagicMock(return_value='a-jwt')
        patch = mock.patch.object(
            api, 'create_access_token', self.create_token)
        patch.start()
        self.addCleanup(patch.stop)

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

        patch = mock.patch.object(api, 'LOG', RecordingLog())
        patch.start()
        self.addCleanup(patch.stop)

    def _groups(self, *names):
        groups = []
        for name in names:
            group = mock.MagicMock()
            group.name = name
            group.id = '%s-id' % name
            groups.append(group)
        self.keystone.groups.list.return_value = groups

    def _admin_group(self, name):
        patch = mock.patch.object(api.config, 'KEYSTONE_ADMIN_GROUP', name)
        patch.start()
        self.addCleanup(patch.stop)

    def _login(self):
        resp = self.client.post(
            '/auth', json={'username': 'alice', 'password': 'pw'})
        self.assertEqual(200, resp.status_code)
        return self.create_token.call_args.kwargs['additional_claims']

    def test_member_of_admin_group_is_admin(self):
        self._admin_group('kerbside-admins')
        self._groups('kerbside', 'kerbside-admins')

        self.assertIs(True, self._login()['kerbside_admin'])
        self.keystone.users.check_in_group.assert_any_call(
            'user-id', 'kerbside-admins-id')

    def test_non_member_is_not_admin(self):
        self._admin_group('kerbside-admins')
        self._groups('kerbside', 'kerbside-admins')

        def check_in_group(user_id, group_id):
            if group_id == 'kerbside-admins-id':
                raise self.not_found()

        self.keystone.users.check_in_group.side_effect = check_in_group
        self.assertIs(False, self._login()['kerbside_admin'])

    def test_unset_admin_group_makes_nobody_admin(self):
        self._admin_group('')
        self._groups('kerbside', 'kerbside-admins')

        self.assertIs(False, self._login()['kerbside_admin'])
        # Only the access group membership was checked.
        self.keystone.users.check_in_group.assert_called_once_with(
            'user-id', 'kerbside-id')

    def test_missing_admin_group_withholds_admin_and_logs(self):
        self._admin_group('kerbside-admins')
        self._groups('kerbside')

        self.assertIs(False, self._login()['kerbside_admin'])
        self.assertIn({'group': 'kerbside-admins'}, self.logged)

    def test_ssl_error_checking_admin_group_fails_login(self):
        self._admin_group('kerbside-admins')
        self._groups('kerbside', 'kerbside-admins')

        def check_in_group(user_id, group_id):
            if group_id == 'kerbside-admins-id':
                raise self.keystone_exceptions.connection.SSLError()

        self.keystone.users.check_in_group.side_effect = check_in_group
        resp = self.client.post(
            '/auth', json={'username': 'alice', 'password': 'pw'})

        self.assertEqual(500, resp.status_code)
        self.create_token.assert_not_called()


class SessionCookieTestCase(testtools.TestCase):
    """The session cookies login sets carry Secure unless told otherwise.

    The web interface authenticates with a cookie, so without the Secure
    attribute a browser will send the session JWT over plain HTTP if
    anything ever points it at an http:// URL for the same host (issue
    #759). API_COOKIE_SECURE defaults on and configure_session_cookies()
    is what carries it to the cookie.

    Keystone is mocked at the lazily imported module globals, so a login
    succeeds without one.
    """

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        keystone_exceptions = mock.MagicMock()
        keystone_exceptions.http.NotFound = type(
            'NotFound', (Exception,), {})
        keystone_exceptions.http.Unauthorized = type(
            'Unauthorized', (Exception,), {})
        keystone_exceptions.connection.SSLError = type(
            'SSLError', (Exception,), {})

        keystone = mock.MagicMock()
        group = mock.MagicMock()
        group.name = 'kerbside'
        group.id = 'kerbside-id'
        keystone.groups.list.return_value = [group]
        keystone_client = mock.MagicMock()
        keystone_client.Client.return_value = keystone

        keystone_session = mock.MagicMock()
        keystone_session.Session.return_value.get_user_id.return_value = (
            'user-id')
        keystone_session.Session.return_value.get_token.return_value = (
            'os-token')

        for name, value in [
                ('KEYSTONE_V3', mock.MagicMock()),
                ('KEYSTONE_CLIENT', keystone_client),
                ('KEYSTONE_EXCEPTIONS', keystone_exceptions),
                ('KEYSTONE_SESSION', keystone_session)]:
            patch = mock.patch.object(api, name, value)
            patch.start()
            self.addCleanup(patch.stop)

        patch = mock.patch.object(
            api.config, 'KEYSTONE_ACCESS_GROUP', 'kerbside')
        patch.start()
        self.addCleanup(patch.stop)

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
        patch = mock.patch.object(api.config, 'API_COOKIE_SECURE', value)
        patch.start()
        self.addCleanup(patch.stop)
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


class DirectVirtViewerAdminTestCase(testtools.TestCase):
    """/console/direct hands out the hypervisor's own SPICE ticket and points
    the client past the proxy, so only administrators may use it (issue
    #134). A refusal must happen before any ticket is acquired.
    """

    def setUp(self):
        super().setUp()

        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine, tables=[db.Source.__table__, db.Console.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        db.add_source(
            'ovirt1', 'ovirt', 'https://engine.example.com/ovirt-engine/api',
            'admin@internal', 'sekrit-ovirt-password', ca_cert=None)
        db.add_console(
            source='ovirt1', uuid='console-1', hypervisor='hv1',
            hypervisor_ip='10.0.0.1', insecure_port=5900, secure_port=5901,
            name='a console', host_subject='CN=hv1')

        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        config_patch = mock.patch.object(api.config, 'CACERT_PATH', None)
        config_patch.start()
        self.addCleanup(config_patch.stop)

        self.audit = mock.MagicMock()
        audit_patch = mock.patch.object(db, 'add_audit_event', self.audit)
        audit_patch.start()
        self.addCleanup(audit_patch.stop)

        self.ovirt = mock.MagicMock()
        self.ovirt.MINTS_TICKETS = True
        self.ovirt.return_value.errored = False
        self.ovirt.return_value.mint_console_ticket.return_value = (
            source_base.MintedTicket('a-hypervisor-ticket', 0))
        ovirt_patch = mock.patch(
            'kerbside.sources.ovirt.oVirtSource', self.ovirt)
        ovirt_patch.start()
        self.addCleanup(ovirt_patch.stop)

        db.add_source(
            'pve1', 'proxmox', 'https://pve.example.com:8006',
            'kerbside@pve!broker', 'sekrit-pve-secret', ca_cert=None)
        # As discovery stores it: a Proxmox VE console has no address or
        # port of its own, since it is only reached through spiceproxy.
        db.add_console(
            source='pve1', uuid=PROXMOX_UUID, hypervisor='pve-node1',
            hypervisor_ip='', insecure_port=None, secure_port=None,
            name='a proxmox console',
            host_subject='OU=PVE Cluster Node,CN=pve-node1')

        self.proxmox = mock.MagicMock()
        self.proxmox.MINTS_TICKETS = True
        self.proxmox.DIRECT_CONSOLES = False
        self.proxmox.return_value.errored = False
        self.proxmox.return_value.mint_console_ticket.return_value = (
            source_base.MintedTicket('a-proxmox-ticket', 0))
        proxmox_patch = mock.patch(
            'kerbside.sources.proxmox.ProxmoxSource', self.proxmox)
        proxmox_patch.start()
        self.addCleanup(proxmox_patch.stop)

    def _session(self, claims):
        patch = mock.patch(
            'kerbside.api.verify_jwt_in_request', return_value=(None, claims))
        patch.start()
        self.addCleanup(patch.stop)

    def _messages(self):
        return [c.args[6] for c in self.audit.call_args_list]

    def test_admin_receives_direct_credential_and_is_audited(self):
        self._session({'sub': 'alice', 'kerbside_admin': True})

        resp = self.client.get('/console/direct/ovirt1/console-1/console.vv')

        self.assertEqual(200, resp.status_code)
        self.assertIn('a-hypervisor-ticket', resp.get_data(as_text=True))
        self.assertEqual(
            ['Issued direct hypervisor credential, bypassing the proxy, to '
             'alice'], self._messages())
        self.assertEqual(
            ('ovirt1', 'console-1'), self.audit.call_args.args[:2])

    def test_non_admin_is_refused_before_a_ticket_is_acquired(self):
        self._session({'sub': 'bob', 'kerbside_admin': False})

        resp = self.client.get('/console/direct/ovirt1/console-1/console.vv')

        self.assertEqual(403, resp.status_code)
        self.assertNotIn('a-hypervisor-ticket', resp.get_data(as_text=True))
        self.ovirt.assert_not_called()
        self.assertEqual(
            ['Refused direct console credential to non-administrator bob'],
            self._messages())

    def test_session_without_the_claim_is_refused(self):
        # A session minted before the claim existed.
        self._session({'sub': 'carol'})

        resp = self.client.get('/console/direct/ovirt1/console-1/console.vv')

        self.assertEqual(403, resp.status_code)
        self.ovirt.assert_not_called()

    def test_truthy_non_boolean_claim_is_refused(self):
        self._session({'sub': 'dave', 'kerbside_admin': 'yes'})

        resp = self.client.get('/console/direct/ovirt1/console-1/console.vv')

        self.assertEqual(403, resp.status_code)

    def test_admin_unknown_console_is_404_and_not_audited(self):
        self._session({'sub': 'alice', 'kerbside_admin': True})

        resp = self.client.get('/console/direct/ovirt1/no-such/console.vv')

        self.assertEqual(404, resp.status_code)
        self.ovirt.assert_not_called()
        self.audit.assert_not_called()

    def test_real_session_jwt_round_trip(self):
        # Everything else here stubs verify_jwt_in_request, so this is the
        # one place the claim name is checked end to end: minted the way
        # Auth.post mints it, and read back by the real verifier.
        with api.app.app_context():
            admin = api.create_access_token(
                identity='alice', additional_claims={'kerbside_admin': True})
            plain = api.create_access_token(
                identity='bob', additional_claims={'kerbside_admin': False})

        resp = self.client.get(
            '/console/direct/ovirt1/console-1/console.vv',
            headers={'Authorization': 'Bearer %s' % admin})
        self.assertEqual(200, resp.status_code)

        resp = self.client.get(
            '/console/direct/ovirt1/console-1/console.vv',
            headers={'Authorization': 'Bearer %s' % plain})
        self.assertEqual(403, resp.status_code)

    def test_console_named_under_the_wrong_source_is_not_found(self):
        # A real uuid under some other source name must not reach the
        # console, nor file an audit row where no console's trail shows it.
        self._session({'sub': 'alice', 'kerbside_admin': True})
        resp = self.client.get('/console/direct/other/console-1/console.vv')
        self.assertEqual(404, resp.status_code)

        self._session({'sub': 'bob', 'kerbside_admin': False})
        resp = self.client.get('/console/direct/other/console-1/console.vv')
        self.assertEqual(403, resp.status_code)

        self.ovirt.assert_not_called()
        self.audit.assert_not_called()

    def test_refusal_for_unknown_console_is_not_audited(self):
        self._session({'sub': 'bob', 'kerbside_admin': False})

        resp = self.client.get('/console/direct/ovirt1/no-such/console.vv')

        self.assertEqual(403, resp.status_code)
        self.audit.assert_not_called()

    def test_proxied_only_source_is_refused_before_a_ticket_is_minted(self):
        # Minting replaces the VM's password, so a refusal after the mint
        # would already have broken any session relying on the old one.
        self._session({'sub': 'alice', 'kerbside_admin': True})

        with mock.patch.object(
                db, 'get_source', wraps=db.get_source) as spy_source, \
                mock.patch.object(
                    db, 'get_console', wraps=db.get_console) as spy_console:
            resp = self.client.get(
                '/console/direct/pve1/%s/console.vv' % PROXMOX_UUID)

        self.assertEqual(409, resp.status_code)
        self.assertIn(
            'this source offers proxied consoles only',
            resp.get_data(as_text=True))
        self.assertNotIn('a-proxmox-ticket', resp.get_data(as_text=True))
        self.proxmox.assert_not_called()
        self.proxmox.return_value.mint_console_ticket.assert_not_called()
        for call in spy_source.call_args_list + spy_console.call_args_list:
            self.assertNotIn('include_secrets', call.kwargs)
        self.assertEqual(
            ['Refused direct console for a proxied-only source to alice'],
            self._messages())
        self.assertEqual(
            ('pve1', PROXMOX_UUID), self.audit.call_args.args[:2])

    def test_non_admin_is_refused_as_a_non_admin_for_a_proxied_only_source(
            self):
        self._session({'sub': 'bob', 'kerbside_admin': False})

        resp = self.client.get('/console/direct/pve1/%s/console.vv' % PROXMOX_UUID)

        self.assertEqual(403, resp.status_code)
        self.proxmox.assert_not_called()
        self.assertEqual(
            ['Refused direct console credential to non-administrator bob'],
            self._messages())


class ConsolesPageDirectButtonTestCase(testtools.TestCase):
    """The consoles page offers the Direct button only to administrators,
    because the endpoint behind it refuses everyone else (issue #134)."""

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        patch = mock.patch.object(db, 'get_consoles', return_value=[
            self._console('src1', 'console-1'),
            self._console('pve1', PROXMOX_UUID)])
        patch.start()
        self.addCleanup(patch.stop)

        # The real drivers decide which sources are proxied-only; os1 has
        # no driver at all, and must not break the page.
        patch = mock.patch.object(db, 'get_sources', return_value=[
            {'name': 'src1', 'type': 'ovirt'},
            {'name': 'pve1', 'type': 'proxmox'},
            {'name': 'os1', 'type': 'openstack'}])
        patch.start()
        self.addCleanup(patch.stop)

    def _console(self, source, uuid):
        return {
            'source': source, 'uuid': uuid, 'name': 'a console',
            'hypervisor': 'hv1', 'hypervisor_ip': '10.0.0.1',
            'insecure_port': 5900, 'secure_port': 5901, 'audit': [],
            'token_count': 0, 'tokens': []}

    def _page(self, claims):
        with mock.patch(
                'kerbside.api.verify_jwt_in_request',
                return_value=(None, claims)):
            resp = self.client.get('/console', headers={'Accept': 'text/html'})
        self.assertEqual(200, resp.status_code)
        return resp.get_data(as_text=True)

    def test_admin_is_offered_direct(self):
        page = self._page({'sub': 'alice', 'kerbside_admin': True})
        self.assertIn('/console/proxy/src1/console-1/console.vv', page)
        self.assertIn('/console/direct/src1/console-1/console.vv', page)

    def test_non_admin_is_not_offered_direct(self):
        page = self._page({'sub': 'bob', 'kerbside_admin': False})
        self.assertIn('/console/proxy/src1/console-1/console.vv', page)
        self.assertNotIn('/console/direct/', page)

    def test_proxied_only_console_is_not_offered_direct(self):
        page = self._page({'sub': 'alice', 'kerbside_admin': True})
        self.assertIn('/console/proxy/pve1/%s/console.vv' % PROXMOX_UUID, page)
        self.assertNotIn('/console/direct/pve1/', page)
        self.assertIn('/console/direct/src1/console-1/console.vv', page)


class KeystoneAuthVerifyTestCase(testtools.TestCase):
    """Both Keystone sessions made during login honour KEYSTONE_AUTH_VERIFY.

    The service session used for the group check used to take the
    keystoneauth default, so a private CA made login half-work (#456).
    """

    def setUp(self):
        super().setUp()
        api.app.config['TESTING'] = True
        self.client = api.app.test_client()

        self.keystone_session = mock.MagicMock()
        self.keystone_exceptions = mock.MagicMock()
        for name in ('Unauthorized', 'NotFound'):
            setattr(self.keystone_exceptions.http, name,
                    type(name, (Exception,), {}))
        self.keystone_exceptions.connection.SSLError = type(
            'SSLError', (Exception,), {})
        self.keystone_client = mock.MagicMock()
        for name, value in [
                ('KEYSTONE_V3', mock.MagicMock()),
                ('KEYSTONE_CLIENT', self.keystone_client),
                ('KEYSTONE_EXCEPTIONS', self.keystone_exceptions),
                ('KEYSTONE_SESSION', self.keystone_session)]:
            patch = mock.patch.object(api, name, value)
            patch.start()
            self.addCleanup(patch.stop)

        patch = mock.patch.object(
            api.config, 'KEYSTONE_AUTH_VERIFY', '/etc/kerbside/ca.pem')
        patch.start()
        self.addCleanup(patch.stop)

    def _login(self):
        return self.client.post(
            '/auth', json={'username': 'alice', 'password': 'sekrit'})

    def test_both_sessions_use_the_configured_verify(self):
        self._login()
        calls = self.keystone_session.Session.call_args_list
        self.assertEqual(2, len(calls))
        for call in calls:
            self.assertEqual('/etc/kerbside/ca.pem', call.kwargs['verify'])

    def test_ssl_error_listing_groups_is_reported(self):
        self.keystone_client.Client.return_value.groups.list.side_effect = \
            self.keystone_exceptions.connection.SSLError('bad cert')
        resp = self._login()
        self.assertEqual(500, resp.status_code)
        self.assertIn('Keystone SSL error', resp.get_data(as_text=True))


class VirtViewerFileTestCase(testtools.TestCase):
    """Every .vv this API issues is rendered in one place (issue #411)."""

    def setUp(self):
        super().setUp()
        for name, value in [
                ('PUBLIC_FQDN', 'kerbside.example.com'),
                ('PUBLIC_INSECURE_PORT', 5898),
                ('PUBLIC_SECURE_PORT', 5899),
                ('PROXY_HOST_SUBJECT', 'C=AU,O=Example,CN=Kerbside Proxy')]:
            patch = mock.patch.object(api.config, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def test_proxy_vv(self):
        resp = api._proxy_vv_response(
            {'token': 'a-token', 'session_id': 'sess-1',
             'expires': TOKEN_EXPIRES}, 'a desktop',
            '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n')

        self.assertEqual(200, resp.status_code)
        self.assertEqual(
            'application/x-virt-viewer;charset=UTF-8', resp.content_type)
        self.assertEqual(
            '[virt-viewer]\n'
            'type=spice\n'
            'host=kerbside.example.com\n'
            'port=5898\n'
            'tls-port=5899\n'
            'password=a-token\n'
            'delete-this-file=1\n'
            'ticket-valid-until=1730500000\n'
            'fullscreen=0\n'
            'title=a desktop via proxy session ID sess-1\n'
            'toggle-fullscreen=shift+f11\n'
            'release-cursor=shift+f12\n'
            'secure-attention=ctrl+alt+end\n'
            'enable-smartcard=1\n'
            'enable-usb-autoshare=1\n'
            'usb-filter=-1,-1,-1,-1,0\n'
            'tls-ciphers=DEFAULT\n'
            'ca=-----BEGIN CERTIFICATE-----\\nAAAA\\n'
            '-----END CERTIFICATE-----\\n\n'
            'host-subject=C=AU,O=Example,CN=Kerbside Proxy\n',
            resp.get_data(as_text=True))

    def test_absent_values_leave_their_keys_out(self):
        resp = api._vv_response(
            'hv1', 5900, None, '', None, 'a desktop direct connection', '')

        body = resp.get_data(as_text=True)
        keys = [line.split('=', 1)[0] for line in body.splitlines()[1:]]
        self.assertNotIn('tls-port', keys)
        self.assertNotIn('ca', keys)
        self.assertNotIn('host-subject', keys)
        # An empty password is a value, not an absence: a source with no
        # ticket still has the key, as it always has.
        self.assertIn('password=\n', body)

    def test_a_direct_vv_carries_no_ticket_valid_until(self):
        """The direct file's password is the hypervisor's own ticket, so
        its expiry is the source's rather than Kerbside's to state.

        A client which reads the key counts down to it and explains the
        disconnect by it, so a value that is not the enforcing server's is
        worse than none. oVirt reports one (backend_ticket_expires) and
        the shakenfist and openstack types report nothing, so the direct
        file leaves the key out until that is scoped on its own.
        """
        resp = api._vv_response(
            'hv1', 5900, 5901, 'a-ticket', None, 'a direct connection',
            'CN=hv1')

        self.assertNotIn('ticket-valid-until',
                         resp.get_data(as_text=True))

    def test_the_proxy_vvs_expiry_is_the_token_rows(self):
        """Not a constant and not computed here: the proxy checks the token
        against this very row, so the row's expiry is what it enforces."""
        for expires in (TOKEN_EXPIRES, TOKEN_EXPIRES + 4242):
            body = api._proxy_vv_response(
                {'token': 'a-token', 'session_id': 'sess-1',
                 'expires': expires}, 'a desktop', None
                ).get_data(as_text=True)

            self.assertIn('ticket-valid-until=%d\n' % expires, body)

    def test_an_unknown_key_is_refused(self):
        self.assertRaises(
            ValueError, api._render_vv, {'proxy': 'http://elsewhere'})

    # What a source's management plane may call a console, and so what
    # reaches a .vv's title (issue #661). Each would have ended the value,
    # started another key, or been read as an escape.
    HOSTILE_NAMES = [
        'desktop\nproxy=http://attacker.example.com:3128',
        'desktop\r\nhost=attacker.example.com',
        'C:\\Users\\desktop',
        'trailing backslash \\',
        ' leading space',
        'tab\there',
        'nul\x00and\x1bescape',
    ]

    @staticmethod
    def _gkeyfile_values(body):
        """Read a .vv the way GKeyFile does, without needing GLib.

        Split into lines first, then unescape each value, refusing an
        escape GKeyFile would refuse.
        """
        lines = body.split('\n')
        assert lines[0] == '[virt-viewer]'
        assert lines[-1] == ''
        values = {}
        for line in lines[1:-1]:
            key, raw = line.split('=', 1)
            assert key not in values, 'duplicate key %s' % key
            # GKeyFile drops the whitespace which leads a value.
            raw = raw.lstrip(' \t')
            out = []
            i = 0
            while i < len(raw):
                if raw[i] == '\\':
                    escape = raw[i + 1:i + 2]
                    out.append({'s': ' ', 'n': '\n', 't': '\t', 'r': '\r',
                                '\\': '\\'}[escape])
                    i += 2
                else:
                    out.append(raw[i])
                    i += 1
            values[key] = ''.join(out)
        return values

    def _vv_titled(self, title):
        return api._vv_response(
            'hv1', 5900, 5901, 'a-ticket', None, title, 'CN=hv1'
            ).get_data(as_text=True)

    def test_no_name_adds_a_key(self):
        for name in self.HOSTILE_NAMES:
            body = api._proxy_vv_response(
                {'token': 'a-token', 'session_id': 'sess-1',
                 'expires': TOKEN_EXPIRES}, name, None
                ).get_data(as_text=True)
            values = self._gkeyfile_values(body)

            self.assertEqual(
                [k for k in api.VIRTVIEWER_KEYS if k != 'ca'],
                list(values), repr(name))
            self.assertEqual('kerbside.example.com', values['host'])
            self.assertEqual('a-token', values['password'])

    def test_printable_names_survive_intact(self):
        for name in ['C:\\Users\\desktop', 'trailing backslash \\',
                     ' leading space', 'tab\there', 'line\nbreak',
                     'carriage\rreturn']:
            values = self._gkeyfile_values(self._vv_titled(name))
            self.assertEqual(name, values['title'])

    def test_other_control_characters_are_replaced(self):
        values = self._gkeyfile_values(self._vv_titled('nul\x00and\x1bescape'))
        self.assertEqual('nul\ufffdand\ufffdescape', values['title'])

    def test_a_replaced_control_character_is_logged_by_key(self):
        # A password which loses a byte is a credential the client will
        # fail with, so the replacement is logged, naming the key and
        # never the value.
        with mock.patch.object(api, 'LOG') as mock_log:
            api._vv_response(
                'hv1', 5900, None, 'sekrit\x07ticket', None, 'a desktop',
                None)

        mock_log.with_fields.assert_called_once_with({'key': 'password'})
        self.assertNotIn('sekrit', repr(mock_log.mock_calls))

    def test_a_clean_file_logs_nothing(self):
        # A name which already carries U+FFFD lost nothing to escaping.
        with mock.patch.object(api, 'LOG') as mock_log:
            self._vv_titled('a \ufffd desktop')

        mock_log.with_fields.assert_not_called()

    def test_the_ca_still_reads_back_as_the_pem(self):
        pem = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'
        body = api._vv_response(
            'hv1', 5900, 5901, 'a-ticket', pem, 'a desktop', None
            ).get_data(as_text=True)
        self.assertEqual(pem, self._gkeyfile_values(body)['ca'])

    @unittest.skipUnless(GLib, 'needs the GLib introspection bindings')
    def test_glib_reads_back_what_was_written(self):
        # The test above reads with a model of GKeyFile. This reads with
        # GKeyFile itself, which is what virt-viewer uses, where the
        # bindings are installed.
        for name in self.HOSTILE_NAMES:
            keyfile = GLib.KeyFile()
            body = self._vv_titled(name)
            keyfile.load_from_data(
                body, len(body.encode()), GLib.KeyFileFlags.NONE)

            # A direct .vv carries no ticket-valid-until: its password is
            # the hypervisor's ticket, whose expiry is the source's rather
            # than ours to report.
            self.assertEqual(
                [k for k in api.VIRTVIEWER_KEYS
                 if k not in ('ca', 'ticket-valid-until')],
                keyfile.get_keys('virt-viewer')[0], repr(name))
            self.assertEqual('hv1', keyfile.get_string('virt-viewer', 'host'))
            self.assertEqual(
                name.replace('\x00', '\ufffd').replace('\x1b', '\ufffd'),
                keyfile.get_string('virt-viewer', 'title'))
