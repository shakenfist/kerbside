#################################################################################
# DEAR FUTURE ME... The order of decorators on these API methods deeply deeply  #
# matters. We need to verify auth before anything, and we need to fetch things  #
# from the database before we make decisions based on those things. So remember #
# the outer decorator is executed first!                                        #
#################################################################################

import datetime
import flask
from flask_jwt_extended import (
    JWTManager, verify_jwt_in_request,
    create_access_token, set_access_cookies, unset_jwt_cookies)
from flask_jwt_extended.exceptions import (
    InvalidHeaderError, JWTDecodeError, NoAuthorizationError, WrongTokenError)
from flask_request_id import RequestID
import jwt as pyjwt
import flask_restful
import hmac
import importlib
import json
import os
import requests
import secrets
import unicodedata
import urllib.parse
from webargs import fields
from webargs.flaskparser import use_kwargs

from shakenfist_utilities import api as sf_api, logs

from kerbside.config import config
from kerbside.config import is_unconfigured
from kerbside import consoletoken
from kerbside import db
from kerbside import localauth
from kerbside import sf_token
from kerbside.sources import driver_class
from kerbside.sources import minting
from kerbside import util


# Setup logging
logging_config = util.configure_logging()
sf_api.configure_logging(**logging_config)
LOG, HANDLER = logs.setup(__name__, **logging_config)


print(f'PID {os.getpid()} API library logging: {sf_api.LOG}')


app = flask.Flask(__name__,
                  static_url_path='/static',
                  static_folder='%s/api/static' % os.path.dirname(__file__),
                  template_folder='%s/api/templates' % os.path.dirname(__file__))
RequestID(app)
api = flask_restful.Api(app, catch_all_404s=False)

# Use our handler to get SF log format (instead of gunicorn's handlers)
app.logger.handlers = [HANDLER]


def require_configured_auth_secret_seed(seed):
    """Refuse to serve the API with a JWT signing key anyone can know.

    AUTH_SECRET_SEED is the HS256 signing key for session JWTs, and
    verify_token() checks nothing but the signature and expiry. Left at
    its default it is a constant published in this source tree, so
    anyone could forge a session for any user (issue #131). A blank
    value is no better.

    This raises rather than exiting so that gunicorn reports the worker
    as having failed to boot and stops, instead of treating it as a
    clean exit and respawning it.
    """
    if is_unconfigured(seed):
        message = (
            'Refusing to start: AUTH_SECRET_SEED is unset, so session JWTs '
            'would be signed with a key anyone can know and could be forged '
            'for any user. Set it to a random value, for example with '
            '"openssl rand -hex 32".')
        LOG.error(message)
        raise RuntimeError(message)


# Configure JWT authentication
require_configured_auth_secret_seed(config.AUTH_SECRET_SEED)
app.config['JWT_SECRET_KEY'] = config.AUTH_SECRET_SEED


def configure_session_cookies(flask_app):
    """Set the attributes of the session cookies the web interface issues.

    NOTE(mikal): JWT_COOKIE_CSRF_PROTECT is already the
    flask-jwt-extended default, so setting it changes nothing today. It
    is pinned here anyway because the CSRF protection of every state
    changing endpoint rests on that default, and dependency upgrades land
    automatically -- a future flip of the library's default must not
    silently unprotect these routes. CsrfEnforcementTestCase asserts the
    protection itself.

    JWT_COOKIE_SAMESITE stops the browser sending the JWT cookie on
    cross-site subrequests, which is the <img src=...> vector described
    by issue #133. Lax rather than Strict because kerbside is linked to
    from other console UIs, and under Strict following such a link would
    land the operator on the login page.

    JWT_COOKIE_SECURE adds the Secure attribute to both session cookies,
    so a browser will not send them over plain HTTP even if something
    points it at an http:// URL for this host (issue #759). It follows
    API_COOKIE_SECURE, which defaults on.

    That is a setting rather than something read from the request because
    neither answer is available here. Behind a TLS-terminating reverse
    proxy -- the deployment the documentation recommends -- the browser
    speaks HTTPS while Kerbside is handed plain HTTP on loopback, and
    nothing is configured to forward the original scheme, so
    request.is_secure would say no for a deployment which is HTTPS to
    every browser it serves. Only the operator knows.

    This is a function so that a test can rebuild the configuration from
    a patched setting, rather than only being able to patch the Flask
    configuration this writes.
    """
    flask_app.config['JWT_COOKIE_CSRF_PROTECT'] = True
    flask_app.config['JWT_COOKIE_SAMESITE'] = 'Lax'
    flask_app.config['JWT_COOKIE_SECURE'] = config.API_COOKIE_SECURE


configure_session_cookies(app)

jwt = JWTManager(app)


# The exceptions raised when a request carries no usable session: the
# library's own (a missing token, an unreadable Authorization header, a
# token which decodes but is not a usable access token) and PyJWT's
# (expired, malformed, a signature which does not verify). Root.get asks
# about a session rather than requiring one, so it has to recognise all
# of them, not just the missing case.
#
# Deliberately an allowlist rather than JWTExtendedException, so that a
# refusal which is not about the session re-raises into the JSON path
# instead of becoming a login redirect and a logout. CSRFError is the
# one that matters today: a session which authenticated perfectly well
# and a POST which failed the double submit check must be answered with
# the 401 naming the CSRF problem, for a browser as much as for an API
# client, or an operator with a stale csrf_access_token cookie is logged
# out with no explanation and the matrix under "Destructive actions" in
# docs/development.md is false for text/html. The library's remaining
# exceptions need a blocklist, a fresh-token requirement, a user loader,
# a claims verifier or a query string token location, none of which
# kerbside configures; generic_wrapper answers all of them with a 401 if
# they ever appear. NoSessionTaxonomyTestCase refuses a library upgrade
# which adds one neither list has classified.
NO_SESSION = (
    NoAuthorizationError,
    InvalidHeaderError,
    JWTDecodeError,
    WrongTokenError,
    pyjwt.exceptions.PyJWTError,
)


# The pages send no security headers at all before this (issue #761).
# They render strings which come from the clouds kerbside talks to --
# console and source names, audit messages -- so Jinja's autoescaping
# was the only thing between a hostile name and markup injection, and
# nothing stopped an authenticated page being framed by another origin.
#
# default-src 'none' makes every kind of subresource an explicit
# decision, and everything kerbside serves is first party: the vendored
# sfui scripts and stylesheets, the logo, and fetches to its own routes.
#
# script-src and style-src take a per-response nonce rather than
# 'unsafe-inline' because the inline blocks are the point: the templates
# keep their scripts and <style> blocks inline on purpose
# (docs/development.md, "Template conventions"), and 'unsafe-inline' to
# permit them would permit an injected one too, which is the whole attack
# this is for.
#
# sfui's lit components style themselves through constructed
# stylesheets, which style-src does not police -- but only where
# adoptedStyleSheets exists. Where it does not, lit falls back to
# injecting a <style> element into the shadow root and nonces it from
# window.litNonce, which base.html sets, so that fallback is permitted
# too rather than leaving the components unstyled on that browser.
CSP = ("default-src 'none'; "
       "script-src 'self' 'nonce-%(nonce)s'; "
       "style-src 'self' 'nonce-%(nonce)s'; "
       "img-src 'self'; "
       "font-src 'self'; "
       "connect-src 'self'; "
       "form-action 'self'; "
       "base-uri 'none'; "
       "frame-ancestors 'none'")

# X-Frame-Options repeats what CSP's frame-ancestors already says, for
# a browser which honours only the older header. The other two are
# unconditional: there is nothing kerbside serves which should be
# sniffed as a type it did not declare, and nothing a referrer should
# leak a console uuid to.
SECURITY_HEADERS = {
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
}


def csp_nonce():
    """This response's nonce for its inline scripts and styles.

    Per response, and unpredictable, or it is no better than
    'unsafe-inline': an attacker who can guess it can label an injected
    script with it. Both callers come through here, so the markup and
    the header cannot disagree.

    Minted on demand rather than in a before_request read with a
    default, because there is no good value for that default: a
    before_request which short-circuited with a response -- RequestID
    is registered ahead of anything kerbside could add -- would leave
    the header saying 'nonce-', an invalid source expression a browser
    discards, and the templates emitting nonce="", which refuses every
    inline block on the page with nothing said anywhere.
    """
    nonce = flask.g.get('csp_nonce', None)
    if not nonce:
        nonce = secrets.token_urlsafe(16)
        flask.g.csp_nonce = nonce
    return nonce


@app.context_processor
def template_csp_nonce():
    """Hand the nonce to the templates, which label their own tags."""
    return {'csp_nonce': csp_nonce()}


@app.after_request
def add_security_headers(resp):
    resp.headers['Content-Security-Policy'] = CSP % {'nonce': csp_nonce()}
    for header, value in SECURITY_HEADERS.items():
        resp.headers[header] = value
    return resp


def wants_html():
    """Whether this request asked for a page rather than JSON.

    A request with no Accept header at all is treated as a browser,
    which is the convention every one of these endpoints has followed
    since they learnt to render HTML. curl and requests both send */*,
    so an API client is unaffected either way.
    """
    return flask.request.headers.get(
        'Accept', 'text/html').find('text/html') != -1


def session_cookie_will_be_discarded():
    """Whether the browser will throw the session cookie away.

    The one failure mode of api_cookie_secure an operator cannot
    diagnose from the browser: the login succeeds, the browser discards
    a Secure cookie which did not arrive over HTTPS, the next request
    arrives unauthenticated and the login page comes back with nothing
    said anywhere. The TLS-terminating reverse proxy case is the normal
    deployment and must not warn, so a request which says it was HTTPS
    at the proxy counts as secure here even though configure_session_cookies
    deliberately does not read it (a header a client can set must not
    decide whether the cookie is protected).
    """
    return (config.API_COOKIE_SECURE
            and not flask.request.is_secure
            and flask.request.headers.get('X-Forwarded-Proto', '') != 'https')


def clear_session_cookies(resp):
    """Clear the session cookies, if this request presented one.

    Only if it did: SameSite=Lax withholds the cookie from a cross site
    POST, so a hostile page which submits one at a protected route
    reaches the no-session path, and clearing unconditionally there
    would let it log an operator out of a session it never saw. Nothing
    is gained by clearing credentials which were not presented.
    """
    cookie = flask.current_app.config['JWT_ACCESS_COOKIE_NAME']
    if flask.request.cookies.get(cookie) is not None:
        unset_jwt_cookies(resp)
    return resp


def login_redirect():
    """Send a browser whose session has gone back to the login page.

    The cookies are cleared on the way out, so that "/" is reached
    without the session which was just refused.

    shakenfist_utilities' generic_wrapper already answers an expired or
    malformed JWT this way for a request which asked for HTML, which is
    why an operator whose session expired did land on the login page
    rather than on JSON. It does not do so for a *missing* one, the case
    an operator reaches by navigating to a page after their cookie was
    cleared or their session expired on another tab, and nothing in
    kerbside made the choice for itself.

    A GET carries the page it asked for as ?next=, so that logging in
    returns the operator there rather than to the source list.
    """
    target = '/'
    if flask.request.method == 'GET':
        query = flask.request.query_string.decode('utf-8', 'replace')
        target = '/?' + urllib.parse.urlencode(
            {'next': urllib.parse.quote(flask.request.path) + ('?' + query if query else '')})
    return clear_session_cookies(flask.redirect(target, code=302))


def safe_next(value):
    """Return value if it is a path on this site to go to after login.

    Anything else is None, so that ?next= cannot be an open redirect: a
    full URL, a scheme-relative //host, and the /\\host and tab or
    newline forms which browsers turn into //host, are all refused.
    """
    if not value or not value.startswith('/') or value.startswith('//'):
        return None
    if '\\' in value or any(ord(c) < 0x21 or ord(c) == 0x7f for c in value):
        return None
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme or parsed.netloc:
        return None
    return value


OPENSTACK_CLIENT = None

# The Keystone catalogue interfaces an OpenStack source may name.
OPENSTACK_INTERFACES = {'public', 'internal', 'admin'}

# NOTE(mikal): KEYSTONE_V3 is used as a marker for if _any_ of these globals
# are already initialized.
KEYSTONE_V3 = None
KEYSTONE_CLIENT = None
KEYSTONE_EXCEPTIONS = None
KEYSTONE_SESSION = None


# A decorator to protect endpoints which require authentication
def verify_token(func):
    def wrapper(*args, **kwargs):
        # Ensure there is a valid JWT with a correct signature. A request
        # for a page which has no usable session is sent to the login
        # page; anything else is re-raised for shakenfist_utilities'
        # generic_wrapper, which is what turns it into the JSON refusal
        # the API consumers and the CI lanes are written against (issue
        # #762).
        try:
            _, jwt_data = verify_jwt_in_request(
                False, False, False, ['headers', 'cookies'], True)
        except NO_SESSION:
            if wants_html():
                return login_redirect()
            raise

        # Keep the verified claims for session_is_admin() and
        # session_username()
        flask.g.jwt_claims = jwt_data
        return func(*args, **kwargs)
    return wrapper


def verify_bearer_token(func):
    """Like verify_token, but accepting only an Authorization header.

    For a GET which changes state: a browser attaches the session cookie
    to a cross-site top-level navigation, which SameSite=Lax allows, and
    CSRF protection only covers the methods which are not GET. A header
    is something no other site can make a browser send. A refusal is
    re-raised rather than sent to the login page, because that would
    clear the cookie it ignored, and so log an operator out from another
    site.
    """
    def wrapper(*args, **kwargs):
        _, jwt_data = verify_jwt_in_request(
            False, False, False, ['headers'], True)
        flask.g.jwt_claims = jwt_data
        return func(*args, **kwargs)
    return wrapper


def session_is_admin():
    """Whether the verified session belongs to a Kerbside administrator.

    Only a claim which is literally True counts, so a session minted before
    the claim existed is not an administrator.
    """
    return flask.g.get('jwt_claims', {}).get('kerbside_admin') is True


def session_username():
    """The user the verified session was issued to."""
    return flask.g.get('jwt_claims', {}).get('sub')


def proxied_only_sources():
    """The names of the sources which refuse direct consoles.

    A source type with no driver (openstack) is direct-capable as far as
    this is concerned: the direct handler does not refuse it either.
    """
    names = set()
    for s in db.get_sources():
        try:
            if not driver_class(s['type']).DIRECT_CONSOLES:
                names.add(s['name'])
        except KeyError:
            pass
    return names


class DateTimeEncoder(json.JSONEncoder):
    def default(self, value):
        if isinstance(value, datetime.datetime):
            return value.timestamp()
        else:
            return super().default(value)


def get_nav_items(current):
    base_navitems = [
        {
            'name': 'Sources',
            'href': '/source',
            'active': False
        },
        {
            'name': 'Consoles',
            'href': '/console',
            'active': False
        },
        {
            'name': 'Sessions',
            'href': '/session',
            'active': False
        }
    ]

    navitems = []
    for item in base_navitems:
        if item['name'] == current:
            item['active'] = True
        navitems.append(item)
    return navitems


class Root(sf_api.Resource):
    def get(self):
        # For API clients, we are just a static page here
        if not wants_html():
            resp = flask.Response(
                json.dumps({
                    'capabilities': [],
                    'result': 'ok'
                }, indent=4, sort_keys=True), mimetype='application/json')
            resp.status_code = 200
            return resp

        # Otherwise, we're either a login attempt, or should be redirected to
        # the web app.
        next_url = safe_next(flask.request.args.get('next')) or '/source'
        resp = None
        try:
            _, jwt_data = verify_jwt_in_request(
                False, False, False, ['headers', 'cookies'], True)
        except NO_SESSION:
            # Login request. Every no-session case lands here, not just
            # the missing one, because this is where verify_token sends
            # a browser whose session has gone. An expired cookie which
            # raised past this point used to reach the generic wrapper,
            # which redirected back to "/" again, so the login page
            # took a second round trip and arrived only because that
            # redirect cleared the cookie on its way (issue #762).
            resp = flask.Response(
                flask.render_template(
                    'login.html',
                    navitems=[], next_url=next_url,
                    refresh=False, when=datetime.datetime.now()),
                mimetype='text/html')
            resp.status_code = 200
            # Whatever was presented is of no further use, and leaving it
            # in the browser means every later navigation starts with the
            # same refusal. A request which presented nothing has nothing
            # to clear.
            clear_session_cookies(resp)

        if not resp:
            return flask.redirect(next_url, code=302)

        return resp


def session_response(username, is_admin, as_cookie):
    """Mint a session JWT for an authenticated user, and answer the login.

    Every login path ends here, so there is one place where the claim
    shape is decided.
    """
    # The user's Keystone token is deliberately not carried in the
    # JWT: nothing reads it, and a session cookie should not also be
    # a Keystone credential.
    access_token = create_access_token(
        identity=username,
        additional_claims={
            'iss': config.PUBLIC_FQDN,
            'kerbside_admin': is_admin
        },
        expires_delta=datetime.timedelta(minutes=config.API_TOKEN_DURATION))

    result = {
        'expires_in': config.API_TOKEN_DURATION * 60
    }
    if as_cookie:
        if session_cookie_will_be_discarded():
            LOG.with_fields({
                'request-id': flask.request.environ.get(
                    'FLASK_REQUEST_ID', 'none'),
                }).warning(
                'Issuing a Secure session cookie to a login which '
                'arrived over plain HTTP; the browser will discard it '
                'and the operator will be returned to the login page. '
                'Set api_cookie_secure = false if this deployment '
                'really is served over HTTP, or terminate TLS in front '
                'of kerbside and pass X-Forwarded-Proto.')

        resp = flask.Response(
            json.dumps(result, indent=4, sort_keys=True),
            mimetype='application/json')
        set_access_cookies(resp, access_token)
    else:
        result.update({
            'access_token': access_token,
            'token_type': 'Bearer'
        })
        resp = flask.Response(
            json.dumps(result, indent=4, sort_keys=True),
            mimetype='application/json')

    resp.status_code = 200
    return resp


class Auth(sf_api.Resource):
    def post(self, username=None, password=None, as_cookie=False):
        # Validate arguments
        if (not isinstance(username, str) or not isinstance(password, str)
                or not username or not password):
            return sf_api.error(400, 'bad request')

        if config.LOCAL_ADMIN_USERNAME:
            # The hash is checked whatever the username, so that the time a
            # refusal takes does not say whether the local account exists.
            password_ok = localauth.verify_password(
                password, config.LOCAL_ADMIN_PASSWORD_HASH)
            if hmac.compare_digest(username.encode('utf-8'),
                                   config.LOCAL_ADMIN_USERNAME.encode('utf-8')):
                log = LOG.with_fields({
                    'user': username,
                    'remote': flask.request.remote_addr})
                if not password_ok:
                    log.warning('Local administrator login refused')
                    return sf_api.error(401, 'unauthorized')
                log.info('Local administrator logged in')
                return session_response(username, True, as_cookie)

        if is_unconfigured(config.KEYSTONE_AUTH_URL):
            return sf_api.error(401, 'unauthorized')

        global KEYSTONE_V3
        global KEYSTONE_CLIENT
        global KEYSTONE_EXCEPTIONS
        global KEYSTONE_SESSION

        if not KEYSTONE_V3:
            try:
                KEYSTONE_V3 = importlib.import_module(
                    'keystoneauth1.identity.v3')
                KEYSTONE_CLIENT = importlib.import_module(
                    'keystoneclient.v3.client')
                KEYSTONE_EXCEPTIONS = importlib.import_module(
                    'keystoneauth1.exceptions')
                KEYSTONE_SESSION = importlib.import_module(
                    'keystoneauth1.session')
            except Exception as e:
                LOG.error(f'Failed to import Keystone v3: {e}')
                return sf_api.error(500, 'Keystone setup failure')

        service_auth = KEYSTONE_V3.Password(
            auth_url=config.KEYSTONE_AUTH_URL,
            username=config.KEYSTONE_SERVICE_AUTH_USER,
            password=config.KEYSTONE_SERVICE_AUTH_PASSWORD,
            project_name=config.KEYSTONE_SERVICE_AUTH_PROJECT,
            user_domain_id=config.KEYSTONE_SERVICE_AUTH_USER_DOMAIN_ID,
            project_domain_id=config.KEYSTONE_SERVICE_AUTH_PROJECT_DOMAIN_ID)
        # Both sessions talk to the same Keystone, so both honour the
        # operator's trust configuration.
        service_session = KEYSTONE_SESSION.Session(
            auth=service_auth,
            verify=config.KEYSTONE_AUTH_VERIFY)
        service_keystone = KEYSTONE_CLIENT.Client(session=service_session)

        # Authenticate the user. Unscoped: the authorisation decision is
        # the group membership checked below, so asking for a project
        # would only refuse users with no role on it (issue #612).
        try:
            user_auth = KEYSTONE_V3.Password(
                auth_url=config.KEYSTONE_AUTH_URL,
                username=username,
                password=password,
                user_domain_id=config.KEYSTONE_USER_DOMAIN_ID)
            user_session = KEYSTONE_SESSION.Session(
                auth=user_auth,
                verify=config.KEYSTONE_AUTH_VERIFY)
            user_id = user_session.get_user_id()
        except KEYSTONE_EXCEPTIONS.http.Unauthorized:
            return sf_api.error(401, 'unauthorized')
        except (
                requests.exceptions.SSLError,
                KEYSTONE_EXCEPTIONS.connection.SSLError
                ) as e:
            LOG.error(
                'SSL error while communicating with Keystone for auth '
                f'with verify={config.KEYSTONE_AUTH_VERIFY}: {e}')
            return sf_api.error(500, 'Keystone SSL error')

        # Ensure the user is in the correct group, then require that the
        # user be in that group
        try:
            group = None
            admin_group = None
            for g in service_keystone.groups.list():
                if g.name == config.KEYSTONE_ACCESS_GROUP:
                    group = g
                if (config.KEYSTONE_ADMIN_GROUP and
                        g.name == config.KEYSTONE_ADMIN_GROUP):
                    admin_group = g
            if not group:
                return sf_api.error(500, 'service group not found')

            service_keystone.users.check_in_group(user_id, group.id)
        except KEYSTONE_EXCEPTIONS.http.NotFound:
            return sf_api.error(401, 'unauthorized')
        except (
                requests.exceptions.SSLError,
                KEYSTONE_EXCEPTIONS.connection.SSLError
                ) as e:
            LOG.error(
                'SSL error while communicating with Keystone as the service '
                f'user with verify={config.KEYSTONE_AUTH_VERIFY}: {e}')
            return sf_api.error(500, 'Keystone SSL error')

        # Administrators are an optional extra privilege, so a configured
        # admin group which cannot be found withholds that privilege rather
        # than refusing the login.
        user_is_admin = False
        if config.KEYSTONE_ADMIN_GROUP:
            if not admin_group:
                LOG.with_fields({
                    'group': config.KEYSTONE_ADMIN_GROUP
                    }).error('Configured Keystone admin group not found')
            else:
                try:
                    service_keystone.users.check_in_group(
                        user_id, admin_group.id)
                    user_is_admin = True
                except KEYSTONE_EXCEPTIONS.http.NotFound:
                    pass
                except (
                        requests.exceptions.SSLError,
                        KEYSTONE_EXCEPTIONS.connection.SSLError
                        ) as e:
                    LOG.error(
                        'SSL error while communicating with Keystone as the '
                        'service user with '
                        f'verify={config.KEYSTONE_AUTH_VERIFY}: {e}')
                    return sf_api.error(500, 'Keystone SSL error')

        return session_response(username, user_is_admin, as_cookie)

    def delete(self):
        resp = flask.Response(
            json.dumps({'result': 'ok'}, indent=4, sort_keys=True),
            mimetype='application/json')
        unset_jwt_cookies(resp)
        resp.status_code = 200
        return resp


class Consoles(sf_api.Resource):
    @verify_token
    def get(self):
        if wants_html():
            resp = flask.Response(
                flask.render_template(
                    'consoles.html', consoles=db.get_consoles(),
                    navitems=get_nav_items('Consoles'),
                    refresh=True, when=datetime.datetime.now(),
                    is_admin=session_is_admin(),
                    proxied_only_sources=proxied_only_sources()),
                mimetype='text/html')
        else:
            # No ticket to strip here: db.get_consoles() returns only
            # CONSOLE_PUBLIC_FIELDS unless a caller asks otherwise.
            resp = flask.Response(
                json.dumps(db.get_consoles(include_audit=False), indent=4,
                           sort_keys=True, cls=DateTimeEncoder),
                mimetype='application/json')
        resp.status_code = 200
        return resp


class Console(sf_api.Resource):
    @verify_token
    def get(self, source=None, uuid=None):
        # This is a REST API only call
        console = db.get_console(source, uuid, detailed=True)
        if not console:
            return sf_api.error(404, 'console not found')

        resp = flask.Response(
            json.dumps(console, indent=4, sort_keys=True, cls=DateTimeEncoder),
            mimetype='application/json')
        resp.status_code = 200
        return resp


class ConsolesAudit(sf_api.Resource):
    get_args = {
        'limit': fields.Int(load_default=20)
    }

    @verify_token
    @use_kwargs(get_args, location='query')
    def get(self, source=None, uuid=None, limit=20):
        if wants_html():
            resp = flask.Response(
                flask.render_template(
                    'audit.html', console=db.get_console(source, uuid),
                    total_events=db.count_audit_events(source, uuid),
                    events=db.get_audit_events(source, uuid, limit=limit),
                    navitems=get_nav_items('Consoles'),
                    refresh=True, when=datetime.datetime.now()),
                mimetype='text/html')
        else:
            out = {
                'total': db.count_audit_events(source, uuid),
                'audit': db.get_audit_events(source, uuid, limit=limit)
            }
            resp = flask.Response(
                json.dumps(out, indent=4, sort_keys=True, cls=DateTimeEncoder),
                mimetype='application/json')
        resp.status_code = 200
        return resp


# The best documentation I can find for the format of this file and the various
# fields is this source code:
# https://gitlab.com/virt-viewer/virt-viewer/-/blob/master/src/virt-viewer-file.c
#
# Every .vv this API issues is rendered by _vv_response() from these keys, in
# this order. A key whose value is None is left out of the file.
#
# ticket-valid-until is ryll's extension, not part of the standard format
# (docs/spice/console-vv-extensions.md). virt-viewer ignores a key it does
# not know, so it costs clients which do not read it nothing.
VIRTVIEWER_KEYS = (
    'type', 'host', 'port', 'tls-port', 'password', 'delete-this-file',
    'ticket-valid-until', 'fullscreen', 'title', 'toggle-fullscreen',
    'release-cursor', 'secure-attention', 'enable-smartcard',
    'enable-usb-autoshare', 'usb-filter', 'tls-ciphers', 'ca',
    'host-subject')

VIRTVIEWER_FIXED = {
    'type': 'spice',
    'delete-this-file': 1,
    'fullscreen': 0,
    'toggle-fullscreen': 'shift+f11',
    'release-cursor': 'shift+f12',
    'secure-attention': 'ctrl+alt+end',
    'enable-smartcard': 1,
    'enable-usb-autoshare': 1,
    'usb-filter': '-1,-1,-1,-1,0',
    'tls-ciphers': 'DEFAULT',
}


def _vv_ca_cert():
    """Return this deployment's CA certificate for a .vv, or None.

    None means no CA is configured, and the .vv then carries no ca= key,
    leaving the client to its own trust store. Read it before minting
    anything for the request: a failure here must not leave a console
    token or a spent single-use jti behind it.
    """
    if not config.CACERT_PATH:
        return None
    with open(config.CACERT_PATH) as f:
        return f.read()


# GKeyFile's escapes for a string value. Anything else after a backslash is
# an invalid escape, which makes g_key_file_get_string() fail outright.
_GKEYFILE_ESCAPES = {'\\': '\\\\', '\n': '\\n', '\r': '\\r', '\t': '\\t'}


def _vv_escape(value):
    """Escape a value for a .vv file.

    virt-viewer reads a .vv with GKeyFile, which splits the file into
    lines before it reads any value, and then unescapes each value it is
    asked for as a string. So a newline in a value would end it and start
    another key, and a backslash is the start of an escape sequence, not a
    character. Every value is escaped as GKeyFile expects, which keeps the
    file's structure ours whatever a value holds: a console name is
    whatever its source's management plane says it is (issue #661).
    GKeyFile also strips leading whitespace from a value, which \\s keeps,
    and has no escape for any other control character, so those are
    replaced: they have no business in any value this file carries.
    """
    out = []
    for i, ch in enumerate(str(value)):
        if ch in _GKEYFILE_ESCAPES:
            out.append(_GKEYFILE_ESCAPES[ch])
        elif ch == ' ' and i == 0:
            out.append('\\s')
        elif unicodedata.category(ch) == 'Cc':
            out.append('\ufffd')
        else:
            out.append(ch)
    return ''.join(out)


def _render_vv(values):
    """Render a .vv file from a dict of the variable keys' values.

    This is the only place a value enters the file, so it is the only
    place one is escaped; callers pass values as they are. A value which
    loses a control character to escaping is logged by key, never by
    value: for the password, it is a credential the client will now fail
    to authenticate with.
    """
    merged = dict(VIRTVIEWER_FIXED)
    merged.update(values)
    unknown = set(merged) - set(VIRTVIEWER_KEYS)
    if unknown:
        raise ValueError('unknown virt-viewer keys: %s' % sorted(unknown))

    lines = ['[virt-viewer]']
    for key in VIRTVIEWER_KEYS:
        value = merged.get(key)
        if value is None:
            continue
        escaped = _vv_escape(value)
        if escaped.count('\ufffd') > str(value).count('\ufffd'):
            LOG.with_fields({'key': key}).warning(
                'Replaced control characters in a virt-viewer value')
        lines.append('%s=%s' % (key, escaped))
    return '\n'.join(lines) + '\n'


def _vv_response(host, port, tls_port, password, ca_cert, title,
                 host_subject, ticket_valid_until=None):
    """Build the HTTP response carrying a .vv file.

    ticket_valid_until is the unix timestamp at which the password stops
    being accepted, or None to leave the key out. It must be the expiry
    the server that will check the password actually enforces: a client
    which reads it counts down to it and explains the disconnect by it, so
    a value that does not match the server is worse than no value.
    """
    vv = _render_vv({
        'host': host,
        'port': port,
        'tls-port': tls_port,
        'password': password,
        'ticket-valid-until': ticket_valid_until,
        'title': title,
        'ca': ca_cert,
        'host-subject': host_subject or None,
    })
    resp = flask.Response(vv, mimetype='application/x-virt-viewer;charset=UTF-8')
    resp.status_code = 200
    return resp


def _proxy_vv_response(token_row, display_name, ca_cert):
    """The .vv for a session through this deployment's proxy.

    Every route which issues a proxied console -- the web UI, Nova's token
    exchange and Shaken Fist's -- answers with this, so the file is the
    same whichever route minted the session.

    The password here is the console token, and Kerbside itself is the
    server that will refuse it: the proxy checks it against this very row,
    so the token's own expiry is the expiry to report and producer and
    enforcer match by construction. That is not so for the direct .vv,
    whose password is the hypervisor's ticket, so it carries no
    ticket-valid-until; see docs/spice/console-vv-extensions.md.
    """
    return _vv_response(
        config.PUBLIC_FQDN, config.PUBLIC_INSECURE_PORT,
        config.PUBLIC_SECURE_PORT, token_row['token'], ca_cert,
        '%s via proxy session ID %s' % (display_name, token_row['session_id']),
        config.PROXY_HOST_SUBJECT, ticket_valid_until=token_row['expires'])


class ConsolesDirectVirtViewer(sf_api.Resource):
    # A source which mints tickets has its console's SPICE password
    # replaced here, dropping live sessions, so a GET answers only a
    # Bearer token and the web UI posts with its cookie and the CSRF
    # header instead (issue #865). The proxied .vv is split the same way
    # for the same reason (issue #319).
    @verify_bearer_token
    def get(self, source=None, uuid=None):
        return self._issue(source, uuid)

    @verify_token
    def post(self, source=None, uuid=None):
        return self._issue(source, uuid)

    def _issue(self, source, uuid):
        # get_console keys on uuid alone (issue #468), so a row is only
        # this console if its source matches the one in the URL. Without
        # this check the audit events below would be filed under whatever
        # source the caller typed, where no console's audit trail shows them.
        c = db.get_console(source, uuid)
        if c and c.get('source') != source:
            c = None

        # A direct .vv carries the hypervisor's own SPICE ticket and points
        # the client past the proxy, so only administrators may have one
        # (issue #134). Refuse before acquiring a ticket. The refusal is
        # audited only against a console which exists, so it cannot create
        # orphan rows; like the proxy .vv, which records a token per
        # request, it is otherwise one row per authenticated request.
        # The response is the same 403 either way.
        if not session_is_admin():
            if c:
                db.add_audit_event(
                    source, uuid, None, None, None, None,
                    'Refused direct console credential to non-administrator '
                    '%s' % session_username())
            return sf_api.error(
                403, 'direct console access requires an administrator')

        if not c:
            return sf_api.error(404, 'console not found')

        s = db.get_source(source)
        if not s:
            return sf_api.error(404, 'source not found')

        # The dict the .vv file is built from. It is the public read
        # except in the static branch below, which replaces it with
        # its own snapshot so that every field in the file comes from
        # one read of the row. c stays public throughout and is what
        # the log line uses.
        vv_console = c

        # Acquire the ticket for embedding in the .vv file.  The
        # static driver persists its ticket at enumeration time; read
        # it back from the Console DB row.  A source which mints tickets
        # (oVirt) is asked for a fresh one on every request.  All other
        # types (shakenfist, openstack) use an empty string here.
        try:
            driver = driver_class(s['type'])
        except KeyError:
            # openstack has no driver, and mints nothing.
            driver = None

        # A source whose consoles are reachable only through the proxy
        # would get a .vv naming nothing dialable, and minting for it
        # would replace the password a proxied session's next channel
        # still expects. Refuse before the secrets are read or a ticket
        # is minted.
        if driver and not driver.DIRECT_CONSOLES:
            db.add_audit_event(
                source, uuid, None, None, None, None,
                'Refused direct console for a proxied-only source to %s'
                % session_username())
            return sf_api.error(
                409, 'this source offers proxied consoles only')

        # A .vv naming no host or no port is one virt-viewer can only fail
        # on, on the client, where the operator sees nothing. A console may
        # lack either port -- an oVirt console can be TLS only -- but not
        # both. Refuse before a ticket is minted for it.
        if not (c['hypervisor'] or c['hypervisor_ip']) or \
                not (c['insecure_port'] or c['secure_port']):
            LOG.with_fields({'source': source, 'uuid': uuid}).warning(
                'Refused direct console with no connect target')
            return sf_api.error(409, 'console has no direct connect target')

        # Before the mint below: minting replaces the console's SPICE
        # password, so a CA read failing after it would not be harmless.
        ca_cert = _vv_ca_cert()

        if s['type'] == 'static':
            # The persisted ticket is this console's SPICE password, so
            # it is read in the one branch which puts it in the .vv file
            # and nowhere else. c itself stays public, which is why the
            # log line below needs no scrubbing step.
            authed_console = db.get_console(source, uuid, include_secrets=True)
            if not authed_console:
                return sf_api.error(404, 'console not found')
            # Ports, host subject and ticket all come from this one
            # read. Mixing them with c would let a discovery pass
            # interleave between the two reads and emit a file pairing
            # a fresh ticket with stale ports, or the reverse.
            vv_console = authed_console
            ticket = authed_console.get('ticket') or ''
        elif driver and driver.MINTS_TICKETS:
            # Authenticating to the source to mint is the only thing in
            # this handler which is entitled to the source secrets, so it
            # is the only thing which asks for them. s itself stays
            # public, which is why the log line below needs no scrubbing
            # step.
            authed = db.get_source(source, include_secrets=True)
            if not authed:
                return sf_api.error(404, 'source not found')

            # The ticket in a direct .vv has to last from download until
            # the client connects, which is the gap a proxied .vv's
            # console token covers, so it is given the same lifetime. The
            # mint is bounded as a whole, so a source which stalls cannot
            # hold this web worker indefinitely.
            lifetime = config.CONSOLE_TOKEN_DURATION * 60
            try:
                ticket = minting.mint_with_deadline(
                    driver, authed, c['uuid'], lifetime,
                    minting.MINT_DEADLINE).ticket
            except minting.SourceErrored:
                return sf_api.error(404, 'source error')
            except Exception as e:
                # The class name only: an API client's exception can
                # quote the request or response it failed on.
                LOG.with_fields({
                    'source': c['source'],
                    'uuid': c['uuid'],
                    'error': type(e).__name__
                    }).warning('Console ticket mint failed')
                return sf_api.error(502, 'console ticket unavailable')
        else:
            ticket = ''

        node = vv_console['hypervisor']
        if not node:
            node = vv_console['hypervisor_ip']

        # Both dicts are public, so either could be splatted here
        # without disclosing a credential. They are not, for a reason
        # which outlives this change: s carries ca_cert, a multi
        # kilobyte PEM, and this line is emitted on every request.
        # Naming the fields also keeps the line stable if
        # SOURCE_PUBLIC_FIELDS or CONSOLE_PUBLIC_FIELDS grows later.
        LOG.with_fields({
            'source': c['source'],
            'uuid': c['uuid'],
            'hypervisor': c['hypervisor'],
            'type': s['type']
            }).info(
            'Providing virt-viewer direct configuration for console')
        db.add_audit_event(
            source, uuid, None, None, None, None,
            'Issued direct hypervisor credential, bypassing the proxy, to %s'
            % session_username())

        return _vv_response(
            node, vv_console['insecure_port'], vv_console['secure_port'] or None,
            ticket, ca_cert, '%s direct connection' % vv_console['name'],
            vv_console['host_subject'])


class ConsolesProxyVirtViewer(sf_api.Resource):
    # Minting a console token changes state, so a GET answers only a
    # Bearer token, and the web UI posts with its cookie and the CSRF
    # header instead (issue #319).
    @verify_bearer_token
    def get(self, source=None, uuid=None):
        return self._mint(source, uuid)

    @verify_token
    def post(self, source=None, uuid=None):
        return self._mint(source, uuid)

    def _mint(self, source, uuid):
        s = db.get_source(source)
        if not s:
            return sf_api.error(404, 'source not found')

        c = db.get_console(source, uuid)
        if not c:
            return sf_api.error(404, 'console not found')

        ca_cert = _vv_ca_cert()

        # A proxied .vv carries a console token, never a hypervisor
        # ticket, so this handler neither reads nor writes a ticket for
        # any source type, and never needs the source's credentials. The
        # proxy fetches the ticket when a channel connects: a static
        # source's is the one the maintenance pass keeps on the console
        # row, and a source which mints tickets is asked for one for the
        # session's first channel (AuthorizeConnection in
        # kerbside/rpc/servicer.py).
        token = consoletoken.create_token(source, uuid)
        return _proxy_vv_response(token, c['name'], ca_cert)


class ConsolesTerminate(sf_api.Resource):
    @verify_token
    def post(self, source=None, uuid=None):
        tokens = []
        for token in db.get_tokens_by_console(source, uuid):
            db.terminate_session(
                token['session_id'], token['source'], token['uuid'],
                reason='console terminated by request')
            tokens.append(token['token'])

        if wants_html():
            return flask.redirect('/console', code=302)

        resp = flask.Response(
            json.dumps(
                {
                    'result': 'ok',
                    'tokens': tokens
                }, indent=4, sort_keys=True),
            mimetype='application/json')
        resp.status_code = 200
        return resp


class NovaToken(sf_api.Resource):
    get_args = {
        'token': fields.String()
    }

    # No token verification because this route uses an external token from
    # OpenStack Nova.
    @use_kwargs(get_args, location='query')
    def get(self, token=None):
        if not token:
            return sf_api.error(401, 'token absent')

        global OPENSTACK_CLIENT
        global KEYSTONE_V3
        global KEYSTONE_EXCEPTIONS
        global KEYSTONE_SESSION

        if not OPENSTACK_CLIENT:
            try:
                OPENSTACK_CLIENT = importlib.import_module('openstack')
            except Exception as e:
                LOG.error(f'Failed to import OpenStack client: {e}')
                return sf_api.error(
                    500, 'OpenStack client setup failure')

        if not KEYSTONE_V3:
            try:
                KEYSTONE_V3 = importlib.import_module(
                    'keystoneauth1.identity.v3')
                KEYSTONE_CLIENT = importlib.import_module(             # noqa F841
                    'keystoneclient.v3.client')
                KEYSTONE_EXCEPTIONS = importlib.import_module(
                    'keystoneauth1.exceptions')
                KEYSTONE_SESSION = importlib.import_module(
                    'keystoneauth1.session')
            except Exception as e:
                LOG.error(f'Failed to import Keystone v3: {e}')
                return sf_api.error(500, 'Keystone setup failure')

        with open(config.SOURCES_PATH) as f:
            sources = util.load_sources(f)
            for source in sources:
                if source['type'] != 'openstack':
                    continue
                log = LOG.with_fields({'source': source['source']})

                verify = source.get('verify')
                if verify is None:
                    verify = True
                elif isinstance(verify, bool):
                    ...
                elif isinstance(verify, str):
                    verify_lower = verify.lower()
                    if verify_lower == 'true':
                        verify = True
                    elif verify_lower == 'false':
                        verify = False
                else:
                    log.error(
                        f'Unsupported type {type(verify)} for the verify '
                        'value of an openstack source')
                    return sf_api.error(500, 'Source configuration error')

                # The catalogue interface every service on this connection is
                # resolved on. Kerbside is a control plane service and already
                # has to sit on the management network to reach the compute
                # nodes, so internal is the default; public is for a Kerbside
                # outside the cloud it is brokering.
                interface = source.get('interface', 'internal')
                if interface not in OPENSTACK_INTERFACES:
                    log.error(
                        f'Interface {interface!r} of an openstack source is '
                        f'not one of {sorted(OPENSTACK_INTERFACES)}')
                    return sf_api.error(500, 'Source configuration error')

                try:
                    auth = KEYSTONE_V3.Password(
                        auth_url=source['url'],
                        username=source['username'],
                        password=source['password'],
                        project_name=source['project_name'],
                        user_domain_id=source['user_domain_id'],
                        project_domain_id=source['project_domain_id'])
                    conn = OPENSTACK_CLIENT.connection.Connection(
                        session=KEYSTONE_SESSION.Session(
                            auth=auth,
                            verify=verify),
                        interface=interface)
                    details = conn.compute.validate_console_auth_token(token)
                except OPENSTACK_CLIENT.exceptions.NotFoundException:
                    continue
                except (
                        requests.exceptions.SSLError,
                        KEYSTONE_EXCEPTIONS.connection.SSLError
                        ) as e:
                    log.error(
                        'SSL error while communicating with Keystone using '
                        f'verify={verify}: {e}')
                    return sf_api.error(500, 'Keystone SSL error')

                if not details:
                    continue

                instance_uuid = details.instance_uuid
                ca_cert = _vv_ca_cert()

                # Configure the console, given OpenStack does not do instance
                # scraping in advance.
                try:
                    db.add_console(
                        uuid=instance_uuid,
                        source=source['source'],
                        hypervisor=details['host'],
                        insecure_port=details['port'],
                        secure_port=details['tls_port']
                    )
                except db.InvalidConsole as e:
                    LOG.with_fields({
                        'source': source['source'],
                        'uuid': instance_uuid,
                        'field': e.field
                        }).error('Nova returned an invalid connect target')
                    return sf_api.error(502, 'invalid console details from source')
                token = consoletoken.create_token(
                    source['source'], instance_uuid)
                return _proxy_vv_response(token, instance_uuid, ca_cert)

        return sf_api.error(404, 'nova token not found')


class SfToken(sf_api.Resource):
    get_args = {
        'token': fields.String()
    }

    # No token verification because this route uses an external token minted
    # and signed by Shaken Fist. Verification is an offline Ed25519 signature
    # check (kerbside/sf_token.py), never a kerbside/Keystone callback -- so
    # this route deliberately carries no @verify_token decorator.
    @use_kwargs(get_args, location='query')
    def get(self, token=None):
        if not token:
            return sf_api.error(401, 'token absent')

        # Verify the token entirely offline. On any typed failure log the
        # reason and return a distinct 401. The token string is never placed
        # in the message or in a log line.
        #
        # These rejections are deliberately NOT audit events. This route is
        # unauthenticated by design -- the Shaken Fist JWT is the credential
        # -- and every rejection below happens before any signature check,
        # so anyone at all can drive one with a single round trip and no
        # credential. Nothing reaps audit_events (main.py reaps console
        # tokens, jtis and session terminations, and nothing else), and
        # kerbside has no rate limiting, so a row per rejection is an
        # unbounded unauthenticated write: it fills the table at tens of
        # millions of rows a day, drags down the per-console ordered LIMIT
        # 20 audit scan get_consoles() does, and eventually exhausts the
        # database volume -- taking console access down with it, including
        # the operator break-glass path. Do not reintroduce the write
        # without also reaping the table.
        #
        # Little is lost. These rows were written against the placeholder
        # ('sf-console', '-') precisely because nothing here is trustworthy
        # enough to attribute them to. The rejections BELOW that do have
        # real attribution -- a verified source and console uuid, on an
        # unknown console or a replayed jti -- remain audit events.
        def _reject_pre_verify(reason):
            LOG.with_fields({'reason': reason}).info(
                'Rejected Shaken Fist console token before verification')

        try:
            claims = sf_token.verify_sf_token(token)
        except sf_token.Malformed:
            _reject_pre_verify('malformed token')
            return sf_api.error(401, 'malformed token')
        except sf_token.UnknownKid:
            _reject_pre_verify('unknown signing key')
            return sf_api.error(401, 'unknown signing key')
        except sf_token.BadSignature:
            _reject_pre_verify('invalid token signature')
            return sf_api.error(401, 'invalid token signature')
        except sf_token.Expired:
            _reject_pre_verify('token expired')
            return sf_api.error(401, 'token expired')
        except sf_token.WrongAudience:
            _reject_pre_verify('token audience rejected')
            return sf_api.error(401, 'token audience rejected')
        except sf_token.NotYetValid:
            # Named separately from 'invalid token signature' because the
            # cause is the minting host's clock and this host's
            # disagreeing by more than the skew allowance, not a key
            # (#619). Reporting it as a signature failure sent an
            # operator looking for a stale cached key.
            _reject_pre_verify('token is not valid yet')
            return sf_api.error(401, 'token is not valid yet')
        except sf_token.SfTokenError:
            # Safety net for any future SfTokenError subclass.
            _reject_pre_verify('token rejected')
            return sf_api.error(401, 'token rejected')

        # Single-use replay fast-path: reject a jti we have already recorded.
        # This is a read and does not consume the token, so it is safe to run
        # before the console lookup.
        if db.sf_token_jti_exists(claims['jti']):
            db.add_audit_event(
                claims['source'], claims['sub'], None, None, None, None,
                'Rejected Shaken Fist console token: token already used')
            return sf_api.error(401, 'token already used')

        # Look the console up BEFORE consuming the jti. Shaken Fist consoles
        # are scraped (every 60s), never created here, and a token outlives a
        # scrape gap -- so a valid token for a not-yet-scraped console must
        # 404 WITHOUT burning its single-use jti, leaving a later retry able
        # to succeed once the console appears. The lookup is keyed on the
        # source whose key verified the token as well as the uuid, so another
        # source publishing the same uuid cannot answer it.
        c = db.get_console(claims['source'], claims['sub'])
        if c is None:
            db.add_audit_event(
                claims['source'], claims['sub'], None, None, None, None,
                'Rejected Shaken Fist console token: console not found')
            return sf_api.error(404, 'console not found')

        # Read the CA certificate before consuming the jti, for the same
        # reason the console lookup comes first: a failure here must leave
        # the token unspent, or the retry after the fault is fixed is
        # refused as a replay.
        ca_cert = _vv_ca_cert()

        # Now that there is a console to issue for, consume the jti. The
        # insert's ReusedJti (primary-key collision) is the authoritative
        # guard for the concurrent double-exchange race.
        try:
            db.add_sf_token_jti(claims['jti'], claims['exp'])
        except db.ReusedJti:
            db.add_audit_event(
                claims['source'], claims['sub'], None, None, None, None,
                'Rejected Shaken Fist console token: token already used')
            return sf_api.error(401, 'token already used')

        # Issue exactly as the Nova path does: mint a kerbside consoletoken and
        # build the proxy .vv from kerbside config, never from the token.
        token_row = consoletoken.create_token(claims['source'], claims['sub'])

        db.add_audit_event(
            claims['source'], claims['sub'], token_row['session_id'],
            None, None, None, 'Shaken Fist console token exchanged')
        return _proxy_vv_response(token_row, claims['sub'], ca_cert)


class Sessions(sf_api.Resource):
    @verify_token
    def get(self):
        if wants_html():
            resp = flask.Response(
                flask.render_template(
                    'sessions.html', sessions=db.get_sessions(),
                    navitems=get_nav_items('Sessions'),
                    refresh=True, when=datetime.datetime.now()),
                mimetype='text/html')
        else:
            resp = flask.Response(
                json.dumps(db.get_sessions(), indent=4, sort_keys=True,
                           cls=DateTimeEncoder),
                mimetype='application/json')
        resp.status_code = 200
        return resp


class SessionTerminate(sf_api.Resource):
    @verify_token
    def post(self, session=None):
        token = db.get_token_by_session_id(session)
        if not token:
            return sf_api.error(404, 'session not found')

        db.terminate_session(
            token['session_id'], token['source'], token['uuid'],
            reason='session terminated by request')

        if wants_html():
            return flask.redirect('/session', code=302)

        resp = flask.Response(
            json.dumps(
                {
                    'result': 'ok'
                }, indent=4, sort_keys=True),
            mimetype='application/json')
        resp.status_code = 200
        return resp


class Sources(sf_api.Resource):
    @verify_token
    def get(self):
        if wants_html():
            resp = flask.Response(
                flask.render_template(
                    'sources.html', sources=db.get_sources(),
                    navitems=get_nav_items('Sources'),
                    refresh=True, when=datetime.datetime.now()),
                mimetype='text/html')
        else:
            # db.get_sources() has already removed the source secrets,
            # for both this branch and the template above.
            resp = flask.Response(
                json.dumps(db.get_sources(), indent=4, sort_keys=True,
                           cls=DateTimeEncoder),
                mimetype='application/json')
        resp.status_code = 200
        return resp


class Source(sf_api.Resource):
    @verify_token
    def get(self, uuid):
        # This is a REST API only call. db.get_source() removes the
        # source secrets unless it is asked for them, so this handler
        # and the list handler above return the same representation of
        # a source without either of them having to remember to. They
        # do not return the same set of sources: get_sources() hides
        # soft deleted rows and this call does not, so a source dropped
        # from sources.yaml is still described here, with deleted set.
        source = db.get_source(uuid)
        if not source:
            return sf_api.error(404, 'source not found')

        resp = flask.Response(
            json.dumps(source, indent=4, sort_keys=True, cls=DateTimeEncoder),
            mimetype='application/json')
        resp.status_code = 200
        return resp


api.add_resource(Root, '/')
api.add_resource(Auth, '/auth')
api.add_resource(Consoles, '/console')
api.add_resource(Console, '/console/<source>/<uuid>')
api.add_resource(ConsolesAudit, '/console/<source>/<uuid>/audit')
api.add_resource(ConsolesDirectVirtViewer, '/console/direct/<source>/<uuid>/console.vv')
api.add_resource(ConsolesProxyVirtViewer, '/console/proxy/<source>/<uuid>/console.vv')
api.add_resource(ConsolesTerminate, '/console/<source>/<uuid>/terminate')
api.add_resource(NovaToken, '/nova-console.vv')
api.add_resource(SfToken, '/sf-console.vv')
api.add_resource(Sessions, '/session')
api.add_resource(SessionTerminate, '/session/<session>/terminate')
api.add_resource(Sources, '/source')
api.add_resource(Source, '/source/<uuid>')
