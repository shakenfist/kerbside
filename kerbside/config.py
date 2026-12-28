import configparser
import os
import sys

from pydantic import Field
from pydantic import field_validator
from pydantic import model_validator
from pydantic_settings import BaseSettings

from kerbside import localauth


ENV_PREFIX = 'KERBSIDE_'
INI_PATH = '/etc/kerbside/kerbside.ini'
INI_SECTION = 'kerbside'


def make_ini_parser():
    # Interpolation is off so that a value means the same thing here as it
    # does in a KERBSIDE_* environment variable: a percent-encoded password
    # such as p%40ss is written as-is, not as p%%40ss (issue #551).
    return configparser.ConfigParser(interpolation=None)


def load_ini_settings():
    if os.path.exists(INI_PATH):
        print(f'PID {os.getpid()} reading configuration INI file at {INI_PATH}')
        c = make_ini_parser()
        try:
            c.read(INI_PATH)
            processed = 0
            skipped = 0

            for k in c[INI_SECTION]:
                env_var_name = f'{ENV_PREFIX}{k.upper()}'
                if env_var_name in os.environ:
                    print(f'Not overriding environment variable: {env_var_name}')
                    skipped += 1
                else:
                    print(f'Setting {env_var_name}...')
                    os.environ[env_var_name] = str(c[INI_SECTION][k])
                    processed += 1

            print(f'PID {os.getpid()} INI file processing complete: set '
                  f'{processed}, skipped {skipped}')

        except configparser.Error as e:
            # This runs at import, before logging is configured. Exit
            # non-zero so a supervisor sees a failed start rather than a
            # clean shutdown (issue #313).
            print(f'PID {os.getpid()} error reading INI file: {e}',
                  file=sys.stderr)
            sys.exit(1)


# The default of every security-relevant field which has no safe default.
# It is a constant published in this source tree, so anything signed or
# authenticated with it is not secret -- see issue #131. Compare against
# this rather than restating the literal.
UNCONFIGURED = '~~unconfigured~~'


def is_unconfigured(value):
    """Return True if value was never really set.

    That is the sentinel or blank, ignoring surrounding whitespace, which
    configparser strips but an environment variable keeps. Every guard on
    an unset secret uses this, so they cannot disagree about what counts.
    """
    stripped = value.strip()
    return not stripped or stripped == UNCONFIGURED


class Config(BaseSettings):
    # JWT configuration
    AUTH_SECRET_SEED: str = Field(
        UNCONFIGURED, description='A random string to seed auth secrets with'
    )
    API_TOKEN_DURATION: int = Field(
        60,
        description='Validitity duration for API access tokens in minutes')
    API_COOKIE_SECURE: bool = Field(
        True,
        description=(
            'Whether the session cookies the web interface sets carry the '
            'Secure attribute, which stops a browser sending them over '
            'plain HTTP. Turn it off only for a deployment served over '
            'plain HTTP, where leaving it on means a browser keeps the '
            'session cookie to itself and nobody can log in.'
        ))

    # A single local administrator, for deployments with no Keystone to log
    # in against. Both or neither: _local_admin_is_complete refuses one alone.
    LOCAL_ADMIN_USERNAME: str = Field(
        '',
        description=(
            'The username of the local administrator account, which logs in '
            'without Keystone and is a Kerbside administrator. Empty means '
            'there is no local account.'
        ))
    LOCAL_ADMIN_PASSWORD_HASH: str = Field(
        '',
        description=(
            'The local administrator\'s password hash, as printed by '
            '"kerbside auth hash-password". Never the password itself.'
        ))

    # OpenStack authentication details, used for validating API and web interface
    # clients, but separate from the auth details used for the target OpenStack
    # deployments. That is, your auth keystone can be different from the ones
    # used by target clouds if you are that way inclined.
    KEYSTONE_AUTH_URL: str = Field(
        UNCONFIGURED,
        description='The URL to the keystone service we should auth against'
    )
    KEYSTONE_AUTH_VERIFY: bool | str = Field(
        True,
        description=(
            'Whether or not to verify TLS sessions to Keystone, as per the '
            'behaviour of keystoneauth1.session: False to not verify; True to '
            'verify using the system configured CA bundle; or a path to a CA '
            'certificate or CA bundle to use a specific certificate.'
        )
    )
    KEYSTONE_SERVICE_AUTH_USER: str = Field(
        UNCONFIGURED,
        description='The user to authenticate this service as'
    )
    KEYSTONE_SERVICE_AUTH_PASSWORD: str = Field(
        UNCONFIGURED,
        description='The password to use while authenticating the service user'
    )
    KEYSTONE_SERVICE_AUTH_USER_DOMAIN_ID: str = Field(
        'default',
        description='The keystone user domain the service auth user resides in'
    )
    KEYSTONE_SERVICE_AUTH_PROJECT: str = Field(
        'admin',
        description='The keystone project the service auth user resides in'
    )
    KEYSTONE_SERVICE_AUTH_PROJECT_DOMAIN_ID: str = Field(
        'default',
        description='The keystone project domain if the service auth user resides in'
    )
    KEYSTONE_USER_DOMAIN_ID: str = Field(
        'default',
        description=(
            'The keystone domain the users who log in to Kerbside reside in. '
            'Login is not scoped to a project: membership of '
            'KEYSTONE_ACCESS_GROUP is what admits a user.'
        )
    )
    KEYSTONE_ACCESS_GROUP: str = Field(
        'kerbside',
        description='The keystone group users must exist in to access the proxy'
    )
    KEYSTONE_ADMIN_GROUP: str = Field(
        '',
        description=(
            'The keystone group whose members are Kerbside administrators. '
            'Administrators may fetch direct console files, which point at '
            'the hypervisor and bypass the proxy. Empty means no keystone '
            'user is an administrator; the local administrator always is.'
        )
    )

    PUBLIC_FQDN: str = Field(
        'kerbside.home.stillhq.com',
        description=('The public fully qualified domain name for kerbside. This '
                     'could be a load balancer with backend affinity.'))
    SF_CONSOLE_TOKEN_AUDIENCE: str = Field(
        '',
        description=(
            'The expected "aud" claim for Shaken Fist VDI console tokens '
            'exchanged at /sf-console.vv. Empty means derive it as '
            'https://<PUBLIC_FQDN>. This value must equal Shaken Fist\'s '
            'KERBSIDE_URL exactly -- it is both the token audience and the '
            'base of the exchange URL, so set it explicitly when the public '
            'URL differs in scheme, port, or path.'))
    PUBLIC_SECURE_PORT: int = Field(
        5901,
        description=(
            'Port secure connections should connect to on the PUBLIC_FQDN. This '
            'can be different from VDI_SECURE_PORT if there is a load balancing '
            'layer in front of Kerbside'
        )
    )
    PUBLIC_INSECURE_PORT: int = Field(
        5900,
        description=(
            'Port insecure connections should connect to on the PUBLIC_FQDN. This '
            'can be different from VDI_INSECURE_PORT if there is a load balancing '
            'layer in front of Kerbside'
        )
    )

    NODE_NAME: str = Field(
        'kerbside',
        description='The private unique name for this machine.')
    VDI_ADDRESS: str = Field(
        '0.0.0.0',
        description='The IPv4 address to bind the SPICE proxy to.')
    VDI_SECURE_PORT: int = Field(
        5901,
        description=(
            'Port to bind to for secure SPICE connections on the node '
            'running Kerbside. The default follows qemu and spice-server, '
            'which put plaintext SPICE on 5900 and TLS on 5901'
        )
    )
    VDI_INSECURE_PORT: int = Field(
        5900,
        description=(
            'Port to bind to for insecure SPICE connections on the node '
            'running Kerbside. Only the NEED_SECURED redirect is served '
            'here; see docs/network-ports.md'
        )
    )

    # Logging
    LOG_OUTPUT_PATH: str = Field(
        '',
        description=('The path to write logs to. If blank we use syslog, use '
                     'the special value of "stdout" for console logs.'))
    LOG_VERBOSE: bool = Field(
        False,
        description='Should we output debug logs?')

    # Firewall policy delivered to the (Rust) SPICE proxy in the
    # AuthorizeConnection reply. Python owns the policy; the proxy enforces it.
    # Only the knobs with a real config surface are delivered; size caps and
    # the rate ceiling keep the proxy's enforcing compiled defaults for now.
    FIREWALL_MODE: str = Field(
        'enforce',
        description=('Firewall enforcement mode delivered to the proxy: '
                     '"enforce" (default) applies blocking verdicts, "warn" '
                     'downgrades them to forward-and-log so an operator can '
                     'observe what enforcement would trip before enabling it. '
                     'Case-insensitive.'))
    FIREWALL_PERMITTED_CHANNELS: str = Field(
        '',
        description=('Comma-separated list of SPICE channel NAMES the proxy is '
                     'permitted to relay (main, display, inputs, cursor, '
                     'playback, record, tunnel, smartcard, usbredir, port, '
                     'webdav). Empty (the default) permits every channel the '
                     'firewall models a message grammar for, which is all of '
                     'them except record, tunnel and smartcard: the proxy can '
                     'only observe those, so a deployment which needs one -- '
                     'audio capture or smartcard passthrough -- names it here '
                     'along with every other channel it wants. A channel not '
                     'listed is denied before relay.'))

    # Metrics for monitoring
    PROMETHEUS_METRICS_PORT: int = Field(
        13003,
        description='Where to expose internal metrics. Do not allow '
                    'access from untrusted clients!')
    PROMETHEUS_METRICS_ADDRESS: str = Field(
        '127.0.0.1',
        description='Address the Rust proxy binds its /metrics server to. '
                    'Defaults to loopback because the endpoint is '
                    'unauthenticated and must not be exposed on the public '
                    'VDI interface; set a management address (or 0.0.0.0 '
                    'behind a firewall) to scrape from another host.')

    # SPICE proxy socket tuning. Both are passed to the Rust proxy only when
    # set, so that a newer daemon can still launch an older proxy binary that
    # predates the flags. Unset (None) means "use the proxy's own default";
    # 0 turns the option off entirely. The upper bound is 2**31 - 1 because
    # both options reach the kernel through setsockopt as a signed int, so what
    # a larger value means is left to each option's own handling of the sign
    # bit: TCP_NOTSENT_LOWAT stores it into an unsigned field, where 4294967295
    # lands as the sysctl's own "unlimited" default, while SO_RCVBUF clamps
    # through an unsigned comparison against rmem_max. Refusing them keeps one
    # well-defined meaning per setting, and 0 is the supported way to turn an
    # option off. The proxy's argument parser caps the matching flags at the
    # same value,
    # so whichever layer the operator sets this through rejects a bad value
    # with the setting's name attached.
    PROXY_CLIENT_NOTSENT_LOWAT_BYTES: int | None = Field(
        None,
        ge=0,
        le=2**31 - 1,
        description=('TCP_NOTSENT_LOWAT for each accepted TLS client-leg '
                     'SPICE socket, in bytes: the most unsent data the '
                     'kernel queues before the proxy stops relaying from '
                     'the hypervisor. Moves the display backlog on a slow '
                     'link from the proxy to spice-server; measured not to '
                     'reduce latency. Unset uses the proxy default '
                     '(0, off).'))
    PROXY_BACKEND_RCVBUF_BYTES: int | None = Field(
        None,
        ge=0,
        le=2**31 - 1,
        description=('SO_RCVBUF for each hypervisor-leg SPICE socket, in '
                     'bytes, capping the backlog the proxy accepts from '
                     'spice-server while a client is slow. Linux clamps it '
                     'to net.core.rmem_max. Unset uses the proxy default '
                     '(0, off: kernel receive autotuning).'))

    PROXY_PREAUTH_PER_ADDRESS: int | None = Field(
        None,
        ge=0,
        le=2**31 - 1,
        description=('Connections one source address may hold in the proxy\'s '
                     'pre-authorization handshake, refused beyond that. 0 '
                     'disables the bound, which a deployment behind a '
                     'TCP-mode load balancer or NAT needs, as every client '
                     'then arrives from one address. Unset uses the proxy '
                     'default (0, disabled).'))

    # Database and cloud inspection
    SQL_URL: str = Field(
        'mysql://kerbside:QwwMH-4w@kolla/kerbside',
        description='The SQLalchemy connection string for our MySQL database.')
    SOURCES_PATH: str = Field(
        './sources.yaml',
        description='A path to a sources.yaml file which lists VDI console sources.')

    # Proxy cryptography
    CACERT_PATH: str = Field(
        '/etc/pki/CA/ca-cert.pem',
        description='A path to the ca-cert.pem file for this proxy.')
    PROXY_HOST_SUBJECT: str = Field(
        'C=US,O=Shaken Fist,CN=Kerbside Proxy',
        description='The TLS host subject that matches the one set for VDI proxies.')
    PROXY_HOST_CERT_PATH: str = Field(
        '/etc/pki/CA/certs/proxy.pem',
        description='The TLS host certificate for the VDI proxy.')
    PROXY_HOST_CERT_KEY_PATH: str = Field(
        '/etc/pki/CA/certs/proxy-key.pem',
        description='The key for the TLS host certificate for the VDI proxy.')

    CONSOLE_TOKEN_DURATION: int = Field(
        1,
        description='How long in minutes a console token is valid for.')

    # KerbsideProxy gRPC control-plane service
    API_SOCKET_PATH: str = Field(
        '/run/kerbside/api.sock',
        description='Unix domain socket path for the KerbsideProxy gRPC service '
                    'the proxy consults for authorization and channel '
                    'bookkeeping. Keep this short: AF_UNIX socket paths are '
                    'limited to about 108 bytes (SUN_LEN), and an over-long '
                    'path fails to bind/connect. A path under /run is safe.')
    API_GRPC_WORKERS: int = Field(
        8,
        description='Thread pool size for the KerbsideProxy gRPC server.')

    @field_validator('PROXY_CLIENT_NOTSENT_LOWAT_BYTES',
                     'PROXY_BACKEND_RCVBUF_BYTES',
                     'PROXY_PREAUTH_PER_ADDRESS', mode='before')
    @classmethod
    def _empty_means_unset(cls, value):
        """An empty value (e.g. "key =" in the INI file) means unset."""
        if isinstance(value, str) and value.strip() == '':
            return None
        return value

    @field_validator('KEYSTONE_AUTH_VERIFY', mode='before')
    @classmethod
    def _parse_tls_verify(cls, value):
        """Turn the strings the INI file and environment deliver into bools.

        Without this a bool | str field keeps "false" as a string, which
        keystoneauth hands to requests as a CA bundle path. The rules match
        the per-source verify option: true and false in any case are bools,
        anything else is a path. An empty value is rejected, because
        requests would treat it as falsy and silently disable verification.
        """
        if not isinstance(value, str):
            return value
        stripped = value.strip()
        if stripped.lower() == 'true':
            return True
        if stripped.lower() == 'false':
            return False
        if not stripped:
            raise ValueError(
                'must be true, false, or a path to a CA bundle; an empty '
                'value would silently disable TLS verification')
        return stripped

    @field_validator('LOCAL_ADMIN_USERNAME')
    @classmethod
    def _strip_local_admin_username(cls, value):
        return value.strip()

    @field_validator('LOCAL_ADMIN_PASSWORD_HASH')
    @classmethod
    def _parse_local_admin_hash(cls, value):
        if value.strip():
            localauth.parse(value)
        return value.strip()

    @model_validator(mode='after')
    def _local_admin_is_complete(self):
        if bool(self.LOCAL_ADMIN_USERNAME) != bool(self.LOCAL_ADMIN_PASSWORD_HASH):
            raise ValueError(
                'LOCAL_ADMIN_USERNAME and LOCAL_ADMIN_PASSWORD_HASH must be '
                'set together: one without the other is a local account '
                'nobody can log in to')
        return self

    class Config:
        env_prefix = ENV_PREFIX

    def __init__(self):
        load_ini_settings()
        super().__init__(self)


config = Config()
