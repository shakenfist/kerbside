from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
import click
import datetime
import hashlib
import importlib.resources
from shakenfist_utilities import logs
import logging
import os
import signal
import sys
import time
import yaml

from kerbside.config import config as config
from kerbside.config import is_unconfigured
from kerbside import db as kerbside_db
from kerbside import proxy_supervisor
from kerbside.rpc import server as rpc_server
from kerbside.rpc import servicer as rpc_servicer
from kerbside.sources import driver_class as source_driver_class
from kerbside import util


LOG, _ = logs.setup(__name__, **util.configure_logging())


@click.group()
@click.pass_context
def cli(ctx):
    if not ctx.obj:
        ctx.obj = {}
    ctx.obj['LOGGER'] = LOG

    if config.LOG_VERBOSE:
        ctx.obj['VERBOSE'] = True
        LOG.setLevel(logging.DEBUG)
        LOG.debug('Set log level to DEBUG')
    else:
        ctx.obj['VERBOSE'] = False
        LOG.setLevel(logging.INFO)


@click.group(help='Daemon commands')
def daemon():
    pass


cli.add_command(daemon)


def _digest(value):
    # A short, stable stand in for a value too bulky to log. Not a
    # security boundary: it is applied to public fields, so that a
    # field which is merely large does not have to be either omitted
    # or dumped in full.
    if value is None:
        return None
    digest = hashlib.sha256(value.encode('utf-8')).hexdigest()[:12]
    return '<%d bytes, sha256:%s>' % (len(value), digest)


# The sources.yaml fields _parse_sources() reads itself, as opposed to
# those only a source driver reads. All of them are stored as strings.
_SOURCE_REQUIRED_FIELDS = ('source', 'type')
_SOURCE_OPTIONAL_FIELDS = ('url', 'username', 'password', 'project_name',
                           'user_domain_id', 'project_domain_id', 'ca_cert')

# Optional too, but boolean rather than text, so normalised with
# yaml_bool: yaml_string refuses a bool, and would refuse the value an
# operator actually writes. Absent means False, which is what every
# deployment did before the field existed (issue #677).
_SOURCE_BOOL_FIELDS = ('require_host_subject',)


def _load_sources():
    """Read and shape-check sources.yaml, or return None if it is unusable.

    None means "this pass learned nothing", and the caller must then leave
    the database exactly as it is: it holds the last configuration that
    did load, which is what the deployment keeps running on until the
    file is repaired. A file which loads but is not a list of entries
    each naming a source is refused whole rather than entry by entry,
    because the cleanup at the end of a pass deletes every source it did
    not see -- an entry which cannot be identified could be any of them.
    An operator who means "no sources" writes the empty list.
    """
    path = config.SOURCES_PATH
    try:
        with open(path) as f:
            sources = util.load_sources(f)
    except FileNotFoundError:
        LOG.error(f'Sources configuration at {path} does not exist!')
        return None
    except OSError as e:
        LOG.error(f'Sources configuration at {path} could not be read: '
                  f'{e.strerror}')
        return None
    except yaml.MarkedYAMLError as e:
        # Never str(e): it quotes the offending line of the file, and in
        # this file that is as likely as not a password or a ticket. The
        # problem, its context and the position are enough to find it.
        mark = e.problem_mark
        LOG.with_fields({
            'problem': e.problem,
            'context': e.context,
            'line': mark.line + 1 if mark else None,
            'column': mark.column + 1 if mark else None,
            }).error(f'Sources configuration at {path} is not valid YAML; '
                     f'keeping the last configuration which loaded')
        return None
    except yaml.YAMLError as e:
        LOG.error(f'Sources configuration at {path} is not valid YAML '
                  f'({type(e).__name__}); keeping the last configuration '
                  f'which loaded')
        return None

    if not isinstance(sources, list):
        LOG.error(f'Sources configuration at {path} must be a list of '
                  f'sources, got {type(sources).__name__}; write "[]" for '
                  f'no sources. Keeping the last configuration which loaded')
        return None

    for index, source in enumerate(sources):
        if not isinstance(source, dict):
            LOG.error(f'Sources configuration at {path}: entry {index} must '
                      f'be a mapping, got {type(source).__name__}; keeping '
                      f'the last configuration which loaded')
            return None
        # Name the keys, never the entry: it may carry a password.
        missing = [k for k in _SOURCE_REQUIRED_FIELDS if k not in source]
        if missing:
            LOG.error(f'Sources configuration at {path}: entry {index} is '
                      f'missing {missing} (keys present: '
                      f'{sorted(source.keys())}); keeping the last '
                      f'configuration which loaded')
            return None

        # Every field _parse_sources() hands to the database or hashes
        # before reaching a driver's own error handling is normalised
        # here, so a list or a mapping cannot crash the pass, and an
        # unquoted number compares equal to the string stored for it.
        # Name the field and its type, never its value.
        for field in _SOURCE_REQUIRED_FIELDS + _SOURCE_OPTIONAL_FIELDS:
            if field in _SOURCE_OPTIONAL_FIELDS and source.get(field) is None:
                continue
            try:
                source[field] = util.yaml_string(source[field])
            except util.YAMLScalarError as e:
                LOG.error(f'Sources configuration at {path}: entry {index} '
                          f'field {field} {e}; keeping the last '
                          f'configuration which loaded')
                return None

        for field in _SOURCE_BOOL_FIELDS:
            if source.get(field) is None:
                continue
            try:
                source[field] = util.yaml_bool(source[field])
            except util.YAMLScalarError as e:
                LOG.error(f'Sources configuration at {path}: entry {index} '
                          f'field {field} {e}; keeping the last '
                          f'configuration which loaded')
                return None

    return sources


def _parse_sources():
    # TODO(mikal): this needs to be able to handle there being more than one
    # proxy behind a load balancer... That is, we should not scrape the clouds
    # unless no one has done it recently.
    sources = _load_sources()
    if sources is None:
        return

    # What we learned about each source this pass. The cleanup at the end
    # is scoped to the sources we enumerated to exhaustion; the skipped
    # set separates "declines to be scraped, by design" from "tried and
    # failed", which is the only one of the two worth warning about.
    configured_sources = set()
    scraped_sources = set()
    skipped_sources = set()

    extra_sources = {}
    for source in kerbside_db.get_sources():
        extra_sources[source['name']] = source

    extra_consoles = {}
    for console in kerbside_db.get_consoles():
        extra_consoles[(console['source'], console['uuid'])] = console

    for source in sources:
        source_count = 0
        lookup = None
        configured_sources.add(source['source'])

        if source['source'] in extra_sources:
            del extra_sources[source['source']]
        # The comparison below includes the password, so this
        # one lookup asks for the secrets.
        stored_source = kerbside_db.get_source(
            source['source'], include_secrets=True)

        # If this source is new, record it with the configured CA cert
        # (if any).
        if not stored_source:
            LOG.info('Creating new source %s' % source['source'])
            kerbside_db.add_source(
                source['source'], source['type'], source.get('url'),
                source.get('username'), source.get('password'),
                project_name=source.get('project_name'),
                user_domain_id=source.get('user_domain_id'),
                project_domain_id=source.get('project_domain_id'),
                errored=False, ca_cert=source.get('ca_cert'),
                require_host_subject=bool(
                    source.get('require_host_subject')))

        # Ensure that the sources.yaml configuration for the source has
        # not changed.
        else:
            dirty = False
            for field in ['type', 'url', 'username', 'password', 'project_name',
                          'user_domain_id', 'project_domain_id',
                          'deleted', 'ca_cert', 'require_host_subject']:
                if field == 'deleted':
                    new_value = False
                elif field in _SOURCE_BOOL_FIELDS:
                    # The column is NOT NULL, so an absent key compares
                    # against False rather than None and a source which
                    # never set it is not dirty on every pass.
                    new_value = bool(source.get(field))
                else:
                    new_value = source.get(field)

                if stored_source[field] != new_value:
                    # Log that a secret changed, never its value.
                    if field in kerbside_db.SOURCE_SECRET_FIELDS:
                        old_logged = new_logged = '<redacted>'
                    elif field == 'ca_cert':
                        # Public, so this is volume rather than
                        # disclosure -- but a rotation would put two
                        # multi kilobyte PEMs, newlines and all, in
                        # one record. A digest says the CA changed
                        # and tells the two apart, which is all an
                        # operator needs from a log line.
                        old_logged = _digest(stored_source[field])
                        new_logged = _digest(new_value)
                    else:
                        old_logged = stored_source[field]
                        # new_value, not source.get(field): the two
                        # differ for 'deleted', where the comparison
                        # above is against a hardcoded False and the
                        # yaml has no such key at all.
                        new_logged = new_value

                    LOG.with_fields({
                        'field': field,
                        'old': old_logged,
                        'new': new_logged
                        }).info('Source configuration changed for source %s'
                                % source['source'])
                    dirty = True

            if dirty:
                LOG.info('Updating source %s' % source['source'])
                kerbside_db.add_source(
                    source['source'], source['type'], source.get('url'),
                    source.get('username'), source.get('password'),
                    project_name=source.get('project_name'),
                    user_domain_id=source.get('user_domain_id'),
                    project_domain_id=source.get('project_domain_id'),
                    errored=False, ca_cert=source.get('ca_cert'),
                    require_host_subject=bool(
                        source.get('require_host_subject')))

        # Now lookup consoles.
        try:
            if source['type'] == 'openstack':
                # OpenStack now uses auth tokens instead of console scraping
                skipped_sources.add(source['source'])
                continue

            try:
                driver = source_driver_class(source['type'])
            except KeyError:
                LOG.error('Unknown source type %s' % source['type'])
                kerbside_db.set_source_error_state(source['source'], True)
                continue
            lookup = driver(**source)

            if lookup.errored:
                LOG.error('Source initialization failed for source %s' % source['source'])
                kerbside_db.set_source_error_state(source['source'], True)
                continue

            for console in lookup():
                # This dict comes from the source driver, not from
                # db.get_console(), so the export_public() allowlist
                # has not been anywhere near it: a static source
                # yields the operator configured SPICE password here
                # and the maintenance loop runs every 60 seconds.
                # Redact the same way the source comparison above
                # does, then store the unredacted dict.
                LOG.with_fields(
                    {k: v for k, v in console.items()
                     if k not in kerbside_db.CONSOLE_SECRET_FIELDS}
                    ).info('Found console')
                try:
                    change, changed = kerbside_db.add_console(**console)
                except kerbside_db.InvalidConsole as e:
                    # Skip this console, not the source: the rest of
                    # its consoles are still good. Not re-seen, so a
                    # row stored before its target went bad is removed
                    # below rather than left pointing somewhere stale.
                    LOG.with_fields({
                        'source': console['source'],
                        'uuid': console['uuid'],
                        'field': e.field
                        }).warning('Ignoring console with an invalid connect target')
                    continue
                if change == kerbside_db.CONSOLE_ADDED:
                    kerbside_db.add_audit_event(
                        console['source'], console['uuid'], None, None, None, None,
                        'Discovered new console'
                    )
                elif changed:
                    # An edit to an existing console -- a static
                    # entry repointed at another host or port, or
                    # its password rotated -- would otherwise be
                    # applied without a trace (issue #459). Name
                    # the fields only: one of them may be the
                    # ticket.
                    LOG.with_fields({
                        'source': console['source'],
                        'uuid': console['uuid'],
                        'fields': changed
                        }).info('Console configuration changed')
                    kerbside_db.add_audit_event(
                        console['source'], console['uuid'], None, None, None, None,
                        'Console configuration changed: %s'
                        % ', '.join(changed)
                    )
                k = (console['source'], console['uuid'])
                if k in extra_consoles:
                    del extra_consoles[k]
                source_count += 1

        except Exception as e:
            # The exception's class and module, never its text. This
            # catches whatever a driver, an HTTP library or a cloud SDK
            # raised, and their messages quote what they were doing: the
            # Proxmox driver's exceptions carry the API URL, and a
            # response body could carry anything. Its own _failure()
            # helper makes the same choice for the same reason, and this
            # line was quoting the text it declines to (#660). The class
            # is what distinguishes a ConnectionError from a KeyError,
            # which is what this line is read for; the driver logs the
            # detail it has already decided is safe to log.
            LOG.with_fields({
                'source': source['source'],
                'error': type(e).__name__,
                'error_module': type(e).__module__
                }).warning('Exception while querying source')
            kerbside_db.set_source_error_state(source['source'], True)
            continue

        finally:
            if lookup:
                lookup.close()

        LOG.info('Source %s yielded %d consoles' % (source['source'], source_count))
        kerbside_db.set_source_error_state(source['source'], False)

        # Reached only by falling off the end of the try block, so this
        # source was enumerated all the way to exhaustion. Every early
        # exit above continues past this line by construction.
        scraped_sources.add(source['source'])

    # Consoles we did not re-see this pass. "I did not see it" only means
    # "it is gone" for a source we actually enumerated: a source which
    # errored, raised, or declined to be scraped told us nothing at all
    # about its consoles, so we keep them rather than destroy an
    # inventory over a transient failure.
    #
    # A source which is no longer configured is the exception. It is
    # absent from configured_sources, so its consoles are deleted here and
    # the source itself is deleted just below -- retaining them would
    # orphan them forever, with nothing left to ever scrape them again.
    #
    # docs/console-sources.md carries the operator facing version of this,
    # including why the retention is not time bounded.
    retained = {}
    for source, uuid in extra_consoles:
        if source in configured_sources and source not in scraped_sources:
            retained[source] = retained.get(source, 0) + 1
            continue

        # Redacted for the same reason the discovery log above is,
        # although this dict reaches us from db.get_consoles() and so
        # is public already. Relying on that would couple this line's
        # safety to the absence of an include_secrets=True two hundred
        # lines away -- and the sibling get_source() call up there grew
        # exactly that flag, for exactly the reason someone would later
        # add it here.
        LOG.with_fields(
            {k: v for k, v in extra_consoles[(source, uuid)].items()
             if k not in kerbside_db.CONSOLE_SECRET_FIELDS}
            ).info('Console is no longer available, cleaning up')
        kerbside_db.remove_console(source=source, uuid=uuid)
        kerbside_db.add_audit_event(
            source, uuid, None, None, None, None, 'Console no longer available')

    # One line per source, not per console: a large unreachable cluster
    # would otherwise bury the reason in thousands of identical lines. A
    # source which is not scraped by design is not a fault and does not
    # warn -- that would be every openstack source holding a console,
    # every pass, forever, and a warning which always fires is one
    # operators learn to filter out.
    for source in sorted(retained):
        log = LOG.with_fields({'source': source, 'consoles': retained[source]})
        if source in skipped_sources:
            log.debug('Retained consoles for a source which is not scraped')
        else:
            log.warning('Retained consoles for a source which failed to '
                        'scrape this pass')

    for source in extra_sources:
        kerbside_db.delete_source(source)
        kerbside_db.add_audit_event(
            source, '', None, None, None, None, 'Source no longer available')


def _reap_expired_console_tokens():
    for expired in kerbside_db.reap_expired_tokens():
        kerbside_db.add_audit_event(
            expired['source'], expired['uuid'], expired['session_id'],
            None, None, None, 'Reaped expired and unused token')


def _clear_expired_backend_tickets():
    # The ticket values are not logged, just a count.
    count = kerbside_db.clear_expired_backend_tickets()
    if count:
        LOG.info('Cleared %d expired backend console tickets' % count)


def _reap_expired_sf_token_jtis():
    # A jti has no session or live channel to protect -- it is a random,
    # purely time-bounded single-use marker -- so there is no audit event to
    # emit, just a count. The jti value is not logged.
    reaped = kerbside_db.reap_expired_sf_token_jtis()
    if reaped:
        LOG.info('Reaped %d expired Shaken Fist token jtis' % len(reaped))


# How long a session_terminations intent row lives before the reaper deletes
# it. By then every proxy node has had ample time to poll and push the
# TerminateSession (the ProxyControl poll interval is a couple of seconds), and
# the Rust side is idempotent so a late or duplicate event is a no-op.
SESSION_TERMINATION_TTL_SECONDS = 300


def _reap_session_terminations():
    count = kerbside_db.reap_session_terminations(SESSION_TERMINATION_TTL_SECONDS)
    if count:
        LOG.info('Reaped %d expired session termination intents' % count)


# How long to wait for the Rust proxy to exit after SIGTERM before we SIGKILL
# it. Longer than the proxy's own graceful-drain deadline (see main.rs
# DRAIN_TIMEOUT) so it can finish draining in-flight sessions first.
RUST_PROXY_SIGTERM_DEADLINE = 15


def _run_rust_proxy(last_maintenance):
    """Supervise the Rust kerbside-proxy binary as a child.

    Binds the gRPC control server FIRST -- the Rust proxy dials the UDS at
    startup (ClearNodeChannels) and lazily thereafter, so the socket must
    exist. The subprocess child (close_fds=True) does not inherit the gRPC
    C-core threads/fds. Forwards SIGTERM to the child with a deadline, and
    exits non-zero if the child dies.
    """
    grpc_server = rpc_server.serve()
    LOG.info('Started KerbsideProxy gRPC server')

    proc = proxy_supervisor.launch_rust_proxy(config)
    LOG.info('Launched Rust proxy child (pid %s)' % proc.pid)

    def _handle_sigterm(signum, frame):
        LOG.info('SIGTERM received; stopping Rust proxy child')
        proxy_supervisor.terminate_child(proc, RUST_PROXY_SIGTERM_DEADLINE)
        rpc_server.stop(grpc_server)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_sigterm)

    while True:
        rc = proc.poll()
        if rc is not None:
            LOG.error('Rust proxy child died with exit code %s!' % rc)
            rpc_server.stop(grpc_server)
            sys.exit(1)

        time.sleep(1)
        if time.time() - last_maintenance > 60:
            _parse_sources()
            _reap_expired_console_tokens()
            _clear_expired_backend_tickets()
            _reap_expired_sf_token_jtis()
            _reap_session_terminations()
            last_maintenance = time.time()


@daemon.command(name='run', help='Run the kerbside proxy')
@click.pass_context
def daemon_run(ctx):
    _parse_sources()
    _reap_expired_console_tokens()
    _clear_expired_backend_tickets()
    _reap_expired_sf_token_jtis()
    last_maintenance = time.time()

    kerbside_db.reset_engine()

    # Validate the firewall policy config once at startup so a bad
    # FIREWALL_PERMITTED_CHANNELS (e.g. a typo'd channel name) fails the daemon
    # loudly here rather than failing every AuthorizeConnection at runtime.
    try:
        rpc_servicer.build_firewall_policy()
    except ValueError as e:
        LOG.error('Invalid firewall configuration: %s' % e)
        sys.exit(1)

    # The daemon supervises the Rust kerbside-proxy binary as a child.
    _run_rust_proxy(last_maintenance)


daemon.add_command(daemon_run)


def _fail(message):
    """Report a fatal CLI error and exit non-zero.

    Written to stderr as well as the log because these commands are run
    by hand by an operator, and kerbside logs to syslog by default -- so
    a log-only failure looks like the command silently did nothing.
    """
    LOG.error(message)
    click.echo(message, err=True)
    sys.exit(1)


@click.group(help='Database commands')
def db():
    pass


cli.add_command(db)


def _alembic_config():
    """Build an alembic Config pointing at the packaged migration tree.

    The migrations live inside the package (kerbside/migrations/) so that
    they ship in the wheel, which is what lets an installed kerbside
    migrate its own schema with no repository checkout present.

    script_location is overridden here rather than trusted from the
    packaged ini, because the ini's relative value only resolves when
    alembic is invoked from the directory containing it, and this command
    runs from wherever the operator happens to be.

    The database URL is not set here: kerbside/migrations/env.py already
    takes it from config.SQL_URL, so upgrade and downgrade inherit the
    same environment and INI resolution as the rest of kerbside.
    """
    migrations = importlib.resources.files('kerbside') / 'migrations'
    alembic_config = AlembicConfig(str(migrations / 'alembic.ini'))
    alembic_config.set_main_option('script_location', str(migrations))
    return alembic_config


@db.command(name='upgrade',
            help='Upgrade the database schema, by default to head')
@click.option('--revision', default='head', show_default=True,
              help='Target revision')
@click.pass_context
def db_upgrade(ctx, revision):
    # NOTE(mikal): SQL_URL is deliberately never logged, here or below --
    # it carries the database password.
    LOG.with_fields({'revision': revision}).info('Upgrading database schema')
    try:
        alembic_command.upgrade(_alembic_config(), revision)
    except Exception as e:
        _fail('Database upgrade failed: %s' % e)


db.add_command(db_upgrade)


@db.command(name='downgrade', help='Downgrade the database schema')
@click.option('--revision', required=True,
              help='Target revision. Required: a downgrade with an implied '
                   'target is too easy to run against the wrong database')
@click.pass_context
def db_downgrade(ctx, revision):
    LOG.with_fields({'revision': revision}).info('Downgrading database schema')
    try:
        alembic_command.downgrade(_alembic_config(), revision)
    except Exception as e:
        _fail('Database downgrade failed: %s' % e)


db.add_command(db_downgrade)


@click.group(help='Authentication commands')
def auth():
    pass


cli.add_command(auth)


@auth.command(
    name='hash-password',
    help='Print the hash of a password, for local_admin_password_hash. '
         'Prompts for the password twice, or with --stdin reads it from the '
         'first line of standard input, so it never appears on a command '
         'line.')
@click.option('--stdin', 'from_stdin', is_flag=True, default=False,
              help='Read the password from standard input.')
def auth_hash_password(from_stdin):
    from kerbside import localauth

    if from_stdin:
        password = sys.stdin.readline().rstrip('\r\n')
    else:
        password = click.prompt(
            'Password', hide_input=True, confirmation_prompt=True)
    if not password:
        _fail('Refusing to hash an empty password.')
    click.echo(localauth.hash_password(password))


@click.group(help='DEMONSTRATION USE ONLY. Helpers for running the '
                  'standalone kerbside demo; not supported in production.')
def demo():
    pass


cli.add_command(demo)


def _demo_sources_or_fail():
    """Return the configured sources, refusing unless all are static.

    A session JWT is not scoped to a source: verify_token() checks the
    signature and expiry and nothing else, so the resulting token
    authorises every console of every configured source. "Only mint for
    static sources" therefore cannot be enforced per source; the only
    coherent reading is to refuse entirely unless the whole deployment is
    static, which is what this does.

    The sources file is read rather than the sources table, because the
    table can hold rows that _parse_sources() has not yet reconciled, and
    a stale row blocking a legitimate demo is how a guard ends up growing
    a --force flag.

    Every failure here is fatal and fail-closed: an unreadable or empty
    source list is "unknown", not "no non-static sources".
    """
    if not os.path.exists(config.SOURCES_PATH):
        _fail('Refusing to mint: no sources file at %s. This command only '
              'runs against a configured static-source demo.'
              % config.SOURCES_PATH)

    try:
        with open(config.SOURCES_PATH) as f:
            sources = util.load_sources(f)
    except (OSError, yaml.YAMLError) as e:
        _fail('Refusing to mint: could not read sources from %s: %s'
              % (config.SOURCES_PATH, e))

    if not sources or not isinstance(sources, list):
        _fail('Refusing to mint: %s defines no sources. This command only '
              'runs against a configured static-source demo.'
              % config.SOURCES_PATH)

    for source in sources:
        # A list of something other than mappings -- "- prod-ovirt" as a
        # bare string, say -- would otherwise reach .get() and raise
        # AttributeError, which is still fail-closed but reports a
        # traceback instead of naming the guard that tripped.
        if not isinstance(source, dict):
            _fail('Refusing to mint: %s contains an entry that is not a '
                  'source mapping: %r' % (config.SOURCES_PATH, source))

        source_type = source.get('type')
        if source_type != 'static':
            _fail(
                'Refusing to mint: source "%s" is of type "%s", not '
                '"static". This command is a demonstration affordance and '
                'will not issue credentials for a deployment that fronts a '
                'real cloud. Log in through /auth instead, as a Keystone '
                'user or the local administrator.'
                % (source.get('source', '<unnamed>'), source_type))

    return sources


@demo.command(
    name='token',
    help='DEMONSTRATION USE ONLY. Mint a bearer token for the demo stack. '
         'Refuses unless every configured source is of type "static".')
@click.option('--subject', required=True,
              help='The JWT subject (a username) to mint the token for')
@click.option('--duration', type=click.IntRange(min=1), default=None,
              help='Token lifetime in minutes [default: API_TOKEN_DURATION]')
@click.option('--output', type=click.Path(dir_okay=False, writable=True),
              default=None,
              help='Write the token to this file (mode 0600) instead of '
                   'stdout. Prefer this when capturing the token in a '
                   'script: kerbside prints startup diagnostics to stdout, '
                   'so stdout is not a clean channel.')
@click.pass_context
def demo_token(ctx, subject, duration, output):
    # Checked here as well as by kerbside.api at import, so that an unset
    # seed gets this refusal rather than a traceback from the import below.
    if is_unconfigured(config.AUTH_SECRET_SEED):
        _fail('Refusing to mint: AUTH_SECRET_SEED is unconfigured (blank, '
              'or the default published in the kerbside source tree), so '
              'the token would be signed with a key anyone can know. Set it '
              'to a random value, for example with "openssl rand -hex 32".')

    _demo_sources_or_fail()

    if duration is None:
        duration = config.API_TOKEN_DURATION

    # Minted through the same flask-jwt-extended call the Keystone login
    # path uses (api.py), inside an app context so it picks up the
    # configured signing key. Deliberately NOT a hand-rolled PyJWT
    # payload: one place decides the claim shape, which is the whole
    # reason this is a command rather than a snippet in a shell script.
    from kerbside import api as kerbside_api

    with kerbside_api.app.app_context():
        # Sign with the seed this command validated above, rather than
        # whatever api.py captured into JWT_SECRET_KEY when it was
        # imported. They are the same value in a normal CLI run, but
        # depending on import ordering for a signing key is the kind of
        # coupling that breaks quietly and produces tokens nothing will
        # accept.
        kerbside_api.app.config['JWT_SECRET_KEY'] = config.AUTH_SECRET_SEED

        token = kerbside_api.create_access_token(
            identity=subject,
            additional_claims={'iss': config.PUBLIC_FQDN},
            expires_delta=datetime.timedelta(minutes=duration))

    LOG.with_fields({'subject': subject, 'duration': duration}).warning(
        'Minted a demonstration API token')
    click.echo(
        'WARNING: this is a demonstration token, minted directly from '
        'AUTH_SECRET_SEED. Do not use this pattern in production; log in '
        'through /auth instead.', err=True)

    if output:
        # This is a bearer credential written to a predictable path (the
        # CI lanes use ${WORKDIR}/kerbside-api-token.txt under /tmp), so:
        #
        #   O_NOFOLLOW  refuse to follow a symlink at the target, which
        #               would otherwise redirect the credential somewhere
        #               an attacker chose.
        #   fchmod      the mode argument to os.open applies only when
        #               open() creates the file. On a re-run into an
        #               existing path the old permissions would survive,
        #               so a file previously created 0644 would keep
        #               carrying the token world-readably. Force it.
        try:
            fd = os.open(
                output,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                0o600)
        except OSError as e:
            _fail('Could not open %s for writing: %s' % (output, e))

        with os.fdopen(fd, 'w') as f:
            os.fchmod(fd, 0o600)
            f.write(token)

        click.echo('Token written to %s' % output, err=True)
        return

    # NOTE(mikal): stdout is NOT a clean channel here. util.configure_logging()
    # and api.py both print startup diagnostics to it at import time, so a
    # caller doing token=$(kerbside demo token) captures those too. Use
    # --output when scripting; this path is for reading off a terminal.
    click.echo(token)


demo.add_command(demo_token)
