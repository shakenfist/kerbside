from collections import defaultdict
import datetime
import ipaddress
import re
import time
import unicodedata

from sqlalchemy import create_engine, text
from sqlalchemy import Boolean, Column, DateTime, Double, Integer, String, Text
from sqlalchemy import desc, false, or_
from sqlalchemy import ForeignKeyConstraint
from sqlalchemy.dialects.mysql import DATETIME
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import exc, Session

from shakenfist_utilities import logs

from kerbside.config import config
from kerbside.sources.base import MintedTicket, Tunnel, tunnel_complete
from kerbside import util


LOG, _ = logs.setup(__name__, **util.configure_logging())


Base = declarative_base()
# hide_parameters=True keeps bound query parameters out of SQLAlchemy
# exception strings. Without it, a DB error while looking up a token would
# stringify the (decrypted) token plaintext into the exception — and thence
# into logs or a gRPC error detail. See kerbside/rpc/servicer.py.
ENGINE = create_engine(config.SQL_URL, pool_pre_ping=True, pool_recycle=300,
                       hide_parameters=True)


def reset_engine():
    # Force a new SQL engine because the caller is making a new process.
    ENGINE.dispose()


class ReusedToken(Exception):
    ...


class ReusedChannel(Exception):
    ...


class UnknownChannel(Exception):
    ...


class ReusedJti(Exception):
    ...


class InvalidConsole(ValueError):
    """A console's connect target is not one the proxy could dial.

    It names the field, never the value: the value came from a source's
    management plane, and is not ours to repeat into a log.
    """

    def __init__(self, field):
        super().__init__('console field %s is not valid' % field)
        self.field = field


class UnknownSession(Exception):
    ...


# The source fields which may be returned to an API client or rendered
# in a template. Logging is governed separately: SOURCE_SECRET_FIELDS
# never, SOURCE_PRIVATE_FIELDS allowed. This is an allowlist, and that is the whole
# point: a column added to the model and to Source.export() is private
# until someone names it here, so the cost of forgetting a step is a
# field which does not appear rather than a credential which does.
# Issue #132 was a forgotten step in the other direction.
SOURCE_PUBLIC_FIELDS = [
    'name', 'type', 'last_seen', 'seen_by', 'errored', 'url', 'ca_cert',
    'project_name', 'user_domain_id', 'project_domain_id', 'deleted',
    'require_host_subject'
]

# The source fields which are neither returned to API clients nor
# credentials. username is half of the service account's credential
# pair: it tells an attacker which account to aim at and tells a
# console client nothing (#449). It may appear in a log line.
SOURCE_PRIVATE_FIELDS = ['username']

# The source fields which are credentials. They are stored so that the
# daemon can authenticate to the backend cloud. This list does not
# decide what export_public() returns -- SOURCE_PUBLIC_FIELDS does --
# it names the values which must not be written to a log line even
# when the surrounding code legitimately holds them.
SOURCE_SECRET_FIELDS = ['password']


class Source(Base):
    __tablename__ = 'sources'

    name = Column(String, primary_key=True)
    type = Column(String)
    last_seen = Column(DateTime)
    seen_by = Column(String)
    errored = Column(Boolean)
    ca_cert = Column(Text)
    url = Column(String)
    username = Column(String)
    password = Column(String)
    deleted = Column(Boolean)

    # Whether a console of this source may be relayed with no backend
    # certificate-subject pin. False relays it; True makes
    # AuthorizeConnection refuse it (issue #677).
    require_host_subject = Column(Boolean, nullable=False, default=False,
                                  server_default=false())

    # OpenStack source specific values
    project_name = Column(String)
    user_domain_id = Column(String)
    project_domain_id = Column(String)

    def __init__(self, name, type, last_seen, seen_by, errored, url, ca_cert,
                 username, password, project_name, user_domain_id,
                 project_domain_id, deleted, require_host_subject=False):
        self.name = name
        self.type = type
        self.last_seen = last_seen
        self.seen_by = seen_by
        self.errored = errored
        self.url = url
        self.ca_cert = ca_cert
        self.username = username
        self.password = password
        self.project_name = project_name
        self.user_domain_id = user_domain_id
        self.project_domain_id = project_domain_id
        self.deleted = deleted
        self.require_host_subject = require_host_subject

    def export(self) -> dict:
        """Export the source, secrets included.

        This is only for the code which must authenticate to the
        backend cloud. Anything which returns a source to an API
        client, renders it in a template, or logs it must use
        export_public() instead.
        """
        return {
            'name': self.name,
            'type': self.type,
            'last_seen': self.last_seen,
            'seen_by': self.seen_by,
            'errored': self.errored,
            'url': self.url,
            'ca_cert': self.ca_cert,
            'username': self.username,
            'password': self.password,
            'project_name': self.project_name,
            'user_domain_id': self.user_domain_id,
            'project_domain_id': self.project_domain_id,
            'deleted': self.deleted,
            'require_host_subject': bool(self.require_host_subject)
        }

    def export_public(self) -> dict:
        """Export only the SOURCE_PUBLIC_FIELDS of the source.

        ca_cert is deliberately public. It is the public half of the
        backend's TLS identity rather than a credential, the sources
        page renders it, and a client needs it to validate the
        connection it is being pointed at. url is public because a
        console client needs to know which cloud a source refers to;
        username is not (see SOURCE_PRIVATE_FIELDS).
        """
        source = self.export()
        return {field: source[field] for field in SOURCE_PUBLIC_FIELDS}


def add_source(name, type, url, username, password, project_name=None,
               user_domain_id=None, project_domain_id=None, errored=False,
               ca_cert=None, require_host_subject=False):
    with Session(ENGINE) as session:
        try:
            source = session.query(Source).\
                filter(Source.name == name).\
                filter(Source.type == type).\
                one()
            source.last_seen = datetime.datetime.now()
            source.seen_by = config.NODE_NAME
            source.url = url
            source.username = username
            source.password = password
            source.project_name = project_name
            source.user_domain_id = user_domain_id
            source.project_domain_id = project_domain_id
            source.errored = errored
            source.deleted = False
            source.ca_cert = ca_cert
            source.require_host_subject = require_host_subject
        except exc.NoResultFound:
            source = Source(name, type, datetime.datetime.now(), config.NODE_NAME,
                            errored, url, ca_cert, username, password,
                            project_name, user_domain_id, project_domain_id, False,
                            require_host_subject)
            session.add(source)
        finally:
            session.commit()


def get_sources(*, include_secrets: bool = False) -> list[dict]:
    """Fetch every source which has not been deleted.

    Only SOURCE_PUBLIC_FIELDS are returned unless include_secrets is
    set, which only the code paths authenticating to a backend cloud
    may do.
    """
    out = []
    with Session(ENGINE) as session:
        try:
            for source in session.query(Source).\
                    filter(Source.deleted == False).\
                    order_by(Source.name).\
                    all():                                          # noqa: E712
                if include_secrets:
                    out.append(source.export())
                else:
                    out.append(source.export_public())
        except exc.NoResultFound:
            ...
    return out


def get_source(name: str, *, include_secrets: bool = False) -> dict | None:
    """Fetch a single source by name, or None.

    Only SOURCE_PUBLIC_FIELDS are returned unless include_secrets is
    set, which only the code paths authenticating to a backend cloud
    may do. Soft deleted sources are returned; get_sources() hides
    them, so the two do not agree on which sources exist.
    """
    with Session(ENGINE) as session:
        try:
            source = session.query(Source).filter(Source.name == name).one()
            if include_secrets:
                return source.export()
            return source.export_public()
        except exc.NoResultFound:
            return None


def set_source_error_state(name, state):
    with Session(ENGINE) as session:
        source = session.query(Source).filter(Source.name == name).one()
        source.errored = state
        session.commit()


def delete_source(name):
    with Session(ENGINE) as session:
        source = session.query(Source).filter(Source.name == name).one()
        source.deleted = True
        session.commit()


# The console fields which may be returned to an API client, rendered
# in a template, or logged. An allowlist for the same reason
# SOURCE_PUBLIC_FIELDS is one: a column added to the model and to
# Console.export() is private until someone names it here.
CONSOLE_PUBLIC_FIELDS = [
    'uuid', 'source', 'hypervisor', 'hypervisor_ip', 'insecure_port',
    'secure_port', 'name', 'host_subject', 'discovered'
]

# The console fields which are credentials. The ticket is the password
# the SPICE server on the hypervisor will accept for this console, which
# only static sources persist here, at enumeration time; a source which
# mints tickets keeps each session's on its token row instead (see
# CONSOLE_TOKEN_SECRET_FIELDS). As with SOURCE_SECRET_FIELDS, this list does
# not decide what export_public() returns -- CONSOLE_PUBLIC_FIELDS
# does -- it names the values which must not be written to a log line
# even when the surrounding code legitimately holds them.
CONSOLE_SECRET_FIELDS = ['ticket']


class Console(Base):
    __tablename__ = 'consoles'

    # Keyed on the pair, like every other table naming a console: the
    # identifier is only unique within the source which published it,
    # and a static source's identifiers are whatever the operator
    # wrote (issue #468).
    source = Column(String, primary_key=True)
    uuid = Column(String, primary_key=True)
    discovered = Column(DateTime)
    hypervisor = Column(String)
    hypervisor_ip = Column(String)
    insecure_port = Column(Integer)
    secure_port = Column(Integer)
    name = Column(String)
    host_subject = Column(String)
    ticket = Column(String)

    def __init__(self, uuid, source, hypervisor, hypervisor_ip, insecure_port,
                 secure_port, name, host_subject, ticket):
        self.uuid = uuid
        self.source = source
        self.hypervisor = hypervisor
        self.hypervisor_ip = hypervisor_ip
        self.insecure_port = insecure_port
        self.secure_port = secure_port
        self.name = name
        self.host_subject = host_subject
        self.ticket = ticket
        self.discovered = datetime.datetime.now()

    def export(self):
        return {
            'uuid': self.uuid,
            'source': self.source,
            'hypervisor': self.hypervisor,
            'hypervisor_ip': self.hypervisor_ip,
            'insecure_port': self.insecure_port,
            'secure_port': self.secure_port,
            'name': self.name,
            'host_subject': self.host_subject,
            'ticket': self.ticket,
            'discovered': self.discovered
        }

    def export_public(self) -> dict:
        """Export only the CONSOLE_PUBLIC_FIELDS of the console.

        The ticket is withheld because it is a live credential: it is
        the value a SPICE client presents to the hypervisor, and for a
        static source it is the console password an operator wrote in
        the source configuration. Only the two callers which are about
        to spend it ask for it.
        """
        console = self.export()
        return {field: console[field] for field in CONSOLE_PUBLIC_FIELDS}


# What add_console() did, so the caller can audit it.
CONSOLE_ADDED = 'added'
CONSOLE_UPDATED = 'updated'


# A DNS name, as a host field may carry one: dot-separated labels of
# letters, digits, hyphens and (as many internal names have them)
# underscores, with an optional trailing dot.
_HOSTNAME = re.compile(
    r'(?=.{1,253}\.?$)'
    r'[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?'
    r'(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?')


def _check_host(field, value):
    if value is None or value == '':
        return
    if not isinstance(value, str):
        raise InvalidConsole(field)
    try:
        ipaddress.ip_address(value)
        return
    except ValueError:
        pass
    if not _HOSTNAME.fullmatch(value):
        raise InvalidConsole(field)


def _check_port(field, value):
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise InvalidConsole(field)


def _check_text(field, value):
    if value is None:
        return
    if not isinstance(value, str) or any(
            unicodedata.category(ch) in ('Cc', 'Zl', 'Zp') for ch in value):
        raise InvalidConsole(field)


def check_console_target(hypervisor=None, hypervisor_ip=None, insecure_port=None, secure_port=None,
                         host_subject=None):
    """Refuse a connect target the proxy should never be asked to dial.

    These values come from a source's management plane, and become the
    address and certificate subject the proxy uses for the backend, so
    they are checked before they are stored rather than trusted. A host
    is an IP address or a DNS name: hypervisor_ip is usually an address,
    but oVirt's display address override may set it to a name, and the
    proxy resolves either. A port is an integer from 1 to 65535. A host
    subject is free text, but has no business carrying a control
    character. Any of them may be absent, as each source leaves out the
    ones it does not use. Raises InvalidConsole naming the first field
    which fails.
    """
    _check_host('hypervisor', hypervisor)
    _check_host('hypervisor_ip', hypervisor_ip)
    _check_port('insecure_port', insecure_port)
    _check_port('secure_port', secure_port)
    _check_text('host_subject', host_subject)


def add_console(source=None, uuid=None, hypervisor=None, hypervisor_ip=None,
                insecure_port=None, secure_port=None, name=None, host_subject=None,
                ticket=None, **kwargs):
    """Insert a console, or refresh one which already exists.

    A ticket of None means the caller does not manage this console's
    ticket, and the stored one is left alone, so re-enumerating a
    console never erases a ticket its caller did not supply. A caller
    which does supply a ticket -- the static source, whose ticket is
    the password in sources.yaml -- owns it, so a changed one replaces
    the stored value. Sources which mint tickets keep them on the
    session's token row instead, not here; see session_ticket().

    Returns a tuple of CONSOLE_ADDED or CONSOLE_UPDATED and the sorted
    names of the fields an update changed, which is empty when the
    console is as it was. Only names are returned, so the caller can
    log them without ever handling the ticket's value.

    Raises InvalidConsole, storing nothing, when the connect target
    fails check_console_target().
    """
    check_console_target(hypervisor, hypervisor_ip, insecure_port, secure_port, host_subject)
    fields = {
        'hypervisor': hypervisor,
        'hypervisor_ip': hypervisor_ip,
        'insecure_port': insecure_port,
        'secure_port': secure_port,
        'name': name,
        'host_subject': host_subject,
    }
    if ticket is not None:
        fields['ticket'] = ticket

    with Session(ENGINE) as session:
        try:
            console = session.query(Console).\
                filter(Console.source == source).\
                filter(Console.uuid == uuid).\
                one()
        except exc.NoResultFound:
            session.add(Console(uuid, source, hypervisor, hypervisor_ip,
                                insecure_port, secure_port, name,
                                host_subject, ticket))
            session.commit()
            return CONSOLE_ADDED, []

        changed = sorted(field for field, value in fields.items()
                         if getattr(console, field) != value)
        for field in changed:
            setattr(console, field, fields[field])
        session.commit()

    return CONSOLE_UPDATED, changed


def get_consoles(include_audit=True, *, include_secrets: bool = False):
    """Fetch every known console.

    Only CONSOLE_PUBLIC_FIELDS are returned unless include_secrets is
    set, which only the code paths spending the console ticket may do.
    """
    sessions = defaultdict(list)
    out = []
    now = time.time()

    with Session(ENGINE) as session:
        try:
            for channel in session.query(ProxyChannel).all():
                sessions[channel.session_id].append(
                    (channel.node, channel.connection_ref or channel.pid))

            for console in session.query(Console).order_by(Console.name).all():
                if include_secrets:
                    c = console.export()
                else:
                    c = console.export_public()
                c['sessions'] = []
                c['token_count'] = 0

                for token in session.query(ConsoleToken).\
                        filter(ConsoleToken.source == c['source']).\
                        filter(ConsoleToken.uuid == c['uuid']).\
                        all():
                    if token.expires > now:
                        c['token_count'] += 1
                    if token.session_id in sessions:
                        c['sessions'].append(token.session_id)

                c['audit'] = []
                if include_audit:
                    events_by_timestamp = {}
                    with Session(ENGINE) as subsession:
                        for audit in subsession.query(AuditEvent).\
                                filter(AuditEvent.source == c['source']).\
                                filter(AuditEvent.uuid == c['uuid']).\
                                order_by(desc(AuditEvent.timestamp)).\
                                limit(20).\
                                all():
                            events_by_timestamp[audit.timestamp] = audit.export()
                    for timestamp in sorted(events_by_timestamp):
                        c['audit'].append(events_by_timestamp[timestamp])

                out.append(c)

        except exc.NoResultFound:
            ...

    return out


def get_console(source, uuid, detailed=False, *,
                include_secrets: bool = False):
    """Fetch a single console by source and uuid, or None.

    Only CONSOLE_PUBLIC_FIELDS are returned unless include_secrets is
    set, which only the code paths spending the console ticket may do.
    """
    now = time.time()

    with Session(ENGINE) as session:
        try:
            console = session.query(Console).\
                filter(Console.source == source).\
                filter(Console.uuid == uuid).\
                one()
            if include_secrets:
                c = console.export()
            else:
                c = console.export_public()
            if not detailed:
                return c

            # TODO(mikal): this is a bit terrible. This is all sessions for all
            # consoles.
            sessions = defaultdict(list)
            for channel in session.query(ProxyChannel).all():
                sessions[channel.session_id].append(
                    (channel.node, channel.connection_ref or channel.pid))

            c['sessions'] = []
            c['token_count'] = 0
            for token in session.query(ConsoleToken).\
                    filter(ConsoleToken.source == c['source']).\
                    filter(ConsoleToken.uuid == c['uuid']).\
                    all():
                if token.expires > now:
                    c['token_count'] += 1
                if token.session_id in sessions:
                    c['sessions'].append(token.session_id)

            return c

        except exc.NoResultFound:
            return None


def remove_console(source=None, uuid=None, **kwargs):
    with Session(ENGINE) as session:
        session.query(Console).\
            filter(Console.source == source).\
            filter(Console.uuid == uuid).\
            delete()
        session.commit()


# The console token fields which are credentials, and which export() leaves
# out unless include_secrets is set. backend_ticket is the hypervisor's
# password for the console, which the client never sees, and
# backend_connect_host is the signed host a CONNECT proxy is asked for,
# which is as good as a password to anyone who can reach that proxy. The
# client token is not listed because it is the value the API issued to that
# client.
CONSOLE_TOKEN_SECRET_FIELDS = ['backend_ticket', 'backend_connect_host']


class ConsoleToken(Base):
    __tablename__ = 'consoletokens'
    # Declared to match migration 3b8d5f1a6c92, which is what creates it
    # in a deployed database. remove_console() relies on the cascade to
    # delete a console's tokens, and only that console's: the reference
    # is to the (source, uuid) pair, so one source retiring an
    # identifier leaves another source's tokens for it alone.
    __table_args__ = (
        ForeignKeyConstraint(
            ['source', 'uuid'], ['consoles.source', 'consoles.uuid'],
            onupdate='CASCADE', ondelete='CASCADE',
            name='fk_consoletokens_console'),
    )

    token = Column(String, primary_key=True)
    session_id = Column(String)
    uuid = Column(String)
    source = Column(String)
    created = Column(Integer)
    expires = Column(Integer)
    # The ticket a source which mints them issued for this session, shared
    # by every channel of the session on every proxy node, and the epoch
    # second it stops being valid. Both are NULL until the first channel
    # connects, and again once clear_expired_backend_tickets() has run
    # after either the ticket or the token expired. See session_ticket().
    backend_ticket = Column(String, nullable=True)
    backend_ticket_expires = Column(Integer, nullable=True)
    # The tunnel minted with that ticket, for a console which is only
    # reachable through an HTTP CONNECT proxy: the proxy, the host to ask it
    # for, and the TLS port behind it. Written and cleared with the ticket,
    # and all NULL when the console is dialled directly.
    backend_proxy_uri = Column(String, nullable=True)
    backend_connect_host = Column(String, nullable=True)
    backend_port = Column(Integer, nullable=True)
    # The certificate subject reported by the host that ticket was minted
    # on, which the backend leg is pinned against instead of the console
    # row's. Written and cleared with the ticket. NULL when the source
    # reported none, and the row's subject stands.
    backend_host_subject = Column(String, nullable=True)

    def __init__(self, token, session_id, source, uuid, created, expires):
        self.token = token
        self.session_id = session_id
        self.source = source
        self.uuid = uuid
        self.created = created
        self.expires = expires

    def export(self, include_secrets: bool = False):
        """Export the token row.

        backend_ticket is a live hypervisor password and backend_connect_host
        a signed tunnel credential, so both are left out unless
        include_secrets is set. The ticket's expiry, the tunnel's proxy and
        port, and the host subject it was minted against are not
        credentials and are always included.
        """
        out = {
            'token': self.token,
            'session_id': self.session_id,
            'uuid': self.uuid,
            'source': self.source,
            'created': self.created,
            'expires': self.expires,
            'backend_ticket': self.backend_ticket,
            'backend_ticket_expires': self.backend_ticket_expires,
            'backend_proxy_uri': self.backend_proxy_uri,
            'backend_connect_host': self.backend_connect_host,
            'backend_port': self.backend_port,
            'backend_host_subject': self.backend_host_subject
        }
        if not include_secrets:
            for field in CONSOLE_TOKEN_SECRET_FIELDS:
                del out[field]
        return out


def add_token(token, session_id, source, uuid, created, expires):
    with Session(ENGINE) as session:
        try:
            session.query(ConsoleToken).filter(ConsoleToken.token == token).one()
            raise ReusedToken('We already have token %s' % token)
        except exc.NoResultFound:
            token = ConsoleToken(token, session_id, source, uuid, created,
                                 expires)
            session.add(token)
            session.commit()
            return token.export()


def get_tokens_by_console(source, uuid):
    out = []
    with Session(ENGINE) as session:
        try:
            for c in session.query(ConsoleToken).\
                    filter(ConsoleToken.source == source).\
                    filter(ConsoleToken.uuid == uuid).\
                    all():
                out.append(c.export())
        except exc.NoResultFound:
            ...
    return out


def get_token_by_token(token):
    with Session(ENGINE) as session:
        try:
            c = session.query(ConsoleToken).\
                filter(ConsoleToken.token == token).\
                filter(ConsoleToken.expires > int(time.time())).\
                one()
            return c.export()
        except exc.NoResultFound:
            return None


def get_token_by_session_id(session_id):
    with Session(ENGINE) as session:
        try:
            c = session.query(ConsoleToken).\
                filter(ConsoleToken.session_id == session_id).\
                one()
            return c.export()
        except exc.NoResultFound:
            return None


def remove_session(session_id):
    with Session(ENGINE) as session:
        try:
            c = session.query(ConsoleToken).\
                filter(ConsoleToken.session_id == session_id).\
                one()
            session.delete(c)
            session.commit()
        except exc.NoResultFound:
            return None


def reap_expired_tokens():
    # This is a little subtle. We only reap tokens when they have both expired,
    # and have no open sessions. Otherwise we lose the mapping between a session
    # id and the console it is for.
    with Session(ENGINE) as session:
        candidates = []
        reaped = []

        try:
            for c in session.query(ConsoleToken).\
                    filter(ConsoleToken.expires < int(time.time())).\
                    all():
                candidates.append(c)

            for c in candidates:
                count = session.query(ProxyChannel).\
                    filter(ProxyChannel.session_id == c.session_id).\
                    count()
                if count == 0:
                    reaped.append(c.export())
                    session.delete(c)
        except exc.NoResultFound:
            ...
        finally:
            session.commit()

        return reaped


def _ticket_reusable(token, stored_tunnel, reuse_margin):
    """Whether the ticket stored on a token row can serve another channel."""
    if token.backend_ticket is None or token.backend_ticket_expires is None:
        return False
    if token.backend_ticket_expires - time.time() < reuse_margin:
        return False

    # No tunnel at all is a console dialled directly; a partial one is not.
    return stored_tunnel is None or tunnel_complete(stored_tunnel)


def session_ticket(session_id, mint, lifetime, reuse_margin):
    """Return the backend console ticket for a session, minting it if need be.

    Every channel of a session presents the same ticket to the hypervisor,
    and a source which mints tickets revokes the previous one for new
    connections when it mints another, so a session must mint once and
    share the result across every proxy node its channels land on. The
    token row is selected FOR UPDATE: the first channel holds the lock
    while it mints, and the others wait for it and then reuse what it
    stored. The lock is per session, so nothing but that session's own
    channels contends for it.

    A stored ticket is reused while at least reuse_margin seconds of it
    remain, unless its tunnel is only partly stored. Otherwise
    mint(lifetime) is called with the lock held and must return a
    MintedTicket; its ticket, expiry, tunnel and host subject are
    stored and returned. A ticket minted without a tunnel clears any tunnel
    stored with the previous one, and one minted without a host subject
    clears any subject stored with it, so a reusing channel pins against
    the host the stored ticket was actually minted on. If mint raises,
    nothing is stored and the exception propagates, so the next channel
    tries again.

    Raises UnknownSession if the session has no token row. The caller has
    already authorized the channel against that row, so this means the
    session was terminated or reaped in between, and the channel should be
    refused.
    """
    with Session(ENGINE) as session:
        try:
            token = session.query(ConsoleToken).\
                filter(ConsoleToken.session_id == session_id).\
                with_for_update().\
                one()
        except exc.NoResultFound:
            raise UnknownSession('No token for session %s' % session_id)

        stored_tunnel = None
        if (token.backend_proxy_uri is not None or
                token.backend_connect_host is not None or
                token.backend_port is not None):
            stored_tunnel = Tunnel(token.backend_proxy_uri,
                                   token.backend_connect_host,
                                   token.backend_port)
        if _ticket_reusable(token, stored_tunnel, reuse_margin):
            return MintedTicket(token.backend_ticket,
                                token.backend_ticket_expires, stored_tunnel,
                                token.backend_host_subject)

        try:
            minted = mint(lifetime)
        except Exception:
            session.rollback()
            raise

        tunnel = minted.tunnel
        token.backend_ticket = minted.ticket
        token.backend_ticket_expires = int(minted.expires)
        token.backend_proxy_uri = tunnel.proxy_uri if tunnel else None
        token.backend_connect_host = tunnel.connect_host if tunnel else None
        token.backend_port = tunnel.port if tunnel else None
        token.backend_host_subject = minted.host_subject
        session.commit()
        return MintedTicket(minted.ticket, int(minted.expires), tunnel,
                            minted.host_subject)


def clear_expired_backend_tickets():
    """Forget backend tickets nothing can use any more, returning the count.

    A ticket is useless once it has expired, and also once its token has:
    no channel can be authorized against an expired token, so nothing will
    present the ticket again. The token row itself outlives both while the
    session has channels open (see reap_expired_tokens()), so the ticket is
    cleared here rather than left for the row's deletion. The tunnel and
    the host subject minted with the ticket are cleared with it.
    """
    now = int(time.time())
    with Session(ENGINE) as session:
        count = session.query(ConsoleToken).\
            filter(ConsoleToken.backend_ticket.isnot(None)).\
            filter(or_(ConsoleToken.backend_ticket_expires < now,
                       ConsoleToken.expires < now)).\
            update({ConsoleToken.backend_ticket: None,
                    ConsoleToken.backend_ticket_expires: None,
                    ConsoleToken.backend_proxy_uri: None,
                    ConsoleToken.backend_connect_host: None,
                    ConsoleToken.backend_port: None,
                    ConsoleToken.backend_host_subject: None},
                   synchronize_session=False)
        session.commit()
        return count


class ProxyChannel(Base):
    __tablename__ = 'proxychannels'

    id = Column(Integer, primary_key=True, autoincrement=True)
    node = Column(String)
    pid = Column(Integer, nullable=True)
    created = Column(DateTime)
    client_ip = Column(String)
    client_port = Column(Integer)
    connection_id = Column(Integer)
    channel_type = Column(String)
    channel_id = Column(Integer)
    session_id = Column(String)
    # connection_ref is the per-connection key used by the gRPC path (the
    # Rust proxy has no per-worker pid). Unique so the by-ref upsert lookup
    # is a single indexed row rather than a table scan; nullable, and MySQL
    # permits multiple NULLs in a unique index, so pid-keyed Python-proxy
    # rows (connection_ref NULL) coexist.
    connection_ref = Column(String, nullable=True, unique=True, index=True)

    def __init__(self, node, pid, created):
        self.node = node
        self.pid = pid
        self.created = created

    def export(self):
        return {
            'id': self.id,
            'node': self.node,
            'pid': self.pid,
            'created': self.created,
            'client_ip': self.client_ip,
            'client_port': self.client_port,
            'connection_id': self.connection_id,
            'channel_type': self.channel_type,
            'channel_id': self.channel_id,
            'session_id': self.session_id,
            'connection_ref': self.connection_ref
        }


def record_channel_info_by_ref(node, connection_ref, client_ip=None, client_port=None,
                               connection_id=None, channel_type=None, channel_id=None,
                               session_id=None):
    with Session(ENGINE) as session:
        try:
            channel = session.query(ProxyChannel).\
                filter(ProxyChannel.connection_ref == connection_ref).\
                one()

        except exc.NoResultFound:
            channel = ProxyChannel(node, None, datetime.datetime.now())
            channel.connection_ref = connection_ref
            session.add(channel)

        for arg in ['client_ip', 'client_port', 'connection_id',
                    'channel_type', 'channel_id', 'session_id']:
            if locals()[arg]:
                setattr(channel, arg, locals()[arg])
        session.commit()


def remove_channel_by_ref(connection_ref):
    with Session(ENGINE) as session:
        try:
            for c in list(session.query(ProxyChannel).
                          filter(ProxyChannel.connection_ref == connection_ref).
                          all()):
                session.delete(c)
            session.commit()
        except exc.NoResultFound:
            return None


def remove_node_channels(node):
    with Session(ENGINE) as session:
        try:
            for c in session.query(ProxyChannel).\
                    filter(ProxyChannel.node == node).\
                    all():
                session.delete(c)
        except exc.NoResultFound:
            return None
        finally:
            session.commit()


def get_sessions():
    out = {}

    with Session(ENGINE) as session:
        session_consoles = {}
        for ct in session.query(ConsoleToken).all():
            session_consoles[ct.session_id] = {
                    'source': ct.source,
                    'uuid': ct.uuid
                }

        for session_id in session_consoles:
            c = session.query(Console).\
                filter(Console.source == session_consoles[session_id]['source']).\
                filter(Console.uuid == session_consoles[session_id]['uuid']).\
                one()
            session_consoles[session_id]['name'] = c.name

        try:
            for channel in session.query(ProxyChannel).all():
                session_id = channel.session_id
                if session_id not in out:
                    out[session_id] = session_consoles.get(session_id, {})
                    out[session_id]['channels'] = []

                if not session_id:
                    session_id = 'Unknown'
                if session_id in out:
                    out[session_id]['channels'].append(channel.export())
        except exc.NoResultFound:
            ...

    return out


class SessionTermination(Base):
    __tablename__ = 'session_terminations'

    # A session is terminated at most once; re-requesting is idempotent, so the
    # session_id is the primary key. requested_at is a time.time() float and
    # reason is a human-readable note for audit/debugging.
    session_id = Column(String, primary_key=True)
    requested_at = Column(Double)
    reason = Column(String, nullable=True)

    def __init__(self, session_id, requested_at, reason=None):
        self.session_id = session_id
        self.requested_at = requested_at
        self.reason = reason

    def export(self):
        return {
            'session_id': self.session_id,
            'requested_at': self.requested_at,
            'reason': self.reason
        }


def request_session_termination(session_id, reason=None):
    # Record the intent to terminate a session. The API (possibly on a
    # different machine from any proxy) writes this row; each proxy node's
    # daemon polls it for the sessions it holds live channels for and pushes a
    # TerminateSession event to its local proxy. Idempotent: a session is
    # terminated at most once, so re-requesting refreshes the existing row
    # rather than erroring.
    with Session(ENGINE) as session:
        try:
            existing = session.query(SessionTermination).\
                filter(SessionTermination.session_id == session_id).\
                one()
            existing.requested_at = time.time()
            if reason is not None:
                existing.reason = reason
            session.commit()
            return
        except exc.NoResultFound:
            ...

        termination = SessionTermination(session_id, time.time(), reason)
        session.add(termination)
        try:
            session.commit()
        except IntegrityError:
            # Race: another API call inserted the same session_id between our
            # lookup and insert. The row now exists, which is exactly what we
            # wanted, so roll back and treat it as already recorded.
            session.rollback()


def terminate_session(session_id, source, uuid, reason=None):
    # Terminate a proxy session. Deleting the token blocks NEW connections;
    # recording a termination intent is what drops the IN-FLIGHT ones (each
    # proxy node polls session_terminations for the sessions it holds live
    # channels for and pushes a TerminateSession event to its local proxy).
    # Then audit it. Shared by the ConsolesTerminate and SessionTerminate API
    # endpoints so the sequence stays identical.
    remove_session(session_id)
    request_session_termination(session_id, reason=reason)
    add_audit_event(
        source, uuid, session_id, None, None, None,
        'Session terminated by request')


def get_terminations_for_node(node):
    # Return the session_ids that are BOTH marked for termination AND live on
    # this node (i.e. the sessions this node must drop). Scoped to node: a
    # session terminated but only live on another node is that node's job.
    # Implemented as a two-query intersection -- gather this node's live
    # session_ids, then filter session_terminations to that set.
    out = []
    with Session(ENGINE) as session:
        try:
            live = {
                c.session_id for c in session.query(ProxyChannel).
                filter(ProxyChannel.node == node).
                filter(ProxyChannel.session_id.isnot(None)).
                all()}
            if not live:
                return out

            for t in session.query(SessionTermination).\
                    filter(SessionTermination.session_id.in_(live)).\
                    all():
                out.append(t.session_id)
        except exc.NoResultFound:
            ...
    return out


def reap_session_terminations(max_age_seconds):
    # Delete termination-intent rows older than max_age_seconds. By then every
    # node has had time to poll and push; the Rust side is idempotent so a
    # late or duplicate event is a no-op. Returns the number of rows deleted.
    cutoff = time.time() - max_age_seconds
    with Session(ENGINE) as session:
        count = session.query(SessionTermination).\
            filter(SessionTermination.requested_at < cutoff).\
            delete(synchronize_session=False)
        session.commit()
        return count


class AuditEvent(Base):
    __tablename__ = 'auditevents'

    source = Column(String, primary_key=True)
    uuid = Column(String, primary_key=True)
    session_id = Column(String)
    channel = Column(String)
    node = Column(String)
    # pid holds an OS process id when written by the Python proxy path, or a
    # proxy-generated connection_ref when written by the gRPC path. It is a
    # String to accommodate both; treat it as an opaque per-connection tag.
    pid = Column(String)
    timestamp = Column(DATETIME(fsp=6), primary_key=True, server_default=text('CURRENT_TIMESTAMP(6)'))
    message = Column(Text)

    def __init__(self, source, uuid, session_id, channel, node, pid, message):
        self.source = source
        self.uuid = uuid
        self.session_id = session_id
        self.channel = channel
        self.node = node
        self.pid = pid
        self.message = message

    def export(self):
        return {
            'source': self.source,
            'uuid': self.uuid,
            'session_id': self.session_id,
            'channel': self.channel,
            'node': self.node,
            'pid': self.pid,
            'timestamp': self.timestamp,
            'message': self.message
        }


def add_audit_event(source, uuid, session_id, channel, node, pid, message):
    """Record an audit event, and log it.

    The message is stored and logged with its control characters
    escaped. Some messages carry a value from outside Kerbside -- a
    username, or whatever the proxy reports over RecordAuditEvent -- and
    the audit trail is one event to a row and one to a log line, so a
    newline in that value must not be able to forge another.
    """
    message = util.escape_control_characters(message)
    with Session(ENGINE) as session:
        event = AuditEvent(source, uuid, session_id, channel, node, pid, message)
        session.add(event)
        session.commit()

    # pid holds the proxy's connection_ref, which is what the proxy and the
    # gRPC servicer call this connection in their own log lines.
    fields = {
        'source': source,
        'uuid': uuid,
        'session_id': session_id,
        'channel_type': channel,
        'node': node,
        'connection_ref': pid
    }
    LOG.with_fields(
        {k: v for k, v in fields.items() if v is not None}
    ).info('Audit: %s' % message)


def count_audit_events(source, uuid):
    with Session(ENGINE) as session:
        try:
            c = session.query(AuditEvent).\
                filter(AuditEvent.source == source).\
                filter(AuditEvent.uuid == uuid).\
                count()
            return c
        except exc.NoResultFound:
            ...
    return 0


def get_audit_events(source, uuid, limit=20):
    out = []
    with Session(ENGINE) as session:
        try:
            for e in session.query(AuditEvent).\
                    filter(AuditEvent.source == source).\
                    filter(AuditEvent.uuid == uuid).\
                    order_by(desc(AuditEvent.timestamp)).\
                    limit(limit).\
                    all():
                out.append(e.export())
        except exc.NoResultFound:
            ...

    out.reverse()
    return out


class SfTokenJti(Base):
    __tablename__ = 'sf_token_jtis'

    # Records a Shaken Fist VDI console JWT's jti (a uuid4 hex) once its
    # signature has verified, so the /sf-console.vv exchange can reject a
    # replayed token. expiry mirrors the token's own exp claim (a
    # time.time()-style float): once that has passed the token could not be
    # replayed successfully anyway, so the reaper is free to drop the row.
    jti = Column(String(32), primary_key=True)
    # Double, never Float: MySQL and MariaDB store Float as single precision,
    # which rounds an epoch time to a multiple of 128 seconds and so would
    # let the reaper drop a jti while its token can still be replayed. The
    # same holds for every time.time() column here (issue #533).
    expiry = Column(Double)

    def __init__(self, jti, expiry):
        self.jti = jti
        self.expiry = expiry

    def export(self):
        return {
            'jti': self.jti,
            'expiry': self.expiry
        }


def add_sf_token_jti(jti, expiry):
    # The primary key on jti is the single-use guard, so there is no lookup
    # first: two concurrent exchanges of one token would both find nothing
    # and both insert. Instead the loser's commit collides on the key, and
    # that collision is what reports the reuse.
    with Session(ENGINE) as session:
        row = SfTokenJti(jti, expiry)
        session.add(row)
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            raise ReusedJti('We already have jti %s' % jti)
        return row.export()


def sf_token_jti_exists(jti):
    with Session(ENGINE) as session:
        try:
            session.query(SfTokenJti).filter(SfTokenJti.jti == jti).one()
            return True
        except exc.NoResultFound:
            return False


def reap_expired_sf_token_jtis():
    # Unlike consoletokens, a jti has no session or live-channel concept to
    # protect -- it is purely time-bounded (PyJWT already refused the token
    # once its exp passed), so this is a straight TTL delete, no liveness
    # check needed.
    with Session(ENGINE) as session:
        reaped = []

        try:
            for j in session.query(SfTokenJti).\
                    filter(SfTokenJti.expiry < int(time.time())).\
                    all():
                reaped.append(j.export())
                session.delete(j)
        except exc.NoResultFound:
            ...
        finally:
            session.commit()

        return reaped


class SfTokenKeys(Base):
    __tablename__ = 'sf_token_keys'

    # Caches one shakenfist source's signing public keys (Shaken Fist's
    # public_view payload, verbatim JSON) so offline JWT verification never
    # calls Shaken Fist on the hot path -- only a cache miss on an unknown
    # kid triggers a refetch. source matches sources.name (no FK: sources
    # are ephemeral YAML-loaded objects reloaded by the maintenance loop,
    # not a stable referenced row). fetched_at is a time.time() float.
    source = Column(String(255), primary_key=True)
    keys_json = Column(Text)
    fetched_at = Column(Double)

    def __init__(self, source, keys_json, fetched_at):
        self.source = source
        self.keys_json = keys_json
        self.fetched_at = fetched_at

    def export(self):
        return {
            'source': self.source,
            'keys_json': self.keys_json,
            'fetched_at': self.fetched_at
        }


def upsert_sf_token_keys(source, keys_json, fetched_at):
    with Session(ENGINE) as session:
        try:
            row = session.query(SfTokenKeys).\
                filter(SfTokenKeys.source == source).\
                one()
            row.keys_json = keys_json
            row.fetched_at = fetched_at
        except exc.NoResultFound:
            row = SfTokenKeys(source, keys_json, fetched_at)
            session.add(row)
        session.commit()
        return row.export()


def get_sf_token_keys(source):
    with Session(ENGINE) as session:
        try:
            row = session.query(SfTokenKeys).\
                filter(SfTokenKeys.source == source).\
                one()
            return row.keys_json
        except exc.NoResultFound:
            return None
