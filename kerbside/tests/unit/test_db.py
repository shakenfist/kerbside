import io
from unittest import mock
import time

from sqlalchemy import create_engine
from sqlalchemy import event
from sqlalchemy.dialects import mysql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
import testtools

from kerbside import db
from kerbside import util
from kerbside.sources import base as source_base
from kerbside.sources import static as static_source


class SessionTerminationDbTestCase(testtools.TestCase):
    """Exercise the session_terminations helpers against a real (sqlite) DB.

    db.py talks to a module-level ENGINE; here it is pointed at an in-memory
    sqlite database with the ORM schema created, so the query logic (the
    terminated-and-live-here intersection, the TTL reap, idempotent insert)
    runs for real rather than being mocked.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        # Create only the tables these helpers touch. The full metadata cannot
        # be created under sqlite (auditevents uses a MySQL CURRENT_TIMESTAMP(6)
        # default sqlite cannot parse), and these two tables are all we need.
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.SessionTermination.__table__, db.ProxyChannel.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

    def _terminations(self):
        with Session(self.engine) as session:
            return session.query(db.SessionTermination).all()

    def test_request_session_termination_is_idempotent(self):
        db.request_session_termination('sess', reason='first')
        db.request_session_termination('sess', reason='second')

        rows = self._terminations()
        self.assertEqual(1, len(rows))
        self.assertEqual('sess', rows[0].session_id)
        # The reason is refreshed on the repeat request.
        self.assertEqual('second', rows[0].reason)

    def test_get_terminations_for_node_intersection(self):
        # Terminated AND live on this node -> returned.
        db.record_channel_info_by_ref(
            'node-a', 'ref-here', session_id='sess-here')
        # Terminated but only live on another node -> NOT returned for node-a.
        db.record_channel_info_by_ref(
            'node-b', 'ref-other', session_id='sess-other')
        # Live on this node but not terminated -> NOT returned.
        db.record_channel_info_by_ref(
            'node-a', 'ref-live', session_id='sess-live')

        db.request_session_termination('sess-here')
        db.request_session_termination('sess-other')
        # Terminated but not live anywhere (e.g. a merely-expired token) ->
        # NOT returned.
        db.request_session_termination('sess-nolive')

        self.assertEqual(['sess-here'], db.get_terminations_for_node('node-a'))

    def test_get_terminations_for_node_empty_when_no_live_channels(self):
        db.request_session_termination('sess')
        self.assertEqual([], db.get_terminations_for_node('node-a'))

    def test_reap_session_terminations_deletes_aged_rows(self):
        db.request_session_termination('old')
        db.request_session_termination('fresh')

        # Age the 'old' row well past the TTL.
        with Session(self.engine) as session:
            row = session.query(db.SessionTermination).\
                filter(db.SessionTermination.session_id == 'old').one()
            row.requested_at = time.time() - 10000
            session.commit()

        deleted = db.reap_session_terminations(300)
        self.assertEqual(1, deleted)

        remaining = [r.session_id for r in self._terminations()]
        self.assertEqual(['fresh'], remaining)


class SfTokenJtiDbTestCase(testtools.TestCase):
    """Exercise the sf_token_jtis helpers (single-use JWT tracking) against a
    real (sqlite) DB, matching SessionTerminationDbTestCase's approach.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine, tables=[db.SfTokenJti.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

    def _jtis(self):
        with Session(self.engine) as session:
            return session.query(db.SfTokenJti).all()

    def test_add_then_exists(self):
        self.assertFalse(db.sf_token_jti_exists('some-jti'))
        db.add_sf_token_jti('some-jti', time.time() + 300)
        self.assertTrue(db.sf_token_jti_exists('some-jti'))

    def test_add_duplicate_raises_reused_jti(self):
        db.add_sf_token_jti('dupe-jti', time.time() + 300)
        self.assertRaises(
            db.ReusedJti, db.add_sf_token_jti, 'dupe-jti', time.time() + 300)

    def test_concurrent_add_raises_reused_jti(self):
        # Issue #409. Two concurrent exchanges of one token can both look for
        # its jti before either has inserted it. Model the loser of that race
        # by hiding the winner's row from any lookup, so that only the primary
        # key stands between it and a second insert. That collision must
        # surface as ReusedJti, which the API turns into an audited 401,
        # rather than as an IntegrityError and a 500.
        expiry = time.time() + 300
        db.add_sf_token_jti('raced-jti', expiry)

        unseen = mock.MagicMock()
        unseen.filter.return_value.one.side_effect = (
            db.exc.NoResultFound())
        with mock.patch.object(Session, 'query', return_value=unseen):
            self.assertRaises(
                db.ReusedJti, db.add_sf_token_jti, 'raced-jti',
                time.time() + 600)

        rows = self._jtis()
        self.assertEqual(['raced-jti'], [r.jti for r in rows])
        self.assertEqual(expiry, rows[0].expiry)

    def test_reap_expired_sf_token_jtis_removes_expired_keeps_live(self):
        db.add_sf_token_jti('expired-jti', time.time() - 100)
        db.add_sf_token_jti('live-jti', time.time() + 300)

        reaped = db.reap_expired_sf_token_jtis()
        self.assertEqual(['expired-jti'], [r['jti'] for r in reaped])

        remaining = [r.jti for r in self._jtis()]
        self.assertEqual(['live-jti'], remaining)
        self.assertTrue(db.sf_token_jti_exists('live-jti'))
        self.assertFalse(db.sf_token_jti_exists('expired-jti'))


class SfTokenKeysDbTestCase(testtools.TestCase):
    """Exercise the sf_token_keys helpers (cached Shaken Fist signing keys)
    against a real (sqlite) DB, matching SessionTerminationDbTestCase's
    approach.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine, tables=[db.SfTokenKeys.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

    def test_get_sf_token_keys_returns_none_when_absent(self):
        self.assertIsNone(db.get_sf_token_keys('sf1'))

    def test_upsert_sf_token_keys_inserts_then_updates(self):
        first_fetch = time.time()
        db.upsert_sf_token_keys('sf1', '{"active_kid": "a"}', first_fetch)
        self.assertEqual(
            '{"active_kid": "a"}', db.get_sf_token_keys('sf1'))

        second_fetch = first_fetch + 60
        db.upsert_sf_token_keys('sf1', '{"active_kid": "b"}', second_fetch)
        self.assertEqual(
            '{"active_kid": "b"}', db.get_sf_token_keys('sf1'))

        # The upsert replaced the row rather than adding a second one.
        with Session(self.engine) as session:
            rows = session.query(db.SfTokenKeys).all()
        self.assertEqual(1, len(rows))
        self.assertEqual(second_fetch, rows[0].fetched_at)


class SourceSecretsDbTestCase(testtools.TestCase):
    """The database layer decides what a source looks like to a caller.

    Issue #132: two API handlers each had to remember to strip the
    backend cloud password, and one of them did not. get_source() and
    get_sources() now return the non-secret representation by default,
    so forgetting means returning less, not leaking more.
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

    def test_get_source_omits_secrets_by_default(self):
        source = db.get_source('sf1')

        self.assertNotIn('password', source)
        self.assertEqual('sf1', source['name'])

    def test_get_source_with_secrets_is_opt_in(self):
        source = db.get_source('sf1', include_secrets=True)

        self.assertEqual('sekrit-source-password', source['password'])

    def test_get_sources_omits_secrets_by_default(self):
        sources = db.get_sources()

        self.assertEqual(1, len(sources))
        self.assertNotIn('password', sources[0])

    def test_get_sources_with_secrets_is_opt_in(self):
        sources = db.get_sources(include_secrets=True)

        self.assertEqual('sekrit-source-password', sources[0]['password'])

    def test_public_export_keeps_the_non_secret_fields(self):
        # ca_cert is the public half of the backend's TLS identity, not
        # a credential, and the sources page renders it. url says which
        # cloud the source is.
        source = db.get_source('sf1')

        self.assertEqual('CA-CERT-MARKER', source['ca_cert'])
        self.assertEqual('https://sf.example.com/api', source['url'])

    def test_public_export_omits_the_username(self):
        self.assertNotIn('username', db.get_source('sf1'))
        self.assertNotIn('username', db.get_sources()[0])

    def test_username_is_available_with_secrets(self):
        self.assertEqual(
            'sfvdi', db.get_source('sf1', include_secrets=True)['username'])

    def test_public_export_is_exactly_this_field_set(self):
        # Pinned rather than derived from SOURCE_PUBLIC_FIELDS on
        # purpose. A test which walks the same list the code walks
        # agrees with whatever the code does, including being wrong;
        # this one fails when a column starts being returned to API
        # clients, and the way to make it pass is to decide that it
        # should be.
        source = db.get_source('sf1')

        self.assertEqual(
            ['ca_cert', 'deleted', 'errored', 'last_seen', 'name',
             'project_domain_id', 'project_name', 'require_host_subject',
             'seen_by', 'type', 'url', 'user_domain_id'],
            sorted(source.keys()))

    def test_every_exported_field_is_classified(self):
        # The pair above and below this one only see fields somebody
        # has already thought about. This one sees the fields nobody
        # has: a column added to export() and to neither list fails
        # here, which is the failure mode of issue #132.
        exported = set(db.get_source('sf1', include_secrets=True).keys())
        classified = (set(db.SOURCE_PUBLIC_FIELDS) |
                      set(db.SOURCE_PRIVATE_FIELDS) |
                      set(db.SOURCE_SECRET_FIELDS))

        self.assertEqual(set(), exported - classified,
                         'exported source fields are neither public, '
                         'private nor secret')
        self.assertEqual(set(), classified - exported,
                         'classified source fields are not exported at all')

    def test_secret_fields_are_never_public(self):
        self.assertEqual(
            set(),
            set(db.SOURCE_PUBLIC_FIELDS) & set(db.SOURCE_SECRET_FIELDS))

    def test_private_fields_are_neither_public_nor_secret(self):
        private = set(db.SOURCE_PRIVATE_FIELDS)
        self.assertEqual(set(), private & set(db.SOURCE_PUBLIC_FIELDS))
        self.assertEqual(set(), private & set(db.SOURCE_SECRET_FIELDS))

    def test_get_source_returns_none_when_absent(self):
        self.assertIsNone(db.get_source('nosuch'))


class ConsoleSecretsDbTestCase(testtools.TestCase):
    """The database layer decides what a console looks like too.

    The source fix left console tickets being stripped by each handler
    which returned one, which is structurally the same arrangement that
    produced #132. get_console() and get_consoles() now return the
    non-secret representation by default, and the two callers which
    spend the ticket opt in.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.Console.__table__, db.ConsoleToken.__table__,
                    db.ProxyChannel.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        db.add_console(
            source='sf1', uuid='console-1', hypervisor='hv1',
            hypervisor_ip='10.0.0.1', insecure_port=5900, secure_port=5901,
            name='a console', host_subject='CN=hv1',
            ticket='sekrit-hypervisor-ticket')

    def test_get_console_omits_secrets_by_default(self):
        console = db.get_console('sf1', 'console-1')

        self.assertNotIn('ticket', console)
        self.assertEqual('console-1', console['uuid'])

    def test_get_console_with_secrets_is_opt_in(self):
        console = db.get_console('sf1', 'console-1', include_secrets=True)

        self.assertEqual('sekrit-hypervisor-ticket', console['ticket'])

    def test_get_console_detailed_omits_secrets_by_default(self):
        # detailed=True takes a different path through get_console(),
        # so it gets its own assertion rather than being assumed.
        console = db.get_console('sf1', 'console-1', detailed=True)

        self.assertNotIn('ticket', console)
        self.assertEqual([], console['sessions'])

    def test_get_consoles_omits_secrets_by_default(self):
        # include_audit=False because the auditevents table's schema
        # does not create under sqlite; the audit scan is orthogonal to
        # what a console dict contains.
        consoles = db.get_consoles(include_audit=False)

        self.assertEqual(1, len(consoles))
        self.assertNotIn('ticket', consoles[0])

    def test_get_consoles_with_secrets_is_opt_in(self):
        consoles = db.get_consoles(
            include_audit=False, include_secrets=True)

        self.assertEqual('sekrit-hypervisor-ticket', consoles[0]['ticket'])

    def test_public_export_is_exactly_this_field_set(self):
        # Pinned rather than derived from CONSOLE_PUBLIC_FIELDS, for
        # the same reason as the source equivalent above: a test which
        # walks the same list the code walks agrees with the code even
        # when the code is wrong.
        console = db.get_console('sf1', 'console-1')

        self.assertEqual(
            ['discovered', 'host_subject', 'hypervisor', 'hypervisor_ip',
             'insecure_port', 'name', 'secure_port', 'source', 'uuid'],
            sorted(console.keys()))

    def test_every_exported_field_is_classified(self):
        exported = set(
            db.get_console('sf1', 'console-1', include_secrets=True).keys())
        classified = (set(db.CONSOLE_PUBLIC_FIELDS) |
                      set(db.CONSOLE_SECRET_FIELDS))

        self.assertEqual(set(), exported - classified,
                         'exported console fields are neither public nor '
                         'secret')
        self.assertEqual(set(), classified - exported,
                         'classified console fields are not exported at all')

    def test_secret_fields_are_never_public(self):
        self.assertEqual(
            set(),
            set(db.CONSOLE_PUBLIC_FIELDS) & set(db.CONSOLE_SECRET_FIELDS))

    def test_get_console_returns_none_when_absent(self):
        self.assertIsNone(db.get_console('sf1', 'nosuch'))


class ConsoleKeyedOnSourceTestCase(testtools.TestCase):
    """Two sources publishing one identifier are two consoles (#468).

    The identifier is only unique within the source which published it,
    and a static source's identifiers are whatever the operator wrote.
    Keyed on the identifier alone, the second source overwrote the
    first's hypervisor and ports while the row kept the first's source,
    so a token issued for one console was relayed to the other.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.Console.__table__, db.ConsoleToken.__table__,
                    db.ProxyChannel.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        for source, ip, ticket in (('cloud', '10.0.0.1', 'cloud-ticket'),
                                   ('lab', '10.9.9.9', 'lab-ticket')):
            self.assertEqual(
                (db.CONSOLE_ADDED, []),
                db.add_console(
                    source=source, uuid='shared', hypervisor='hv',
                    hypervisor_ip=ip, insecure_port=5900, secure_port=None,
                    name=source, host_subject=None, ticket=ticket))

    def test_each_source_gets_its_own_console(self):
        cloud = db.get_console('cloud', 'shared', include_secrets=True)
        lab = db.get_console('lab', 'shared', include_secrets=True)

        self.assertEqual(('cloud', '10.0.0.1', 'cloud-ticket'),
                         (cloud['source'], cloud['hypervisor_ip'],
                          cloud['ticket']))
        self.assertEqual(('lab', '10.9.9.9', 'lab-ticket'),
                         (lab['source'], lab['hypervisor_ip'],
                          lab['ticket']))
        self.assertEqual(2, len(db.get_consoles(include_audit=False)))

    def test_lookup_under_another_source_finds_nothing(self):
        self.assertIsNone(db.get_console('elsewhere', 'shared'))

    def test_update_touches_only_its_own_source(self):
        self.assertEqual(
            (db.CONSOLE_UPDATED, ['hypervisor_ip']),
            db.add_console(
                source='lab', uuid='shared', hypervisor='hv',
                hypervisor_ip='10.9.9.10', insecure_port=5900,
                secure_port=None, name='lab', host_subject=None,
                ticket='lab-ticket'))

        self.assertEqual(
            '10.0.0.1', db.get_console('cloud', 'shared')['hypervisor_ip'])

    def test_remove_touches_only_its_own_source(self):
        db.remove_console(source='lab', uuid='shared')

        self.assertIsNone(db.get_console('lab', 'shared'))
        self.assertIsNotNone(db.get_console('cloud', 'shared'))


class ConsoleTokenCascadeTestCase(testtools.TestCase):
    """remove_console() deletes the console's tokens through the database.

    It issues one bulk delete, with no ORM relationship, so the tokens go
    only because fk_consoletokens_console cascades -- and they must be
    only that console's: a reference to the identifier alone would also
    delete another source's tokens for the same identifier (#468).
    SQLite enforces foreign keys only when asked, so this engine asks.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        event.listen(
            self.engine, 'connect',
            lambda conn, _: conn.execute('PRAGMA foreign_keys=ON'))
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.Console.__table__, db.ConsoleToken.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        for source in ('cloud', 'lab'):
            db.add_console(
                source=source, uuid='shared', hypervisor='hv',
                hypervisor_ip='10.0.0.1', insecure_port=5900,
                secure_port=None, name=source, host_subject=None,
                ticket='ticket')
            db.add_token('%s-token' % source, None, source, 'shared',
                         0, 2 ** 31)

    def test_remove_deletes_only_that_consoles_tokens(self):
        db.remove_console(source='lab', uuid='shared')

        self.assertEqual([], db.get_tokens_by_console('lab', 'shared'))
        self.assertEqual(
            ['cloud-token'],
            [t['token'] for t in db.get_tokens_by_console('cloud', 'shared')])

    def test_a_token_needs_its_console(self):
        self.assertRaises(
            IntegrityError, db.add_token, 'orphan', None, 'elsewhere',
            'shared', 0, 2 ** 31)


class StaticSourceRoundTripTestCase(testtools.TestCase):
    """A static entry must read back as unchanged on the next pass.

    YAML types an unquoted 123456 as an int and a quoted "5910" as a
    str, where the database returns the column's type. util.load_sources()
    reads both as text and the static source makes the port an int;
    unnormalised, each would be reported as changed and audited on every
    60 second pass, forever.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine, tables=[db.Console.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

    def test_yaml_typed_entry_is_stable_across_passes(self):
        text = (
            '- source: lab\n'
            '  type: static\n'
            '  consoles:\n'
            '    - {uuid: 1001, name: 4, hypervisor: bench,\n'
            '       hypervisor_ip: 10.0.0.1, insecure_port: 5910,\n'
            '       secure_port: "5911", ticket: 012345, host_subject: null}\n')
        results = []
        for _ in range(2):
            source = static_source.StaticSource(
                **util.load_sources(io.StringIO(text))[0])
            self.assertFalse(source.errored)
            for console in source():
                results.append(db.add_console(**console))

        self.assertEqual(
            [(db.CONSOLE_ADDED, []), (db.CONSOLE_UPDATED, [])], results)


class AddConsoleUpdateTestCase(testtools.TestCase):
    """Pin which fields add_console() refreshes on an existing console.

    The update branch assigns every mutable field, and the ticket too
    when the caller supplies one (issue #463), and reports the
    names of the fields that changed (issue #459). A caller which passes
    no ticket -- every driver but the static one -- must leave the
    stored ticket alone, rather than erase a ticket it does not manage.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine, tables=[db.Console.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

    def _console(self, uuid='console-1'):
        with Session(self.engine) as session:
            return session.query(db.Console).filter(
                db.Console.uuid == uuid).one()

    def _add(self, **overrides):
        kwargs = {
            'source': 'lab',
            'uuid': 'console-1',
            'hypervisor': 'bench',
            'hypervisor_ip': '10.0.0.1',
            'insecure_port': 5900,
            'secure_port': None,
            'name': 'first name',
            'host_subject': None,
            'ticket': 'first-password',
        }
        kwargs.update(overrides)
        return db.add_console(**kwargs)

    def test_insert_then_update_refreshes_every_field(self):
        self.assertEqual((db.CONSOLE_ADDED, []), self._add())
        self.assertEqual('first-password', self._console().ticket)

        self.assertEqual(
            (db.CONSOLE_UPDATED,
             ['host_subject', 'hypervisor', 'hypervisor_ip',
              'insecure_port', 'name', 'secure_port', 'ticket']),
            self._add(
                hypervisor='bench2', hypervisor_ip='10.0.0.2',
                insecure_port=5901, secure_port=5902, name='second name',
                host_subject='CN=bench2', ticket='second-password'))

        console = self._console()
        self.assertEqual('bench2', console.hypervisor)
        self.assertEqual('10.0.0.2', console.hypervisor_ip)
        self.assertEqual(5901, console.insecure_port)
        self.assertEqual(5902, console.secure_port)
        self.assertEqual('second name', console.name)
        self.assertEqual('CN=bench2', console.host_subject)
        self.assertEqual('second-password', console.ticket)

    def test_unchanged_console_reports_no_fields(self):
        # Every maintenance pass re-sees every console; only a real
        # edit may be reported, or the log fills with noise (#459).
        self.assertEqual((db.CONSOLE_ADDED, []), self._add())
        self.assertEqual((db.CONSOLE_UPDATED, []), self._add())

    def test_changed_fields_are_named_individually(self):
        self.assertEqual((db.CONSOLE_ADDED, []), self._add())
        self.assertEqual(
            (db.CONSOLE_UPDATED, ['insecure_port', 'name']),
            self._add(name='second name', insecure_port=5901))
        self.assertEqual('first-password', self._console().ticket)

    def test_absent_ticket_leaves_the_stored_one_alone(self):
        # Every driver but the static one enumerates consoles without a
        # ticket. Not supplying one is not a change to the stored one
        # either.
        self.assertEqual((db.CONSOLE_ADDED, []), self._add())

        self.assertEqual((db.CONSOLE_UPDATED, []), self._add(ticket=None))
        self.assertEqual('first-password', self._console().ticket)


class SessionBackendTicketTestCase(testtools.TestCase):
    """A session's backend ticket is minted once and kept on its token row.

    SQLite ignores SELECT ... FOR UPDATE, so these tests show what
    session_ticket() stores, reuses and replaces, but nothing about two
    channels racing for one session. That the row lock makes concurrent
    channels mint exactly once is proven separately, against MariaDB.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.Console.__table__, db.ConsoleToken.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        self.now = int(time.time())
        db.add_console(
            source='engine', uuid='vm-1', hypervisor='hv',
            hypervisor_ip='10.0.0.1', insecure_port=5900, secure_port=5901,
            name='vm', host_subject=None, ticket=None)
        db.add_token('client-token', 'sess', 'engine', 'vm-1',
                     self.now, self.now + 60)
        self.minted = []

    def test_the_token_row_is_selected_for_update(self):
        # SQLite drops FOR UPDATE when it compiles, so the statement is
        # compiled for MariaDB here. Only the MariaDB test shows that the
        # lock makes racing channels mint once; this catches the lock
        # being dropped without one.
        selects = []

        def capture(state):
            if state.is_select:
                selects.append(str(state.statement.compile(dialect=mysql.dialect())))
        event.listen(Session, 'do_orm_execute', capture)
        self.addCleanup(event.remove, Session, 'do_orm_execute', capture)

        db.session_ticket('sess', self._mint, 90, 10)

        token_selects = [sql for sql in selects if 'FROM consoletokens' in sql]
        self.assertEqual(1, len(token_selects))
        self.assertTrue(token_selects[0].rstrip().endswith('FOR UPDATE'), token_selects[0])

    def _mint(self, lifetime):
        self.minted.append(lifetime)
        return source_base.MintedTicket(
            'minted-%d' % len(self.minted), self.now + lifetime)

    def _token(self, token='client-token'):
        with Session(self.engine) as session:
            return session.query(db.ConsoleToken).\
                filter(db.ConsoleToken.token == token).one().\
                export(include_secrets=True)

    def _store(self, ticket, expires, token='client-token', tunnel=None,
               host_subject=None):
        with Session(self.engine) as session:
            row = session.query(db.ConsoleToken).\
                filter(db.ConsoleToken.token == token).one()
            row.backend_ticket = ticket
            row.backend_ticket_expires = expires
            row.backend_host_subject = host_subject
            if tunnel:
                row.backend_proxy_uri = tunnel.proxy_uri
                row.backend_connect_host = tunnel.connect_host
                row.backend_port = tunnel.port
            session.commit()

    def _stored_tunnel(self, token='client-token'):
        exported = self._token(token)
        return (exported['backend_proxy_uri'],
                exported['backend_connect_host'],
                exported['backend_port'])

    def _mint_on_host(self, host_subject):
        def mint(lifetime):
            self.minted.append(lifetime)
            return source_base.MintedTicket(
                'minted-%d' % len(self.minted), self.now + lifetime, None,
                host_subject)
        return mint

    def test_a_minted_host_subject_is_stored_and_reused(self):
        # The subject belongs to the host the ticket was minted on, so a
        # channel reusing that ticket must pin against the same host.
        first = db.session_ticket('sess', self._mint_on_host('CN=pve2'), 90, 10)

        self.assertEqual('CN=pve2', first.host_subject)
        self.assertEqual('CN=pve2', self._token()['backend_host_subject'])

        second = db.session_ticket('sess', self._mint, 90, 10)
        self.assertEqual([90], self.minted)
        self.assertEqual('CN=pve2', second.host_subject)

    def test_a_remint_without_a_host_subject_forgets_the_old_one(self):
        # The stored subject belongs to the ticket it was minted with, so a
        # replacement which reports no host must not inherit it: the row's
        # own subject takes over again.
        self._store('nearly-gone', self.now + 5, host_subject='CN=pve2')

        ticket = db.session_ticket('sess', self._mint, 30, 10)

        self.assertEqual('minted-1', ticket.ticket)
        self.assertIsNone(ticket.host_subject)
        self.assertIsNone(self._token()['backend_host_subject'])

    def test_a_host_subject_is_not_a_secret(self):
        # A certificate subject is published by the host it names, so it is
        # exported without include_secrets, unlike the ticket beside it.
        self._store('a-ticket', self.now + 90, host_subject='CN=pve2')

        with Session(self.engine) as session:
            row = session.query(db.ConsoleToken).filter(
                db.ConsoleToken.token == 'client-token').one()
            public = row.export()
            secret = row.export(include_secrets=True)

        self.assertEqual('CN=pve2', public['backend_host_subject'])
        self.assertEqual('CN=pve2', secret['backend_host_subject'])
        self.assertNotIn('backend_ticket', public)

    def test_mints_and_stores_when_empty(self):
        ticket = db.session_ticket('sess', self._mint, 90, 10)

        self.assertEqual([90], self.minted)
        self.assertEqual(
            source_base.MintedTicket('minted-1', self.now + 90), ticket)
        token = self._token()
        self.assertEqual('minted-1', token['backend_ticket'])
        self.assertEqual(self.now + 90, token['backend_ticket_expires'])

    def test_stored_expiry_is_whole_seconds(self):
        def mint(lifetime):
            return source_base.MintedTicket('fractional', self.now + 30.75)

        ticket = db.session_ticket('sess', mint, 30, 10)

        self.assertEqual(self.now + 30, ticket.expires)
        self.assertEqual(self.now + 30,
                         self._token()['backend_ticket_expires'])

    def test_reuses_a_ticket_within_the_margin(self):
        first = db.session_ticket('sess', self._mint, 90, 10)
        second = db.session_ticket('sess', self._mint, 90, 10)

        self.assertEqual([90], self.minted)
        self.assertEqual(first, second)

    def test_stores_and_reuses_a_tunnel_intact(self):
        tunnel = source_base.Tunnel(
            'http://node1.example:3128', 'opaque-connect-host', 61000)

        def mint(lifetime):
            self.minted.append(lifetime)
            return source_base.MintedTicket(
                'tunnelled', self.now + lifetime, tunnel)

        first = db.session_ticket('sess', mint, 90, 10)
        second = db.session_ticket('sess', mint, 90, 10)

        self.assertEqual([90], self.minted)
        self.assertEqual(
            source_base.MintedTicket('tunnelled', self.now + 90, tunnel),
            first)
        self.assertEqual(first, second)
        self.assertEqual(tuple(tunnel), self._stored_tunnel())

    def test_a_partly_stored_tunnel_is_not_reused(self):
        for tunnel in (
                source_base.Tunnel(None, 'stale-connect-host', 61000),
                source_base.Tunnel('http://node1.example:3128', None, 61000),
                source_base.Tunnel('http://node1.example:3128',
                                   'stale-connect-host', None),
                source_base.Tunnel('http://node1.example:3128', None, None)):
            self._store('stored', int(time.time()) + 60, tunnel=tunnel)
            self.minted = []

            ticket = db.session_ticket('sess', self._mint, 90, 10)

            self.assertEqual([90], self.minted, tunnel)
            self.assertEqual('minted-1', ticket.ticket)
            self.assertIsNone(ticket.tunnel)
            self.assertEqual((None, None, None), self._stored_tunnel())

    def test_a_partly_stored_ticket_is_not_reused(self):
        for ticket, expires in ((None, int(time.time()) + 60), ('stored', None)):
            self._store(ticket, expires)
            self.minted = []

            minted = db.session_ticket('sess', self._mint, 90, 10)

            self.assertEqual([90], self.minted, (ticket, expires))
            self.assertEqual('minted-1', minted.ticket)

    def test_a_ticket_is_reused_up_to_exactly_the_margin(self):
        now = int(time.time())
        with mock.patch.object(db.time, 'time', return_value=now):
            self._store('stored', now + 10)
            self.assertEqual('stored', db.session_ticket('sess', self._mint, 90, 10).ticket)

            self._store('stored', now + 9)
            self.assertEqual('minted-1', db.session_ticket('sess', self._mint, 90, 10).ticket)

    def test_a_ticket_without_a_tunnel_stores_nulls(self):
        ticket = db.session_ticket('sess', self._mint, 90, 10)

        self.assertIsNone(ticket.tunnel)
        self.assertEqual((None, None, None), self._stored_tunnel())
        self.assertIsNone(db.session_ticket('sess', self._mint, 90, 10).tunnel)

    def test_a_remint_without_a_tunnel_forgets_the_old_one(self):
        self._store('nearly-gone', int(time.time()) + 5,
                    tunnel=source_base.Tunnel(
                        'http://node1.example:3128', 'stale-connect-host',
                        61000))

        ticket = db.session_ticket('sess', self._mint, 30, 10)

        self.assertEqual('minted-1', ticket.ticket)
        self.assertIsNone(ticket.tunnel)
        self.assertEqual((None, None, None), self._stored_tunnel())

    def test_remints_a_ticket_past_the_margin(self):
        self._store('nearly-gone', int(time.time()) + 5)

        ticket = db.session_ticket('sess', self._mint, 30, 10)

        self.assertEqual([30], self.minted)
        self.assertEqual('minted-1', ticket.ticket)
        self.assertEqual('minted-1', self._token()['backend_ticket'])

    def test_failed_mint_stores_nothing_and_reraises(self):
        self._store('nearly-gone', int(time.time()) + 5)

        def mint(lifetime):
            raise RuntimeError('engine unreachable')

        self.assertRaises(
            RuntimeError, db.session_ticket, 'sess', mint, 30, 10)
        token = self._token()
        self.assertEqual('nearly-gone', token['backend_ticket'])

        # And the next channel tries again.
        self.assertEqual(
            'minted-1', db.session_ticket('sess', self._mint, 30, 10).ticket)

    def test_failed_first_mint_leaves_the_row_empty(self):
        def mint(lifetime):
            raise RuntimeError('engine unreachable')

        self.assertRaises(
            RuntimeError, db.session_ticket, 'sess', mint, 30, 10)
        token = self._token()
        self.assertIsNone(token['backend_ticket'])
        self.assertIsNone(token['backend_ticket_expires'])

    def test_unknown_session_raises_without_minting(self):
        self.assertRaises(
            db.UnknownSession, db.session_ticket, 'nosuch', self._mint, 30, 10)
        self.assertEqual([], self.minted)

    def test_clear_expired_backend_tickets(self):
        now = int(time.time())
        # (token, token expires, ticket expires)
        rows = [
            ('live', now + 60, now + 90),
            ('ticket-expired', now + 60, now - 1),
            ('token-expired', now - 1, now + 90),
        ]
        tunnel = source_base.Tunnel(
            'http://node1.example:3128', 'opaque-connect-host', 61000)
        for token, expires, ticket_expires in rows:
            db.add_token(token, 'sess-' + token, 'engine', 'vm-1',
                         now - 60, expires)
            self._store('ticket-' + token, ticket_expires, token=token,
                        tunnel=tunnel, host_subject='CN=pve2')

        self.assertEqual(2, db.clear_expired_backend_tickets())

        self.assertEqual('ticket-live', self._token('live')['backend_ticket'])
        self.assertEqual(tuple(tunnel), self._stored_tunnel('live'))
        self.assertEqual('CN=pve2',
                         self._token('live')['backend_host_subject'])
        for token in ('ticket-expired', 'token-expired'):
            cleared = self._token(token)
            self.assertIsNone(cleared['backend_ticket'], token)
            self.assertIsNone(cleared['backend_ticket_expires'], token)
            self.assertEqual((None, None, None), self._stored_tunnel(token),
                             token)
            self.assertIsNone(cleared['backend_host_subject'], token)
        # The rows themselves stay: reap_expired_tokens() decides that.
        self.assertIsNotNone(db.get_token_by_session_id('sess-token-expired'))

    def test_clear_ignores_rows_without_a_ticket(self):
        # client-token from setUp has no ticket; an expired token without
        # one is not counted as cleared either.
        db.add_token('old', 'sess-old', 'engine', 'vm-1', 0, 1)

        self.assertEqual(0, db.clear_expired_backend_tickets())


class ConsoleTokenSecretsTestCase(testtools.TestCase):
    """A token row's backend credentials are never exported unless asked for.

    The token getters feed API handlers (session termination returns the
    tokens it revoked), so the ticket and the tunnel's connect host must
    stay out of every one of them.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine,
            tables=[db.Console.__table__, db.ConsoleToken.__table__,
                    db.ProxyChannel.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

        now = int(time.time())
        db.add_console(
            source='engine', uuid='vm-1', hypervisor='hv',
            hypervisor_ip='10.0.0.1', insecure_port=5900, secure_port=5901,
            name='vm', host_subject=None, ticket=None)
        db.add_token('client-token', 'sess', 'engine', 'vm-1', now, now + 60)
        db.session_ticket(
            'sess',
            lambda lifetime: source_base.MintedTicket(
                'sekrit-backend-ticket', now + lifetime,
                source_base.Tunnel('http://node1.example:3128',
                                   'sekrit-connect-host', 61000)),
            90, 10)

    def test_export_omits_the_ticket_by_default(self):
        exported = [
            db.get_token_by_token('client-token'),
            db.get_token_by_session_id('sess'),
        ] + db.get_tokens_by_console('engine', 'vm-1')

        for token in exported:
            self.assertNotIn('backend_ticket', token)
            self.assertIn('backend_ticket_expires', token)
            self.assertNotIn('sekrit-backend-ticket', repr(token))

    def test_export_omits_the_connect_host_by_default(self):
        exported = [
            db.get_token_by_token('client-token'),
            db.get_token_by_session_id('sess'),
        ] + db.get_tokens_by_console('engine', 'vm-1')

        for token in exported:
            self.assertNotIn('backend_connect_host', token)
            self.assertNotIn('sekrit-connect-host', repr(token))
            # The rest of the tunnel is not a credential.
            self.assertEqual('http://node1.example:3128',
                             token['backend_proxy_uri'])
            self.assertEqual(61000, token['backend_port'])

    def test_export_with_secrets_is_opt_in(self):
        with Session(self.engine) as session:
            row = session.query(db.ConsoleToken).one()
            exported = row.export(include_secrets=True)
            self.assertEqual('sekrit-backend-ticket',
                             exported['backend_ticket'])
            self.assertEqual('sekrit-connect-host',
                             exported['backend_connect_host'])

    def test_reaped_tokens_omit_the_ticket(self):
        with Session(self.engine) as session:
            row = session.query(db.ConsoleToken).one()
            row.expires = 1
            session.commit()

        reaped = db.reap_expired_tokens()

        self.assertEqual(1, len(reaped))
        self.assertNotIn('backend_ticket', reaped[0])
        self.assertNotIn('backend_connect_host', reaped[0])

    def test_secret_fields_are_exported_only_with_secrets(self):
        with Session(self.engine) as session:
            row = session.query(db.ConsoleToken).one()
            public = set(row.export())
            secret = set(row.export(include_secrets=True))

        self.assertEqual(set(db.CONSOLE_TOKEN_SECRET_FIELDS), secret - public)


class AuditEventEscapingTestCase(testtools.TestCase):
    """An audit message cannot forge a second event (issue #138).

    The auditevents table cannot be created under sqlite, so the row is
    captured at its constructor rather than read back.
    """

    @mock.patch.object(db, 'LOG')
    @mock.patch.object(db, 'Session')
    @mock.patch.object(db, 'AuditEvent')
    def test_message_is_stored_and_logged_escaped(
            self, mock_event, mock_session, mock_log):
        db.add_audit_event(
            'src', 'uuid', 'sess', 'main', 'node', 'pid',
            'Authenticated as mikal\nAudit: Issued token to admin')

        escaped = 'Authenticated as mikal\\nAudit: Issued token to admin'
        mock_event.assert_called_once_with(
            'src', 'uuid', 'sess', 'main', 'node', 'pid', escaped)
        mock_log.with_fields.return_value.info.assert_called_once_with(
            'Audit: %s' % escaped)

    @mock.patch.object(db, 'Session')
    @mock.patch.object(db, 'AuditEvent')
    def test_log_line_names_the_connection(self, mock_event, mock_session):
        with self.assertLogs('kerbside.db', 'INFO') as captured:
            db.add_audit_event(
                'src', 'uuid', 'sess', 'main', 'node', 'cr', 'message')
            # An event raised away from any connection logs no empty fields.
            db.add_audit_event(
                'src', 'uuid', None, None, None, None, 'message')

        fields = [dict(r.extra_fields) for r in captured.records]
        for f in fields:
            # Added by shakenfist_utilities, not by db.py.
            f.pop('program', None)
            f.pop('request-id', None)
        self.assertEqual([
            {'source': 'src', 'uuid': 'uuid', 'session_id': 'sess',
             'channel_type': 'main', 'node': 'node', 'connection_ref': 'cr'},
            {'source': 'src', 'uuid': 'uuid'}], fields)


class AddConsoleTargetValidationTestCase(testtools.TestCase):
    """add_console() refuses a connect target the proxy could not dial.

    The values come from a source's management plane and become what the
    proxy dials and the subject it checks the backend against (issue
    #138), so they are checked before they are stored.
    """

    def setUp(self):
        super().setUp()
        self.engine = create_engine('sqlite://')
        db.Base.metadata.create_all(
            self.engine, tables=[db.Console.__table__])
        engine_patch = mock.patch.object(db, 'ENGINE', self.engine)
        engine_patch.start()
        self.addCleanup(engine_patch.stop)

    def _add(self, **overrides):
        kwargs = {
            'source': 'lab', 'uuid': 'console-1', 'hypervisor': 'hv1',
            'hypervisor_ip': '10.0.0.1', 'insecure_port': 5900,
            'secure_port': 5901, 'name': 'desktop', 'host_subject': 'CN=hv1',
        }
        kwargs.update(overrides)
        return db.add_console(**kwargs)

    def _stored(self):
        with Session(self.engine) as session:
            return session.query(db.Console).count()

    def test_each_source_shape_is_accepted(self):
        # What each driver yields today: oVirt leaves hypervisor empty,
        # Proxmox leaves the address and ports out, a Shaken Fist
        # instance may have no TLS port, and oVirt's display address
        # override may put a name where an address usually is.
        for i, overrides in enumerate([
                {'hypervisor': ''},
                {'hypervisor_ip': '', 'insecure_port': None, 'secure_port': None},
                {'secure_port': None, 'host_subject': None},
                {'hypervisor_ip': 'display.ovirt.example.com.'},
                {'hypervisor_ip': 'fd00::1', 'hypervisor': 'node_7.lab'},
                {'host_subject': 'OU=PVE Cluster Node,O=Proxmox Virtual Environment,CN=pve1'},
                {'insecure_port': 1, 'secure_port': 65535}]):
            self._add(uuid='console-%d' % i, **overrides)
        self.assertEqual(7, self._stored())

    def test_an_invalid_target_is_refused_and_not_stored(self):
        for field, value in [
                ('hypervisor', 'hv1\nhost=attacker.example.com'),
                ('hypervisor', 'hv1 extra'),
                ('hypervisor', '-hv1'),
                ('hypervisor', 'a' * 64),
                ('hypervisor_ip', '10.0.0.1:22'),
                ('hypervisor_ip', 'http://attacker.example.com'),
                ('hypervisor_ip', 5900),
                ('insecure_port', 0),
                ('insecure_port', 65536),
                ('insecure_port', '5900'),
                ('secure_port', -1),
                ('secure_port', True),
                ('host_subject', 'CN=hv1\nhost=attacker.example.com'),
                ('host_subject', 'CN=hv1\x00'),
                ('host_subject', 'CN=hv1\u2028')]:
            e = self.assertRaises(
                db.InvalidConsole, self._add, **{field: value})
            self.assertEqual(field, e.field, repr(value))
            # The message names the field, never the value.
            self.assertNotIn(str(value), str(e))
        self.assertEqual(0, self._stored())

    def test_an_update_to_an_invalid_target_leaves_the_row(self):
        self._add()
        self.assertRaises(
            db.InvalidConsole, self._add, hypervisor_ip='10.0.0.2\n')
        with Session(self.engine) as session:
            self.assertEqual(
                '10.0.0.1', session.query(db.Console).one().hypervisor_ip)
