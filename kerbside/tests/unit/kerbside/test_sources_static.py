import io
import unittest
from unittest import mock

from kerbside import util
from kerbside.sources import static as static_source

_LOGGER = 'kerbside.sources.static'

# A minimal valid console entry used across multiple tests.
_VALID_CONSOLE = {
    'uuid': 'aaaaaaaa-0000-0000-0000-000000000001',
    'name': 'test-vm',
    'hypervisor': 'localhost',
    'hypervisor_ip': '127.0.0.1',
    'insecure_port': 5910,
    'ticket': 'secret-spice-password',
}


def _logged(captured):
    """Everything captured by assertLogs, structured fields included."""
    return repr([(r.getMessage(), r.extra_fields) for r in captured.records])


def _make_source(consoles, source_name='test-static'):
    """Instantiate StaticSource with the given consoles list."""
    return static_source.StaticSource(
        source=source_name,
        type='static',
        consoles=consoles,
    )


class TestStaticSourceEmptyList(unittest.TestCase):
    """An empty consoles list should construct cleanly and yield nothing."""

    def test_empty_list_no_error(self):
        src = _make_source([])
        self.assertFalse(src.errored)

    def test_empty_list_yields_nothing(self):
        src = _make_source([])
        results = list(src())
        self.assertEqual([], results)


class TestStaticSourceAbsentConsolesKey(unittest.TestCase):
    """An absent consoles key errors the source (issue #464).

    An errored source keeps what it had published, where one which
    enumerates cleanly with nothing in it has every console deleted.
    Leaving the key out, or misspelling it, must be the former; only
    an explicit empty list (TestStaticSourceEmptyList) is the latter.
    """

    def test_absent_consoles_key_errors(self):
        src = static_source.StaticSource(source='lab', type='static')
        self.assertTrue(src.errored)
        self.assertEqual([], list(src()))

    def test_misspelled_consoles_key_errors(self):
        src = static_source.StaticSource(
            source='lab', type='static', console=[dict(_VALID_CONSOLE)])
        self.assertTrue(src.errored)

    def test_null_consoles_key_errors(self):
        # 'consoles:' with nothing after it parses as None.
        src = _make_source(None)
        self.assertTrue(src.errored)

    def test_error_names_the_keys_without_their_values(self):
        with self.assertLogs(_LOGGER, 'ERROR') as captured:
            static_source.StaticSource(
                source='lab', type='static', console=[dict(_VALID_CONSOLE)])
        self.assertEqual('lab', captured.records[0].extra_fields['source'])
        message = _logged(captured)
        self.assertIn("'console'", message)
        self.assertNotIn(_VALID_CONSOLE['ticket'], message)


class TestStaticSourceSingleEntry(unittest.TestCase):
    """A single valid console entry should construct and yield one dict."""

    def setUp(self):
        self.src = _make_source([_VALID_CONSOLE])

    def test_no_error(self):
        self.assertFalse(self.src.errored)

    def test_yields_one_console(self):
        results = list(self.src())
        self.assertEqual(1, len(results))

    def test_yielded_dict_fields(self):
        result = list(self.src())[0]
        self.assertEqual(_VALID_CONSOLE['uuid'], result['uuid'])
        self.assertEqual(_VALID_CONSOLE['name'], result['name'])
        self.assertEqual(_VALID_CONSOLE['hypervisor'], result['hypervisor'])
        self.assertEqual(_VALID_CONSOLE['hypervisor_ip'],
                         result['hypervisor_ip'])
        self.assertEqual(_VALID_CONSOLE['insecure_port'],
                         result['insecure_port'])
        self.assertEqual(_VALID_CONSOLE['ticket'], result['ticket'])
        self.assertEqual('test-static', result['source'])

    def test_optional_fields_default_to_none(self):
        result = list(self.src())[0]
        self.assertIsNone(result['secure_port'])
        self.assertIsNone(result['host_subject'])

    def test_optional_fields_explicit(self):
        console = dict(_VALID_CONSOLE)
        console['secure_port'] = 5920
        console['host_subject'] = 'CN=myhost'
        src = _make_source([console])
        result = list(src())[0]
        self.assertEqual(5920, result['secure_port'])
        self.assertEqual('CN=myhost', result['host_subject'])


class TestStaticSourceMultiEntry(unittest.TestCase):
    """Multiple entries should be yielded in insertion order."""

    def setUp(self):
        self.consoles = [
            dict(_VALID_CONSOLE, uuid='aaaaaaaa-0000-0000-0000-000000000001',
                 name='vm-1'),
            dict(_VALID_CONSOLE, uuid='aaaaaaaa-0000-0000-0000-000000000002',
                 name='vm-2'),
            dict(_VALID_CONSOLE, uuid='aaaaaaaa-0000-0000-0000-000000000003',
                 name='vm-3'),
        ]
        self.src = _make_source(self.consoles)

    def test_no_error(self):
        self.assertFalse(self.src.errored)

    def test_yields_all_consoles(self):
        results = list(self.src())
        self.assertEqual(3, len(results))

    def test_uuids_are_preserved(self):
        results = list(self.src())
        uuids = [r['uuid'] for r in results]
        expected = [c['uuid'] for c in self.consoles]
        self.assertEqual(sorted(expected), sorted(uuids))


class TestStaticSourceMissingRequiredField(unittest.TestCase):
    """Missing required fields should set errored=True and log an error."""

    def _test_missing(self, field):
        console = dict(_VALID_CONSOLE)
        del console[field]
        with self.assertLogs(_LOGGER, 'ERROR') as captured:
            src = _make_source([console])
        self.assertTrue(src.errored,
                        msg=f'errored should be True when {field!r} is missing')

        # An entry is rejected for missing one field while still
        # carrying the others, so an entry which supplied a ticket and
        # omitted something else must not put that ticket in the log.
        # This is a raw sources.yaml entry: CONSOLE_PUBLIC_FIELDS never
        # sees it, so nothing but this line protects it.
        self.assertNotIn(
            _VALID_CONSOLE['ticket'], _logged(captured),
            msg=f'ticket logged while reporting missing {field!r}')

    def test_error_names_the_problem_without_the_entry(self):
        """Withholding the entry must not cost the operator the diagnostic.

        The message has to say which entry and what is wrong with it,
        or the redaction has traded a credential leak for an
        unactionable error.
        """
        console = dict(_VALID_CONSOLE)
        del console['hypervisor_ip']
        with self.assertLogs(_LOGGER, 'ERROR') as captured:
            _make_source([console])

        message = _logged(captured)
        self.assertIn('hypervisor_ip', message)
        self.assertIn(_VALID_CONSOLE['uuid'], message)
        self.assertNotIn(_VALID_CONSOLE['ticket'], message)

    def test_error_survives_an_entry_with_no_uuid(self):
        """The uuid is itself a required field, so it may be absent."""
        with self.assertLogs(_LOGGER, 'ERROR') as captured:
            _make_source([{'ticket': _VALID_CONSOLE['ticket']}])

        message = _logged(captured)
        self.assertIn('<absent>', message)
        self.assertNotIn(_VALID_CONSOLE['ticket'], message)

    def test_missing_uuid(self):
        self._test_missing('uuid')

    def test_missing_name(self):
        self._test_missing('name')

    def test_missing_hypervisor(self):
        self._test_missing('hypervisor')

    def test_missing_hypervisor_ip(self):
        self._test_missing('hypervisor_ip')

    def test_missing_insecure_port(self):
        self._test_missing('insecure_port')

    def test_missing_ticket(self):
        self._test_missing('ticket')


class TestStaticSourceDuplicateUuid(unittest.TestCase):
    """Duplicate UUIDs should produce a warning; the last entry wins."""

    def setUp(self):
        self.console_first = dict(_VALID_CONSOLE, ticket='first-ticket')
        self.console_last = dict(_VALID_CONSOLE, ticket='last-ticket')

    def test_no_error_on_duplicate(self):
        with mock.patch.object(static_source, 'LOG'):
            src = _make_source([self.console_first, self.console_last])
        self.assertFalse(src.errored)

    def test_warning_is_logged(self):
        with self.assertLogs(_LOGGER, 'WARNING') as captured:
            _make_source([self.console_first, self.console_last])
        self.assertEqual(
            _VALID_CONSOLE['uuid'], captured.records[0].extra_fields['uuid'])

    def test_last_definition_wins(self):
        with mock.patch.object(static_source, 'LOG'):
            src = _make_source([self.console_first, self.console_last])
        results = list(src())
        self.assertEqual(1, len(results))
        self.assertEqual('last-ticket', results[0]['ticket'])


class TestStaticSourceClose(unittest.TestCase):
    """close() should be a no-op and not raise."""

    def test_close_is_noop(self):
        src = _make_source([])
        # Should not raise
        src.close()


class TestStaticSourceScalarTypes(unittest.TestCase):
    """Hand-written YAML scalars are normalised to their column's type.

    See StaticSourceRoundTripTestCase in test_db.py for why: a value
    kept in YAML's type never compares equal to the stored one. These
    parse real YAML through util.load_sources(), because what reaches
    the source depends on how the file was read.
    """

    _ENTRY = (
        '- source: test-static\n'
        '  type: static\n'
        '  consoles:\n'
        '    - uuid: aaaaaaaa-0000-0000-0000-000000000001\n'
        '      name: test-vm\n'
        '      hypervisor: localhost\n'
        '      hypervisor_ip: 127.0.0.1\n'
        '      insecure_port: 5910\n'
        '      ticket: secret-spice-password\n')

    def _source(self, **overrides):
        """Parse _ENTRY with each override written verbatim into it."""
        text = self._ENTRY
        for field, spelling in overrides.items():
            line = '      %s: ' % field
            if line in text:
                start = text.index(line)
                end = text.index('\n', start)
                text = text[:start] + line + spelling + text[end:]
            else:
                text += line + spelling + '\n'
        source = util.load_sources(io.StringIO(text))[0]
        return static_source.StaticSource(**source)

    def _console(self, **overrides):
        src = self._source(**overrides)
        self.assertFalse(src.errored, overrides)
        return list(src())[0]

    def test_unquoted_numbers_are_read_as_written(self):
        # YAML 1.1 reads each of these as an int or a float whose str()
        # is a different password: 012345 is octal 5349, 0x1F is 31,
        # 1_000 is 1000, 12:34 is sexagesimal 754, 1.10 is 1.1.
        for spelling in ('123456', '012345', '0x1F', '0o17', '0b101',
                         '1_000', '12:34', '1.10', '1e3', '.inf',
                         '2026-10-08'):
            console = self._console(uuid=spelling, name=spelling,
                                    ticket=spelling, host_subject=spelling)
            self.assertEqual((spelling,) * 4,
                             (console['uuid'], console['name'],
                              console['ticket'], console['host_subject']))

    def test_ports_become_ints_quoted_or_not(self):
        for spelling in ('5910', '"5910"', '05910'):
            console = self._console(insecure_port=spelling,
                                    secure_port=spelling)
            self.assertEqual((5910, 5910),
                             (console['insecure_port'],
                              console['secure_port']))

    def test_port_range_bounds(self):
        self.assertEqual(1, self._console(insecure_port='1')['insecure_port'])
        self.assertEqual(
            65535, self._console(insecure_port='65535')['insecure_port'])

    def test_absent_optional_fields_stay_none(self):
        console = self._console()
        self.assertIsNone(console['secure_port'])
        self.assertIsNone(console['host_subject'])

    @mock.patch.object(static_source, 'LOG')
    def test_other_types_error_without_logging_the_value(self, mock_log):
        for field, spelling in (('ticket', '[hunter2]'),
                                ('ticket', '{hunter2: 1}'),
                                ('ticket', 'true'),
                                ('ticket', 'null'),
                                ('uuid', '[hunter2]'),
                                ('insecure_port', 'hunter2'),
                                ('insecure_port', 'true'),
                                ('insecure_port', 'null'),
                                ('insecure_port', '5910.0'),
                                ('insecure_port', '0x1716'),
                                ('insecure_port', '0'),
                                ('insecure_port', '-1'),
                                ('insecure_port', '65536'),
                                ('insecure_port', '70000'),
                                ('insecure_port', '"\u00b2"'),
                                ('insecure_port', '"\u0665\u0669\u0661\u0660"'),
                                ('secure_port', '59.1')):
            src = self._source(**{field: spelling})
            self.assertTrue(src.errored, (field, spelling))
            self.assertEqual([], list(src()))

        logged = repr(mock_log.mock_calls)
        self.assertNotIn('hunter2', logged)
        self.assertNotIn('70000', logged)

    def test_error_names_the_field_and_the_rule(self):
        with self.assertLogs(_LOGGER, 'ERROR') as captured:
            self.assertTrue(self._source(ticket='[hunter2]').errored)
            self.assertTrue(self._source(insecure_port='70000').errored)
        self.assertIn('console field ticket must be text, not list',
                      captured.records[0].getMessage())
        self.assertIn('console field insecure_port must be a port number '
                      'from 1 to 65535', captured.records[1].getMessage())

    def test_an_int_ticket_is_refused_not_guessed_at(self):
        # Only a caller which bypassed util.load_sources() can hand over
        # an int, and its spelling is already gone: refusing it makes a
        # new reader of sources.yaml fail loudly instead of quietly.
        with mock.patch.object(static_source, 'LOG'):
            src = _make_source([dict(_VALID_CONSOLE, ticket=12345)])
        self.assertTrue(src.errored)


if __name__ == '__main__':
    unittest.main()
