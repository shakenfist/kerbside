import ast
import importlib.util
import os
import re
import subprocess
import tempfile
import uuid
from pathlib import Path
from unittest import mock

import testtools

from kerbside.tests.unit.kerbside import test_systemd_units


# The sf-e2e lane's helpers live in tools/sf-e2e/ (outside the importable
# package) and import shakenfist_client, which is not a test dependency, so
# they are read and parsed rather than imported. Most of these are static
# contract tests: they assert how the lane's scripts fit together, which no
# unit test could otherwise reach and only a 90-minute lane run would
# otherwise catch. gather-artifacts.sh is shell, and is run for real against
# stubbed ssh and scp.
_TOOLS = Path(__file__).resolve().parents[4] / 'tools' / 'sf-e2e'

_DRIVERS = ('drive-adversarial.py', 'drive-happy-path.py')

# check-unit-sandbox.py is the exception to the rule above: it is stdlib
# only, so it imports here, and its comparison of what a unit asks for with
# what systemd applied is logic worth running rather than reading.
_CHECK_SANDBOX = _TOOLS / 'check-unit-sandbox.py'
_spec = importlib.util.spec_from_file_location('sf_e2e_check_sandbox', _CHECK_SANDBOX)
check_sandbox = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_sandbox)


def _source(filename):
    return (_TOOLS / filename).read_text()


def _env_reads(filename):
    """Every name the script requires as os.environ['NAME'].

    Only loads count. os.environ.get(...) is excluded because those have
    defaults, and an assignment (the drivers set no_proxy) is the script
    supplying a name rather than demanding one.
    """
    names = set()
    for node in ast.walk(ast.parse(_source(filename))):
        if (isinstance(node, ast.Subscript)
                and isinstance(node.ctx, ast.Load)
                and isinstance(node.value, ast.Attribute)
                and node.value.attr == 'environ'
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)):
            names.add(node.slice.value)
    return names


def _prepare_drivers_writes():
    """The names prepare-drivers.sh puts in kerbside.env.

    Its embedded python builds the file from a list of ('NAME', value)
    tuples, which is matched here rather than executed.
    """
    source = _source('prepare-drivers.sh')
    env_block = re.search(r'\nenv = \[\n(.*?)\n\]\n', source, re.DOTALL)
    assert env_block, 'prepare-drivers.sh no longer builds an "env = [...]" list'
    return set(re.findall(r"\('([A-Z0-9_]+)',", env_block.group(1)))


def _import_instance_writes():
    """The names import-instance.sh puts in instance.env."""
    source = _source('import-instance.sh')
    return set(re.findall(r"f\.write\('([A-Z0-9_]+)=", source))


class SfE2eEnvContractTestCase(testtools.TestCase):
    def test_every_name_a_driver_reads_is_written(self):
        """No driver may read an env name no script in the lane writes.

        The two env files are the whole interface between the setup scripts
        and the drivers, so a driver reading a name nobody writes is a
        KeyError 90 minutes into the lane.
        """
        written = _prepare_drivers_writes() | _import_instance_writes()
        for driver in _DRIVERS:
            missing = _env_reads(driver) - written
            self.assertEqual(
                set(), missing,
                '%s reads env names neither prepare-drivers.sh nor '
                'import-instance.sh writes: %s'
                % (driver, ', '.join(sorted(missing))))

    def test_import_instance_writes_both_namespace_fixtures(self):
        """Both namespaces the lane needs come from import-instance.sh.

        Creating a namespace needs the cluster's deploy key from
        /etc/sf/sfrc, which only this script has, so both fixtures are made
        here and handed to the drivers as ordinary namespace keys.
        """
        written = _import_instance_writes()
        for name in ('SF_NAMESPACE', 'SF_NAMESPACE_KEY',
                     'SF_OTHER_NAMESPACE', 'SF_OTHER_NAMESPACE_KEY'):
            self.assertIn(name, written)


class SfE2eCredentialTestCase(testtools.TestCase):
    """Guards kerbside#697: the drivers hold no system-namespace credential.

    Shaken Fist's deploy mints the "kerbside" scrape key read-only
    (shakenfist/shakenfist#4698), so a driver which borrows it to create a
    namespace gets a 403. Nothing stops that being reintroduced except these
    assertions -- the lane itself only notices after a full deploy.
    """

    def test_no_driver_authenticates_as_the_system_namespace(self):
        for driver in _DRIVERS:
            for node in ast.walk(ast.parse(_source(driver))):
                if not isinstance(node, ast.Call):
                    continue
                for kw in node.keywords:
                    if kw.arg != 'namespace':
                        continue
                    if (isinstance(kw.value, ast.Constant)
                            and kw.value.value == 'system'):
                        self.fail(
                            "%s builds a client with namespace='system' on "
                            'line %d. The drivers are handed namespace keys '
                            'only; namespace fixtures belong in '
                            'import-instance.sh (kerbside#697).'
                            % (driver, node.lineno))

    def test_no_driver_reads_the_scrape_credential(self):
        """sources.yaml holds the read-only "kerbside" key as a password."""
        for driver in _DRIVERS:
            self.assertNotIn(
                'KERBSIDE_SOURCES_PATH', _env_reads(driver),
                '%s reads sources.yaml, whose shakenfist source password is '
                'the read-only scrape key (kerbside#697).' % driver)

    def test_no_driver_writes_namespaces(self):
        """Namespace creation needs scopes the drivers' keys cannot hold."""
        forbidden = ('create_namespace', 'delete_namespace',
                     'add_namespace_key')
        for driver in _DRIVERS:
            for node in ast.walk(ast.parse(_source(driver))):
                if (isinstance(node, ast.Attribute)
                        and node.attr in forbidden):
                    self.fail(
                        '%s calls %s on line %d; namespace fixtures belong '
                        'in import-instance.sh, which holds the deploy key '
                        '(kerbside#697).' % (driver, node.attr, node.lineno))


# Stands in for ssh: every journalctl over ssh prints the fixture journal.
_FAKE_SSH = """#!/bin/bash
cat "${FAKE_JOURNAL}"
"""

# Stands in for scp: none of the best-effort file copies exist.
_FAKE_SCP = """#!/bin/bash
exit 1
"""

# A random canary per run: the tests assert it never reaches the artifacts.
_CANARY = 'canary-%s' % uuid.uuid4().hex

# Larger than any pipe buffer, so a check that pipes sed into grep -q under
# pipefail fails open on it.
_PADDING = 'Dec 19 14:30:00 primary sf-cluster[1]: filler line\n' * 8000


class SfE2eGatherRedactionTestCase(testtools.TestCase):
    """Runs gather-artifacts.sh's redaction and leak check end to end.

    The artifacts are public for 90 days. The check's job is to fail the
    gather when the redaction misses a shape, and it has failed open before:
    piped into grep -q under pipefail, it passed every journal larger than a
    pipe buffer (PR #854).
    """

    def _gather(self, journal):
        tmp = Path(self._tempdir())
        bindir = tmp / 'bin'
        bindir.mkdir()
        for name, body in (('ssh', _FAKE_SSH), ('scp', _FAKE_SCP)):
            stub = bindir / name
            stub.write_text(body)
            stub.chmod(0o755)
        fixture = tmp / 'journal'
        fixture.write_text(journal)
        outdir = tmp / 'out'
        env = dict(os.environ, PATH='%s:%s' % (bindir, os.environ['PATH']),
                   FAKE_JOURNAL=str(fixture))
        result = subprocess.run(
            ['bash', str(_TOOLS / 'gather-artifacts.sh'), 'debian',
             '10.0.0.10', str(outdir)],
            env=env, capture_output=True, text=True, timeout=60)
        gathered = {f.name: f.read_text() for f in outdir.iterdir()}
        return result, gathered

    def _tempdir(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return tmp.name

    def assertNoSecret(self, gathered):
        for name, content in gathered.items():
            self.assertNotIn(_CANARY, content, '%s kept the canary' % name)

    def test_unquoted_value_in_a_json_message_is_redacted_and_passes(self):
        """SF's config dump: the value runs up to the JSON string's close."""
        journal = (
            '{"function": "startup_tasks", "message": "Configuration item '
            'MARIADB_PASSWORD = %s", "exception_class": null}\n'
            '{"message": "Configuration item PASSWORD = %s"}\n'
            % (_CANARY, _CANARY)) + _PADDING
        result, gathered = self._gather(journal)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('sf-daemons.journal', gathered)
        self.assertIn('MARIADB_PASSWORD = REDACTED"', gathered['sf-daemons.journal'])
        self.assertNoSecret(gathered)

    def test_value_in_escaped_quotes_is_redacted_whole(self):
        journal = ('{"message": "body {\\"password\\": \\"%s\\"}"}\n'
                   '{"message": "argv password=\\"%s\\""}\n' % (_CANARY, _CANARY))
        result, gathered = self._gather(journal)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNoSecret(gathered)

    def test_clean_shapes_pass(self):
        journal = (
            "<graphics type='spice' passwd='%s' passwdValidTo='x'/>\n"
            'password: %s\n'
            "{'password': '%s'}\n"
            'run --password %s\n'
            'mysql+pymysql://kerbside:%s@127.0.0.1/kerbside\n'
            'spice password not supported\n'
            % ((_CANARY,) * 5))
        result, gathered = self._gather(journal)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNoSecret(gathered)

    def test_split_quoted_value_fails_the_gather_on_a_large_file(self):
        """An unterminated quote defeats the redaction; the check must see it.

        The leak is on the first line and the padding follows it, which is
        the arrangement a piped grep -q missed.
        """
        journal = 'password = "%s and the rest\n' % _CANARY + _PADDING
        result, gathered = self._gather(journal)
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn('a secret survived redaction in sf-daemons.journal', result.stderr)
        self.assertNotIn('sf-daemons.journal', gathered)
        self.assertNoSecret(gathered)
        self.assertNotIn(_CANARY, result.stdout + result.stderr)

    def test_split_value_behind_an_escaped_key_fails_the_gather(self):
        """The check must recognise an escaped key without the redaction's help."""
        journal = '{"message": "{\\"password\\": \\"%s and the rest"}\n' % _CANARY
        result, gathered = self._gather(journal)
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertNotIn('sf-daemons.journal', gathered)
        self.assertNoSecret(gathered)


# What `systemctl show` prints for a unit whose sandbox systemd applied
# whole, in the shapes systemd reports rather than the shapes the unit asks
# in: capability names lowercased, address families reordered, and the
# syscall set expanded. Taken from a real systemd 257.
_APPLIED = {
    'NoNewPrivileges': 'yes',
    'CapabilityBoundingSet': '',
    'ProtectSystem': 'strict',
    'ProtectHome': 'yes',
    'PrivateTmp': 'yes',
    'PrivateDevices': 'yes',
    'RestrictAddressFamilies': 'AF_INET AF_INET6 AF_NETLINK AF_UNIX',
    'SystemCallFilter': '_llseek _newselect accept accept4 access brk',
}


def _asked():
    """What the role's units ask for, as check-unit-sandbox.py reads them."""
    return {directive: value for directive, _, value in
            (line.partition('=') for line in test_systemd_units.SANDBOX)}


class SfE2eSandboxCheckTestCase(testtools.TestCase):
    def test_it_checks_the_directives_the_unit_text_test_holds(self):
        """The two tests must cover the same set.

        kerbside/tests/unit/kerbside/test_systemd_units.py proves the directives are in the unit text;
        this script proves systemd applied them. A directive in one and not
        the other is hardening that only half the project checks.
        """
        self.assertEqual(
            {line.partition('=')[0] for line in test_systemd_units.SANDBOX},
            set(check_sandbox.CHECKS))

    def test_the_lane_runs_it(self):
        # A check no workflow calls catches nothing.
        workflow = (Path(__file__).resolve().parents[4] / '.github' / 'workflows'
                    / 'sf-e2e-functional.yml').read_text()
        self.assertIn('check-unit-sandbox.py', workflow)

    def test_a_sandbox_systemd_applied_in_full_passes(self):
        self.assertEqual([], check_sandbox.mismatches(_asked(), _APPLIED))

    def test_a_directive_systemd_dropped_is_reported(self):
        # The failure this exists for: systemd does not know the directive,
        # so it reports no such property and starts the unit anyway.
        applied = dict(_APPLIED)
        del applied['NoNewPrivileges']
        found = check_sandbox.mismatches(_asked(), applied)
        self.assertEqual(1, len(found), found)
        self.assertIn('no such property', found[0])

    def test_a_directive_missing_from_the_unit_is_reported(self):
        asked = _asked()
        del asked['ProtectSystem']
        found = check_sandbox.mismatches(asked, _APPLIED)
        self.assertEqual(['ProtectSystem is not in the unit at all'], found)

    def test_a_weakened_value_is_reported(self):
        applied = dict(_APPLIED, ProtectSystem='full', PrivateDevices='no')
        found = check_sandbox.mismatches(_asked(), applied)
        self.assertEqual(2, len(found), found)

    def test_an_inherited_capability_set_is_reported(self):
        # CapabilityBoundingSet= asks for nothing; a dropped directive
        # leaves the inherited set, which is not nothing.
        applied = dict(_APPLIED, CapabilityBoundingSet='cap_chown cap_kill')
        found = check_sandbox.mismatches(_asked(), applied)
        self.assertEqual(1, len(found), found)
        self.assertIn('CapabilityBoundingSet', found[0])

    def test_an_unexpanded_syscall_filter_is_reported(self):
        applied = dict(_APPLIED, SystemCallFilter='   ')
        found = check_sandbox.mismatches(_asked(), applied)
        self.assertEqual(1, len(found), found)
        self.assertIn('applied nothing', found[0])

    def test_systemd_reformatting_is_not_a_mismatch(self):
        """systemd answers in its own shapes, which must not read as drift."""
        applied = dict(
            _APPLIED,
            NoNewPrivileges='true',
            RestrictAddressFamilies='AF_UNIX AF_NETLINK AF_INET6 AF_INET')
        self.assertEqual([], check_sandbox.mismatches(_asked(), applied))

    def test_the_last_assignment_wins_as_it_does_for_systemd(self):
        # `systemctl cat` prints drop-ins after the fragment, in the order
        # systemd applies them.
        text = ('# /etc/systemd/system/kerbside-api.service\n'
                '[Service]\n'
                'ProtectSystem=strict\n'
                '\n'
                '# /etc/systemd/system/kerbside-api.service.d/local.conf\n'
                '[Service]\n'
                'ProtectSystem=no\n')
        self.assertEqual('no',
                         check_sandbox.unit_directives(text)['ProtectSystem'])

    def test_a_drop_in_adds_to_a_list_directive_and_an_empty_one_resets_it(self):
        text = ('[Service]\n'
                'RestrictAddressFamilies=AF_UNIX AF_INET\n'
                '[Service]\n'
                'RestrictAddressFamilies=AF_PACKET\n')
        self.assertEqual('AF_UNIX AF_INET AF_PACKET',
                         check_sandbox.unit_directives(text)['RestrictAddressFamilies'])
        text += '[Service]\nRestrictAddressFamilies=\nRestrictAddressFamilies=AF_UNIX\n'
        self.assertEqual('AF_UNIX',
                         check_sandbox.unit_directives(text)['RestrictAddressFamilies'])

    def test_an_empty_capability_set_must_be_applied_empty(self):
        asked = _asked()
        asked['CapabilityBoundingSet'] = ''
        applied = dict(_APPLIED)
        applied['CapabilityBoundingSet'] = 'cap_net_admin'
        self.assertEqual(1, len(check_sandbox.mismatches(asked, applied)))

    def test_a_unit_that_is_not_installed_is_reported_not_raised(self):
        error = subprocess.CalledProcessError(1, 'systemctl', stderr='No files found\n')
        with mock.patch.object(check_sandbox, '_run', side_effect=error):
            found = check_sandbox.check_unit('kerbside-api.service')
        self.assertEqual(1, len(found))
        self.assertIn('not installed', found[0])

    def test_check_unit_asks_systemd_for_exactly_the_checked_properties(self):
        unit_text = '[Service]\n' + '\n'.join(test_systemd_units.SANDBOX) + '\n'
        shown = '\n'.join(f'{k}={v}' for k, v in _APPLIED.items()) + '\n'
        with mock.patch.object(check_sandbox, '_run', side_effect=[unit_text, shown]) as run:
            found = check_sandbox.check_unit('kerbside-api.service')
        self.assertEqual([], found)
        self.assertEqual(
            [mock.call(['systemctl', 'cat', 'kerbside-api.service']),
             mock.call(['systemctl', 'show', '--property=' + ','.join(check_sandbox.CHECKS),
                        'kerbside-api.service'])],
            run.call_args_list)

    def test_a_systemctl_show_failure_is_reported_not_raised(self):
        unit_text = '[Service]\n' + '\n'.join(test_systemd_units.SANDBOX) + '\n'
        error = subprocess.CalledProcessError(1, 'systemctl', stderr='Unknown property\n')
        with mock.patch.object(check_sandbox, '_run', side_effect=[unit_text, error]):
            found = check_sandbox.check_unit('kerbside-api.service')
        self.assertEqual(1, len(found))
        self.assertIn('systemctl show failed', found[0])

    def test_directives_outside_the_service_section_are_ignored(self):
        text = ('[Unit]\n'
                'ProtectSystem=strict\n'
                '[Service]\n'
                'NoNewPrivileges=yes\n')
        self.assertEqual({'NoNewPrivileges': 'yes'},
                         check_sandbox.unit_directives(text))

    def test_the_role_units_ask_for_every_checked_directive(self):
        """Rendered from the role's defaults, as test_systemd_units does.

        A check for a directive the units do not carry would fail the lane
        on every run, which is the other way for this to be useless.
        """
        if (test_systemd_units._ROLE is None
                or not os.path.isdir(test_systemd_units._ROLE)):
            self.skipTest('the role is not in this tree')
        for unit in test_systemd_units.UNITS:
            text = test_systemd_units._render(unit, test_systemd_units.OVERRIDES)
            asked = check_sandbox.unit_directives(text)
            for directive in check_sandbox.CHECKS:
                self.assertIn(directive, asked, f'{unit} does not set {directive}')
