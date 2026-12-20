import ast
import os
import re
import subprocess
import tempfile
import uuid
from pathlib import Path

import testtools


# The sf-e2e lane's helpers live in tools/sf-e2e/ (outside the importable
# package) and import shakenfist_client, which is not a test dependency, so
# they are read and parsed rather than imported. Most of these are static
# contract tests: they assert how the lane's scripts fit together, which no
# unit test could otherwise reach and only a 90-minute lane run would
# otherwise catch. gather-artifacts.sh is shell, and is run for real against
# stubbed ssh and scp.
_TOOLS = Path(__file__).resolve().parents[3] / 'tools' / 'sf-e2e'

_DRIVERS = ('drive-adversarial.py', 'drive-happy-path.py')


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
