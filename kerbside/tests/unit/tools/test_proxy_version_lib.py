import os
import re
import subprocess
import tempfile

import testtools

# tools/ is repository data, not package data, so no wheel carries it.
from kerbside.tests.unit.checkout import repo_root


_ROOT = repo_root()

_LIB = 'tools/lib/proxy-version.sh'

# Every script that derives or stamps the kerbside-proxy wheel's version.
_CONSUMERS = (
    'tools/release/stamp-proxy-version.sh',
    'tools/release/stamp-dev-proxy-version.sh',
    'tools/release/build-proxy-wheel.sh',
)

# The four operations the library holds, as patterns that match an inline
# copy however it is written. A consumer that grew its own copy again would
# be free to disagree with the others about whether a tree is stamped, and
# the two stamp modes would stop being mutually exclusive (#816).
_OPERATIONS = (
    ('the setuptools_scm derivation', re.compile(r'python3 -m setuptools_scm')),
    ('the PEP 440 local segment strip', re.compile(r'%%\+\*')),
    ('the stamped-tree test', re.compile(r'grep\s[^\n]*dynamic')),
    ('the stamp itself', re.compile(r'sed -i[^\n]*dynamic')),
)


def _code(text):
    """The executable half of a shell script.

    The comments name the shared operations in prose, and one quotes the
    marker line itself, so a search for an inline copy must not read them.
    """
    return '\n'.join(line for line in text.splitlines()
                     if not line.lstrip().startswith('#'))


class ProxyVersionLibTestCase(testtools.TestCase):
    """tools/lib/proxy-version.sh, sourced and called for real."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.lib = os.path.join(_ROOT, _LIB)
        if not os.path.exists(self.lib):
            self.skipTest('%s is missing; not a checkout' % self.lib)
        self.workdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.workdir.cleanup)

    def _run(self, script):
        return subprocess.run(
            ['bash', '-c', '. %s\n%s' % (self.lib, script)],
            capture_output=True, text=True, timeout=60)

    def _pyproject(self, text):
        path = os.path.join(self.workdir.name, 'pyproject.toml')
        with open(path, 'w') as f:
            f.write(text)
        return path

    def test_public_version_strips_the_local_segment(self):
        cases = [
            ('0.4.1.dev159+g1234abcd', '0.4.1.dev159'),
            ('0.4.1.dev159+g1234abcd.d20261222', '0.4.1.dev159'),
            ('0.4.1.dev159', '0.4.1.dev159'),
            ('0.2.6', '0.2.6'),
            ('', ''),
        ]
        result = self._run(''.join(
            "proxy_version_public '%s'\n" % given for given, _ in cases))
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([expected for _, expected in cases],
                         result.stdout.splitlines())

    def test_dynamic_test_reads_an_unstamped_tree(self):
        path = self._pyproject(
            '[project]\nname = "kerbside-proxy"\ndynamic = ["version"]\n')
        result = self._run('proxy_pyproject_is_dynamic %s' % path)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_dynamic_test_refuses_a_stamped_tree(self):
        path = self._pyproject(
            '[project]\nname = "kerbside-proxy"\nversion = "0.2.6"\n')
        result = self._run('proxy_pyproject_is_dynamic %s' % path)
        self.assertEqual(1, result.returncode, result.stdout)

    def test_dynamic_test_is_anchored_to_the_whole_line(self):
        """A commented or extended declaration is not the marker.

        The marker's absence is what stops build-proxy-wheel.sh's dev
        auto-stamp firing on a release-stamped tree, so a looser test
        would let both stamp modes fire on one tree.
        """
        for text in ('# dynamic = ["version"]\n',
                     'dynamic = ["version", "readme"]\n',
                     '  dynamic = ["version"]\n'):
            path = self._pyproject(text)
            result = self._run('proxy_pyproject_is_dynamic %s' % path)
            self.assertEqual(
                1, result.returncode,
                '%r was read as the dynamic-version marker' % text)

    def test_stamp_replaces_the_declaration_and_nothing_else(self):
        # The commented copy of the marker is deliberate: an unanchored
        # stamp would rewrite it too, leaving a comment that contradicts
        # the file it documents.
        before = ('[project]\n'
                  'name = "kerbside-proxy"\n'
                  '# dynamic = ["version"]\n'
                  'dynamic = ["version"]\n'
                  'requires-python = ">=3.8"\n')
        path = self._pyproject(before)
        result = self._run(
            'proxy_pyproject_stamp %s 0.4.1.dev159' % path)
        self.assertEqual(0, result.returncode, result.stderr)
        with open(path) as f:
            self.assertEqual(
                before.replace('\ndynamic = ["version"]',
                               '\nversion = "0.4.1.dev159"'),
                f.read())

    def test_derivation_is_empty_rather_than_fatal_without_scm(self):
        """Outside a git checkout the derivation yields nothing.

        All three callers check for an empty version and tell the
        operator what to pass instead. A derivation that failed the
        shell under `set -euo pipefail` would kill the caller before it
        could say so, which on build-proxy-wheel.sh means a wheel build
        that dies instead of stamping.
        """
        result = self._run(
            'set -euo pipefail\n'
            'version="$(proxy_version_from_scm %s)"\n'
            'echo "rc=$? version=[${version}]"\n' % self.workdir.name)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(['rc=0 version=[]'], result.stdout.splitlines())

    def test_stamp_leaves_an_already_stamped_file_alone(self):
        before = '[project]\nversion = "0.2.6"\n'
        path = self._pyproject(before)
        result = self._run('proxy_pyproject_stamp %s 0.4.1.dev159' % path)
        self.assertEqual(0, result.returncode, result.stderr)
        with open(path) as f:
            self.assertEqual(before, f.read())


class ProxyVersionSharingTestCase(testtools.TestCase):
    """No consumer carries its own copy of what the library holds."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')

    def _read(self, relative):
        path = os.path.join(_ROOT, relative)
        if not os.path.exists(path):
            self.skipTest('%s is missing; not a checkout' % path)
        with open(path) as f:
            return f.read()

    def test_every_consumer_sources_the_library(self):
        for consumer in _CONSUMERS:
            self.assertIn(
                '. "${repo_root}/%s"' % _LIB, self._read(consumer),
                '%s does not source %s' % (consumer, _LIB))

    def test_no_consumer_carries_its_own_copy(self):
        for consumer in _CONSUMERS:
            code = _code(self._read(consumer))
            for what, pattern in _OPERATIONS:
                self.assertIsNone(
                    pattern.search(code),
                    '%s carries its own copy of %s; call %s instead'
                    % (consumer, what, _LIB))

    def test_the_library_holds_each_operation_once(self):
        code = _code(self._read(_LIB))
        for what, pattern in _OPERATIONS:
            self.assertEqual(
                1, len(pattern.findall(code)),
                '%s does not hold exactly one copy of %s' % (_LIB, what))
