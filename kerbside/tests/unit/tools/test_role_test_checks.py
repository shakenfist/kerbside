import os
import subprocess
import sys
import tempfile

import testtools

from kerbside.tests.unit.checkout import repo_root


_ROOT = repo_root()
_ROLE_TEST = os.path.join('tools', 'ansible', 'role-test')
_INI = '[kerbside]\nsql_url = mysql://a:p%25w@db/k\nnode_name = localhost\nlog_verbose = True\n'


class RoleTestChecksTestCase(testtools.TestCase):
    """The ansible role test's own checkers must be able to fail.

    The role test only ever shows them a correct render, so one which had
    stopped checking would leave that lane green.
    """

    def setUp(self):
        super().setUp()
        if not _ROOT:
            self.skipTest('not running from a checkout')
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        self.tempdir = workdir.name

    def _write(self, name, content):
        path = os.path.join(self.tempdir, name)
        with open(path, 'w') as f:
            f.write(content)
        return path

    def _run(self, script, *args, **env):
        return subprocess.run([sys.executable, os.path.join(_ROOT, _ROLE_TEST, script), *args],
                              capture_output=True, text=True, env={**os.environ, **env})

    def _ini(self, *args, content=_INI):
        flags = [a for a in args if a.startswith('--') or '=' not in a]
        settings = [a for a in args if a not in flags]
        return self._run('check-ini.py', *flags, self._write('kerbside.ini', content), *settings)

    def test_ini_matches(self):
        done = self._ini('--absent', 'keystone', '--after', 'sql_url', 'log_verbose=True', 'node_name=localhost')
        self.assertEqual((0, ''), (done.returncode, done.stderr))

    def test_ini_value_is_literal(self):
        self.assertEqual(0, self._ini('sql_url=mysql://a:p%25w@db/k').returncode)

    def test_ini_refusals(self):
        extra_section = _INI + '[other]\na = b\n'
        written_twice = _INI + 'node_name = localhost\n'
        for args, content, message in (
                (('node_name=elsewhere',), _INI, 'node_name reads back as'),
                (('missing=1',), _INI, 'missing reads back as None'),
                (('--absent', 'verbose', 'node_name=localhost'), _INI, 'settings it should not'),
                (('--after', 'log_verbose', 'node_name=localhost'), _INI, 'is written before log_verbose'),
                (('--after', 'nothing', 'node_name=localhost'), _INI, 'has no nothing'),
                (('node_name=localhost',), extra_section, 'has sections'),
                (('node_name=localhost',), written_twice, 'could not be read: While reading')):
            done = self._ini(*args, content=content)
            self.assertNotEqual(0, done.returncode, message)
            self.assertIn(message, done.stderr)

    def test_render_differences_name_lines_not_values(self):
        env = {'RENDER_WORK': '/w', 'SYSTEM_KEY': 'planted', 'SEED': 's', 'SQL_SECRET': 'q'}
        template = self._write('template', 'a\npassword: @SYSTEM_KEY@\n')
        good = self._write('good', '# one\n# two\na\npassword: planted\n')
        bad = self._write('bad', '# one\n# two\na\npassword: planted2\n')
        headless = self._write('headless', 'a\npassword: planted\n')
        self.assertEqual(0, self._run('check-render.py', template, good, **env).returncode)
        done = self._run('check-render.py', template, bad, **env)
        self.assertNotEqual(0, done.returncode)
        self.assertIn('at lines 4', done.stderr)
        self.assertNotIn('planted', done.stderr)
        self.assertNotEqual(0, self._run('check-render.py', template, headless, **env).returncode)

    def test_sources_differences_name_keys_not_values(self):
        wanted = self._write('vars.json', '{"kerbside_sources": [{"source": "a", "password": "planted"}]}')
        good = self._write('good.yaml', '- source: a\n  password: planted\n')
        self.assertEqual(0, self._run('check-sources-yaml.py', good, wanted).returncode)
        for content, message in (
                ('- source: a\n  password: other\n', 'source 0 password does not load back'),
                ('- source: a\n', 'source 0 has keys'),
                ('[]\n', 'has 0 sources, not 1')):
            done = self._run('check-sources-yaml.py', self._write('bad.yaml', content), wanted)
            self.assertNotEqual(0, done.returncode)
            self.assertIn(message, done.stderr)
            self.assertNotIn('planted', done.stderr)
