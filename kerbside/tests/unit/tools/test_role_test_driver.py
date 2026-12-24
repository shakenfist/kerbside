import os
import shutil
import signal
import subprocess
import tempfile
import time

import testtools

# tools/ is repository data, not package data, so no wheel carries it.
from kerbside.tests.unit.checkout import repo_root


_ROOT = repo_root()
_DRIVER = os.path.join('tools', 'ansible', 'ci-test-ansible-role.sh')


class RoleTestDriverTestCase(testtools.TestCase):
    """The driver the role-test lane is: it decides what passed.

    The five scripts it launches need ansible and minutes; this runs the
    driver over stubs instead, because a driver which swallowed a child's
    status would leave the lane green whatever the scripts found.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        self.workdir = workdir.name
        self.tests = os.path.join(self.workdir, 'role-test')
        os.mkdir(self.tests)
        # The driver finds its scripts beside itself, so a copy with a
        # role-test/ of stubs is the whole fixture.
        self.driver = os.path.join(self.workdir, os.path.basename(_DRIVER))
        shutil.copy(os.path.join(_ROOT, _DRIVER), self.driver)

    def _stub(self, name, body):
        path = os.path.join(self.tests, 'test-%s.sh' % name)
        with open(path, 'w') as f:
            f.write('#!/bin/bash\n%s\n' % body)
        os.chmod(path, 0o755)
        return path

    def _run(self, *names, **kwargs):
        return subprocess.run(
            [self.driver] + list(names), capture_output=True, text=True,
            timeout=kwargs.pop('timeout', 60), cwd=self.workdir,
            env=dict(os.environ, TMPDIR=self.workdir))

    def test_a_passing_run_prints_every_child(self):
        self._stub('one', 'echo one ran')
        self._stub('two', 'echo two ran')
        done = self._run()
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn('one ran', done.stdout)
        self.assertIn('two ran', done.stdout)
        self.assertIn('all of it passed', done.stdout)

    def test_an_unknown_name_is_refused_before_anything_runs(self):
        self._stub('one', 'echo one ran')
        done = self._run('nosuch')
        self.assertEqual(2, done.returncode)
        self.assertIn('test-nosuch.sh to run', done.stderr)
        self.assertNotIn('one ran', done.stdout)

    def test_a_named_script_is_the_only_one_run(self):
        self._stub('one', 'echo one ran')
        self._stub('two', 'echo two ran')
        done = self._run('two')
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertNotIn('one ran', done.stdout)
        self.assertIn('two ran', done.stdout)

    def test_a_failing_child_fails_the_run_and_is_named(self):
        self._stub('good', 'echo good ran')
        self._stub('bad', 'echo bad ran; exit 1')
        done = self._run()
        self.assertEqual(1, done.returncode)
        # Every child's output still reaches the log, and only the failing
        # one is named: a lane which named them all would send the next
        # reader to four scripts that passed.
        self.assertIn('good ran', done.stdout)
        self.assertIn('bad ran', done.stdout)
        self.assertIn('FAILED: bad', done.stderr)
        self.assertNotIn('good', done.stderr)

    def test_an_interrupted_run_shows_the_logs_it_had_not_reached(self):
        """Killed, the driver has written logs nothing has printed yet."""
        self._stub('slow', 'echo slow started; touch "%s"; sleep 60'
                   % os.path.join(self.workdir, 'started'))
        proc = subprocess.Popen(
            [self.driver], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, cwd=self.workdir,
            env=dict(os.environ, TMPDIR=self.workdir))
        self.addCleanup(proc.kill)
        deadline = time.monotonic() + 30
        while not os.path.exists(os.path.join(self.workdir, 'started')):
            self.assertLess(time.monotonic(), deadline, 'the stub never ran')
            time.sleep(0.1)
        proc.send_signal(signal.SIGTERM)
        _, stderr = proc.communicate(timeout=30)
        self.assertEqual(143, proc.returncode)
        self.assertIn('slow (interrupted', stderr)
        self.assertIn('slow started', stderr)
