import os
import re
import signal
import socket
import subprocess
import tempfile
import time

import testtools

# tools/ is repository data, not package data, so no wheel carries it.
from kerbside.tests.unit.checkout import repo_root


_ROOT = repo_root()

_PROCESS = 'tools/lib/process.sh'
_SSH = 'tools/lib/ssh.sh'
_ISSUES = 'tools/lib/github-issues.sh'

# Each library, the scripts that use it, and what an inline copy of what it
# holds looks like. The copies these replaced had drifted: three of the five
# ryll launchers waited out their whole timeout on a ryll that had died, and
# a failed issue lookup read as "no such issue" in one filer but not another.
_CONSUMERS = {
    _PROCESS: (
        ('tools/demo/lane-assert.sh',
         'tools/direct-qemu/lane-down.sh',
         'tools/direct-qemu/lane-up.sh',
         'tools/direct-qemu/run-host-subject-checks.sh',
         'tools/direct-qemu/run-tunnel-checks.sh',
         'tools/direct-qemu/start-kerbside.sh',
         'tools/direct-qemu/start-rust-proxy.sh',
         'tools/direct-qemu/verify-rust-proxy.sh',
         'tools/direct-qemu/verify-ticket-rotation.sh'),
        (re.compile(r'socket\.socket\(\)'),
         re.compile(r'kill -(TERM|KILL)'),
         re.compile(r'/usr/share/(OVMF|ovmf)/'))),
    _SSH: (
        ('tools/kolla-e2e/gather-kolla-logs.sh',
         'tools/ovirt-e2e/gather-diagnostics.sh',
         'tools/proxmox-e2e/deploy-kerbside.sh',
         'tools/proxmox-e2e/prepare-node.sh',
         'tools/sf-e2e/gather-artifacts.sh'),
        (re.compile(r'StrictHostKeyChecking'),)),
    _ISSUES: (
        ('tools/nightly/close-nightly-failure-issue.sh',
         'tools/nightly/file-nightly-failure-issue.sh',
         'tools/release/file-pypi-storage-issue.sh'),
        (re.compile(r'gh issue (list|create|comment)'),)),
}

# What stands in for a copy-detection pattern the library cannot match
# itself: process.sh checks a port with bash's own /dev/tcp, so
# socket.socket() appears nowhere in it. Without one, that pattern would be
# the one detector nothing proves can match anything.
_LIBRARY_IDIOM = {r'socket\.socket\(\)': re.compile(r'/dev/tcp')}


class _LibTestCase(testtools.TestCase):
    lib = None

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        workdir = tempfile.TemporaryDirectory()
        self.addCleanup(workdir.cleanup)
        self.workdir = workdir.name
        self.bin = os.path.join(self.workdir, 'bin')
        os.mkdir(self.bin)

    def _path(self, name):
        return os.path.join(self.workdir, name)

    def _stub(self, name, text):
        path = os.path.join(self.bin, name)
        with open(path, 'w') as f:
            f.write(text)
        os.chmod(path, 0o755)
        return path

    def _run(self, script, **environment):
        env = dict(os.environ, **environment)
        env['PATH'] = '%s:%s' % (self.bin, env['PATH'])
        return subprocess.run(
            ['bash', '-c', 'set -euo pipefail\n. %s\n%s' % (os.path.join(_ROOT, self.lib), script)],
            capture_output=True, text=True, timeout=30, env=env, cwd=self.workdir)


class ProcessLibTestCase(_LibTestCase):
    """tools/lib/process.sh, sourced and called for real."""

    lib = _PROCESS

    def _listener(self):
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        return listener, listener.getsockname()[1]

    def _sleeper(self, command):
        """A process of ours, in a pidfile."""
        proc = subprocess.Popen(['bash', '-c', command], stdout=subprocess.PIPE)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        # The command says when its traps are in place.
        proc.stdout.readline()
        with open(self._path('pid'), 'w') as f:
            f.write(str(proc.pid))
        return proc

    def test_an_open_port_is_ready(self):
        listener, port = self._listener()
        listener.listen(1)
        result = self._run('wait_for_port %d 5' % port)
        self.assertEqual(0, result.returncode, result.stderr)

    def test_a_closed_port_times_out(self):
        _, port = self._listener()
        self.assertEqual(1, self._run('wait_for_port %d 1' % port).returncode)

    def test_a_dead_process_ends_the_wait_early(self):
        started = time.monotonic()
        result = self._run(
            'true & pid=$!; wait "${pid}"; rc=0; '
            'wait_for_socket nowhere.sock 20 "${pid}" || rc=$?; echo "rc=${rc}"')
        self.assertIn('rc=2', result.stdout)
        self.assertTrue(time.monotonic() - started < 10)

    def test_a_plain_file_is_not_a_socket(self):
        self.assertEqual(1, self._run(': > f; wait_for_socket f 1').returncode)

    def test_stop_terminates_and_removes_the_pidfile(self):
        proc = self._sleeper('echo ready; exec sleep 60')
        result = self._run('stop_pid_file thing pid')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(-signal.SIGTERM, proc.wait(timeout=5))
        self.assertFalse(os.path.exists(self._path('pid')))

    def test_stop_kills_a_process_that_ignores_sigterm(self):
        proc = self._sleeper('trap "" TERM; echo ready; while :; do sleep 0.1; done')
        result = self._run('stop_pid_file thing pid 1')
        self.assertIn('SIGKILL', result.stdout)
        self.assertEqual(-signal.SIGKILL, proc.wait(timeout=5))

    def test_stop_tolerates_every_useless_pidfile(self):
        # 4194304 is the largest pid_max Linux allows, so no process has it.
        result = self._run(
            ': > empty; echo 4194304 > stale; '
            'stop_pid_file a ""; stop_pid_file b missing; '
            'stop_pid_file c empty; stop_pid_file d stale; echo done')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('done', result.stdout)

    def test_launch_ryll_waits_for_its_socket(self):
        self._stub('ryll', (
            '#!/usr/bin/env python3\n'
            'import socket, sys, time\n'
            'print(" ".join(sys.argv[1:]), flush=True)\n'
            'path = sys.argv[sys.argv.index("--control-socket") + 1]\n'
            's = socket.socket(socket.AF_UNIX)\n'
            's.bind(path)\n'
            'time.sleep(60)\n'))
        result = self._run(
            'launch_ryll c.vv r.sock out err ryll.pid 10 --share-dir s\n'
            '[ "$(cat ryll.pid)" = "${RYLL_PID}" ]\n'
            'cat out; stop_pid_file ryll ryll.pid')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('--verbose --headless --file c.vv --control-socket r.sock --share-dir s', result.stdout)

    def test_launch_ryll_reports_an_early_exit(self):
        # A stale socket must not read as this ryll being ready.
        self._stub('ryll', '#!/bin/sh\necho out\necho err >&2\nexit 3\n')
        stale = socket.socket(socket.AF_UNIX)
        self.addCleanup(stale.close)
        stale.bind(self._path('r.sock'))
        result = self._run(
            'rc=0; launch_ryll c.vv r.sock log log ryll.pid 20 || rc=$?; echo "rc=${rc}"; cat log')
        self.assertIn('rc=2', result.stdout)
        # One file for both streams keeps both.
        self.assertIn('out\nerr\n', result.stdout)


class SshLibTestCase(_LibTestCase):
    lib = _SSH

    def test_options(self):
        result = self._run(
            'set_ssh_opts /k -o LogLevel=ERROR; printf "%s\\n" "${SSH_OPTS[@]}"',
            SSH_EXTRA_OPTS='-p 2222')
        self.assertEqual(0, result.returncode, result.stderr)
        options = result.stdout.splitlines()
        self.assertEqual(['-i', '/k'], options[:2])
        self.assertIn('BatchMode=yes', options)
        self.assertEqual(['-o', 'LogLevel=ERROR', '-p', '2222'], options[-4:])

    def test_no_extra_options_adds_no_empty_argument(self):
        result = self._run('set_ssh_opts /k; printf "[%s]" "${SSH_OPTS[@]}"', SSH_EXTRA_OPTS='')
        self.assertNotIn('[]', result.stdout)


class GithubIssuesLibTestCase(_LibTestCase):
    lib = _ISSUES

    def _gh(self, listing, status=0):
        with open(self._path('listing'), 'w') as f:
            f.write(listing)
        self._stub('gh', (
            '#!/bin/sh\n'
            'if [ "$2" = list ]; then cat listing; exit %d; fi\n'
            'echo "$2 $3" >> calls\n' % status))

    def _calls(self):
        if not os.path.exists(self._path('calls')):
            return ''
        with open(self._path('calls')) as f:
            return f.read()

    def test_the_lookup_is_not_a_pipeline(self):
        # Under pipefail a reader closing early can SIGPIPE gh and abort a close.
        with open(os.path.join(_ROOT, _ISSUES)) as f:
            self.assertNotIn('| head', f.read())

    def test_only_the_exact_title_matches(self):
        self._gh('7\tLane failing too\n8\tLane failing\n9\tLane failing\n')
        self.assertEqual('8\n', self._run('find_open_issue "Lane failing"').stdout)

    def test_a_title_with_quotes_is_compared_and_not_interpreted(self):
        self._gh('7\ta "b" \\c\n')
        self.assertEqual('7\n', self._run("find_open_issue 'a \"b\" \\c'").stdout)

    def test_no_match_is_empty_and_not_an_error(self):
        self._gh('')
        result = self._run('find_open_issue x')
        self.assertEqual((0, ''), (result.returncode, result.stdout))

    def test_an_existing_issue_is_commented_on(self):
        self._gh('7\tx\n')
        self.assertEqual(0, self._run('file_or_comment x body comment').returncode)
        self.assertEqual('comment 7\n', self._calls())

    def test_a_new_issue_is_created(self):
        self._gh('')
        self.assertEqual(0, self._run('file_or_comment x body comment').returncode)
        self.assertEqual('create --title\n', self._calls())

    def test_a_failed_lookup_files_nothing(self):
        """Read as "no such issue", it would file a duplicate."""
        self._gh('', status=1)
        self.assertNotEqual(0, self._run('file_or_comment x body comment').returncode)
        self.assertEqual('', self._calls())


class SharedShellTestCase(testtools.TestCase):
    """No script keeps its own copy of what a library holds."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')

    def _code(self, path):
        with open(os.path.join(_ROOT, path)) as f:
            return '\n'.join(line for line in f.read().splitlines() if not line.lstrip().startswith('#'))

    def test_consumers_source_the_library_and_keep_no_copy(self):
        for lib, (consumers, copies) in _CONSUMERS.items():
            sourced = re.compile(r'^\. .*lib/%s"$' % re.escape(os.path.basename(lib)), re.M)
            for consumer in consumers:
                code = self._code(consumer)
                self.assertTrue(sourced.search(code), '%s does not source %s' % (consumer, lib))
                for copy in copies:
                    self.assertIsNone(copy.search(code), '%s has its own %s' % (consumer, copy.pattern))

    def test_the_patterns_match_the_libraries(self):
        """A pattern that finds nothing in the library finds no copy either."""
        for lib, (_, copies) in _CONSUMERS.items():
            code = self._code(lib)
            for copy in copies:
                proof = _LIBRARY_IDIOM.get(copy.pattern, copy)
                self.assertTrue(proof.search(code), '%s: %s' % (lib, proof.pattern))
