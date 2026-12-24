import contextlib
import importlib.util
import io
import os
import re
import subprocess
import tempfile

import jwt as pyjwt
import testtools

# tools/ is repository data, not package data, so no wheel carries it.
from kerbside.tests.unit.checkout import repo_root


_ROOT = repo_root()

_SHARED = os.path.join('tools', 'lib', 'e2e.py')

# Every lane driver, and what it used to carry its own copy of. The
# copies were byte-identical or near enough that a drifted one had no
# symptom until a lane failed for a reason another lane had already
# fixed (#657).
_DRIVERS = (
    os.path.join('tools', 'ovirt-e2e', 'drive-console.py'),
    os.path.join('tools', 'proxmox-e2e', 'drive-console.py'),
    os.path.join('tools', 'sf-e2e', 'drive-happy-path.py'),
    os.path.join('tools', 'sf-e2e', 'drive-adversarial.py'),
)

# Each row is (what, the pattern that finds an inline copy in a driver,
# the pattern that finds the shared implementation). They differ only for
# the logger, which a driver hard-codes and the shared one formats.
_INLINE_COPIES = (
    ('its own env-file loader',
     re.compile(r"os\.environ\[key\] = value"),
     re.compile(r"os\.environ\[key\] = value")),
    ('its own JWT mint',
     re.compile(r"pyjwt\.encode\("),
     re.compile(r"pyjwt\.encode\(")),
    ('its own stderr logger',
     re.compile(r"print\('\[\S+-e2e\] "),
     re.compile(r"print\('\[%s\] %s' % \(prefix, msg\), file=sys\.stderr\)")),
    ('its own ANSI strip',
     re.compile(r"_ANSI_RE"),
     re.compile(r"_ANSI_RE\.sub")),
    ('its own ryll launch',
     re.compile(r"'--control-socket'"),
     re.compile(r"'--control-socket'")),
)


def _load_shared():
    path = os.path.join(_ROOT, _SHARED)
    spec = importlib.util.spec_from_file_location('e2e', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PureHelpersTestCase(testtools.TestCase):
    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.e2e = _load_shared()
        self.workdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.workdir.cleanup)

    def _write(self, name, text):
        path = os.path.join(self.workdir.name, name)
        with open(path, 'w') as f:
            f.write(text)
        return path

    def test_the_env_file_loader_skips_blanks_and_comments(self):
        path = self._write(
            'kerbside.env',
            '\n# a comment\nKERBSIDE_TEST_A=1\nnot-a-pair\n'
            'KERBSIDE_TEST_B=has=equals\n')
        for key in ('KERBSIDE_TEST_A', 'KERBSIDE_TEST_B'):
            self.addCleanup(os.environ.pop, key, None)
        self.e2e.load_env_file(path)
        self.assertEqual('1', os.environ['KERBSIDE_TEST_A'])
        self.assertEqual('has=equals', os.environ['KERBSIDE_TEST_B'])

    def test_the_logger_carries_its_lane_prefix_on_stderr(self):
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            self.e2e.make_logger('ovirt-e2e')('launching ryll')
        self.assertEqual('[ovirt-e2e] launching ryll\n', captured.getvalue())

    def test_the_tail_reads_the_last_lines(self):
        path = self._write('log', ''.join('%d\n' % n for n in range(10)))
        self.assertEqual('8\n9\n', self.e2e.tail(path, 2))

    def test_an_unreadable_tail_is_a_note_rather_than_a_failure(self):
        """A diagnostic dump must not fail on its way to explaining one."""
        missing = os.path.join(self.workdir.name, 'gone')
        self.assertIn('could not read', self.e2e.tail(missing, 2))

    def test_the_tail_applies_the_lane_transform(self):
        """The Proxmox lane redacts everything it prints."""
        path = self._write('log', 'ticket=SECRET\n')
        self.assertEqual(
            'ticket=[redacted]\n',
            self.e2e.tail(path, 1,
                          transform=lambda t: t.replace('SECRET',
                                                        '[redacted]')))

    def test_an_unreadable_tail_is_not_passed_to_the_transform(self):
        """Or the note itself would be redacted into nonsense."""
        missing = os.path.join(self.workdir.name, 'gone')
        self.assertIn(
            'could not read',
            self.e2e.tail(missing, 2, transform=lambda t: 'REPLACED'))

    def test_the_ansi_strip_removes_sgr_sequences(self):
        self.assertEqual(
            'INFO relay ended',
            self.e2e.strip_ansi('\x1b[32mINFO\x1b[0m relay ended'))


class MintAuthJwtTestCase(testtools.TestCase):
    """The claims kerbside's verify_token and the admin check read."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.e2e = _load_shared()
        self.workdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.workdir.cleanup)
        self.seed_path = os.path.join(self.workdir.name, 'seed')
        with open(self.seed_path, 'w') as f:
            f.write('a-test-seed-long-enough-for-hmac-sha256\n')

    def _decode(self, token):
        return pyjwt.decode(token, 'a-test-seed-long-enough-for-hmac-sha256',
                            algorithms=['HS256'])

    def test_the_token_is_signed_with_the_seed(self):
        claims = self._decode(
            self.e2e.mint_auth_jwt(self.seed_path, 'ovirt-e2e-driver'))
        self.assertEqual('ovirt-e2e-driver', claims['sub'])
        self.assertEqual('access', claims['type'])
        self.assertFalse(claims['fresh'])

    def test_each_lane_mints_its_own_subject(self):
        """The audit rows name which lane made the call."""
        self.assertEqual(
            'proxmox-e2e-driver',
            self._decode(self.e2e.mint_auth_jwt(
                self.seed_path, 'proxmox-e2e-driver'))['sub'])

    def test_the_lifetime_is_the_one_asked_for(self):
        """The Proxmox lane needs 35 minutes: it holds a session that long."""
        claims = self._decode(self.e2e.mint_auth_jwt(
            self.seed_path, 'proxmox-e2e-driver', lifetime=35 * 60))
        self.assertEqual(35 * 60, claims['exp'] - claims['iat'])

    def test_the_admin_claim_is_absent_unless_asked_for(self):
        self.assertNotIn(
            'kerbside_admin',
            self._decode(self.e2e.mint_auth_jwt(self.seed_path, 'a-driver')))

    def test_the_admin_claim_is_literally_true(self):
        """The direct console handler accepts nothing else."""
        claims = self._decode(self.e2e.mint_auth_jwt(
            self.seed_path, 'a-driver', admin=True))
        self.assertIs(True, claims['kerbside_admin'])

    def test_every_token_has_its_own_jti(self):
        first = self._decode(
            self.e2e.mint_auth_jwt(self.seed_path, 'a-driver'))
        second = self._decode(
            self.e2e.mint_auth_jwt(self.seed_path, 'a-driver'))
        self.assertNotEqual(first['jti'], second['jti'])


class LaunchRyllTestCase(testtools.TestCase):
    """The launcher, against a stand-in for ryll.

    No lane hardware here, so the contract is tested with a script that
    behaves as ryll does in each case: creates its control socket, exits
    before creating it, or never creates it at all.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.e2e = _load_shared()
        self.workdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.workdir.cleanup)
        self.sock = os.path.join(self.workdir.name, 'ryll.sock')
        self.out = os.path.join(self.workdir.name, 'ryll.stdout')
        self.err = os.path.join(self.workdir.name, 'ryll.stderr')
        self.logged = []
        self.failures = []

    def _fake_ryll(self, body):
        path = os.path.join(self.workdir.name, 'fake-ryll')
        with open(path, 'w') as f:
            f.write('#!/bin/bash\n%s\n' % body)
        os.chmod(path, 0o755)
        return path

    def _reap(self, proc):
        proc.kill()
        proc.wait()

    def _launch(self, body, **kwargs):
        return self.e2e.launch_ryll(
            self._fake_ryll(body), '/dev/null', self.sock, self.out, self.err,
            self.logged.append, **kwargs)

    def _on_failure(self, proc, reason):
        self.failures.append((reason, proc.returncode))
        # Each lane's own on_failure stops ryll; this one only records,
        # so the fake would outlive the test.
        self.addCleanup(self._reap, proc)

    def test_a_ryll_that_opens_its_socket_is_returned(self):
        proc, logs = self._launch('touch "$6"; sleep 30')
        self.addCleanup(self._reap, proc)
        self.assertIsNone(proc.poll())
        self.assertIn('ryll control socket is ready', self.logged)
        for handle in logs:
            self.assertFalse(handle.closed)
            handle.close()

    def test_the_arguments_are_the_ones_ryll_expects(self):
        """--control-socket last, so the fake above can touch $6."""
        proc, logs = self._launch('echo "$@" > "$6"; sleep 30')
        self.addCleanup(self._reap, proc)
        for handle in logs:
            handle.close()
        with open(self.sock) as f:
            self.assertEqual(
                '--verbose --headless --file /dev/null --control-socket %s'
                % self.sock, f.read().strip())

    def test_extra_arguments_are_appended(self):
        """sf-e2e pastes as keystrokes; nothing else does."""
        proc, logs = self._launch(
            'echo "$@" > "$6"; sleep 30',
            extra_args=('--enable-paste-as-keystrokes',))
        self.addCleanup(self._reap, proc)
        for handle in logs:
            handle.close()
        with open(self.sock) as f:
            self.assertTrue(
                f.read().strip().endswith('--enable-paste-as-keystrokes'))

    def test_a_ryll_that_exits_first_is_diagnosed_as_exited(self):
        error = self.assertRaises(
            SystemExit, self._launch, 'exit 3',
            on_failure=self._on_failure)
        self.assertEqual([('exited', 3)], self.failures)
        self.assertIn('before its control socket appeared', str(error))

    def test_a_ryll_that_never_opens_its_socket_times_out(self):
        error = self.assertRaises(
            SystemExit, self._launch, 'sleep 30',
            on_failure=self._on_failure, timeout=1.0)
        self.assertEqual([('timeout', None)], self.failures)
        self.assertIn('did not appear within', str(error))

    def _held_log_descriptors(self):
        """The descriptors this process holds on this launch's own logs.

        Only these two files: a count of the whole process belongs to the
        whole stestr worker, whose other tests open and close their own,
        which failed the test below twice in merge CI (#890).
        """
        ours = {os.path.realpath(self.out), os.path.realpath(self.err)}
        held = []
        for name in os.listdir('/proc/self/fd'):
            try:
                target = os.readlink(os.path.join('/proc/self/fd', name))
            except OSError:
                # Closed while this walked, listdir's own descriptor among
                # them, so it is gone rather than held.
                continue
            if target in ours:
                held.append(target)
        return sorted(held)

    def test_a_failed_launch_leaks_no_descriptor(self):
        """The caller never receives the log handles, so it cannot close
        them: a lane that failed to launch ryll several times would
        otherwise run the driver out of descriptors, and the Proxmox
        driver's stop() would be expected to close handles it never saw.
        """
        seen = []

        def check(proc, reason):
            seen.append(self._held_log_descriptors())

        self.assertRaises(
            SystemExit, self._launch, 'echo dying; exit 3',
            on_failure=check)
        self.assertEqual([[]], seen)

    def test_the_diagnosis_can_read_what_ryll_wrote(self):
        """Whatever it managed to say before it died is on disk."""
        seen = []

        def check(proc, reason):
            with open(self.out) as f:
                seen.append(f.read())

        self.assertRaises(
            SystemExit, self._launch, 'echo dying; exit 3',
            on_failure=check)
        self.assertEqual(['dying\n'], seen)


class RunSmokeClientTestCase(testtools.TestCase):
    """The smoke-client wrapper every lane calls."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.e2e = _load_shared()
        self.workdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.workdir.cleanup)
        self.recorded = []
        self.logged = []

    def _run(self, returncode=0, stdout='', timeout_after=None):
        def run(arguments, **kwargs):
            self.recorded.append((arguments, kwargs))
            if timeout_after is not None:
                raise subprocess.TimeoutExpired(
                    arguments, timeout_after, output=stdout)

            class _Result:
                pass
            result = _Result()
            result.returncode = returncode
            result.stdout = stdout
            return result
        return run

    def _call(self, runner, **kwargs):
        original = self.e2e.subprocess.run
        self.e2e.subprocess.run = runner
        self.addCleanup(setattr, self.e2e.subprocess, 'run', original)
        return self.e2e.run_smoke_client(
            '/smoke-client.py', '/sock', self.logged.append, **kwargs)

    def test_the_socket_path_stays_last(self):
        """argparse takes the positional wherever it falls, so a wrong
        index silently passes the socket as the flag's value.
        """
        self._call(self._run(), require_agent=True)
        arguments = self.recorded[0][0]
        self.assertEqual('/sock', arguments[-1])
        self.assertIn('--require-agent', arguments)

    def test_the_agent_is_not_required_by_default(self):
        self._call(self._run())
        self.assertNotIn('--require-agent', self.recorded[0][0])

    def test_a_failing_client_stops_the_lane(self):
        error = self.assertRaises(
            SystemExit, self._call, self._run(returncode=1))
        self.assertIn('smoke-client.py failed', str(error))

    def test_the_label_names_which_session_failed(self):
        """The Proxmox lane holds several at once."""
        error = self.assertRaises(
            SystemExit, self._call, self._run(returncode=1), label='ryll 2')
        self.assertIn('against ryll 2', str(error))

    def test_a_wedged_client_is_named_as_a_harness_fault(self):
        error = self.assertRaises(
            SystemExit, self._call, self._run(timeout_after=300),
            timeout=300)
        self.assertIn('did not finish within', str(error))
        self.assertIn('wedged', str(error))

    def test_a_wedged_client_still_leaves_its_log_file(self):
        log_file = os.path.join(self.workdir.name, 'smoke.log')
        self.assertRaises(
            SystemExit, self._call,
            self._run(timeout_after=300, stdout='partial'),
            timeout=300, log_file=log_file)
        with open(log_file) as f:
            self.assertEqual('partial', f.read())

    def test_the_output_is_written_where_asked(self):
        log_file = os.path.join(self.workdir.name, 'smoke.log')
        self._call(self._run(stdout='[smoke] all checks passed\n'),
                   log_file=log_file)
        with open(log_file) as f:
            self.assertEqual('[smoke] all checks passed\n', f.read())

    def test_printed_output_is_redacted_when_a_transform_is_given(self):
        """The Proxmox lane's client output may hold a ticket."""
        self.assertRaises(
            SystemExit, self._call, self._run(returncode=1,
                                              stdout='ticket=SECRET'),
            transform=lambda t: t.replace('SECRET', '[redacted]'))
        self.assertNotIn('SECRET', '\n'.join(self.logged))
        self.assertIn('[redacted]', '\n'.join(self.logged))

    def test_a_wedged_client_redacts_its_partial_output_too(self):
        self.assertRaises(
            SystemExit, self._call,
            self._run(timeout_after=300, stdout='ticket=SECRET'),
            timeout=300,
            transform=lambda t: t.replace('SECRET', '[redacted]'))
        self.assertNotIn('SECRET', '\n'.join(self.logged))


class NoDriverCarriesItsOwnCopyTestCase(testtools.TestCase):
    """The guard. One copy, in tools/lib/e2e.py, and four callers."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')

    def _code(self, relative):
        path = os.path.join(_ROOT, relative)
        if not os.path.exists(path):
            self.skipTest('%s is missing; not a checkout' % path)
        with open(path) as f:
            return '\n'.join(line for line in f.read().splitlines()
                             if not line.lstrip().startswith('#'))

    def test_every_driver_imports_the_shared_helpers(self):
        for driver in _DRIVERS:
            self.assertIn('from e2e import', self._code(driver),
                          '%s does not import %s' % (driver, _SHARED))

    def test_no_driver_carries_its_own_copy(self):
        for driver in _DRIVERS:
            code = self._code(driver)
            for what, inline, _ in _INLINE_COPIES:
                self.assertIsNone(
                    inline.search(code),
                    '%s carries %s; call %s instead'
                    % (driver, what, _SHARED))

    def test_the_shared_module_holds_each_helper_once(self):
        code = self._code(_SHARED)
        for what, _, shared in _INLINE_COPIES:
            self.assertEqual(
                1, len(shared.findall(code)),
                '%s does not hold exactly one copy of %s' % (_SHARED, what))
