import os
import re
import shutil
import stat
import subprocess
import tempfile

import testtools

# tools/ is repository data, not package data, so no wheel carries it.
from kerbside.tests.unit.test_docs_links import _repo_root


_ROOT = _repo_root()

# "0.0" and "0.00" are the same unshaped control as "0", and must reduce
# to it so the qdisc gets no loss term and the cell directory is named
# "-0pct" rather than "-0.0pct". Anything else passes through untouched.
#
# One table, deliberately shared by the two tests below, which hold two
# separate implementations to it. tools/quic-bench/lib.sh and
# tools/shaped-link/run-matrix.sh each build their qdisc line
# independently: that is a cross-check the 0% control cell depends on,
# and an earlier audit declined sharing the setup for exactly that
# reason. #724 repeats the constraint. So the behaviour is shared and
# the code is not.
_LOSS_CASES = [
    ('0', '0'),
    ('0.0', '0'),
    ('0.00', '0'),
    ('00', '0'),
    ('0.', '0'),
    ('1', '1'),
    ('0.5', '0.5'),
    ('0.05', '0.05'),
    ('2', '2'),
    ('10', '10'),
    # Not a number. Not this function's job to validate: tc refuses it
    # with a better message than a regex would, so it must pass through
    # rather than being silently read as the control cell.
    ('abc', 'abc'),
    ('', ''),
]


class LossNormalisationTestCase(testtools.TestCase):
    """Both rigs reduce an explicit zero the same way.

    If they drift, the transport bench and the shaped-link rig name
    their 0% control cells differently and results stop being
    comparable between them -- silently, because each rig is
    self-consistent.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.lib = os.path.join(_ROOT, 'tools', 'quic-bench', 'lib.sh')
        self.matrix = os.path.join(
            _ROOT, 'tools', 'shaped-link', 'run-matrix.sh')
        for path in (self.lib, self.matrix):
            if not os.path.exists(path):
                self.skipTest('%s is missing; not a checkout' % path)

    def test_the_bench_normalises_every_case(self):
        """lib.sh's normalise_loss, sourced and called for real."""
        script = '. %s\n' % self.lib
        for given, _ in _LOSS_CASES:
            script += "normalise_loss '%s'\n" % given
        result = subprocess.run(
            ['bash', '-c', script], capture_output=True, text=True,
            timeout=60)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [expected for _, expected in _LOSS_CASES],
            result.stdout.splitlines())

    def test_the_shaped_link_rig_agrees(self):
        """run-matrix.sh's inline regex, read out of the script.

        Read rather than duplicated: a test carrying its own copy of
        the pattern would pass while the script's copy drifted, which
        is the exact failure this is for. run-matrix.sh is not
        sourceable -- sourcing it runs the matrix -- and must not
        become so, so the condition is lifted from the file and
        evaluated on its own.
        """
        with open(self.matrix) as f:
            text = f.read()
        conditions = re.findall(
            r'if \[\[ "\$\{loss\}" =~ (\S+) \]\]; then', text)
        self.assertEqual(
            1, len(conditions),
            'expected exactly one loss-normalising condition in '
            'run-matrix.sh, found %r' % (conditions,))
        pattern = conditions[0]
        script = ''
        for given, _ in _LOSS_CASES:
            script += (
                "loss='%s'\n"
                'if [[ "${loss}" =~ %s ]]; then loss=0; fi\n'
                'echo "${loss}"\n' % (given, pattern))
        result = subprocess.run(
            ['bash', '-c', script], capture_output=True, text=True,
            timeout=60)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [expected for _, expected in _LOSS_CASES],
            result.stdout.splitlines())


class RequirePrivateDirTestCase(testtools.TestCase):
    """The one security control #723 added, finally tested.

    run-bench.sh generates its TLS material with `openssl req -nodes`,
    so the keys land unencrypted, and `mkdir -p` accepts whatever is
    already at the path. Under a directory another local user can
    write, they can pre-create the run's directory as a symlink and
    read the keys where it points. That guard was verified by
    hostile-case probe when it was written and had no automated
    coverage at all, so nothing would notice it being weakened.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.lib = os.path.join(_ROOT, 'tools', 'quic-bench', 'lib.sh')
        if not os.path.exists(self.lib):
            self.skipTest('no tools/quic-bench/lib.sh; not a checkout')
        self.work = tempfile.mkdtemp()
        # Removed on the way out, and not only for tidiness: the
        # fixtures below are deliberately group- and world-writable
        # directories, which is the exposure require_private_dir
        # exists to refuse. Leaving them in /tmp on a shared
        # measurement host, once per test run, would be the test
        # creating the hazard it asserts against.
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)

    # Every mode below is set with an explicit chmod after mkdir.
    # mkdir's mode argument is masked by umask, and a umask of 0002 --
    # this host's, and a shared measurement host's -- turns a 0o707
    # fixture into 0o705, which carries no world write at all. The
    # fixture would then be testing that a private directory is
    # accepted, under the name of a refusal.

    def _require(self, path):
        """(exit status, stderr) from require_private_dir on one path."""
        result = subprocess.run(
            ['bash', '-c', '. %s\nrequire_private_dir "$1"'
             % self.lib, 'bash', path],
            capture_output=True, text=True, timeout=60)
        return result.returncode, result.stderr

    def test_a_private_directory_is_accepted(self):
        """The negative control. Without it every refusal below could be
        a guard that refuses everything, which protects nothing because
        the run would never start.
        """
        path = os.path.join(self.work, 'private')
        os.mkdir(path)
        os.chmod(path, 0o700)
        status, stderr = self._require(path)
        self.assertEqual(0, status, stderr)

    def test_a_missing_directory_is_accepted(self):
        """It is checked before it is created, so absent is fine."""
        status, stderr = self._require(os.path.join(self.work, 'absent'))
        self.assertEqual(0, status, stderr)

    def test_a_symlink_is_refused(self):
        """And refused on its own, before the ownership test.

        `test -O` follows symlinks, so a symlink to a directory this
        user owns passes the ownership test -- which is exactly the
        attack: the keys are written through the link to wherever it
        points.
        """
        target = os.path.join(self.work, 'target')
        os.mkdir(target)
        os.chmod(target, 0o700)
        link = os.path.join(self.work, 'link')
        os.symlink(target, link)
        status, stderr = self._require(link)
        self.assertEqual(1, status)
        self.assertIn('is a symlink', stderr)

    def test_a_group_writable_directory_is_refused(self):
        """The group counts: a shared measurement host has a shared
        group, and group write is the same pre-creation and symlink
        exposure as world write.
        """
        path = os.path.join(self.work, 'group-writable')
        os.mkdir(path)
        os.chmod(path, 0o770)
        status, stderr = self._require(path)
        self.assertEqual(1, status)
        self.assertIn('its group', stderr)

    def test_a_world_writable_directory_is_refused(self):
        path = os.path.join(self.work, 'world-writable')
        os.mkdir(path)
        os.chmod(path, 0o707)
        status, stderr = self._require(path)
        self.assertEqual(1, status)
        self.assertIn('any local user', stderr)

    def test_write_without_read_still_counts(self):
        """Write alone -- octal 2 and 3 -- is the whole exposure.

        A mode of 0o720 or 0o702 lets another user create the
        directory, or a symlink in its place, without being able to
        read it; they then read the keys at the other end of the link.
        Fixtures using 7 cannot see a check narrowed to [67], which is
        how both of these were found: a mutation pass survived until
        these two cases existed.
        """
        for mode, who in ((0o720, 'its group'), (0o702, 'any local user'),
                          (0o730, 'its group'), (0o703, 'any local user')):
            path = os.path.join(self.work, 'write-only-%o' % mode)
            os.mkdir(path)
            os.chmod(path, mode)
            status, stderr = self._require(path)
            self.assertEqual(1, status, '%o was accepted' % mode)
            self.assertIn(who, stderr, '%o' % mode)

    def test_a_directory_owned_by_another_user_is_refused(self):
        """Ownership, not just the mode.

        A directory somebody else owns is one they can chmod at any
        moment, so its mode now says nothing about its mode when the
        keys are written. /usr is the fixture because a test cannot
        create a directory owned by another user without being root --
        and if it is root, every path passes `test -O` and there is
        nothing here to check.
        """
        if os.geteuid() == 0:
            self.skipTest('running as root: test -O passes for every path')
        status, stderr = self._require('/usr')
        self.assertEqual(1, status)
        self.assertIn('is not owned by this user', stderr)

    def test_both_sets_of_write_bits_are_named(self):
        """The message tells the operator what to chmod."""
        path = os.path.join(self.work, 'both')
        os.mkdir(path)
        os.chmod(path, 0o777)
        status, stderr = self._require(path)
        self.assertEqual(1, status)
        self.assertIn('its group and any local user', stderr)

    def test_a_setgid_directory_is_read_at_the_right_digits(self):
        """stat prints four digits for a setgid directory and three
        otherwise, so the mode is padded before indexing. Matching the
        end of the string instead would read the setgid bit as the
        group bits and refuse a private directory.
        """
        path = os.path.join(self.work, 'setgid')
        os.mkdir(path)
        os.chmod(path, 0o700 | stat.S_ISGID)
        status, stderr = self._require(path)
        self.assertEqual(0, status, stderr)

    def test_a_setgid_group_writable_directory_is_still_refused(self):
        """The positive half of the test above."""
        path = os.path.join(self.work, 'setgid-group')
        os.mkdir(path)
        os.chmod(path, 0o770 | stat.S_ISGID)
        status, stderr = self._require(path)
        self.assertEqual(1, status)
        self.assertIn('its group', stderr)

    def test_a_file_is_not_a_private_directory(self):
        """Not an attack, but the guard must not pass a plain file as
        though it were the directory the keys go in.
        """
        path = os.path.join(self.work, 'world-writable-file')
        with open(path, 'w'):
            pass
        os.chmod(path, 0o666)
        status, stderr = self._require(path)
        self.assertEqual(1, status)
        self.assertIn('any local user', stderr)


class MakePrivateDirTestCase(testtools.TestCase):
    """The directory is re-checked after it is created.

    mkdir -p accepts whatever is already at the path, so on its own it
    writes through a symlink planted between require_private_dir's
    check and this call. Re-checking closes that window, and nothing
    tested that it still does.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.lib = os.path.join(_ROOT, 'tools', 'quic-bench', 'lib.sh')
        if not os.path.exists(self.lib):
            self.skipTest('no tools/quic-bench/lib.sh; not a checkout')
        self.work = tempfile.mkdtemp()
        # Removed on the way out, and not only for tidiness: the
        # fixtures below are deliberately group- and world-writable
        # directories, which is the exposure require_private_dir
        # exists to refuse. Leaving them in /tmp on a shared
        # measurement host, once per test run, would be the test
        # creating the hazard it asserts against.
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)

    def _make(self, path, mode='700'):
        result = subprocess.run(
            ['bash', '-c', '. %s\nmake_private_dir "$1" "$2"' % self.lib,
             'bash', path, mode],
            capture_output=True, text=True, timeout=60)
        return result.returncode, result.stderr

    def test_it_creates_the_directory_with_the_mode_asked_for(self):
        path = os.path.join(self.work, 'new', 'deep')
        status, stderr = self._make(path)
        self.assertEqual(0, status, stderr)
        self.assertEqual(0o700, stat.S_IMODE(os.stat(path).st_mode))

    def test_it_refuses_a_symlink_already_at_the_path(self):
        """The window the re-check exists to close."""
        target = os.path.join(self.work, 'elsewhere')
        os.mkdir(target)
        os.chmod(target, 0o700)
        link = os.path.join(self.work, 'planted')
        os.symlink(target, link)
        status, stderr = self._make(link)
        self.assertEqual(1, status)
        self.assertIn('is a symlink', stderr)

    def test_it_refuses_a_pre_created_world_writable_directory(self):
        """mkdir -p leaves an existing directory's mode alone, so the
        mode argument is not a guarantee.
        """
        path = os.path.join(self.work, 'pre-created')
        os.mkdir(path)
        os.chmod(path, 0o777)
        status, stderr = self._make(path)
        self.assertEqual(1, status)
        self.assertIn('any local user', stderr)


class NamespaceLifetimeTestCase(testtools.TestCase):
    """The bound on the client namespace holder's life.

    Too low and the run loses its namespace mid-matrix and fills the
    remaining cells with empty repeats; too high and a stuck run holds
    a namespace until the host reboots. It is arithmetic over five
    inputs and was inline in a script that cannot be sourced, so it had
    never been evaluated except by running a matrix.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.lib = os.path.join(_ROOT, 'tools', 'quic-bench', 'lib.sh')
        if not os.path.exists(self.lib):
            self.skipTest('no tools/quic-bench/lib.sh; not a checkout')

    def _call(self, function, *arguments):
        result = subprocess.run(
            ['bash', '-c', '. %s\n%s "$@"' % (self.lib, function),
             'bash'] + [str(a) for a in arguments],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout.strip()

    def test_the_cell_count_is_the_product_of_the_three_lists(self):
        self.assertEqual(
            '12', self._call('cell_count', '80:10 150:2', '0 1 2',
                             'cubic bbr'))

    def test_one_of_each_is_one_cell(self):
        self.assertEqual('1', self._call('cell_count', '80:10', '0', 'cubic'))

    def test_the_default_matrix_gets_its_documented_budget(self):
        """The defaults in run-bench.sh: 2 profiles, 3 losses, 2
        controllers, 3 repeats, 40 seconds. Pinned as a number, because
        the formula reads plausibly whichever way the parentheses fall.
        """
        cells = self._call('cell_count', '80:10 150:2', '0 1 2', 'cubic bbr')
        self.assertEqual('12', cells)
        # 2 * (300 + (12 * 3 * 2 + 1) * (40 + 120)) = 2 * (300 + 73 * 160)
        self.assertEqual(
            str(2 * (300 + (12 * 3 * 2 + 1) * (40 + 120))),
            self._call('ns_ttl_default', cells, 3, 40))

    def test_the_budget_grows_with_the_matrix(self):
        """A bigger matrix must get more time, or the run it describes
        is the one that loses its namespace.
        """
        small = int(self._call('ns_ttl_default', 1, 1, 40))
        large = int(self._call('ns_ttl_default', 12, 3, 40))
        self.assertGreater(large, small)

    def test_the_budget_grows_with_the_per_run_duration(self):
        shorter = int(self._call('ns_ttl_default', 12, 3, 40))
        longer = int(self._call('ns_ttl_default', 12, 3, 400))
        self.assertGreater(longer, shorter)

    def test_the_gso_control_run_is_counted(self):
        """The "+ 1" arm. A matrix of one cell and one repeat still runs
        two measured arms plus the deliberately-wrong GSO control, so
        dropping it shortens every budget by one run's worth.
        """
        self.assertEqual(
            str(2 * (300 + (1 * 1 * 2 + 1) * (40 + 120))),
            self._call('ns_ttl_default', 1, 1, 40))


class LibraryHygieneTestCase(testtools.TestCase):
    """Sourcing the library must not run a bench.

    The whole point of extracting these functions was to make them
    reachable from a test. A side effect at source time would make the
    test harness a bench run, which is how the extraction could be
    undone without anything failing.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.lib = os.path.join(_ROOT, 'tools', 'quic-bench', 'lib.sh')
        self.bench = os.path.join(_ROOT, 'tools', 'quic-bench', 'run-bench.sh')
        for path in (self.lib, self.bench):
            if not os.path.exists(path):
                self.skipTest('%s is missing; not a checkout' % path)

    def test_sourcing_the_library_is_silent_and_quick(self):
        result = subprocess.run(
            ['bash', '-c', '. %s' % self.lib],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('', result.stdout)
        self.assertEqual('', result.stderr)

    def test_the_bench_uses_the_library_rather_than_its_own_copies(self):
        """Or the tests above would hold a copy nothing runs."""
        with open(self.bench) as f:
            text = f.read()
        self.assertIn('lib.sh', text)
        for definition in ('normalise_loss()', 'require_private_dir()',
                           'make_private_dir()', 'count_words()'):
            self.assertNotIn(definition, text, definition)

    def test_the_bench_is_still_not_sourceable(self):
        """And must not become so.

        Its outer half re-executes itself under `unshare -rn` and its
        matrix runs at file scope, so sourcing it runs the bench. That
        is why lib.sh exists; a future author who makes run-bench.sh
        sourceable instead should have to delete this test deliberately.
        """
        with open(self.bench) as f:
            text = f.read()
        self.assertIn('exec unshare', text)
