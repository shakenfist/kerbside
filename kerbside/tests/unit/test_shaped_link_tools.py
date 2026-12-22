import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from unittest import mock

import testtools


# tools/shaped-link/ is a measurement rig, not shipped code, and its three
# parts talk to each other through a repeat's directory: keydraw-latency.py
# exits with a code, run-matrix.sh turns that into a marker file, and
# summarise.py reads the markers. Nothing else checks that the three agree
# on what the codes and the names are, and a disagreement is silent -- it
# shows up as a repeat counted in the wrong column. Loaded by path because
# the scripts live outside the importable package and their directory name
# contains a hyphen, as test_quic_bench_summarise.py does.
_TOOLS = Path(__file__).resolve().parents[3] / 'tools' / 'shaped-link'


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, _TOOLS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


keydraw = _load('shaped_link_keydraw', 'keydraw-latency.py')
summarise = _load('shaped_link_summarise', 'summarise.py')
RUN_MATRIX = (_TOOLS / 'run-matrix.sh').read_text()


def _shell_int(name):
    """The value run-matrix.sh assigns to `name`."""
    m = re.search(r'^%s=(\d+)$' % re.escape(name), RUN_MATRIX, re.MULTILINE)
    if m is None:
        raise AssertionError(f'run-matrix.sh no longer sets {name}')
    return int(m.group(1))


def _repeat(root, name, files):
    d = os.path.join(root, name)
    os.makedirs(d)
    for filename, content in files.items():
        with open(os.path.join(d, filename), 'w') as f:
            f.write(content)
    return d


def _good_repeat(root, name='good'):
    """A repeat with the files case_stats needs to pool it."""
    return _repeat(root, name, {
        'keydraw.csv': '0.010000\n0.012000\n',
        'keydraw.json': json.dumps({'timeouts': 0, 'elapsed_s': 20.0}),
        't0': '100.0',
        't1': '120.0',
        'ss.txt': '',
    })


class ExitCodeContractTestCase(testtools.TestCase):
    def test_the_two_scripts_agree_on_the_probe_exit_codes(self):
        self.assertEqual(keydraw.EXIT_RIG_FAULT, _shell_int('KEYDRAW_RIG_FAULT'))
        self.assertEqual(keydraw.EXIT_PROBE_UNANSWERED,
                         _shell_int('KEYDRAW_PROBE_UNANSWERED'))

    def test_the_two_probe_failures_exit_differently(self):
        # The whole point: a rig without the rect patch invalidates every
        # repeat in the run, while an unanswered probe is usually the link
        # being slow. Sharing an exit code puts them in the same bucket.
        self.assertNotEqual(keydraw.EXIT_RIG_FAULT, keydraw.EXIT_PROBE_UNANSWERED)
        self.assertNotIn(1, (keydraw.EXIT_RIG_FAULT, keydraw.EXIT_PROBE_UNANSWERED))

    def test_every_marker_run_matrix_writes_is_one_summarise_reads(self):
        # A marker nobody reads is a failure nobody sees, which is the whole
        # complaint in #828: run-matrix.sh recorded the unanswered probe in
        # its log alone, so the results directory could not tell it from a
        # rig fault.
        written = set(re.findall(r'>\s*"\$\{out\}/([a-z][a-z-]+)"', RUN_MATRIX))
        self.assertIn('probe-unanswered', written)
        self.assertIn('setup-failed', written)
        source = (_TOOLS / 'summarise.py').read_text()
        for marker in sorted(written):
            self.assertIn(marker, source,
                          f'run-matrix.sh writes a {marker} marker that '
                          f'summarise.py never reads')
        looked_for = set(re.findall(
            r"os\.path\.exists\(os\.path\.join\(d, '([a-z][a-z-]+)'\)\)", source))
        self.assertIn('probe-unanswered', looked_for)
        for marker in sorted(looked_for - written):
            self.fail(f'summarise.py looks for a {marker} marker that '
                      f'run-matrix.sh never writes')


class RepeatBucketTestCase(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.root = tempfile.mkdtemp(prefix='shaped-link-')
        self.addCleanup(shutil.rmtree, self.root)

    def test_an_unanswered_probe_is_not_a_failure(self):
        d = _repeat(self.root, 'probe', {
            'probe-unanswered': 'the probe key press drew nothing\n'})
        stats = summarise.case_stats([d])
        self.assertEqual(1, stats['unanswered'])
        self.assertEqual(0, stats['failed'])
        self.assertEqual(0, stats['good'])

    def test_a_dead_qemu_beats_the_probe_it_took_with_it(self):
        d = _repeat(self.root, 'died', {
            'qemu-died': 'qemu exited during warmup\n',
            'probe-unanswered': 'the probe key press drew nothing\n'})
        stats = summarise.case_stats([d])
        self.assertEqual(1, stats['died'])
        self.assertEqual(0, stats['unanswered'])

    def test_a_setup_failure_is_still_a_failure(self):
        d = _repeat(self.root, 'setup', {'setup-failed': 'no rect patch\n'})
        stats = summarise.case_stats([d])
        self.assertEqual(1, stats['failed'])
        self.assertEqual(0, stats['unanswered'])

    def test_an_unreadable_repeat_is_still_a_failure(self):
        d = _repeat(self.root, 'empty', {})
        stats = summarise.case_stats([d])
        self.assertEqual(1, stats['failed'])
        self.assertEqual(0, stats['unanswered'])

    def test_a_good_repeat_is_pooled(self):
        stats = summarise.case_stats([_good_repeat(self.root)])
        self.assertEqual(1, stats['good'])
        self.assertEqual(0, stats['unanswered'])
        self.assertEqual(2, stats['n'])

    def test_the_table_reports_the_probe_count_in_its_own_column(self):
        # A column nobody prints is a count nobody reads.
        case = os.path.join(self.root, '80ms-5mbit', 'busy')
        os.makedirs(case)
        _repeat(case, 'relay-r1', {'probe-unanswered': 'drew nothing\n'})
        _good_repeat(case, 'relay-r2')
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with mock.patch.object(summarise.sys, 'argv', ['summarise.py', self.root]):
                summarise.main()
        self.assertIn('Repeats good (died, failed, probe)', out.getvalue())
        self.assertIn('| 1 (0, 0, 1) |', out.getvalue())
        self.assertIn('probe key press went unanswered', err.getvalue())
