import os
import shutil
import subprocess
import tempfile

import testtools

# The closing half's single-lane tests reuse the filer's gh stub and its
# argument recorder, which live with the filing half. Imported rather
# than copied: the two scripts have to search for the same issue title,
# and a second copy of the harness is a second thing that can disagree
# about what "the arguments gh was handed" means.
from kerbside.tests.unit.tools.test_nightly_watchdog import _CLOSE_LOOP
from kerbside.tests.unit.tools.test_nightly_watchdog import _FILER
from kerbside.tests.unit.tools.test_nightly_watchdog import _ROOT
from kerbside.tests.unit.tools.test_nightly_watchdog import FilerTestCase


_CLOSER = 'tools/close-nightly-failure-issue.sh'


class CloserTestCase(FilerTestCase):
    """Closing one lane's issue when the lane is green again.

    The filing half has always existed; this is the half that was
    missing. #713 sat open for a month saying that coverage of develop
    had stopped while the OpenStack lane ran green every night, and
    because docs/development.md makes an open issue with that title a
    release blocker, the stale claim was holding a tag.
    """

    def setUp(self):
        super().setUp()
        self.script = os.path.join(_ROOT, _CLOSER)
        if not os.path.exists(self.script):
            self.skipTest('no %s; not a checkout' % _CLOSER)

    def _install_gh(self, existing=''):
        """The filer's stub, but recording `issue list` as well.

        What this script does when there is nothing to close is call
        `issue list` and stop, so a stub that answered the lookup
        without recording it would leave the no-op path with no
        evidence of anything -- and the lookup's search string is the
        title, which is the one thing that has to match the filer's.
        """
        with open(os.path.join(self.bin, 'gh'), 'w') as f:
            f.write(
                '#!/bin/sh\n'
                'for arg in "$@"; do printf \'%%s\\n\' "${arg}"; done '
                '>> %s\n'
                'if [ "$2" = list ]; then printf \'%s\'; exit 0; fi\n'
                'exit 0\n' % (self.calls, existing))
        os.chmod(os.path.join(self.bin, 'gh'), 0o755)

    def test_it_closes_the_open_issue(self):
        self._install_gh(existing='713')
        result, recorded = self._run('OpenStack', 'https://example.invalid/w')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('close', self._arguments())
        self.assertIn('713', self._arguments())

    def test_it_closes_the_title_the_filer_opens(self):
        """A title that drifts closes nothing, which looks exactly like
        a lane that is still red.

        Both scripts build the title themselves, so this runs each and
        compares the string each one actually searched for, rather than
        pinning a literal that both could be wrong about.
        """
        self._install_gh()
        closer_result, _ = self._run('oVirt', 'https://example.invalid/w')
        self.assertEqual(0, closer_result.returncode, closer_result.stderr)
        closer_searched = [line for line in self._arguments()
                           if line.startswith('in:title')]

        os.unlink(self.calls)
        self.script = os.path.join(_ROOT, _FILER)
        filer_result, _ = self._run('oVirt', 'https://example.invalid/lane')
        self.assertEqual(0, filer_result.returncode, filer_result.stderr)
        filer_searched = [line for line in self._arguments()
                          if line.startswith('in:title')]

        self.assertEqual(['in:title "Nightly oVirt lane failing"'],
                         closer_searched)
        self.assertEqual(filer_searched, closer_searched)

    def test_the_lookup_is_not_a_pipeline(self):
        """Under pipefail, `| head -1` can SIGPIPE gh when several
        issues match and abort the close, leaving the issue open.
        """
        with open(os.path.join(_ROOT, _CLOSER)) as f:
            text = f.read()
        self.assertNotIn('| head', text)

    def test_no_open_issue_is_not_an_error(self):
        """The normal case on almost every run: every lane green and no
        issue to close. Failing here would make a healthy fleet red.
        """
        self._install_gh()
        result, recorded = self._run('oVirt', 'https://example.invalid/w')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('nothing to close', result.stdout)
        self.assertNotIn('close', self._arguments())

    def test_the_comment_names_the_run_that_closed_it(self):
        """The issue trail is the record of why it was closed."""
        self._install_gh(existing='713')
        result, recorded = self._run(
            'OpenStack', 'https://example.invalid/watchdog')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('https://example.invalid/watchdog', recorded)
        self.assertIn('green again', recorded)

    def test_an_implausible_lane_name_is_refused(self):
        """The same rule as the filer's, for the same reason: the name
        goes into a --search expression and a --jq filter, and a lookup
        that matches nothing is indistinguishable here from a lane with
        no open issue.
        """
        self._install_gh(existing='713')
        result, _ = self._run('oVirt"; rm -rf /', 'https://example.invalid/w')
        self.assertEqual(1, result.returncode)
        self.assertIn('implausible lane name', result.stderr)

    def test_a_missing_run_url_is_refused(self):
        self._install_gh(existing='713')
        result, _ = self._run('oVirt')
        self.assertEqual(1, result.returncode)
        self.assertIn('usage', result.stderr)


class CloseLoopTestCase(testtools.TestCase):
    """The loop that turns one verdict into one close per lane.

    The mirror of StaleLoopTestCase, and a script for the same reason:
    a loop in YAML cannot be tested.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.script = os.path.join(_ROOT, _CLOSE_LOOP)
        if not os.path.exists(self.script):
            self.skipTest('no %s; not a checkout' % _CLOSE_LOOP)
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, ignore_errors=True)
        self.calls = os.path.join(self.bin, 'calls')

    def _install_closer(self, failing_lanes=()):
        """A stand-in closer beside a copy of the real loop.

        The loop resolves the closer relative to its own directory, as
        the stale loop does, so shadowing through PATH would not reach
        it.
        """
        tools = os.path.join(self.bin, 'tools')
        os.makedirs(tools, exist_ok=True)
        shutil.copy(self.script, os.path.join(tools, 'run.sh'))
        target = os.path.join(tools, 'close-nightly-failure-issue.sh')
        with open(target, 'w') as f:
            f.write(
                '#!/bin/sh\n'
                'for arg in "$@"; do printf \'%%s\\n\' "${arg}"; done >> %s\n'
                'printf \'END\\n\' >> %s\n'
                'for lane in %s; do\n'
                '    for arg in "$@"; do\n'
                '        [ "${arg}" = "${lane}" ] && exit 7\n'
                '    done\n'
                'done\n'
                'exit 0\n'
                % (self.calls, self.calls, ' '.join(failing_lanes) or "''"))
        os.chmod(target, 0o755)
        return os.path.join(tools, 'run.sh')

    def _run(self, failing_lanes=(), **environment):
        runner = self._install_closer(failing_lanes)
        env = dict(os.environ)
        env.pop('RECOVERED_LANES', None)
        env.pop('RUN_URL', None)
        env.update(environment)
        result = subprocess.run(
            [runner], env=env, capture_output=True, text=True, timeout=60)
        recorded = []
        if os.path.exists(self.calls):
            with open(self.calls) as f:
                recorded = f.read().split('END\n')[:-1]
        return result, [call.splitlines() for call in recorded]

    def test_one_invocation_per_lane(self):
        result, calls = self._run(
            RECOVERED_LANES='oVirt OpenStack',
            RUN_URL='https://example.invalid/w')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([['oVirt', 'https://example.invalid/w'],
                          ['OpenStack', 'https://example.invalid/w']], calls)

    def test_an_empty_lane_list_is_an_error_and_not_a_no_op(self):
        """The workflow runs this only when the check named a recovered
        lane, so nothing to do here means the verdict and the lane list
        have disagreed.
        """
        result, calls = self._run(
            RECOVERED_LANES='', RUN_URL='https://example.invalid/w')
        self.assertEqual(1, result.returncode)
        self.assertIn('RECOVERED_LANES is empty', result.stderr)
        self.assertEqual([], calls)

    def test_a_missing_run_url_is_refused(self):
        result, calls = self._run(RECOVERED_LANES='oVirt')
        self.assertEqual(1, result.returncode)
        self.assertIn('RUN_URL', result.stderr)
        self.assertEqual([], calls)

    def test_one_lane_failing_does_not_stop_the_others(self):
        """A transient gh failure on one lane must not leave the rest of
        the fleet's issues open, and must not pass silently either.
        """
        result, calls = self._run(
            failing_lanes=('oVirt',),
            RECOVERED_LANES='oVirt OpenStack',
            RUN_URL='https://example.invalid/w')
        self.assertEqual(1, result.returncode)
        self.assertEqual(2, len(calls), calls)
        self.assertIn('failed to close tracking issues for: oVirt',
                      result.stderr)
