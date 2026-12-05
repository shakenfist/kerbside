import importlib.util
import json
import os
import subprocess
import tempfile

import testtools
import yaml

# The workflows and tools/ are repository data, not package data, so no
# wheel carries them.
from kerbside.tests.unit.test_docs_links import _repo_root


_ROOT = _repo_root()

_FILER = 'tools/file-nightly-failure-issue.sh'

# yaml.safe_load resolves the YAML 1.1 plain scalar `on` to True, so a
# workflow's triggers live under the boolean key and not under 'on'.
_ON = True

_NOW = '2026-12-05T07:00:00Z'


def _hours_before(hours):
    """An ISO 8601 timestamp that many hours before _NOW."""
    import datetime
    now = datetime.datetime.fromisoformat(_NOW)
    then = now - datetime.timedelta(hours=hours)
    return then.strftime('%Y-%m-%dT%H:%M:%SZ')


def _load_script():
    path = os.path.join(_ROOT, 'tools', 'check-nightly-staleness.py')
    if not os.path.exists(path):
        raise testtools.TestCase.skipException('not a repository checkout')
    spec = importlib.util.spec_from_file_location(
        'check_nightly_staleness', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(datum, extra=()):
    """Run the real script against a fixture, returning the completed process."""
    path = os.path.join(_ROOT, 'tools', 'check-nightly-staleness.py')
    handle, name = tempfile.mkstemp(suffix='.json')
    with os.fdopen(handle, 'w') as f:
        json.dump(datum, f)
    try:
        return subprocess.run(
            [path, '--input-file', name, '--now', _NOW] + list(extra),
            capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(name)


class StalenessVerdictTestCase(testtools.TestCase):
    """A lane that stopped running is reported as loudly as one that broke.

    Since #792 retired the crons, the four heavy lanes are dispatched
    from a target list in another repository. A lane dropped from that
    list covers develop not at all, and the absence has no symptom: no
    red run, no tracking issue, nothing in the Actions tab, and a
    release gate that reads as green on its first half. Issue #793.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.module = _load_script()

    def _all_lanes(self, **overrides):
        """A fixture where every lane ran an hour ago unless told otherwise."""
        datum = {}
        for entry in self.module.LANES:
            datum[entry['workflow']] = overrides.get(
                entry['workflow'],
                [{'event': entry['events'][0], 'status': 'completed',
                  'conclusion': 'success', 'createdAt': _hours_before(1),
                  'url': 'https://example.invalid/1'}])
        return datum

    def test_every_lane_fresh_exits_clear(self):
        result = _run(self._all_lanes())
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn('STALE_LANES=\n', result.stdout + '\n')

    def test_an_old_run_is_stale(self):
        result = _run(self._all_lanes(**{
            'proxmox-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'success', 'createdAt': _hours_before(72),
                 'url': 'https://example.invalid/old'}]}))
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn('STALE_LANES=proxmox', result.stdout)

    def test_no_run_at_all_is_stale(self):
        """The shape of a lane dropped from the dispatcher's target list."""
        result = _run(self._all_lanes(**{'sf-e2e-functional.yml': []}))
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn('STALE_LANES=sf-e2e', result.stdout)
        self.assertIn('has run at all', result.stdout)

    def test_a_queued_run_is_not_evidence_that_the_lane_ran(self):
        """A dispatch that never gets a runner is the second shape of #793.

        GitHub holds a bound job pending for about a day and then
        cancels it, and a cancelled lane makes failure() false, so it
        files nothing either. Counting it would let a lane starved of
        runners look fresh for as long as the starvation lasted.
        """
        result = _run(self._all_lanes(**{
            'direct-qemu-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'queued',
                 'conclusion': None, 'createdAt': _hours_before(1),
                 'url': 'https://example.invalid/queued'}]}))
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn('STALE_LANES=direct-qemu', result.stdout)

    def test_a_running_lane_is_fresh(self):
        """The negative control for the test above: in_progress does count."""
        result = _run(self._all_lanes(**{
            'direct-qemu-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'in_progress',
                 'conclusion': None, 'createdAt': _hours_before(1),
                 'url': 'https://example.invalid/running'}]}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_a_failing_lane_is_still_a_lane_that_ran(self):
        """Staleness and failure are different questions.

        A lane that runs and fails files its own issue. Reporting it
        stale as well would put two issues on one lane, and the release
        gate greps titles.
        """
        result = _run(self._all_lanes(**{
            'proxmox-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'failure', 'createdAt': _hours_before(1),
                 'url': 'https://example.invalid/red'}]}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_a_push_run_does_not_mask_a_dead_nightly(self):
        """The event filter, which is why --branch develop is not enough.

        A workflow that also runs on push to develop has recent runs of
        develop that are not nightlies at all -- a different mode of the
        same lane. Accepting them would make the watchdog permanently
        blind for exactly those lanes.
        """
        result = _run(self._all_lanes(**{
            'functional-tests.yml': [
                {'event': 'push', 'status': 'completed',
                 'conclusion': 'success', 'createdAt': _hours_before(1),
                 'url': 'https://example.invalid/push'}]}))
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn('oVirt', result.stdout)
        self.assertIn('OpenStack', result.stdout)

    def test_one_workflow_can_carry_two_lanes(self):
        """functional-tests.yml runs both cloud matrices from one dispatch.

        If that dispatch stops, both lanes stop, so both issues are
        filed -- the titles are per lane, and the release gate checks
        each one.
        """
        result = _run(self._all_lanes(**{'functional-tests.yml': []}))
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        lanes = [line for line in result.stdout.splitlines()
                 if line.startswith('STALE_LANES=')][0]
        self.assertEqual('STALE_LANES=oVirt OpenStack', lanes)

    def test_a_broken_check_exits_two_and_not_one(self):
        """Exit 1 files issues; a broken watchdog must not.

        Collapsing the two would turn a gh or schema surprise into a
        stream of "the lane has stopped" issues about lanes that are
        running fine, which is worse than the silence it replaced.
        """
        result = _run(self._all_lanes(), extra=['--max-age-hours', '0'])
        self.assertEqual(2, result.returncode, result.stdout + result.stderr)

    def test_an_unparseable_timestamp_is_a_broken_check(self):
        result = _run(self._all_lanes(**{
            'sf-e2e-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'success', 'createdAt': 'the other day',
                 'url': 'https://example.invalid/bad'}]}))
        self.assertEqual(2, result.returncode, result.stdout + result.stderr)

    def test_the_newest_run_is_taken_and_not_the_first(self):
        """gh returns runs newest first, and that is not relied on.

        A watchdog that trusted an undocumented ordering would report
        whatever the API handed it, which is the kind of bug that only
        shows up as a false alarm months later.
        """
        result = _run(self._all_lanes(**{
            'proxmox-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'success', 'createdAt': _hours_before(72),
                 'url': 'https://example.invalid/old'},
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'success', 'createdAt': _hours_before(2),
                 'url': 'https://example.invalid/new'}]}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)


class WatchdogWiringTestCase(testtools.TestCase):
    """The watchdog's lane table against the lanes that really exist.

    Every failure here presents as an absence: a lane the table forgot
    is a lane whose silence nothing notices, which is the whole problem
    the watchdog was built for.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.workflows_dir = os.path.join(_ROOT, '.github', 'workflows')
        if not os.path.isdir(self.workflows_dir):
            self.skipTest('not a repository checkout')
        self.module = _load_script()
        self.documents = {}
        self.texts = {}
        for name in sorted(os.listdir(self.workflows_dir)):
            if not name.endswith('.yml'):
                continue
            with open(os.path.join(self.workflows_dir, name)) as f:
                text = f.read()
            document = yaml.safe_load(text)
            if isinstance(document, dict):
                self.documents[name] = document
                self.texts[name] = text

    def _filing_lanes(self, text):
        """The lane names a workflow passes to the filing script itself."""
        lanes = set()
        for line in text.splitlines():
            if _FILER not in line or line.lstrip().startswith('#'):
                continue
            after = line.split(_FILER, 1)[1].split()
            after = [word for word in after if not word.startswith('--')]
            if after:
                lanes.add(after[0])
        return lanes

    def test_every_watched_workflow_exists(self):
        for entry in self.module.LANES:
            self.assertIn(entry['workflow'], self.documents)

    def test_every_lane_that_files_its_own_failures_is_watched(self):
        """A new nightly lane must be added to the table, or CI says so.

        This is the invariant that keeps the watchdog from quietly
        covering four of five lanes. `nightly_failure_issue` is the
        marker: a workflow with that job reports its own failures, so
        its silence is the gap this watches.
        """
        watched = {entry['workflow'] for entry in self.module.LANES}
        for name, document in self.documents.items():
            if 'nightly_failure_issue' not in document.get('jobs', {}):
                continue
            self.assertIn(
                name, watched,
                '%s files nightly failure issues but '
                'check-nightly-staleness.py does not watch it' % name)

    def test_the_table_uses_the_lanes_own_issue_titles(self):
        """Or staleness and failure would open two issues per lane.

        The title is derived from the lane name alone, and
        docs/development.md's release gate greps for those exact
        titles. A watchdog inventing its own name would file an issue
        the gate never reads.
        """
        for entry in self.module.LANES:
            filing = self._filing_lanes(self.texts[entry['workflow']])
            for lane in entry['lanes']:
                self.assertIn(
                    lane, filing,
                    '%s files issues for %s, not %r'
                    % (entry['workflow'], sorted(filing), lane))

    def test_the_watchdog_is_the_only_stale_caller(self):
        """--stale bypasses the lanes' pinned failure() guard.

        test_nightly_failure_guards.py excludes --stale callers from the
        lanes it holds that guard over, so a lane sneaking its own
        failures in through this flag would escape every check there.
        """
        callers = set()
        for name, text in self.texts.items():
            for line in text.splitlines():
                if (_FILER in line and '--stale' in line
                        and not line.lstrip().startswith('#')):
                    callers.add(name)
        self.assertEqual({'nightly-watchdog.yml'}, callers)

    def test_the_watchdog_gates_nothing(self):
        """Its own silence is survivable only while that stays true.

        A cron watching for a dispatcher's silence has the same blind
        spot it exists to cover. That is acceptable because losing it
        loses the watchdog rather than hiding a broken lane behind a
        green check -- which stops being true the moment it is a
        required check.
        """
        required = os.path.join(_ROOT, 'tools', 'check-required-checks.sh')
        if not os.path.exists(required):
            self.skipTest('no check-required-checks.sh')
        with open(required) as f:
            self.assertNotIn('nightly-watchdog', f.read())


class StaleFilingTestCase(testtools.TestCase):
    """What --stale actually writes, driven through the real script.

    An earlier version of this asserted that the string `--stale`
    appeared in the script, which a mutation check killed in the worst
    way: removing the flag's handling left the word in the comments, so
    the test passed over a filer that ignored the flag entirely and
    filed "a oVirt run against develop failed" for a lane that had not
    run. These drive the script with a gh that records its arguments.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.script = os.path.join(_ROOT, _FILER)
        if not os.path.exists(self.script):
            self.skipTest('no %s; not a checkout' % _FILER)
        self.bin = tempfile.mkdtemp()
        self.calls = os.path.join(self.bin, 'calls')

    def _install_gh(self, existing=''):
        """A gh that answers `issue list` and records everything else."""
        with open(os.path.join(self.bin, 'gh'), 'w') as f:
            f.write(
                '#!/bin/sh\n'
                'if [ "$2" = list ]; then printf \'%s\'; exit 0; fi\n'
                'for arg in "$@"; do printf \'%%s\\n\' "${arg}"; done '
                '>> %s\n'
                'exit 0\n' % (existing, self.calls))
        os.chmod(os.path.join(self.bin, 'gh'), 0o755)

    def _run(self, *args):
        environment = dict(os.environ)
        environment['PATH'] = '%s:%s' % (self.bin, environment['PATH'])
        result = subprocess.run(
            [self.script] + list(args), env=environment,
            capture_output=True, text=True, timeout=60)
        recorded = ''
        if os.path.exists(self.calls):
            with open(self.calls) as f:
                recorded = f.read()
        return result, recorded

    def _arguments(self):
        """The arguments gh was handed, one per entry.

        Whole arguments and not a substring search, because the title
        has to be exact: the lookup that converges two reports onto one
        issue searches for it, and the release gate greps for it. A
        containment check passed a mutant that appended to the title.
        """
        with open(self.calls) as f:
            return f.read().splitlines()

    def test_stale_files_the_same_title_as_a_failure(self):
        """The whole reason this is a flag and not a second script.

        docs/development.md's release gate greps for this exact title,
        and a lane that has stopped and a lane that is failing are one
        problem with that lane.
        """
        self._install_gh()
        result, recorded = self._run(
            '--stale', 'oVirt', 'https://example.invalid/watchdog')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('Nightly oVirt lane failing', self._arguments())

    def test_stale_says_the_lane_did_not_run(self):
        """Not that it failed, which is a different and wrong claim."""
        self._install_gh()
        result, recorded = self._run(
            '--stale', 'oVirt', 'https://example.invalid/watchdog')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('has not happened recently', recorded)
        self.assertNotIn('run against develop failed', recorded)

    def test_a_failure_still_says_it_failed(self):
        """The negative control: the default mode is untouched."""
        self._install_gh()
        result, recorded = self._run(
            'oVirt', 'https://example.invalid/lane')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('run against develop failed', recorded)
        self.assertNotIn('has not happened recently', recorded)

    def test_stale_comments_on_an_existing_issue(self):
        """A lane stale for a week is one issue with a comment trail."""
        self._install_gh(existing='4242')
        result, recorded = self._run(
            '--stale', 'oVirt', 'https://example.invalid/watchdog')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('4242', recorded)
        self.assertIn('Still not running: https://example.invalid/watchdog',
                      recorded)

    def test_a_failure_comment_still_says_failing(self):
        self._install_gh(existing='4242')
        result, recorded = self._run('oVirt', 'https://example.invalid/lane')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('Still failing: https://example.invalid/lane', recorded)

    def test_the_lane_name_is_not_eaten_by_the_flag(self):
        """--stale shifts the positionals, and getting that wrong would
        file an issue titled after the URL.
        """
        self._install_gh()
        result, recorded = self._run(
            '--stale', 'sf-e2e', 'https://example.invalid/watchdog')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('Nightly sf-e2e lane failing', self._arguments())
