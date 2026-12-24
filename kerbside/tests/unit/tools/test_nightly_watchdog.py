import datetime
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile

import testtools
import yaml
from unittest import mock

# The workflows and tools/ are repository data, not package data, so no
# wheel carries them.
from kerbside.tests.unit.checkout import repo_root
from kerbside.tests.unit.tools.gh_stub import answer_lookup
# The filer modes that mean "not a lane reporting its own red run".
# Imported rather than restated: that list is what decides which
# workflows the sibling test holds the failure() guard over, and two
# copies of it would drift.
from kerbside.tests.unit.tools.test_nightly_failure_guards import _NON_LANE_MODES


_ROOT = repo_root()

_FILER = 'tools/nightly/file-nightly-failure-issue.sh'

_STALE_FILER = 'tools/nightly/file-stale-nightly-issues.sh'
_CLOSE_LOOP = 'tools/nightly/close-nightly-failure-issues.sh'

_RUN_SCRIPT = 'tools/nightly/run-nightly-staleness-check.sh'

_GUARDS = 'kerbside/tests/unit/tools/test_nightly_failure_guards.py'

# yaml.safe_load resolves the YAML 1.1 plain scalar `on` to True, so a
# workflow's triggers live under the boolean key and not under 'on'.
_ON = True

_NOW = '2026-12-05T07:00:00Z'


def _hours_before(hours):
    """An ISO 8601 timestamp that many hours before _NOW."""
    now = datetime.datetime.fromisoformat(_NOW)
    then = now - datetime.timedelta(hours=hours)
    return then.strftime('%Y-%m-%dT%H:%M:%SZ')


def _load_script():
    path = os.path.join(_ROOT, 'tools', 'nightly', 'check-nightly-staleness.py')
    if not os.path.exists(path):
        raise testtools.TestCase.skipException('not a repository checkout')
    spec = importlib.util.spec_from_file_location(
        'check_nightly_staleness', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(datum, extra=()):
    """Run the real script against a fixture, returning the completed process."""
    path = os.path.join(_ROOT, 'tools', 'nightly', 'check-nightly-staleness.py')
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
                  'url': 'https://example.invalid/1',
                  'jobs': [[job, 'success'] for job in entry['jobs'].values()]}])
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

    def test_a_run_that_never_ran_is_not_evidence_whatever_its_status(self):
        """The second day of the same scenario, which status alone misses.

        A queued run is only the first day of "dispatched but never
        served". GitHub holds it pending for about a day and then
        cancels it, and a cancelled run is `status: completed` -- so a
        check reading the status alone counts it as a run from that
        moment on, for the whole window and again after every
        subsequent nightly. The lane is then permanently fresh and
        permanently uncovered, which is the failure this watchdog was
        written for rather than an edge of it.

        The conclusions are stated here as well as in the module, and
        the duplication is the point: a loop over UNRUN_CONCLUSIONS
        alone narrows with it, so cutting the tuple to ('cancelled',)
        passed while leaving a lane that was skipped or never started
        counting as a nightly. The subset assertion is what fails on
        that, and the union below still drives a conclusion added to
        the module without a fixture here.
        """
        required = ('cancelled', 'skipped', 'startup_failure',
                    'action_required', 'stale')
        self.assertEqual(
            set(), set(required) - set(self.module.UNRUN_CONCLUSIONS))
        for conclusion in sorted(
                set(required) | set(self.module.UNRUN_CONCLUSIONS)):
            result = _run(self._all_lanes(**{
                'direct-qemu-functional.yml': [
                    {'event': 'workflow_dispatch', 'status': 'completed',
                     'conclusion': conclusion, 'createdAt': _hours_before(1),
                     'url': 'https://example.invalid/%s' % conclusion}]}))
            self.assertEqual(
                1, result.returncode,
                '%s: %s' % (conclusion, result.stdout + result.stderr))
            self.assertIn('STALE_LANES=direct-qemu', result.stdout, conclusion)

    def test_a_run_that_timed_out_is_a_lane_that_ran(self):
        """The negative control for the case above.

        A lane that ran and timed out is a red run: it files its own
        issue, so reporting it stale as well would put two issues on
        one lane. The distinction being drawn is "did the lane's jobs
        run", not "did they pass".
        """
        result = _run(self._all_lanes(**{
            'proxmox-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'timed_out', 'createdAt': _hours_before(1),
                 'url': 'https://example.invalid/slow'}]}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_an_unrecognised_conclusion_counts_as_a_run(self):
        """Which direction the blocklist errs in, asserted rather than said.

        UNRUN_CONCLUSIONS is a blocklist, so a conclusion GitHub adds
        later counts as a run: that can only delay a staleness report
        by a window. An allowlist would invent one instead, and a false
        `Nightly <lane> lane failing` issue is a release blocker in
        docs/development.md. Inverting the test is how that choice is
        recorded as a choice.
        """
        self.assertNotIn('neutral', self.module.UNRUN_CONCLUSIONS)
        result = _run(self._all_lanes(**{
            'sf-e2e-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'a conclusion from 2032',
                 'createdAt': _hours_before(1),
                 'url': 'https://example.invalid/future'}]}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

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

    def test_a_cron_lane_is_stale_on_its_own_line(self):
        """STALE_CRON_LANES is what chooses the issue's triage advice.

        demo-compose's schedule lives in this repository, so its stale
        issue must not send the reader to the conductor's target list,
        which does not carry the lane. The subset line is how the filer
        is told which it is.
        """
        result = _run(self._all_lanes(**{'demo-compose.yml': []}))
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        self.assertIn('STALE_LANES=demo-compose', lines)
        self.assertIn('STALE_CRON_LANES=demo-compose', lines)

    def test_the_cron_subset_never_names_a_fresh_lane(self):
        """A subset of the verdict, not a second one.

        Two lines that could disagree about whether a lane is stale
        would let the filer open an issue the report does not claim.
        """
        result = _run(self._all_lanes(**{'proxmox-functional.yml': []}))
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        lines = result.stdout.splitlines()
        self.assertIn('STALE_LANES=proxmox', lines)
        self.assertIn('STALE_CRON_LANES=', lines)

    def test_a_table_entry_with_an_unknown_dispatch_is_a_broken_check(self):
        """Not a verdict about a lane.

        The dispatch names the triage advice the filer will write, so a
        value the filer does not accept is a table that cannot be acted
        on. Driven against build_report directly, because the broken
        value is in the table and not in any input a run could carry.
        """
        entry = {'workflow': 'demo-compose.yml',
                 'events': ['schedule'],
                 'lanes': ['demo-compose'],
                 'dispatch': 'telepathy'}
        self.assertRaises(
            RuntimeError, self.module.build_report, [entry], {},
            self.module.parse_timestamp(_NOW), 48)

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

    def test_a_fresh_green_lane_is_recovered(self):
        """The closing half of the mechanism, missing until #713.

        Every tracking issue asks its reader to close it when the lane
        is green again, and nothing did, so docs/development.md's
        release gate went on being held by lanes that had recovered.
        """
        result = _run(self._all_lanes())
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn(
            'RECOVERED_LANES=oVirt OpenStack proxmox direct-qemu sf-e2e '
            'demo-compose', result.stdout)

    def test_a_green_run_whose_lane_job_was_skipped_recovers_nothing(self):
        """A single-target dispatch concludes success with the other lane skipped."""
        result = _run(self._all_lanes(**{
            'functional-tests.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'success', 'createdAt': _hours_before(1),
                 'url': 'https://example.invalid/one-target',
                 'jobs': [['oVirt 4.5 on Rocky 8', 'success'],
                          ['OpenStack via Kolla-Ansible master on Debian 13',
                           'skipped']]}]}))
        recovered = [line for line in result.stdout.splitlines()
                     if line.startswith('RECOVERED_LANES=')][0]
        self.assertIn('oVirt', recovered)
        self.assertNotIn('OpenStack', recovered)

    def test_a_fresh_failing_lane_is_not_recovered(self):
        """A lane that ran and broke is the thing the issue is about."""
        result = _run(self._all_lanes(**{
            'proxmox-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'failure', 'createdAt': _hours_before(1),
                 'url': 'https://example.invalid/red'}]}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        recovered = [line for line in result.stdout.splitlines()
                     if line.startswith('RECOVERED_LANES=')][0]
        self.assertNotIn('proxmox', recovered)
        self.assertIn('oVirt', recovered)

    def test_a_stale_lane_is_never_recovered(self):
        """The two lists must not be able to name one lane.

        A green run from outside the window says the lane used to work,
        not that it is covering develop now, so closing on it would
        clear the very issue the same report is filing.
        """
        result = _run(self._all_lanes(**{
            'sf-e2e-functional.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'success', 'createdAt': _hours_before(72),
                 'url': 'https://example.invalid/old-green'}]}))
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn('STALE_LANES=sf-e2e', result.stdout)
        recovered = [line for line in result.stdout.splitlines()
                     if line.startswith('RECOVERED_LANES=')][0]
        self.assertNotIn('sf-e2e', recovered)

    def test_the_newest_run_decides_recovery_and_not_the_worst(self):
        """#713's own shape: red for weeks, then green for a month.

        The issue is closed on what the lane is doing now, which is
        what its body asks for, and not on whether it has ever failed.
        """
        result = _run(self._all_lanes(**{
            'functional-tests.yml': [
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'failure', 'createdAt': _hours_before(40),
                 'url': 'https://example.invalid/red'},
                {'event': 'workflow_dispatch', 'status': 'completed',
                 'conclusion': 'success', 'createdAt': _hours_before(2),
                 'url': 'https://example.invalid/green',
                 'jobs': [['oVirt 4.5 on Rocky 8', 'success'],
                          ['OpenStack via Kolla-Ansible master on Debian 13',
                           'success']]}]}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        recovered = [line for line in result.stdout.splitlines()
                     if line.startswith('RECOVERED_LANES=')][0]
        self.assertIn('oVirt', recovered)
        self.assertIn('OpenStack', recovered)


class FetchQueryTestCase(testtools.TestCase):
    """What the watchdog actually asks gh for.

    The verdict cases above all enter through --input-file, so the
    query itself is the one part of the check that no fixture
    exercises -- and it is the part that decides whether the runs the
    verdict is computed from are the right ones at all.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.module = _load_script()
        self.commands = []

    def _gh(self, payload):
        """A gh that records its argv and returns these runs."""
        def run(command, **kwargs):
            self.commands.append(command)
            return subprocess.CompletedProcess(
                command, 0, stdout=json.dumps(payload), stderr='')
        return run

    def test_each_event_is_asked_for_separately(self):
        """Server-side event filtering, and why it is not done here.

        One unfiltered page per workflow, filtered in Python, left a
        window: demo-compose.yml also runs on push to develop, so
        enough push runs inside the window would push the nightly off
        the page, the check would see no qualifying run at all, and it
        would file "the lane has stopped" against a lane that is
        running. A false staleness issue is a release blocker, so the
        page must not contain runs we intend to discard.
        """
        with mock.patch.object(
                self.module.subprocess, 'run', self._gh([])):
            self.module.fetch_runs(
                'demo-compose.yml', ['schedule', 'workflow_dispatch'])
        self.assertEqual(2, len(self.commands), self.commands)
        asked = []
        for command in self.commands:
            self.assertIn('--event', command)
            asked.append(command[command.index('--event') + 1])
            self.assertEqual(
                'develop', command[command.index('--branch') + 1])
            self.assertEqual(
                'demo-compose.yml', command[command.index('--workflow') + 1])
        self.assertEqual(['schedule', 'workflow_dispatch'], asked)

    def test_every_events_runs_are_returned(self):
        """Per-event queries, one list: a dropped page is a stale lane.

        Returning only the last event's runs would report demo-compose
        stale whenever its cron ran and nobody dispatched it, which is
        every ordinary night.
        """
        run = {'event': 'schedule', 'status': 'completed',
               'conclusion': 'success', 'createdAt': _NOW,
               'url': 'https://example.invalid/1'}
        with mock.patch.object(
                self.module.subprocess, 'run', self._gh([run])):
            runs = self.module.fetch_runs(
                'demo-compose.yml', ['schedule', 'workflow_dispatch'])
        self.assertEqual(2, len(runs), runs)

    def test_the_run_list_asks_for_the_id_recovery_needs(self):
        """Recovery fetches jobs by databaseId, so the listing must ask for it.

        Fixtures pre-seed `jobs`, which hides a listing that omits the id:
        fetch_jobs(None) fails quietly and no lane is ever recovered.
        """
        with mock.patch.object(
                self.module.subprocess, 'run', self._gh([])):
            self.module.fetch_runs('demo-compose.yml', ['schedule'])
        command = self.commands[0]
        fields = command[command.index('--json') + 1].split(',')
        self.assertIn('databaseId', fields)

    def test_every_watched_lane_is_queried_for_its_own_events(self):
        """The table's events reach gh, rather than a hardcoded pair."""
        with mock.patch.object(
                self.module.subprocess, 'run', self._gh([])):
            self.module.load_runs(
                self.module.build_parser().parse_args([]))
        asked = {}
        for command in self.commands:
            workflow = command[command.index('--workflow') + 1]
            asked.setdefault(workflow, []).append(
                command[command.index('--event') + 1])
        self.assertEqual(
            {entry['workflow']: entry['events']
             for entry in self.module.LANES},
            asked)

    def test_a_failing_gh_names_the_event_it_failed_on(self):
        """One query per event, so "it failed" is no longer enough.

        Which event could not be fetched is the difference between a
        dead cron and a dead dispatcher, and the exit-2 message is all
        the reader gets.
        """
        def run(command, **kwargs):
            return subprocess.CompletedProcess(
                command, 1, stdout='', stderr='HTTP 403')
        with mock.patch.object(self.module.subprocess, 'run', run):
            error = self.assertRaises(
                RuntimeError, self.module.fetch_runs,
                'demo-compose.yml', ['schedule'])
        self.assertIn('demo-compose.yml', str(error))
        self.assertIn('schedule', str(error))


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

    def test_the_table_omits_only_the_lanes_it_means_to(self):
        """The direction the other test does not check.

        test_the_table_uses_the_lanes_own_issue_titles asserts every
        table entry's lanes exist in its workflow. Nothing asserted the
        reverse, so a lane a watched workflow files for but the table
        omits was invisible -- which is the shape of check-paths and
        sanity-checks, two fast jobs of functional-tests.yml's dispatch
        that are deliberately not listed. Naming them here makes the
        omission a decision rather than an oversight, and makes a fifth
        lane added to one of these workflows fail until somebody
        decides which it is.
        """
        # Not separate nightlies: they share functional-tests.yml's
        # dispatch, so a dead dispatch is one absence, and filing all
        # four would put four issues on it. The cloud lanes are listed
        # because they are what the dispatch exists to run.
        deliberately_unwatched = {'check-paths', 'sanity-checks'}
        for entry in self.module.LANES:
            filing = self._filing_lanes(self.texts[entry['workflow']])
            unexplained = filing - set(entry['lanes'])
            unexplained -= deliberately_unwatched
            self.assertEqual(
                set(), unexplained,
                '%s files issues for %s, which check-nightly-staleness.py '
                'neither watches nor records as deliberately unwatched'
                % (entry['workflow'], sorted(unexplained)))

    def test_every_watched_lane_names_a_dispatch_the_filer_accepts(self):
        """The stale issue's triage advice is derived from it.

        A lane whose schedule lives in this repository must not send
        its triager to the conductor's target list, which does not
        carry it. An entry with a mechanism the filer does not accept
        is a broken table, not a verdict about a lane.
        """
        with open(os.path.join(_ROOT, _FILER)) as f:
            filer = f.read()
        for entry in self.module.LANES:
            self.assertIn(entry['dispatch'],
                          self.module.DISPATCH_MECHANISMS,
                          entry['workflow'])
            self.assertIn(
                entry['dispatch'], filer,
                '%s names dispatch %r, which %s does not handle'
                % (entry['workflow'], entry['dispatch'], _FILER))

    def test_the_watchdog_is_the_only_non_lane_caller(self):
        """The filer's non-lane modes bypass the lanes' failure() guard.

        test_nightly_failure_guards.py excludes exactly these flags
        when it discovers the lanes it holds that guard over, so a lane
        sneaking its own failures in through one of them would escape
        every check there.
        """
        callers = set()
        for name, text in self.texts.items():
            for line in text.splitlines():
                if line.lstrip().startswith('#') or _FILER not in line:
                    continue
                if any(mode in line for mode in _NON_LANE_MODES):
                    callers.add(name)
        self.assertEqual({'nightly-watchdog.yml'}, callers)

    def test_the_guards_exclusion_list_matches_the_filer(self):
        """Or the watchdog becomes a discovered lane, or a lane escapes.

        test_nightly_failure_guards.py discovers the nightly lanes from
        the filer's call sites and subtracts the non-lane modes. A mode
        the filer accepts but that list omits makes the watchdog look
        like a lane and demands a failure() guard that can never fire;
        a flag in the list the filer does not accept would silently
        excuse a real lane from the guard.
        """
        with open(os.path.join(_ROOT, _FILER)) as f:
            filer = f.read()
        for mode in _NON_LANE_MODES:
            self.assertIn(
                "%s)" % mode, filer,
                '%s excludes %s, which %s does not accept'
                % (_GUARDS, mode, _FILER))
        # The usage block is the filer's own statement of its modes, so
        # a mode added there without reaching the exclusion list fails.
        usage = []
        collecting = False
        for line in filer.splitlines():
            if line.startswith('# Usage:'):
                collecting = True
            elif collecting and line.strip() in ('#', ''):
                break
            if collecting:
                usage.append(line)
        self.assertNotEqual([], usage, 'no usage block in %s' % _FILER)
        for mode in re.findall(r'--[a-z-]+', ' '.join(usage)):
            if mode == '--dispatch':
                # Not a mode: it shapes --stale's body. Asserted by
                # test_every_watched_lane_names_a_dispatch_the_filer_accepts.
                continue
            self.assertIn(
                mode, _NON_LANE_MODES,
                '%s advertises %s; add it to %s\'s exclusion list or it '
                'will be discovered as a lane' % (_FILER, mode, _GUARDS))

    def test_the_watchdog_gates_nothing(self):
        """Its own silence is survivable only while that stays true.

        A cron watching for a dispatcher's silence has the same blind
        spot it exists to cover. That is acceptable because losing it
        loses the watchdog rather than hiding a broken lane behind a
        green check -- which stops being true the moment it is a
        required check.
        """
        required = os.path.join(_ROOT, 'tools', 'ci', 'check-required-checks.sh')
        if not os.path.exists(required):
            self.skipTest('no check-required-checks.sh')
        with open(required) as f:
            self.assertNotIn('nightly-watchdog', f.read())


class FilerTestCase(testtools.TestCase):
    """The real filer, driven with a gh that records its arguments.

    No assertions of its own: the modes below share it. An earlier
    version of these tests asserted that the string `--stale` appeared
    in the script, which a mutation check killed in the worst way --
    removing the flag's handling left the word in the comments, so the
    test passed over a filer that ignored the flag entirely and filed
    "a oVirt run against develop failed" for a lane that had not run.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.script = os.path.join(_ROOT, _FILER)
        if not os.path.exists(self.script):
            self.skipTest('no %s; not a checkout' % _FILER)
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, ignore_errors=True)
        self.calls = os.path.join(self.bin, 'calls')

    def _install_gh(self, existing=''):
        """A gh that answers `issue list` and records everything else."""
        with open(os.path.join(self.bin, 'gh'), 'w') as f:
            f.write(
                '#!/bin/sh\n'
                'if [ "$2" = list ]; then %s; exit 0; fi\n'
                'for arg in "$@"; do printf \'%%s\\n\' "${arg}"; done '
                '>> %s\n'
                'exit 0\n' % (answer_lookup(existing), self.calls))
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


class StaleFilingTestCase(FilerTestCase):
    """What --stale actually writes.

    Not a red run but no run at all, which has no symptom of its own
    (#793). It changes the body and the comment and never the title,
    because a lane that has stopped and a lane that is failing are one
    problem with that lane.
    """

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

    def test_the_default_dispatch_names_the_conductors_target_list(self):
        """The four heavy lanes, whose triage starts in another repository."""
        self._install_gh()
        result, recorded = self._run(
            '--stale', 'oVirt', 'https://example.invalid/watchdog')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("conductor's target list", recorded)
        self.assertNotIn('.github/workflows/', recorded)

    def test_a_cron_lane_is_not_sent_to_the_conductors_target_list(self):
        """Which does not carry it, so the advice would be wrong twice.

        demo-compose.yml's schedule lives in this repository. A triager
        told to check that the lane is still in the conductor's target
        list would find it absent and conclude, correctly and
        uselessly, that it was never there.
        """
        self._install_gh()
        result, recorded = self._run(
            '--stale', '--dispatch', 'cron', 'demo-compose',
            'https://example.invalid/watchdog')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('.github/workflows/', recorded)
        self.assertIn('disables', recorded)
        self.assertNotIn('Check that the lane is still in', recorded)

    def test_a_cron_lane_still_files_under_the_lanes_own_title(self):
        """--dispatch changes the body and never the title."""
        self._install_gh()
        result, _ = self._run(
            '--stale', '--dispatch', 'cron', 'demo-compose',
            'https://example.invalid/watchdog')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('Nightly demo-compose lane failing', self._arguments())

    def test_an_unknown_dispatch_is_refused(self):
        """Rather than silently filing the conductor's advice."""
        self._install_gh()
        result, _ = self._run(
            '--stale', '--dispatch', 'telepathy', 'demo-compose',
            'https://example.invalid/watchdog')
        self.assertEqual(1, result.returncode)
        self.assertIn('telepathy', result.stderr)
        self.assertFalse(os.path.exists(self.calls))

    def test_an_implausible_lane_name_is_refused(self):
        """The lane becomes a gh --search expression and a --jq filter.

        Both are built as strings with embedded double quotes, so a
        lane name carrying one produces a malformed filter rather than
        an error -- and a lookup that cannot match is how a second
        issue gets created for a lane that already has one. No caller
        passes anything but a literal today, but they are no longer all
        literals in YAML: tools/nightly/file-stale-nightly-issues.sh reaches
        this through a word-split environment variable, and that loop's
        shellcheck suppression is justified by exactly this property.
        """
        self._install_gh()
        result, _ = self._run('--stale', 'oVirt" or true', 'https://e.invalid')
        self.assertEqual(1, result.returncode)
        self.assertIn('implausible lane name', result.stderr)
        self.assertFalse(os.path.exists(self.calls))

    def test_a_real_lane_name_is_still_accepted(self):
        """The negative control: every lane name in use must pass.

        Taken from the watchdog's own table rather than a list here, so
        a lane added with a name the guard refuses fails on the day it
        is added rather than on the night it goes stale.
        """
        module = _load_script()
        lanes = [lane for entry in module.LANES for lane in entry['lanes']]
        self.assertNotEqual([], lanes)
        for lane in lanes:
            self._install_gh()
            result, _ = self._run('--stale', lane, 'https://e.invalid')
            self.assertEqual(0, result.returncode, '%s: %s'
                             % (lane, result.stderr))

    def test_dispatch_without_stale_is_refused(self):
        """It shapes only the --stale body, so elsewhere it is a lie.

        Accepting it on a failure or a --broken run would let a caller
        believe it had said something about the triage advice.
        """
        self._install_gh()
        result, _ = self._run(
            '--dispatch', 'cron', 'demo-compose',
            'https://example.invalid/lane')
        self.assertEqual(1, result.returncode)
        self.assertIn('only meaningful with --stale', result.stderr)
        self.assertFalse(os.path.exists(self.calls))


class BrokenWatchdogFilingTestCase(FilerTestCase):
    """--broken reports the watchdog, not a lane that stopped.

    The watchdog's exit-2 path means the check ran and crashed, so it
    has no verdict and has filed nothing about any lane. Reporting that
    as staleness claimed the opposite -- that a run had not happened --
    and sent the reader to re-dispatch a lane to prove it green, which
    diagnoses the wrong fault.
    """

    def test_broken_does_not_claim_the_lane_stopped_running(self):
        self._install_gh()
        result, recorded = self._run(
            '--broken', 'watchdog', 'https://example.invalid/crash')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('could not produce its report', recorded)
        self.assertNotIn('has not happened recently', recorded)
        self.assertNotIn('run against develop failed', recorded)
        self.assertNotIn("conductor's target list", recorded)

    def test_broken_says_no_issue_was_filed_about_any_lane(self):
        """The reader's first question, and the one the exit contract
        exists to answer: are the lanes broken, or is the watchdog?
        """
        self._install_gh()
        _, recorded = self._run(
            '--broken', 'watchdog', 'https://example.invalid/crash')
        self.assertIn('no issue has been filed about any lane', recorded)
        self.assertIn('nightly-staleness-report', recorded)

    def test_broken_takes_a_title_the_release_gate_does_not_grep(self):
        """The watchdog gates nothing, so its breakage must not block a
        tag. `Nightly <lane> lane failing` is the gating pattern.
        """
        self._install_gh()
        self._run('--broken', 'watchdog', 'https://example.invalid/crash')
        arguments = self._arguments()
        self.assertIn('Nightly watchdog broken', arguments)
        for argument in arguments:
            self.assertNotIn('lane failing', argument)

    def test_broken_comments_on_an_existing_issue(self):
        """A watchdog broken for a week is one issue with a trail."""
        self._install_gh(existing='4242')
        _, recorded = self._run(
            '--broken', 'watchdog', 'https://example.invalid/crash')
        self.assertIn('Still broken: https://example.invalid/crash', recorded)
        self.assertNotIn('Still not running', recorded)

    def test_the_watchdog_workflow_uses_broken_and_not_stale(self):
        """The wiring, not just the script.

        broken_monitor fires on failure() -- the exit-2 path -- and
        filing that through --stale is exactly the bug this mode exists
        to fix.
        """
        path = os.path.join(
            _ROOT, '.github', 'workflows', 'nightly-watchdog.yml')
        with open(path) as f:
            text = f.read()
        calls = [line for line in text.splitlines()
                 if _FILER in line and not line.lstrip().startswith('#')]
        self.assertEqual(1, len(calls), calls)
        self.assertIn('--broken', calls[0])
        self.assertNotIn('--stale', calls[0])


class StaleLoopTestCase(testtools.TestCase):
    """The loop that turns one verdict into one issue per lane.

    It exists as a script rather than a workflow step because a loop in
    YAML cannot be tested, which for a watchdog whose whole job is to be
    noticed matters more than usual -- and which was an empty claim
    while nothing tested it.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.script = os.path.join(_ROOT, _STALE_FILER)
        if not os.path.exists(self.script):
            self.skipTest('no %s; not a checkout' % _STALE_FILER)
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, ignore_errors=True)
        self.calls = os.path.join(self.bin, 'calls')

    def _install_filer(self, failing_lanes=()):
        """A stand-in filer that records its arguments.

        The loop resolves the filer relative to its own directory, so
        the real loop is copied into a temporary tools/ with the
        stand-in beside it rather than shadowed through PATH. Each
        invocation appends its arguments and then an END line, so the
        calls can be told apart; a lane named in failing_lanes exits
        non-zero after recording, which is the transient-gh shape.
        """
        tools = os.path.join(self.bin, 'tools')
        os.makedirs(tools, exist_ok=True)
        shutil.copy(self.script, os.path.join(tools, 'run.sh'))
        target = os.path.join(tools, 'file-nightly-failure-issue.sh')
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
        runner = self._install_filer(failing_lanes)
        env = dict(os.environ)
        env.pop('STALE_LANES', None)
        env.pop('CRON_LANES', None)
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
            STALE_LANES='oVirt OpenStack', RUN_URL='https://example.invalid/w')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(2, len(calls), calls)
        self.assertEqual(['oVirt', 'OpenStack'],
                         [call[-2] for call in calls])
        for call in calls:
            self.assertEqual('https://example.invalid/w', call[-1])
            self.assertIn('--stale', call)

    def test_an_empty_lane_list_is_an_error_and_not_a_no_op(self):
        """The workflow runs this only when the check reported stale
        lanes, so nothing to do here means the verdict and the lane list
        have disagreed. Succeeding would file nothing while reporting
        that it had.
        """
        result, calls = self._run(
            STALE_LANES='', RUN_URL='https://example.invalid/w')
        self.assertEqual(1, result.returncode)
        self.assertIn('STALE_LANES is empty', result.stderr)
        self.assertEqual([], calls)

    def test_a_missing_run_url_is_an_error(self):
        """An issue naming no run cannot be triaged.

        The guard's own message is asserted and not just the variable
        name: `set -u` would abort on the unset expansion anyway, and
        its "RUN_URL: unbound variable" contains the name, so a looser
        assertion passed over the guard being deleted entirely. The
        difference that matters is the message a 07:00 cron leaves
        behind.
        """
        result, calls = self._run(STALE_LANES='oVirt')
        self.assertEqual(1, result.returncode)
        self.assertIn('the issue would name no run', result.stderr)
        self.assertEqual([], calls)

    def test_only_the_cron_lanes_get_the_cron_advice(self):
        """CRON_LANES is a subset of STALE_LANES, not a second verdict."""
        result, calls = self._run(
            STALE_LANES='oVirt demo-compose', CRON_LANES='demo-compose',
            RUN_URL='https://example.invalid/w')
        self.assertEqual(0, result.returncode, result.stderr)
        by_lane = {call[-2]: call for call in calls}
        self.assertEqual(
            ['--stale', '--dispatch', 'conductor'], by_lane['oVirt'][:3])
        self.assertEqual(
            ['--stale', '--dispatch', 'cron'], by_lane['demo-compose'][:3])

    def test_a_cron_lane_that_is_not_stale_files_nothing(self):
        """CRON_LANES cannot add a lane, only annotate one."""
        result, calls = self._run(
            STALE_LANES='oVirt', CRON_LANES='demo-compose',
            RUN_URL='https://example.invalid/w')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(['oVirt'], [call[-2] for call in calls])

    def test_a_lane_name_is_matched_whole_and_not_as_a_prefix(self):
        """Or `sf-e2e` in CRON_LANES would claim `sf-e2e-extra` too."""
        result, calls = self._run(
            STALE_LANES='demo-compose-extra', CRON_LANES='demo-compose',
            RUN_URL='https://example.invalid/w')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(['--stale', '--dispatch', 'conductor'],
                         calls[0][:3])

    def test_one_lanes_failure_does_not_drop_the_others(self):
        """The failure mode the watchdog exists to prevent.

        Two lanes stale from one dead dispatch is the common case. A
        transient gh failure on the first used to abort the loop under
        set -e, so the second was never filed and the job went red with
        a partial result -- visible, but incomplete.
        """
        result, calls = self._run(
            failing_lanes=('oVirt',),
            STALE_LANES='oVirt OpenStack', RUN_URL='https://example.invalid/w')
        self.assertEqual(2, len(calls), calls)
        self.assertEqual(['oVirt', 'OpenStack'],
                         [call[-2] for call in calls])
        self.assertEqual(1, result.returncode)
        self.assertIn('oVirt', result.stderr)
        self.assertNotIn('OpenStack', result.stderr.split('failed to file')[1])


class ReportParsingTestCase(testtools.TestCase):
    """The step between the check's verdict and the issues filed from it.

    This was shell in nightly-watchdog.yml, which is why none of it was
    tested: a report-format change that broke the STALE_LANES
    extraction would have shown up as a filing job that never ran, and
    a filing job that never runs is silence from the workflow built to
    end silence. It lives in tools/ so it can be driven, which is what
    AGENTS.md asks for anyway.

    The check is stood in for rather than stubbed through PATH, as
    StaleLoopTestCase does with the filer: the real script is copied
    into a temporary tools/ with the stand-in beside it, since the
    script resolves the check relative to its own directory.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.real = os.path.join(_ROOT, _RUN_SCRIPT)
        if not os.path.exists(self.real):
            self.skipTest('no %s; not a checkout' % _RUN_SCRIPT)
        self.work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        self.output = os.path.join(self.work, 'github-output')
        self.report = os.path.join(self.work, 'report.txt')

    def _install_check(self, stdout, status):
        """A stand-in check with this exact stdout and exit code."""
        tools = os.path.join(self.work, 'tools')
        os.makedirs(tools, exist_ok=True)
        shutil.copy(self.real, os.path.join(tools, 'run.sh'))
        target = os.path.join(tools, 'check-nightly-staleness.py')
        with open(target, 'w') as f:
            f.write('#!/bin/sh\ncat <<\'REPORT\'\n%s\nREPORT\nexit %d\n'
                    % (stdout, status))
        os.chmod(target, 0o755)
        return os.path.join(tools, 'run.sh')

    def _invoke(self, script, *arguments, **environment):
        env = dict(os.environ)
        env['GITHUB_OUTPUT'] = self.output
        env.update(environment)
        result = subprocess.run(
            [script, self.report] + list(arguments), env=env,
            capture_output=True, text=True, timeout=60)
        written = []
        if os.path.exists(self.output):
            with open(self.output) as f:
                written = f.read().splitlines()
        return result, written

    def _stand_in(self, stdout, status=1, **environment):
        return self._invoke(
            self._install_check(stdout, status), **environment)

    def _real_check(self, datum, *extra):
        """The real check, against a fixture, through the real script."""
        fixture = os.path.join(self.work, 'runs.json')
        with open(fixture, 'w') as f:
            json.dump(datum, f)
        return self._invoke(
            self.real, '--input-file', fixture, '--now', _NOW, *extra)

    def _all_lanes(self, **overrides):
        module = _load_script()
        datum = {}
        for entry in module.LANES:
            datum[entry['workflow']] = overrides.get(
                entry['workflow'],
                [{'event': entry['events'][0], 'status': 'completed',
                  'conclusion': 'success', 'createdAt': _hours_before(1),
                  'url': 'https://example.invalid/1',
                  'jobs': [[job, 'success'] for job in entry['jobs'].values()]}])
        return datum

    def test_every_lane_fresh_writes_a_positive_no(self):
        result, written = self._real_check(self._all_lanes())
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn('stale=false', written)
        self.assertIn('lanes=', written)
        self.assertIn('cron_lanes=', written)

    def test_a_stale_lane_is_a_successful_run_of_the_watchdog(self):
        """Exit 1 from the check must not fail this step.

        The filing job keys on the output, and broken_monitor keys on
        failure(): a stale lane that failed the step would file the
        broken-watchdog issue instead of the lane's own.
        """
        result, written = self._real_check(
            self._all_lanes(**{'proxmox-functional.yml': []}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn('stale=true', written)
        self.assertIn('lanes=proxmox', written)
        self.assertIn('cron_lanes=', written)

    def test_a_cron_lane_reaches_the_filer_as_the_subset(self):
        result, written = self._real_check(
            self._all_lanes(**{'demo-compose.yml': []}))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn('lanes=demo-compose', written)
        self.assertIn('cron_lanes=demo-compose', written)

    def test_a_broken_check_fails_the_step_with_no_verdict(self):
        """Exit 2 files nothing about any lane.

        The step must fail -- that is what broken_monitor keys on --
        and must not leave a `stale` output behind, or the filing job
        would read a verdict the check never reached.
        """
        result, written = self._real_check(
            self._all_lanes(), '--max-age-hours', '0')
        self.assertEqual(2, result.returncode, result.stdout + result.stderr)
        self.assertEqual([], [line for line in written
                              if line.startswith('stale=')])

    def test_the_broken_path_leaves_the_artifact_worth_reading(self):
        """The `Nightly watchdog broken` issue sends its reader there.

        On that path the check prints its diagnosis and no report, so
        capturing stdout alone uploaded an empty artifact on the one
        run with something to say -- the advice in the issue body
        pointing at nothing. The reason has to be in the file, not only
        in the step log.
        """
        result, _ = self._real_check(
            self._all_lanes(), '--max-age-hours', '0')
        self.assertEqual(2, result.returncode)
        self.assertTrue(os.path.exists(self.report))
        with open(self.report) as f:
            self.assertIn('--max-age-hours must be positive', f.read())

    def test_a_verdict_report_is_the_report_and_not_the_log(self):
        """The negative control: stderr capture must not reshape a
        verdict run's report, whose last three lines are parsed.
        """
        result, _ = self._real_check(self._all_lanes())
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        with open(self.report) as f:
            lines = f.read().splitlines()
        self.assertIn('Nightly lane staleness', lines[0])
        self.assertTrue(lines[-1].startswith('RECOVERED_LANES='), lines[-1])
        self.assertEqual('STALE_CRON_LANES=', lines[-2])
        self.assertEqual('STALE_LANES=', lines[-3])

    def test_the_recovered_marker_is_held_to_the_same_rule(self):
        """Or losing it would silently stop closing anything.

        A report with no RECOVERED_LANES= line reads as "no lane has
        recovered", which is indistinguishable from every lane still
        being red -- and the symptom is a release gate held by issues
        about lanes that are running.
        """
        result, _ = self._stand_in('STALE_LANES=\nSTALE_CRON_LANES=')
        self.assertEqual(2, result.returncode, result.stdout)
        self.assertIn('carries no RECOVERED_LANES= line', result.stderr)

    def test_a_report_that_lost_its_marker_is_a_broken_watchdog(self):
        """An absent marker is not an empty one.

        sed prints nothing for either, so reading the absence as "no
        stale lanes" would file nothing while the verdict said a lane
        had stopped -- the silent skip, in the watchdog.
        """
        result, written = self._stand_in('Nightly lane staleness\nproxmox'
                                         ' STALE   no run at all')
        self.assertEqual(2, result.returncode, result.stdout)
        self.assertIn('carries no STALE_LANES= line', result.stderr)
        self.assertEqual([], [line for line in written
                              if line.startswith('lanes=')])

    def test_the_cron_subset_marker_is_held_to_the_same_rule(self):
        """Or losing it would silently send every stale lane the
        conductor's triage advice, including demo-compose, whose lane
        that target list does not carry.
        """
        result, _ = self._stand_in('STALE_LANES=demo-compose')
        self.assertEqual(2, result.returncode, result.stdout)
        self.assertIn('carries no STALE_CRON_LANES= line', result.stderr)

    def test_two_markers_cannot_write_two_output_keys(self):
        """A multi-line value is read as further key=value pairs.

        That is the GITHUB_OUTPUT injection shape rather than a parse
        failure, so it is made impossible by construction rather than
        left to the report format staying as it is.
        """
        result, written = self._stand_in(
            'STALE_LANES=oVirt\nSTALE_LANES=OpenStack\n'
            'STALE_CRON_LANES=\nRECOVERED_LANES=')
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertEqual(['lanes=OpenStack'],
                         [line for line in written
                          if line.startswith('lanes=')])

    def test_an_implausible_lane_list_reaches_no_further(self):
        """Lane names are the literals in the LANES table, nothing else.

        Anything else means the report and this parser have diverged,
        which is a broken watchdog rather than news about a lane -- and
        the value is about to become an environment variable a shell
        loop word-splits.
        """
        result, written = self._stand_in(
            'STALE_LANES=oVirt; rm -rf /\nSTALE_CRON_LANES=')
        self.assertEqual(2, result.returncode, result.stdout)
        self.assertIn('implausible lane list', result.stderr)
        self.assertEqual([], [line for line in written
                              if line.startswith('lanes=')])

    def test_a_missing_github_output_is_refused(self):
        """Without it the verdict reaches no job at all.

        The step would pass, the filing jobs would not run, and a
        stale lane would go unreported with everything green.
        """
        script = self._install_check('STALE_LANES=\nSTALE_CRON_LANES=', 0)
        env = dict(os.environ)
        env.pop('GITHUB_OUTPUT', None)
        result = subprocess.run(
            [script, self.report], env=env,
            capture_output=True, text=True, timeout=60)
        self.assertEqual(1, result.returncode)
        # The guard's own sentence, not the variable name: set -u aborts
        # on the unset expansion anyway and says "GITHUB_OUTPUT: unbound
        # variable", so a looser assertion passed over the guard being
        # deleted outright -- the same trap the RUN_URL case records.
        self.assertIn('the verdict would reach no job', result.stderr)


class WatchdogWorkflowShapeTestCase(testtools.TestCase):
    """nightly-watchdog.yml's own wiring, held where it is load-bearing."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        path = os.path.join(
            _ROOT, '.github', 'workflows', 'nightly-watchdog.yml')
        if not os.path.exists(path):
            self.skipTest('no nightly-watchdog.yml; not a checkout')
        with open(path) as f:
            self.text = f.read()
        self.document = yaml.safe_load(self.text)
        self.check = self.document['jobs']['check']

    def _run_check_step(self):
        for step in self.check['steps']:
            if step.get('id') == 'run_check':
                return step
        self.fail('nightly-watchdog.yml has no run_check step')

    def test_the_workflow_keeps_no_report_parsing_of_its_own(self):
        """The parsing is tested where it lives, and only there.

        A copy drifting back into the workflow would be untested again,
        and the symptom of it breaking is a filing job that never runs.
        """
        step = self._run_check_step()
        self.assertIn(_RUN_SCRIPT, step['run'])
        # One command, so none of the mapping or parsing can have been
        # kept here as well. STALE_LANES is not grepped for: the filing
        # job passes it on as an environment variable, legitimately.
        self.assertEqual(1, len(step['run'].strip().splitlines()))
        self.assertNotIn('PIPESTATUS', self.text)

    def test_the_report_the_script_writes_is_the_one_uploaded(self):
        """Two paths that can disagree, and an issue body that cites it.

        The broken-watchdog issue tells its reader to read the
        nightly-staleness-report artifact, so an upload of a path the
        script never wrote would send them to an empty artifact on the
        one run that has something to say.
        """
        written = self._run_check_step()['run'].split()[-1]
        uploads = [step for step in self.check['steps']
                   if 'upload-artifact' in str(step.get('uses', ''))]
        self.assertEqual(1, len(uploads))
        self.assertEqual(written, uploads[0]['with']['path'])
        self.assertEqual('always()', uploads[0]['if'])

    def test_the_closing_job_is_wired_to_the_checks_verdict(self):
        """The output, the guard and the environment, in one place.

        Each of the three can fail silently on its own: an output the
        check does not export is an empty string, an empty string makes
        the guard false, and a job that never runs closes nothing --
        which is indistinguishable from every lane still being red,
        which is the state this job exists to end.
        """
        job = self.document['jobs']['recovered_issue']
        self.assertEqual(
            '${{ steps.run_check.outputs.recovered_lanes }}',
            self.check['outputs']['recovered_lanes'])
        self.assertEqual("needs.check.outputs.recovered_lanes != ''",
                         job['if'])
        self.assertIn(_CLOSE_LOOP, job['steps'][-1]['run'])
        environment = job['steps'][-1]['env']
        self.assertEqual('${{ needs.check.outputs.recovered_lanes }}',
                         environment['RECOVERED_LANES'])
        self.assertIn('github.run_id', environment['RUN_URL'])

    def test_only_the_jobs_that_file_or_close_can_write_issues(self):
        """issues: write goes to the smallest job that needs it.

        The job that runs the check itself must never hold it: it is
        the one that executes a script over gh output, and the
        repository's pattern (pypi-storage-check.yml, the lanes' own
        nightly_failure_issue jobs) is a separate job for the write.
        """
        writers = set()
        for name, job in self.document['jobs'].items():
            if job.get('permissions', {}).get('issues') == 'write':
                writers.add(name)
        self.assertEqual(
            {'stale_issue', 'recovered_issue', 'broken_monitor'}, writers)

    def test_the_watchdog_queues_rather_than_cancelling(self):
        """A cancelled watchdog run is a silent one.

        The filer lists open issues and then creates, through a search
        index that lags creation, so two overlapping runs can file two
        issues with one title. Queueing closes that; cancelling would
        trade it for the failure mode this workflow exists to report.
        """
        concurrency = self.document['concurrency']
        self.assertIn('github.workflow', concurrency['group'])
        self.assertEqual(False, concurrency['cancel-in-progress'])
