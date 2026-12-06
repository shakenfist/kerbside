import os
import re

import testtools
import yaml

# The workflows are repository data, not package data, so no wheel
# carries them.
from kerbside.tests.unit.test_docs_links import _repo_root


_ROOT = _repo_root()
_WORKFLOWS = os.path.join(
    _ROOT, '.github', 'workflows') if _ROOT else None

# The issue-filing script is what makes a nightly failure reach a
# human. Any workflow that calls it is a lane whose guard has to be
# right, so the set is discovered from the call rather than listed
# here: a new nightly lane that files issues is covered the day it is
# added.
_FILER = 'tools/file-nightly-failure-issue.sh'

# Except in its non-lane modes. --stale is the same issue filed for the
# opposite reason -- not a red run but no run at all -- and --broken is
# the watchdog reporting that it could not reach a verdict at all.
# Both callers are nightly-watchdog.yml, which is not a lane: it reports
# on other workflows, a stale lane is a *successful* run of it, and so
# none of the guards below apply to it. Discovering it here instead
# would have demanded it carry a failure() guard that could never fire.
#
# This list is the one that matters, because a mode missing from it
# turns the watchdog into a discovered "lane". test_nightly_watchdog.py
# imports it and holds it against the flags the filer really accepts and
# the workflows really pass, so a fourth mode cannot be added without
# one of the two tests saying so.
_NON_LANE_MODES = ('--stale', '--broken')

_GUARD_JOB = 'nightly_failure_issue'

# A cron run, or an unattended dispatch of develop by the Shaken Fist
# conductor's periodic tier. The ref test is load-bearing: without it a
# hand dispatch of a topic branch would file an issue against develop's
# history. The lanes this covers today carry no cron -- the tier
# dispatches them -- so the schedule half admits an event they cannot
# receive; it is kept so that a lane which does carry one is covered
# the day it appears.
_EXPECTED_GUARD = (
    "failure() && (github.event_name == 'schedule' "
    "|| (github.event_name == 'workflow_dispatch' "
    "&& github.ref == 'refs/heads/develop'))")

# yaml.safe_load resolves the YAML 1.1 plain scalar `on` to True, so a
# workflow's triggers live under the boolean key and not under 'on'.
_ON = True


def _normalise(expression):
    """Collapse a YAML block scalar's wrapping to one line."""
    return ' '.join(expression.split())


def _needs(job):
    """A job's ancestors, whichever of YAML's two spellings it used.

    `needs: [demo]` parses to a one-element list and `needs: demo` to
    the string 'demo', so a check which treats the second as a list
    gets its *characters*: a length of 4 where it wanted 1, and a set
    of letters where it wanted job names. Neither reads as an error --
    a length test skips the job and a membership test quietly passes or
    fails on a letter -- so the symptom is a guard nobody is checking.

    That is not hypothetical: demo-compose.yml was added with the
    scalar form and took its own step-level guard out of
    test_a_smoke_lane_reports_only_its_own_lane for a round. One
    normaliser here, used by every check in this file and imported by
    test_nightly_failure_issues.py, is what stops the next workflow
    doing it again -- the spelling a workflow chooses should not decide
    whether it is covered.
    """
    needs = job['needs']
    if isinstance(needs, str):
        return [needs]
    return list(needs)


def _load_workflows():
    """Every workflow in the repository, as (text, parsed document).

    One loader for the cases below that walk the workflows: the text is
    what a comment-versus-code check needs, and the document is what
    everything else does. A file that does not parse to a mapping is
    not a workflow and is left out.
    """
    loaded = {}
    for name in sorted(os.listdir(_WORKFLOWS)):
        if not name.endswith('.yml'):
            continue
        with open(os.path.join(_WORKFLOWS, name)) as f:
            text = f.read()
        document = yaml.safe_load(text)
        if isinstance(document, dict):
            loaded[name] = (text, document)
    return loaded


class NeedsNormalisationTestCase(testtools.TestCase):
    """Pin the normaliser itself, not just today's workflows.

    Every check that reads `needs` goes through _needs(), so dropping
    its string branch would quietly un-cover any workflow that chose
    the scalar spelling -- and if no workflow happens to use it on the
    day, nothing in the suite would say so. These two cases are what
    make the property true rather than currently-unexercised.
    """

    def test_a_scalar_need_is_one_ancestor_and_not_four_letters(self):
        self.assertEqual(['demo'], _needs({'needs': 'demo'}))

    def test_a_list_of_needs_is_left_alone(self):
        self.assertEqual(
            ['check_paths', 'sanity_checks'],
            _needs({'needs': ['check_paths', 'sanity_checks']}))


class NightlyFailureGuardCase(testtools.TestCase):
    """Hold the nightly lanes' failure-issue guards in step.

    Every failure here presents at run time as an absence: the lane
    runs, breaks, and files nothing, with no red anywhere to notice.
    Reviewing four copies of three lines is how the drift was meant to
    be caught, which is why it is pinned instead.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None or not os.path.isdir(_WORKFLOWS):
            self.skipTest('not running from a repository checkout')
        self.workflows = {}
        for name, (text, document) in _load_workflows().items():
            # The run: line, not a passing mention in a comment, and
            # not one of the watchdog's non-lane calls.
            if any(_FILER in line
                   and not any(mode in line for mode in _NON_LANE_MODES)
                   and not line.lstrip().startswith('#')
                   for line in text.splitlines()):
                self.workflows[name] = document
        # Otherwise every assertion below passes vacuously.
        self.assertNotEqual({}, self.workflows)

    def test_every_lane_that_files_an_issue_has_the_guard_job(self):
        for name, document in self.workflows.items():
            self.assertIn(_GUARD_JOB, document['jobs'], name)

    def test_the_guards_are_identical(self):
        guards = {
            name: _normalise(document['jobs'][_GUARD_JOB]['if'])
            for name, document in self.workflows.items()}
        self.assertEqual(
            1, len(set(guards.values())),
            'the nightly failure guards have drifted: %s' % guards)

    def test_the_guard_admits_the_cron_and_a_develop_dispatch(self):
        """Identical is not enough; identically wrong is still wrong."""
        for name, document in self.workflows.items():
            self.assertEqual(
                _EXPECTED_GUARD,
                _normalise(document['jobs'][_GUARD_JOB]['if']), name)

    def test_the_guards_dispatch_trigger_exists(self):
        """The dispatch half of the guard is inert without the trigger.

        A lane whose workflow_dispatch trigger is dropped keeps a guard
        that reads as though the conductor could reach it. Since these
        lanes' crons were retired that trigger is the only unattended
        one they have, so losing it leaves the lane running against
        develop on nothing at all -- and an absence has no symptom.
        """
        for name, document in self.workflows.items():
            self.assertIn('workflow_dispatch', document[_ON], name)

    def test_a_workflow_level_group_keys_on_the_event(self):
        """Unattended runs of develop must not cancel each other.

        cancel-in-progress with a ref-only key puts every unattended
        run of develop in one group, and a cancelled lane makes
        failure() false, so the lost run files nothing. That pairing
        was a cron against a dispatch; with the crons retired the key
        holds the line against one returning. Only the workflows that
        take a workflow-level group are checked; the cloud lanes key
        per job instead.
        """
        checked = 0
        for name, document in self.workflows.items():
            concurrency = document.get('concurrency')
            if not concurrency or not concurrency.get('cancel-in-progress'):
                continue
            self.assertIn('github.event_name', concurrency['group'], name)
            checked += 1
        self.assertNotEqual(0, checked)

    def test_a_smoke_lane_reports_only_its_own_lane(self):
        """failure() is true when any ancestor failed, not just the lane.

        check_paths is an ancestor, and a check_paths failure leaves the
        lane skipped, so an unguarded step filed an issue naming a lane
        that never ran -- #626's class. The cloud lanes guard each step
        on its own matrix; these two guard their single step.

        `needs` is normalised by _needs(), because YAML admits two
        spellings and this case used to read only one: `needs: demo`
        parses to the string 'demo', whose length is 4, so a job
        written the scalar way was silently skipped and its step guard
        pinned by nothing -- which is how demo-compose.yml was added.
        The counter below is the other half: a selector that matches
        nothing must fail rather than pass.
        """
        checked = 0
        for name, document in self.workflows.items():
            job = document['jobs'][_GUARD_JOB]
            needs = _needs(job)
            if len(needs) != 1:
                continue
            lane = needs[0]
            filing = [step for step in job['steps']
                      if _FILER in step.get('run', '')]
            self.assertEqual(1, len(filing), name)
            self.assertEqual(
                "needs.%s.result == 'failure'" % lane,
                _normalise(filing[0]['if']), name)
            checked += 1
        self.assertNotEqual(0, checked)


# A job that selects itself on a dispatch input, as the cloud lanes do
# with `contains(inputs.target, '<lane>')`. The optional
# `github.event.` prefix is matched so that a job which switched to the
# payload form is still found rather than dropping silently out of
# every check below; that form is then rejected outright, because it
# does not see the input's default.
_SELECTOR = re.compile(
    r"contains\((github\.event\.)?inputs\.([A-Za-z0-9_-]+),\s*'([^']+)'\)")


class NightlyLaneSelectionCase(testtools.TestCase):
    """An input-less dispatch must still run every lane it can select.

    The nightly lanes are dispatched rather than timed, and a job that
    picks itself out of a dispatch input runs only when that input
    names it. So the input's own default decides what an unattended
    dispatch covers when it sends no inputs -- a renamed input, a
    misconfigured dispatcher -- and a default naming fewer lanes than
    the workflow has means the rest stop running with no red run and
    no tracking issue. A cron could not do this: its runs matched the
    schedule clause whatever the inputs said.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None or not os.path.isdir(_WORKFLOWS):
            self.skipTest('not running from a repository checkout')
        self.selectors = {}
        self.payload_form = []
        for name, (_, document) in _load_workflows().items():
            found = {}
            for job_name, job in document.get('jobs', {}).items():
                if not isinstance(job, dict) or 'if' not in job:
                    continue
                for prefix, inp, lane in _SELECTOR.findall(
                        _normalise(job['if'])):
                    found.setdefault(inp, set()).add(lane)
                    if prefix:
                        self.payload_form.append(
                            '%s: %s reads github.event.inputs.%s'
                            % (name, job_name, inp))
            if found:
                self.selectors[name] = (document, found)
        # Otherwise every assertion below passes vacuously.
        self.assertNotEqual({}, self.selectors)

    def test_the_default_selects_every_lane(self):
        for name, (document, found) in self.selectors.items():
            inputs = document[_ON]['workflow_dispatch']['inputs']
            for inp, lanes in found.items():
                default = inputs[inp]['default']
                for lane in sorted(lanes):
                    self.assertIn(lane, default, '%s: %s' % (name, inp))

    def test_the_default_is_one_of_the_offered_choices(self):
        """A choice input whose default is not an option cannot dispatch.

        GitHub refuses the dispatch, which the conductor records as a
        failed one, so the lane is not served at all.
        """
        for name, (document, found) in self.selectors.items():
            inputs = document[_ON]['workflow_dispatch']['inputs']
            for inp in found:
                spec = inputs[inp]
                if spec.get('type') != 'choice':
                    continue
                self.assertIn(spec['default'], spec['options'],
                              '%s: %s' % (name, inp))

    def test_a_selected_lane_is_a_real_matrix_entry(self):
        """The literal and the matrix entry it stands for must agree.

        A job-level if: cannot read the matrix context, so the lane
        name is written out twice: once in the condition and once as
        the matrix entry's name. Renaming one and not the other leaves
        a lane that no dispatch can select, and nothing else notices.
        """
        checked = 0
        for name, (document, found) in self.selectors.items():
            for job_name, job in document.get('jobs', {}).items():
                if not isinstance(job, dict) or 'if' not in job:
                    continue
                lanes = {lane for _, _, lane
                         in _SELECTOR.findall(_normalise(job['if']))}
                if not lanes:
                    continue
                entries = job.get('strategy', {}).get('matrix', {}).get('test')
                if not entries:
                    continue
                names = {entry['name'] for entry in entries
                         if isinstance(entry, dict) and 'name' in entry}
                self.assertEqual(names, lanes,
                                 '%s: %s' % (name, job_name))
                checked += 1
        self.assertNotEqual(0, checked)

    def test_a_selector_reads_the_input_and_not_the_event_payload(self):
        """The payload form defeats the default the tests above hold.

        `inputs.<name>` is populated from the input's declared default
        when a dispatch omits it. `github.event.inputs.<name>` is only
        what the dispatch actually sent, so it is empty, and a job
        selecting on it runs for nothing on an input-less dispatch --
        the default protects it no longer, and the lane stops with no
        red run and no tracking issue.
        """
        self.assertEqual([], self.payload_form)
