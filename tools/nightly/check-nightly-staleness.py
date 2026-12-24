#!/usr/bin/env python3

"""Notice when a nightly lane has stopped running at all.

Every nightly lane in this repository reports its own failures: a red
run calls tools/nightly/file-nightly-failure-issue.sh, which files or updates a
`Nightly <lane> lane failing` issue, and docs/development.md makes an
open one a release blocker. That covers a lane that runs and breaks. It
does not cover a lane that stops running, and since #792 retired the
four crons, most of these lanes run on nothing that lives in this
repository: the Shaken Fist conductor's periodic tier dispatches them
from a target list in another repository, and docs/testing.md says
plainly that nothing here detects drift between the two.

The gap is that an absence has no symptom. A lane dropped from that
target list, or a conductor that stops dispatching, leaves the lane
covering develop not at all: no red run, no tracking issue, nothing in
the Actions tab. The release gate reads as green on its first half --
"no such issue open" -- and relies on a human noticing the second, that
the last nightly predates the commit being tagged. A lane whose cron
GitHub disabled for repository inactivity is the same shape by another
route.

This is the watchdog that converts that absence into the symptom a
failure already has. For each lane it asks for the newest run against
develop and files the same issue when there is not one recent enough.

Two things about what counts as a run are load-bearing.

**The event is filtered, by gh and not here.** `--branch develop` alone
is not enough for a workflow that also runs on push to develop: a push
run is a different mode of the same lane (demo-compose.yml builds the
checkout on push and the released package on its cron) and would mask a
dead nightly indefinitely. Each lane therefore names the events whose
runs are evidence that the *nightly* ran, and each one is asked for
separately, with `gh run list --event`. Filtering a single unfiltered
page here instead would have left a window: enough push runs of the
same workflow inside the window would push the nightly off the page and
report a lane that is running, and a false "the lane has stopped" issue
is a release blocker in docs/development.md. Server-side filtering
closes it rather than bounding it.

**A dispatch that was never served is not evidence.** A run that never
gets a runner sits queued for about a day and is then cancelled, and a
cancelled run makes `failure()` false, so it files nothing either --
which is the second shape #793 describes. Counting it would let a lane
starved of runners look fresh forever. So a run counts only when it
reached `in_progress`, or reached `completed` with a conclusion that
means the lane's own jobs ran: see UNRUN_CONCLUSIONS, and note which
direction it errs in.

The report's last three lines are machine-readable: `STALE_LANES=` is
the lanes to file about, `STALE_CRON_LANES=` is the subset of those
whose schedule lives in this repository rather than in the conductor's
target list, and `RECOVERED_LANES=` is the lanes whose newest run both
happened recently and succeeded. The second exists because the triage
advice differs and sending a demo-compose triager to a target list that
does not carry the lane is worse than saying nothing; see
tools/nightly/file-nightly-failure-issue.sh's --dispatch.

A lane is recovered only when its run is both fresh and a success, so
it is never stale and recovered in the same report. That half exists
because nothing else closes a tracking issue once the lane is green,
and the release gate in docs/development.md greps for those titles.

Usage:
    tools/nightly/check-nightly-staleness.py [--max-age-hours N]
        [--input-file PATH] [--now ISO8601]

Exit codes follow tools/release/check-pypi-storage.py, and the distinction
matters to the workflow running this: 0 when every lane is fresh, 1 when
at least one is genuinely stale, and 2 when the report could not be
produced at all (gh missing, unauthenticated, a JSON surprise).
Collapsing 2 into 1 would turn a broken watchdog into a stream of "the
lane has stopped" issues about lanes that are running fine, so callers
must treat anything above 1 as a broken monitor rather than as news
about the lanes.
"""

# audit-allow-print: this is a reporting CLI -- nightly-watchdog.yml
# captures its stdout, files issues from the STALE_LANES line, and
# uploads the rest as the run's artifact.

import argparse
import datetime
import json
import subprocess
import sys


# The lanes this watches, and the issue titles their staleness files
# under.
#
# `lanes` is not cosmetic: the title it produces must be byte-identical
# to the one the lane's own failure files, or a stale lane and a failing
# lane would open two issues about one lane and the release gate in
# docs/development.md -- which greps for these exact titles -- would
# only know about one of them. kerbside/tests/unit/tools/test_nightly_watchdog.py
# holds every name here against the arguments the workflows really pass
# to tools/nightly/file-nightly-failure-issue.sh.
#
# One workflow carries two lanes: functional-tests.yml runs both cloud
# matrices from one dispatch, so if the dispatch stops, both stop, and
# both issues should be filed.
#
# functional-tests.yml files issues for two further lanes, check-paths
# and sanity-checks, which are deliberately absent here. They are not
# separate nightlies: they are fast jobs of the same dispatch, so a dead
# dispatch is one absence, and listing all four would put four issues on
# it. Detection is unaffected -- the workflow is watched as a whole --
# and test_the_table_omits_only_the_lanes_it_means_to in
# kerbside/tests/unit/tools/test_nightly_watchdog.py holds that omission
# explicitly, so a fifth lane added to that workflow is not quietly
# unwatched.
#
# `dispatch` is what the stale issue's triage advice is derived from, and
# it is per entry because the lanes stopped sharing a dispatcher: see
# tools/nightly/file-nightly-failure-issue.sh's --dispatch. Telling a reader to
# check a target list that does not carry their lane is worse than
# saying nothing.
LANES = [
    {
        'workflow': 'functional-tests.yml',
        'events': ['workflow_dispatch'],
        'lanes': ['oVirt', 'OpenStack'],
        'jobs': {'oVirt': 'oVirt 4.5 on Rocky 8',
                 'OpenStack': 'OpenStack via Kolla-Ansible master on Debian 13'},
        'dispatch': 'conductor',
    },
    {
        'workflow': 'proxmox-functional.yml',
        'events': ['workflow_dispatch'],
        'lanes': ['proxmox'],
        'jobs': {'proxmox': 'Proxmox VE end to end'},
        'dispatch': 'conductor',
    },
    {
        'workflow': 'direct-qemu-functional.yml',
        'events': ['workflow_dispatch'],
        'lanes': ['direct-qemu'],
        'jobs': {'direct-qemu': 'direct-qemu-lane'},
        'dispatch': 'conductor',
    },
    {
        'workflow': 'sf-e2e-functional.yml',
        'events': ['workflow_dispatch'],
        'lanes': ['sf-e2e'],
        'jobs': {'sf-e2e': 'sf-e2e'},
        'dispatch': 'conductor',
    },
    # The one lane with a cron of its own, and the one that needs two
    # events. Its cron is what runs the released-package mode, and a
    # dispatch of develop runs the same thing (demo-compose.yml's
    # `source` input defaults to `released`), so both are evidence the
    # nightly ran. A `push` run is not: that is the checkout mode, and
    # accepting it would leave this lane permanently fresh, since the
    # lane runs on every push to develop that touches demo/.
    #
    # A cron is not immune to this watchdog's reason for existing.
    # GitHub disables scheduled workflows in a repository with no
    # activity for 60 days, and emails the owner rather than failing
    # anything -- the same silence by another route.
    #
    # One asymmetry, accepted knowingly: a dispatch is counted without
    # asking which mode it chose, so a hand dispatch of `checkout` --
    # the same /src mode a push run is, and the mode the paragraph above
    # refuses to count -- keeps this lane looking fresh for 48 hours
    # while the released pairing the cron exists for is not running.
    # `gh run list` does not report a dispatch's inputs, so separating
    # them would cost a `gh api` call per run. The approximation is safe
    # in the direction that matters: it can only delay a report, never
    # invent one, and the next cron corrects it.
    {
        'workflow': 'demo-compose.yml',
        'events': ['schedule', 'workflow_dispatch'],
        'lanes': ['demo-compose'],
        'jobs': {'demo-compose': 'compose up / SPICE session / negative cases'},
        'dispatch': 'cron',
    },
]

# The dispatch mechanisms tools/nightly/file-nightly-failure-issue.sh --dispatch
# accepts. An entry naming anything else is a broken table rather than a
# verdict about a lane, so it exits 2.
DISPATCH_MECHANISMS = ('conductor', 'cron')

# A daily lane with one day of slack. Tight enough that a dispatcher
# which stopped is reported the day after next rather than the week
# after, and loose enough that one skipped night -- a cluster with no
# room for the lane's claim, a runner outage -- is not an issue somebody
# has to close.
DEFAULT_MAX_AGE_HOURS = 48

# Runs that are evidence the lane ran. See the module docstring: a
# queued run is the "dispatched but never served" shape, and counting it
# would let a starved lane look fresh forever.
COUNTED_STATUSES = ('in_progress', 'completed')

# Conclusions of a *completed* run that mean the lane's jobs did not
# actually run, so the run is not evidence the nightly happened.
#
# Status alone is not enough, and getting this wrong is the whole bug
# the status check was written to avoid rather than a refinement of it.
# GitHub holds an unservable run pending for about a day and then
# cancels it: from that moment gh reports status='completed' with
# conclusion='cancelled', so a status-only check sees a fresh run, for
# the full window and again after every subsequent nightly. The lane is
# then permanently fresh and permanently uncovered, which is exactly
# #793's second shape. 'skipped' and 'startup_failure' are the same
# thing by other routes -- no job ran, and nightly_failure_issue did not
# either -- as are 'action_required' (waiting on an approval that never
# came) and 'stale'.
#
# A blocklist and not an allowlist, deliberately, because the two err in
# opposite directions. An unrecognised conclusion counts as a run here,
# which can only *delay* a staleness report by one window; an allowlist
# would invent one, and a false `Nightly <lane> lane failing` issue is a
# release blocker in docs/development.md. That is the same direction the
# demo-compose entry's dispatch-mode approximation errs in, and the same
# reason the exit contract keeps 2 out of 1.
UNRUN_CONCLUSIONS = (
    'cancelled', 'skipped', 'startup_failure', 'action_required', 'stale')

# How many runs of one workflow *and one event* to look back over. Since
# each event is asked for separately (see fetch_runs), the newest
# qualifying run is at or very near the top of the page, and the push
# runs that used to have to be looked past are not in it at all. A
# handful of slots is then enough to see past a short burst of queued or
# cancelled runs of the nightly itself.
RUN_LIMIT = 10

EXIT_CLEAR = 0
EXIT_STALE = 1
EXIT_BROKEN = 2


def fail(message):
    print(message, file=sys.stderr)
    raise SystemExit(EXIT_BROKEN)


def build_parser():
    parser = argparse.ArgumentParser(
        description='Report nightly lanes whose newest run is too old.')
    parser.add_argument(
        '--max-age-hours', type=float, default=DEFAULT_MAX_AGE_HOURS,
        help='how old the newest qualifying run may be (default: %d)'
             % DEFAULT_MAX_AGE_HOURS)
    parser.add_argument(
        '--input-file',
        help='read runs from this JSON file instead of calling gh: a '
             'mapping of workflow file name to the list gh run list '
             'would return. Used by the tests, and by hand when '
             'reproducing a verdict from a saved artifact.')
    parser.add_argument(
        '--now',
        help='the instant to measure ages against, ISO 8601 (default: '
             'now). Only useful with --input-file, where a fixed now is '
             'what makes a fixture produce one verdict forever.')
    return parser


def parse_timestamp(value):
    """Parse one of gh's ISO 8601 timestamps as an aware datetime."""
    if not isinstance(value, str) or not value:
        raise ValueError('not a timestamp: %r' % (value,))
    # gh writes Zulu time; fromisoformat accepts 'Z' from 3.11.
    parsed = datetime.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed


def fetch_runs(workflow, events):
    """The newest runs of one workflow against develop, as gh reports them.

    One `gh run list` per event, concatenated. The event filter has to
    be gh's and not ours: a workflow which also runs on push to develop
    (demo-compose.yml) produces runs that are not evidence the nightly
    ran, and asking for one unfiltered page and discarding them here
    means a burst of pushes inside the window can push the nightly off
    the page entirely. That reads as "no run at all" and files a
    staleness issue against a lane that is running -- the one outcome
    the exit contract works hardest to avoid. Filtering server-side
    removes the window instead of bounding it.

    The Python-side event filter in newest_qualifying_run() stays as
    well, so a gh whose --event stopped filtering is caught rather than
    silently widening what counts.

    `--branch develop`: develop is this repository's default branch,
    which is also what makes the schedule triggers fire (GitHub runs
    crons on the default branch only).
    """
    runs = []
    for event in events:
        runs.extend(_fetch_runs_for_event(workflow, event))
    return runs


def _fetch_runs_for_event(workflow, event):
    command = [
        'gh', 'run', 'list',
        '--workflow', workflow,
        '--branch', 'develop',
        '--event', event,
        '--limit', str(RUN_LIMIT),
        '--json', 'event,status,conclusion,createdAt,url,databaseId',
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=120)
    except OSError as exc:
        raise RuntimeError('could not run gh: %r' % (exc,))
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            'gh run list timed out for %s (%s)' % (workflow, event))
    if completed.returncode != 0:
        raise RuntimeError(
            'gh run list failed for %s (%s, exit %d): %s'
            % (workflow, event, completed.returncode,
               completed.stderr.strip()))
    try:
        runs = json.loads(completed.stdout)
    except ValueError as exc:
        raise RuntimeError(
            'gh run list did not return JSON for %s (%s): %r'
            % (workflow, event, exc))
    if not isinstance(runs, list):
        raise RuntimeError(
            'gh run list returned %s, not a list, for %s (%s)'
            % (type(runs).__name__, workflow, event))
    return runs


def fetch_jobs(run_id):
    """The (name, conclusion) of each job of one run, or [] if gh cannot say.

    An empty answer recovers nothing, which is the safe direction.
    """
    try:
        completed = subprocess.run(
            ['gh', 'run', 'view', str(run_id), '--json', 'jobs'],
            capture_output=True, text=True, timeout=120)
        if completed.returncode != 0:
            return []
        return [(job.get('name'), job.get('conclusion'))
                for job in json.loads(completed.stdout).get('jobs', [])]
    except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError):
        return []


def lanes_that_ran_green(entry, run):
    """The lanes of this entry with a successful job in this run.

    A run's own conclusion cannot say this: a dispatch which selects one
    target skips the others' jobs and still concludes `success`.
    A run dict may carry `jobs` ahead of time (the fixtures do).
    """
    jobs = run.get('jobs')
    if jobs is None:
        jobs = fetch_jobs(run.get('databaseId'))
    succeeded = {name for name, conclusion in jobs if conclusion == 'success'}
    return [lane for lane in entry['lanes'] if entry['jobs'][lane] in succeeded]


def run_actually_ran(run):
    """Whether this run is evidence the lane ran.

    Both halves matter, and the conclusion half is the one that is easy
    to leave out: a run cancelled for want of a runner is `completed`,
    so a status-only test treats the "dispatched but never served"
    shape as a fresh nightly from the day GitHub gives up on it
    onwards. See COUNTED_STATUSES and UNRUN_CONCLUSIONS.
    """
    status = run.get('status')
    if status not in COUNTED_STATUSES:
        return False
    if status == 'completed' and run.get('conclusion') in UNRUN_CONCLUSIONS:
        return False
    return True


def newest_qualifying_run(runs, events):
    """The newest run of one of these events which actually ran.

    gh returns runs newest first, but that is not relied on: the newest
    createdAt is taken explicitly, because a watchdog that trusted an
    undocumented ordering would report whatever the API happened to
    hand it.
    """
    candidates = [
        run for run in runs
        if run.get('event') in events and run_actually_ran(run)]
    if not candidates:
        return None
    return max(candidates, key=lambda run: parse_timestamp(run['createdAt']))


def build_report(entries, runs_by_workflow, now, max_age_hours):
    """Return (report text, stale lane names, recovered lane names).

    One line per workflow, so the report says what the verdict was
    measured from rather than only what it was.
    """
    for entry in entries:
        if entry.get('dispatch') not in DISPATCH_MECHANISMS:
            raise RuntimeError(
                '%s names dispatch %r, which '
                'tools/nightly/file-nightly-failure-issue.sh does not accept'
                % (entry['workflow'], entry.get('dispatch')))

    lines = ['Nightly lane staleness, measured at %s'
             % now.strftime('%Y-%m-%dT%H:%M:%SZ'),
             'A lane is stale when its newest %s run of develop is more '
             'than %g hours old.' % ('/'.join(sorted({
                 event for entry in entries for event in entry['events']})),
                 max_age_hours),
             '']
    stale = []
    cron_stale = []
    recovered = []

    def mark(entry):
        stale.extend(entry['lanes'])
        if entry['dispatch'] == 'cron':
            cron_stale.extend(entry['lanes'])

    for entry in entries:
        workflow = entry['workflow']
        run = newest_qualifying_run(
            runs_by_workflow.get(workflow, []), entry['events'])
        if run is None:
            lines.append(
                '%-32s STALE   no %s run of develop has run at all'
                % (workflow, '/'.join(entry['events'])))
            mark(entry)
            continue
        age = (now - parse_timestamp(run['createdAt'])).total_seconds() / 3600
        verdict = 'STALE  ' if age > max_age_hours else 'fresh  '
        if age > max_age_hours:
            mark(entry)
        elif run.get('conclusion') == 'success':
            # Fresh and green: the lane is covering develop again, so
            # whatever its tracking issue says about coverage having
            # stopped is now out of date. The run must have succeeded
            # and the lane's own job must have run green in it. A run
            # red for either lane of a shared workflow leaves both
            # issues open.
            recovered.extend(lanes_that_ran_green(entry, run))
        lines.append(
            '%-32s %s %5.1fh ago  %s (%s)'
            % (workflow, verdict, age, run.get('conclusion') or run['status'],
               run.get('url', 'no url')))
    lines.append('')
    if stale:
        lines.append(
            'Stale: %s. Either the dispatcher has stopped sending these '
            'lanes, or they are being dispatched and never served.'
            % ', '.join(stale))
    else:
        lines.append('Every lane has run recently.')
    # Machine-readable and always present, so the workflow does not have
    # to parse the prose above, and an empty value is a positive "none"
    # rather than a line that failed to match.
    #
    # The second line is a subset of the first: the stale lanes whose
    # schedule lives in this repository rather than in the conductor's
    # target list, which is what the issue's triage advice turns on. A
    # subset rather than a second verdict, so the two lines cannot
    # disagree about whether a lane is stale.
    lines.append('STALE_LANES=%s' % ' '.join(stale))
    lines.append('STALE_CRON_LANES=%s' % ' '.join(cron_stale))
    # Disjoint from STALE_LANES by construction, since a lane is
    # recovered only on a run that is both fresh and a success. Keeping
    # it a third line rather than an inverted reading of the first is
    # what lets "nothing to close" and "nothing to file" be told apart.
    lines.append('RECOVERED_LANES=%s' % ' '.join(recovered))
    return '\n'.join(lines), stale, recovered


def load_runs(args):
    if args.input_file:
        with open(args.input_file) as f:
            loaded = json.load(f)
        if not isinstance(loaded, dict):
            raise RuntimeError('--input-file must hold a JSON object')
        return loaded
    return {entry['workflow']: fetch_runs(entry['workflow'], entry['events'])
            for entry in LANES}


def main():
    args = build_parser().parse_args()

    if args.max_age_hours <= 0:
        fail('FAIL: --max-age-hours must be positive, got %g'
             % args.max_age_hours)

    # The three-way exit contract, enforced structurally rather than
    # only where fail() is called. An unanticipated exception would
    # otherwise reach the interpreter and exit 1, which is the code
    # meaning "a lane is stale", and the workflow would file issues
    # about every lane on the strength of a parse error. fail()'s own
    # SystemExit derives from BaseException, so it passes through with
    # its message intact.
    try:
        now = (parse_timestamp(args.now) if args.now
               else datetime.datetime.now(datetime.timezone.utc))
        runs_by_workflow = load_runs(args)
        report, stale, _recovered = build_report(
            LANES, runs_by_workflow, now, args.max_age_hours)
    except Exception as exc:
        fail('FAIL: unexpected error producing the report: %r' % exc)

    print(report)

    return EXIT_STALE if stale else EXIT_CLEAR


if __name__ == '__main__':
    sys.exit(main())
