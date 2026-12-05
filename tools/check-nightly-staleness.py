#!/usr/bin/env python3

"""Notice when a nightly lane has stopped running at all.

Every nightly lane in this repository reports its own failures: a red
run calls tools/file-nightly-failure-issue.sh, which files or updates a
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

**The event is filtered.** `--branch develop` alone is not enough for a
workflow that also runs on push to develop: a push run is a different
mode of the same lane (demo-compose.yml builds the checkout on push and
the released package on its cron) and would mask a dead nightly
indefinitely. Each lane therefore names the events whose runs are
evidence that the *nightly* ran.

**A queued run is not evidence.** A dispatch that never gets a runner
sits queued for about a day and is then cancelled, and a cancelled run
makes `failure()` false, so it files nothing either -- which is the
second shape #793 describes. Counting it as a run would let a lane
starved of runners look fresh forever, so only a run which reached
`in_progress` or `completed` counts.

Usage:
    tools/check-nightly-staleness.py [--max-age-hours N]
        [--input-file PATH] [--now ISO8601]

Exit codes follow tools/check-pypi-storage.py, and the distinction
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
# only know about one of them. kerbside/tests/unit/test_nightly_watchdog.py
# holds every name here against the arguments the workflows really pass
# to tools/file-nightly-failure-issue.sh.
#
# One workflow carries two lanes: functional-tests.yml runs both cloud
# matrices from one dispatch, so if the dispatch stops, both stop, and
# both issues should be filed.
LANES = [
    {
        'workflow': 'functional-tests.yml',
        'events': ['workflow_dispatch'],
        'lanes': ['oVirt', 'OpenStack'],
    },
    {
        'workflow': 'proxmox-functional.yml',
        'events': ['workflow_dispatch'],
        'lanes': ['proxmox'],
    },
    {
        'workflow': 'direct-qemu-functional.yml',
        'events': ['workflow_dispatch'],
        'lanes': ['direct-qemu'],
    },
    {
        'workflow': 'sf-e2e-functional.yml',
        'events': ['workflow_dispatch'],
        'lanes': ['sf-e2e'],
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
    {
        'workflow': 'demo-compose.yml',
        'events': ['schedule', 'workflow_dispatch'],
        'lanes': ['demo-compose'],
    },
]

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

# Enough to find a dispatch under any number of pushes to develop on the
# same workflow, and small enough to stay one API page.
RUN_LIMIT = 50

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


def fetch_runs(workflow):
    """The newest runs of one workflow against develop, as gh reports them."""
    command = [
        'gh', 'run', 'list',
        '--workflow', workflow,
        '--branch', 'develop',
        '--limit', str(RUN_LIMIT),
        '--json', 'event,status,conclusion,createdAt,url',
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=120)
    except OSError as exc:
        raise RuntimeError('could not run gh: %r' % (exc,))
    except subprocess.TimeoutExpired:
        raise RuntimeError('gh run list timed out for %s' % workflow)
    if completed.returncode != 0:
        raise RuntimeError(
            'gh run list failed for %s (exit %d): %s'
            % (workflow, completed.returncode, completed.stderr.strip()))
    try:
        runs = json.loads(completed.stdout)
    except ValueError as exc:
        raise RuntimeError(
            'gh run list did not return JSON for %s: %r' % (workflow, exc))
    if not isinstance(runs, list):
        raise RuntimeError(
            'gh run list returned %s, not a list, for %s'
            % (type(runs).__name__, workflow))
    return runs


def newest_qualifying_run(runs, events):
    """The newest run of one of these events which actually ran.

    gh returns runs newest first, but that is not relied on: the newest
    createdAt is taken explicitly, because a watchdog that trusted an
    undocumented ordering would report whatever the API happened to
    hand it.
    """
    candidates = [
        run for run in runs
        if run.get('event') in events
        and run.get('status') in COUNTED_STATUSES]
    if not candidates:
        return None
    return max(candidates, key=lambda run: parse_timestamp(run['createdAt']))


def build_report(entries, runs_by_workflow, now, max_age_hours):
    """Return (report text, stale lane names).

    One line per workflow, so the report says what the verdict was
    measured from rather than only what it was.
    """
    lines = ['Nightly lane staleness, measured at %s'
             % now.strftime('%Y-%m-%dT%H:%M:%SZ'),
             'A lane is stale when its newest %s run of develop is more '
             'than %g hours old.' % ('/'.join(sorted({
                 event for entry in entries for event in entry['events']})),
                 max_age_hours),
             '']
    stale = []
    for entry in entries:
        workflow = entry['workflow']
        run = newest_qualifying_run(
            runs_by_workflow.get(workflow, []), entry['events'])
        if run is None:
            lines.append(
                '%-32s STALE   no %s run of develop has run at all'
                % (workflow, '/'.join(entry['events'])))
            stale.extend(entry['lanes'])
            continue
        age = (now - parse_timestamp(run['createdAt'])).total_seconds() / 3600
        verdict = 'STALE  ' if age > max_age_hours else 'fresh  '
        if age > max_age_hours:
            stale.extend(entry['lanes'])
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
    lines.append('STALE_LANES=%s' % ' '.join(stale))
    return '\n'.join(lines), stale


def load_runs(args):
    if args.input_file:
        with open(args.input_file) as f:
            loaded = json.load(f)
        if not isinstance(loaded, dict):
            raise RuntimeError('--input-file must hold a JSON object')
        return loaded
    return {entry['workflow']: fetch_runs(entry['workflow'])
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
        report, stale = build_report(
            LANES, runs_by_workflow, now, args.max_age_hours)
    except Exception as exc:
        fail('FAIL: unexpected error producing the report: %r' % exc)

    print(report)

    return EXIT_STALE if stale else EXIT_CLEAR


if __name__ == '__main__':
    sys.exit(main())
