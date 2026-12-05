#!/bin/bash

# Usage: file-nightly-failure-issue.sh [--stale] <lane> <run-url>
#
# Called by a lane whose run against develop failed -- a conductor
# periodic dispatch of develop in every case, since none of these lanes
# carries a cron any more, or a dispatch of develop by hand before a
# release. Those runs are load-bearing: the merge queue never re-runs the
# direct-qemu and sf-e2e lanes against the merged tree, and the oVirt and
# OpenStack cloud lanes run nowhere else at all. A red entry in the
# Actions tab alerts nobody, so file or update a tracking issue instead,
# mirroring the fleet's consistency-audit pattern.
# Runs in a repository checkout; gh infers the repository from the git
# remote.
#
# The issue title is derived from the lane alone, deliberately: two
# failures of the same lane in the same period should converge on one
# issue with a comment trail rather than racing to create two.
#
# --stale is the same issue filed for the opposite reason: not a red run
# but no run at all, which nightly-watchdog.yml detects and which has no
# symptom of its own (#793). It changes only the body and the comment,
# never the title, and that is the point of the flag existing rather
# than a second script: docs/development.md's release gate greps for
# these exact titles, and a lane that has stopped and a lane that is
# failing are one problem with that lane, so they belong on one issue.
#
# Best-effort, not guaranteed. The lookup below reads the open-issue
# list and then creates, which is not atomic, and it goes through the
# search index, which lags creation by seconds. Two concurrent
# unattended runs of one lane would have to finish inside that lag, and
# since the crons went those are both workflow_dispatch of develop and
# so share a concurrency group, which means one cancels the other
# before it can file. That narrows the window rather than closing it:
# the lookup is still not atomic, and a cron reintroduced later would
# reopen it, which is what the guards' schedule term is kept for. The
# cost if it does happen is a duplicate issue somebody closes, not lost
# coverage, so it is accepted rather than locked.

set -e

stale=0
if [ "$1" = '--stale' ]; then
    stale=1
    shift
fi

lane="$1"
run_url="$2"
if [ -z "${lane}" ] || [ -z "${run_url}" ]; then
    echo "usage: $0 [--stale] <lane> <run-url>" >&2
    exit 1
fi

title="Nightly ${lane} lane failing"

if [ "${stale}" = '1' ]; then
    comment="Still not running: ${run_url}"
    body="A ${lane} run against develop has not happened recently, which \
tools/check-nightly-staleness.py noticed: ${run_url}

Nothing in this repository schedules this lane. It is dispatched by the \
Shaken Fist conductor's periodic tier, whose target list lives elsewhere, \
so a lane dropped from that list -- or dispatched and never served, which \
GitHub cancels after about a day -- stops covering develop with no red run \
and no issue. That is what this is.

Check that the lane is still in the conductor's target list and that its \
dispatches are being served, then dispatch it on develop by hand to \
confirm it is green. Close this issue when a run against develop has \
completed; the watchdog will reopen the question if it stops again."
else
    comment="Still failing: ${run_url}"
    body="A ${lane} run against develop failed: ${run_url}

Pull request CI never runs this lane against develop itself, so a red
run here means that coverage of develop has stopped. Close this issue
when the lane is green again."
fi

existing=$(gh issue list --state open --search "in:title \"${title}\"" \
    --json number,title \
    --jq ".[] | select(.title == \"${title}\") | .number" | head -1)

if [ -n "${existing}" ]; then
    gh issue comment "${existing}" --body "${comment}"
    echo "Updated existing issue #${existing}."
else
    gh issue create --title "${title}" --body "${body}"
    echo 'Filed a new tracking issue.'
fi
