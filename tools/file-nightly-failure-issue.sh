#!/bin/bash

# Usage: file-nightly-failure-issue.sh
#            [--stale [--dispatch conductor|cron] | --broken] \
#            <lane> <run-url>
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
# --dispatch says what stopped, because the lanes do not share a
# dispatcher any more and the triage differs. `conductor` (the default,
# and the four heavy lanes) sends the reader to a target list in another
# repository; `cron` sends them to this repository's own
# .github/workflows/, which is where demo-compose.yml's schedule lives.
# Telling a demo-compose triager to check the conductor's target list
# would be wrong twice over, since that list does not carry the lane.
# The caller knows which is which: tools/check-nightly-staleness.py's
# LANES table carries it, and reports the cron-dispatched subset on its
# own STALE_CRON_LANES line for tools/file-stale-nightly-issues.sh to
# pass through.
#
# --broken is not about a lane at all. It is the watchdog reporting
# itself: check-nightly-staleness.py exited with neither 0 nor 1, so
# there is no verdict and nothing has been filed about any lane. It
# takes a deliberately different title, because a run that crashed is
# not a lane that stopped -- telling the reader to re-dispatch a lane
# would diagnose the wrong fault -- and because `Nightly watchdog
# broken` does not match the `Nightly <lane> lane failing` pattern
# docs/development.md's release gate greps for. The watchdog gates
# nothing, so its own breakage must not block a tag.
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

usage() {
    echo "usage: $0 [--stale [--dispatch conductor|cron] | --broken]" \
         '<lane> <run-url>' >&2
    exit 1
}

mode=failing
dispatch=conductor
while true; do
    case "$1" in
        --stale) mode=stale; shift ;;
        --broken) mode=broken; shift ;;
        --dispatch)
            dispatch="$2"
            case "${dispatch}" in
                conductor|cron) ;;
                *) echo "ERROR: unknown --dispatch '${dispatch}'; expected" \
                        'conductor or cron.' >&2
                   exit 1 ;;
            esac
            shift 2 ;;
        *) break ;;
    esac
done

lane="$1"
run_url="$2"
if [ -z "${lane}" ] || [ -z "${run_url}" ]; then
    usage
fi

# The lane becomes part of a gh --search expression and a --jq filter
# below, both built as strings with embedded double quotes, so a lane
# name carrying a quote would produce a malformed filter rather than an
# error -- and the lookup failing to match is how a duplicate issue gets
# created. Every caller passes a literal from a workflow or from
# tools/check-nightly-staleness.py's LANES table, but the callers are no
# longer all literals in YAML: tools/file-stale-nightly-issues.sh
# reaches this through a word-split environment variable, and that
# loop's own `shellcheck disable` is justified by lane names carrying no
# whitespace. Asserting the property here is what makes that true rather
# than assumed.
case "${lane}" in
    *[!A-Za-z0-9._-]*)
        echo "ERROR: implausible lane name '${lane}'; lane names are" >&2
        echo '       the literals in the workflows and in' >&2
        echo "       tools/check-nightly-staleness.py's LANES table." >&2
        exit 1 ;;
esac

# --dispatch only shapes the --stale body. Accepting it silently
# elsewhere would let a caller believe it had said something.
if [ "${mode}" != 'stale' ] && [ "${dispatch}" != 'conductor' ]; then
    echo 'ERROR: --dispatch is only meaningful with --stale.' >&2
    exit 1
fi

if [ "${mode}" = 'broken' ]; then
    title="Nightly ${lane} broken"
    comment="Still broken: ${run_url}"
    body="A ${lane} run could not produce its report: ${run_url}

This is not news about the lanes it watches. \
tools/check-nightly-staleness.py exited with neither 0 nor 1 -- gh \
missing or unauthenticated, a JSON surprise, a schema change -- so it \
reached no verdict, and no issue has been filed about any lane on the \
strength of this run. The lanes may all be running fine.

Read the nightly-staleness-report artifact on the run above, which is \
uploaded even when the check fails, and fix the check. Close this issue \
when a run has produced a report again."
elif [ "${mode}" = 'stale' ]; then
    title="Nightly ${lane} lane failing"
    comment="Still not running: ${run_url}"
    if [ "${dispatch}" = 'cron' ]; then
        cause="This lane's schedule lives in this repository, in \
.github/workflows/, and the Shaken Fist conductor's target list does \
not carry it. GitHub disables a repository's scheduled workflows after \
60 days without activity and emails the owner rather than failing \
anything, so a disabled cron stops covering develop with no red run and \
no issue. A run cancelled for want of a runner is the same shape by \
another route.

Check that the workflow's schedule is still enabled -- the Actions tab \
says so when it is not -- then dispatch it on develop by hand to \
confirm it is green."
    else
        cause="Nothing in this repository schedules this lane. It is \
dispatched by the Shaken Fist conductor's periodic tier, whose target \
list lives elsewhere, so a lane dropped from that list -- or dispatched \
and never served, which GitHub cancels after about a day -- stops \
covering develop with no red run and no issue. That is what this is.

Check that the lane is still in the conductor's target list and that its \
dispatches are being served, then dispatch it on develop by hand to \
confirm it is green."
    fi
    body="A ${lane} run against develop has not happened recently, which \
tools/check-nightly-staleness.py noticed: ${run_url}

${cause} Close this issue when a run against develop has completed; the \
watchdog will reopen the question if it stops again."
else
    title="Nightly ${lane} lane failing"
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
