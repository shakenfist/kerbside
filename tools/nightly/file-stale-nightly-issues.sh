#!/bin/bash

# Usage: STALE_LANES='<lane> [<lane> ...]' RUN_URL=<url> \
#            [CRON_LANES='<lane> ...'] file-stale-nightly-issues.sh
#
# File or update one tracking issue per lane that nightly-watchdog.yml
# found stale. A loop rather than one issue listing every lane, because
# the title is what docs/development.md's release gate greps for and
# what the lane's own failures converge on, so a lane's staleness has to
# land on that lane's issue.
#
# This exists as a script rather than a workflow step because AGENTS.md
# asks for anything over a few lines to live in tools/ -- and because a
# loop in YAML cannot be tested, which for a watchdog whose whole job is
# to be noticed matters more than usual.
#
# An empty STALE_LANES is an error, not a no-op: the workflow runs this
# only when the check reported stale lanes, so nothing to do here means
# the verdict and the lane list disagree, and silently succeeding would
# file nothing while reporting that it had.
#
# CRON_LANES is check-nightly-staleness.py's STALE_CRON_LANES line: the
# subset of STALE_LANES whose schedule lives in this repository. It
# chooses which triage advice the issue carries, and it is optional
# because an empty one is the ordinary case.
#
# One lane's filing failing does not abandon the rest. A transient gh
# failure on the first lane used to abort the loop under set -e, and for
# a watchdog that may report two lanes from one dead dispatch, losing
# the second report is the failure mode it exists to prevent. Failures
# are collected and the job still goes red at the end, naming the lanes
# it could not file.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -z "${RUN_URL:-}" ]; then
    echo "ERROR: RUN_URL is not set; the issue would name no run." >&2
    exit 1
fi

if [ -z "${STALE_LANES:-}" ]; then
    echo "ERROR: STALE_LANES is empty, but this ran, so the staleness" >&2
    echo "       check reported at least one stale lane. The verdict and" >&2
    echo "       the lane list have disagreed; fix the check rather than" >&2
    echo "       filing nothing." >&2
    exit 1
fi

failed=''

# Deliberate word splitting: STALE_LANES is a space-separated list, and
# lane names carry no whitespace (they are the literals passed to
# tools/nightly/file-nightly-failure-issue.sh, which the watchdog's tests pin).
# shellcheck disable=SC2086
for lane in ${STALE_LANES}; do
    dispatch=conductor
    # shellcheck disable=SC2086
    for cron_lane in ${CRON_LANES:-}; do
        if [ "${cron_lane}" = "${lane}" ]; then
            dispatch=cron
            break
        fi
    done

    echo "[stale-nightly] ${lane} (dispatch: ${dispatch})"
    if ! "${SCRIPT_DIR}/file-nightly-failure-issue.sh" --stale \
            --dispatch "${dispatch}" "${lane}" "${RUN_URL}"; then
        echo "ERROR: could not file the stale issue for ${lane}." >&2
        failed="${failed} ${lane}"
    fi
done

if [ -n "${failed}" ]; then
    echo "ERROR: failed to file stale issues for:${failed}" >&2
    exit 1
fi
