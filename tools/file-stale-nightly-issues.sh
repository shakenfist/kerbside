#!/bin/bash

# Usage: STALE_LANES='<lane> [<lane> ...]' RUN_URL=<url> \
#            file-stale-nightly-issues.sh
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

# Deliberate word splitting: STALE_LANES is a space-separated list, and
# lane names carry no whitespace (they are the literals passed to
# tools/file-nightly-failure-issue.sh, which the watchdog's tests pin).
# shellcheck disable=SC2086
for lane in ${STALE_LANES}; do
    echo "[stale-nightly] ${lane}"
    "${SCRIPT_DIR}/file-nightly-failure-issue.sh" --stale "${lane}" "${RUN_URL}"
done
