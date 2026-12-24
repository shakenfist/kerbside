#!/bin/bash

# Usage: RECOVERED_LANES=<lanes> RUN_URL=<url> \
#            close-nightly-failure-issues.sh
#
# Close the `Nightly <lane> lane failing` issue of every lane that is
# running and green again: the closing half of the mechanism
# tools/nightly/file-nightly-failure-issue.sh opens, and why it has to exist is
# in "The nightly watchdog" in docs/testing.md.
#
# Called by nightly-watchdog.yml with the check's RECOVERED_LANES line.
# A script and not a `run:` block for the reason
# tools/nightly/file-stale-nightly-issues.sh gives: a loop in YAML cannot be
# tested. Best-effort per lane, as the filing side is -- one lane's
# failure must not abandon the rest -- going red at the end so that the
# failure is not silent.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -z "${RUN_URL:-}" ]; then
    echo 'ERROR: RUN_URL is not set, so the comment would name no run.' >&2
    exit 1
fi

if [ -z "${RECOVERED_LANES:-}" ]; then
    echo "ERROR: RECOVERED_LANES is empty, but this ran, so the check" >&2
    echo "       reported at least one recovered lane. The verdict and" >&2
    echo "       the lane list have disagreed; fix the check rather than" >&2
    echo "       closing nothing." >&2
    exit 1
fi

failed=''

# Deliberate word splitting: RECOVERED_LANES is a space-separated list,
# and lane names carry no whitespace -- they are the literals in
# tools/nightly/check-nightly-staleness.py's LANES table, which
# tools/nightly/run-nightly-staleness-check.sh validates character by character
# before it ever reaches this environment variable.
# shellcheck disable=SC2086
for lane in ${RECOVERED_LANES}; do
    echo "[recovered-nightly] ${lane}"
    if ! "${SCRIPT_DIR}/close-nightly-failure-issue.sh" "${lane}" "${RUN_URL}"; then
        echo "ERROR: could not close the tracking issue for ${lane}." >&2
        failed="${failed} ${lane}"
    fi
done

if [ -n "${failed}" ]; then
    echo "ERROR: failed to close tracking issues for:${failed}" >&2
    exit 1
fi
