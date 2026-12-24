#!/bin/bash

# Usage: GITHUB_OUTPUT=<path> run-nightly-staleness-check.sh <report-path> \
#            [check arguments ...]
#
# Run tools/nightly/check-nightly-staleness.py for nightly-watchdog.yml, keep
# its report, and turn its verdict into the step outputs the filing and
# closing jobs key on. Further arguments pass through to the check,
# which is what lets this be tested against a fixture, not a stub.
#
# This is a script and not a `run:` block for the reason AGENTS.md
# gives: shell in YAML cannot be tested, and for a watchdog whose entire
# job is to be noticed, the parsing between the check and the issues is
# not a part to leave unexercised. A format change that broke the
# STALE_LANES extraction would show up only as a filing job that never
# ran -- silence, from the thing that exists to end it.
#
# The exit contract, which is the check's and is deliberately not
# flattened here:
#
#   0  every lane is fresh, or at least one is stale. Both are
#      successful runs of a working watchdog, and `stale` says which.
#      A stale lane must not fail this job: the filing job keys on the
#      output and broken_monitor keys on failure(). `recovered_lanes`
#      is set either way; one stale lane does not keep another's issue
#      open.
#   2+ the check could not reach a verdict at all. Fail loudly, file
#      nothing about any lane.

set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <report-path> [check arguments ...]" >&2
    exit 1
fi

report="$1"
shift

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -z "${GITHUB_OUTPUT:-}" ]; then
    echo 'ERROR: the verdict would reach no job: GITHUB_OUTPUT is' >&2
    echo '       not set, so the filing jobs would never run.' >&2
    exit 1
fi

# The check's deliberate exit 1 is a verdict, not a failure, so -e must
# not abort on it. PIPESTATUS[0] and not $? because of the tee.
#
# stderr is redirected into the report as well, and that is not tidiness.
# On the broken path the check prints its diagnosis to stderr and no
# report at all, so the nightly-staleness-report artifact -- which the
# `Nightly watchdog broken` issue body sends its reader to, on exactly
# that run -- was uploaded empty, and the one thing worth reading was
# only in the step log. tee still passes it through to the log, so
# nothing is lost there. A verdict run writes nothing to stderr (the
# check captures gh's), so the report's machine-readable last three lines
# are unaffected -- and the extraction below refuses a report whose
# markers have gone missing rather than reading past them.
set +e
"${SCRIPT_DIR}/check-nightly-staleness.py" "$@" 2>&1 | tee "${report}"
status=${PIPESTATUS[0]}
set -e

case "${status}" in
    0) echo "stale=false" >> "${GITHUB_OUTPUT}" ;;
    1) echo "stale=true" >> "${GITHUB_OUTPUT}" ;;
    *) echo "check-nightly-staleness.py could not run (exit ${status})" >&2
       exit "${status}" ;;
esac

# The check's last three lines, so the filing job does not parse the
# report's prose. All are always printed, so an empty value is a
# positive "no stale lanes" rather than a line that failed to match.
# STALE_CRON_LANES is a subset of STALE_LANES and chooses the issue's
# triage advice; the anchored patterns keep the two apart.
# RECOVERED_LANES is disjoint from STALE_LANES and drives the closing
# job, which is why it is read here and not inferred from `stale`: "no
# lane is stale" and "a lane has gone green again" are different
# verdicts, and only the second should close an issue.
emit() {
    local key="$1"
    local marker="$2"
    local value

    # An absent marker is not an empty one. sed prints nothing for
    # either, so without this a report that stopped carrying the line --
    # a format change, a truncated report -- would be read as "no stale
    # lanes" and file nothing while the verdict said otherwise. That is
    # the silence this whole workflow exists to end, so it is the
    # broken-watchdog path rather than a quiet default.
    if ! grep -q "^${marker}=" "${report}"; then
        echo "ERROR: the report carries no ${marker}= line; the check" >&2
        echo "       and this parser have diverged." >&2
        exit 2
    fi

    # tail -1 because this writes one GITHUB_OUTPUT key. Without it a
    # report that somehow carried the marker twice would write a
    # multi-line value, and the extra lines are read as further
    # key=value pairs rather than as a parse failure -- the output
    # injection shape. One match is the only shape the check produces;
    # this makes more than one impossible rather than unlikely.
    value="$(sed -n "s/^${marker}=//p" "${report}" | tail -1)"

    # Lane names are the literals in check-nightly-staleness.py's LANES
    # table, space separated. Anything else means the report format and
    # this parser have diverged, which is a broken watchdog and not news
    # about a lane, so it takes the exit-2 path: better no verdict than
    # a verdict assembled out of something unrecognised.
    #
    # Checked word by word, with the same character class
    # tools/nightly/file-nightly-failure-issue.sh validates its lane argument
    # against. The value is about to become an environment variable that
    # tools/nightly/file-stale-nightly-issues.sh deliberately word-splits, so
    # splitting it here is testing what will really happen to it.
    #
    # shellcheck disable=SC2086
    for lane in ${value}; do
        case "${lane}" in
            *[!A-Za-z0-9._-]*)
                echo "ERROR: ${marker} holds an implausible lane list:" >&2
                echo "       '${value}'" >&2
                exit 2 ;;
        esac
    done

    echo "${key}=${value}" >> "${GITHUB_OUTPUT}"
}

emit lanes STALE_LANES
emit cron_lanes STALE_CRON_LANES
emit recovered_lanes RECOVERED_LANES
