#!/bin/bash

# Usage: close-nightly-failure-issue.sh <lane> <run-url>
#
# Close one lane's open `Nightly <lane> lane failing` issue, because
# that lane is running against develop and green again. The inverse of
# tools/file-nightly-failure-issue.sh; "The nightly watchdog" in
# docs/testing.md says why closing is part of the mechanism.
#
# The title is the filer's, byte for byte: the issue this closes is the
# one that script opened, and docs/development.md's release gate greps
# for the same string. A drifted title would not fail here -- it would
# close nothing, which looks exactly like a lane still red -- so a test
# in test_nightly_recovery.py compares what each script searched for.
#
# No open issue is not an error: that is the normal case on almost
# every run, since most nights every lane is green.

set -euo pipefail

lane="${1:-}"
run_url="${2:-}"
if [ -z "${lane}" ] || [ -z "${run_url}" ]; then
    echo "usage: $0 <lane> <run-url>" >&2
    exit 1
fi

# The same validation, and for the same reason, as the filer's: the lane
# becomes part of a gh --search expression and a --jq filter built as
# strings with embedded double quotes, so a name carrying a quote would
# produce a malformed filter rather than an error -- and a lookup that
# fails to match is indistinguishable here from a lane with no open
# issue.
case "${lane}" in
    *[!A-Za-z0-9._-]*)
        echo "ERROR: implausible lane name '${lane}'; lane names are" >&2
        echo '       the literals in the workflows and in' >&2
        echo "       tools/check-nightly-staleness.py's LANES table." >&2
        exit 1 ;;
esac

title="Nightly ${lane} lane failing"

# No pipe: under pipefail a reader that closes early would fail the
# substitution, and a failed close leaves the issue open.
existing=$(gh issue list --state open --search "in:title \"${title}\"" \
    --json number,title \
    --jq "first(.[] | select(.title == \"${title}\")) | .number")

if [ -z "${existing}" ]; then
    echo "No open issue titled '${title}'; nothing to close."
    exit 0
fi

gh issue close "${existing}" --comment "The lane is running against \
develop and green again, so this issue's claim that coverage of develop \
has stopped is out of date. Closed by the nightly watchdog: ${run_url} \
-- that run's nightly-staleness-report artifact names the run it read. \
A lane that stops or breaks again files a new issue under this title."
echo "Closed issue #${existing}."
