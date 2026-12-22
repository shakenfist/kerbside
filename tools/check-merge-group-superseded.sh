#!/bin/bash

# Usage: GITHUB_OUTPUT=<path> check-merge-group-superseded.sh
#
# Say whether this merge-group run is building a base the queue has
# already moved past, writing `superseded=true|false` for the jobs whose
# concurrency group is shared across first-attempt queue runs. Why they
# share one, and why arrival order makes that a race, is in "Merge queue
# concurrency" in docs/testing.md (#636). It reads GITHUB_EVENT_NAME,
# GITHUB_RUN_ATTEMPT, GITHUB_REPOSITORY and MERGE_GROUP_BASE_SHA, which
# the workflow passes from the event.
#
# Fails to `false` on anything it cannot answer -- no gh, no token, an
# API error, a missing base sha -- which is what the repository did
# before this existed: the run joins the group and takes its chances on
# arrival order. A wrong `true` would skip the verdicts of a run that
# can still merge.

set -uo pipefail

verdict() {
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        echo "superseded=$1" >> "${GITHUB_OUTPUT}"
    fi
    echo "superseded=$1"
    exit 0
}

# Only first attempts share a group: a re-run keys on github.ref and
# displaces nobody, and its base sha is stale by design, since a re-run
# keeps the original event payload. Skipping its jobs would report a
# re-run as green having checked nothing.
if [ "${GITHUB_EVENT_NAME:-}" != 'merge_group' ] \
        || [ "${GITHUB_RUN_ATTEMPT:-1}" != '1' ]; then
    echo "[queue-freshness] ${GITHUB_EVENT_NAME:-no event}" \
         "attempt ${GITHUB_RUN_ATTEMPT:-1}: not a first-attempt queue run"
    verdict false
fi

base_sha="${MERGE_GROUP_BASE_SHA:-}"
if [ -z "${base_sha}" ] || [ -z "${GITHUB_REPOSITORY:-}" ]; then
    echo '[queue-freshness] no base sha or repository in the environment' >&2
    verdict false
fi

tip="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/heads/develop" \
    --jq '.object.sha' 2>/dev/null)" || tip=''
case "${tip}" in
    *[!0-9a-f]*|'')
        echo "[queue-freshness] could not read develop's tip from the API" >&2
        verdict false ;;
esac

echo "[queue-freshness] this run was built on ${base_sha}"
echo "[queue-freshness] develop is now at    ${tip}"
if [ "${tip}" = "${base_sha}" ]; then
    verdict false
fi

echo "[queue-freshness] develop has moved, so GitHub has rebuilt this" \
     'queue entry on the new base and abandoned this run'
verdict true
