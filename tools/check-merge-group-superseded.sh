#!/bin/bash

# Usage: GITHUB_OUTPUT=<path> check-merge-group-superseded.sh
#
# Say whether this merge-group run is building a base the queue has
# already moved past, writing `superseded=true|false` for the jobs whose
# concurrency group is shared across first-attempt queue runs ("Merge
# queue concurrency" in docs/testing.md, #636). Reads GITHUB_EVENT_NAME,
# GITHUB_RUN_ATTEMPT, GITHUB_REPOSITORY, MERGE_GROUP_BASE_SHA and
# MERGE_GROUP_BASE_REF from the event; the ref is the branch the group
# is keyed on, so its tip is the one compared. Sound only while the
# develop ruleset sets max_entries_to_build to 1: a speculative entry is
# built on the one ahead of it, so its base sha is never the branch tip
# and every such run would answer `true`. Pinned by SupersededWiringTestCase.
#
# Fails to `false` on anything it cannot answer, which is what the
# repository did before this existed: the run joins the group and takes
# its chances on arrival order. A wrong `true` would skip the verdicts
# of a run that can still merge.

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

# A sha is exactly 40 lowercase hex characters: a truncated one would
# compare unequal to the real one and read as superseded, the wrong
# direction to be wrong in.
is_sha() {
    [ "${#1}" -eq 40 ] && case "$1" in *[!0-9a-f]*) return 1 ;; esac
}

base_sha="${MERGE_GROUP_BASE_SHA:-}"
base_ref="${MERGE_GROUP_BASE_REF:-}"
if [ -z "${base_sha}" ] || [ -z "${base_ref}" ] \
        || [ -z "${GITHUB_REPOSITORY:-}" ]; then
    echo '[queue-freshness] no base sha, base ref or repository in the' \
         'environment' >&2
    verdict false
fi
if ! is_sha "${base_sha}"; then
    echo "[queue-freshness] base sha '${base_sha}' is not a sha" >&2
    verdict false
fi
case "${base_ref}" in
    refs/heads/?*) branch="${base_ref#refs/heads/}" ;;
    *)
        echo "[queue-freshness] base ref '${base_ref}' is not a branch" >&2
        verdict false ;;
esac

tip="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/heads/${branch}" \
    --jq '.object.sha' 2>/dev/null)" || tip=''
if ! is_sha "${tip}"; then
    echo "[queue-freshness] could not read ${branch}'s tip from the API" >&2
    verdict false
fi

echo "[queue-freshness] this run was built on ${base_sha}"
echo "[queue-freshness] ${branch} is now at ${tip}"
if [ "${tip}" = "${base_sha}" ]; then
    verdict false
fi

echo "[queue-freshness] ${branch} has moved, so GitHub has rebuilt this" \
     'queue entry on the new base and abandoned this run'
verdict true
