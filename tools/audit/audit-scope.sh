# shellcheck shell=bash
# shellcheck disable=SC2034  # the results are read by the sourcing scripts
#
# Decides what wave1.sh and wave2-mechanical.sh inspect: which commit ranges,
# and which paths in them. Source it from the repository root.
#
# AUDIT_RANGE and AUDIT_PATHS may be set in the environment to audit work that
# has already merged, which otherwise diffs empty and passes vacuously.
# plan-range.sh derives both.
#
# Sets AUDIT_RANGE, AUDIT_RANGES, AUDIT_RANGE_EXPLICIT, AUDIT_PATHS,
# AUDIT_UNRESOLVED and AUDIT_UNRESOLVED_RANGE. What to do about a range that
# does not resolve is the caller's decision: the two scripts differ on it.

# A fetched PR checkout has only origin/develop, where a bare develop would
# resolve to nothing.
AUDIT_RANGE_EXPLICIT=1
if [ -z "${AUDIT_RANGE:-}" ]; then
    AUDIT_RANGE_EXPLICIT=0
    if git rev-parse --verify develop >/dev/null 2>&1; then
        AUDIT_RANGE="develop...HEAD"
    elif git rev-parse --verify origin/develop >/dev/null 2>&1; then
        AUDIT_RANGE="origin/develop...HEAD"
    else
        AUDIT_RANGE="develop...HEAD"
    fi
fi
AUDIT_PATHS="${AUDIT_PATHS:-}"

# AUDIT_RANGE holds one range, or several separated by whitespace, and
# every diff below is the union of what each one covers. A plan's work
# is what its merges landed, not everything in the span between the
# first and the last: a single contiguous range also contains every
# other commit that touched a file the plan touched, and path scoping
# cannot exclude those, because they are changes to the very paths it
# scopes to. plan-range.sh emits one range per merge for that reason.
#
# Word-split with globbing off, as AUDIT_PATHS is below: a range can
# contain no whitespace, so splitting is the whole of the parsing, but
# `HEAD^{/fix}` must not be expanded against the working tree.
set -f
# shellcheck disable=SC2206  # deliberate split, globbing off
AUDIT_RANGES=($AUDIT_RANGE)
set +f

# Git unions positive pathspecs, so appending a caller's '*.py' to AUDIT_PATHS
# would mean "or any .py in the range" and re-admit the unrelated merges
# AUDIT_PATHS exists to exclude. Scope by path first, then filter by name.
#
# A filename from the range is handed back as a pathspec, so it must survive
# the trip: core.quotePath=false stops git escaping a non-ASCII name into one
# that matches nothing, and an array stops whitespace or a glob in a name
# being split or expanded.

# audit_paths_for <filename-ere> [exclusion pathspec...]
audit_paths_for() {
    local pattern="$1"
    shift
    local -a scope=()
    if [ -n "$AUDIT_PATHS" ]; then
        # AUDIT_PATHS is a space-separated list, so it is deliberately
        # word-split -- but with globbing off, which set -f does
        # without disabling the splitting.
        set -f
        # shellcheck disable=SC2206  # deliberate split, globbing off
        scope=($AUDIT_PATHS)
        set +f
    fi
    local range
    for range in "${AUDIT_RANGES[@]}"; do
        git -c core.quotePath=false diff --name-only "$range" \
            -- "${scope[@]}" "$@"
    done | sort -u | grep -E "$pattern" || true
}

# audit_diff_for <filename-ere> [exclusion pathspec...]
audit_diff_for() {
    local pattern="$1"
    shift
    local -a files=()
    mapfile -t files < <(audit_paths_for "$pattern" "$@")
    [ "${#files[@]}" -gt 0 ] || return 0
    local range
    for range in "${AUDIT_RANGES[@]}"; do
        git -c core.quotePath=false diff "$range" -- "${files[@]}"
    done
}

# Validate both ends of every range. One that does not resolve makes git diff
# print nothing, so the audit would report clean having inspected nothing, or
# silently without one merge's work. An empty list fails for the same reason.
#
# Split at '..' and not at the first '.', which would truncate a dotted ref
# ("v0.5.0..HEAD") to "v0". '%%..*' leaves a single ref untouched.
#
# The flag is separate from the name because the name may be blank.
AUDIT_UNRESOLVED=0
AUDIT_UNRESOLVED_RANGE=''
if [ "${#AUDIT_RANGES[@]}" -eq 0 ]; then
    AUDIT_UNRESOLVED=1
    AUDIT_UNRESOLVED_RANGE="$AUDIT_RANGE"
fi
for range in "${AUDIT_RANGES[@]}"; do
    if ! git rev-parse --verify "${range%%..*}" >/dev/null 2>&1 \
            || ! git rev-parse --verify "${range##*..}" >/dev/null 2>&1; then
        AUDIT_UNRESOLVED=1
        AUDIT_UNRESOLVED_RANGE="$range"
        break
    fi
done
