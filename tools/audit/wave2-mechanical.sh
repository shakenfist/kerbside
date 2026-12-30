#!/usr/bin/env bash
# wave2-mechanical.sh — pre-push audit, scriptable parts of wave 2 (kerbside).
#
# Reports findings as plain text, and never fails because of one. Read the
# output and decide what to fix, then spawn the judgment agents (2a
# code-quality, 2b tests, 2c docs, 2d security).
#
# Usage: tools/audit/wave2-mechanical.sh
#
# AUDIT_RANGE says which commits to audit: PUSH-AUDIT.md describes it.
#
# Exit status: 0 if everything was reported, and otherwise
#   5  could not reach the repository root
#   6  the audit range is bad, could not be read, or holds no commits

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT" || exit 5

bold() { printf '\033[1m%s\033[0m\n' "$*"; }

# A failed read leaves nothing to search, which reads as "(none)".
unreadable() {
    echo "FAIL: could not read the audited range" >&2
    exit 6
}

# Not `command | head || echo "(none)"`: that takes head's status, so the
# fallback never runs.
report() {
    if [[ -n "$1" ]]; then echo "$1"; else echo "(none)"; fi
    echo
}

# The paths the range touched, deleted ones included.
touched() {
    audit_range_diff --name-only -- "$@"
}

# shellcheck source=tools/audit/audit-range.sh
. "$SCRIPT_DIR/audit-range.sh"
audit_range_resolve || exit 6
# Every report below reads the range, so without one there is nothing to run.
if ((${#AUDIT_RANGE_MEMBERS[@]} == 0)); then
    echo "FAIL: no commits were audited" >&2
    exit 6
fi

PY_DIFF=$(audit_range_diff -- '*.py') || unreadable

bold "=== wave 2a: TODO / FIXME / HACK / XXX in changed files ==="
mapfile -d '' -t files < <(audit_range_files '*.py')
wait "$!" || unreadable
HITS=''
for file in "${files[@]}"; do
    content=$(audit_range_show "$file") || unreadable
    found=$(grep -nH --label="$file" -E '\b(TODO|FIXME|HACK|XXX)\b' <<< "$content" \
        | grep -v 'docs/plans/' || true)
    HITS+="${found:+${HITS:+$'\n'}$found}"
done
report "$HITS"

bold "=== wave 2a: new # noqa annotations in changed files ==="
HITS=$(grep -E '^\+.*# noqa' <<< "$PY_DIFF" || true)
report "$HITS"

bold "=== wave 2b: new test count vs python files changed ==="
NEW_TESTS=$(grep -cE '^\+[[:space:]]*def test_' <<< "$PY_DIFF" || true)
echo "new test_ functions: $NEW_TESTS"
CHANGED=$(touched '*.py' ':!*_pb2*') || unreadable
NEW_PY=$(sort -u <<< "$CHANGED" | grep -c . || true)
echo "python files changed (excl. generated pb2): $NEW_PY"
echo

bold "=== wave 2c: doc files touched in changed set ==="
DOCS=$(touched README.md ARCHITECTURE.md AGENTS.md docs) || unreadable
if [[ -n "$DOCS" ]]; then
    sort -u <<< "$DOCS"
else
    echo "WARNING: no documentation files touched. Did the changes merit doc updates?"
fi
echo

bold "=== wave 2d: security smoke ==="
echo "new broad 'except Exception' blocks (review: re-raise or logged?):"
HITS=$(grep -nE '^\+[[:space:]]*except Exception' <<< "$PY_DIFF" | head -20 || true)
report "$HITS"

echo "new assert statements in non-test code (stripped under python -O):"
DIFF=$(audit_range_diff -- '*.py' ':!*/tests/*') || unreadable
HITS=$(grep -nE '^\+[[:space:]]*assert ' <<< "$DIFF" | head -20 || true)
report "$HITS"

echo "dependency changes (pyproject.toml / bindep.txt) — surface for security review:"
DIFF=$(audit_range_diff -- pyproject.toml bindep.txt) || unreadable
HITS=$(grep -E '^[+-]' <<< "$DIFF" | grep -viE '^[+-]{3} ' | head -40 || true)
report "$HITS"

echo "new alembic revisions — surface for migration review:"
CHANGED=$(touched 'kerbside/migrations/versions/*.py') || unreadable
report "$(sort -u <<< "$CHANGED")"

bold "=== wave 2 mechanical complete ==="
audit_range_summary || exit 6
echo
echo "now spawn agents for the judgment-needing parts:"
echo "  2a: code quality / missed abstractions / DB lifecycle"
echo "  2b: test coverage"
echo "  2c: doc accuracy vs code intent"
echo "  2d: security review (input validation, auth, tickets, TLS, SQL, audit)"
exit 0
