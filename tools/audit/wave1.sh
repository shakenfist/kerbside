#!/usr/bin/env bash
# wave1.sh — pre-push audit, mechanical wave (kerbside).
#
# Usage: tools/audit/wave1.sh
#
# AUDIT_RANGE says which commits to audit: PUSH-AUDIT.md describes it.
# AUDIT_SKIP_TOX=1 skips the tox gates, to reach the style checks quickly.
#
# Exit status: 0 if every check passed, and otherwise
#   1  flake8 failed
#   2  py3 test suite failed
#   3  raw print() added in non-test source (logging only)
#   4  bare `except:` added in source
#   5  could not reach the repository root
#   6  the audit range is bad, could not be read, or holds no commits

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT" || exit 5

# The system tox rejects non-boolean FORCE_COLOR values (e.g. "3");
# normalise it so the tox invocations below are robust.
export FORCE_COLOR=1

red() { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
bold() { printf '\033[1m%s\033[0m\n' "$*"; }

# A failed read leaves nothing to search, which would pass every check.
unreadable() {
    red "FAIL: could not read the audited range"
    exit 6
}

# shellcheck source=tools/audit/audit-range.sh
. "$SCRIPT_DIR/audit-range.sh"
audit_range_resolve || exit 6

if [[ "${AUDIT_SKIP_TOX:-0}" != "1" ]]; then
    bold "=== wave 1a: flake8 (tox -eflake8) ==="
    # Always say what to lint. With no arguments, tox -eflake8 reads the last
    # commit of whatever is checked out, which need not be audited work at all.
    if ((${#AUDIT_RANGE_MEMBERS[@]})); then
        flake8_args=(-RANGE "${AUDIT_RANGE_MEMBERS[@]}")
    else
        mapfile -d '' -t flake8_args < <(git ls-files -z -- '*.py' ':!*_pb2*')
        wait "$!" || unreadable
    fi
    if ! tox -eflake8 -- "${flake8_args[@]}"; then
        red "FAIL: flake8"
        exit 1
    fi
    green "PASS: flake8"
    echo

    bold "=== wave 1a: unit tests (tox -epy3) ==="
    if ! tox -epy3; then
        red "FAIL: py3 tests"
        exit 2
    fi
    green "PASS: py3 tests"
    echo
fi

if ((${#AUDIT_RANGE_MEMBERS[@]})); then
    bold "=== wave 1b: mechanical style checks ==="

    # Tests and generated stubs may print. The marker below is looked for in
    # the same files, because one that cannot fail needs no exemption.
    SOURCE=('*.py' ':!*/tests/*' ':!*_pb2*')

    # Only added lines, so that the prints already in the tree (the config and
    # logging bootstrap, the kerbside CLI) do not fail. The second grep needs
    # -E: in a basic expression \+ repeats, and would drop every added line.
    DIFF=$(audit_range_diff -- "${SOURCE[@]}") || unreadable
    ADDED=$(grep -E '^\+' <<< "$DIFF" | grep -vE '^\+\+\+' || true)

    # 1. No raw print() added (logging only), unless a changed file carries
    #    the `audit-allow-print` marker.
    PRINT_HITS=$(printf '%s\n' "$ADDED" | grep -E '^\+[[:space:]]*print\(' || true)
    if [[ -n "$PRINT_HITS" ]]; then
        mapfile -d '' -t files < <(audit_range_files "${SOURCE[@]}")
        wait "$!" || unreadable
        MARKED=()
        for file in "${files[@]}"; do
            content=$(audit_range_show "$file") || unreadable
            [[ "$content" != *audit-allow-print* ]] || MARKED+=("$file")
        done
        if ((${#MARKED[@]} == 0)); then
            red "FAIL: raw print() added in non-test source:"
            echo "$PRINT_HITS"
            exit 3
        fi
        # The marker suppresses the check for the whole range and not just
        # its own file, so name the file: a branch that happens to touch a
        # marked file would otherwise look like a clean pass.
        green "PASS (suppressed): print() added, exempted by the marker in:"
        printf '%s\n' "${MARKED[@]}"
    else
        green "PASS: no raw print() added"
    fi

    # 2. No bare `except:` added.
    BARE_EXCEPT=$(printf '%s\n' "$ADDED" | grep -E '^\+[[:space:]]*except[[:space:]]*:' || true)
    if [[ -n "$BARE_EXCEPT" ]]; then
        red "FAIL: bare 'except:' added:"
        echo "$BARE_EXCEPT"
        exit 4
    fi
    green "PASS: no bare except added"

    # 3. Advisory: `except Exception` added without an obvious re-raise
    #    or logged message nearby (heuristic; verify in wave 2a).
    BROAD=$(printf '%s\n' "$ADDED" | grep -E '^\+[[:space:]]*except Exception' || true)
    if [[ -n "$BROAD" ]]; then
        echo "ADVISORY: 'except Exception' added (confirm each re-raises or logs):"
        echo "$BROAD"
    fi

    # 4. Advisory: long lines (>120) in changed .py files, tests included.
    mapfile -d '' -t files < <(audit_range_files '*.py' ':!*_pb2*')
    wait "$!" || unreadable
    LONG=()
    for file in "${files[@]}"; do
        content=$(audit_range_show "$file") || unreadable
        while read -r found; do
            LONG+=("$file:$found")
        done < <(awk 'length > 120 {print NR": "length" chars"}' <<< "$content")
    done
    if ((${#LONG[@]})); then
        echo "ADVISORY: lines over 120 chars in changed .py files:"
        printf '%s\n' "${LONG[@]:0:20}"
    fi

    # 5. Advisory: trailing whitespace added.
    WS=$(printf '%s\n' "$ADDED" | grep -nE '[[:space:]]+$' || true)
    if [[ -n "$WS" ]]; then
        echo "ADVISORY: trailing whitespace on added lines"
    fi

    green "PASS: wave 1b mechanical"
    echo
fi

bold "=== wave 1 complete ==="
if ! audit_range_summary; then
    red "FAIL: no commits were audited"
    exit 6
fi
green "all mechanical checks passed; proceed to wave 2 (judgment agents)"
exit 0
