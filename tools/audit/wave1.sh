#!/usr/bin/env bash
# wave1.sh — pre-push audit, mechanical wave (kerbside).
#
# Adapted from shakenfist/ryll/tools/audit/wave1.sh: the lint/test
# gates are tox (flake8 + py3) instead of cargo/docker, and the
# style greps are Python-flavoured.
#
# Exit code:
#   0  all checks passed
#   1  flake8 failed
#   2  py3 test suite failed
#   3  raw print() added in non-test source (logging only)
#   4  bare `except:` added in source
#   6  an explicitly-set AUDIT_RANGE does not resolve
#
# The fatal style checks (3, 4) inspect only lines ADDED relative to
# AUDIT_RANGE (develop...HEAD by default), so pre-existing intentional
# prints (config/logging bootstrap, the kerbside CLI) do not trip
# them. A print() may still be added deliberately if its file carries
# the marker comment `audit-allow-print`.
#
# Usage: tools/audit/wave1.sh   (run from the worktree root)
#
# AUDIT_SKIP_TOX=1 skips the wave 1a tox gates and runs only the
# wave 1b mechanical checks.
#
# AUDIT_RANGE and AUDIT_PATHS may be set in the environment to audit
# an accumulated range instead of a live branch -- a branch whose
# work has already merged to develop otherwise diffs empty and passes
# vacuously. AUDIT_RANGE holds one range or several separated by
# whitespace, and every check below covers the union of them;
# tools/audit/plan-range.sh derives both, one range per merge a plan
# landed. Defaults, unset: AUDIT_RANGE=develop...HEAD, AUDIT_PATHS=''
# (no path restriction) -- today's behaviour exactly.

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

# shellcheck source=tools/audit/audit-scope.sh
. "$SCRIPT_DIR/audit-scope.sh"

# An explicitly-set AUDIT_RANGE that does not resolve is fatal: the operator
# asked for a specific range and would otherwise get a green report over
# nothing. The default range is only advisory.
have_base=1
if [[ "$AUDIT_UNRESOLVED" == "1" ]]; then
    have_base=0
    if [[ "$AUDIT_RANGE_EXPLICIT" == "1" ]]; then
        red "FAIL: AUDIT_RANGE '$AUDIT_UNRESOLVED_RANGE' does not resolve"
        exit 6
    fi
    echo "ADVISORY: cannot resolve '$AUDIT_UNRESOLVED_RANGE'; skipping diff-based style checks"
fi

# AUDIT_SKIP_TOX=1 runs wave 1b alone. The two fatal style checks
# below had never inspected a line for six weeks because nothing
# exercised them; they are only cheaply testable if they can be
# reached without a full tox cycle first. It is also the fast path
# for re-running the mechanical checks while fixing one of them.
#
# The range is resolved above rather than below this block, so a typo'd
# AUDIT_RANGE fails before a tox cycle is spent on it, and so the lint
# gate can be pointed at the audited range.
if [[ "${AUDIT_SKIP_TOX:-0}" != "1" ]]; then
    bold "=== wave 1a: flake8 (tox -eflake8) ==="
    # `tox -eflake8` alone runs flake8wrap.sh with -HEAD, which selects
    # files with `git diff --name-only HEAD~1` and so inspects the last
    # commit of whatever is checked out, whatever AUDIT_RANGE says. In a
    # fresh worktree cut from develop to audit an already-merged plan
    # that is the previous unrelated merge, and the gate reported
    #
    #     No python files in change.
    #       flake8: OK
    #     PASS: flake8
    #
    # over a range holding six Python files and some 970 added lines
    # (#488). It read like a clean result, which is the worst way for a
    # gate to be wrong. Hand it the audited ranges instead.
    flake8_args=(-HEAD)
    if [[ "$have_base" == "1" ]]; then
        flake8_args=(-RANGE "${AUDIT_RANGES[@]}")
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

bold "=== wave 1b: mechanical style checks ==="

if [[ "$have_base" == "1" ]]; then
    # Added .py lines in the diff, excluding tests and generated stubs.
    # The second grep needs -E: in BRE (the default), \+ is the
    # repetition operator, so an unescaped '^\+\+\+' matches any run
    # of leading '+' and strips every added line, not just the
    # '+++ b/<path>' diff headers. -E makes \+ a literal '+'.
    ADDED=$(audit_diff_for '\.py$' ':!*/tests/*' ':!*_pb2*' ':!*_pb2_grpc*' \
        | grep -E '^\+' | grep -vE '^\+\+\+' || true)

    # 1. No raw print() added (logging only). Skip if the changed file
    #    carries the `audit-allow-print` marker.
    PRINT_HITS=$(printf '%s\n' "$ADDED" | grep -E '^\+[[:space:]]*print\(' || true)
    if [[ -n "$PRINT_HITS" ]]; then
        # Only fatal if no changed file opted in via the marker. The
        # candidate list carries the same exclusions as ADDED above,
        # which it did not until a test file that merely mentioned the
        # marker by name was found suppressing the check for a whole
        # diff. A print in an excluded file cannot trip the check in the
        # first place, so such a file can never need the exemption, and
        # letting it grant one turns documenting the marker into
        # disabling the gate.
        MARKED=$(audit_paths_for '\.py$' ':!*/tests/*' ':!*_pb2*' \
                ':!*_pb2_grpc*' \
            | xargs -r grep -l 'audit-allow-print' 2>/dev/null || true)
        if [[ -z "$MARKED" ]]; then
            red "FAIL: raw print() added in non-test source:"
            echo "$PRINT_HITS"
            exit 3
        fi
        # The marker suppresses the check for the whole diff, not just
        # the file carrying it, so name the file that granted the
        # exemption: otherwise a branch that happens to touch a marked
        # file gets no print check at all and the output looks like a
        # clean pass. Narrowing the suppression to the marked file is
        # a fleet-wide change to the audit scripts and is deliberately
        # left upstream; making it visible is not.
        green "PASS (suppressed): print() added, exempted by the marker in:"
        echo "$MARKED"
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

    # 4. Advisory: long lines (>120) added to changed .py files.
    LONG=$(audit_paths_for '\.py$' ':!*_pb2*' \
        | xargs -r awk 'length > 120 {print FILENAME":"NR": "length" chars"}' 2>/dev/null || true)
    if [[ -n "$LONG" ]]; then
        echo "ADVISORY: lines over 120 chars in changed .py files:"
        echo "$LONG" | head -20
    fi

    # 5. Advisory: trailing whitespace added.
    WS=$(printf '%s\n' "$ADDED" | grep -nE '[[:space:]]+$' || true)
    if [[ -n "$WS" ]]; then
        echo "ADVISORY: trailing whitespace on added lines"
    fi
fi

green "PASS: wave 1b mechanical"
echo

bold "=== wave 1 complete ==="
green "all mechanical checks passed; proceed to wave 2 (judgment agents)"
exit 0
