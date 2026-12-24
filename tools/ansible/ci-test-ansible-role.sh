#!/bin/bash
#
# ci-test-ansible-role.sh -- test the shakenfist.kerbside collection's kerbside
# role against localhost, without root, one script for each entry point.
#
#     tools/ansible/ci-test-ansible-role.sh [NAME...]
#
# NAME is a role-test/test-NAME.sh, each of which says what it proves; the
# default is all of them. They share nothing, so they run at the same time.
# ansible-playbook, openssl and python3 must be on PATH. Set KEEP_WORK=1 to
# keep each script's temporary directory, and every run's log in it.

set -euo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/role-test"

names=("$@")
if [ "${#names[@]}" -eq 0 ]; then
    for script in "${TESTS}"/test-*.sh; do
        name="${script##*/test-}"
        names+=("${name%.sh}")
    done
fi
for name in "${names[@]}"; do
    if [ ! -x "${TESTS}/test-${name}.sh" ]; then
        echo "There is no ${TESTS}/test-${name}.sh to run" >&2
        exit 2
    fi
done

OUT="$(mktemp -d "${TMPDIR:-/tmp}/ci-test-ansible-role.XXXXXX")"
pids=()
printed=0
cleanup() {
    # An interrupted run has logs the wait loop never reached; show them.
    for ((j = printed; j < ${#names[@]}; j++)); do
        echo "=== ${names[j]} (interrupted, last 100 lines) ===" >&2
        tail -n 100 "${OUT}/${names[j]}" >&2 2> /dev/null || true
    done
    # Only an interrupted run has any left, and each removes its own
    # temporary directory when told to stop.
    [ "${#pids[@]}" -eq 0 ] || kill "${pids[@]}" 2> /dev/null || true
    rm -rf "${OUT}"
}
trap cleanup EXIT
# bash does not run an EXIT trap for a signal which kills it.
trap 'exit 130' INT
trap 'exit 143' TERM

for name in "${names[@]}"; do
    "${TESTS}/test-${name}.sh" > "${OUT}/${name}" 2>&1 &
    pids+=("$!")
done

failed=()
for i in "${!names[@]}"; do
    wait "${pids[i]}" || failed+=("${names[i]}")
    unset 'pids[i]'
    cat "${OUT}/${names[i]}"
    printed=$((i + 1))
done

if [ "${#failed[@]}" -gt 0 ]; then
    echo "kerbside role: FAILED: ${failed[*]}" >&2
    exit 1
fi
echo "kerbside role: all of it passed (${names[*]}, ${SECONDS}s)"
