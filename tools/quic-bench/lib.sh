# shellcheck shell=bash
#
# Sourceable helpers for tools/quic-bench/run-bench.sh.
#
# This file exists so the guards below can be tested. run-bench.sh is not
# sourceable as written and must not become so: its outer half re-executes
# itself under `unshare -rn` and its matrix runs at file scope, so sourcing it
# runs the whole bench. Extracting the pure functions is the only way to reach
# them from a test, which kerbside/tests/unit/tools/test_quic_bench_guards.py does.
# Issue #724.
#
# Nothing here may have a side effect at source time, or the test harness
# becomes a bench run.
#
# One thing deliberately NOT shared: normalise_loss lives here for run-bench.sh
# only. tools/shaped-link/run-matrix.sh carries the same regex inline, and the
# two rigs building their qdisc lines independently is a cross-check the 0%
# control cell depends on -- an earlier audit declined sharing the setup for
# exactly that reason. The test holds both to one table of cases without
# holding them to one implementation, which is the property that was wanted.

# Timestamped progress to stderr, so it interleaves with the bench's own output
# rather than landing in a redirected results file.
log() { echo "[$(date -u +%H:%M:%S)] $*" >&2; }

# The number of arguments, used to count a space-separated list under
# deliberate word splitting.
count_words() { echo "$#"; }

# A loss field of "0.0" or "0.00" is the same unshaped control as "0". Reduce
# it to "0" so the qdisc gets no loss term at all and the cell is named
# "-0pct" rather than "-0.0pct". Anything else is passed through untouched,
# including a value that is not a number: validating it is not this function's
# job, and tc will refuse it with a better message than a regex would.
normalise_loss() {
    if [[ "$1" =~ ^0+(\.0*)?$ ]]; then
        echo 0
    else
        echo "$1"
    fi
}

# Refuse a directory the keys must not be written into or under: one this user
# does not own, or one anybody but this user can write -- the group counts,
# because a shared measurement host has a shared group and group write is the
# same pre-creation and symlink exposure as world write. `openssl req -nodes`
# writes the keys unencrypted, and mkdir -p accepts whatever is already at the
# path, so under a writable parent another local user can pre-create the
# directory as a symlink and read the keys where it points.
#
# Only the two directories the run writes into are checked, not every ancestor:
# a measurement host keeps its checkout under a shared, sometimes mode-777
# parent, and an ancestor another user can write is a compromise of the whole
# checkout rather than something this script can narrow.
require_private_dir() {
    local dir="$1" mode
    # `test -O` follows symlinks, so a symlink has to be refused on its own
    # before the ownership test below can mean anything.
    if [ -L "${dir}" ]; then
        echo "ERROR: ${dir} is a symlink; refusing to write the run's TLS material through it." >&2
        exit 1
    fi
    if [ ! -e "${dir}" ]; then
        return 0
    fi
    if [ ! -O "${dir}" ]; then
        echo "ERROR: ${dir} is not owned by this user; refusing to use it." >&2
        echo "       Remove it, or set WORKDIR to a path you own." >&2
        exit 1
    fi
    # Read the mode through stat and check stat's exit status: a `find -perm`
    # probe that errors prints nothing, which is indistinguishable from a pass.
    if ! mode="$(stat -c '%a' "${dir}" 2>/dev/null)"; then
        echo "ERROR: cannot read the permissions of ${dir}; refusing to run there." >&2
        exit 1
    fi
    # stat prints three digits for a plain directory and four for a setgid one,
    # so pad to four before indexing rather than matching the end of the string:
    # the group bits are then always the third digit and the other bits the
    # fourth. 2, 3, 6 and 7 all carry write in an octal digit.
    while [ "${#mode}" -lt 4 ]; do
        mode="0${mode}"
    done
    local writers=''
    [[ "${mode:2:1}" =~ [2367] ]] && writers='its group'
    [[ "${mode:3:1}" =~ [2367] ]] && writers="${writers:+${writers} and }any local user"
    if [ -n "${writers}" ]; then
        echo "ERROR: ${dir} (mode ${mode}) is writable by ${writers}; refusing to put the" >&2
        echo "       run's TLS material there. Remove the write bits, or set WORKDIR to a" >&2
        echo "       private path." >&2
        exit 1
    fi
}

# Create a directory and its mode in one step, then check the result again.
# mkdir -p accepts whatever is already at the path, so on its own it writes
# through a symlink planted between require_private_dir above and this call;
# re-checking afterwards closes that window.
make_private_dir() {
    local dir="$1" mode="$2"
    # shellcheck disable=SC2174  # deliberate: the deepest directory is the one
    # holding the keys, and any ancestor this creates is already out of scope
    # for the same reason require_private_dir does not walk them.
    mkdir -m "${mode}" -p "${dir}"
    require_private_dir "${dir}"
}

# How many cells the matrix has: one per profile, loss and congestion
# controller.
cell_count() {
    local profiles="$1" losses="$2" ccs="$3"
    # shellcheck disable=SC2086  # deliberate splitting: space-separated lists
    echo $(( $(count_words ${profiles}) * $(count_words ${losses}) \
             * $(count_words ${ccs}) ))
}

# The default lifetime of the client namespace's holder, in seconds.
#
# Two arms per repeat of every cell plus the single GSO control run, each
# already capped at DURATION + 120 by its own timeout, plus 300 seconds for
# link setup, TLS generation and per-run server startup -- then doubled for
# headroom. The budget is fixed, not extended: a host slow enough to exceed
# even the doubled estimate does lose the namespace mid-matrix. What the
# doubling buys is headroom, and what run_arm's liveness check buys is that
# exceeding the budget stops the run with an error instead of filling the
# remaining cells with empty repeats, because every client command runs
# through nsenter into this namespace and the matrix loop swallows a failed
# arm.
ns_ttl_default() {
    local cells="$1" repeats="$2" duration="$3"
    echo $(( 2 * (300 + (cells * repeats * 2 + 1) * (duration + 120)) ))
}
