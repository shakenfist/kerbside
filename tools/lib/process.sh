# shellcheck shell=bash
#
# Sourceable helpers for the scripts that start daemons, wait for them to
# answer and stop them again: tools/direct-qemu/ and tools/demo/.
#
# No side effect at source time: the unit test sources this file.

# wait_until TIMEOUT PID COMMAND [ARG...]
#
# Poll COMMAND until it succeeds. Returns 0 when it does, 1 when TIMEOUT
# seconds pass first, and 2 as soon as process PID has exited, since a
# process that is gone will never become ready. Pass an empty PID when there
# is no process to watch.
#
# It prints nothing: which logs explain a failure is the caller's knowledge.
# Under `set -e`, take the status with `|| rc=$?`.
wait_until() {
    local timeout="$1" pid="$2"
    shift 2
    local deadline=$(( $(date +%s) + timeout ))
    while true; do
        if "$@"; then
            return 0
        fi
        if [ -n "${pid}" ] && ! kill -0 "${pid}" 2>/dev/null; then
            return 2
        fi
        if [ "$(date +%s)" -ge "${deadline}" ]; then
            return 1
        fi
        sleep 0.5
    done
}

# True when something on this host accepts TCP connections on PORT.
port_is_open() {
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# wait_for_port PORT TIMEOUT [PID], with wait_until's return codes.
wait_for_port() {
    wait_until "$2" "${3:-}" port_is_open "$1"
}

# wait_for_socket PATH TIMEOUT [PID], with wait_until's return codes.
wait_for_socket() {
    wait_until "$2" "${3:-}" test -S "$1"
}

# stop_pid_file LABEL PIDFILE [GRACE]
#
# SIGTERM the process PIDFILE names, SIGKILL it if it outlives GRACE seconds
# (default 2), and remove the pidfile. Never fails, and an absent, empty or
# stale pidfile is not an error, so a teardown can call it unconditionally.
stop_pid_file() {
    local label="$1" pidfile="$2" grace="${3:-2}"
    local tag="${0##*/}"
    tag="${tag%.sh}"
    if [ -z "${pidfile}" ] || [ ! -f "${pidfile}" ]; then
        return 0
    fi

    local pid
    pid="$(cat "${pidfile}" 2>/dev/null || true)"
    rm -f "${pidfile}" || true
    if [ -z "${pid}" ]; then
        return 0
    fi
    if ! kill -0 "${pid}" 2>/dev/null; then
        echo "[${tag}] ${label} (pid ${pid}) already gone"
        return 0
    fi

    echo "[${tag}] sending SIGTERM to ${label} (pid ${pid})"
    kill -TERM "${pid}" 2>/dev/null || true
    local deadline=$(( $(date +%s) + grace ))
    while kill -0 "${pid}" 2>/dev/null; do
        if [ "$(date +%s)" -ge "${deadline}" ]; then
            echo "[${tag}] sending SIGKILL to ${label} (pid ${pid})"
            kill -KILL "${pid}" 2>/dev/null || true
            return 0
        fi
        sleep 0.2
    done
}

# launch_ryll VV SOCKET STDOUT STDERR PIDFILE TIMEOUT [ARG...]
#
# Start ryll headless on VV and wait for its control socket. Sets RYLL_PID,
# writes PIDFILE, and has wait_until's return codes. RYLL_BIN overrides the
# binary, and STDOUT and STDERR may be the same file. The caller reports a
# failure and stops ryll.
#
# --verbose is not optional: ryll ignores RUST_LOG, and without it a failed
# channel connect is swallowed as "Connection task completed".
#
# ryll exits, unlinking the socket, the moment its SPICE connection ends, so
# a return of 2 can mean "connected and died" as well as "never connected".
launch_ryll() {
    local vv="$1" socket="$2" stdout="$3" stderr="$4" pidfile="$5" timeout="$6"
    shift 6
    # A socket left by an earlier ryll would read as ready at once.
    rm -f "${socket}"
    : > "${stdout}"
    : > "${stderr}"
    "${RYLL_BIN:-ryll}" --verbose --headless --file "${vv}" \
        --control-socket "${socket}" "$@" >> "${stdout}" 2>> "${stderr}" &
    RYLL_PID=$!
    printf '%d' "${RYLL_PID}" > "${pidfile}"
    wait_for_socket "${socket}" "${timeout}" "${RYLL_PID}"
}

# find_ovmf
#
# Set OVMF_CODE and OVMF_VARS to the host's UEFI firmware; fails when there is
# none. The 4M pair comes first because it is what Sextant tests its release
# artifacts against. The single combined image some Debian configurations ship
# is the last resort.
find_ovmf() {
    local pair
    for pair in \
            '/usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_VARS_4M.fd' \
            '/usr/share/OVMF/OVMF_CODE.fd /usr/share/OVMF/OVMF_VARS.fd' \
            '/usr/share/ovmf/OVMF.fd /usr/share/ovmf/OVMF.fd'; do
        read -r OVMF_CODE OVMF_VARS <<< "${pair}"
        if [ -f "${OVMF_CODE}" ] && [ -f "${OVMF_VARS}" ]; then
            return 0
        fi
    done
    echo 'ERROR: OVMF firmware not found; install the ovmf package' >&2
    return 1
}
