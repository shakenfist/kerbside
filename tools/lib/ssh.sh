# shellcheck shell=bash
#
# Sourceable helper for the lane scripts that reach a CI guest over ssh.
#
# No side effect at source time: the unit test sources this file.

# set_ssh_opts KEY [OPTION...]
#
# Set the SSH_OPTS array for ssh and scp to a throwaway CI guest. Host keys
# are not checked because each guest is new. BatchMode and ConnectTimeout stop
# an unreachable guest turning a diagnostics step into a prompt or a hang.
#
# SSH_EXTRA_OPTS is appended word split, so one environment variable can carry
# several options. That is how these scripts are run against a guest off a
# runner.
set_ssh_opts() {
    local key="$1"
    shift
    local -a extra=()
    read -r -a extra <<< "${SSH_EXTRA_OPTS:-}"
    # shellcheck disable=SC2034  # read by the script that sources this file
    SSH_OPTS=(-i "${key}" -o StrictHostKeyChecking=no
              -o UserKnownHostsFile=/dev/null -o BatchMode=yes
              -o ConnectTimeout=10 "$@" "${extra[@]}")
}
