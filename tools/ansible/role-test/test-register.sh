#!/bin/bash
#
# register waits on exactly the Shaken Fist sources, refuses signing keys which
# could not verify a token, decides a restart from the state it recorded last
# time, and records that state only once the wait has passed. It runs without
# its migration and its units, which need MariaDB and systemd.

set -euo pipefail

# shellcheck source=tools/ansible/role-test/harness.sh
. "$(dirname "${BASH_SOURCE[0]}")/harness.sh"

# restart_decision: what register's own report said about restarting on the
# last run, lower cased, or the empty string if it did not report.
restart_decision() {
    local decision
    decision="$(sed -n 's/.*restart_needed=\([A-Za-z]*\) .*/\1/p' \
        "${LAST_LOG}" | tail -1)"
    printf '%s' "${decision,,}"
}

# The readiness check's runuser, a stub on PATH: it records its arguments,
# one a line, and answers as kerbside-ready.py would for keys fetched a
# minute from now whose set can verify a token, so the first check passes.
# A case which wants another answer writes it to ${WORK}/ready-output, one
# line, and removes it afterwards.
STUB_BIN="${WORK}/stub-bin"
mkdir -p "${STUB_BIN}"
cat > "${STUB_BIN}/runuser" << EOF
#!/bin/sh
printf '%s\n' "\$@" > '${WORK}/runuser-args'
if [ -f '${WORK}/ready-output' ]; then
    cat '${WORK}/ready-output'
else
    echo "{\"errored\": false, \"fetched_at\": \$((\$(date +%s) + 60)), \"keys_usable\": true}"
fi
EOF
chmod +x "${STUB_BIN}/runuser"

# bootstrap makes this, and register records what it deployed in it.
mkdir -p "${STATE}"

# run_register [extra vars file...]: register without the migration and the
# units, against the stub runuser. Returns its status. The deployed-state
# marker is removed first, so each case starts from a host which has never
# reached readiness; KEEP_STATE=1 leaves it, which is how the restart
# decision and the marker itself are exercised.
run_register() {
    [ -n "${KEEP_STATE:-}" ] || rm -f "${STATE}/.deployed-state.sha256"
    rm -f "${WORK}/runuser-args"
    local rc=0
    PATH="${STUB_BIN}:${PATH}" ANSIBLE_SKIP_TAGS=kerbside-database,kerbside-services \
        run_ansible "${WORK}/register.yml" \
        "$(write_vars register '{"kerbside_desired_state": "desired-state-1",
          "kerbside_ready_retries": 2}')" "$@" || rc=$?
    return "${rc}"
}

case_17_readiness() {
    CURRENT_CASE='case 17: register waits on every Shaken Fist source, and only those'
    VERBOSITY=-vvv run_register "${MULTI_VARS}" || fail 'register failed'
    [ -f "${WORK}/runuser-args" ] || fail 'register did not run the readiness check'
    local expected
    expected="$(printf '%s\n' -u "$(id -un)" -- "${VENV}/bin/python" \
        "${STATE}/bin/kerbside-ready.py" sf sf2)"
    [ "$(cat "${WORK}/runuser-args")" = "${expected}" ] \
        || fail "the readiness check was run as: $(tr '\n' ' ' < "${WORK}/runuser-args")"
    grep -qx 'desired-state-1' "${STATE}/.deployed-state.sha256" \
        || fail 'register did not record the desired state once ready'

    CURRENT_CASE='case 17: register waits on no signing keys without a Shaken Fist source'
    VERBOSITY=-vvv run_register "${NO_SF_VARS}" || fail 'register failed'
    [ ! -e "${WORK}/runuser-args" ] || fail 'register ran the readiness check with no Shaken Fist source'
    assert_output_has 'No source is of type shakenfist, so there are no console token signing'
    grep -qx 'desired-state-1' "${STATE}/.deployed-state.sha256" \
        || fail 'register did not record the desired state once ready'

    # A fetch is not proof that the fetched keys could verify a token: the
    # document Shaken Fist published may not carry the kid it signs with,
    # and then every console token is rejected while the deploy passes
    # (#620). Each of these is a fetch this deploy would have accepted.
    local fetched
    fetched="$(($(date +%s) + 60))"

    CURRENT_CASE='case 17: register refuses a fetched key set which cannot verify a token'
    echo "{\"errored\": false, \"fetched_at\": ${fetched}, \"keys_usable\": false}" \
        > "${WORK}/ready-output"
    if run_register "${MULTI_VARS}"; then
        fail 'register succeeded although a stored key set cannot verify a token'
    fi
    assert_output_has 'cannot verify a console token minted now'
    # And says false, not null: the two have different remedies, and a
    # default which forgave every falsy value once made them one.
    assert_output_has 'keys_usable=False'
    [ ! -e "${STATE}/.deployed-state.sha256" ] \
        || fail 'register recorded the desired state although the keys are unusable'

    CURRENT_CASE='case 17: register refuses a key set it could not judge'
    echo "{\"errored\": false, \"fetched_at\": ${fetched}, \"keys_usable\": null}" \
        > "${WORK}/ready-output"
    if run_register "${MULTI_VARS}"; then
        fail 'register succeeded although no key set was judged'
    fi
    assert_output_has 'keys_usable=null'

    # The restart decision, and the marker it reads, were exercised by no
    # rootless case: every run started by deleting the marker and the
    # services tag was skipped, so register was only ever seen deciding to
    # restart a host which had never deployed (#625). The services
    # themselves still need the nightly lane; what is covered here is the
    # decision and the record it rests on.
    CURRENT_CASE='case 17: register restarts a host which has never reached readiness'
    rm -f "${WORK}/ready-output"
    run_register "${MULTI_VARS}" || fail 'register failed'
    [ "$(restart_decision)" = true ] \
        || fail "register decided restart_needed=$(restart_decision) with no recorded state"
    grep -qx 'desired-state-1' "${STATE}/.deployed-state.sha256" \
        || fail 'register did not record the desired state once ready'

    CURRENT_CASE='case 17: register restarts nothing when the recorded state is the desired one'
    KEEP_STATE=1 run_register "${MULTI_VARS}" || fail 'register failed'
    [ "$(restart_decision)" = false ] \
        || fail "register decided restart_needed=$(restart_decision) for an unchanged deployment"
    grep -qx 'desired-state-1' "${STATE}/.deployed-state.sha256" \
        || fail 'register changed the recorded state although nothing changed'

    CURRENT_CASE='case 17: register restarts when the desired state has changed'
    KEEP_STATE=1 run_register "${MULTI_VARS}" \
        "$(write_vars register-changed '{"kerbside_desired_state": "desired-state-2"}')" \
        || fail 'register failed'
    [ "$(restart_decision)" = true ] \
        || fail "register decided restart_needed=$(restart_decision) for a changed desired state"
    grep -qx 'desired-state-2' "${STATE}/.deployed-state.sha256" \
        || fail 'register did not record the new desired state'

    # The marker is what the decision rests on, so a deploy which never
    # reaches readiness must leave it alone: otherwise the next deploy reads
    # it, decides nothing changed, and leaves Kerbside running old code.
    CURRENT_CASE='case 17: register records nothing when the readiness wait fails'
    echo '{"errored": false, "fetched_at": 1.0, "keys_usable": true}' \
        > "${WORK}/ready-output"
    if KEEP_STATE=1 run_register "${MULTI_VARS}" \
        "$(write_vars register-unreached '{"kerbside_desired_state": "desired-state-3"}')"
    then
        fail 'register succeeded although the keys were never fetched'
    fi
    grep -qx 'desired-state-2' "${STATE}/.deployed-state.sha256" \
        || fail 'register recorded a desired state it never reached readiness for'
    rm -f "${WORK}/ready-output"

    CURRENT_CASE='case 17: register reads a readiness answer it cannot parse as not ready'
    echo '{"errored": false, "fetched_at": 1, "keys_usable": true, "unexpected": 1}' \
        > "${WORK}/ready-output"
    if run_register "${MULTI_VARS}"; then
        fail 'register succeeded although the readiness check answered something else'
    fi
    assert_output_has 'did not fetch the console token signing keys'
    rm -f "${WORK}/ready-output"
}

case_17_readiness
finish register 'Require config to have run first'
