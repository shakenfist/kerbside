# shellcheck shell=bash
# shellcheck disable=SC2034  # much of this is read by the sourcing scripts
#
# What the kerbside role's test scripts share: a temporary directory laid out
# as a Kerbside host, the certificates, sources and secrets the cases use, and
# the functions which run an entry point and check what it did. Unlike
# tools/lib, sourcing this does all of that setup.
#
# It needs no root: the role's paths and owners are variables, pointed here at
# the temporary directory and the invoking user. Pass secrets with -e @file,
# never -e key=value: ansible echoes command line extra vars at -v and above.

set -euo pipefail

ROLE_TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${ROLE_TEST_DIR}/../../.." && pwd)"
COLLECTION_DIR="${REPO_ROOT}/ansible"

CURRENT_CASE='setup'
LAST_LOG=''

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ansible-role-test.XXXXXX")"
trap '[ -n "${KEEP_WORK:-}" ] || rm -rf "${WORK}"' EXIT
# bash does not run an EXIT trap for a signal which kills it.
trap 'exit 143' TERM

fail() {
    echo "FAIL [${CURRENT_CASE}]: $*" >&2
    if [ -n "${LAST_LOG}" ] && [ -f "${LAST_LOG}" ]; then
        echo "---- last 40 lines of ${LAST_LOG##*/} ----" >&2
        tail -n 40 "${LAST_LOG}" >&2
    fi
    exit 1
}

need() {
    command -v "$1" > /dev/null || fail "$1 not found on PATH: $2"
}

need ansible-playbook 'install ansible-core (the sanity job gets it with ansible-lint)'
need openssl 'install the openssl package'
need python3 'install python3'

# The interpreter itself, not a pyenv shim or a symlink into a virtualenv:
# the wrapper below must reach the same site-packages.
PY="$(python3 -c 'import sys; print(sys.executable)')"
"${PY}" -c 'import cryptography, yaml' 2> /dev/null \
    || fail "${PY} cannot import cryptography and yaml, which config's helper scripts need"

mkdir -p "${WORK}/collections/ansible_collections/shakenfist" "${WORK}/logs" \
    "${WORK}/ansible-tmp" "${WORK}/vars"
ln -s "${COLLECTION_DIR}" "${WORK}/collections/ansible_collections/shakenfist/kerbside"

# An empty config, so neither a developer's ~/.ansible.cfg nor an
# installed copy of the collection changes what runs.
: > "${WORK}/ansible.cfg"
export ANSIBLE_CONFIG="${WORK}/ansible.cfg"
export ANSIBLE_COLLECTIONS_PATH="${WORK}/collections"
export ANSIBLE_COLLECTIONS_SCAN_SYS_PATH=false
export ANSIBLE_LOCAL_TEMP="${WORK}/ansible-tmp"
export ANSIBLE_REMOTE_TMP="${WORK}/ansible-tmp"
export ANSIBLE_NOCOLOR=1
export ANSIBLE_STDOUT_CALLBACK=default

# The role's directories, as config would find them on a Kerbside host.
CONF="${WORK}/etc/kerbside"
PKI="${CONF}/pki"
STATE="${WORK}/srv/kerbside"
VENV="${WORK}/venv"
UNITS="${WORK}/units"
OVERRIDE="${WORK}/override"
mkdir -p "${PKI}" "${VENV}/bin" "${UNITS}" "${OVERRIDE}" "${WORK}/certs"

# The virtualenv's Python. A wrapper rather than a symlink: a symlink to a
# virtualenv's python, from outside it, loses that virtualenv's packages.
# PYTHONPATH carries this checkout's kerbside package, because a real
# Kerbside virtualenv has Kerbside installed in it and the checks the role
# runs with this Python read it: kerbside-check-ini.py asks the installed
# config.py which settings exist, and passes over the names it cannot read.
cat > "${VENV}/bin/python" << EOF
#!/bin/sh
PYTHONPATH='${REPO_ROOT}' exec '${PY}' "\$@"
EOF
chmod +x "${VENV}/bin/python"

# ca NAME SUBJECT: a self-signed CA, as ${WORK}/certs/NAME-{key,cert}.pem.
ca() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "${WORK}/certs/$1-key.pem" -out "${WORK}/certs/$1-cert.pem" \
        -days 30 -subj "$2" 2> /dev/null || fail "openssl could not make the CA $1"
}

# cert NAME SUBJECT CA_NAME [SERIAL]: a certificate for SUBJECT signed by
# CA_NAME, as ${WORK}/certs/NAME-{key,cert}.pem. The key is made once, so the
# same subject with another serial is a renewal.
cert() {
    local name="$1" subject="$2" ca_name="$3" serial="${4:-1}"
    if [ ! -f "${WORK}/certs/${name}-key.pem" ]; then
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
            -out "${WORK}/certs/${name}-key.pem" 2> /dev/null \
            || fail "openssl could not make the key for ${name}"
    fi
    openssl req -new -key "${WORK}/certs/${name}-key.pem" -subj "${subject}" \
        -out "${WORK}/certs/${name}.csr" 2> /dev/null \
        || fail "openssl could not make the request for ${name}"
    openssl x509 -req -in "${WORK}/certs/${name}.csr" \
        -CA "${WORK}/certs/${ca_name}-cert.pem" -CAkey "${WORK}/certs/${ca_name}-key.pem" \
        -set_serial "${serial}" -days 30 -out "${WORK}/certs/${name}-cert.pem" 2> /dev/null \
        || fail "openssl could not sign the certificate for ${name}"
}

# The proxy CA and certificate, installed under kerbside_pki_dir by the
# default names, and a second pair for the operator override paths, with a
# subject of its own so a render can be told apart. The CAs a Shaken Fist
# cluster and an oVirt engine serve are a third and a fourth.
ca proxy-ca '/O=Kerbside Test/CN=Kerbside Test Proxy CA'
cert proxy '/O=Kerbside Test/CN=console.example.com' proxy-ca
cp "${WORK}/certs/proxy-cert.pem" "${PKI}/server-cert.pem"
cp "${WORK}/certs/proxy-cert.pem" "${WORK}/certs/proxy-cert-first.pem"
cp "${WORK}/certs/proxy-key.pem" "${PKI}/server-key.pem"
cp "${WORK}/certs/proxy-ca-cert.pem" "${PKI}/ca-cert.pem"
ca override-ca '/O=Operator/CN=Operator Proxy CA'
cert override '/C=AU/O=Operator, Inc./CN=vdi.example.org' override-ca
cp "${WORK}/certs/override-cert.pem" "${OVERRIDE}/cert.pem"
cp "${WORK}/certs/override-key.pem" "${OVERRIDE}/key.pem"
cp "${WORK}/certs/override-ca-cert.pem" "${OVERRIDE}/ca.pem"
ca sf-ca '/O=Shaken Fist/CN=Shaken Fist Test SPICE CA'
ca ovirt-ca '/O=oVirt/CN=oVirt Test Engine CA'
ca pve-ca '/O=Proxmox/CN=Proxmox VE Test CA'

URL='https://console.example.com:13002/kerbside/'
FQDN='console.example.com'
# The secrets: one password for each source type which has one -- a
# Proxmox source's is an API token's secret -- a static console's ticket,
# the seed and the SQL URL's password. The seed is exactly
# 32 characters, validate's minimum. The SQL URL's password carries a %,
# which the INI keeps as written; its distinctive part is what the output is
# searched for, so that a doubled copy is found too.
#
# Each of these is credential shaped on purpose, so each is a finding for
# the credential scan: add one here and add it to .gitleaks.toml's
# allowlist too, which kerbside/tests/unit/tools/test_gitleaks_config.py checks.
# Whether gitleaks reports a given value is not something reading it tells
# you, so the rule is every value rather than the ones it catches today.
SYSTEM_KEY='kb-system-key-Vt7qL2mXc9Rw'
SF2_KEY='kb-second-cluster-Hp3sW8dQ'
OVIRT_PASSWORD='ovirt-pw-Zr6kN1vB4tYe'
OPENSTACK_PASSWORD='openstack-pw-Ld9xF2cM7qUa'
PROXMOX_TOKEN_SECRET='pve-token-Qv7mB2sX9jLd'
STATIC_TICKET='spice-ticket-Gw5jR8nT3hKo'
KEYSTONE_PASSWORD='keystone-pw-Tn4bX7sQ2vHe'
SEED='seed-Jk4pW8zN2bQ6vT1yH5cR9mD3fL7'
SQL_SECRET='sql-pw-Xq8Tz3LmPw'
SQL_URL="mysql+pymysql://kerbside:pw%25${SQL_SECRET}@db.example.com/kerbside"
INDEX_SECRET='index-pw-Wm6rK3tZ8cYb'
[ "${#SEED}" -eq 32 ] || fail "the test seed is ${#SEED} characters, not 32"
SECRETS=("${SYSTEM_KEY}" "${SF2_KEY}" "${OVIRT_PASSWORD}" "${OPENSTACK_PASSWORD}"
    "${PROXMOX_TOKEN_SECRET}" "${STATIC_TICKET}" "${KEYSTONE_PASSWORD}" "${SEED}" "${SEED:0:31}"
    "${SQL_SECRET}" "${INDEX_SECRET}")

SF_CA_FILE="${WORK}/certs/sf-ca-cert.pem"

# A CA as a Shaken Fist cluster serves it, fixed rather than generated so
# that the Shaken Fist deployment case can compare a render with the text the
# role produced before it took any source. It is never parsed as a
# certificate.
FIXED_CA='-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUS2VyYnNpZGUgZXF1aXZhbGVuY2UgdGVzdCBDQTAKBggq
hkjOPQQDAjAvMRQwEgYDVQQKDAtTaGFrZW4gRmlzdDEXMBUGA1UEAwwORXF1aXZh
-----END CERTIFICATE-----
'

# The vars files every case builds on, which write-vars.py makes from its
# environment:
#
#   * common.json, given to every run: a valid configuration, as a Kerbside
#     host co-located with a Shaken Fist node sees it, with one Shaken Fist
#     source, using the loopback API, and Shaken Fist's reserved ports.
#   * multi.json: one source of every type, and a second Shaken Fist source,
#     each carrying a secret, and between them every optional field a driver
#     or Kerbside's API reads, so that validate is seen to accept each one.
#   * no-sf.json: an oVirt and a static source, and no kerbside_url.
#   * shakenfist.json: Shaken Fist's deployment with the fixed CA.
URL="${URL}" FQDN="${FQDN}" SYSTEM_KEY="${SYSTEM_KEY}" SF2_KEY="${SF2_KEY}" \
    OVIRT_PASSWORD="${OVIRT_PASSWORD}" OPENSTACK_PASSWORD="${OPENSTACK_PASSWORD}" \
    PROXMOX_TOKEN_SECRET="${PROXMOX_TOKEN_SECRET}" \
    STATIC_TICKET="${STATIC_TICKET}" SEED="${SEED}" SQL_URL="${SQL_URL}" \
    SF_CA_FILE="${SF_CA_FILE}" OVIRT_CA_FILE="${WORK}/certs/ovirt-ca-cert.pem" \
    PVE_CA_FILE="${WORK}/certs/pve-ca-cert.pem" \
    FIXED_CA="${FIXED_CA}" CONF="${CONF}" STATE="${STATE}" VENV="${VENV}" \
    REPO_ROOT="${REPO_ROOT}" \
    UNITS="${UNITS}" USER_NAME="$(id -un)" GROUP_NAME="$(id -gn)" \
    "${PY}" "${ROLE_TEST_DIR}/write-vars.py" "${WORK}"
MULTI_VARS="${WORK}/vars/multi.json"
NO_SF_VARS="${WORK}/vars/no-sf.json"
OVIRT_ONLY_VARS="${WORK}/vars/ovirt-only.json"
OPENSTACK_ONLY_VARS="${WORK}/vars/openstack-only.json"
SF_VARS="${WORK}/vars/shakenfist.json"

# role_playbook NAME ENTRY_POINT [REPORT...]: a playbook which runs one of
# the role's entry points, and then reports each REPORT, a debug message, on
# a line of its own for the script to read.
role_playbook() {
    local name="$1" entry="$2"
    shift 2
    {
        printf -- "---\n- name: Run the kerbside role's %s entry point\n" "${entry}"
        printf '  hosts: localhost\n  connection: local\n  gather_facts: false\n'
        printf '  tasks:\n    - name: Run %s\n' "${entry}"
        printf '      ansible.builtin.include_role:\n'
        printf '        name: shakenfist.kerbside.kerbside\n'
        printf '        tasks_from: %s\n' "${entry}"
        local report
        for report in "$@"; do
            printf '\n    - name: Report\n      ansible.builtin.debug:\n'
            printf '        msg: "%s"\n' "${report}"
        done
    } > "${WORK}/${name}.yml"
}

role_playbook validate validate
# config, then the desired state it computed and the files that went into
# it.
role_playbook config config \
    'DESIRED_STATE={{ kerbside_desired_state }}' \
    "DESIRED_FILES={{ kerbside_config_stats.results | map(attribute='item') | join('|') }}"
role_playbook bootstrap bootstrap 'CODE_HASH={{ kerbside_code_hash }}'
role_playbook register register

# write_vars NAME JSON: an extra vars file for one run.
write_vars() {
    echo "$2" > "${WORK}/vars/$1.json"
    echo "${WORK}/vars/$1.json"
}

START="${SECONDS}"
RUNS=0
# run_ansible PLAYBOOK [extra vars file...]: run a playbook against localhost
# into a fresh log, at ${VERBOSITY} if that is set, leaving the PLAY RECAP's
# changed= and skipped= counts in CHANGED and SKIPPED. Returns its status.
# COMMON_VARS replaces common.json as the first extra vars file.
run_ansible() {
    local playbook="$1"
    shift
    local args=(-e "@${COMMON_VARS:-${WORK}/common.json}")
    local f
    for f in "$@"; do
        args+=(-e "@${f}")
    done
    if [ -n "${VERBOSITY:-}" ]; then
        args+=("${VERBOSITY}")
    fi
    RUNS=$((RUNS + 1))
    LAST_LOG="${WORK}/logs/run-${RUNS}.log"
    local rc=0
    ansible-playbook -i localhost, -c local -e ansible_become=false \
        "${args[@]}" "${playbook}" < /dev/null > "${LAST_LOG}" 2>&1 || rc=$?
    CHANGED="$(sed -n 's/^localhost .* changed=\([0-9]*\) .*/\1/p' "${LAST_LOG}")"
    SKIPPED="$(sed -n 's/^localhost .* skipped=\([0-9]*\) .*/\1/p' "${LAST_LOG}")"
    return "${rc}"
}

# validate_passes / config_passes [extra vars file...]: expect success.
validate_passes() {
    run_ansible "${WORK}/validate.yml" "$@" || fail 'validate failed'
}

# config_passes also leaves the desired state in DESIRED, and the files
# hashed into it, |-separated, in DESIRED_FILES.
config_passes() {
    run_ansible "${WORK}/config.yml" "$@" || fail 'config failed'
    DESIRED="$(sed -n 's/.*"msg": "DESIRED_STATE=\([0-9a-f]\{64\}\)".*/\1/p' "${LAST_LOG}")"
    [ -n "${DESIRED}" ] || fail 'config did not report a desired state'
    DESIRED_FILES="$(sed -n 's/.*"msg": "DESIRED_FILES=\(.*\)".*/\1/p' "${LAST_LOG}")"
}

# validate_fails / config_fails PATTERN [extra vars file...]: expect a failure
# whose output matches the extended regex PATTERN.
validate_fails() {
    local pattern="$1"
    shift
    if run_ansible "${WORK}/validate.yml" "$@"; then
        fail "validate succeeded, expected a failure matching '${pattern}'"
    fi
    grep -qE -- "${pattern}" "${LAST_LOG}" || fail "the failure does not match '${pattern}'"
}

config_fails() {
    local pattern="$1"
    shift
    if run_ansible "${WORK}/config.yml" "$@"; then
        fail "config succeeded, expected a failure matching '${pattern}'"
    fi
    grep -qE -- "${pattern}" "${LAST_LOG}" || fail "the failure does not match '${pattern}'"
}

# ini_has [--absent TEXT] [--after KEY] KEY=VALUE...: kerbside.ini must hold
# these; check-ini.py says what the options mean.
ini_has() {
    local out
    out="$("${PY}" "${ROLE_TEST_DIR}/check-ini.py" "${CONF}/kerbside.ini" "$@" 2>&1)" || fail "${out}"
}

assert_output_has() {
    grep -qF -- "$1" "${LAST_LOG}" || fail "the ansible output lacks '$1'"
}

assert_output_lacks() {
    if grep -qF -- "$1" "${LAST_LOG}"; then
        fail "the ansible output contains '$1'"
    fi
}

# Every validate case's distinctive message names its refusal; a run which
# failed for some other reason too, or never reached the role, must not pass
# for it.
assert_validate_refused() {
    grep -q '^localhost .* failed=1 ' "${LAST_LOG}" || fail 'the run did not fail exactly one task'
    grep -qE '^(fatal: \[localhost\]: FAILED!|failed: \[localhost\] \(item=)' "${LAST_LOG}" \
        || fail 'no task failed on localhost'
}

# The configurations checks.yml refuses, which validate and bootstrap are
# both held to: case 2 and case 18 hand them to validate, case 21 to
# bootstrap. One file each, so neither case can be given a configuration the
# other is not (#725).
CLIENTS_MISSING_TYPE_VARS="$(write_vars clients-missing-type '{"kerbside_source_client_packages": {
  "ovirt": [], "openstack": [], "proxmox": [], "static": []}}')"
CLIENTS_NO_DIRECTORY_VARS="$(write_vars clients-no-directory '{"kerbside_source_client_packages": {
  "shakenfist": [{"package": "shakenfist-client"}],
  "ovirt": [], "openstack": [], "proxmox": [], "static": []}}')"
CLIENT_PACKAGE_REMOVED_VARS="$(write_vars client-package-removed \
    '{"kerbside_client_package": "shakenfist-client==0.8.3"}')"
EXTRA_NOT_SCALAR_VARS="$(write_vars extra-not-scalar '{"kerbside_extra_settings": {
  "firewall_permitted_channels": ["main", "display"],
  "log_verbose": {"on": true}, "console_token_duration": 120}}')"
EXTRA_NULL_VARS="$(write_vars extra-null '{"kerbside_extra_settings": {
  "keystone_auth_url": null, "log_verbose": true}}')"

# case_19_secrets MARKER: MARKER is a line only this script's entry point
# writes, and it must appear in a verbose run's log.
case_19_secrets() {
    CURRENT_CASE='case 19: no secret reaches the ansible output'
    LAST_LOG=''
    # A must-not-appear search over logs which no longer cover the entry point
    # passes for the wrong reason, so prove both that a run was verbose and
    # that a verbose run reached the entry point under test.
    local -a verbose
    mapfile -t verbose < <(grep -l 'ESTABLISH LOCAL CONNECTION' "${WORK}"/logs/*.log)
    [ "${#verbose[@]}" -gt 0 ] || fail 'no run was verbose'
    grep -lqF -- "$1" "${verbose[@]}" || fail "no verbose run reached: $1"
    local secret
    for secret in "${SECRETS[@]}"; do
        if grep -lF -- "${secret}" "${WORK}"/logs/*.log > "${WORK}/leaks" 2>&1; then
            fail "a secret reached the output of $(tr '\n' ' ' < "${WORK}/leaks")"
        fi
    done
}

# finish NAME MARKER: what every test script ends with, with the marker case
# 19 proves a verbose run reached. Case 19 searches the logs of every run the
# script made, so it has to come last.
finish() {
    case_19_secrets "$2"
    echo "kerbside role, $1: all cases passed (${RUNS} ansible runs, $((SECONDS - START))s)"
}
