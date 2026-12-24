#!/bin/bash
#
# config renders a kerbside.ini and a sources.yaml which read back, as Kerbside
# reads them, to exactly the values given, leaves the running file in place
# when a checker refuses a render, and hashes every file Kerbside runs with
# into a desired state which is stable across reruns.

set -euo pipefail

# shellcheck source=tools/ansible/role-test/harness.sh
. "$(dirname "${BASH_SOURCE[0]}")/harness.sh"

# The files config hashes into the desired state, in its order.
DESIRED_FILE_LIST=("${CONF}/kerbside.ini" "${CONF}/sources.yaml" "${UNITS}/kerbside-api.service"
    "${UNITS}/kerbside-daemon.service" "${PKI}/server-cert.pem" "${PKI}/server-key.pem"
    "${PKI}/ca-cert.pem")

checksums() {
    sha256sum "${DESIRED_FILE_LIST[@]}"
}

case_9_ini() {
    CURRENT_CASE='case 9: config renders a kerbside.ini Kerbside can read'
    VERBOSITY=-vvv config_passes
    FIRST_DESIRED="${DESIRED}"
    ini_has --absent keystone \
        "sql_url=${SQL_URL}" \
        "sf_console_token_audience=${URL}" \
        "public_fqdn=${FQDN}" \
        'proxy_host_subject=O=Kerbside Test,CN=console.example.com' \
        "proxy_host_cert_path=${PKI}/server-cert.pem" \
        "proxy_host_cert_key_path=${PKI}/server-key.pem" \
        "cacert_path=${PKI}/ca-cert.pem" \
        'node_name=localhost'
    [ "$(stat -c %a "${CONF}/kerbside.ini")" = 640 ] \
        || fail "kerbside.ini has mode $(stat -c %a "${CONF}/kerbside.ini"), not 640"
    if grep -qF '%%' "${CONF}/kerbside.ini"; then
        fail "kerbside.ini doubles a %, which Kerbside reads literally"
    fi
}

# sources_match VARS_FILE: sources.yaml, loaded as Kerbside loads it, must
# equal kerbside_sources in VARS_FILE exactly, without printing either.
sources_match() {
    local out
    out="$("${PY}" "${ROLE_TEST_DIR}/check-sources-yaml.py" "${CONF}/sources.yaml" "$1" 2>&1)" \
        || fail "${out}"
}

case_10_sources() {
    CURRENT_CASE='case 10: config renders a sources.yaml which loads back as kerbside_sources'
    sources_match "${WORK}/common.json"
    [ "$(stat -c %a "${CONF}/sources.yaml")" = 640 ] \
        || fail "sources.yaml has mode $(stat -c %a "${CONF}/sources.yaml"), not 640"

    CURRENT_CASE='case 10: config renders one source of every type, and two Shaken Fist sources'
    VERBOSITY=-vvv config_passes "${MULTI_VARS}"
    sources_match "${MULTI_VARS}"

    CURRENT_CASE='case 10: config renders an empty audience without a Shaken Fist source'
    VERBOSITY=-vvv config_passes "${NO_SF_VARS}"
    sources_match "${NO_SF_VARS}"
    grep -qx 'sf_console_token_audience = ' "${CONF}/kerbside.ini" \
        || fail 'kerbside.ini does not render the empty kerbside_url'

    # Back to common.json's, which case 11 starts from.
    config_passes
    [ "${DESIRED}" = "${FIRST_DESIRED}" ] || fail 'the desired state did not return to its first value'
}

# desired_step DESCRIPTION CHANGED_FILE_OR_NONE EDIT [extra vars file...]:
# run the command EDIT, then config with the vars, and check that exactly the
# one file changed and that the desired state is new.
SEEN_DESIRED=()
desired_step() {
    local what="$1" target="$2" edit="$3"
    shift 3
    CURRENT_CASE="case 11: the desired state follows ${what}"
    local before after changed
    before="$(checksums)"
    ${edit}
    config_passes "$@"
    after="$(checksums)"
    # diff exits 1 when the inputs differ, which is the expected case.
    changed="$({ diff <(echo "${before}") <(echo "${after}") || true; } | sed -n 's/^> [0-9a-f]* *//p')"
    [ "${changed}" = "${target}" ] \
        || fail "expected only '${target}' to change, but '${changed}' changed"
    local seen
    for seen in "${SEEN_DESIRED[@]}"; do
        [ "${DESIRED}" != "${seen}" ] || fail "the desired state did not change"
    done
    SEEN_DESIRED+=("${DESIRED}")
}

# The same key and subject, with a new serial: what a renewal looks like.
renew_cert() {
    cert proxy '/O=Kerbside Test/CN=console.example.com' proxy-ca 2
    cp "${WORK}/certs/proxy-cert.pem" "${PKI}/server-cert.pem"
}

case_11_desired_state() {
    CURRENT_CASE='case 11: the desired state is stable on a rerun'
    local base
    config_passes
    [ "${DESIRED}" = "${FIRST_DESIRED}" ] || fail 'the desired state changed on a rerun'
    [ "${CHANGED}" = 0 ] || fail "a rerun reported changed=${CHANGED}"
    local expected
    expected="$(IFS='|'; echo "${DESIRED_FILE_LIST[*]}")"
    [ "${DESIRED_FILES}" = "${expected}" ] \
        || fail "the desired state hashes ${DESIRED_FILES}, not ${expected}"
    base="$(checksums)"
    SEEN_DESIRED=("${FIRST_DESIRED}")

    # Cumulatively, one file at a time.
    local vars=()
    vars+=("$(write_vars workers '{"kerbside_api_workers": 3}')")
    desired_step 'kerbside_api_workers' "${UNITS}/kerbside-api.service" : "${vars[@]}"
    vars+=("$(write_vars fqdn '{"kerbside_public_fqdn": "console2.example.com"}')")
    desired_step 'kerbside_public_fqdn' "${CONF}/kerbside.ini" : "${vars[@]}"
    vars+=("$(write_vars source-url "{\"kerbside_sources\": [{\"source\": \"sf\",
      \"type\": \"shakenfist\", \"url\": \"https://sf-api.example.com:13000\",
      \"username\": \"system\", \"password\": \"${SYSTEM_KEY}\", \"ca_cert\": \"ca\"}]}")")
    desired_step "a source's url" "${CONF}/sources.yaml" : "${vars[@]}"
    desired_step 'a renewed certificate' "${PKI}/server-cert.pem" renew_cert "${vars[@]}"
    desired_step 'a replaced key' "${PKI}/server-key.pem" \
        "cp ${OVERRIDE}/key.pem ${PKI}/server-key.pem" "${vars[@]}"
    desired_step 'a replaced CA' "${PKI}/ca-cert.pem" \
        "cp ${OVERRIDE}/ca.pem ${PKI}/ca-cert.pem" "${vars[@]}"
    vars+=("$(write_vars code '{"kerbside_code_hash": "code-hash-2"}')")
    desired_step 'the installed code' '' : "${vars[@]}"

    CURRENT_CASE='case 11: the desired state returns when everything is restored'
    # Copied back rather than signed again: an ECDSA signature differs on
    # every signing.
    cp "${WORK}/certs/proxy-cert-first.pem" "${PKI}/server-cert.pem"
    cp "${WORK}/certs/proxy-key.pem" "${PKI}/server-key.pem"
    cp "${WORK}/certs/proxy-ca-cert.pem" "${PKI}/ca-cert.pem"
    config_passes
    [ "$(checksums)" = "${base}" ] || fail 'restoring everything did not restore the files'
    [ "${DESIRED}" = "${FIRST_DESIRED}" ] || fail 'the desired state did not return to its first value'
}

# refused CHECKED_FILE PATTERN [extra vars file...]: config must fail with
# PATTERN and leave CHECKED_FILE as it was, with nothing left behind.
refused() {
    local file="$1" pattern="$2"
    shift 2
    local before
    before="$(checksums)"
    VERBOSITY=-v config_fails "${pattern}" "$@"
    [ "$(checksums)" = "${before}" ] || fail "a refused render changed a file: $(checksums)"
    assert_output_has "The rendered ${file} was refused, so Kerbside keeps running with the file it has."
    local left
    left="$(find "${WORK}" -name '*.refused' -print)"
    [ -z "${left}" ] || fail "a refused render left ${left} behind"
}

case_12_refused_render() {
    CURRENT_CASE='case 12a: a kerbside.ini the checker refuses is not written'
    # A newline in a value would otherwise make a continuation line, or a
    # setting of its own.
    refused kerbside.ini 'kerbside.ini refused: public_fqdn spans more than one line' \
        "$(write_vars fqdn-newline '{"kerbside_public_fqdn": "console.example.com\n  injected = 1"}')"
    grep -qx 'public_fqdn = console.example.com' "${CONF}/kerbside.ini" \
        || fail 'kerbside.ini does not still have the old public_fqdn'

    CURRENT_CASE='case 12b: a sources.yaml the checker refuses is not written'
    # config does not run validate's checks, so the write is the last line of
    # defence. The other sources carry secrets, which the refusal must not
    # print (case 19).
    # The static source is the one corrupted, as it was before the fixture
    # grew: it is the only one with no source-level password, though its
    # console ticket is still one of SECRETS, so the refusal is held to
    # printing none of them either way. It is found by type and the
    # expected position derived from that, rather than both being written
    # out: a source added to multi.json moves the indices, and the refusal
    # names the position -- the same reason case 7 derives its duplicate.
    local unknown_index
    unknown_index="$("${PY}" "${ROLE_TEST_DIR}/edit-sources.py" index static "${MULTI_VARS}")"
    local multi_unknown
    multi_unknown="$("${PY}" "${ROLE_TEST_DIR}/edit-sources.py" retype "${unknown_index}" vmware \
        "${MULTI_VARS}")"
    refused sources.yaml \
        "sources.yaml refused: source ${unknown_index}: type is not one of" \
        "$(write_vars multi-unknown "${multi_unknown}")"
}

case_13_overrides() {
    CURRENT_CASE='case 13: config uses the operator certificate override paths'
    config_passes "$(write_vars overrides "{
      \"kerbside_proxy_cert_path\": \"${OVERRIDE}/cert.pem\",
      \"kerbside_proxy_key_path\": \"${OVERRIDE}/key.pem\",
      \"kerbside_cacert_path\": \"${OVERRIDE}/ca.pem\"
    }")"
    ini_has 'proxy_host_subject=C=AU,O=Operator\, Inc.,CN=vdi.example.org' \
        "proxy_host_cert_path=${OVERRIDE}/cert.pem" \
        "proxy_host_cert_key_path=${OVERRIDE}/key.pem" \
        "cacert_path=${OVERRIDE}/ca.pem"
    local expected
    expected="${CONF}/kerbside.ini|${CONF}/sources.yaml|${UNITS}/kerbside-api.service"
    expected+="|${UNITS}/kerbside-daemon.service|${OVERRIDE}/cert.pem|${OVERRIDE}/key.pem"
    expected+="|${OVERRIDE}/ca.pem"
    [ "${DESIRED_FILES}" = "${expected}" ] \
        || fail "the desired state hashes ${DESIRED_FILES}, not ${expected}"
}

# shakenfist-*.in are what the role rendered for Shaken Fist's deployment before it took any
# source: its one shakenfist source built from deploy_name sf, the default
# api_url, kerbside_system_key and kerbside_sf_ca_cert, on a co-located host.
# Recorded from the role as copied from Shaken Fist, with this script's
# values; @WORK@, @SYSTEM_KEY@, @SEED@ and @SQL_SECRET@ stand for them. Each
# file's first two lines, a comment naming the collection which wrote it,
# are left out, since the collection's name is all that changed there. One
# deliberate difference: the old role doubled the SQL URL's %, which Kerbside
# 0.7.0 and later read literally, so sql_url here keeps its single %.
case_14_shakenfist_deployment() {
    CURRENT_CASE="case 14: Shaken Fist's deployment renders as it did before the role took any source"
    validate_passes "${SF_VARS}"
    config_passes "${SF_VARS}"
    local name out
    for name in sources.yaml kerbside.ini; do
        out="$(RENDER_WORK="${WORK}" SYSTEM_KEY="${SYSTEM_KEY}" SEED="${SEED}" SQL_SECRET="${SQL_SECRET}" \
            "${PY}" "${ROLE_TEST_DIR}/check-render.py" \
            "${ROLE_TEST_DIR}/shakenfist-${name}.in" "${CONF}/${name}" 2>&1)" || fail "${out}"
    done
}

case_9_ini
case_10_sources
case_11_desired_state
case_12_refused_render
case_13_overrides
case_14_shakenfist_deployment
finish config "Create Kerbside's configuration directory"
