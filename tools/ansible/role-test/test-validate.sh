#!/bin/bash
#
# validate refuses each configuration the role cannot deploy, each with its own
# message, and passes a correct one and an empty kerbside_hosts. A refused
# source is named by position and key, never by value.

set -euo pipefail

# shellcheck source=tools/ansible/role-test/harness.sh
. "$(dirname "${BASH_SOURCE[0]}")/harness.sh"

# sources_refused NAME JSON_LIST MESSAGE...: validate must refuse the
# kerbside_sources JSON_LIST with every MESSAGE, each a whole line of the
# checker's, in the output.
sources_refused() {
    local name="$1" sources="$2"
    shift 2
    validate_fails 'kerbside_sources on localhost cannot be used by Kerbside' \
        "$(write_vars "sources-${name}" "{\"kerbside_sources\": ${sources}}")"
    assert_validate_refused
    local message
    for message in "$@"; do
        assert_output_has "sources.yaml refused: ${message}"
    done
}

case_1_feature_off() {
    CURRENT_CASE='case 1: validate passes an empty kerbside_hosts'
    # Everything else empty or wrong too: none of it applies without hosts.
    validate_passes "$(write_vars off '{
      "kerbside_hosts": [], "kerbside_url": "", "kerbside_sources": [],
      "kerbside_auth_secret_seed": "~~unconfigured~~",
      "kerbside_reserved_ports": [[5, 4]], "kerbside_api_port": 13000,
      "kerbside_proxy_cert_path": "/x", "kerbside_local_wheels": ["/nonexistent.whl"]
    }')"
    assert_output_has 'kerbside_hosts is empty, so Kerbside is not being deployed'
}

case_2_valid() {
    CURRENT_CASE='case 2: validate passes a valid configuration'
    # Shaken Fist's deployment, at -vvv for the secrets search. Only the
    # feature-off message is skipped, and the two loops over
    # kerbside_local_wheels, which is empty.
    VERBOSITY=-vvv validate_passes
    [ "${SKIPPED}" = 3 ] || fail "expected only the feature-off message and the wheel checks skipped, skipped=${SKIPPED}"
    assert_output_lacks 'kerbside_hosts is empty'

    # A dedicated host, which reserves nothing, so a port at 30000 or above is
    # legal; all three overrides.
    validate_passes "$(write_vars valid-dedicated "{
      \"kerbside_reserved_ports\": [],
      \"kerbside_metrics_port\": 40000,
      \"kerbside_proxy_cert_path\": \"${OVERRIDE}/cert.pem\",
      \"kerbside_proxy_key_path\": \"${OVERRIDE}/key.pem\",
      \"kerbside_cacert_path\": \"${OVERRIDE}/ca.pem\"
    }")"
    # And the loop over kerbside_reserved_ports, now empty too.
    [ "${SKIPPED}" = 4 ] || fail "expected only the feature-off message and the empty loops skipped, skipped=${SKIPPED}"

    CURRENT_CASE='case 2: validate passes one source of every type, and two Shaken Fist sources'
    VERBOSITY=-vvv validate_passes "${MULTI_VARS}"
    # ansible-core 2.22 and later redact a no_log value wherever it appears
    # (#687). Only a source's password and a console's ticket are no_log, so
    # a source's type, shakenfist, still reads as itself in the task names
    # after the argument specs have been validated.
    assert_output_has 'TASK [shakenfist.kerbside.kerbside : Refuse a kerbside_sources Kerbside could not use]'

    CURRENT_CASE='case 2: validate refuses a kerbside_sources key the role does not declare'
    validate_fails 'kerbside_sources\.surprise\. Supported parameters include' \
        "$(write_vars sources-undeclared-key '{"kerbside_sources": [
          {"source": "s", "type": "static", "surprise": "x", "consoles": []}]}')"

    # bootstrap looks every configured type up in the two client mappings
    # and reads package and directory off each entry, so each of these
    # would otherwise be a Jinja error in the middle of a deploy (#602).
    CURRENT_CASE='case 2: validate refuses a source type the role has no client libraries for'
    validate_fails 'has sources of type\(s\) shakenfist, which kerbside_source_client_packages or' \
        "${CLIENTS_MISSING_TYPE_VARS}"
    assert_validate_refused

    CURRENT_CASE='case 2: validate refuses a client library entry without a directory'
    validate_fails 'maps the source type shakenfist, which kerbside_sources uses' \
        "${CLIENTS_NO_DIRECTORY_VARS}"
    assert_validate_refused

    CURRENT_CASE='case 2: validate refuses a source type mapped to a string'
    validate_fails 'maps the source type shakenfist, which kerbside_sources uses' \
        "$(write_vars clients-string '{"kerbside_source_client_packages": {
          "shakenfist": "shakenfist-client",
          "ovirt": [], "openstack": [], "proxmox": [], "static": []}}')"
    assert_validate_refused

    # The empty string iterates nothing, so the count of entries with a
    # package and a directory agrees with it: refused by type instead.
    CURRENT_CASE='case 2: validate refuses a source type mapped to an empty string'
    validate_fails 'maps the source type shakenfist, which kerbside_sources uses' \
        "$(write_vars clients-empty-string '{"kerbside_source_client_packages": {
          "shakenfist": "",
          "ovirt": [], "openstack": [], "proxmox": [], "static": []}}')"
    assert_validate_refused

    CURRENT_CASE='case 2: validate refuses a login client library entry without a directory'
    validate_fails 'kerbside_login_client_packages.*directory' \
        "$(write_vars login-no-directory '{"kerbside_login_client_packages": [
          {"package": "keystoneauth1"}]}')"

    # The variable the per-type mapping replaced: set, it would be ignored,
    # and the deploy would install a client the operator did not ask for.
    CURRENT_CASE='case 2: validate refuses kerbside_client_package, which the role no longer reads'
    validate_fails 'kerbside_client_package is set on localhost, but the role no longer reads it' \
        "${CLIENT_PACKAGE_REMOVED_VARS}"
    assert_validate_refused

    CURRENT_CASE='case 2: validate passes no kerbside_url without a Shaken Fist source'
    VERBOSITY=-vvv validate_passes "${NO_SF_VARS}"
}

case_3_required_empty() {
    local name
    for name in kerbside_public_fqdn kerbside_sql_url kerbside_auth_secret_seed; do
        CURRENT_CASE="case 3: validate refuses an empty ${name}"
        validate_fails "${name} is empty on localhost, but kerbside_hosts is not" \
            "$(write_vars "empty-${name}" "{\"${name}\": \"\"}")"
        assert_validate_refused
    done

    CURRENT_CASE='case 3: validate refuses an empty kerbside_sources'
    validate_fails 'kerbside_sources on localhost is empty, or not a list' \
        "$(write_vars empty-sources '{"kerbside_sources": []}')"
    assert_validate_refused

    CURRENT_CASE='case 3: validate refuses an empty kerbside_url with a Shaken Fist source'
    validate_fails 'kerbside_url is empty on localhost, but kerbside_sources has a source of type shakenfist \(sf, sf2\)' \
        "${MULTI_VARS}" "$(write_vars empty-url '{"kerbside_url": ""}')"
    assert_validate_refused
}

case_4_seed() {
    CURRENT_CASE='case 4a: validate refuses the sentinel seed'
    validate_fails "kerbside_auth_secret_seed on localhost is Kerbside's placeholder value" \
        "$(write_vars sentinel '{"kerbside_auth_secret_seed": "~~unconfigured~~"}')"
    assert_validate_refused

    CURRENT_CASE='case 4b: validate refuses a 31 character seed'
    VERBOSITY=-vvv validate_fails 'kerbside_auth_secret_seed on localhost is shorter than 32 characters' \
        "$(write_vars short-seed "{\"kerbside_auth_secret_seed\": \"${SEED:0:31}\"}")"
    assert_validate_refused
    assert_output_lacks "placeholder value"
}

case_5_ports() {
    # common.json reserves Shaken Fist's ports: 13000, 13001, 13005, 13006,
    # 13007 and the range 30000-65535.
    CURRENT_CASE='case 5a: validate refuses a reserved single port'
    validate_fails 'but kerbside_reserved_ports reserves 13000 there' "$(write_vars reserved-single '{
      "kerbside_api_port": 13000, "kerbside_metrics_port": 13001,
      "kerbside_vdi_secure_port": 13005, "kerbside_vdi_insecure_port": 13007
    }')"
    assert_validate_refused
    local port
    for port in 'kerbside_api_port is 13000|13000' 'kerbside_metrics_port is 13001|13001' \
            'kerbside_vdi_secure_port is 13005|13005' 'kerbside_vdi_insecure_port is 13007|13007'; do
        assert_output_has "${port%%|*} on localhost, but kerbside_reserved_ports reserves ${port#*|} there"
    done
    validate_fails 'kerbside_metrics_port is 13006 on localhost, but kerbside_reserved_ports reserves 13006 there' \
        "$(write_vars reserved-13006 '{"kerbside_metrics_port": 13006}')"
    assert_validate_refused

    CURRENT_CASE='case 5b: validate refuses a port in a reserved range, at either end'
    validate_fails 'but kerbside_reserved_ports reserves 30000-65535 there' "$(write_vars reserved-range '{
      "kerbside_api_port": 30000, "kerbside_vdi_secure_port": 30001,
      "kerbside_vdi_insecure_port": 40000, "kerbside_metrics_port": 65535
    }')"
    assert_validate_refused
    for port in kerbside_api_port=30000 kerbside_vdi_secure_port=30001 \
            kerbside_vdi_insecure_port=40000 kerbside_metrics_port=65535; do
        assert_output_has "${port%%=*} is ${port#*=} on localhost, but kerbside_reserved_ports reserves 30000-65535 there"
    done

    CURRENT_CASE='case 5b: validate passes the ports either side of reserved ones'
    validate_passes "$(write_vars reserved-beside '{
      "kerbside_api_port": 12999, "kerbside_vdi_secure_port": 13004,
      "kerbside_vdi_insecure_port": 13008, "kerbside_metrics_port": 29999
    }')"

    CURRENT_CASE='case 5b: validate names every entry which reserves a port'
    validate_fails 'kerbside_api_port is 13002 on localhost, but kerbside_reserved_ports reserves 13002, 13000-13010 there' \
        "$(write_vars reserved-twice '{"kerbside_reserved_ports": [13002, ["13000", "13010"]]}')"
    assert_validate_refused

    CURRENT_CASE='case 5c: validate refuses a malformed kerbside_reserved_ports entry'
    local entry
    for entry in '[1, 2, 3]' '"abc"' '[5, 4]' '0' '70000' '[1, 70000]' '{"low": 1}' 'true' \
            '[13000]' '13000.5'; do
        validate_fails "kerbside_reserved_ports entry 1 on localhost is .*, but each entry must be a port from 1 to 65535" \
            "$(write_vars reserved-malformed "{\"kerbside_reserved_ports\": [13000, ${entry}]}")"
        assert_validate_refused
    done

    CURRENT_CASE='case 5d: validate refuses two equal ports'
    validate_fails 'Two Kerbside ports on localhost are equal' \
        "$(write_vars equal-ports '{"kerbside_metrics_port": 5900}')"
    assert_validate_refused
    assert_output_has 'kerbside_vdi_insecure_port=5900'
}

case_6_partial_overrides() {
    CURRENT_CASE='case 6: validate refuses a partial set of certificate overrides'
    validate_fails 'Only some of the Kerbside certificate override paths are set on localhost \(kerbside_proxy_cert_path\)' \
        "$(write_vars one-override "{\"kerbside_proxy_cert_path\": \"${OVERRIDE}/cert.pem\"}")"
    assert_validate_refused
    validate_fails 'kerbside_cacert_path is empty' "$(write_vars two-overrides "{
      \"kerbside_proxy_cert_path\": \"${OVERRIDE}/cert.pem\",
      \"kerbside_proxy_key_path\": \"${OVERRIDE}/key.pem\"
    }")"
    assert_validate_refused
}

case_7_sources() {
    # Every type's required fields, each source lacking all of them, so each
    # is named. The values are not secrets; case 19 searches for those. Each
    # case records its type in field_types, checked against the role's own
    # list below rather than trusted to this comment.
    local field_types=()
    CURRENT_CASE="case 7a: validate refuses a Shaken Fist source's missing fields"
    sources_refused sf-fields '[{"source": "a", "type": "shakenfist"}]' \
        'source 0 (shakenfist): url is missing' 'source 0 (shakenfist): username is missing' \
        'source 0 (shakenfist): password is missing' 'source 0 (shakenfist): ca_cert is missing'
    field_types+=(shakenfist)

    CURRENT_CASE="case 7a: validate refuses an oVirt source's missing fields"
    sources_refused ovirt-fields '[{"source": "a", "type": "ovirt", "url": ""}]' \
        'source 0 (ovirt): url is empty' 'source 0 (ovirt): username is missing' \
        'source 0 (ovirt): password is missing' 'source 0 (ovirt): ca_cert is missing'
    field_types+=(ovirt)

    CURRENT_CASE="case 7a: validate refuses an OpenStack source's missing fields"
    sources_refused openstack-fields '[{"source": "a", "type": "openstack"}]' \
        'source 0 (openstack): url is missing' 'source 0 (openstack): username is missing' \
        'source 0 (openstack): password is missing' 'source 0 (openstack): project_name is missing' \
        'source 0 (openstack): user_domain_id is missing' \
        'source 0 (openstack): project_domain_id is missing'
    field_types+=(openstack)

    CURRENT_CASE="case 7a: validate refuses a Proxmox source's missing fields"
    sources_refused proxmox-fields '[{"source": "a", "type": "proxmox"}]' \
        'source 0 (proxmox): url is missing' 'source 0 (proxmox): username is missing' \
        'source 0 (proxmox): password is missing' 'source 0 (proxmox): ca_cert is missing'
    field_types+=(proxmox)

    CURRENT_CASE="case 7a: validate refuses a static source's missing fields"
    # Secrets in these cases are long enough to appear in no message:
    # ansible-core 2.22 redacts a no_log value wherever it appears (#687).
    sources_refused static-fields '[
      {"source": "a", "type": "static"},
      {"source": "c", "type": "static", "consoles": [
        {"uuid": "x"},
        {"uuid": "x", "name": "n", "hypervisor": "h", "hypervisor_ip": ["i"],
         "insecure_port": 70000, "secure_port": "abc", "ticket": "tkt-7a-static"}]}]' \
        'source 0 (static): consoles is missing; write consoles: [] for a source with none' \
        'source 1 console 0: name is missing' 'source 1 console 0: hypervisor is missing' \
        'source 1 console 0: hypervisor_ip is missing' \
        'source 1 console 0: insecure_port is missing' 'source 1 console 0: ticket is missing' \
        'source 1 console 1: hypervisor_ip is not text' \
        'source 1 console 1: insecure_port is not a port from 1 to 65535' \
        'source 1 console 1: secure_port is not a port from 1 to 65535'
    field_types+=(static)

    # The role's own type list, written by the fixture builder from
    # kerbside-check-sources.py's TYPE_REQUIRED. A type added there with no
    # case above stops the run here, as it does for multi.json (#643).
    CURRENT_CASE='case 7a: every source type has a missing-fields case'
    local covered expected
    covered="$(printf '%s\n' "${field_types[@]}" | sort -u | paste -sd ' ')"
    expected="$(sort -u < "${WORK}/source-types" | paste -sd ' ')"
    [ "${covered}" = "${expected}" ] \
        || fail "case 7a has a missing-fields case for ${covered}, but the role" \
                "accepts ${expected}; add one for each type it does not, naming" \
                'every field TYPE_REQUIRED lists for it'

    # The argument specs declare consoles a list of mappings, so that a
    # ticket can be no_log alone, and refuse any other shape before the
    # checker sees it, without printing it (case 19).
    CURRENT_CASE="case 7a: validate refuses a static source's consoles which is not a list"
    VERBOSITY=-vvv validate_fails "argument 'consoles' is of type dict found in 'kerbside_sources'" \
        "$(write_vars consoles-mapping "{\"kerbside_sources\": [{\"source\": \"b\",
          \"type\": \"static\", \"consoles\": {\"ticket\": \"${STATIC_TICKET}\"}}]}")"
    assert_validate_refused

    CURRENT_CASE="case 7a: validate refuses a static console which is not a mapping"
    VERBOSITY=-vvv validate_fails "Elements value for option 'consoles' found in 'kerbside_sources' is of type str" \
        "$(write_vars console-not-mapping "{\"kerbside_sources\": [{\"source\": \"b\",
          \"type\": \"static\", \"consoles\": [\"ticket ${STATIC_TICKET}\"]}]}")"
    assert_validate_refused

    CURRENT_CASE='case 7a: validate passes a static source with no consoles'
    validate_passes "$(write_vars static-empty \
        '{"kerbside_sources": [{"source": "a", "type": "static", "consoles": []}]}')"

    CURRENT_CASE='case 7b: validate refuses a source with no name or type'
    sources_refused unnamed '[{"type": "static", "consoles": []}, {"source": "b"}]' \
        'source 0: source is missing, or is not non-empty text' \
        'source 1: type is missing, or is not non-empty text'

    # The argument specs refuse an entry which is not a mapping, before the
    # checker sees it, and without printing it (case 19).
    CURRENT_CASE='case 7b: validate refuses a source which is not a mapping'
    VERBOSITY=-vvv validate_fails "Elements value for option 'kerbside_sources' is of type str" \
        "$(write_vars not-mapping "{\"kerbside_sources\": [\"ticket ${STATIC_TICKET}\"]}")"
    assert_validate_refused

    CURRENT_CASE='case 7c: validate refuses a type Kerbside does not know'
    sources_refused unknown-type '[{"source": "a", "type": "vmware", "url": "u"}]' \
        'source 0: type is not one of openstack, ovirt, proxmox, shakenfist, static'

    CURRENT_CASE='case 7d: validate refuses a duplicate source name'
    sources_refused duplicate '[
      {"source": "a", "type": "static", "consoles": []},
      {"source": "b", "type": "static", "consoles": []},
      {"source": "a", "type": "static", "consoles": []}]' \
        'sources 0 and 2 share a source name, which must be unique'

    CURRENT_CASE="case 7e: validate refuses a Shaken Fist source whose username is not system"
    sources_refused username '[{"source": "a", "type": "shakenfist", "url": "u",
      "username": "kerbside", "password": "pw-7e-username", "ca_cert": "c"}]' \
        'source 0 (shakenfist): username is not system, but Kerbside scrapes'

    CURRENT_CASE='case 7f: validate refuses a shared field which is not text'
    sources_refused not-text '[{"source": "a", "type": "openstack", "url": "u",
      "username": "n", "password": ["pw-7f-not-text"], "project_name": "s",
      "user_domain_id": true, "project_domain_id": "d"}]' \
        'source 0: password is not text' 'source 0: user_domain_id is not text'

    # An unquoted 012345 in group_vars is the number 5349 by the time the role
    # sees it; rendered, it would read back as the text 5349, a password
    # nobody chose. validate checks the variable's own types, so it is
    # refused rather than changed.
    CURRENT_CASE='case 7g: validate refuses a credential Ansible parsed as a number'
    sources_refused numeric '[{"source": "a", "type": "shakenfist", "url": "u",
      "username": "system", "password": 5349, "ca_cert": "c"},
      {"source": "b", "type": "static", "consoles": [{"uuid": "1",
      "name": "n", "hypervisor": "h", "hypervisor_ip": "i",
      "insecure_port": 5910, "ticket": 31}]}]' \
        'source 0: password is not text' 'source 1 console 0: ticket is not text'

    # The same checks, with secrets in every other source and at -vvv, for
    # case 19: a refusal must name positions, never print a value.
    CURRENT_CASE='case 7g: a refusal among secret-bearing sources names only positions'
    local multi_plus_dup
    multi_plus_dup="$("${PY}" "${ROLE_TEST_DIR}/edit-sources.py" duplicate 1 "${MULTI_VARS}")"
    # The duplicate is appended, so its position is the fixture's length
    # before the append. Derived rather than written out, because a source
    # added to multi.json moves it and the message names positions.
    local dup_index
    dup_index="$("${PY}" "${ROLE_TEST_DIR}/edit-sources.py" count "${MULTI_VARS}")"
    VERBOSITY=-vvv validate_fails \
        "sources.yaml refused: sources 1 and ${dup_index} share a source name" \
        "$(write_vars multi-dup "${multi_plus_dup}")"
    assert_validate_refused
}

case_8_local_wheels() {
    mkdir -p "${WORK}/wheel-checks"
    : > "${WORK}/wheel-checks/kerbside-0.8.0-py3-none-any.whl"
    : > "${WORK}/wheel-checks/kerbside-0.8.1-py3-none-any.whl"
    : > "${WORK}/wheel-checks/kerbside_proxy-0.8.0-py3-none-manylinux_2_28_x86_64.whl"
    : > "${WORK}/wheel-checks/gunicorn-23.0.0-py3-none-any.whl"

    CURRENT_CASE='case 8: validate passes a kerbside and a kerbside_proxy wheel'
    validate_passes "$(write_vars wheels-ok "{\"kerbside_local_wheels\": [
      \"${WORK}/wheel-checks/kerbside-0.8.0-py3-none-any.whl\",
      \"${WORK}/wheel-checks/kerbside_proxy-0.8.0-py3-none-manylinux_2_28_x86_64.whl\"]}")"

    CURRENT_CASE='case 8: validate refuses a wheel for no Kerbside package'
    validate_fails 'gunicorn-23.0.0-py3-none-any.whl, which is neither a kerbside wheel' \
        "$(write_vars wheels-other "{\"kerbside_local_wheels\": [
          \"${WORK}/wheel-checks/gunicorn-23.0.0-py3-none-any.whl\"]}")"
    assert_validate_refused

    CURRENT_CASE='case 8: validate refuses two wheels for one package'
    validate_fails 'lists more than one kerbside wheel \(kerbside-0.8.0-py3-none-any.whl, kerbside-0.8.1-py3-none-any.whl\)' \
        "$(write_vars wheels-two "{\"kerbside_local_wheels\": [
          \"${WORK}/wheel-checks/kerbside-0.8.0-py3-none-any.whl\",
          \"${WORK}/wheel-checks/kerbside-0.8.1-py3-none-any.whl\"]}")"
    assert_validate_refused

    CURRENT_CASE='case 8: validate refuses a wheel which is not on the control node'
    validate_fails 'kerbside_proxy-0.8.0-py3-none-any.whl, which is not a file on the control node' \
        "$(write_vars wheels-missing "{\"kerbside_local_wheels\": [
          \"${WORK}/nowhere/kerbside_proxy-0.8.0-py3-none-any.whl\"]}")"
    assert_validate_refused
}

case_1_feature_off
case_2_valid
case_3_required_empty
case_4_seed
case_5_ports
case_6_partial_overrides
case_7_sources
case_8_local_wheels
finish validate "Check kerbside_sources by Kerbside's rules"
