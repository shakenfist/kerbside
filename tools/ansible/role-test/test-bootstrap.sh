#!/bin/bash
#
# bootstrap installs the client libraries the configured source types need and
# no others, installs local wheels in place of the packages they are named for,
# and reports a code hash which follows what is installed but not what cannot
# change how Kerbside runs. It runs against a stub virtualenv, with the apt,
# user and group tasks skipped by tag.

set -euo pipefail

# shellcheck source=tools/ansible/role-test/harness.sh
. "$(dirname "${BASH_SOURCE[0]}")/harness.sh"
# shellcheck source=tools/ansible/role-test/bootstrap-stubs.sh
. "${ROLE_TEST_DIR}/bootstrap-stubs.sh"

STATIC_ONLY_VARS="$(write_vars static-only \
    '{"kerbside_sources": [{"source": "lab", "type": "static", "consoles": []}]}')"

# code_hash_step DESCRIPTION same|new EDIT...: run the command EDIT, then
# bootstrap with ${STEP_VARS[@]}, and check that the code hash is the first
# one, or one not seen before.
SEEN_CODE_HASHES=()
STEP_VARS=()
code_hash_step() {
    local what="$1" expect="$2"
    shift 2
    CURRENT_CASE="${CODE_HASH_CASE}: the code hash after ${what}"
    "$@"
    run_bootstrap "${STEP_VARS[@]}" || fail 'bootstrap failed'
    [ -n "${CODE_HASH}" ] || fail 'bootstrap did not report a code hash'
    local seen
    if [ "${expect}" = same ]; then
        [ "${CODE_HASH}" = "${FIRST_CODE_HASH}" ] \
            || fail "the code hash changed, but ${what} must not restart Kerbside"
    else
        for seen in "${SEEN_CODE_HASHES[@]}"; do
            [ "${CODE_HASH}" != "${seen}" ] \
                || fail "the code hash did not change, but ${what} must restart Kerbside"
        done
        SEEN_CODE_HASHES+=("${CODE_HASH}")
    fi
}

case_15_bootstrap_code_hash() {
    CODE_HASH_CASE='case 15'
    STEP_VARS=()
    CURRENT_CASE="case 15: bootstrap computes a code hash"
    install_stub_code
    run_bootstrap || fail 'bootstrap failed'
    [ -n "${CODE_HASH}" ] || fail 'bootstrap did not report a code hash'
    FIRST_CODE_HASH="${CODE_HASH}"
    SEEN_CODE_HASHES=("${CODE_HASH}")
    installed_has 'kerbside>=0.7.0'
    installed_has gunicorn
    installed_has 'shakenfist-client>=0.8.3'

    code_hash_step 'a rerun' same :
    code_hash_step 'uv listing packages in another order' same \
        write_freeze uv==0.12.23 sqlalchemy==2.0.40 shakenfist-client==0.8.0 pip==26.2.1 \
        gunicorn==23.0.0 kerbside==0.7.0
    code_hash_step 'a recompiled .pyc' same \
        eval "echo 'bytecode at time 2' > '${BSITE}/kerbside/__pycache__/db.cpython-313.pyc'"
    code_hash_step 'a pip and uv upgrade' same \
        write_freeze kerbside==0.7.0 gunicorn==23.0.0 pip==26.3 shakenfist-client==0.8.0 \
        sqlalchemy==2.0.40 uv==0.13.0
    code_hash_step 'a dependency-only upgrade' new \
        write_freeze kerbside==0.7.0 gunicorn==23.0.0 pip==26.2.1 shakenfist-client==0.8.0 \
        sqlalchemy==2.0.41 uv==0.12.23
    code_hash_step 'everything restored' same install_stub_code
    code_hash_step 'a rebuilt kerbside wheel with an unchanged version' new \
        eval "echo 'kerbside.db 0.7.0, rebuilt' > '${BSITE}/kerbside/db.py'"
    code_hash_step 'a rebuilt kerbside-proxy wheel with an unchanged version' new \
        eval "install_stub_code; echo 'kerbside-proxy 0.7.0, rebuilt' > '${BVENV}/bin/kerbside-proxy'"
    code_hash_step 'a changed Shaken Fist client' new \
        eval "install_stub_code; echo 'shakenfist_client 0.8.0, patched' > '${BSITE}/shakenfist_client/__init__.py'"

    CURRENT_CASE="case 15: bootstrap fails when uv pip freeze fails"
    install_stub_code
    : > "${WORK}/uv-freeze-fails"
    if run_bootstrap; then
        fail 'bootstrap succeeded although uv pip freeze failed'
    fi
    rm -f "${WORK}/uv-freeze-fails"
    assert_output_has 'uv stub: freeze failed'
    [ -z "${CODE_HASH}" ] || fail 'bootstrap reported a code hash although uv pip freeze failed'

    CURRENT_CASE="case 15: bootstrap fails when the kerbside package is missing"
    mv "${BSITE}/kerbside" "${WORK}/kerbside.moved"
    if run_bootstrap; then
        fail 'bootstrap succeeded although kerbside is not installed'
    fi
    mv "${WORK}/kerbside.moved" "${BSITE}/kerbside"
    [ -z "${CODE_HASH}" ] || fail 'bootstrap reported a code hash although a package is missing'

    CURRENT_CASE="case 15: bootstrap fails when a Shaken Fist source's client is missing"
    mv "${BSITE}/shakenfist_client" "${WORK}/shakenfist_client.moved"
    if run_bootstrap; then
        fail 'bootstrap succeeded although shakenfist_client is not installed'
    fi
    [ -z "${CODE_HASH}" ] || fail 'bootstrap reported a code hash although a package is missing'

    # The client stays moved away: without a Shaken Fist source it is neither
    # installed nor hashed, so its absence fails nothing.
    CURRENT_CASE="case 15: bootstrap neither installs nor needs the client without a Shaken Fist source"
    run_bootstrap "${STATIC_ONLY_VARS}" || fail 'bootstrap failed without shakenfist_client'
    [ -n "${CODE_HASH}" ] || fail 'bootstrap did not report a code hash'
    installed_lacks 'shakenfist-client>=0.8.3'
    installed_has 'kerbside>=0.7.0'
    local without_client="${CODE_HASH}"
    mv "${WORK}/shakenfist_client.moved" "${BSITE}/shakenfist_client"
    run_bootstrap "${STATIC_ONLY_VARS}" || fail 'bootstrap failed'
    [ "${CODE_HASH}" = "${without_client}" ] \
        || fail 'an installed client changed the hash although no source needs it'

    # Each source type's own client libraries, and only those: a deployment
    # which serves no oVirt does not build its SDK (#602). The stub
    # virtualenv has to carry each client's directory, because bootstrap
    # hashes it -- which is what proves the client landed.
    local client
    for client in ovirtsdk4 openstack keystoneauth1 keystoneclient; do
        mkdir -p "${BSITE}/${client}"
        echo "${client} stub" > "${BSITE}/${client}/__init__.py"
    done

    CURRENT_CASE="case 15: bootstrap installs an oVirt source's client"
    run_bootstrap "${OVIRT_ONLY_VARS}" || fail 'bootstrap failed for an oVirt source'
    [ -n "${CODE_HASH}" ] || fail 'bootstrap did not report a code hash'
    installed_has 'ovirt-engine-sdk-python>=4.6.1'
    installed_lacks 'shakenfist-client>=0.8.3'
    installed_lacks openstacksdk

    CURRENT_CASE="case 15: bootstrap installs an OpenStack source's clients"
    run_bootstrap "${OPENSTACK_ONLY_VARS}" || fail 'bootstrap failed for an OpenStack source'
    [ -n "${CODE_HASH}" ] || fail 'bootstrap did not report a code hash'
    installed_has openstacksdk
    installed_has keystoneauth1
    installed_has python-keystoneclient
    installed_lacks 'ovirt-engine-sdk-python>=4.6.1'
    installed_lacks 'shakenfist-client>=0.8.3'

    CURRENT_CASE="case 15: bootstrap fails when an oVirt source's client is missing"
    mv "${BSITE}/ovirtsdk4" "${WORK}/ovirtsdk4.moved"
    if run_bootstrap "${OVIRT_ONLY_VARS}"; then
        fail 'bootstrap succeeded although ovirtsdk4 is not installed'
    fi
    mv "${WORK}/ovirtsdk4.moved" "${BSITE}/ovirtsdk4"
    [ -z "${CODE_HASH}" ] \
        || fail 'bootstrap reported a code hash although a client is missing'
}

# make_wheel PATH CONTENT: a stand-in wheel at PATH, a zip file holding the
# package files the real wheel would, each saying CONTENT, with a fixed
# timestamp so the same CONTENT gives the same bytes.
make_wheel() {
    mkdir -p "$(dirname "$1")"
    "${PY}" "${ROLE_TEST_DIR}/make-wheel.py" "$1" "$2"
}

case_16_local_wheels() {
    local kw='kerbside-0.8.0.dev1-py3-none-any.whl'
    local pw='kerbside_proxy-0.8.0.dev1-py3-none-manylinux_2_28_x86_64.whl'
    make_wheel "${WORK}/wheels-a/${kw}" 'kerbside wheel 1'
    make_wheel "${WORK}/wheels-a/${pw}" 'kerbside-proxy wheel 1'

    CURRENT_CASE='case 16: bootstrap copies and installs local wheels'
    install_stub_code
    run_bootstrap "$(write_vars wheels-a "{\"kerbside_local_wheels\": [
      \"${WORK}/wheels-a/${kw}\", \"${WORK}/wheels-a/${pw}\"]}")" || fail 'bootstrap failed'
    # Each from a copy in kerbside_state_dir/wheels.
    local wheel installed
    for wheel in "${kw}" "${pw}"; do
        installed="$(grep -F "/${wheel}" "${WORK}/uv-install-args" || true)"
        [ -n "${installed}" ] \
            || fail "bootstrap did not install ${wheel}: $(tr '\n' ' ' < "${WORK}/uv-install-args")"
        case "${installed}" in
            "${STATE}/wheels/"*) ;;
            *) fail "bootstrap installed ${wheel} from ${installed}, not from ${STATE}/wheels" ;;
        esac
        cmp -s "${WORK}/wheels-a/${wheel}" "${installed}" \
            || fail "${installed} is not a copy of the control node's ${wheel}"
    done
    installed_lacks 'kerbside>=0.7.0'
    installed_has gunicorn
    installed_has 'shakenfist-client>=0.8.3'
    grep -qx 'kerbside wheel 1' "${BSITE}/kerbside/db.py" \
        || fail 'the kerbside wheel was not installed'
    grep -qx 'kerbside-proxy wheel 1' "${BVENV}/bin/kerbside-proxy" \
        || fail 'the kerbside_proxy wheel was not installed'
    FIRST_CODE_HASH="${CODE_HASH}"
    SEEN_CODE_HASHES=("${CODE_HASH}")

    CODE_HASH_CASE='case 16'
    STEP_VARS=("${WORK}/vars/wheels-a.json")
    code_hash_step 'the same wheels again' same :
    assert_output_lacks "changed: [localhost] => (item=${WORK}/wheels-a/"

    # The same bytes from elsewhere on the control node, with a new mtime.
    mkdir -p "${WORK}/wheels-b"
    cp "${WORK}/wheels-a/${kw}" "${WORK}/wheels-a/${pw}" "${WORK}/wheels-b/"
    touch -d '2021-01-01' "${WORK}/wheels-b/${kw}"
    STEP_VARS=("$(write_vars wheels-b "{\"kerbside_local_wheels\": [
      \"${WORK}/wheels-b/${kw}\", \"${WORK}/wheels-b/${pw}\"]}")")
    code_hash_step 'the same wheels from another directory' same :

    code_hash_step 'a rebuilt kerbside wheel' new \
        make_wheel "${WORK}/wheels-b/${kw}" 'kerbside wheel 2'
    code_hash_step 'a rebuilt kerbside_proxy wheel' new \
        make_wheel "${WORK}/wheels-b/${pw}" 'kerbside-proxy wheel 2'

    CURRENT_CASE='case 16: a kerbside_proxy wheel alone replaces only the proxy package'
    rm -rf "${WORK}/wheels-c"
    make_wheel "${WORK}/wheels-c/${pw}" 'kerbside-proxy wheel 3'
    run_bootstrap "$(write_vars wheels-c "{\"kerbside_local_wheels\": [
      \"${WORK}/wheels-c/${pw}\"], \"kerbside_proxy_package\": \"kerbside-proxy==0.7.0\"}")" \
        || fail 'bootstrap failed'
    installed_has 'kerbside>=0.7.0'
    installed_lacks 'kerbside-proxy==0.7.0'
    grep -qF "/${pw}" "${WORK}/uv-install-args" || fail "bootstrap did not install ${pw}"
}

case_20_index_url() {
    CURRENT_CASE='case 20: bootstrap gives pip and uv kerbside_index_url in configuration files'
    local url="https://kerbside:${INDEX_SECRET}@pypi.example.com/simple"
    install_stub_code
    VERBOSITY=-vvv run_bootstrap "$(write_vars index-url "{\"kerbside_index_url\": \"${url}\"}")" \
        || fail 'bootstrap failed'
    [ "$(cat "${WORK}/pip-index")" = "$(printf '[global]\nindex-url = %s' "${url}")" ] \
        || fail "pip's configuration does not name kerbside_index_url"
    [ "$(cat "${WORK}/uv-index")" = "$(printf '[[index]]\nurl = "%s"\ndefault = true' "${url}")" ] \
        || fail "uv's configuration does not name kerbside_index_url"
    [ ! -e "$(cat "${WORK}/pip-config")" ] || fail 'the package index configuration was left behind'
    run_bootstrap || fail 'bootstrap failed'
    [ -z "$(cat "${WORK}/pip-config" "${WORK}/uv-index")" ] || fail 'an index was set without kerbside_index_url'

    CURRENT_CASE='case 20: validate refuses a password in kerbside_pip_extra'
    validate_fails 'kerbside_pip_extra on localhost holds a URL with credentials in it' \
        "$(write_vars pip-extra-password '{"kerbside_pip_extra": "--index-url https://u:p@index.example.com/simple"}')"
    validate_fails 'kerbside_pip_extra on localhost holds a URL with credentials in it' \
        "$(write_vars pip-extra-token '{"kerbside_pip_extra": "--index-url https://ghp_deadbeef@index.example.com/simple"}')"
    validate_passes "$(write_vars pip-extra-plain '{"kerbside_pip_extra": "--index-url https://index.example.com/simple"}')"
}

# A consuming playbook which includes the role through main runs validate not
# at all, and bootstrap is the entry point every path reaches first, so the
# checks which stop a deploy doing something other than what it was asked run
# there too (#725). Each configuration here is the one case 2 or case 18 hands
# validate, so the two entry points cannot come to disagree about it.
case_21_bootstrap_checks() {
    install_stub_code

    CURRENT_CASE='case 21: bootstrap refuses a source type the role has no client libraries for'
    bootstrap_fails 'has sources of type\(s\) shakenfist, which kerbside_source_client_packages or' \
        "${CLIENTS_MISSING_TYPE_VARS}"

    CURRENT_CASE='case 21: bootstrap refuses a client library entry without a directory'
    bootstrap_fails 'maps the source type shakenfist, which kerbside_sources uses' \
        "${CLIENTS_NO_DIRECTORY_VARS}"

    CURRENT_CASE='case 21: bootstrap refuses kerbside_client_package, which the role no longer reads'
    bootstrap_fails 'kerbside_client_package is set on localhost, but the role no longer reads it' \
        "${CLIENT_PACKAGE_REMOVED_VARS}"

    CURRENT_CASE='case 21: bootstrap refuses an extra setting which is a list or a mapping'
    bootstrap_fails 'sets firewall_permitted_channels, log_verbose to something other than one line of text' \
        "${EXTRA_NOT_SCALAR_VARS}"

    CURRENT_CASE='case 21: bootstrap refuses an extra setting with no value'
    bootstrap_fails 'sets keystone_auth_url to nothing at all' "${EXTRA_NULL_VARS}"

    # bootstrap's own variables carry no kerbside_hosts, which is what the
    # checks must not be guarded by: validate skips everything without it,
    # because it runs whether or not Kerbside is being deployed, while a host
    # running bootstrap is being deployed to by definition.
    CURRENT_CASE='case 21: bootstrap still installs with a configuration the checks allow'
    run_bootstrap || fail 'bootstrap failed'
    [ -n "${CODE_HASH}" ] || fail 'bootstrap did not report a code hash'
    installed_has 'shakenfist-client>=0.8.3'
}

case_15_bootstrap_code_hash
case_16_local_wheels
case_20_index_url
case_21_bootstrap_checks
finish bootstrap 'Create the Kerbside virtualenv'
