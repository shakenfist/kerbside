#!/bin/bash
#
# kerbside_extra_settings reaches kerbside.ini, and a name the role owns, a name
# which is not an INI key and a name Kerbside has no setting for are refused
# (#629). It crosses validate, config and bootstrap, so it has a script of its
# own.

set -euo pipefail

# shellcheck source=tools/ansible/role-test/harness.sh
. "$(dirname "${BASH_SOURCE[0]}")/harness.sh"
# shellcheck source=tools/ansible/role-test/bootstrap-stubs.sh
. "${ROLE_TEST_DIR}/bootstrap-stubs.sh"

EXTRA_SETTINGS_VARS="$(write_vars extra-settings "{\"kerbside_extra_settings\": {
  \"log_verbose\": true, \"console_token_duration\": 120,
  \"keystone_auth_url\": \"https://keystone.example.com:5000/v3\",
  \"keystone_service_auth_user\": \"kerbside\",
  \"keystone_service_auth_password\": \"${KEYSTONE_PASSWORD}\"}}")"

case_18_extra_settings() {
    # kerbside.ini carried the fifteen settings the role writes from its own
    # variables and nothing else, so a role-deployed Kerbside could not be
    # given a Keystone login, a firewall mode or verbose logging at all
    # (#629). kerbside_extra_settings carries the rest, and each way of
    # getting one wrong is refused somewhere.
    CURRENT_CASE='case 18: validate refuses an extra setting the role writes itself'
    validate_fails 'sets public_fqdn, sql_url, which the role writes into kerbside.ini itself' \
        "$(write_vars extra-owned '{"kerbside_extra_settings": {
          "sql_url": "mysql://x/y", "public_fqdn": "elsewhere.example.com",
          "log_verbose": true}}')"
    assert_validate_refused

    CURRENT_CASE='case 18: validate refuses an extra setting which is not an INI key'
    validate_fails 'name\(s\) KEYSTONE_AUTH_URL, log-verbose, which are not Kerbside INI keys' \
        "$(write_vars extra-malformed '{"kerbside_extra_settings": {
          "log-verbose": true, "KEYSTONE_AUTH_URL": "https://k.example.com"}}')"
    assert_validate_refused

    # YAML, not JSON, whose keys are always strings: an unquoted 80 is a
    # number and an unquoted true a boolean, which reached the name check
    # as themselves and failed it with a Jinja error, not its message.
    CURRENT_CASE='case 18: validate refuses an extra setting whose name is not text'
    validate_fails 'name\(s\) 80, True, which are not Kerbside INI keys' \
        "$(write_vars extra-not-text-key '{kerbside_extra_settings: {
          80: x, true: x, log_verbose: true}}')"
    assert_validate_refused

    CURRENT_CASE='case 18: validate refuses an extra setting with no value'
    validate_fails 'sets keystone_auth_url to nothing at all' \
        "$(write_vars extra-null '{"kerbside_extra_settings": {
          "keystone_auth_url": null, "log_verbose": true}}')"
    assert_validate_refused

    # Rendered, each would be one well-formed INI line naming a real
    # setting, or more than one, so no check on the host can refuse them.
    CURRENT_CASE='case 18: validate refuses an extra setting which is a list or a mapping'
    validate_fails 'sets firewall_permitted_channels, log_verbose to something other than one line of text' \
        "${EXTRA_NOT_SCALAR_VARS}"
    assert_validate_refused

    CURRENT_CASE='case 18: validate refuses an extra setting with a line break in it'
    validate_fails 'sets firewall_mode, log_verbose to something other than one line of text' \
        "$(write_vars extra-multiline '{"kerbside_extra_settings": {
          "firewall_mode": "permissive\nlog_verbose = true",
          "log_verbose": "true\r", "console_token_duration": 120}}')"
    assert_validate_refused

    CURRENT_CASE='case 18: validate passes settings Kerbside has'
    VERBOSITY=-vvv validate_passes "${EXTRA_SETTINGS_VARS}"

    CURRENT_CASE='case 18: config writes them after its own settings'
    VERBOSITY=-vvv config_passes "${EXTRA_SETTINGS_VARS}"
    # The role's own settings must still come first: later wins in
    # configparser, so an extra setting must not be able to shadow one.
    ini_has --after sql_url \
        'log_verbose=True' \
        'console_token_duration=120' \
        'keystone_auth_url=https://keystone.example.com:5000/v3' \
        'keystone_service_auth_user=kerbside' \
        "keystone_service_auth_password=${KEYSTONE_PASSWORD}"

    CURRENT_CASE='case 18: config refuses a setting Kerbside does not have'
    # Rendered, then refused by the check kerbside.ini is held to, so the
    # running file stays: Kerbside ignores an unknown setting rather than
    # refusing it, which would make a misspelling do nothing in silence.
    config_fails 'kerbside.ini refused: log_verbos is not one of' \
        "$(write_vars extra-unknown '{"kerbside_extra_settings": {
          "log_verbos": true}}')"

    CURRENT_CASE='case 18: bootstrap installs the login clients for a Keystone login'
    local client
    for client in keystoneauth1 keystoneclient; do
        mkdir -p "${BSITE}/${client}"
        echo "${client} stub" > "${BSITE}/${client}/__init__.py"
    done
    install_stub_code
    run_bootstrap "${EXTRA_SETTINGS_VARS}" || fail 'bootstrap failed with a Keystone login'
    installed_has keystoneauth1
    installed_has python-keystoneclient
    installed_lacks openstacksdk

    CURRENT_CASE='case 18: bootstrap installs no login client without one'
    run_bootstrap || fail 'bootstrap failed'
    installed_lacks keystoneauth1
    installed_lacks python-keystoneclient
}

case_18_extra_settings
# Not "Write kerbside.ini": kerbside_extra_settings is no_log and one of its
# values here is "kerbside", which ansible therefore redacts from task names.
finish extra-settings "Compute Kerbside's desired state"
