# shellcheck shell=bash
#
# A stub virtualenv for bootstrap to install into, and the functions which run
# bootstrap against it, for the test scripts which need them. Nothing is
# installed from PyPI. Source harness.sh first.

# bootstrap's virtualenv, a stub: its Python only answers bootstrap's
# site-packages question, its pip records the configuration file it was
# given. Its uv records that file and what it was asked to install, unpacks any
# wheel among it, and freezes ${WORK}/freeze.txt, with any wheel it installed as
# a file URL in place of that package's line, or fails to when ${WORK}/uv-freeze-fails exists. uv
# refuses to run without VIRTUAL_ENV set to the virtualenv, as the real one
# would then look elsewhere. bin/activate exists, so bootstrap does not create
# the virtualenv.
BVENV="${WORK}/bvenv"
BSITE="${BVENV}/lib/site-packages"
mkdir -p "${BVENV}/bin" "${BSITE}/kerbside/__pycache__" "${BSITE}/shakenfist_client"
: > "${BVENV}/bin/activate"
printf '#!/bin/sh\necho %s\n' "'${BSITE}'" > "${BVENV}/bin/python"
cat > "${BVENV}/bin/pip" << EOF
#!/bin/sh
echo "\${PIP_CONFIG_FILE:-}" > '${WORK}/pip-config'
if [ -n "\${PIP_CONFIG_FILE:-}" ]; then cat "\${PIP_CONFIG_FILE}"; fi > '${WORK}/pip-index'
EOF
cat > "${BVENV}/bin/uv" << EOF
#!/bin/sh
if [ "\${VIRTUAL_ENV:-}" != '${BVENV}' ]; then
    echo "uv stub: VIRTUAL_ENV is '\${VIRTUAL_ENV:-}', not the virtualenv" >&2
    exit 2
fi
case "\$1 \$2" in
    'pip install')
        shift 2
        printf '%s\n' "\$@" > '${WORK}/uv-install-args'
        if [ -n "\${UV_CONFIG_FILE:-}" ]; then cat "\${UV_CONFIG_FILE}"; fi > '${WORK}/uv-index'
        for arg in "\$@"; do
            case "\${arg##*/}" in
                kerbside_proxy-*.whl) '${PY}' -m zipfile -e "\${arg}" '${BVENV}/bin' ;;
                kerbside-*.whl) '${PY}' -m zipfile -e "\${arg}" '${BSITE}' ;;
            esac
        done ;;
    'pip freeze')
        if [ -f '${WORK}/uv-freeze-fails' ]; then
            echo 'uv stub: freeze failed' >&2
            exit 1
        fi
        wheels="\$(grep '[.]whl\$' '${WORK}/uv-install-args' || true)"
        for wheel in \${wheels}; do
            case "\${wheel##*/}" in
                kerbside_proxy-*) echo "kerbside-proxy @ file://\${wheel}" ;;
                kerbside-*) echo "kerbside @ file://\${wheel}" ;;
            esac
        done
        if echo "\${wheels}" | grep -q '/kerbside-[^/]*\$'; then
            grep -v '^kerbside==' '${WORK}/freeze.txt'
        else
            cat '${WORK}/freeze.txt'
        fi ;;
    *) echo "uv stub: unexpected arguments: \$*" >&2; exit 2 ;;
esac
EOF
chmod +x "${BVENV}/bin/python" "${BVENV}/bin/pip" "${BVENV}/bin/uv"
: > "${WORK}/uv-install-args"

# The installed code, as files whose contents a case can change.
install_stub_code() {
    rm -rf "${BSITE}/kerbside"
    mkdir -p "${BSITE}/kerbside/__pycache__" "${BSITE}/shakenfist_client"
    echo 'kerbside 0.7.0' > "${BSITE}/kerbside/__init__.py"
    echo 'kerbside.db 0.7.0' > "${BSITE}/kerbside/db.py"
    echo 'bytecode at time 1' > "${BSITE}/kerbside/__pycache__/db.cpython-313.pyc"
    echo 'shakenfist_client 0.8.0' > "${BSITE}/shakenfist_client/__init__.py"
    echo 'kerbside-proxy 0.7.0' > "${BVENV}/bin/kerbside-proxy"
    write_freeze kerbside==0.7.0 gunicorn==23.0.0 pip==26.2.1 shakenfist-client==0.8.0 \
        sqlalchemy==2.0.40 uv==0.12.23
}

# write_freeze LINE...: what uv pip freeze prints, in the order given.
write_freeze() {
    printf '%s\n' "$@" > "${WORK}/freeze.txt"
}

# bootstrap's extra vars: no kerbside_code_hash, since an extra var would
# outrank the fact bootstrap sets, and the stub virtualenv. Its one source is
# a Shaken Fist one, so the client is installed and hashed.
SYSTEM_KEY="${SYSTEM_KEY}" USER_NAME="$(id -un)" GROUP_NAME="$(id -gn)" STATE="${STATE}" \
    BVENV="${BVENV}" "${PY}" "${ROLE_TEST_DIR}/write-bootstrap-vars.py" "${WORK}/bootstrap-common.json"

# run_bootstrap [extra vars file...]: bootstrap against the stub virtualenv,
# without its apt, user and group tasks. Returns its status, and leaves the
# hash in CODE_HASH.
run_bootstrap() {
    local rc=0
    ANSIBLE_SKIP_TAGS=packages,system-users COMMON_VARS="${WORK}/bootstrap-common.json" \
        run_ansible "${WORK}/bootstrap.yml" "$@" || rc=$?
    CODE_HASH="$(sed -n 's/.*"msg": "CODE_HASH=\([0-9a-f]\{64\}\)".*/\1/p' "${LAST_LOG}")"
    return "${rc}"
}

# bootstrap_fails PATTERN [extra vars file...]: bootstrap must refuse the
# configuration with a failure matching the extended regex PATTERN, before it
# changes anything on the host. The checks it refuses from are first, so a
# refusal leaves the host as it was and reports no code hash.
bootstrap_fails() {
    local pattern="$1"
    shift
    if run_bootstrap "$@"; then
        fail "bootstrap succeeded, expected a failure matching '${pattern}'"
    fi
    grep -qE -- "${pattern}" "${LAST_LOG}" || fail "the failure does not match '${pattern}'"
    [ "${CHANGED}" = 0 ] || fail "bootstrap changed ${CHANGED} thing(s) before refusing"
    [ -z "${CODE_HASH}" ] || fail 'bootstrap reported a code hash although it refused'
}

# installed_has / installed_lacks ARG: what bootstrap last asked uv to
# install, one argument a line.
installed_has() {
    grep -qxF -- "$1" "${WORK}/uv-install-args" \
        || fail "bootstrap did not install $1: $(tr '\n' ' ' < "${WORK}/uv-install-args")"
}

installed_lacks() {
    if grep -qxF -- "$1" "${WORK}/uv-install-args"; then
        fail "bootstrap installed $1"
    fi
}
