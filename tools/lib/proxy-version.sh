# shellcheck shell=bash
#
# Sourceable helpers for the three scripts that derive and stamp the
# kerbside-proxy wheel's version: tools/release/stamp-proxy-version.sh,
# tools/release/stamp-dev-proxy-version.sh and tools/release/build-proxy-wheel.sh.
#
# Shared because all three must agree about whether a tree is stamped: the
# absence of the crate pyproject's `dynamic = ["version"]` line is what stops
# build-proxy-wheel.sh's dev auto-stamp firing on a release build, and a copy
# that anchored the test differently would read a stamped tree as unstamped.
# Issue #816. No side effect at source time: the unit test sources this file.

# The version setuptools_scm derives from the git tag, which is how the
# kerbside wheel derives its own. Empty when setuptools_scm is missing or the
# history is shallow -- a shallow clone cannot count commits since the last v*
# tag -- so every caller checks for empty and says what to pass instead.
proxy_version_from_scm() {
    local repo_root="$1"
    ( cd "${repo_root}" && python3 -m setuptools_scm ) 2>/dev/null || true
}

# The public version, with any PEP 440 local segment (`+g1234abcd`) removed.
# PyPI rejects a local version, so only this form is ever stamped.
proxy_version_public() {
    echo "${1%%+*}"
}

# True when the crate pyproject still declares a dynamic version, which means
# the tree is not release-stamped. Anchored to the whole line: it is the only
# `dynamic` line in the file, and a looser test would also match the static
# `version = ` line a stamp leaves behind.
proxy_pyproject_is_dynamic() {
    grep -Fxq 'dynamic = ["version"]' "$1"
}

# Replace that declaration with a static version. maturin prefers a static
# [project] version over the one it would read from Cargo.toml, which is what
# lets a PEP 440 dev version -- not valid Cargo semver -- be stamped at all.
proxy_pyproject_stamp() {
    local py_toml="$1"
    local version="$2"
    if ! [[ "${version}" =~ ^[0-9][0-9A-Za-z.+-]*$ ]]; then
        echo "refusing to stamp odd version: ${version}" >&2
        return 1
    fi
    sed -i "s/^dynamic = \[\"version\"\]\$/version = \"${version}\"/" \
        "${py_toml}"
}
