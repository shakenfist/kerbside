#!/bin/bash
# Bring up the compose demo for the CI lane.
#
# Brings the stack to healthy. After this exits 0, lane-assert.sh can
# run.
#
# What the image installs as kerbside is KERBSIDE_SOURCE, and this
# script has an opinion about its default rather than a fixed value.
#
# Unset, it builds against the CHECKOUT (/src), because that is what a
# pull request's run must test: the demo's own default installs
# released kerbside from PyPI, which is right for an evaluator and
# useless for a lane gating a change, since it would test the last
# release instead of the pull request.
#
# The nightly run sets it to `kerbside` instead, which is the value
# demo/docker-compose.yml's ${KERBSIDE_SOURCE:-kerbside} resolves to
# when an evaluator sets nothing, so the build argument is the one they
# get. That pairs THIS checkout's glue -- entrypoint.sh,
# kerbside-demo-env, kerbside.ini, sources.yaml -- with a released
# kerbside, which nothing used to exercise; glue depending on an
# unreleased CLI surface broke the documented demo silently once
# already (`kerbside db upgrade` against a release with no `db`
# command). That is issue #749, and the nightly schedule in
# demo-compose.yml is its fix.
#
# The proxy is usually not built here. pyproject.toml carries a
# dev-inclusive floor (kerbside-proxy>=X.dev0), so a checkout install
# resolves the newest dev wheel published from develop by
# dev-proxy-wheel.yml and the daemon is paired with a binary that tracks
# develop. The exception is a checkout whose kerbside.proto that wheel
# was not built from: tools/demo/pair-proxy.sh, run before this, builds
# the proxy from the checkout and exports KERBSIDE_PROXY, which
# docker-compose.yml passes to the image build. See demo/Dockerfile.
#
# A released build must not be handed that wheel: a proxy built for the
# checkout's proto beside a released daemon is refused by the daemon's
# contract check just the same (demo/Dockerfile says so at its
# KERBSIDE_PROXY argument), and a released kerbside pins the matching
# kerbside-proxy itself. So the workflow does not run pair-proxy.sh at
# all for the nightly, and this script refuses a KERBSIDE_PROXY path it
# is handed alongside a released source rather than building an image
# that cannot start.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
DEMO_DIR="${REPO_ROOT}/demo"

# Long enough for a cold image build plus a database initialising plus
# `kerbside db upgrade`, and short enough that a hung lane does not sit
# for the job timeout. The compose healthcheck's own start_period is
# 120s, so this has to exceed it comfortably.
WAIT_TIMEOUT="${WAIT_TIMEOUT:-600}"

# Unset means the checkout, so a pull request's run tests the pull
# request. `kerbside` is the released package, which is what the
# nightly asks for; anything else is a pip requirement or a path the
# caller has chosen deliberately and is passed through untouched.
KERBSIDE_SOURCE="${KERBSIDE_SOURCE:-/src}"
export KERBSIDE_SOURCE

# A checkout-built proxy wheel beside a released daemon is refused by
# the daemon's contract check, so the stack would come up unhealthy and
# the lane would report a packaging failure that is really this
# mistake. Refuse the combination here, where the message can say what
# went wrong. KERBSIDE_PROXY naming a plain requirement rather than a
# path under /src is fine with either source.
if [ "${KERBSIDE_SOURCE}" != '/src' ]; then
    case "${KERBSIDE_PROXY:-}" in
        /src/*)
            echo "ERROR: KERBSIDE_PROXY=${KERBSIDE_PROXY} is a wheel built" >&2
            echo "       from this checkout, and KERBSIDE_SOURCE=${KERBSIDE_SOURCE}" >&2
            echo "       installs a released kerbside. The daemon's contract" >&2
            echo "       check refuses that pairing; do not run" >&2
            echo "       tools/demo/pair-proxy.sh for a released build." >&2
            exit 1
            ;;
    esac
fi

cd "${DEMO_DIR}"

# ── Dump everything a failure needs, then fail ───────────────────────
#
# A bare "up --wait timed out" is close to useless: the interesting
# information is which service is unhealthy and what it last said. This
# runs on any failure path below, so the lane's log always carries the
# diagnosis rather than requiring an artifact download to start
# guessing.
dump_and_die() {
    echo "::group::docker compose ps"
    docker compose ps --all || true
    echo "::endgroup::"
    for svc in db spice-target kerbside; do
        echo "::group::docker compose logs ${svc}"
        docker compose logs --no-color "${svc}" 2>&1 | tail -200 || true
        echo "::endgroup::"
    done
    echo "ERROR: $1" >&2
    exit 1
}

# ── Step 1: A clean slate ────────────────────────────────────────────
#
# `down -v` and not just `down`: the state volume holds the generated CA
# and the JWT signing seed, and a lane that reused them would not be
# testing first-run generation, which is the path every evaluator takes.
echo "[lane-up] Removing any previous stack"
docker compose down -v --remove-orphans > /dev/null 2>&1 || true

# ── Step 2: Validate before building ─────────────────────────────────
#
# Seconds, and it catches a compose schema error or a Dockerfile syntax
# error before a multi-minute image build. Cheap enough that the lane
# runs it even though `up` would eventually report the same fault.
echo "[lane-up] Validating the compose file"
docker compose config > /dev/null \
    || dump_and_die "demo/docker-compose.yml is not valid"

# ── Step 3: Build ────────────────────────────────────────────────────
#
# A /src build needs the repository's git metadata in the build context,
# because setuptools_scm derives the version from it. The workflow
# therefore checks out with fetch-depth: 0, and .dockerignore
# deliberately does not exclude .git. A released build reads none of
# that -- it installs a wheel from PyPI -- which is also why it is the
# one mode that works from a git worktree (demo/Dockerfile).
echo "[lane-up] Building the demo image (source: ${KERBSIDE_SOURCE}," \
    "proxy: ${KERBSIDE_PROXY:-kerbside-proxy})"
docker compose build \
    || dump_and_die "the demo image failed to build"

# ── Step 4: Up, and let compose do the waiting ───────────────────────
#
# --wait rather than a hand-rolled poll: the healthchecks in
# docker-compose.yml are already the authority on readiness, and
# get-console.sh waits on the same signal. Duplicating that logic here
# would give the lane a second, subtly different definition of ready.
echo "[lane-up] Starting the stack (timeout ${WAIT_TIMEOUT}s)"
timeout "${WAIT_TIMEOUT}" \
    docker compose up -d --wait \
    || dump_and_die "the stack did not become healthy within ${WAIT_TIMEOUT}s"

echo "[lane-up] Stack is up:"
docker compose ps

# Record what was actually installed. When a contract-hash refusal or a
# packaging regression shows up, the first question is always "which
# versions", and a lane that has to be re-run to answer it wastes a
# cycle.
echo "[lane-up] Installed kerbside versions:"
docker compose exec -T kerbside pip list 2>/dev/null \
    | grep -i '^kerbside' || true

echo "[lane-up] complete"
