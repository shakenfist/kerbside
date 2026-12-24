#!/bin/bash
# Tear down the kerbside direct-qemu CI lane (best-effort, never errors).
#
# Kills ryll, kerbside (daemon + gunicorn), and QEMU by their pidfiles,
# then removes the workdir.

WORKDIR="${WORKDIR:-/tmp/kerbside-ci}"

# shellcheck source=tools/lib/process.sh
. "$(cd "$(dirname "$0")" && pwd)/../lib/process.sh"

# ── Kill processes in reverse startup order ───────────────────────────────────

stop_pid_file 'ryll' "${WORKDIR}/ryll.pid"
stop_pid_file 'kerbside-daemon' "${WORKDIR}/kerbside.pid"
stop_pid_file 'kerbside-gunicorn' "${WORKDIR}/kerbside-gunicorn.pid"
stop_pid_file 'qemu' "${WORKDIR}/qemu.pid"

# ── Remove workdir ────────────────────────────────────────────────────────────

if [ -d "${WORKDIR}" ]; then
    echo "[lane-down] removing ${WORKDIR}"
    rm -rf "${WORKDIR}" || true
fi

echo "lane down"
exit 0
