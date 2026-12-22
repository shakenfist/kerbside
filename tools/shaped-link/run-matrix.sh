#!/bin/bash
# Shaped-link keypress-to-draw measurement for kerbside-proxy.
#
# Runs a matrix of (link profile x screen activity x proxy socket
# settings) cases and writes one results directory per case. The
# procedure, the host it was last run on and the results are in
# docs/performance/proxy-backpressure.md; read that first.
#
# Topology, all unprivileged. The script re-executes itself under
# `unshare -rn` (a user plus network namespace, "server side"), where it
# runs qemu (the keydraw guest), mock-grpc-server.py and kerbside-proxy
# on 10.77.0.1. ryll runs in a nested network namespace ("client side",
# 10.77.0.2) joined to the server side by a veth pair. Only that veth
# pair is shaped, in both directions, with netem delay plus rate; the
# proxy's backend leg to qemu stays on the unshaped loopback.
#
#   ryll --(veth, shaped)--> kerbside-proxy --(loopback)--> qemu
#
# A helper display (streaming_video "helper" in DISPLAYS) puts andris, a
# standalone SPICE server, in front of qemu instead of qemu's own
# spice-server. qemu runs with -display dbus,p2p=on and no -spice; andris
# attaches to it through qemu's QMP socket (--platform qemu) and listens
# where spice-server would, with the same ticket, so the mock control
# plane and the proxy are unchanged:
#
#   ryll --(veth, shaped)--> kerbside-proxy --(loopback)--> andris
#        --(D-Bus, peer to peer)--> qemu
#
# Usage: run-matrix.sh
#
# Inputs (environment):
#   WORKDIR        results and scratch (default ./shaped-link-results)
#   PROXY_BIN      kerbside-proxy binary (default: release build in-tree)
#   RYLL_BIN       ryll built by build-ryll.sh (required)
#   GUEST_DIR      vmlinuz + initrd.gz from build-guest.sh (required
#                  unless DISPLAYS names a guest per display)
#   MOCK_PYTHON    python with grpcio and kerbside importable
#                  (default: .tox/py3/bin/python)
#   PROFILES       "rtt_ms:rate_mbit[:loss_pct] ..." (default
#                  "20:50 80:10"; a rate of 0 leaves the veth unshaped,
#                  e.g. "0:0"). loss_pct, optional, is a decimal
#                  percentage of packets netem drops, uncorrelated and
#                  per packet, e.g. "80:10:1" or "150:2:0.5" -- but see
#                  the GSO note at the veth setup for what "per packet"
#                  means to a UDP sender. Each veth end drops
#                  independently, so it is a one-way rate applied in
#                  both directions, not a round-trip one.
#                  An explicit ":0" shapes exactly as omitting the
#                  field does -- no loss term reaches the qdisc, so the
#                  line is the historical one -- but it still names the
#                  case directory "-0pct", so an explicit control and
#                  an old no-loss run stay in separate directories.
#                  Omitted, the qdisc is the same one the rig built
#                  before it knew about loss and the case directory
#                  keeps its "<rtt>ms-<rate>mbit" name; given, the
#                  directory gains a "-<loss>pct" suffix, so results at
#                  different loss levels neither collide nor merge. A
#                  loss term with a rate of 0 shapes loss alone, with
#                  no delay and no rate limit. "0.0" and "0.00" are
#                  read as "0", so a decimal sweep's control cell is
#                  the historical line and not a "-0.0pct" directory.
#                  One worked invocation, the client leg's congestion
#                  controller under loss -- the question
#                  docs/performance/proxy-backpressure.md leaves open
#                  and names this rig for:
#                    for cc in cubic bbr; do
#                      CC="${cc}" WORKDIR="$(pwd)/shaped-link-${cc}" \
#                        RYLL_BIN=... GUEST_DIR=... \
#                        PROFILES='80:10:1 150:2:1' \
#                        ACTIVITIES=busy:30:3 CONFIGS=stock:0:0 \
#                        ./run-matrix.sh
#                    done
#                  One WORKDIR per controller, because CC is not part
#                  of a case name and the two sets of results would
#                  otherwise merge
#   ACTIVITIES     "name:fps:noise_bits ..." (fps 0 = idle;
#                  default "idle:0:0 busy:30:3")
#   CONFIGS        "name:notsent_lowat:backend_rcvbuf[:flags[:displays]] ..."
#                  (0 disables; default "stock:0:0 tuned:131072:262144").
#                  flags, optional, are extra proxy flags separated by
#                  commas, each written --flag or --flag=value, e.g.
#                  "tx:0:0:--transcode-display,--transcode-ack-window=40"
#                  (the proxy must be built with FEATURES=transcode for
#                  those). displays, optional, are DISPLAYS names
#                  separated by commas: the config then runs only with
#                  those displays, e.g. a transcoded config only with
#                  streaming off, since the transcoder never streams
#                  whatever the display allows
#   DISPLAYS       "name:qemu_bin:streaming_video:guest_dir ..." -- the
#                  display side of each case, interleaved with CONFIGS.
#                  streaming_video is off, all, filter or "default"
#                  (qemu's own default, which is off), or "helper" for
#                  qemu's D-Bus display behind andris (see above, and
#                  ANDRIS_BIN); guest_dir holds
#                  a build-guest.sh output, so a guest with a patched
#                  drm_kms_helper.ko (build-guest.sh KMS_HELPER=) can be
#                  compared with a stock one. Default: one display,
#                  qemu-system-x86_64 from PATH, qemu's default
#                  streaming, GUEST_DIR. Case names gain a "<name>-"
#                  prefix only when DISPLAYS is set.
#   ANDRIS_BIN     andris built by build-andris.sh, with its qemu
#                  platform (required when a display is "helper")
#   ANDRIS_ARGS    extra andris arguments for helper displays, e.g.
#                  --jpeg-quality=0 (default none)
#   GUEST_VGA      the guest's display device: virtio (virtio-vga, the
#                  default) or std (qemu's std-vga, driven by bochs-drm in
#                  the guest, which build-guest.sh includes). It applies to
#                  every display in the run
#   REPEATS        passes over the matrix (default 2); configs are
#                  interleaved inside each pass to spread drift evenly
#   SAMPLES        key presses per case (default 40)
#   ACTIVITY_DELAY seconds after guest boot before the activity starts
#                  (default 0). Set it when a display streams, because
#                  spice-server segfaults when a client states a codec
#                  preference at connect while streams exist, as ryll
#                  does -- every released version and master; about 8 s
#                  puts the start after ryll has connected
#   WARMUP         seconds between ryll connecting and the first key
#                  press (default 5); keep it past ACTIVITY_DELAY
#   BUFFER_BDP     bottleneck queue per direction in BDPs (default 1)
#   RYLL_ARGS      extra ryll arguments, e.g. -v to log display
#                  traffic for upstream/qemu/rig/tools/ryllana.py in
#                  kerbside-patches (default none; -v costs client CPU)
#   CC             congestion control for the server namespace, which
#                  is the sender of display traffic on the shaped leg
#                  (default: the kernel's; "bbr" needs the tcp_bbr
#                  module loaded on the host first, as root)
#   QUALITY        1 takes screenshots for image quality after the key
#                  presses (default 0, none): capture-quality.py saves
#                  mid.png with the activity running and frozen.png once
#                  it has been frozen on its final frame and settled, and
#                  quality.sh scores both against a reference. Needs a
#                  guest built with kd.frames support. docs/testing.md
#                  describes the sequence
#   QUALITY_FREEZE_FRAME  the final activity frame, kd.frames (default
#                  36000, 20 minutes at 30 fps). It freezes on F12 or on
#                  reaching that; a case that froze before its last key
#                  press is marked froze-early, its samples discarded
#   QUALITY_SETTLE_MIN  seconds after the freeze before looking for a
#                  settled display (default 2); keep it longer than the
#                  transcoder's --transcode-lossless-delay-ms
#   QUALITY_SETTLE_MAX  seconds after the freeze to give up waiting for a
#                  settled display, and take frozen.png anyway (default 60)
#
# Each case writes WORKDIR/<profile>/<activity>/<config>-r<N>/ with
# keydraw.csv/.json (latency samples and draw counts), metrics-{0,1}.txt
# (proxy /metrics before and after), ss.txt (`ss -tinm` every 0.5 s on
# the server side), ackwin.txt (the proxy's ACK-window metrics, sampled
# with ss), proc.txt (the proxy's and qemu's CPU time and RSS, from /proc,
# sampled with ss and on to the end of the case; a helper display adds
# andris's, as its own line) and logs. A helper display also writes
# andris.log, and an andris-died marker if andris exited during the case.
# A repeat that took no samples says why in a marker file: probe-unanswered
# or setup-failed (see docs/testing.md), neither of them pooled.
# With QUALITY=1
# it adds mid.png, frozen.png and screenshots.json (when each was taken,
# and whether the display settled). summarise.py turns WORKDIR into
# tables.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
DQ="${REPO_ROOT}/tools/direct-qemu"

WORKDIR="$(realpath -m "${WORKDIR:-./shaped-link-results}")"
PROXY_BIN="${PROXY_BIN:-${REPO_ROOT}/rust/kerbside-proxy/target/release/kerbside-proxy}"
RYLL_BIN="${RYLL_BIN:?set RYLL_BIN to a ryll built by build-ryll.sh}"
if [ -z "${DISPLAYS:-}" ]; then
    GUEST_DIR="${GUEST_DIR:?set GUEST_DIR to build-guest.sh output, or set DISPLAYS}"
fi
MOCK_PYTHON="${MOCK_PYTHON:-${REPO_ROOT}/.tox/py3/bin/python}"
PROFILES="${PROFILES:-20:50 80:10}"
ACTIVITIES="${ACTIVITIES:-idle:0:0 busy:30:3}"
CONFIGS="${CONFIGS:-stock:0:0 tuned:131072:262144}"
DISPLAYS_SET="${DISPLAYS:+1}"
DISPLAYS="${DISPLAYS:-default:qemu-system-x86_64:default:${GUEST_DIR}}"
REPEATS="${REPEATS:-2}"
SAMPLES="${SAMPLES:-40}"
ACTIVITY_DELAY="${ACTIVITY_DELAY:-0}"
WARMUP="${WARMUP:-5}"
BUFFER_BDP="${BUFFER_BDP:-1}"
CC="${CC:-}"
QUALITY="${QUALITY:-0}"
QUALITY_FREEZE_FRAME="${QUALITY_FREEZE_FRAME:-36000}"
QUALITY_SETTLE_MIN="${QUALITY_SETTLE_MIN:-2}"
QUALITY_SETTLE_MAX="${QUALITY_SETTLE_MAX:-60}"
read -r -a RYLL_EXTRA <<< "${RYLL_ARGS:-}"
ANDRIS_BIN="${ANDRIS_BIN:-}"
read -r -a ANDRIS_EXTRA <<< "${ANDRIS_ARGS:-}"
GUEST_VGA="${GUEST_VGA:-virtio}"
TC=/usr/sbin/tc
ETHTOOL=/usr/sbin/ethtool

# keydraw-latency.py's exit codes for the two probe failures, which mean
# opposite things and so get different markers below. Its copy of these
# numbers is the original; test_shaped_link_tools.py holds the two in step.
KEYDRAW_RIG_FAULT=3
KEYDRAW_PROBE_UNANSWERED=4

SERVER_IP=10.77.0.1
CLIENT_IP=10.77.0.2
SPICE_PORT=5910
PROXY_SECURE_PORT=5900
PROXY_INSECURE_PORT=5901
PROM_PORT=13030
TICKET='shaped-link-ticket'
# Unix socket paths must stay under ~108 bytes, so they do not live in
# WORKDIR.
SOCK_DIR="$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/sl.XXXXXX")"

log() { echo "[shaped-link] $*" >&2; }

# ── Re-exec inside a user + network namespace ────────────────────────────────

if [ -z "${SHAPED_LINK_INNER:-}" ]; then
    for f in "${PROXY_BIN}" "${RYLL_BIN}" "${MOCK_PYTHON}"; do
        if [ ! -e "${f}" ]; then
            echo "ERROR: ${f} not found" >&2
            exit 1
        fi
    done
    for display in ${DISPLAYS}; do
        IFS=: read -r _ dqemu dstream dguest <<< "${display}"
        case "${dstream}" in
            default|off|all|filter) ;;
            helper)
                if [ -z "${ANDRIS_BIN}" ] || [ ! -x "${ANDRIS_BIN}" ]; then
                    echo "ERROR: a helper display needs ANDRIS_BIN, an andris built by build-andris.sh" >&2
                    exit 1
                fi ;;
            *) echo "ERROR: streaming_video ${dstream} is not off, all, filter, default or helper" >&2
               exit 1 ;;
        esac
        command -v "${dqemu}" >/dev/null || { echo "ERROR: ${dqemu} not found" >&2; exit 1; }
        for f in "${dguest}/vmlinuz" "${dguest}/initrd.gz"; do
            [ -e "${f}" ] || { echo "ERROR: ${f} not found" >&2; exit 1; }
        done
    done
    display_names=" "
    for display in ${DISPLAYS}; do
        display_names="${display_names}${display%%:*} "
    done
    for config in ${CONFIGS}; do
        IFS=: read -r cname _ _ _ cdisplays <<< "${config}"
        IFS=, read -r -a wanted <<< "${cdisplays}"
        for d in "${wanted[@]}"; do
            case "${display_names}" in
                *" ${d} "*) ;;
                *) echo "ERROR: config ${cname} names display ${d}, which DISPLAYS lacks" >&2
                   exit 1 ;;
            esac
        done
    done
    case "${QUALITY}" in
        0|1) ;;
        *) echo "ERROR: QUALITY must be 0 or 1" >&2; exit 1 ;;
    esac
    case "${GUEST_VGA}" in
        virtio|std) ;;
        *) echo "ERROR: GUEST_VGA must be virtio or std" >&2; exit 1 ;;
    esac
    mkdir -p "${WORKDIR}"
    rmdir "${SOCK_DIR}"
    SHAPED_LINK_INNER=1 exec unshare --user --map-root-user --net \
        env SHAPED_LINK_INNER=1 WORKDIR="${WORKDIR}" "$0" "$@"
fi

# ── Server-side namespace setup ──────────────────────────────────────────────

PIDS=()
cleanup() {
    for pid in "${PIDS[@]}"; do
        kill "${pid}" 2>/dev/null || true
    done
    rm -rf "${SOCK_DIR}"
}
trap cleanup EXIT

ip link set lo up
if [ -n "${CC}" ]; then
    echo "${CC}" > /proc/sys/net/ipv4/tcp_congestion_control
fi

# The client namespace is held open by a sleeper; everything client side
# runs through nsenter into it.
unshare --net sleep infinity &
CLIENT_NS_PID=$!
PIDS+=("${CLIENT_NS_PID}")
sleep 0.5
in_client() { nsenter --target "${CLIENT_NS_PID}" --net -- "$@"; }

ip link add sl0 type veth peer name sl1
ip link set sl1 netns "${CLIENT_NS_PID}"
ip addr add "${SERVER_IP}/24" dev sl0
ip link set sl0 up
in_client ip link set lo up
in_client ip addr add "${CLIENT_IP}/24" dev sl1
in_client ip link set sl1 up
# netem's queue limit counts packets, so it must see MTU-sized packets,
# not 64k GSO super-packets. Turning the offloads off is not enough: TCP
# always builds GSO packets and the device segments them after the
# qdisc. Capping the device's GSO size is what makes TCP send one MSS
# per skb.
#
# It only works for TCP. A UDP sender that sets UDP_SEGMENT still hands
# netem one super-packet per write, whatever the device's GSO limits
# say: measured here, 110 queue slots held 1 586 200 bytes with a
# ten-segment UDP sender and 158 620 with a plain one, and a loss term
# then drops whole writes rather than single packets. A UDP client
# measured on this link therefore has to turn its own segmentation
# offload off, and `tc -s qdisc show` will not reveal it if it does not,
# because that packet counter counts segments either way.
for dev in sl0 sl1; do
    ns=()
    [ "${dev}" = sl1 ] && ns=(nsenter --target "${CLIENT_NS_PID}" --net --)
    "${ns[@]}" ip link set "${dev}" gso_max_size 1500 gso_max_segs 1
    "${ns[@]}" "${ETHTOOL}" -K "${dev}" tso off gso off gro off >/dev/null
done

{
    echo "kernel: $(uname -r)"
    for s in net/ipv4/tcp_wmem net/ipv4/tcp_rmem net/core/rmem_max \
            net/core/wmem_max net/ipv4/tcp_notsent_lowat \
            net/ipv4/tcp_congestion_control; do
        echo "${s}: $(tr '\t' ' ' < "/proc/sys/${s}")"
    done
    helper=''
    for display in ${DISPLAYS}; do
        IFS=: read -r dname dqemu dstream dguest <<< "${display}"
        if [ "${dstream}" = 'helper' ]; then
            helper=1
            echo "display ${dname}: $("${dqemu}" --version | head -1)," \
                "D-Bus display behind andris, guest ${dguest}"
        else
            echo "display ${dname}: $("${dqemu}" --version | head -1)," \
                "streaming-video ${dstream}, guest ${dguest}"
        fi
    done
    if [ "${GUEST_VGA}" != 'virtio' ]; then
        echo "guest vga: ${GUEST_VGA}"
    fi
    echo "ryll: ${RYLL_BIN}"
    echo "proxy: ${PROXY_BIN}"
    if [ -n "${helper}" ]; then
        # build-andris.sh leaves the binary in its clone, so name the commit.
        andris_commit="$(git -C "$(dirname "${ANDRIS_BIN}")" rev-parse --short HEAD 2>/dev/null || echo unknown)"
        echo "andris: ${ANDRIS_BIN} ($("${ANDRIS_BIN}" --version), commit ${andris_commit})" \
            "${ANDRIS_ARGS:+args ${ANDRIS_ARGS}}"
    fi
    if [ "${QUALITY}" = 1 ]; then
        echo "quality: freeze frame ${QUALITY_FREEZE_FRAME}," \
            "settle ${QUALITY_SETTLE_MIN}-${QUALITY_SETTLE_MAX}s"
    fi
    if [ -w /dev/kvm ]; then echo 'accel: kvm'; else echo 'accel: tcg'; fi
} > "${WORKDIR}/host.txt"
cat "${WORKDIR}/host.txt" >&2

# One-way netem on each veth end: half the RTT as delay, the full rate,
# a queue of BUFFER_BDP bandwidth-delay products on top of the packets
# that are sitting in the delay line, and the profile's packet loss when
# it named one. Both ends drop at the same percentage and independently
# of each other, which is netem's default uncorrelated per-packet model.
# Without a loss term the qdisc is built exactly as it always was, so
# every figure already recorded against these profiles stays comparable.
shape() {
    local rtt_ms="$1" rate_mbit="$2" loss_pct="${3:-}"
    local limit
    local loss=()
    # An explicit ":0" means the same as omitting the field: no loss term at
    # all, so the qdisc line is byte-for-byte the one this rig has always
    # built. A literal "loss 0%" shapes identically but is not that line, and
    # the whole point of the 0% case is that it is the historical control.
    [ -n "${loss_pct}" ] && [ "${loss_pct}" != '0' ] && loss=(loss "${loss_pct}%")
    if [ "${rate_mbit}" = '0' ]; then
        if [ "${#loss[@]}" -gt 0 ]; then
            "${TC}" qdisc replace dev sl0 root netem "${loss[@]}"
            in_client "${TC}" qdisc replace dev sl1 root netem "${loss[@]}"
            log "shaped: loss ${loss_pct}% per direction, delay and rate unshaped"
            return
        fi
        "${TC}" qdisc del dev sl0 root 2>/dev/null || true
        in_client "${TC}" qdisc del dev sl1 root 2>/dev/null || true
        log 'unshaped (veth only)'
        return
    fi
    limit=$(( (rate_mbit * 1000 * (rtt_ms / 2 + BUFFER_BDP * rtt_ms)) / (8 * 1500) + 10 ))
    local qdisc=(netem delay "$(( rtt_ms / 2 ))ms" rate "${rate_mbit}mbit" limit "${limit}" "${loss[@]}")
    "${TC}" qdisc replace dev sl0 root "${qdisc[@]}"
    in_client "${TC}" qdisc replace dev sl1 root "${qdisc[@]}"
    log "shaped: rtt ${rtt_ms}ms rate ${rate_mbit}mbit limit ${limit} pkts per direction${loss[0]:+ loss ${loss_pct}%}"
}

# ── Long-lived pieces: TLS material and the mock control plane ───────────────

"${DQ}/generate-tls.sh" "${WORKDIR}/tls" >/dev/null
GRPC_SOCKET="${SOCK_DIR}/grpc.sock"
PYTHONPATH="${REPO_ROOT}" "${MOCK_PYTHON}" "${DQ}/mock-grpc-server.py" \
    --socket "${GRPC_SOCKET}" --hypervisor-ip 127.0.0.1 \
    --insecure-port "${SPICE_PORT}" --secure-port 0 --ticket "${TICKET}" \
    > "${WORKDIR}/mock-grpc.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 60); do
    [ -S "${GRPC_SOCKET}" ] && break
    sleep 0.25
done
[ -S "${GRPC_SOCKET}" ] || { echo 'ERROR: mock gRPC server did not start' >&2; exit 1; }

# andris reads the ticket the mock hands the proxy from a file that only its
# user may read.
ANDRIS_TICKET="${SOCK_DIR}/andris-ticket"
(umask 077 && printf '%s' "${TICKET}" > "${ANDRIS_TICKET}")

PROXY_SUBJECT='C=US,O=Kerbside CI,CN=kerbside-ci'
CA_ESCAPED="$(sed ':a;N;$!ba;s/\n/\\n/g' "${WORKDIR}/tls/ca-cert.pem")"
CONSOLE_VV="${WORKDIR}/console.vv"
cat > "${CONSOLE_VV}" << EOF
[virt-viewer]
type=spice
host=${SERVER_IP}
port=${PROXY_INSECURE_PORT}
tls-port=${PROXY_SECURE_PORT}
password=shaped-link-any-token-works
delete-this-file=0
tls-ciphers=DEFAULT
ca=${CA_ESCAPED}
host-subject=${PROXY_SUBJECT}
EOF

wait_port() {
    local port="$1" pid="${2:-}"
    for _ in $(seq 60); do
        if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
            return 0
        fi
        # A server that has already exited will never listen.
        if [ -n "${pid}" ] && ! kill -0 "${pid}" 2>/dev/null; then
            return 1
        fi
        sleep 0.25
    done
    return 1
}

stop_pid() {
    kill "$1" 2>/dev/null || true
    wait "$1" 2>/dev/null || true
}

# One proc.txt line: name, utime and stime in clock ticks, VmRSS in KiB.
# The command name in /proc/<pid>/stat is in parentheses and may contain
# spaces, so the fields are counted from after its closing parenthesis.
sample_proc() {
    local name="$1" pid="$2" stat key value rss=0
    { read -r stat < "/proc/${pid}/stat"; } 2>/dev/null || return 0
    local -a f
    read -r -a f <<< "${stat##*) }"
    while read -r key value _; do
        if [ "${key}" = 'VmRSS:' ]; then
            rss="${value}"
        fi
    done < "/proc/${pid}/status" 2>/dev/null
    echo "${name} ${f[11]} ${f[12]} ${rss}"
}

# Record why a case produced no measurement, stop what it started, and
# fail. summarise.py counts setup-failed repeats instead of pooling them,
# so a systematic setup fault shows as failures rather than as thin data.
fail_case() {
    local out="$1" reason="$2"
    shift 2
    log "${reason}; case recorded as failed"
    echo "${reason}" > "${out}/setup-failed"
    local pid
    for pid in "$@"; do
        stop_pid "${pid}"
    done
    return 1
}

# The quality screenshots, taken after the latency samples. An activity that
# froze on its own before the last key press changed the workload under some
# of the samples, so the case is marked and summarise.py drops its latency.
quality_capture() {
    local out="$1" fps="$2" ryll_sock="$3"
    local wait_frozen=()
    if grep -q 'KEYDRAW FROZEN' "${out}/serial.log" 2>/dev/null; then
        log "the activity froze before the last key press; raise QUALITY_FREEZE_FRAME"
        echo 'the activity froze before the last key press' > "${out}/froze-early"
    elif [ "${fps}" != 0 ]; then
        wait_frozen=(--wait-frozen)
    fi
    python3 "${SCRIPT_DIR}/capture-quality.py" --socket "${ryll_sock}" \
        --out-dir "${out}" --serial "${out}/serial.log" "${wait_frozen[@]}" \
        --settle-min "${QUALITY_SETTLE_MIN}" --settle-max "${QUALITY_SETTLE_MAX}" \
        --client-port "${PROXY_SECURE_PORT}" \
        > "${out}/quality-capture.log" 2>&1 ||
        log "capture-quality.py failed; see ${out}/quality-capture.log"
    if grep -q 'surface mirror lagged' "${out}/ryll.err" 2>/dev/null; then
        log "ryll's surface mirror lagged, so its screenshots may be wrong; see ${out}/ryll.err"
        echo "ryll's surface mirror lagged" > "${out}/mirror-lagged"
    fi
}

# ── One case ─────────────────────────────────────────────────────────────────

run_case() {
    local out="$1" fps="$2" noise="$3" lowat="$4" rcvbuf="$5"
    local qemu="$6" streaming="$7" guest="$8" flags="$9"
    local -a proxy_flags=()
    [ -n "${flags}" ] && IFS=, read -r -a proxy_flags <<< "${flags}"
    local append="console=ttyS0 loglevel=4 rdinit=/init kd.fps=${fps} kd.noise=${noise} kd.delay=${ACTIVITY_DELAY}"
    if [ "${QUALITY}" = 1 ]; then
        append="${append} kd.frames=${QUALITY_FREEZE_FRAME}"
    fi
    mkdir -p "${out}"
    log "case ${out#"${WORKDIR}"/}"

    local -a vga=(-vga none -device virtio-vga)
    [ "${GUEST_VGA}" = 'std' ] && vga=(-vga std)
    local -a display
    local qmp_sock="${SOCK_DIR}/qmp.sock"
    if [ "${streaming}" = 'helper' ]; then
        rm -f "${qmp_sock}"
        # qemu's option strings separate their fields with commas.
        local qmp_opt="unix:${qmp_sock},server=on,wait=off" dbus_opt='dbus,p2p=on,gl=off'
        display=(-qmp "${qmp_opt}" -serial "file:${out}/serial.log" -display "${dbus_opt}")
    else
        local spice="port=${SPICE_PORT},addr=127.0.0.1,password-secret=spice-ticket"
        if [ "${streaming}" != 'default' ]; then
            spice="${spice},streaming-video=${streaming}"
        fi
        display=(-object "secret,id=spice-ticket,data=${TICKET}" -spice "${spice}"
                 -serial "file:${out}/serial.log" -display none)
    fi
    "${qemu}" -machine accel=kvm:tcg -m 512 -smp 2 \
        -kernel "${guest}/vmlinuz" -initrd "${guest}/initrd.gz" \
        -append "${append}" "${vga[@]}" "${display[@]}" \
        > "${out}/qemu.log" 2>&1 &
    local qemu_pid=$!
    # The pids this case stops on a setup failure, newest first.
    local -a server_pids=("${qemu_pid}")
    local andris_pid=''
    if [ "${streaming}" = 'helper' ]; then
        local waited=0
        until [ -S "${qmp_sock}" ]; do
            if [ "${waited}" -ge 60 ] || ! kill -0 "${qemu_pid}" 2>/dev/null; then
                fail_case "${out}" 'qemu QMP socket never appeared' "${qemu_pid}"
                return 1
            fi
            sleep 0.25
            waited=$((waited + 1))
        done
        RUST_LOG="${RUST_LOG:-warn,andris=info}" "${ANDRIS_BIN}" --platform qemu \
            --qmp "${qmp_sock}" --ticket-file "${ANDRIS_TICKET}" \
            --listen "127.0.0.1:${SPICE_PORT}" --no-audio "${ANDRIS_EXTRA[@]}" \
            > "${out}/andris.log" 2>&1 &
        andris_pid=$!
        server_pids=("${andris_pid}" "${qemu_pid}")
        wait_port "${SPICE_PORT}" "${andris_pid}" ||
            { fail_case "${out}" "andris never listened; see ${out}/andris.log" "${server_pids[@]}"; return 1; }
    else
        wait_port "${SPICE_PORT}" "${qemu_pid}" ||
            { fail_case "${out}" 'qemu SPICE port never opened' "${qemu_pid}"; return 1; }
    fi

    # start-rust-proxy.sh waits for every listener and fails if one never
    # comes up (including a binary that rejects the tuning flags).
    "${DQ}/start-rust-proxy.sh" --tls-dir "${WORKDIR}/tls" \
        --api-socket "${GRPC_SOCKET}" --pid-file "${out}/proxy.pid" \
        --log-path "${out}/proxy.log" --binary "${PROXY_BIN}" \
        --secure-port "${PROXY_SECURE_PORT}" \
        --insecure-port "${PROXY_INSECURE_PORT}" \
        --prometheus-port "${PROM_PORT}" --host-subject "${PROXY_SUBJECT}" \
        -- --client-notsent-lowat-bytes "${lowat}" \
        --backend-rcvbuf-bytes "${rcvbuf}" "${proxy_flags[@]}" \
        > "${out}/start-proxy.log" 2>&1 || {
        local failed_pid
        failed_pid="$(cat "${out}/proxy.pid" 2>/dev/null)"
        fail_case "${out}" "proxy did not start; see ${out}/start-proxy.log" \
            "${server_pids[@]}" ${failed_pid:+"${failed_pid}"}
        return 1
    }
    local proxy_pid
    proxy_pid="$(cat "${out}/proxy.pid")"

    # Give the guest time to boot and start drawing before connecting.
    sleep 3
    local ryll_sock="${SOCK_DIR}/ryll.sock"
    rm -f "${ryll_sock}"
    in_client "${RYLL_BIN}" --headless --file "${CONSOLE_VV}" \
        --control-socket "${ryll_sock}" "${RYLL_EXTRA[@]}" > "${out}/ryll.out" 2> "${out}/ryll.err" &
    local ryll_pid=$!
    local waited=0
    until [ -S "${ryll_sock}" ]; do
        if [ "${waited}" -ge 80 ] || ! kill -0 "${ryll_pid}" 2>/dev/null; then
            fail_case "${out}" "ryll control socket never appeared; see ${out}/ryll.err" \
                "${ryll_pid}" "${proxy_pid}" "${server_pids[@]}"
            return 1
        fi
        sleep 0.25
        waited=$((waited + 1))
    done

    (
        while true; do
            echo "@ $(date +%s.%N)"
            ss -tinmH state established
            sleep 0.5
        done
    ) > "${out}/ss.txt" 2>/dev/null &
    local ss_pid=$!
    # The ACK-window counters, sampled at the same rate, so that summarise.py
    # can take their deltas over the key-press window alone.
    (
        while true; do
            echo "@ $(date +%s.%N)"
            curl -s "http://127.0.0.1:${PROM_PORT}/metrics" | grep '^kerbside_proxy_ack_window_' || true
            sleep 0.5
        done
    ) > "${out}/ackwin.txt" 2>/dev/null &
    local ackwin_pid=$!
    # CPU time and RSS of the proxy and qemu, and andris for a helper
    # display, at the same rate, kept up to the end of the case so the peak
    # RSS covers the quality capture too.
    (
        echo "# clk_tck $(getconf CLK_TCK)"
        while true; do
            echo "@ $(date +%s.%N)"
            sample_proc proxy "${proxy_pid}"
            sample_proc qemu "${qemu_pid}"
            if [ -n "${andris_pid}" ]; then
                sample_proc andris "${andris_pid}"
            fi
            sleep 0.5
        done
    ) > "${out}/proc.txt" 2>/dev/null &
    local proc_pid=$!

    curl -s "http://127.0.0.1:${PROM_PORT}/metrics" > "${out}/metrics-0.txt" || true
    date +%s.%N > "${out}/t0"
    local rc=0
    python3 "${SCRIPT_DIR}/keydraw-latency.py" --socket "${ryll_sock}" \
        --output-prefix "${out}/keydraw" --samples "${SAMPLES}" \
        --warmup "${WARMUP}" \
        > "${out}/keydraw.log" 2>&1 || rc=$?
    date +%s.%N > "${out}/t1"
    {
        "${TC}" -s qdisc show dev sl0
        in_client "${TC}" -s qdisc show dev sl1
    } > "${out}/tc.txt" 2>&1
    curl -s "http://127.0.0.1:${PROM_PORT}/metrics" > "${out}/metrics-1.txt" || true

    if ! kill -0 "${qemu_pid}" 2>/dev/null; then
        log "qemu exited during the case; see ${out}/qemu.log"
        echo 'qemu exited during the case' > "${out}/qemu-died"
    fi
    if [ -n "${andris_pid}" ] && ! kill -0 "${andris_pid}" 2>/dev/null; then
        log "andris exited during the case; see ${out}/andris.log"
        echo 'andris exited during the case' > "${out}/andris-died"
    fi
    stop_pid "${ss_pid}"
    stop_pid "${ackwin_pid}"
    if [ "${QUALITY}" = 1 ] && [ "${rc}" -eq 0 ] && [ ! -e "${out}/qemu-died" ] &&
            [ ! -e "${out}/andris-died" ]; then
        quality_capture "${out}" "${fps}" "${ryll_sock}"
    fi
    stop_pid "${proc_pid}"
    stop_pid "${ryll_pid}"
    stop_pid "${proxy_pid}"
    local pid
    for pid in "${server_pids[@]}"; do
        stop_pid "${pid}"
    done
    # A marker per outcome, because the repeat's directory is all the
    # summary has. A missing rect patch is a rig fault and an unanswered
    # probe on a slow link is usually a measurement of the link; the rig
    # fault shares setup-failed with other failures, so what tells them apart
    # is the log's last line, which each marker holds.
    if [ "${rc}" -eq "${KEYDRAW_RIG_FAULT}" ]; then
        log "keydraw-latency.py found no rect patch in ryll; the run is invalid"
        tail -n 1 "${out}/keydraw.log" > "${out}/setup-failed"
    elif [ "${rc}" -eq "${KEYDRAW_PROBE_UNANSWERED}" ]; then
        log "the probe key press went unanswered; see ${out}/keydraw.log"
        tail -n 1 "${out}/keydraw.log" > "${out}/probe-unanswered"
    elif [ "${rc}" -ne 0 ]; then
        log "keydraw-latency.py failed (rc ${rc}); see ${out}/keydraw.log"
        tail -n 1 "${out}/keydraw.log" > "${out}/setup-failed"
    fi
    sleep 1
}

# ── The matrix ───────────────────────────────────────────────────────────────

for rep in $(seq "${REPEATS}"); do
    for profile in ${PROFILES}; do
        IFS=: read -r rtt rate loss <<< "${profile}"
        # "0.0" and "0.00" mean the same explicit control as "0": reduce them
        # so shape() leaves the loss term off the qdisc and the directory is
        # named "-0pct", not "-0.0pct".
        if [[ "${loss}" =~ ^0+(\.0*)?$ ]]; then
            loss=0
        fi
        shape "${rtt}" "${rate}" "${loss}"
        profile_dir="${rtt}ms-${rate}mbit${loss:+-${loss}pct}"
        for activity in ${ACTIVITIES}; do
            IFS=: read -r aname fps noise <<< "${activity}"
            for display in ${DISPLAYS}; do
                IFS=: read -r dname dqemu dstream dguest <<< "${display}"
                for config in ${CONFIGS}; do
                    IFS=: read -r cname lowat rcvbuf cflags cdisplays <<< "${config}"
                    if [ -n "${cdisplays}" ]; then
                        case ",${cdisplays}," in
                            *",${dname},"*) ;;
                            *) continue ;;
                        esac
                    fi
                    case_name="${cname}"
                    [ -n "${DISPLAYS_SET}" ] && case_name="${dname}-${cname}"
                    run_case "${WORKDIR}/${profile_dir}/${aname}/${case_name}-r${rep}" \
                        "${fps}" "${noise}" "${lowat}" "${rcvbuf}" \
                        "${dqemu}" "${dstream}" "${dguest}" "${cflags}" || true
                done
            done
        done
    done
done
log "done; summarise with: ${SCRIPT_DIR}/summarise.py ${WORKDIR}"
