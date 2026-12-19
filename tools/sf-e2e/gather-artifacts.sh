#!/bin/bash
# Gather sf-e2e artifacts from the SF primary onto the runner.
#
# Runs ON the runner. Collects ryll stdout/stderr, the console.vv, the
# Sextant serial log, and the journald logs of the kerbside-api and
# kerbside-daemon units, of sf-api / sf-console, of the rest of the SF
# daemons, and of libvirtd into a local directory for upload-artifact.
#
# The SF daemon and libvirtd journals are here because an instance that never
# starts leaves no trace in sf-api: the domain is defined by the per-node
# daemons and refused by libvirt, so a failure like shakenfist/shakenfist#4280
# ("spice graphics are not supported with this QEMU") was undiagnosable from a
# failed run's own artifacts. See shakenfist/kerbside#482.
#
# SECURITY: NEVER collects the SF token JWT, the auth seed, instance.env
# (which holds the test namespace key), kerbside.env (which holds the SQL
# URL), or anything the kerbside role wrote under /etc/kerbside:
# kerbside.ini and sources.yaml hold the auth seed, the SQL URL and every
# source's password, and the role makes them readable only by root and the
# kerbside group. Kerbside's own output is collected from its journal
# instead. Everything that is collected -- journals, logs and the console.vv
# alike -- then goes through one redaction pass over the whole output
# directory, followed by a check that nothing matching the secret shapes
# survived. libvirtd echoes the domain XML when it refuses a definition, and
# that XML carries the instance's SPICE password; an SF daemon may log a dict
# holding one. Redacting per file would leave whichever file the next change
# adds unredacted, so the pass is over the directory instead.
#
# Usage: gather-artifacts.sh BASE_USER PRIMARY OUTDIR

set -uo pipefail

BASE_USER="${1:?Usage: $0 BASE_USER PRIMARY OUTDIR}"
PRIMARY="${2:?Usage: $0 BASE_USER PRIMARY OUTDIR}"
OUTDIR="${3:?Usage: $0 BASE_USER PRIMARY OUTDIR}"

SSH_OPTS=(-i /srv/github/id_ci -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null)

mkdir -p "${OUTDIR}"

# Best-effort file copies (a missing file must not fail the gather).
for f in \
    run/ryll.stdout \
    run/ryll.stderr \
    run/console.vv \
    run/sextant-serial.log ; do
    scp "${SSH_OPTS[@]}" \
        "${BASE_USER}@${PRIMARY}:/tmp/sf-e2e/${f}" \
        "${OUTDIR}/$(basename "${f}")" 2>/dev/null || true
done

# Journals are unbounded in time: the primary is a single-use CI VM, so its
# whole journal is this run. A "--since" window measured back from the gather
# can expire before the failure it exists to capture, since the gather runs
# after every other step has had its turn.
journal() {
    local out="$1"
    shift
    # The journalctl arguments are ours and fixed, so expanding them on the
    # runner is the intent; the unit glob arrives already quoted for the
    # remote shell.
    # shellcheck disable=SC2029
    ssh "${SSH_OPTS[@]}" "${BASE_USER}@${PRIMARY}" \
        "sudo journalctl --no-pager $*" \
        > "${OUTDIR}/${out}" 2>/dev/null || true
}

# The mint/console daemons, kept as their own files for greppability.
journal sf-api.journal -u sf-api
journal sf-console.journal -u sf-console

# Kerbside runs as the kerbside role's systemd units, kerbside-api (gunicorn)
# and kerbside-daemon (the scrape loop and the proxy it supervises), which log
# only to the journal. Named, so a unit that failed to load is still
# collected, and matched by glob as well, so a unit the role adds is too (see
# the SF daemons below for why both).
journal kerbside.journal -u kerbside-api -u kerbside-daemon -u '"kerbside-*"'

# The remaining SF daemons and libvirtd, which is where an instance that never
# starts actually fails. Matched by unit glob rather than by name: the units
# are templated per daemon (sf-cluster, sf-cleaner, sf-resources and the rest),
# so a hand-written list goes stale the next time one is added. The glob also
# matches sf-api and sf-console; that overlap is deliberate, because a glob
# only matches units systemd has loaded while a named -u matches the journal
# directly, so the named captures above survive a daemon that failed to load.
journal sf-daemons.journal -u '"sf-*"'
journal libvirtd.journal -u libvirtd -u virtqemud

# Redact the value, not the line: the line is often the error being
# collected. These artifacts are retained for 90 days and downloadable by
# anyone who can see the repository.
#
# SECRET_KEY is a password-ish key followed by its separator, in each of the
# spellings seen or plausible here: libvirt XML (passwd='...'), key=value,
# YAML (password: ...), a Python or JSON dict ('password': '...'), and a
# command line (--password ...). passwdValidTo is a timestamp and has no
# separator straight after "passwd", so it is not matched. The value may be
# empty, so every match gets REDACTED appended, which is what lets the check
# below treat any unredacted key as a failure. JSON nested in a JSON log line
# escapes its quotes ({\"password\": \"...\"}), so the key's closing quote
# may follow a backslash, and a value in escaped quotes is its own
# alternative: the unquoted one would stop at the backslash and leave the
# secret after REDACTED.
SECRET_KEY="(passw(or)?d(\\\\?['\"])?[[:space:]]*[=:][[:space:]]*|--passw(or)?d[[:space:]]+)"
SECRET_VALUE="('[^']*'|\"[^\"]*\"|\\\\\"[^\"\\\\]*\\\\\"|[^[:space:],}'\"]*)"

# URL_USERINFO is a password in a URL's userinfo, as in an SQL URL
# (mysql://kerbside:...@127.0.0.1/kerbside) which a traceback or a connection
# error may print. The password ends at the first @, and RFC 3986 forbids a
# raw / in userinfo, so a host:port followed by a path is not matched.
URL_USERINFO="(://[^:/@[:space:]]+:)[^/@[:space:]]*@"

# The check's own spelling of the same shapes, written out separately on
# purpose: were it derived from SECRET_KEY, narrowing SECRET_KEY would narrow
# the check with it, and the check would only ever confirm the redaction
# agreed with itself.
LEAK_SHAPE="(--password|--passwd)[[:space:]=]|(password|passwd)(\\\\?[\"'])?[[:space:]]*[=:]"
URL_LEAK_SHAPE="://[^:/@[:space:]]+:[^/@[:space:]]*@"

LEAKED=0
while IFS= read -r -d '' f; do
    sed -i -E -e "s/${SECRET_KEY}${SECRET_VALUE}/\1REDACTED/gI" \
        -e "s#${URL_USERINFO}#\1REDACTED@#g" "${f}"

    # A redaction that silently stops matching looks exactly like one that
    # worked (tools/demo/redact-artifacts.sh learned this first). Remove
    # every redacted key whose REDACTED ends cleanly (REDACTED'rest' is a
    # quoted value the redaction split, not a redacted one), then look for
    # any key-and-separator left over, and likewise every user:REDACTED@ in
    # a URL before looking for a URL password left over. REDACTED", and
    # REDACTED"} end cleanly too: they close the JSON string an unquoted value
    # sat in, as SF's "Configuration item MARIADB_PASSWORD = ..." line does.
    # Feed grep from a here-string, never a pipe: under pipefail, grep -q
    # exiting on its first match kills sed with SIGPIPE on any file larger
    # than a pipe buffer, the pipeline fails, and the check passes a leak.
    # Prose ("spice password not supported") has no separator and is not
    # flagged, which matters: a false alarm deletes a journal. Report
    # the file name only: printing the match would copy the secret into the
    # workflow log, which is as public as the artifact. The file is deleted
    # rather than the gather failed, because the upload step runs regardless
    # and the other files are still worth having.
    if grep -qiE "${LEAK_SHAPE}|${URL_LEAK_SHAPE}" \
            <<< "$(sed -E -e "s/(${LEAK_SHAPE})[[:space:]]*REDACTED([^[:alnum:]'\"]|\"[,}]|$)/ /gI" \
                -e "s#://[^:/@[:space:]]+:REDACTED@# #g" "${f}")"; then
        echo "[sf-e2e] ERROR: a secret survived redaction in" \
            "$(basename "${f}"); not uploading it" >&2
        rm -f "${f}"
        LEAKED=1
    fi
done < <(find "${OUTDIR}" -type f -print0)

echo "[sf-e2e] gathered artifacts into ${OUTDIR}"
ls -la "${OUTDIR}" || true

if [ "${LEAKED}" -ne 0 ]; then
    echo "[sf-e2e] fix the redaction patterns rather than deleting this" \
        "check" >&2
    exit 1
fi
