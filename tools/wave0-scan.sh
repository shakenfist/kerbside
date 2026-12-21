#!/usr/bin/env bash
# wave0-scan.sh -- MERGE-TEMPLATE.md's Wave 0 scanners, run over a contributor's
# commits as data; MERGE-TEMPLATE.md's Step 2 says why each runs as it does.
# Everything executed comes from BASE (origin/develop unless WAVE0_BASE says
# otherwise): its check-bidi.sh, the skillsaw rev in its .pre-commit-config.yaml,
# the gitleaks release and sha256 in its functional-tests.yml, and its
# .gitleaks.toml. The contributor's REF is only read, as history and as a
# detached checkout. Run before checking out, building or approving CI:
#
#   git fetch origin develop pull/<NN>/head:pr<NN>-review
#   bash <(git show origin/develop:tools/wave0-scan.sh) pr<NN>-review
#
# Exit code: 0 clean, 1 a scanner found something, 2 usage error or nothing to scan.

# The scanners are functions called through check(), and that
# indirection hides them, so their bodies read as unreachable.
# shellcheck disable=SC2317,SC2329

set -uo pipefail

die() {
    echo "wave0-scan: $*" >&2
    exit 2
}

# A missing tool is a usage error. Reported through check() it would be
# a finding on a clean branch, and this output gates approving CI.
[ $# -eq 1 ] || die "usage: wave0-scan.sh REF"
command -v git >/dev/null || die "git is not installed"
command -v pre-commit >/dev/null || die "pre-commit is not installed"
command -v curl >/dev/null || die "curl is not installed"
command -v sha256sum >/dev/null || die "sha256sum is not installed"
command -v tar >/dev/null || die "tar is not installed"
command -v ssh-keygen >/dev/null || die "ssh-keygen is not installed (Debian: openssh-client)"
command -v python3 >/dev/null || die "python3 is not installed"
grep -qP 'x' <<<'x' 2>/dev/null || die "grep does not support -P; GNU grep is needed"
xargs -r true </dev/null 2>/dev/null || die "xargs does not support -r; GNU xargs is needed"

BASE_REF="${WAVE0_BASE:-origin/develop}"
BASE="$(git rev-parse --verify --quiet "${BASE_REF}^{commit}")" \
    || die "cannot resolve base ${BASE_REF}"
HEAD_SHA="$(git rev-parse --verify --quiet "$1^{commit}")" \
    || die "cannot resolve ${1}"
RANGE="${BASE}..${HEAD_SHA}"

# An empty range would make every scanner pass having read nothing.
COUNT="$(git rev-list --count "$RANGE")"
[ "$COUNT" -gt 0 ] || die "${1} has no commits that ${BASE_REF} lacks"

WORK="$(mktemp -d)"
cleanup() {
    git worktree remove --force "$WORK/base" >/dev/null 2>&1
    git worktree remove --force "$WORK/pr" >/dev/null 2>&1
    rm -rf "$WORK"
    git worktree prune >/dev/null 2>&1
}
trap cleanup EXIT

# Hooks off: a post-checkout hook installed by pre-commit would read
# the new checkout's .pre-commit-config.yaml, which may be the fork's.
git -c core.hooksPath=/dev/null worktree add --quiet --detach "$WORK/base" "$BASE" \
    || die "cannot check out ${BASE_REF}"
git -c core.hooksPath=/dev/null worktree add --quiet --detach "$WORK/pr" "$HEAD_SHA" \
    || die "cannot check out ${1}"

[ -f "$WORK/base/.github/fork-exposure.json" ] \
    || die "${BASE_REF} has no .github/fork-exposure.json"

echo "Scanning ${COUNT} commit(s): ${BASE_REF} (${BASE:0:12}) .. ${1} (${HEAD_SHA:0:12})"

# What a fork would edit to change what tox, cargo, pre-commit or CI
# runs, or what a scanner reports. MERGE-TEMPLATE.md's "Lane changes"
# row describes the same list; keep the two in step. .gitattributes can
# hide a patch as binary; .envrc and .vscode/ run on the operator's
# machine when the review worktree is opened in a shell or an editor.
CONTROL_PATHS=(
    .github/ tools/ .pre-commit-config.yaml
    tox.ini .stestr.conf ':(glob)kerbside/tests/**/__init__.py' ':(glob)**/conftest.py'
    .gitleaks.toml .gitleaksignore
    .skillsaw.yaml .skillsaw.yml .claudelint.yaml .claudelint.yml
    AGENTS.md CLAUDE.md .claude/ mkdocs.yml renovate.json
    ':(glob)**/Makefile' ':(glob)**/.cargo/' ':(glob)**/rust-toolchain*'
    ':(glob)**/.gitattributes' .gitmodules .envrc .vscode/
)
# What a fork would edit to change what gets installed, compiled,
# packaged or generated, including the gRPC contract and its stubs.
BUILD_PATHS=(
    pyproject.toml MANIFEST.in alembic.ini
    ':(glob)**/requirements*.txt' ':(glob)**/setup.py' ':(glob)**/setup.cfg'
    ':(glob)**/Cargo.toml' ':(glob)**/Cargo.lock' ':(glob)**/build.rs'
    ':(glob)**/Dockerfile*' ':(glob)**/docker-compose*.yml' ':(glob)**/compose*.yml'
    ':(glob)**/galaxy.yml' ':(glob)**/requirements.yml'
    kerbside/rpc/ kerbside/migrations/ kerbside/api/static/sfui/
)

echo
echo "== Control files changed (read every one by eye before tox or CI) =="
CONTROL="$(git diff --stat "${BASE}...${HEAD_SHA}" -- "${CONTROL_PATHS[@]}")"
echo "${CONTROL:-none}"
echo
echo "== Packaging, dependencies, builds and protocol changed (read by eye) =="
BUILD="$(git diff --stat "${BASE}...${HEAD_SHA}" -- "${BUILD_PATHS[@]}")"
echo "${BUILD:-none}"

FAILED=()
check() {
    local name="$1"
    shift
    echo
    echo "== ${name} =="
    local rc=0
    "$@" || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "-- ${name}: clean"
    elif [ "$rc" -eq 2 ]; then
        echo "-- ${name}: COULD NOT RUN (an error, not a finding)"
        FAILED+=("${name} [error]")
    else
        echo "-- ${name}: FINDINGS"
        FAILED+=("$name")
    fi
}

# Every commit's message and patch, so removed lines and lines added
# then removed again are read too. --cc prints what a merge resolution
# introduced, which plain -p omits; -U0 keeps unchanged context, which
# belongs to no commit of the branch, out of the pattern scans; --text
# stops a fork's .gitattributes or a NUL byte hiding a patch as binary.
git log -p -U0 --cc --text --no-textconv --no-ext-diff --format=fuller "$RANGE" \
    > "$WORK/history" || die "cannot read the history of ${RANGE}"
[ -s "$WORK/history" ] || die "the history of ${RANGE} is empty"

BIDI_PATTERN="$(sed -n "s/^PATTERN='\(.*\)'$/\1/p" "$WORK/base/tools/check-bidi.sh")"
[ -n "$BIDI_PATTERN" ] || die "cannot read PATTERN from ${BASE_REF}'s check-bidi.sh"

bidi_files() {
    # NUL-delimited, so a name with a space is not two missing files. A
    # branch that only deletes has nothing left to scan here, and the
    # history scan still reads every patch.
    local first
    first="$(cd "$WORK/pr" \
        && git diff -z --name-only --diff-filter=ACMR "${BASE}...${HEAD_SHA}" | head -c 1)"
    if [ -z "$first" ]; then
        echo "no added or modified files to scan"
        return 0
    fi
    (cd "$WORK/pr" \
        && git diff -z --name-only --diff-filter=ACMR "${BASE}...${HEAD_SHA}" \
        | xargs -0 bash "$WORK/base/tools/check-bidi.sh")
}

no_match() {
    # grep exits 0 on a match (a finding, returned as 1), 1 on none
    # (clean) and 2 on an error, which check() reports as an error and
    # not as a finding. -a prints a match even among a binary file's bytes.
    local rc=0
    LC_ALL=C.UTF-8 grep -anP "$1" "$WORK/history" || rc=$?
    case $rc in
        1) return 0 ;;
        0) return 1 ;;
        *)
            echo "wave0-scan: could not scan the history (grep exited ${rc})"
            return 2
            ;;
    esac
}

# Prompt-injection shapes are dumb but unfoolable.
INJECTION='(?i)ignore (all )?(previous|prior|above) (instructions|prompts)|disregard (previous|prior) (instructions|prompts)|system: *you are|you are now|new instructions:'

hook_rev() {
    awk -v repo="$1" '
        $1 == "-" && $2 == "repo:" { inrepo = ($3 == repo) }
        inrepo && $1 == "rev:" { print $2; exit }
    ' "$WORK/base/.pre-commit-config.yaml"
}
SKILLSAW_REV="$(hook_rev https://github.com/stbenjam/skillsaw)"
[ -n "$SKILLSAW_REV" ] || die "no skillsaw rev in ${BASE_REF}'s .pre-commit-config.yaml"

# gitleaks is pinned once, in the credential_scan job, and read from
# there rather than pinned a second time here.
WORKFLOW="$WORK/base/.github/workflows/functional-tests.yml"
[ -f "$WORKFLOW" ] || die "${BASE_REF} has no .github/workflows/functional-tests.yml"
GITLEAKS_URL="$(grep -oP 'https://github\.com/gitleaks/gitleaks/releases/download/\S+?\.tar\.gz' "$WORKFLOW" | head -1)"
GITLEAKS_SHA="$(grep -oP '^\s*echo "\K[0-9a-f]{64}(?=\s+/tmp/gitleaks\.tar\.gz)' "$WORKFLOW" | head -1)"
[ -n "$GITLEAKS_URL" ] || die "cannot read the gitleaks release URL from ${BASE_REF}'s functional-tests.yml"
[ -n "$GITLEAKS_SHA" ] || die "cannot read the gitleaks sha256 from ${BASE_REF}'s functional-tests.yml"

echo
echo "Using skillsaw ${SKILLSAW_REV} as ${BASE_REF} pins it, and gitleaks from"
echo "  ${GITLEAKS_URL}"

curl -sSLo "$WORK/gitleaks.tar.gz" "$GITLEAKS_URL" \
    || die "cannot download gitleaks from ${GITLEAKS_URL}"
echo "${GITLEAKS_SHA}  $WORK/gitleaks.tar.gz" | sha256sum -c - >/dev/null \
    || die "the gitleaks download does not match the sha256 ${BASE_REF} pins"
tar xzf "$WORK/gitleaks.tar.gz" -C "$WORK" gitleaks \
    || die "cannot unpack gitleaks"

cat > "$WORK/pre-commit.yaml" <<EOF
repos:
  - repo: https://github.com/stbenjam/skillsaw
    rev: ${SKILLSAW_REV}
    hooks:
      - id: skillsaw
        args: [--no-custom-rules]
EOF

run_hook() {
    # pre-commit exits 0 for a hook it skipped because no file matched,
    # which would read as a clean scan of nothing; only "Passed" says
    # the hook ran.
    local out rc=0
    out="$(pre-commit run -c "$WORK/pre-commit.yaml" "$1" --all-files 2>&1)" || rc=$?
    printf '%s\n' "$out"
    [ "$rc" -eq 0 ] || return 1
    if ! grep -q 'Passed$' <<<"$out"; then
        echo "wave0-scan: pre-commit did not run $1, so it scanned nothing"
        return 1
    fi
}

gitleaks_range() {
    # The range rather than tools/gitleaks-scan.sh's whole history, run
    # from BASE's checkout so BASE's configuration applies. gitleaks
    # parses --cc as an empty diff, so merges are diffed against their
    # first parent instead. `detect`, not `git`: the pinned 8.16.0
    # predates the rename, and `git` there exits 1 as if it had found a
    # credential.
    (cd "$WORK/base" && "$WORK/gitleaks" detect --source . --redact --no-banner \
        --config .gitleaks.toml \
        "--log-opts=--text --diff-merges=first-parent ${RANGE}")
}

gitleaks_allow_added() {
    # 8.16.0 has no --ignore-gitleaks-allow, so an inline allow comment
    # the branch adds silences its own line. This makes one visible; it
    # does not close the hole.
    local rc=0
    LC_ALL=C.UTF-8 grep -anP '^[+ ]*\+.*gitleaks:allow' "$WORK/history" || rc=$?
    case $rc in
        1) return 0 ;;
        0) return 1 ;;
        *)
            echo "wave0-scan: could not scan the history (grep exited ${rc})"
            return 2
            ;;
    esac
}

gitleaks_control() {
    # tools/gitleaks-scan.sh's positive control, against BASE's
    # configuration: a scanner that cannot fire reports every branch
    # clean. The JWT and the key are generated, never written literally.
    local control="$WORK/control" found control_status=0 header payload signature
    mkdir -p "$control" || return 1
    header="$(printf '{"alg":"HS256","typ":"JWT"}' | base64 -w0 | tr '+/' '-_' | tr -d '=')"
    payload="$(printf '{"sub":"gitleaks-positive-control","iat":0}' | base64 -w0 | tr '+/' '-_' | tr -d '=')"
    signature="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 43)"
    printf 'KERBSIDE_TOKEN = "%s.%s.%s"\n' "$header" "$payload" "$signature" \
        > "$control/planted.py"
    ssh-keygen -q -t rsa -b 2048 -N '' -C control@example.com \
        -f "$control/id_rsa" || return 1
    "$WORK/gitleaks" detect --source "$control" --no-git --redact --no-banner \
        --config "$WORK/base/.gitleaks.toml" \
        --report-path "$control/report.json" --report-format json >/dev/null 2>&1 \
        || control_status=$?
    found="$(python3 -I -c "
import json
import sys
with open(sys.argv[1]) as f:
    print(' '.join(sorted({x['RuleID'] for x in json.load(f)})), end='')
" "$control/report.json" 2>/dev/null)"
    local rule
    for rule in jwt private-key; do
        case " $found " in
            *" $rule "*) ;;
            *)
                echo "the positive control failed: gitleaks did not report the"
                echo "${rule} rule against a credential planted for it to find."
                echo "Rules which did fire: ${found:-none}."
                echo "Do not trust the clean scan above until this passes."
                return 1
                ;;
        esac
    done
    if [ "$control_status" -eq 0 ]; then
        echo "the positive control failed: gitleaks reported findings but"
        echo "exited zero, so the exit code of the scan above means nothing."
        return 1
    fi
    echo "both planted credentials were reported, so the scan above read something."
}

skillsaw_tree() {
    # skillsaw has to read the contributor's tree, and finds its
    # configuration by walking up from there, so BASE's replaces theirs.
    # --no-custom-rules stops it importing Python a configuration names.
    # --all-files is required: without it pre-commit stashes unstaged
    # changes, which would put the contributor's configuration back.
    local f
    for f in .skillsaw.yaml .skillsaw.yml .claudelint.yaml .claudelint.yml; do
        rm -f "$WORK/pr/$f"
        if [ -f "$WORK/base/$f" ]; then
            cp "$WORK/base/$f" "$WORK/pr/$f"
        fi
    done
    (cd "$WORK/pr" && run_hook skillsaw)
}

fork_exposure() {
    # BASE's .github/fork-exposure.json says what approval starts, but
    # only for BASE's workflows. Print what runs the branch's code, and
    # report a branch that edits .github/ at all, because then that
    # inventory no longer describes what approval would run.
    python3 -I - "$WORK/base/.github/fork-exposure.json" <<'EOF' || return 1
import json
import sys

with open(sys.argv[1]) as f:
    inventory = json.load(f)
runs = sorted(job for job, entry in inventory.items() if entry.get('exposure') == 'RUNS_PR_CODE')
print(f'{len(runs)} of {len(inventory)} inventoried jobs run the branch\'s own code on approval:')
for job in runs:
    print(f'  {job}')
EOF
    local changed
    changed="$(git diff --name-only "${BASE}...${HEAD_SHA}" -- .github/)"
    if [ -n "$changed" ]; then
        echo "the branch changes .github/, so the inventory above describes"
        echo "${BASE_REF}'s workflows and not what approving this branch would run:"
        printf '  %s\n' "$changed"
        return 1
    fi
}

check "Unicode controls in changed files (check-bidi.sh)" bidi_files
check "Unicode controls in messages and patches" no_match "$BIDI_PATTERN"
check "Prompt-injection shapes" no_match "$INJECTION"
check "Credentials (gitleaks)" gitleaks_range
check "Credential scanner still fires (positive control)" gitleaks_control
check "No gitleaks:allow added by the branch" gitleaks_allow_added
check "Agent context (skillsaw)" skillsaw_tree
check "What approving CI would run (fork-exposure.json)" fork_exposure

echo
if [ ${#FAILED[@]} -gt 0 ]; then
    echo "wave0-scan: findings from: $(IFS=,; echo "${FAILED[*]}")"
    exit 1
fi
echo "wave0-scan: every scanner clean; the by-eye reviews above still apply."
exit 0
