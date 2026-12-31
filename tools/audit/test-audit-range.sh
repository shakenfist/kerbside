#!/usr/bin/env bash
#
# Tests for audit-range.sh, which must be in the same directory.
#
# Copied byte for byte from shakenfist/development's templates/audit-range/.
# Change it there, not in a copy.
#
# Every repository used here is built here, and 'origin' is a directory, so
# this needs no network and none of the history of the checkout it is in.
#
# Usage: test-audit-range.sh
# Exits 0 if every case passed and 1 otherwise. Failures begin 'FAIL: '.

set -uo pipefail

RESOLVER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/audit-range.sh"

# git exports GIT_DIR and its relations to a hook, and this runs as one. Left
# set, they would point every command below at the real repository. An audit
# may also have exported the range it is reading.
for inherited in "${!GIT_@}" "${!AUDIT_RANGE@}"; do
    unset "$inherited"
done
# Set and not unset, because unset means ~/.gitconfig and /etc/gitconfig.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME='Audit Test' GIT_AUTHOR_EMAIL='audit@example.com'
export GIT_COMMITTER_NAME='Audit Test' GIT_COMMITTER_EMAIL='audit@example.com'

WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT

FAILURES=0
CASES=0

ok() {
    CASES=$((CASES + 1))
    echo "ok: $1"
}

fail() {
    CASES=$((CASES + 1))
    FAILURES=$((FAILURES + 1))
    echo "FAIL: $1"
    local line
    while IFS= read -r line; do
        echo "    $line"
    done <<< "$2"
}

# A fixture that could not be built is not a finding about the resolver.
broken() {
    echo "FAIL: could not build the fixture: $1"
    exit 1
}

# run DIR COMMAND...: source the resolver in a subshell in DIR, run COMMAND,
# and leave STATUS, OUT and ERR. A NUL in the output is a newline in OUT.
run() {
    (
        cd "$1" || exit
        shift
        set +o pipefail
        # shellcheck source=/dev/null
        . "$RESOLVER"
        "$@"
    ) > "$WORK/out" 2> "$WORK/err" < /dev/null
    STATUS=$?
    collect
}

# derive DIR SHA...: the same for a direct run.
derive() {
    (
        cd "$1" || exit
        shift
        exec "$RESOLVER" "$@"
    ) > "$WORK/out" 2> "$WORK/err" < /dev/null
    STATUS=$?
    collect
}

collect() {
    OUT=$(tr '\0' '\n' < "$WORK/out")
    ERR=$(< "$WORK/err")
}

# check LABEL STATUS OUT [NEEDLE...]: judge the last run. STATUS may be
# 'nonzero' and OUT may be 'any'. Each NEEDLE has to be somewhere in ERR.
check() {
    local label=$1 status=$2 out=$3 problems=''
    shift 3
    if [[ $status == nonzero ]]; then
        ((STATUS != 0)) || problems+=$'status was 0\n'
    elif [[ $STATUS != "$status" ]]; then
        problems+="status was $STATUS, wanted $status"$'\n'
    fi
    if [[ $out != any && $OUT != "$out" ]]; then
        problems+="stdout was:"$'\n'"$OUT"$'\n'"wanted:"$'\n'"$out"$'\n'
    fi
    local needle
    for needle in "$@"; do
        [[ $ERR == *"$needle"* ]] || problems+="stderr lacks: $needle"$'\n'
    done
    if [[ -n $problems ]]; then
        fail "$label" "$problems"$'stderr was:\n'"$ERR"
    else
        ok "$label"
    fi
}

# same LABEL GOT WANTED
same() {
    if [[ $2 == "$3" ]]; then
        ok "$1"
    else
        fail "$1" $'got:\n'"$2"$'\nwanted:\n'"$3"
    fi
}

# lacks LABEL TEXT NEEDLE
lacks() {
    if [[ $2 == *"$3"* ]]; then
        fail "$1" "found '$3' in:"$'\n'"$2"
    else
        ok "$1"
    fi
}

# refused LABEL STATUS DIR NEEDLE...: a resolve that fails, says why, prints
# nothing on stdout and leaves nothing behind to read.
refused() {
    local label=$1 status=$2 dir=$3
    shift 3
    run "$dir" resolve_and_look
    check "$label" "$status" '' "$@"
}

# What run is given, beside the functions of the resolver itself.
resolve_and_look() {
    local status
    audit_range_resolve
    status=$?
    [[ -z "${AUDIT_RANGE_MEMBERS[*]}$AUDIT_RANGE_HEAD" ]] || echo leftover
    return "$status"
}

members() {
    audit_range_resolve || return
    printf '%s\n' "${AUDIT_RANGE_MEMBERS[@]}"
}

# reading COMMAND...: resolve, and then COMMAND.
reading() {
    audit_range_resolve || return
    "$@"
}

files() {
    reading audit_range_files "$@"
}

record() {
    { git -C "$1" add -A && git -C "$1" commit -q -m "$2"; } || broken "$2"
}

# land BRANCH: merge a branch of the seed repository, and set LANDED.
land() {
    git -C "$SEED" checkout -q trunk || broken "leaving $1"
    git -C "$SEED" merge -q --no-ff -m "Merge $1" "$1" || broken "merging $1"
    LANDED=$(git -C "$SEED" rev-parse HEAD)
}

branch() {
    git -C "$SEED" checkout -q -b "$1" trunk || broken "branch $1"
}

# clone NAME: a new clone of origin, on a topic branch with one commit.
clone() {
    git clone -q "$ORIGIN" "$WORK/$1" || broken "clone $1"
    git -C "$WORK/$1" checkout -q -b topic || broken "topic in $1"
    echo topic > "$WORK/$1/topic.rs"
    record "$WORK/$1" 'topic work'
}

# ---------------------------------------------------------------------------
# The shared history. Its default branch is neither of the usual names, so a
# resolver that spells one of those finds nothing.

ORIGIN="$WORK/origin.git"
SEED="$WORK/seed"
git init -q --bare -b trunk "$ORIGIN" || broken 'origin'
git init -q -b trunk "$SEED" || broken 'seed'

for name in shared keep flip doomed; do
    echo base > "$SEED/$name.txt"
done
record "$SEED" 'base'
BASE=$(git -C "$SEED" rev-parse HEAD)
# A plain ref and not `git tag`: a copy of this file is a tracked *.sh in an
# adopter, where the release-process audit allows a tag command only in its
# release scripts, and this file has to stay byte-identical.
git -C "$SEED" update-ref refs/tags/v0.1.0 HEAD || broken 'tag'

branch one
echo one >> "$SEED/shared.txt"
echo one > "$SEED/one.rs"
echo temporary > "$SEED/temp.txt"
rm "$SEED/flip.txt" "$SEED/doomed.txt"
record "$SEED" 'one'
land one
ONE=$LANDED

# Work that is in the span between the audited landings and in none of them,
# on a path that one of them also changed.
branch foreign
echo foreign >> "$SEED/shared.txt"
echo foreign > "$SEED/foreign.rs"
record "$SEED" 'foreign'
land foreign
FOREIGN=$LANDED

echo 1 > "$SEED/direct.txt"
record "$SEED" 'direct first'
FIRST=$(git -C "$SEED" rev-parse HEAD)
echo 2 > "$SEED/direct.txt"
record "$SEED" 'direct last'
LAST=$(git -C "$SEED" rev-parse HEAD)

branch two
echo two >> "$SEED/shared.txt"
echo two > "$SEED/two.rs"
echo again > "$SEED/flip.txt"
rm "$SEED/temp.txt"
record "$SEED" 'two'
land two
TWO=$LANDED

branch nothing
git -C "$SEED" commit -q --allow-empty -m 'nothing' || broken 'nothing'
land nothing
NOTHING=$LANDED

# A topic branch that merged the default branch before it landed.
git -C "$SEED" checkout -q -b side "$ONE" || broken 'side'
echo side > "$SEED/side.txt"
record "$SEED" 'side'
SIDE=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" merge -q --no-ff -m 'Merge trunk into side' trunk \
    || broken 'sync'
SYNC=$(git -C "$SEED" rev-parse HEAD)
land side

branch names
NAMES=($'caf\303\251.txt' 'a space.txt' 'star*[1]?.txt' "quote's \"x\".txt")
for name in "${NAMES[@]}"; do
    echo "content of $name" > "$SEED/$name"
done
# What the glob in the third name matches, if anything expands it.
echo decoy > "$SEED/star-1x.txt"
record "$SEED" 'names'
land names
ODD=$LANDED

git -C "$SEED" push -q "$ORIGIN" trunk v0.1.0 || broken 'push'

clone clone
CLONE="$WORK/clone"
TOPIC=$(git -C "$CLONE" rev-parse HEAD)
TIP=$(git -C "$CLONE" rev-parse origin/trunk)

# ---------------------------------------------------------------------------
# The default range.

members_and_head() {
    members && echo "head $AUDIT_RANGE_HEAD"
}
run "$CLONE" members_and_head
check 'an unset AUDIT_RANGE audits the branch against origin' 0 \
    "$TIP..$TOPIC"$'\n'"head $TOPIC"
same 'a resolve with nothing to warn about is silent' "$ERR" ''

AUDIT_RANGE='' run "$CLONE" members
check 'an empty AUDIT_RANGE is the same as an unset one' 0 "$TIP..$TOPIC"

# The local default branch, and a local branch with the remote-tracking name,
# are both far behind. The topic branch is behind the remote as well.
clone stale
git -C "$WORK/stale" checkout -q -b behind "$TWO" || broken 'behind'
echo behind > "$WORK/stale/behind.rs"
record "$WORK/stale" 'behind'
git -C "$WORK/stale" branch -q -f trunk "$BASE" || broken 'stale trunk'
git -C "$WORK/stale" update-ref refs/heads/origin/trunk "$BASE" \
    || broken 'decoy ref'
run "$WORK/stale" members
check 'a branch behind its remote is audited against the remote' 0 \
    "$TWO..$(git -C "$WORK/stale" rev-parse HEAD)"

git clone -q "$ORIGIN" "$WORK/landed" || broken 'landed'
git -C "$WORK/landed" checkout -q -b old "$TWO" || broken 'old'
empty_readers() {
    audit_range_resolve || return
    echo "members ${#AUDIT_RANGE_MEMBERS[@]} head $AUDIT_RANGE_HEAD"
    audit_range_files && audit_range_diff && echo 'nothing read'
}
run "$WORK/landed" empty_readers
check 'an empty default warns and resolves to no members' 0 \
    "members 0 head $TWO"$'\n''nothing read' \
    'WARNING' 'refs/remotes/origin/trunk...HEAD changes nothing' 'AUDIT_RANGE'
run "$WORK/landed" reading audit_range_summary
check 'the summary of an empty default fails' nonzero any
if [[ $OUT == *'WARNING: '*'changes nothing'* ]]; then
    ok 'the summary of an empty default repeats the warning'
else
    fail 'the summary of an empty default repeats the warning' "$OUT"
fi

# ---------------------------------------------------------------------------
# Finding the default branch without refs/remotes/origin/HEAD. The 'probe'
# transport is a remote that answers from here and records how it was asked.

mkdir "$WORK/bin" || broken 'bin'
cat > "$WORK/bin/git-remote-probe" <<'PROBE'
#!/bin/bash
{
    echo "prompt=${GIT_TERMINAL_PROMPT-unset}"
    echo "askpass=${GIT_ASKPASS-unset}"
    echo "ssh=${GIT_SSH_COMMAND-unset}"
} >> "$PROBE_LOG"
while read -r request; do
    case $request in
        capabilities) printf 'fetch\n\n' ;;
        list)
            sleep "${PROBE_DELAY:-0}"
            printf '%s refs/heads/trunk\n@refs/heads/trunk HEAD\n\n' "$PROBE_SHA"
            ;;
        *) exit ;;
    esac
done
PROBE
# Shortens the wait where the probe is slow on purpose, and records how long
# it would have been.
cat > "$WORK/bin/timeout" <<SHIM
#!/bin/bash
limit=\$1
echo "\$limit" >> "\$PROBE_LOG.timeout"
[[ -z \${PROBE_DELAY:-} ]] || limit=1
shift
exec $(command -v timeout) "\$limit" "\$@"
SHIM
chmod +x "$WORK/bin/git-remote-probe" "$WORK/bin/timeout"
export PROBE_LOG="$WORK/probe.log" PROBE_SHA="$TIP"

headless() {
    cp -a "$CLONE" "$WORK/$1" || broken "$1"
    git -C "$WORK/$1" remote set-head origin -d || broken "$1 HEAD"
}

headless asks
run "$WORK/asks" members
check 'without origin/HEAD the remote is asked for its default branch' 0 \
    "$TIP..$TOPIC"

git -C "$WORK/asks" config remote.origin.url probe::anywhere
git -C "$WORK/asks" config core.sshCommand 'ssh -i key'
PATH="$WORK/bin:$PATH" run "$WORK/asks" members
check 'the remote is asked through its configured transport' 0 "$TIP..$TOPIC"
same 'the remote is asked with every prompt off and ssh in batch mode' \
    "$(cat "$PROBE_LOG")" \
    $'prompt=0\naskpass=\nssh=ssh -i key -oBatchMode=yes'

PROBE_DELAY=3 PATH="$WORK/bin:$PATH" refused 'a lookup that hangs is stopped' \
    69 "$WORK/asks" "could not read the default branch from 'origin'" \
    'git remote set-head origin -a' 'AUDIT_RANGE'
limit=$(tail -1 "$PROBE_LOG.timeout" 2>/dev/null)
if [[ $limit =~ ^[0-9]+$ ]] && ((limit <= 30)); then
    ok 'the lookup is given a short time'
else
    fail 'the lookup is given a short time' "limit: ${limit:-none}"
fi

headless unreachable
git -C "$WORK/unreachable" remote set-url origin "$WORK/no-such-directory"
refused 'a lookup that fails is fatal' 69 "$WORK/unreachable" \
    "could not read the default branch from 'origin'"

# The remote has no default branch, and has a ref of its own whose name ends
# in the same way as the one that was asked for.
cp -a "$ORIGIN" "$WORK/detached.git" || broken 'detached'
git -C "$WORK/detached.git" update-ref --no-deref HEAD "$TIP" \
    || broken 'detach'
git -C "$WORK/detached.git" symbolic-ref refs/remotes/up/HEAD \
    refs/heads/trunk || broken 'remote ref'
headless undecided
git -C "$WORK/undecided" remote set-url origin "$WORK/detached.git"
refused 'a remote with no default branch is fatal' 69 "$WORK/undecided" \
    "could not read the default branch from 'origin'"

git init -q -b trunk "$WORK/alone" || broken 'alone'
echo alone > "$WORK/alone/alone.txt"
record "$WORK/alone" 'alone'
refused 'no origin remote is fatal' 69 "$WORK/alone" "no 'origin' remote" \
    'set AUDIT_RANGE'

cp -a "$CLONE" "$WORK/pruned" || broken 'pruned'
git -C "$WORK/pruned" update-ref -d refs/remotes/origin/trunk \
    || broken 'prune'
refused 'a default branch that was never fetched is fatal' 69 "$WORK/pruned" \
    'refs/remotes/origin/trunk does not exist' 'git fetch origin trunk'

cp -a "$CLONE" "$WORK/unrelated" || broken 'unrelated'
git -C "$WORK/unrelated" checkout -q --orphan unrelated || broken 'orphan'
record "$WORK/unrelated" 'unrelated root'
refused 'a default with no merge base is fatal' 69 "$WORK/unrelated" \
    'no merge base' 'git fetch --unshallow origin'

cp -a "$CLONE" "$WORK/unborn" || broken 'unborn'
git -C "$WORK/unborn" checkout -q --orphan unborn || broken 'unborn HEAD'
refused 'an unborn HEAD is fatal' 69 "$WORK/unborn" 'HEAD has no commits'

# ---------------------------------------------------------------------------
# An explicit range.

: > "$PROBE_LOG"
AUDIT_RANGE="$ONE^1..$ONE" PATH="$WORK/bin:$PATH" \
    run "$WORK/asks" members
check 'an explicit range resolves' 0 "$BASE..$ONE"
same 'an explicit range looks up no default branch' "$(cat "$PROBE_LOG")" ''
echo more > "$WORK/alone/more.txt"
record "$WORK/alone" 'more'
AUDIT_RANGE='HEAD~1..HEAD' run "$WORK/alone" files
check 'an explicit range needs no origin' 0 'more.txt'

AUDIT_RANGE=$' \t\n ' refused 'a range of only whitespace is fatal' 65 \
    "$CLONE" 'only whitespace' 'unset it'

AUDIT_RANGE="$ONE...$TOPIC" run "$CLONE" members
check 'three dots are reduced to the merge base' 0 "$ONE..$TOPIC"
cp -a "$SEED" "$WORK/forked" || broken 'forked'
AUDIT_RANGE="$ODD...$SYNC" refused 'three dots from a later commit is empty' \
    65 "$WORK/forked" 'changes nothing'
AUDIT_RANGE="$FOREIGN...side" run "$WORK/forked" members
check 'three dots across a fork start at the merge base' 0 \
    "$(git -C "$SEED" merge-base "$FOREIGN" side)..$SYNC"

# Every kind of whitespace, with the forms mixed and one ref that has dots.
AUDIT_RANGE=$'\n'"v0.1.0..$ONE"$' \t\r\n'"$ONE...$FOREIGN"$'\v\f'"$FIRST^..$LAST"$'\n' \
    run "$CLONE" members
check 'several members resolve, whatever separates them' 0 \
    "$BASE..$ONE"$'\n'"$ONE..$FOREIGN"$'\n'"$FOREIGN..$LAST"

for form in "$ONE.." "..$ONE" "$ONE..." "...$ONE" "^$ONE" "$ONE"; do
    AUDIT_RANGE=$form refused "a range written as ${form/$ONE/REV} is fatal" \
        65 "$CLONE" "'$form'" '<sha>^..<sha>'
done
AUDIT_RANGE="$BASE..$ONE $ONE" refused 'a bare revision among ranges is fatal' \
    65 "$CLONE" "'$ONE' is not a range"

AUDIT_RANGE="--output=$WORK/written..HEAD" refused \
    'a member that looks like an option is fatal' 65 "$CLONE" \
    "'--output=$WORK/written..HEAD' is an option"
if compgen -G "$WORK/written*" > /dev/null; then
    fail 'an option in AUDIT_RANGE does not reach git' 'git wrote a file'
else
    ok 'an option in AUDIT_RANGE does not reach git'
fi

# The glob matches a file whose name is a range that would resolve.
cp -a "$CLONE" "$WORK/globbed" || broken 'globbed'
: > "$WORK/globbed/v0.1.0..HEAD"
for glob in 'v0*..HEAD' 'v0.1.?..HEAD' 'v0.1.[0]..HEAD'; do
    AUDIT_RANGE=$glob refused "the glob $glob is fatal and not expanded" 65 \
        "$WORK/globbed" "'$glob' is an option or a glob"
done

AUDIT_RANGE="$BASE..$ONE nosuch..HEAD" refused \
    'a base that is not a commit is fatal' 65 "$CLONE" \
    "'nosuch' in 'nosuch..HEAD'" 'not a commit' 'fetch'
AUDIT_RANGE="$BASE..nosuch" refused 'a head that is not a commit is fatal' \
    65 "$CLONE" "'nosuch' in '$BASE..nosuch'" 'not a commit' 'fetch'
AUDIT_RANGE="^$BASE..$ONE" refused 'a negated end is not a commit' 65 \
    "$CLONE" "'^$BASE' in" 'not a commit'
AUDIT_RANGE="$BASE..$ONE..$TWO" refused 'a range is not an end of a range' \
    65 "$CLONE" "'$ONE..$TWO' in" 'not a commit'
AUDIT_RANGE="$BASE^..$BASE" refused 'the root commit has no parent to give' \
    65 "$CLONE" "'$BASE^' in" 'not a commit'

AUDIT_RANGE='origin/trunk...HEAD' refused \
    'three dots with no merge base is fatal' 65 "$WORK/unrelated" \
    "'origin/trunk...HEAD' have no merge base" 'git fetch --unshallow origin'

AUDIT_RANGE='HEAD..HEAD' refused 'an explicit range that is empty is fatal' \
    65 "$CLONE" "'HEAD..HEAD' changes nothing" 'leave out a landing' \
    'record that it was read and empty'
AUDIT_RANGE="$TWO^1..$TWO $NOTHING^1..$NOTHING" refused \
    'a member that has commits and changes nothing is fatal' 65 "$CLONE" \
    "'$NOTHING^1..$NOTHING' changes nothing"
# There are commits here and even a difference between the ends, but nothing
# since the merge base.
AUDIT_RANGE="$TIP...$ONE" refused 'three dots to a landed commit is fatal' \
    65 "$CLONE" "'$TIP...$ONE' changes nothing"

AUDIT_RANGE="$TWO..$ONE" refused 'ends that are reversed are fatal' 65 \
    "$CLONE" "'$TWO' in '$TWO..$ONE' is not an ancestor of '$ONE'" \
    "'$TWO...$ONE' for a branch" 'swap the ends'
AUDIT_RANGE="$FOREIGN..$SIDE" refused \
    'two dots across a diverged branch are fatal' 65 "$CLONE" \
    "'$FOREIGN' in '$FOREIGN..$SIDE' is not an ancestor" \
    "'$FOREIGN...$SIDE' for a branch"
AUDIT_RANGE="$FOREIGN...$SIDE" run "$CLONE" members
check 'three dots across a diverged branch resolve' 0 "$ONE..$SIDE"
AUDIT_RANGE="$ONE^1..$ONE $LAST..$FIRST $TWO^1..$TWO" refused \
    'one reversed member among good ones is fatal' 65 "$CLONE" \
    "'$LAST' in '$LAST..$FIRST' is not an ancestor"
AUDIT_RANGE="$ONE^1..$ONE $FIRST^..$LAST $TWO^1..$TWO" run "$CLONE" members
check 'merges and a direct landing resolve together' 0 \
    "$BASE..$ONE"$'\n'"$FOREIGN..$LAST"$'\n'"$LAST..$TWO"
# Swapping these would not help, so the message is the one about nothing.
AUDIT_RANGE="$NOTHING..$NOTHING^1" refused \
    'reversed ends with nothing between them are empty' 65 "$CLONE" \
    'changes nothing'

AUDIT_RANGE="$TWO^1..$TWO $ONE^1..$ONE" refused \
    'members out of landing order are fatal' 65 "$CLONE" \
    "'$ONE^1..$ONE' does not contain" 'the order they landed'
AUDIT_RANGE="$ONE^1..$ONE $TWO^1..$TWO $FOREIGN^1..$FOREIGN" refused \
    'only the last member out of order is fatal' 65 "$CLONE" \
    "'$FOREIGN^1..$FOREIGN' does not contain"
AUDIT_RANGE='v0.1.0..HEAD HEAD~1..HEAD' run "$CLONE" members
check 'two members may share a head' 0 "$BASE..$TOPIC"$'\n'"$TIP..$TOPIC"

# ---------------------------------------------------------------------------
# What the readers cover.

LANDINGS="$ONE^1..$ONE $TWO^1..$TWO"
export LANDINGS

AUDIT_RANGE=$LANDINGS run "$CLONE" files
check 'files are the union, without those absent at the head' 0 \
    $'flip.txt\none.rs\nshared.txt\ntwo.rs'
lacks 'a path that a member deleted is not listed' "$OUT" 'doomed.txt'
lacks 'a path that only the span changed is not listed' "$OUT" 'foreign.rs'
if [[ $'\n'$OUT$'\n' == *$'\nflip.txt\n'* ]]; then
    ok 'a path deleted and then added back is listed'
else
    fail 'a path deleted and then added back is listed' "$OUT"
fi

AUDIT_RANGE=$LANDINGS run "$CLONE" files '*.rs' ':!two*'
check 'files are filtered to a pathspec' 0 'one.rs'
AUDIT_RANGE=$LANDINGS run "$CLONE" files nosuch.rs
check 'a pathspec that matches nothing gives nothing' 0 ''

# Tab and backslash are left to the NUL separator, which run() turns into a
# newline, so the names are compared as whole lines.
AUDIT_RANGE="$ODD^1..$ODD" run "$CLONE" files ':!star-1x.txt'
check 'awkward names are listed exactly' 0 \
    "$(printf '%s\n' "${NAMES[@]}" | LC_ALL=C sort)"
for name in "${NAMES[@]}"; do
    AUDIT_RANGE="$ODD^1..$ODD" run "$CLONE" reading audit_range_show "$name"
    check "an awkward name is shown exactly: $name" 0 "content of $name"
done

plain() {
    git -C "$CLONE" diff "$@"
}
AUDIT_RANGE=$LANDINGS run "$CLONE" reading audit_range_diff
check 'a diff is each member in turn, and nothing between them' 0 \
    "$(plain "$ONE^1" "$ONE"; plain "$TWO^1" "$TWO")"
lacks 'a diff leaves out work that only the span holds' "$OUT" '+foreign'
AUDIT_RANGE=$LANDINGS run "$CLONE" reading \
    audit_range_diff --diff-filter=A --name-only -- '*.rs' '*.txt'
check 'a diff takes options and pathspecs together' 0 \
    $'one.rs\ntemp.txt\nflip.txt\ntwo.rs'
one_at_a_time() {
    local member
    for member in "${AUDIT_RANGE_MEMBERS[@]}"; do
        echo "== ${member#*..}"
        audit_range_member_diff "$member" --name-only -- '*.rs' || return
    done
}
AUDIT_RANGE=$LANDINGS run "$CLONE" reading one_at_a_time
check 'one member at a time can be read' 0 \
    "== $ONE"$'\none.rs\n'"== $TWO"$'\ntwo.rs'
AUDIT_RANGE=$LANDINGS run "$CLONE" reading audit_range_member_diff HEAD~1..HEAD
check 'a range that is not a member is refused' nonzero '' \
    "'HEAD~1..HEAD' is not one of"

AUDIT_RANGE=$LANDINGS run "$CLONE" reading audit_range_show shared.txt
check 'content is read at the last head' 0 $'base\none\nforeign\ntwo'
AUDIT_RANGE="$ONE^1..$ONE" run "$CLONE" reading audit_range_show temp.txt
check 'content is read at a head that is not checked out' 0 'temporary'
AUDIT_RANGE=$LANDINGS run "$CLONE" reading audit_range_show doomed.txt
check 'showing a path absent at the head fails' nonzero ''
same 'showing a path absent at the head prints nothing' "$ERR" ''

AUDIT_RANGE=$LANDINGS run "$CLONE" reading audit_range_summary
check 'a summary names what was audited' 0 \
    "audited: $BASE..$ONE"$'\n'"audited: $(git -C "$CLONE" rev-parse "$TWO^1")..$TWO"
git -C "$SEED" checkout -q -b deletes "$TWO" && rm "$SEED/keep.txt"
record "$SEED" 'only deletes'
AUDIT_RANGE='HEAD^..HEAD' run "$SEED" files
check 'a member that only deletes lists nothing' 0 ''
AUDIT_RANGE='HEAD^..HEAD' run "$SEED" reading audit_range_summary
check 'a member that only deletes is still a member' 0 \
    "audited: $TWO..$(git -C "$SEED" rev-parse HEAD)"

# ---------------------------------------------------------------------------
# The working tree.

cp -a "$CLONE" "$WORK/dirty" || broken 'dirty'
echo edited > "$WORK/dirty/topic.rs"
show_and_summary() {
    audit_range_show topic.rs && audit_range_summary
}
run "$WORK/dirty" reading show_and_summary
check 'uncommitted changes are warned about and not read' 0 \
    "topic"$'\n'"audited: $TIP..$TOPIC"$'\n'"WARNING: uncommitted changes are not audited; commit them to include them" \
    'WARNING: uncommitted changes are not audited'

cp -a "$CLONE" "$WORK/untracked" || broken 'untracked'
git -C "$WORK/untracked" config status.showUntrackedFiles no
: > "$WORK/untracked/forgotten.rs"
run "$WORK/untracked" files
check 'a file that was never added is warned about' 0 'topic.rs' \
    'WARNING: uncommitted changes are not audited'

# Timestamps moved and nothing else is what tempts git to rewrite the index.
snapshot() {
    (cd "$1/.git" && find . -type f -exec sha1sum {} + | LC_ALL=C sort -k 2)
}
headless untouched
touch -d '2001-01-01' "$WORK/untouched/"*.txt
before=$(snapshot "$WORK/untouched")
run "$WORK/untouched" files
check 'the clone used to look for writes resolves' 0 'topic.rs'
run "$WORK/untouched" reading audit_range_diff
derive "$WORK/untouched" "$ONE"
same 'nothing in the clone is written' "$(snapshot "$WORK/untouched")" "$before"

# ---------------------------------------------------------------------------
# Readers that cannot answer.

after_a_failure() {
    audit_range_resolve || echo 'the first resolve failed'
    AUDIT_RANGE='nosuch..HEAD' audit_range_resolve
    "$@"
}
READERS=(audit_range_files 'audit_range_show shared.txt' audit_range_diff
    "audit_range_member_diff $BASE..$ONE" audit_range_summary)
for reader in "${READERS[@]}"; do
    read -r -a words <<< "$reader"
    AUDIT_RANGE="$BASE..$ONE" run "$CLONE" "${words[@]}"
    check "${reader%% *} before a resolve fails" nonzero '' \
        'no range is resolved'
    AUDIT_RANGE="$BASE..$ONE" run "$CLONE" after_a_failure "${words[@]}"
    check "${reader%% *} after a failed resolve fails" nonzero '' \
        'no range is resolved'
done
_audit_range_resolved=1 AUDIT_RANGE_HEAD=$TWO run "$CLONE" audit_range_files
check 'an inherited variable does not pass for a resolve' nonzero '' \
    'no range is resolved'

# lose DIR REVISION: delete one object. Commits made in a clone are loose.
lose() {
    local object
    object=$(git -C "$1" rev-parse "$2") || broken "$2"
    rm -f "$1/.git/objects/${object:0:2}/${object:2}"
    ! git -C "$1" cat-file -e "$object" 2>/dev/null || broken "losing $2"
}

cp -a "$CLONE" "$WORK/damaged" || broken 'damaged'
mkdir "$WORK/damaged/dir"
for name in before lost after; do
    echo "$name" > "$WORK/damaged/dir/$name.txt"
    record "$WORK/damaged" "$name"
done
lose "$WORK/damaged" HEAD:dir/lost.txt
export AUDIT_RANGE='HEAD~3..HEAD~2 HEAD~2..HEAD~1 HEAD~1..HEAD'
run "$WORK/damaged" reading audit_range_diff
check 'a diff over an unreadable blob fails and prints nothing' nonzero '' \
    'could not read all'
second_member() {
    audit_range_member_diff "${AUDIT_RANGE_MEMBERS[1]}"
}
run "$WORK/damaged" reading second_member
check 'a member diff over an unreadable blob fails' nonzero '' \
    'could not read all'
run "$WORK/damaged" reading audit_range_show dir/lost.txt
check 'showing an unreadable blob fails and says so' nonzero '' \
    'could not read all'
run "$WORK/damaged" files
check 'files are listed in full without opening them' 0 \
    $'dir/after.txt\ndir/before.txt\ndir/lost.txt'
lose "$WORK/damaged" HEAD~2:dir
run "$WORK/damaged" files
check 'files that cannot all be listed fail and print nothing' nonzero '' \
    'could not read all'
# Lost where nothing changed, so that only listing the head can notice.
cp -a "$CLONE" "$WORK/hollow" || broken 'hollow'
mkdir "$WORK/hollow/dir"
echo same > "$WORK/hollow/dir/same.txt"
record "$WORK/hollow" 'a directory'
echo changed > "$WORK/hollow/changed.txt"
record "$WORK/hollow" 'a change elsewhere'
lose "$WORK/hollow" HEAD:dir
AUDIT_RANGE='HEAD~1..HEAD' run "$WORK/hollow" files
check 'an unreadable tree at the head fails and prints nothing' nonzero '' \
    'could not read all'
unset AUDIT_RANGE

# A HEAD whose tree is gone cannot be compared with the working tree.
cp -a "$CLONE" "$WORK/unsure" || broken 'unsure'
rm "$WORK/unsure/.git/index" && mkdir "$WORK/unsure/.git/index"
AUDIT_RANGE=$LANDINGS run "$WORK/unsure" files
check 'not knowing about uncommitted changes is warned about' 0 any \
    'WARNING: could not tell whether there are uncommitted changes'

# ---------------------------------------------------------------------------
# Settings that change what git diff prints. The fixture has something for
# each of them to act on, and each is first shown to act on a plain git diff.

PINS="$WORK/pins"
git init -q -b trunk "$PINS" || broken 'pins'
mkdir "$PINS/dir"
long="$PINS/$(printf 'long-name-%.0s' {1..12}).txt"
printf '%s\n' {1..9} '' {11..60} > "$PINS/dir/lines.txt"
printf '%s\n' {1..30} > "$PINS/dir/moved.txt"
printf '%s\n' {101..130} > "$PINS/dir/also-moved.txt"
printf 'void a()\n{\n    x;\n}\n\nvoid b()\n{\n    x;\n}\n' > "$PINS/order.c"
printf '%s\n' '/*' ' * one' ' */' 'int one;' '' '/*' ' * two' ' */' \
    'int two;' > "$PINS/indent.h"
echo text > "$PINS/converted.tc"
echo long > "$long"
echo '*.tc diff=upper' > "$PINS/.gitattributes"
git -C "$PINS" update-index --add --cacheinfo "160000,$ONE,module"
git -C "$PINS" add -A -- . ':!module' || broken 'pins before'
git -C "$PINS" commit -q -m 'before' || broken 'pins before'
sed -i 's/^8$/eight/; s/^18$/eighteen/' "$PINS/dir/lines.txt"
git -C "$PINS" mv dir/moved.txt dir/new-name.txt
git -C "$PINS" mv dir/also-moved.txt dir/other-name.txt
sed -i 's/^7$/seven/' "$PINS/dir/new-name.txt"
sed -i 's/^107$/seven/' "$PINS/dir/other-name.txt"
printf 'void b()\n{\n    x;\n}\n\nvoid c()\n{\n    x;\n}\n\nvoid a()\n{\n    x;\n}\n' \
    > "$PINS/order.c"
printf '%s\n' '/*' ' * one' ' */' 'int one;' '' '/*' ' * new' ' */' \
    'int new;' '' '/*' ' * two' ' */' 'int two;' > "$PINS/indent.h"
echo changed > "$PINS/converted.tc"
echo longer >> "$long"
echo accent > "$PINS/dir/"$'caf\303\251.txt'
git -C "$PINS" update-index --cacheinfo "160000,$TWO,module"
git -C "$PINS" add -A -- . ':!module' || broken 'pins after'
git -C "$PINS" commit -q -m 'after' || broken 'pins after'

echo '* -diff' > "$WORK/attributes"
printf '%s\n' '*.h' '*.c' > "$WORK/order"
printf '#!/bin/sh\necho external\n' > "$WORK/bin/external"
cat > "$WORK/bin/upper" <<'UPPER'
#!/bin/sh
tr a-z A-Z < "$1"
UPPER
chmod +x "$WORK/bin/external" "$WORK/bin/upper"

# plain_pins [OPTION...]: what git itself prints, with OPTIONs before 'diff'.
plain_pins() {
    (
        cd "$PINS/dir" || exit
        git "$@" diff HEAD~1 HEAD && git "$@" diff --stat=100 HEAD~1 HEAD
    ) 2>&1
}
patch_and_stat() {
    audit_range_diff && audit_range_diff --stat=100
}
pinned() {
    AUDIT_RANGE='HEAD~1..HEAD' run "$PINS/dir" reading patch_and_stat
}

unset_config=$(plain_pins)
wanted=$(plain_pins -c core.quotePath=false)
pinned
check 'a diff is what git prints by default, with names unquoted' 0 "$wanted"

while IFS='=' read -r key value; do
    git -C "$PINS" config "$key" "$value" || broken "$key"
    if [[ $(plain_pins) == "$unset_config" ]]; then
        # Not a failure: an older git does not know every one of these.
        echo "note: this git's diff does not change with $key"
    fi
    pinned
    git -C "$PINS" config --unset "$key" || broken "$key"
    check "a diff is unchanged by $key" 0 "$wanted"
done <<SETTINGS
color.ui=always
color.diff=always
core.abbrev=30
core.attributesFile=$WORK/attributes
core.bigFileThreshold=1
diff.algorithm=patience
diff.context=1
diff.dstPrefix=new/
diff.external=$WORK/bin/external
diff.ignoreSubmodules=all
diff.indentHeuristic=false
diff.interHunkContext=20
diff.noPrefix=true
diff.orderFile=$WORK/order
diff.relative=true
diff.renameLimit=1
diff.renames=false
diff.srcPrefix=old/
diff.statGraphWidth=2
diff.statNameWidth=20
diff.submodule=log
diff.suppressBlankEmpty=true
diff.upper.textconv=$WORK/bin/upper
SETTINGS

GIT_DIFF_OPTS=-u1 pinned
check 'a diff is unchanged by GIT_DIFF_OPTS' 0 "$wanted"
GIT_EXTERNAL_DIFF="$WORK/bin/external" pinned
check 'a diff is unchanged by GIT_EXTERNAL_DIFF' 0 "$wanted"

AUDIT_RANGE='HEAD~1..HEAD' run "$PINS" reading audit_range_show dir
check 'showing a directory fails' nonzero '' 'could not read all'
AUDIT_RANGE='HEAD~1..HEAD' run "$PINS/dir" files '*.txt'
check 'files are named from the top in any directory' 0 \
    $'dir/caf\303\251.txt\ndir/lines.txt\ndir/new-name.txt\ndir/other-name.txt'

# ---------------------------------------------------------------------------
# The shell that sources it.

strictly() {
    set -euo pipefail
    audit_range_resolve
    audit_range_files
    audit_range_diff --name-only -- '*.rs'
    echo 'reached the end'
}
run "$CLONE" strictly
check 'it works under set -euo pipefail' 0 \
    $'topic.rs\ntopic.rs\nreached the end'
run "$WORK/landed" strictly
check 'an empty default works under set -euo pipefail' 0 'reached the end'
AUDIT_RANGE='nosuch..HEAD' IFS='.' run "$CLONE" audit_range_resolve
check 'it does not depend on IFS' 65 '' \
    "'nosuch' in 'nosuch..HEAD' is not a commit here; fetch it"

# ---------------------------------------------------------------------------
# The direct run.

value="$ONE^1..$ONE $TWO^1..$TWO"
derive "$CLONE" "$ONE" "$TWO"
check 'merges become one member each, in order' 0 "$value"
same 'a direct run that works is silent on stderr' "$ERR" ''
AUDIT_RANGE='nosuch..HEAD' derive "$CLONE" "$ONE"
check 'a direct run ignores AUDIT_RANGE' 0 "$ONE^1..$ONE"
derive "$WORK/stale" "$ONE" "$ODD"
check 'a direct run looks at the remote, not a local branch' 0 \
    "$ONE^1..$ONE $ODD^1..$ODD"
AUDIT_RANGE=$value run "$CLONE" files
check 'what a direct run prints resolves' 0 \
    $'flip.txt\none.rs\nshared.txt\ntwo.rs'

derive "$CLONE"
check 'a direct run with no merges fails' 65 'derivation-failed' 'usage:'
derive "$CLONE" "$ONE" nosuch
check 'a direct run refuses what is not a commit' 65 'derivation-failed' \
    "'nosuch' is not a merge commit"
derive "$CLONE" "$ONE" "$FIRST"
check 'a direct run refuses a direct landing' 65 'derivation-failed' \
    "'$FIRST' is not a merge commit" '<first>^..<last>'
derive "$CLONE" "$BASE"
check 'a direct run refuses the root commit' 65 'derivation-failed' \
    "'$BASE' is not a merge commit"

git -C "$CLONE" checkout -q -b unlanded "$ONE" || broken 'unlanded'
git -C "$CLONE" merge -q --no-ff -m 'not landed' topic || broken 'unlanded'
derive "$CLONE" unlanded
check 'a direct run refuses a merge that has not landed' 65 \
    'derivation-failed' "'unlanded' did not land on refs/remotes/origin/trunk"
derive "$CLONE" "$SYNC"
check 'a direct run refuses a merge of the default branch into another' 65 \
    'derivation-failed' "'$SYNC' did not land" 'the merge that landed it'
derive "$CLONE" "$ONE" "$ODD" "$TWO"
check 'a direct run refuses merges out of order' 65 'derivation-failed' \
    "'$TWO' landed before" 'the order they landed'

derive "$WORK/unreachable" "$ONE"
check 'a direct run needs the default branch' 69 'derivation-failed' \
    'could not read the default branch'
derive "$WORK/alone" HEAD
check 'a direct run needs an origin' 69 'derivation-failed' \
    "no 'origin' remote"

# Killed while it waits for the remote, which is when the probe has logged.
: > "$PROBE_LOG"
(
    cd "$WORK/asks" || exit
    PATH="$WORK/bin:$PATH" PROBE_DELAY=3 exec "$RESOLVER" "$ONE"
) > "$WORK/out" 2> "$WORK/err" < /dev/null &
for _ in {1..100}; do
    [[ ! -s $PROBE_LOG ]] || break
    sleep 0.1
done
kill -TERM "$!"
wait "$!"
STATUS=$?
collect
check 'a direct run that is killed does not print nothing' nonzero \
    'derivation-failed'

AUDIT_RANGE='derivation-failed' refused \
    'a failed derivation is refused by the next resolve' 65 "$CLONE" \
    'deriving it from merges failed'
one_line_export() {
    # shellcheck disable=SC2155  # the hidden status is what is being tested
    export AUDIT_RANGE="$("$RESOLVER" nosuch 2>/dev/null)"
    audit_range_resolve
}
run "$CLONE" one_line_export
check 'a failed derivation exported on one line is refused' 65 ''

# ---------------------------------------------------------------------------

echo
if ((FAILURES)); then
    echo "$FAILURES of $CASES audit-range cases failed"
    exit 1
fi
echo "all $CASES audit-range cases passed"
