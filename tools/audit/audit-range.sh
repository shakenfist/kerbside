#!/usr/bin/env bash

# Decides which commits a push audit reads, and reads them. Copied byte for
# byte from shakenfist/development's templates/audit-range/, whose README.md
# documents the interface. Change it there, not in a copy.
#
# Sourced, it defines audit_range_resolve, and the readers audit_range_files,
# _show, _diff, _member_diff and _summary. Run, it turns the merges that a
# plan landed as into an AUDIT_RANGE:
#   AUDIT_RANGE="$(tools/audit/audit-range.sh <merge-sha> ...)" || exit 1
#   export AUDIT_RANGE
#
# It must never answer with nothing, or with less than the whole, where it
# means "I could not tell": an audit of nothing looks clean.
# Needs bash 4.4, git, GNU coreutils and sed.

# The two ways of failing to resolve, clear of the statuses git, bash and
# timeout use themselves.
AUDIT_RANGE_BAD_RANGE=65
AUDIT_RANGE_NO_DEFAULT=69

# Reset here as well as in audit_range_resolve, so that nothing inherited from
# the environment can pass for a range that has been resolved.
AUDIT_RANGE_MEMBERS=()
AUDIT_RANGE_HEAD=''
_audit_range_resolved=''
_audit_range_warnings=()

_audit_range_say() {
    local IFS=' '
    printf 'audit-range: %s\n' "$*" >&2
}

_audit_range_bad() {
    _audit_range_say "$@"
    return "$AUDIT_RANGE_BAD_RANGE"
}

_audit_range_no_default() {
    _audit_range_say "$@"
    return "$AUDIT_RANGE_NO_DEFAULT"
}

_audit_range_warn() {
    local IFS=' '
    _audit_range_warnings+=("$*")
    _audit_range_say "WARNING: $*"
}

# git diff, with what a user's configuration or environment could change about
# its output set to git's own default. Such a setting does not fail: a check
# that greps for '^+' just finds less. core.quotePath is the exception, turned
# off so that a name can be used as it is printed. The caller's options come
# later on the command line, so they still win.
_audit_range_git_diff() {
    env -u GIT_DIFF_OPTS git \
        -c core.abbrev=auto \
        -c core.attributesFile=/dev/null \
        -c core.bigFileThreshold=512m \
        -c core.quotePath=false \
        -c diff.algorithm=default \
        -c diff.context=3 \
        -c diff.dstPrefix=b/ \
        -c diff.indentHeuristic=true \
        -c diff.interHunkContext=0 \
        -c diff.noPrefix=false \
        -c diff.orderFile=/dev/null \
        -c diff.renameLimit=1000 \
        -c diff.renames=true \
        -c diff.srcPrefix=a/ \
        -c diff.statGraphWidth=0 \
        -c diff.statNameWidth=0 \
        -c diff.suppressBlankEmpty=false \
        diff --no-color --no-ext-diff --no-textconv --no-relative \
        --ignore-submodules=none --submodule=short "$@"
}

# Print the full sha of the commit a revision names. The answer is checked
# because rev-parse accepts '^rev', and prints it back with the '^' on.
_audit_range_commit() {
    local sha
    sha=$(git rev-parse --verify --quiet "$1^{commit}" 2>/dev/null) || return 1
    [[ $sha =~ ^[0-9a-f]+$ ]] || return 1
    printf '%s\n' "$sha"
}

# True when two commits hold the same tree. An empty diff is the same thing,
# but this answer cannot be moved by configuration. A tree that cannot be read
# is not the same as anything, which leaves the failure to the readers.
_audit_range_same_tree() {
    local first second
    first=$(git rev-parse --verify --quiet "$1^{tree}") || return
    second=$(git rev-parse --verify --quiet "$2^{tree}") || return
    [[ $first == "$second" ]]
}

# Ask the remote which branch is its default. A clone that a CI system made
# often has no refs/remotes/origin/HEAD. Nobody is there to answer a prompt,
# so every way git and ssh have of asking is turned off. Prints nothing if
# there is no answer.
_audit_range_ask_remote() {
    local answer ssh
    ssh=${GIT_SSH_COMMAND:-$(git config core.sshCommand || echo ssh)}
    answer=$(GIT_TERMINAL_PROMPT=0 GIT_ASKPASS='' \
        GIT_SSH_COMMAND="$ssh -oBatchMode=yes" \
        timeout 10 git ls-remote --symref origin HEAD </dev/null)
    # The pattern also matches any other ref that ends in /HEAD, which a
    # remote that is itself a clone has.
    sed -n $'s,^ref: refs/heads/\\(.*\\)\tHEAD$,\\1,p' <<< "$answer"
}

# Print the remote-tracking ref of the default branch, in full, so that no
# local branch can be read in its place.
_audit_range_default_ref() {
    local branch ref
    if ref=$(git symbolic-ref --quiet refs/remotes/origin/HEAD); then
        branch=${ref#refs/remotes/origin/}
    elif ! git remote get-url origin >/dev/null 2>&1; then
        _audit_range_no_default "there is no 'origin' remote to take the" \
            "default branch from; set AUDIT_RANGE to <base>..<head>"
        return
    elif branch=$(_audit_range_ask_remote); [[ -z $branch ]]; then
        _audit_range_no_default "could not read the default branch from" \
            "'origin'; run 'git remote set-head origin -a', or set" \
            "AUDIT_RANGE to <base>..<head>"
        return
    fi
    ref=refs/remotes/origin/$branch
    if ! _audit_range_commit "$ref" >/dev/null; then
        _audit_range_no_default "$ref does not exist here; run" \
            "'git fetch origin $branch'"
        return
    fi
    printf '%s\n' "$ref"
}

# Sets members and head, which belong to audit_range_resolve.
_audit_range_from_default() {
    local base ref
    if ! head=$(_audit_range_commit HEAD); then
        _audit_range_no_default "HEAD has no commits, so there is nothing to" \
            "audit; commit the work first"
        return
    fi
    ref=$(_audit_range_default_ref) || return
    if ! base=$(git merge-base "$ref" "$head"); then
        _audit_range_no_default "$ref and HEAD have no merge base, so this" \
            "clone is probably shallow; run 'git fetch --unshallow origin'"
        return
    fi
    if _audit_range_same_tree "$base" "$head"; then
        _audit_range_warn "$ref...HEAD changes nothing, so no commit was" \
            "audited; if the work has landed, set AUDIT_RANGE to its landings"
    else
        members=("$base..$head")
    fi
}

# Sets members and head, which belong to audit_range_resolve.
_audit_range_from_value() {
    local base left member previous right
    local -a words=()
    local advice='write <base>..<head>, or <sha>^..<sha> for one commit'

    # read splits without expanding a glob against the working tree.
    IFS=' ' read -r -a words <<< "${AUDIT_RANGE//[[:space:]]/ }"
    if ((${#words[@]} == 0)); then
        _audit_range_bad "AUDIT_RANGE holds only whitespace, so whatever was" \
            "meant to fill it produced nothing; unset it, or $advice"
        return
    fi

    for member in "${words[@]}"; do
        case $member in
            derivation-failed)
                _audit_range_bad "AUDIT_RANGE is '$member': deriving it from" \
                    "merges failed; run that again and read its message"
                return
                ;;
            -* | *[*?[]*)
                _audit_range_bad "'$member' is an option or a glob; $advice"
                return
                ;;
            # Before '..', which it contains.
            *...*)
                left=${member%%...*}
                right=${member#*...}
                ;;
            *..*)
                left=${member%%..*}
                right=${member#*..}
                ;;
            *)
                _audit_range_bad "'$member' is not a range; $advice"
                return
                ;;
        esac
        if [[ -z $left || -z $right ]]; then
            _audit_range_bad "'$member' names only one end; $advice"
            return
        fi

        previous=$head
        if ! base=$(_audit_range_commit "$left"); then
            _audit_range_bad "'$left' in '$member' is not a commit here;" \
                "fetch it, or $advice"
            return
        fi
        if ! head=$(_audit_range_commit "$right"); then
            _audit_range_bad "'$right' in '$member' is not a commit here;" \
                "fetch it, or $advice"
            return
        fi
        if [[ $member == *...* ]] && ! base=$(git merge-base "$base" "$head"); then
            _audit_range_bad "the ends of '$member' have no merge base; write" \
                "<base>..<head>, or run 'git fetch --unshallow origin' if" \
                "this clone is shallow"
            return
        fi
        if _audit_range_same_tree "$base" "$head"; then
            _audit_range_bad "'$member' changes nothing; leave out a landing" \
                "that changed nothing, and record that it was read and" \
                "empty, or correct its ends"
            return
        fi
        # Diffed the wrong way round, an addition is a deletion, and a check
        # for what was added finds nothing.
        if ! git merge-base --is-ancestor "$base" "$head"; then
            _audit_range_bad "'$left' in '$member' is not an ancestor of" \
                "'$right'; write '$left...$right' for a branch, or swap the" \
                "ends if they are reversed"
            return
        fi
        if [[ -n $previous ]] \
            && ! git merge-base --is-ancestor "$previous" "$head"; then
            _audit_range_bad "'$member' does not contain the member before" \
                "it; give the members in the order they landed"
            return
        fi
        members+=("$base..$head")
    done
}

# Resolve AUDIT_RANGE, or the default range where it is unset or empty.
# Returns AUDIT_RANGE_BAD_RANGE or AUDIT_RANGE_NO_DEFAULT on failure. Call it
# in the shell that will use the answer, not in a command substitution.
audit_range_resolve() {
    local changes head=''
    local -a members=()

    AUDIT_RANGE_MEMBERS=()
    AUDIT_RANGE_HEAD=''
    _audit_range_resolved=''
    _audit_range_warnings=()

    if [[ -n ${AUDIT_RANGE:-} ]]; then
        _audit_range_from_value || return
    else
        _audit_range_from_default || return
    fi

    # Without GIT_OPTIONAL_LOCKS=0, git status rewrites the caller's index.
    if ! changes=$(GIT_OPTIONAL_LOCKS=0 \
        git status --porcelain --untracked-files=normal); then
        _audit_range_warn "could not tell whether there are uncommitted" \
            "changes; if there are, they are not audited"
    elif [[ -n $changes ]]; then
        _audit_range_warn "uncommitted changes are not audited; commit them" \
            "to include them"
    fi

    AUDIT_RANGE_MEMBERS=("${members[@]}")
    AUDIT_RANGE_HEAD=$head
    _audit_range_resolved=1
}

_audit_range_ready() {
    [[ -n $_audit_range_resolved ]] && return
    _audit_range_say "no range is resolved; call audit_range_resolve first," \
        "and stop if it fails"
    return 1
}

# Run a command, and print its output only if it succeeds. Callers pipe the
# readers, which hides a status, so a failure part of the way through must not
# leave part of an answer. A file and not a variable, which cannot hold a NUL.
_audit_range_whole() (
    set -o pipefail
    output=$(mktemp) || return
    trap 'rm -f "$output"' EXIT
    if ! "$@" > "$output"; then
        _audit_range_say "could not read all of the audited range, so" \
            "nothing was printed; see the message above, and run 'git fsck'" \
            "if an object is missing"
        return 1
    fi
    cat "$output"
)

# git diff of one member, which has to go before any '--' in the arguments.
_audit_range_one() {
    local member=$1
    local -a options=()
    shift
    while (($#)) && [[ $1 != -- ]]; do
        options+=("$1")
        shift
    done
    _audit_range_git_diff "${options[@]}" "$member" -- "${@:2}"
}

_audit_range_each() {
    local member
    for member in "${AUDIT_RANGE_MEMBERS[@]}"; do
        _audit_range_one "$member" "$@" || return
    done
}

# The changed paths that are also in the tree at the head: each list names a
# path once, so those are the ones that occur twice. A failure in either list
# reaches the caller through the pipefail that _audit_range_whole sets.
_audit_range_changed() {
    export LC_ALL=C
    {
        git ls-tree -r -z --name-only --full-tree "$AUDIT_RANGE_HEAD" \
            && _audit_range_each --name-only -z -- "$@" | sort -zu
    } | sort -z | uniq -zd
}

audit_range_files() {
    _audit_range_ready || return
    _audit_range_whole _audit_range_changed "$@"
}

audit_range_diff() {
    _audit_range_ready || return
    _audit_range_whole _audit_range_each "$@"
}

audit_range_member_diff() {
    local member
    _audit_range_ready || return
    for member in "${AUDIT_RANGE_MEMBERS[@]}"; do
        if [[ $member == "${1:-}" ]]; then
            _audit_range_whole _audit_range_one "$@"
            return
        fi
    done
    _audit_range_say "'${1:-}' is not one of AUDIT_RANGE_MEMBERS"
    return 1
}

# cat-file and not show, which answers for a directory with a listing.
audit_range_show() {
    _audit_range_ready || return
    git rev-parse --verify --quiet "$AUDIT_RANGE_HEAD:${1:-}" >/dev/null \
        || return
    _audit_range_whole git cat-file blob "$AUDIT_RANGE_HEAD:${1:-}"
}

# Warnings are repeated because the first time they were printed was before
# all of the caller's own output. Fails if no commit was audited.
audit_range_summary() {
    _audit_range_ready || return
    if ((${#AUDIT_RANGE_MEMBERS[@]})); then
        printf 'audited: %s\n' "${AUDIT_RANGE_MEMBERS[@]}"
    fi
    if ((${#_audit_range_warnings[@]})); then
        printf 'WARNING: %s\n' "${_audit_range_warnings[@]}"
    fi
    ((${#AUDIT_RANGE_MEMBERS[@]}))
}

# Turn merge commits into $result, an AUDIT_RANGE with one member for each.
_audit_range_derive() {
    local commit landed previous='' ref sha value=''
    if (($# == 0)); then
        _audit_range_bad "no merges given; usage: audit-range.sh" \
            "<merge-sha> [<merge-sha> ...], in the order they landed"
        return
    fi
    ref=$(_audit_range_default_ref) || return
    # First parents only. A merge of the default branch into a topic branch is
    # an ancestor of the default branch too, and what it brought in is
    # everybody else's work.
    landed=$(git rev-list --first-parent "$ref") || return
    for sha in "$@"; do
        if ! commit=$(_audit_range_commit "$sha") \
            || ! _audit_range_commit "$commit^2" >/dev/null; then
            _audit_range_bad "'$sha' is not a merge commit here; for commits" \
                "that landed without one, write <first>^..<last> by hand"
            return
        fi
        if [[ $'\n'$landed$'\n' != *$'\n'$commit$'\n'* ]]; then
            _audit_range_bad "'$sha' did not land on $ref; fetch, or give" \
                "the merge that landed it"
            return
        fi
        if [[ -n $previous ]] \
            && ! git merge-base --is-ancestor "$previous" "$commit"; then
            _audit_range_bad "'$sha' landed before the merge given ahead of" \
                "it; give the merges in the order they landed"
            return
        fi
        value+="${value:+ }$commit^1..$commit"
        previous=$commit
    done
    result=$value
}

# On one line, 'export X="$(...)"' hides the exit status, and an empty value
# would audit the default range. So any exit without a result, a signal
# included, prints a word that audit_range_resolve refuses.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -uo pipefail
    result=''
    trap 'printf "%s\n" "${result:-derivation-failed}"' EXIT
    _audit_range_derive "$@"
    exit
fi
