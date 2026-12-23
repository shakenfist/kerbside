# shellcheck shell=bash
#
# Sourceable helpers for the scripts that file, update and close this
# repository's tracking issues. gh infers the repository from the git remote.
#
# No side effect at source time: the unit test sources this file.

# find_open_issue TITLE
#
# Print the number of the first open issue whose title is exactly TITLE, or
# nothing. Fails when gh does: a failed lookup read as "no such issue" files a
# duplicate, or leaves open an issue that should have closed.
#
# The search is only a prefilter, since GitHub's in:title matches loosely.
# The exact match is made here and not in jq, where a quote or a backslash in
# the title would rewrite the program instead of being compared by it.
find_open_issue() {
    local title="$1" matches number found
    matches="$(gh issue list --state open --search "in:title \"${title}\"" \
        --json number,title --jq '.[] | "\(.number)\t\(.title)"')" || return 1
    while IFS=$'\t' read -r number found; do
        if [ -n "${number}" ] && [ "${found}" = "${title}" ]; then
            echo "${number}"
            return 0
        fi
    done <<< "${matches}"
}

# file_or_comment TITLE NEW_ISSUE_BODY EXISTING_ISSUE_COMMENT
#
# Comment on the open issue with this title, or open one.
file_or_comment() {
    local title="$1" create_body="$2" comment_body="$3" existing
    existing="$(find_open_issue "${title}")" || return 1
    if [ -n "${existing}" ]; then
        gh issue comment "${existing}" --body "${comment_body}" || return 1
        echo "Updated existing issue #${existing}."
    else
        gh issue create --title "${title}" --body "${create_body}" || return 1
        echo 'Filed a new tracking issue.'
    fi
}
