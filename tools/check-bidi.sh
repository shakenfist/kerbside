#!/bin/bash
# Scan for Unicode bidi and zero-width control characters.
#
# Trojan Source (CVE-2021-42574) and related attacks embed bidi or
# zero-width codepoints in source files to make malicious code read as
# benign. MERGE-TEMPLATE.md's Wave 0 runs this over a contributor's
# changed files, from the base branch's copy.
#
# Usage:
#   check-bidi.sh                   Scan the whole tree (git ls-files).
#   check-bidi.sh FILE [FILE ...]   Scan explicitly listed files.
#
# Exits 0 on clean, 1 if any suspicious codepoints are found, 2 if a
# file could not be scanned.

set -euo pipefail

# Bidi override and isolate controls (CVE-2021-42574):
#   U+202A .. U+202E LRE RLE PDF LRO RLO
#   U+2066 .. U+2069 LRI RLI FSI PDI
# Zero-width and related spoofing characters:
#   U+200B .. U+200F ZWSP ZWNJ ZWJ LRM RLM
#   U+FEFF           BOM / ZWNBSP
#
# tools/wave0-scan.sh reads this line, as written, to scan commit
# messages and patches for the same class; keep it a single
# single-quoted assignment, or that scan dies.
PATTERN='[\x{202a}-\x{202e}\x{2066}-\x{2069}\x{200b}-\x{200f}\x{feff}]'

if [ $# -eq 0 ]; then
    mapfile -d '' -t FILES < <(git ls-files -z)
else
    FILES=("$@")
fi

# A deleted path is not a file to scan. A symlink is dereferenced, so its
# target's bytes are scanned and the link's own target path is not; that
# path is covered by wave0-scan.sh's scan of the history.
EXISTING=()
for f in "${FILES[@]}"; do
    if [ -f "$f" ]; then
        EXISTING+=("$f")
    fi
done

if [ ${#EXISTING[@]} -eq 0 ]; then
    echo "check-bidi: no files to scan."
    exit 0
fi

FOUND=0
UNSCANNED=0
# grep exits 0 on a match, 1 on none and 2 on an error. A file grep
# could not read has not been shown to be clean, so it is neither. -I
# skips binary files, whose bytes can encode a codepoint by chance.
for f in "${EXISTING[@]}"; do
    rc=0
    LC_ALL=C.UTF-8 grep -nPI "$PATTERN" -- "$f" || rc=$?
    case $rc in
        0)
            echo "check-bidi: suspicious Unicode codepoint in $f" >&2
            FOUND=1
            ;;
        1) ;;
        *)
            echo "check-bidi: could not scan $f (grep exited $rc)" >&2
            UNSCANNED=1
            ;;
    esac
done

if [ $FOUND -ne 0 ]; then
    echo "" >&2
    echo "check-bidi: one or more files contain bidi or zero-width" >&2
    echo "control characters, which are associated with Trojan Source" >&2
    echo "attacks (CVE-2021-42574). Review carefully and remove them." >&2
    exit 1
fi

if [ $UNSCANNED -ne 0 ]; then
    exit 2
fi

exit 0
