#!/usr/bin/env python3

"""Prove the source size ratchet's wiring test by breaking it on purpose.

A suite that passes tells you the tests pass, not that they would have
failed. `kerbside/tests/unit/tools/test_source_size_ratchet.py` claims five
properties: that every file spelling the 1,500-line threshold in prose
agrees with `THRESHOLD` in `tools/source-size-ratchet.py`, that the
files spelling the comment-block length agree with `BLOCK_THRESHOLD`,
that the files spelling the growth band agree with `HEADROOM_PERCENT`,
and that no pattern in `tools/source-size-exclude` or
`tools/comment-block-exclude` has gone stale. Each mutation below
breaks one of them, and the run asserts the suite notices.

The threshold mutations matter because the authority is a constant in a
file that is re-synced from shakenfist/development and must never be
edited here: a template bump arrives as a diff nobody may touch, and
the documentation drifts silently unless something fails.

The anchors below spell 1,500 out themselves, deliberately: after a
template bump they stop matching and the run exits saying which
mutation no longer applies, rather than reporting it as caught.

Add a mutation whenever you add a file to the test's
`_SPELLS_THE_THRESHOLD`, `BLOCK_THRESHOLD` or headroom tuple, or a
pattern to either exclude file. Run it with:

    tools/lint/mutate-source-size-ratchet.py
"""

# audit-allow-print: this is a reporting CLI -- it prints which
# mutations the test caught, and is run by hand rather than by the
# daemon.

import os
import shutil
import signal
import subprocess
import sys
import tempfile


TEST = 'test_source_size_ratchet'
TOX_PYTHON = '.tox/py3/bin/python'

# Every file a mutation edits, so the restore covers all of them even
# when a run stops part way. tools/source-size-ratchet.py is a verbatim
# copy of the upstream template: it is mutated here only in the working
# tree, for the length of one mutation, and leaving a modified copy
# behind would fail the `source-size-ratchet` consistency audit.
TOUCHED = (
    'AGENTS.md',
    'docs/development.md',
    'PUSH-AUDIT.md',
    '.pre-commit-config.yaml',
    '.vscode/review-scope.toml',
    'tools/comment-block-exclude',
    'tools/source-size-exclude',
    'tools/source-size-ratchet.py',
)

# (name, path, the text to replace, what to replace it with). Each is
# applied to a fresh copy of the file, so they do not interact.
MUTATIONS = [
    # One per file in the test's _SPELLS_THE_THRESHOLD: a document that
    # was not re-read after an upstream bump still says 1,500.
    ('AGENTS.md left on a stale threshold',
     'AGENTS.md', 'A source file over 1,500 lines is listed in',
     'A source file over 1,200 lines is listed in'),
    ('docs/development.md left on a stale threshold',
     'docs/development.md', 'Every tracked source file over 1,500 lines is listed in',
     'Every tracked source file over 1,200 lines is listed in'),
    ('.pre-commit-config.yaml left on a stale threshold',
     '.pre-commit-config.yaml', 'Every source file over 1,500 lines is',
     'Every source file over 1,200 lines is'),
    ('.vscode/review-scope.toml left on a stale threshold',
     '.vscode/review-scope.toml', '1,500 lines, or one that has acquired',
     '1,200 lines, or one that has acquired'),

    # The upstream bump itself, which is the case the test exists for:
    # the script changes and every document is left behind.
    ('THRESHOLD bumped upstream with no documentation change',
     'tools/source-size-ratchet.py', 'THRESHOLD = 1500', 'THRESHOLD = 1200'),

    # A document that stops naming the threshold at all would let the
    # agreement assertion pass by checking nothing.
    ('the threshold dropped from .pre-commit-config.yaml',
     '.pre-commit-config.yaml', 'Every source file over 1,500 lines is',
     'Every long source file is'),
    ('the threshold dropped from AGENTS.md',
     'AGENTS.md', 'A source file over 1,500 lines is listed in',
     'A long source file is listed in'),

    # The comment-block threshold is a second constant in the same
    # template copy, spelled in two documents.
    ('BLOCK_THRESHOLD bumped upstream with no documentation change',
     'tools/source-size-ratchet.py', 'BLOCK_THRESHOLD = 15', 'BLOCK_THRESHOLD = 20'),

    # The headroom is a third constant, spelled as a percentage in three documents and the hook comment.
    ('HEADROOM_PERCENT bumped upstream with no documentation change',
     'tools/source-size-ratchet.py', 'HEADROOM_PERCENT = 5', 'HEADROOM_PERCENT = 10'),
    ('.pre-commit-config.yaml left on a stale headroom',
     '.pre-commit-config.yaml', 'more than 5% past its', 'more than 10% past its'),
    ('AGENTS.md left on a stale headroom',
     'AGENTS.md', 'than 5% past it', 'than 10% past it'),
    ('docs/development.md left on a stale headroom',
     'docs/development.md', 'grow more than 5% past its entry', 'grow more than 10% past its entry'),
    ('PUSH-AUDIT.md left on a stale headroom',
     'PUSH-AUDIT.md', 'grow more than 5% past its baseline entry', 'grow more than 10% past its baseline entry'),

    ('PUSH-AUDIT.md left on a stale threshold',
     'PUSH-AUDIT.md', 'may cross 1,500, without a reviewed edit', 'may cross 1,200, without a reviewed edit'),
    ('the headroom dropped from AGENTS.md',
     'AGENTS.md', 'than 5% past it', 'than a little past it'),

    # THRESHOLD leaving four figures invalidates the comma-grouped
    # spelling the test searches for, which would otherwise make it
    # look like it still checks something.
    ('THRESHOLD no longer a four-figure number',
     'tools/source-size-ratchet.py', 'THRESHOLD = 1500', 'THRESHOLD = 900'),

    # A stale exclusion is a hole that hides holes: the script reports
    # one as a note and still exits 0.
    ('an exclusion respelled so it matches nothing',
     'tools/source-size-exclude', 'kerbside/api/static/sfui/', 'kerbside/api/statics/sfui/'),
    ('an exclusion left behind for a tree that no longer exists',
     'tools/source-size-exclude', 'kerbside/api/static/sfui/',
     'kerbside/api/static/sfui/\nkerbside/api/static/oldui/'),
    ('a comment-pass exclusion left behind for a file that no longer exists',
     'tools/comment-block-exclude', 'tools/mermaid-lint.sh', 'tools/mermaid-lint-gone.sh'),
    ('a bogus glob added to the comment-pass exclude file',
     'tools/comment-block-exclude', 'kerbside/api/static/sfui/',
     'kerbside/api/static/sfui/\nkerbside/api/static/oldui/'),
]


def interpreter():
    """The tox environment if it is built, else this interpreter.

    stestr and testtools live in .tox/py3, so a bare sys.executable
    usually cannot run the suite -- but failing with an ImportError is
    a better answer than FileNotFoundError on a path the reader has to
    guess the meaning of.
    """
    if os.path.exists(TOX_PYTHON):
        return TOX_PYTHON
    print('%s is not built; falling back to %s. Run "tox -e py3" first '
          'if this cannot import stestr.' % (TOX_PYTHON, sys.executable))
    return sys.executable


def suite_passes():
    return subprocess.run([interpreter(), '-m', 'stestr', 'run', TEST], capture_output=True).returncode == 0


def apply_mutation(backups, path, old, new):
    with open(backups[path], encoding='utf-8') as f:
        text = f.read()
    if text.count(old) != 1:
        sys.exit('mutation no longer applies to %s (%d matches): %s' % (path, text.count(old), old))
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text.replace(old, new))


def main():
    os.chdir(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

    # Restore from copies rather than with git checkout, which would
    # discard uncommitted work elsewhere in the same directory.
    backups = {}
    for path in TOUCHED:
        handle, backup = tempfile.mkstemp(suffix='.bak')
        os.close(handle)
        shutil.copy(path, backup)
        backups[path] = backup

    def restore():
        for path, backup in backups.items():
            shutil.copy(backup, path)

    # Tracked files are mutated in the working tree for the whole run,
    # so every way out has to reach the restore below. SIGINT already
    # raises, but SIGTERM and SIGHUP -- a kill, or the terminal closing
    # -- do not, and would leave an edited copy of the vendored script
    # behind for the next commit to pick up. Raising SystemExit from the
    # handler puts them through the same finally as everything else.
    def restore_and_exit(signum, _frame):
        sys.exit('signal %d: restoring %d file(s)' % (signum, len(backups)))

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, restore_and_exit)

    try:
        # Without this, an unbuilt tox environment makes every mutation
        # look caught -- suite_passes() cannot tell "the test noticed"
        # from "stestr is not importable" -- and the run then fails at
        # the end blaming the backups.
        if not suite_passes():
            sys.exit('the suite does not pass before any mutation was applied; run "tox -e py3" first')

        missed = []
        for name, path, old, new in MUTATIONS:
            apply_mutation(backups, path, old, new)
            if suite_passes():
                missed.append(name)
                print('NOT CAUGHT: %s' % name)
            else:
                print('caught: %s' % name)
            restore()

        if not suite_passes():
            sys.exit('the restored tree fails: the backups are not clean')
    finally:
        restore()
        for backup in backups.values():
            os.unlink(backup)

    if missed:
        return 1
    print('\nAll %d mutations caught, and the restored tree passes.' % len(MUTATIONS))
    return 0


if __name__ == '__main__':
    sys.exit(main())
