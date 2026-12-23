#!/usr/bin/env python3

"""Prove the backend TLS claims test by breaking the guard on purpose.

A suite that passes tells you the tests pass, not that they would have
failed. Each mutation below removes one property the guard actually
lost at some point during review of pull request #469, and the run
asserts kerbside/tests/unit/tools/test_check_backend_tls_claims.py notices.

Add a mutation whenever you add a rule to the guard. Run it with:

    tools/lint/mutate-backend-tls-claims.py
"""

# audit-allow-print: this is a reporting CLI -- it prints which
# mutations the guard's tests caught, and is run by hand rather
# than by the daemon.

import os
import shutil
import signal
import subprocess
import sys
import tempfile


GUARD = 'tools/lint/check-backend-tls-claims.py'
TOX_PYTHON = '.tox/py3/bin/python'

# The guard's scope line, verbatim. The scope mutations below search for
# it, so a change to DOC_PATHS in the guard is a change here too.
DOC_PATHS_LINE = ("DOC_PATHS = ('docs/use-cases/*.md', 'docs/deployment/*.md', "
                  "'docs/index.md')")

# (name, the text to replace, what to replace it with). Each is applied
# to a fresh copy of the guard, so they do not interact.
MUTATIONS = [
    ('configured back in the conditional vocabulary',
     r'unpinned|untested)', r'unpinned|untested|configured)'),
    ('should back in the conditional vocabulary',
     r'unpinned|untested)', r'unpinned|untested|should)'),
    ('none back in the conditional vocabulary',
     r'unpinned|untested)', r'unpinned|untested|none)'),
    ('qemu dropped from the backend vocabulary',
     r'target|targets|qemu)', r'target|targets)'),
    ('pinned dropped from the assertion vocabulary',
     r'retries|checks|pinned)', r'retries|checks)'),
    ('underscore emphasis stripped again',
     r"EMPHASIS = re.compile(r'\*{1,3}|`')",
     r"EMPHASIS = re.compile(r'\*{1,3}|_{1,3}|`')"),
    ('sentences split on a bare terminator',
     r"SENTENCE_END = re.compile(r'(?<=[.!?])\s+')",
     r"SENTENCE_END = re.compile(r'(?<=[.!?])')"),
    ('file encoding left to the locale',
     "with open(path, encoding='utf-8') as f:", 'with open(path) as f:'),
    ('index.md dropped from the scanned set',
     DOC_PATHS_LINE,
     "DOC_PATHS = ('docs/use-cases/*.md', 'docs/deployment/*.md')"),
    ('deployment pages dropped from the scanned set',
     DOC_PATHS_LINE,
     "DOC_PATHS = ('docs/use-cases/*.md', 'docs/index.md')"),
    ('headings blanked before they are examined again',
     "        if stripped.startswith('#'):\n"
     '            if block:\n'
     '                yield block\n'
     '            yield [(number, stripped)]\n'
     '            block = []\n'
     '            continue',
     "        if stripped.startswith('#'):\n"
     "            stripped = ''"),
    # Two functions glob DOC_PATHS now, so each mutation names the
    # call site it means rather than the shared expression.
    ('scanned paths resolved against the working directory again',
     'paths.extend(glob.glob(os.path.join(root, pattern)))',
     'paths.extend(glob.glob(pattern))'),
    ('emptiness checked against the working directory',
     '            if not glob.glob(os.path.join(root, pattern))]',
     '            if not glob.glob(pattern)]'),
    ('findings no longer deduplicated per block',
     '                yield number, sentence\n                break',
     '                yield number, sentence'),
    ('a tree with no documentation passing again',
     '        unmatched = unmatched_doc_patterns()\n'
     '        if unmatched:',
     '        unmatched = []\n'
     '        if unmatched:'),
    ('a bare predicative TLS claim unreadable again',
     r"|\b(?:is|are|was|were|be|been)\s+TLS\b",
     ''),
    ('TLS read as a claim wherever it appears',
     r"|\b(?:is|are|was|were|be|been)\s+TLS\b",
     r'|\bTLS\b'),
    ('one empty pattern tolerated among several',
     '    return [pattern for pattern in DOC_PATHS\n'
     '            if not glob.glob(os.path.join(root, pattern))]',
     '    return [] if any(\n'
     '        glob.glob(os.path.join(root, pattern))\n'
     '        for pattern in DOC_PATHS) else list(DOC_PATHS)'),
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
    return subprocess.run(
        [interpreter(), '-m', 'stestr', 'run',
         'test_check_backend_tls_claims'],
        capture_output=True).returncode == 0


def apply_mutation(backup, old, new):
    with open(backup, encoding='utf-8') as f:
        text = f.read()
    if text.count(old) != 1:
        sys.exit('mutation no longer applies (%d matches): %s'
                 % (text.count(old), old))
    with open(GUARD, 'w', encoding='utf-8') as f:
        f.write(text.replace(old, new))


def main():
    os.chdir(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

    # Restore from a copy rather than with git checkout, which would
    # discard uncommitted work elsewhere in tools/.
    handle, backup = tempfile.mkstemp(suffix='.py')
    os.close(handle)
    shutil.copy(GUARD, backup)

    # The guard is mutated in the working tree for the whole run, so
    # every way out has to reach the restore below. SIGINT already
    # raises, but SIGTERM and SIGHUP -- a kill, or the terminal
    # closing -- do not, and would leave a weakened guard behind for
    # the next commit to pick up. Raising SystemExit from the handler
    # puts them through the same finally as everything else.
    def restore_and_exit(signum, _frame):
        sys.exit('signal %d: restoring %s' % (signum, GUARD))

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, restore_and_exit)

    try:
        # Without this, an unbuilt tox environment makes every mutation
        # look caught -- suite_passes() cannot tell "the test noticed"
        # from "stestr is not importable" -- and the run then fails at
        # the end blaming the backup.
        if not suite_passes():
            sys.exit('the suite does not pass before any mutation was '
                     'applied; run "tox -e py3" first')

        missed = []
        for name, old, new in MUTATIONS:
            apply_mutation(backup, old, new)
            if suite_passes():
                missed.append(name)
                print('NOT CAUGHT: %s' % name)
            else:
                print('caught: %s' % name)

        shutil.copy(backup, GUARD)
        if not suite_passes():
            sys.exit('the restored tree fails: the backup is not clean')
    finally:
        shutil.copy(backup, GUARD)
        os.unlink(backup)

    if missed:
        return 1
    print('\nAll %d mutations caught, and the restored tree passes.'
          % len(MUTATIONS))
    return 0


if __name__ == '__main__':
    sys.exit(main())
