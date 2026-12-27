import importlib.util
import os
import re
from pathlib import Path

import testtools

# The repository root, found the way test_docs_links.py finds it: the
# documentation and tools/ are repository data, not package data, so no
# wheel carries them.
from kerbside.tests.unit.checkout import repo_root


# source-size-ratchet.py lives in tools/ (outside the importable
# package) and its filename contains hyphens, so load it as a module by
# path, exactly as test_check_backend_tls_claims.py does.
_TOOLS = Path(__file__).resolve().parents[4] / 'tools'
_RATCHET_PATH = _TOOLS / 'source-size-ratchet.py'
_spec = importlib.util.spec_from_file_location('source_size_ratchet', _RATCHET_PATH)
source_size_ratchet = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(source_size_ratchet)


# Every file that spells the threshold out in prose or configuration.
# The authority is THRESHOLD in tools/source-size-ratchet.py, which is a
# verbatim copy of shakenfist/development's template and is re-synced
# rather than edited here -- so a template bump arrives as a diff to a
# file nobody may touch and would otherwise leave all of these quietly
# wrong. tools/source-size-baseline needs no line here: its header is
# rewritten by the tool itself.
_SPELLS_THE_THRESHOLD = (
    'AGENTS.md',
    'docs/development.md',
    'PUSH-AUDIT.md',
    '.pre-commit-config.yaml',
    '.vscode/review-scope.toml',
)

# A comma-grouped four-digit number, which in these files is only
# ever the threshold, or the threshold written without its comma. Bare
# four-digit numbers are not matched in general because ports and byte
# counts are spelled that way (docs/development.md has both). A
# following comma or full stop is punctuation, not part of the number.
_GROUPED = re.compile(r'(?<![0-9,.])([0-9]{1,3},[0-9]{3})(?![0-9]|[,.][0-9])')

# Comma-grouped numbers in those files which are deliberately not the
# threshold. Empty, and that is the point: a number added here is a
# claim that it means something else, and it should be argued for in a
# comment beside it. Prefer rewording to "a few thousand" over an
# entry.
_NOT_THE_THRESHOLD = frozenset()


class ThresholdInStepTestCase(testtools.TestCase):
    """The documented threshold matches the script's THRESHOLD.

    This is the counterpart of test_gitleaks_config.py, which holds
    .gitleaks.toml's allowlist and the role test's fixtures together,
    and of tools/lint/shellcheck-wrap.sh, which fails tox when the hook rev
    and the tox pin disagree. The same class of drift, and the same
    answer: a test rather than a habit.
    """

    def setUp(self):
        super().setUp()
        self.root = repo_root()
        if self.root is None:
            raise self.skipException(
                'no checkout above %s; the documentation and the tool do not ship in the wheel'
                % os.path.abspath(__file__))

    def test_the_threshold_is_four_figures_and_grouped(self):
        """The spellings below assume a number like 1,500.

        A template bump to a four-figure number keeps working. One to
        three figures, or five, would need the regex and the expected
        spelling reconsidered rather than silently passing, so fail
        here and say so.
        """
        self.assertRegex(
            '%d' % source_size_ratchet.THRESHOLD, r'^[0-9]{4}$',
            'THRESHOLD is no longer a four-figure number, so the comma-grouped spelling this '
            'test looks for is wrong; update _GROUPED and the expectation with it')

    def test_every_documented_threshold_matches_the_script(self):
        wanted = '{:,}'.format(source_size_ratchet.THRESHOLD)
        bare = '%d' % source_size_ratchet.THRESHOLD

        wrong = []
        missing = []
        for name in _SPELLS_THE_THRESHOLD:
            path = os.path.join(self.root, name)
            with open(path, encoding='utf-8') as f:
                text = f.read()

            found = [m for m in _GROUPED.findall(text) if m not in _NOT_THE_THRESHOLD]
            for number in found:
                if number != wanted:
                    wrong.append('%s says %s, THRESHOLD is %s' % (name, number, wanted))

            # Both spellings count as naming it, so a file may write it
            # either way; what it may not do is stop naming it, which
            # would let this test pass by checking nothing.
            if wanted not in text and bare not in text:
                missing.append(name)

        self.assertEqual(
            [], wrong,
            '\n'.join(wrong + [
                'tools/source-size-ratchet.py is re-synced from shakenfist/development and must not '
                'be edited here, so fix the documentation to match it.']))
        self.assertEqual(
            [], missing,
            'these files no longer mention the threshold at all, so nothing holds them in step: %r'
            % (missing,))

    def test_the_block_threshold_is_spelled_as_documented(self):
        """AGENTS.md and docs/development.md say "N lines" for BLOCK_THRESHOLD."""
        wanted = '%d lines' % source_size_ratchet.BLOCK_THRESHOLD
        for name in ('AGENTS.md', 'docs/development.md'):
            with open(os.path.join(self.root, name), encoding='utf-8') as f:
                text = ' '.join(f.read().split())
            self.assertIn(
                wanted, text,
                '%s no longer says "%s"; BLOCK_THRESHOLD is re-synced from shakenfist/development, '
                'so fix the documentation to match it' % (name, wanted))

    def test_the_headroom_is_spelled_as_documented(self):
        """AGENTS.md, docs/development.md, PUSH-AUDIT.md and the hook comment say "N%" for HEADROOM_PERCENT.

        Every percentage in these files is the headroom, so each one must agree, not merely one of them.
        """
        wanted = str(source_size_ratchet.HEADROOM_PERCENT)
        for name in ('AGENTS.md', 'docs/development.md', 'PUSH-AUDIT.md', '.pre-commit-config.yaml'):
            with open(os.path.join(self.root, name), encoding='utf-8') as f:
                found = re.findall(r'([0-9][0-9.]*)%', f.read())
            self.assertNotEqual([], found, '%s no longer states the headroom, so nothing holds it in step' % name)
            self.assertEqual(
                [], [n for n in found if n != wanted],
                '%s states a percentage other than "%s%%"; HEADROOM_PERCENT is re-synced from '
                'shakenfist/development, so fix the documentation to match it' % (name, wanted))


class ExcludePatternsTestCase(testtools.TestCase):
    """Every pattern in tools/source-size-exclude and tools/comment-block-exclude earns its place.

    The script reports a pattern that matches no tracked source file as
    a note and still exits 0, so a tree that moved on leaves a stale
    exclusion behind -- which is a hole that hides holes, exactly as an
    over-broad gitleaks allow rule is.
    """

    def test_no_exclude_pattern_is_unused(self):
        root = repo_root()
        if root is None:
            raise self.skipException(
                'no checkout above %s; tools/ does not ship in the wheel' % os.path.abspath(__file__))

        # measure() reads the exclude file and runs git ls-files at the
        # cwd, as the tool's own main() does after chdir'ing to the top
        # level. Restore the cwd the way
        # test_check_backend_tls_claims.py does.
        original = os.getcwd()
        try:
            os.chdir(root)
            measured = source_size_ratchet.measure()
        finally:
            os.chdir(original)

        self.assertEqual(
            [], measured.unused,
            'these patterns in tools/source-size-exclude match no tracked source file; the tree has '
            'moved on and the exclusion should go, or be respelled: %r' % (measured.unused,))

        self.assertEqual(
            [], measured.comment_unused,
            'these patterns in tools/comment-block-exclude match no tracked source file; the tree has '
            'moved on and the exclusion should go, or be respelled: %r' % (measured.comment_unused,))

        # measure() returning nothing would make the assertions above
        # vacuous, and would mean the ratchet is measuring an empty
        # tree in CI too.
        self.assertGreater(len(measured.counts), 100)
        self.assertGreater(len(measured.blocks), 50)
