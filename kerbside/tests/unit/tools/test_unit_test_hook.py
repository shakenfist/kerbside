import os
import re
import subprocess

import testtools
import yaml

# .pre-commit-config.yaml is repository data, not package data, so no
# wheel carries it.
from kerbside.tests.unit.checkout import repo_root


_HOOK_ID = 'py3'
_CONFIG = '.pre-commit-config.yaml'

# identify's tag for each suffix that decides the test below, which is
# what pre-commit matches types_or against. A suffix missing from here
# reads as no tag at all, so it can only make the test stricter -- it
# can never report a dead path as live.
_TAGS = {
    '.py': 'python',
    '.yaml': 'yaml',
    '.yml': 'yaml',
    '.json': 'json',
    '.sh': 'shell',
    '.md': 'markdown',
}


def _hook(root):
    """The unit test hook, read from the configuration a developer runs."""
    with open(os.path.join(root, _CONFIG)) as f:
        config = yaml.safe_load(f)

    for repo in config['repos']:
        for hook in repo.get('hooks', []):
            if hook.get('id') == _HOOK_ID:
                return hook
    return None


class UnitTestHookTestCase(testtools.TestCase):
    """Every path the unit test hook names can actually trigger it.

    pre-commit runs a hook for a file only if it satisfies both `files`
    and `types_or`, so a path added to one without the other is dead:
    tools/README.md and tools/lib/ were listed while types_or admitted
    python, yaml and json alone, and editing either ran nothing. The
    comment above `files` says which test each path belongs to, and a
    dead path makes that comment a false promise.
    """

    def setUp(self):
        super().setUp()
        self.root = repo_root()
        if self.root is None:
            raise self.skipException(
                'no checkout above %s; the pre-commit configuration does '
                'not ship in the wheel' % os.path.abspath(__file__))
        self.hook = _hook(self.root)
        self.assertIsNotNone(
            self.hook,
            'the %s hook has gone from %s; this test reads its patterns '
            'from there' % (_HOOK_ID, _CONFIG))

    def _tracked_files(self):
        try:
            out = subprocess.check_output(
                ['git', 'ls-files', '-z'], cwd=self.root, text=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise self.skipException('cannot list tracked files: %s' % e)
        return [p for p in out.split('\0') if p]

    def _alternatives(self):
        """Each branch of the files pattern, as its own anchored pattern."""
        pattern = self.hook['files'].strip()
        self.assertTrue(pattern.startswith('^('), pattern)
        self.assertTrue(pattern.endswith(')'), pattern)
        return [re.compile('^%s' % branch)
                for branch in pattern[2:-1].split('|')]

    def test_every_path_it_names_matches_a_type_it_runs_for(self):
        tracked = self._tracked_files()
        types_or = set(self.hook['types_or'])
        dead = []

        for branch in self._alternatives():
            matched = [p for p in tracked if branch.search(p)]
            self.assertNotEqual(
                [], matched,
                '%s matches no tracked file' % branch.pattern)
            if not any(_TAGS.get(os.path.splitext(p)[1]) in types_or
                       for p in matched):
                dead.append('%s (%s)' % (branch.pattern, ', '.join(
                    sorted({os.path.splitext(p)[1] or p for p in matched}))))

        self.assertEqual(
            [], dead,
            'types_or is %s, so editing a file under these paths runs no '
            'test at all, whatever the comment above files says:\n%s'
            % (sorted(types_or), '\n'.join(dead)))
