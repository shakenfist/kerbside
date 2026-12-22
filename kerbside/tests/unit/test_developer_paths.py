import os
import re
import subprocess

import testtools
import yaml

# .pre-commit-config.yaml is repository data, not package data, so no
# wheel carries it.
from kerbside.tests.unit.test_docs_links import _repo_root


_HOOK_ID = 'developer-paths'
_CONFIG = '.pre-commit-config.yaml'


def _hook(root):
    """The developer-paths hook's own entry and exclude patterns.

    Read from the hook rather than restated here: a copy of the pattern
    in this file could be widened to make a red test green while the
    hook, which is what a developer actually runs, went on refusing the
    path. One pattern, two consumers.
    """
    with open(os.path.join(root, _CONFIG)) as f:
        config = yaml.safe_load(f)

    for repo in config['repos']:
        for hook in repo.get('hooks', []):
            if hook.get('id') == _HOOK_ID:
                return hook
    return None


def _tracked_files(root):
    out = subprocess.check_output(
        ['git', 'ls-files', '-z'], cwd=root).decode('utf-8')
    return [p for p in out.split('\0') if p]


class DeveloperPathTestCase(testtools.TestCase):
    """No committed file names a path from one developer's workstation.

    Issue #853: a tool whose documented default was an absolute path
    under one profile directory, so its default worked for its author
    and failed for every other checkout. The pre-commit hook is the
    fast local signal, but a hook is skipped by --no-verify and this
    repository's CI runs its hooks one at a time rather than as a
    suite. This test is what gates the merge, because tox -e py3 does.
    """

    def setUp(self):
        super().setUp()
        self.root = _repo_root()
        if self.root is None:
            raise self.skipException(
                'no checkout above %s; the pre-commit configuration does '
                'not ship in the wheel' % os.path.abspath(__file__))

    def test_the_hook_is_configured(self):
        self.assertIsNotNone(
            _hook(self.root),
            'the %s hook has gone from %s; this test reads its pattern '
            'from there' % (_HOOK_ID, _CONFIG))

    def test_the_exemptions_stay_narrow(self):
        """Only plans and the hook's own file are exempt.

        The test below reads the exclude pattern from the hook, which
        means one edit widening it -- `exclude: .` is enough -- would
        disarm the hook and this test together, with a green suite. So
        the exemptions are asserted by behaviour here: an ordinary file
        is not exempt, whatever the pattern says.
        """
        exclude = re.compile(_hook(self.root)['exclude'])

        for relative in ('docs/plans/PLAN-proxmox-source.md',
                         _CONFIG):
            self.assertIsNotNone(
                exclude.search(relative),
                '%s should be exempt; the plans are a dated record and '
                'this file holds the pattern itself' % relative)

        for relative in ('tools/direct-qemu/rebuild-sextant-qcow2.sh',
                         'kerbside/api.py',
                         'demo/docker-compose.yml',
                         'loadtests/latency/Dockerfile',
                         'docs/testing.md',
                         'README.md',
                         '.github/workflows/functional-tests.yml'):
            self.assertIsNone(
                exclude.search(relative),
                'the exclude pattern now exempts %s, so neither this '
                'test nor the hook reads it any more' % relative)

    def test_no_tracked_file_holds_a_workstation_path(self):
        hook = _hook(self.root)
        self.assertIsNotNone(hook)

        pattern = re.compile(hook['entry'])
        exclude = re.compile(hook['exclude'])

        found = []
        for relative in _tracked_files(self.root):
            if exclude.search(relative):
                continue
            try:
                with open(os.path.join(self.root, relative),
                          encoding='utf-8') as f:
                    lines = f.readlines()
            except (UnicodeDecodeError, FileNotFoundError):
                # Binary, or a submodule or broken symlink: the hook's
                # `types: [text]` passes over the same files.
                continue

            for number, line in enumerate(lines, start=1):
                if pattern.search(line):
                    found.append('%s:%d: %s' % (relative, number,
                                                line.strip()))

        self.assertEqual(
            [], found,
            'these files name a path that exists on one machine, so '
            'whatever reads them fails everywhere else:\n%s'
            % '\n'.join(found))
