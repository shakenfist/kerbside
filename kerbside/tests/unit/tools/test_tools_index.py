import os
import re
import subprocess

import testtools

from kerbside.tests.unit.checkout import repo_root


_ROOT = repo_root()
_INDEX = os.path.join('tools', 'README.md')

# Directories the index describes as a whole, by their entry point, rather
# than file by file.
_DESCRIBED_WHOLE = ('ansible/role-test', 'quic-bench', 'shaped-link')
_TOP_LEVEL = 'Top level'


def _indexed(text):
    """The names each section's tables list, as {directory: {name}}.

    Only a table's first column names scripts, and only in a section headed
    with a directory's name or for the top level.
    """
    sections = {}
    names = None
    for line in text.splitlines():
        heading = re.match(r'## (.*)$', line)
        if heading:
            title = heading.group(1)
            names = sections.setdefault('' if title == _TOP_LEVEL else title.rstrip('/'), set())
        elif names is not None and line.startswith('| `'):
            names.update(re.findall(r'`([^`]+)`', line.split('|')[1]))
    return sections


class ToolsIndexTestCase(testtools.TestCase):
    """tools/README.md names every script, and nothing else."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a checkout')
        with open(os.path.join(_ROOT, _INDEX)) as f:
            self.sections = _indexed(f.read())
        try:
            out = subprocess.check_output(
                ['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard', 'tools'], cwd=_ROOT, text=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise self.skipException('cannot list files: %s' % e)
        # --cached still lists a file deleted but not yet staged.
        self.files = [os.path.relpath(f, 'tools') for f in out.split('\0')
                      if f and os.path.exists(os.path.join(_ROOT, f))]

    def test_every_script_has_a_row(self):
        for path in self.files:
            directory, name = os.path.split(path)
            if name == 'README.md':
                continue
            if any(path.startswith(whole + '/') for whole in _DESCRIBED_WHOLE):
                continue
            self.assertIn(directory, self.sections,
                          'tools/%s is in a directory %s has no section for' % (path, _INDEX))
            self.assertIn(name, self.sections[directory],
                          'tools/%s has no row in %s: say what it is for and what runs it' % (path, _INDEX))

    def test_every_row_has_a_script(self):
        for directory, names in self.sections.items():
            for name in names:
                path = os.path.join(_ROOT, 'tools', directory, name)
                self.assertTrue(os.path.exists(path),
                                '%s lists %s under %r, which does not exist' % (_INDEX, name, directory or _TOP_LEVEL))

    def test_every_directory_described_whole_has_an_entry(self):
        for whole in _DESCRIBED_WHOLE:
            parent, name = os.path.split(whole)
            self.assertTrue(whole in self.sections or name + '/' in self.sections.get(parent, set()),
                            '%s does not mention tools/%s' % (_INDEX, whole))
