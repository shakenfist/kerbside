import os
import re
import subprocess

import testtools

from kerbside.tests.unit.checkout import repo_root


_UNIT = 'kerbside/tests/unit'
_CROSS_IMPORT = re.compile(
    r'^\s*(from\s+kerbside\.tests\.unit\.tools\b|import\s+kerbside\.tests\.unit\.tools\b'
    r'|from\s+kerbside\.tests\.unit\s+import\s+.*\btools\b)', re.MULTILINE)


class TestLayoutTestCase(testtools.TestCase):
    """The unit/kerbside and unit/tools split is enforced, not just documented.

    stestr discovers any test_*.py under unit/, so without this a test
    dropped in the wrong place stays green.
    """

    def setUp(self):
        super().setUp()
        self.root = repo_root()
        if self.root is None:
            raise self.skipException('no checkout above %s' % __file__)
        try:
            out = subprocess.check_output(
                ['git', 'ls-files', '-z', _UNIT], cwd=self.root, text=True)
        except (OSError, subprocess.CalledProcessError) as e:
            raise self.skipException('cannot list tracked files: %s' % e)
        self.files = [p for p in out.split('\0') if p]

    def test_no_test_modules_directly_under_unit(self):
        stray = [p for p in self.files
                 if os.path.dirname(p) == _UNIT
                 and os.path.basename(p).startswith('test_')]
        self.assertEqual([], stray)

    def test_both_halves_are_packages(self):
        for half in ('kerbside', 'tools'):
            self.assertIn('%s/%s/__init__.py' % (_UNIT, half), self.files)

    def test_product_tests_do_not_import_tools_tests(self):
        offenders = []
        for p in self.files:
            if not p.startswith(_UNIT + '/kerbside/') or not p.endswith('.py'):
                continue
            with open(os.path.join(self.root, p)) as f:
                if _CROSS_IMPORT.search(f.read()):
                    offenders.append(p)
        self.assertEqual([], offenders)
