import subprocess

import testtools

from kerbside.tests.unit.tools.gh_stub import answer_lookup


class GhStubTestCase(testtools.TestCase):
    """The stub the nightly tests hand to gh answers what it was given.

    It is test-only shell, but a stub which answered something other than
    what it was given would make a nightly test pass or fail for a reason
    that has nothing to do with the script under test.
    """

    def _lookup(self, existing, title):
        # The search as github-issues.sh spells it: the title in quotes
        # inside the argument, which is what the stub strips back off.
        return subprocess.run(
            ['bash', '-c', 'f() { %s\n}; f list --state open "in:title \\"%s\\""'
             % (answer_lookup(existing), title)],
            capture_output=True, text=True, timeout=30).stdout

    def test_the_title_asked_for_comes_back_with_the_number(self):
        self.assertEqual('7\tLane failing\n', self._lookup('7', 'Lane failing'))

    def test_a_value_holding_a_percent_is_data_and_not_a_format(self):
        """The number is printf's argument, not part of its format."""
        self.assertEqual('7%\tLane failing\n', self._lookup('7%', 'Lane failing'))

    def test_no_existing_issue_answers_nothing(self):
        self.assertEqual('', self._lookup('', 'Lane failing'))
