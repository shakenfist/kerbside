from pathlib import Path

import testtools
import yaml


_ROOT = Path(__file__).resolve().parents[3]
_WORKFLOWS = _ROOT / '.github' / 'workflows'

# The issue-filing script is the thing that makes a nightly failure reach
# a human. Any workflow that calls it is a lane whose guard has to be
# right, so the set is discovered from the call rather than listed here:
# a new nightly lane that files issues is covered the day it is added.
_FILER = 'file-nightly-failure-issue.sh'

_GUARD_JOB = 'nightly_failure_issue'

# A cron run, or an unattended dispatch of develop by the Shaken Fist
# conductor's periodic tier. The ref test is load-bearing: without it a
# hand dispatch of a topic branch would file an issue against develop's
# history.
_EXPECTED_GUARD = (
    "failure() && (github.event_name == 'schedule' "
    "|| (github.event_name == 'workflow_dispatch' "
    "&& github.ref == 'refs/heads/develop'))")


def _normalise(expression):
    """Collapse the YAML block scalar's wrapping to one line."""
    return ' '.join(expression.split())


def _filing_workflows():
    found = {}
    for path in sorted(_WORKFLOWS.glob('*.yml')):
        text = path.read_text()
        if _FILER in text:
            found[path.name] = yaml.safe_load(text)
    return found


class NightlyFailureGuardCase(testtools.TestCase):
    """Hold the four nightly lanes' failure-issue guards in step.

    Every one of these failures presents at run time as an absence: the
    lane runs, breaks, and files nothing, with no red anywhere to
    notice. Reviewing four copies of three lines is how the drift was
    meant to be caught, which is why it is worth pinning here instead.
    """

    def setUp(self):
        super().setUp()
        self.workflows = _filing_workflows()
        # If this is ever empty the other assertions pass vacuously.
        self.assertNotEqual({}, self.workflows)

    def test_every_lane_that_files_an_issue_has_the_guard_job(self):
        for name, document in self.workflows.items():
            self.assertIn(_GUARD_JOB, document['jobs'], name)

    def test_the_guards_are_identical(self):
        guards = {
            name: _normalise(document['jobs'][_GUARD_JOB]['if'])
            for name, document in self.workflows.items()}
        self.assertEqual(
            1, len(set(guards.values())),
            'the nightly failure guards have drifted: %s' % guards)

    def test_the_guard_admits_the_cron_and_a_develop_dispatch(self):
        """Identical is not enough; identically wrong is still wrong."""
        for name, document in self.workflows.items():
            self.assertEqual(
                _EXPECTED_GUARD,
                _normalise(document['jobs'][_GUARD_JOB]['if']), name)

    def test_the_guard_job_reports_only_what_actually_failed(self):
        """A skipped job is not a failed one.

        A dispatch can select one cloud target, which leaves the other
        matrix skipped. A step that reported anything other than success
        would then file an issue naming a lane that was never
        provisioned, so every step guarded on a matrix tests for
        failure.
        """
        document = self.workflows['functional-tests.yml']
        steps = document['jobs'][_GUARD_JOB]['steps']
        matrix_guards = [
            _normalise(step['if']) for step in steps
            if 'if' in step and '_matrix.result' in step['if']]
        self.assertEqual(2, len(matrix_guards))
        for guard in matrix_guards:
            self.assertIn("_matrix.result == 'failure'", guard)
            self.assertNotIn("_matrix.result != 'success'", guard)
