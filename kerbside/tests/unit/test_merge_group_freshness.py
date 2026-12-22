import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import testtools
import yaml


_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _ROOT / 'tools' / 'check-merge-group-superseded.sh'
_WORKFLOW = _ROOT / '.github' / 'workflows' / 'functional-tests.yml'

_BASE = 'a' * 40
_MOVED = 'b' * 40

# The jobs whose concurrency group is shared across first-attempt queue
# runs, read from the workflow rather than listed, so a fifth job
# joining the group is covered the day it is added. Being in the group
# is what makes a run able to cancel another run's job, which is the
# whole of #636.
_GATE = "needs.queue_freshness.outputs.superseded != 'true'"


def _shared_group_jobs(document):
    shared = {}
    for name, job in document['jobs'].items():
        group = str(job.get('concurrency', {}).get('group', ''))
        if 'merge_group.base_ref' in group:
            shared[name] = job
    return shared


class SupersededCheckTestCase(testtools.TestCase):
    """Whether the queue has moved past the base this run was built on.

    The four jobs sharing a concurrency group across first-attempt
    queue runs exist so that a superseded run is cancelled. GitHub
    cancels by arrival order rather than by run age, so a stale run
    whose upstream jobs were slower to get a runner arrives last and
    cancels the run that can actually merge: #634 was ejected from the
    queue that way with no test having failed (#636).
    """

    def setUp(self):
        super().setUp()
        if not _SCRIPT.exists():
            self.skipTest('no %s; not a checkout' % _SCRIPT.name)
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, ignore_errors=True)
        self.output = os.path.join(self.bin, 'github-output')
        self.calls = os.path.join(self.bin, 'calls')

    def _install_gh(self, sha=_BASE, exit_code=0):
        with open(os.path.join(self.bin, 'gh'), 'w') as f:
            f.write(
                '#!/bin/sh\n'
                'for arg in "$@"; do printf \'%%s\\n\' "${arg}"; done >> %s\n'
                'printf \'%s\\n\'\n'
                'exit %d\n' % (self.calls, sha, exit_code))
        os.chmod(os.path.join(self.bin, 'gh'), 0o755)

    def _run(self, **environment):
        env = dict(os.environ)
        env['PATH'] = '%s:%s' % (self.bin, env['PATH'])
        env['GITHUB_OUTPUT'] = self.output
        for name in ('GITHUB_EVENT_NAME', 'GITHUB_RUN_ATTEMPT',
                     'GITHUB_REPOSITORY', 'MERGE_GROUP_BASE_SHA'):
            env.pop(name, None)
        env.update(environment)
        result = subprocess.run(
            [str(_SCRIPT)], env=env, capture_output=True, text=True,
            timeout=60)
        written = ''
        if os.path.exists(self.output):
            with open(self.output) as f:
                written = f.read()
        queried = ''
        if os.path.exists(self.calls):
            with open(self.calls) as f:
                queried = f.read()
        return result, written, queried

    def _queue_run(self, **overrides):
        environment = {
            'GITHUB_EVENT_NAME': 'merge_group',
            'GITHUB_RUN_ATTEMPT': '1',
            'GITHUB_REPOSITORY': 'shakenfist/kerbside',
            'MERGE_GROUP_BASE_SHA': _BASE,
        }
        environment.update(overrides)
        return self._run(**environment)

    def test_a_run_whose_base_has_moved_is_superseded(self):
        """GitHub rebuilds the entry on the new base and abandons this
        run, so its jobs must not enter the shared group.
        """
        self._install_gh(sha=_MOVED)
        result, written, _ = self._queue_run()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('superseded=true\n', written)

    def test_the_live_run_is_not_superseded(self):
        """The negative control, and the one that has to be right: this
        is the run that can merge, and skipping its gates would report
        it mergeable having checked nothing.
        """
        self._install_gh(sha=_BASE)
        result, written, _ = self._queue_run()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('superseded=false\n', written)

    def test_a_pull_request_run_asks_nothing_and_is_not_superseded(self):
        """Only first attempts on the queue share a group."""
        self._install_gh(sha=_MOVED)
        result, written, queried = self._queue_run(
            GITHUB_EVENT_NAME='pull_request')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('superseded=false\n', written)
        self.assertEqual('', queried)

    def test_a_re_run_is_not_superseded(self):
        """A re-run keys on github.ref and displaces nobody, and keeps
        the original event payload, so its base sha is stale by design.
        Skipping its jobs would pass a re-run that checked nothing.
        """
        self._install_gh(sha=_MOVED)
        result, written, queried = self._queue_run(GITHUB_RUN_ATTEMPT='2')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('superseded=false\n', written)
        self.assertEqual('', queried)

    def test_an_api_failure_is_not_superseded(self):
        """The direction a broken check must fail in.

        False is what this repository did before the check existed: the
        run joins the group and takes its chances on arrival order.
        True would skip the gates of a run that can still merge, and
        every gate counts a skipped need as satisfied.
        """
        self._install_gh(sha='', exit_code=1)
        result, written, _ = self._queue_run()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('superseded=false\n', written)
        self.assertIn("could not read develop's tip", result.stderr)

    def test_an_unrecognisable_sha_is_not_superseded(self):
        """A gh that answered with prose, a schema change, an error
        object: anything that is not a sha is no verdict at all.
        """
        self._install_gh(sha='Not Found')
        result, written, _ = self._queue_run()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('superseded=false\n', written)

    def test_a_missing_base_sha_is_not_superseded(self):
        self._install_gh(sha=_MOVED)
        result, written, _ = self._queue_run(MERGE_GROUP_BASE_SHA='')
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual('superseded=false\n', written)

    def test_it_asks_for_the_branch_the_group_is_keyed_on(self):
        """develop, read through the API rather than from a checkout:
        the checkout is this run's own, whose origin/develop is as old
        as the base being tested.
        """
        self._install_gh(sha=_BASE)
        result, _, queried = self._queue_run()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn('repos/shakenfist/kerbside/git/ref/heads/develop',
                      queried)


class SupersededWiringTestCase(testtools.TestCase):
    """The verdict reaching the jobs it was written for.

    Each of these can fail silently: a job that keeps the shared group
    without the gate goes on racing, and a gate job that does not need
    the freshness job treats its failure as a skip, which every gate
    counts as satisfied.
    """

    def setUp(self):
        super().setUp()
        if not _WORKFLOW.exists():
            self.skipTest('no functional-tests.yml; not a checkout')
        self.document = yaml.safe_load(_WORKFLOW.read_text())

    def test_every_job_in_the_shared_group_carries_the_gate(self):
        shared = _shared_group_jobs(self.document)
        self.assertEqual(
            {'credential_scan', 'docs_checks', 'source_size_ratchet',
             'sanity_checks'}, set(shared),
            'a job joined or left the shared merge-group concurrency '
            'group; it needs the queue_freshness gate too')
        for name, job in shared.items():
            self.assertIn(_GATE, ' '.join(str(job.get('if', '')).split()),
                          '%s shares the group without the gate' % name)
            needs = job['needs']
            needs = [needs] if isinstance(needs, str) else needs
            self.assertIn('queue_freshness', needs,
                          '%s gates on an output it does not need' % name)

    def test_the_gates_fail_rather_than_skip_on_a_broken_check(self):
        """A failed need skips its dependents, and a skipped need counts
        as satisfied, so a freshness job that errored would otherwise
        take every verdict out of the run and still report mergeable.
        """
        for gate in ('can_enqueue', 'can_merge'):
            self.assertIn('queue_freshness', self.document['jobs'][gate]['needs'],
                          '%s does not notice a broken freshness check' % gate)

    def test_the_freshness_job_runs_on_every_event(self):
        """A job skipped by its own `if:` skips its dependents with it,
        which would take the four gated jobs out of every pull request.
        """
        job = self.document['jobs']['queue_freshness']
        self.assertNotIn('if', job)
        self.assertIn('check-merge-group-superseded.sh',
                      job['steps'][-1]['run'])
