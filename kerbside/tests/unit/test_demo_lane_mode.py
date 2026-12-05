import os
import shutil
import subprocess
import tempfile

import testtools
import yaml

# The workflow and the lane scripts are repository data, not package
# data, so no wheel carries them.
from kerbside.tests.unit.test_docs_links import _repo_root


_ROOT = _repo_root()

# yaml.safe_load resolves the YAML 1.1 plain scalar `on` to True, so a
# workflow's triggers live under the boolean key and not under 'on'.
_ON = True


def _normalise(expression):
    return ' '.join(expression.split())


class DemoLaneModeTestCase(testtools.TestCase):
    """The demo lane runs the released package on a schedule.

    The demo's default installs released kerbside from PyPI, pairing a
    release with this checkout's entrypoint, config and sources glue.
    Nothing exercised that pairing: every run of the lane overrode
    KERBSIDE_SOURCE to /src, so glue depending on an unreleased CLI
    surface broke the documented demo silently -- `kerbside db upgrade`
    against a release with no `db` command, which is the failure that
    forced the default to /src until a release caught up. Issue #749.

    What makes this testable rather than merely configured is that the
    mode lives in exactly two places: the workflow decides it, and
    lane-up.sh obeys it.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        path = os.path.join(
            _ROOT, '.github', 'workflows', 'demo-compose.yml')
        if not os.path.exists(path):
            self.skipTest('no demo-compose.yml; not a checkout')
        with open(path) as f:
            self.workflow = yaml.safe_load(f)
        self.job = self.workflow['jobs']['demo']

    def test_the_lane_carries_a_cron(self):
        """Without it the released pairing runs on nothing.

        This lane is not in the Shaken Fist conductor's periodic tier,
        which dispatches the four heavy lanes, so the cron in this
        repository is the whole nightly.
        """
        self.assertIn('schedule', self.workflow[_ON])
        self.assertNotEqual([], self.workflow[_ON]['schedule'])

    def test_a_cron_run_installs_the_released_package(self):
        """The mode expression, evaluated for each event that can send one.

        `/src` for the two events that gate a change, the demo's own
        default for the two that do not. A schedule sends no inputs, so
        `inputs.source` is empty there -- which is why the gating events
        are named explicitly instead of being left to the input.
        """
        expression = _normalise(self.job['env']['KERBSIDE_SOURCE'])
        for event in ('pull_request', 'push'):
            self.assertIn("github.event_name == '%s'" % event, expression)
        self.assertIn("inputs.source == 'checkout'", expression)
        self.assertIn("&& '/src' || 'kerbside'", expression)

    def test_a_dispatch_defaults_to_the_released_package(self):
        """So an unattended dispatch of develop is the same run as the cron.

        The nightly_failure_issue guard treats a develop dispatch as an
        unattended nightly. If the input defaulted to `checkout`, that
        half of the guard would be filing issues about a different run
        from the one the cron makes.
        """
        spec = self.workflow[_ON]['workflow_dispatch']['inputs']['source']
        self.assertEqual('released', spec['default'])
        self.assertIn(spec['default'], spec['options'])

    def test_the_proxy_pairing_step_is_checkout_only(self):
        """A released kerbside pins its own proxy.

        pair-proxy.sh builds a wheel from the checkout, which the
        released daemon's contract check refuses -- demo/Dockerfile
        says so at its KERBSIDE_PROXY argument. An ungated step would
        hand the released build a binary it cannot launch, and the lane
        would report a packaging failure that was really this.
        """
        pairing = [step for step in self.job['steps']
                   if 'pair-proxy.sh' in step.get('run', '')]
        self.assertEqual(1, len(pairing))
        self.assertEqual(
            "env.KERBSIDE_SOURCE == '/src'", _normalise(pairing[0]['if']))


class DemoLaneUpModeTestCase(testtools.TestCase):
    """lane-up.sh obeys the mode instead of pinning it.

    The script used to write `KERBSIDE_SOURCE=/src` onto the build and
    up commands, so no caller could ask for anything else. These drive
    the real script with a docker that answers every subcommand
    successfully except `build`, which is enough to reach -- or not
    reach -- the decisions under test in milliseconds and without ever
    starting a container.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.script = os.path.join(_ROOT, 'tools', 'demo', 'lane-up.sh')
        if not os.path.exists(self.script):
            self.skipTest('no tools/demo/lane-up.sh; not a checkout')
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, ignore_errors=True)
        self.marker = os.path.join(self.bin, 'docker-was-called')
        # Succeeds for `down` and `config` so the script reaches its
        # build step, and fails there so it stops before `up`. The
        # marker records that docker was reached at all, which is what
        # separates "refused the pairing" from "tried to build".
        with open(os.path.join(self.bin, 'docker'), 'w') as f:
            f.write('#!/bin/sh\n'
                    'touch %s\n'
                    'case "$2" in build) exit 1 ;; esac\n'
                    'exit 0\n' % self.marker)
        os.chmod(os.path.join(self.bin, 'docker'), 0o755)

    def _run(self, **env):
        environment = dict(os.environ)
        environment['PATH'] = '%s:%s' % (self.bin, environment['PATH'])
        environment.update(env)
        return subprocess.run(
            [self.script], env=environment, capture_output=True, text=True,
            timeout=60)

    def test_the_script_no_longer_pins_the_source(self):
        with open(self.script) as f:
            text = f.read()
        self.assertNotIn('KERBSIDE_SOURCE=/src docker compose', text)
        self.assertNotIn('KERBSIDE_SOURCE=/src timeout', text)

    def test_a_released_source_refuses_a_checkout_proxy_wheel(self):
        """And refuses it before anything is built.

        That pairing comes up exactly one way -- pair-proxy.sh having
        run for a released build -- and the symptom without this check
        is an unhealthy stack whose logs blame the contract check. The
        marker assertion is the point: docker is never reached, so the
        refusal costs no build.
        """
        result = self._run(
            KERBSIDE_SOURCE='kerbside',
            KERBSIDE_PROXY='/src/demo/.proxy-wheel/kerbside_proxy-0.0.0.whl')
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn('is a wheel built', result.stderr)
        self.assertFalse(os.path.exists(self.marker), result.stderr)

    def test_a_checkout_source_accepts_the_same_wheel(self):
        """The negative control, which is what makes the test above mean
        anything: the refusal must be about the pairing and not about
        KERBSIDE_PROXY naming a path.
        """
        result = self._run(
            KERBSIDE_SOURCE='/src',
            KERBSIDE_PROXY='/src/demo/.proxy-wheel/kerbside_proxy-0.0.0.whl')
        self.assertNotIn('is a wheel built', result.stderr)
        self.assertTrue(os.path.exists(self.marker), result.stderr)

    def test_an_unset_source_builds_from_the_checkout(self):
        """A pull request's run must not quietly become a release test.

        With nothing set the script reports /src, which is the whole
        reason the old hardcoded value could be removed safely.
        """
        result = self._run(KERBSIDE_SOURCE='')
        self.assertIn('source: /src', result.stdout + result.stderr)
