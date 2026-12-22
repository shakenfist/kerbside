import contextlib
import importlib.util
import io
import os
import subprocess

import testtools
from unittest import mock

# tools/ is outside the importable package and the filename carries a
# hyphen, so load it by path, as test_proxmox_e2e_tools.py does.
from kerbside.tests.unit.test_docs_links import _repo_root


_ROOT = _repo_root()


def _load(*parts):
    path = os.path.join(_ROOT, *parts)
    if not os.path.exists(path):
        raise testtools.TestCase.skipException('not a repository checkout')
    name = os.path.basename(path).replace('-', '_').removesuffix('.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _status(surfaces, agent):
    """One status result, as the shared client returns it.

    RyllClient.call unwraps `result` and raises on `ok: false`, so a
    scripted failure is the exception it would raise, not a frame.
    """
    return {'surfaces': surfaces, 'agent_connected': agent}


class RequireAgentTestCase(testtools.TestCase):
    """The oVirt lane asserts the SPICE agent channel came up.

    No lane did. smoke-client.py logged `agent_connected` and
    deliberately did not assert it, because the Sextant fixture the
    direct-qemu, sf-e2e and Proxmox lanes boot has no guest-side
    vdagent. The oVirt lane's guest does have one and its first green
    run logged agent_connected=True, but its driver never checked, so a
    regression in the SPICE firewall's allowlist for agent messages
    passed every lane in the fleet. Issue #757.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.smoke = _load('tools', 'direct-qemu', 'smoke-client.py')

    def _check(self, responses, require_agent, agent_budget=90.0,
               clock=None):
        """Drive _check_status over a scripted sequence of status replies.

        The last reply repeats for as long as the poll loop asks, so a
        test says "it never connects" by ending on a reply where it has
        not. Time is advanced by the loop's own sleep, so a budget is
        exhausted in no real time at all.
        """
        clock = clock if clock is not None else [0.0]
        replies = list(responses)

        class _ScriptedClient:
            """Stands in for RyllClient: one scripted reply per call."""

            def call(self, method, params=None, timeout=None):
                reply = replies.pop(0) if len(replies) > 1 else replies[0]
                if isinstance(reply, Exception):
                    raise reply
                return reply

        with mock.patch.object(self.smoke.time, 'monotonic',
                               lambda: clock[0]), \
                mock.patch.object(self.smoke.time, 'sleep',
                                  lambda seconds: clock.__setitem__(
                                      0, clock[0] + seconds)):
            return self.smoke._check_status(
                _ScriptedClient(), require_agent=require_agent,
                agent_budget=agent_budget)

    def _verdict(self, responses, **kwargs):
        """(exit code or None, stderr, the clock when it stopped).

        Not named _outcome: unittest.TestCase already owns that
        attribute and sets it to None, so a method of that name is
        shadowed into a TypeError at the call site.

        testtools.TestCase.assertRaises takes a callable rather than
        working as a context manager, so the exception is caught here
        where the code can be read off it: exit 1 is a failed
        assertion and exit 2 a broken harness, and the lane's
        diagnosis depends on which. The message and the clock matter
        for the same reason -- a check that fails at the right time
        with the wrong name sends whoever reads the lane's log after
        the wrong thing.
        """
        clock = [0.0]
        captured = io.StringIO()
        code = None
        try:
            with contextlib.redirect_stderr(captured):
                self._check(responses, clock=clock, **kwargs)
        except SystemExit as exit_:
            code = exit_.code
        return code, captured.getvalue(), clock[0]

    def _exit_code(self, responses, **kwargs):
        return self._verdict(responses, **kwargs)[0]

    def test_the_agent_is_required_when_asked(self):
        code, stderr, elapsed = self._verdict(
            [_status([0], False)], require_agent=True)
        self.assertEqual(1, code)
        self.assertIn('agent_connected is still false', stderr)
        self.assertNotIn('surfaces still empty', stderr)
        self.assertGreaterEqual(elapsed, self.smoke.AGENT_BUDGET)

    def test_the_agent_is_not_required_by_default(self):
        """The negative control, and the reason the flag is opt-in.

        Requiring it unconditionally would fail the direct-qemu, sf-e2e
        and Proxmox lanes on every run, because their guest has no
        vdagent at all.
        """
        self.assertIsNone(
            self._check([_status([0], False)], require_agent=False))

    def test_an_agent_that_connects_late_is_accepted(self):
        """vdagent is started by the desktop session, so it arrives
        after the display does. A surface is up well before the session
        is.
        """
        self.assertIsNone(self._check(
            [_status([0], False), _status([0], False), _status([0], True)],
            require_agent=True))

    def test_surfaces_are_still_required_with_the_agent(self):
        """Asking for the agent must not weaken the older assertion."""
        self.assertEqual(
            1, self._exit_code([_status([], True)], require_agent=True))

    def test_empty_surfaces_are_reported_as_surfaces(self):
        """And not as an agent timeout, which would name the wrong thing.

        The surfaces deadline is not extended by the agent's, so a
        guest whose display never comes up fails at 30 seconds with the
        message it always had. Both halves are asserted: the exit code
        alone is 1 either way, which let a mutant pointing the surfaces
        check at the agent deadline survive -- it still failed, three
        times later and blaming the agent.
        """
        code, stderr, elapsed = self._verdict(
            [_status([], False)], require_agent=True)
        self.assertEqual(1, code)
        self.assertIn('surfaces still empty', stderr)
        self.assertNotIn('agent_connected is still false', stderr)
        self.assertLessEqual(elapsed, self.smoke.SURFACE_BUDGET + 2)

    def test_the_agent_gets_its_own_longer_budget(self):
        """Or it would share the surface budget and flake.

        An agent that connects at 45 seconds is a normal desktop
        session, and would fail against the 30-second surface deadline.
        """
        self.assertGreater(self.smoke.AGENT_BUDGET,
                           self.smoke.SURFACE_BUDGET)
        replies = [_status([0], False)] * 40 + [_status([0], True)]
        self.assertIsNone(self._check(replies, require_agent=True))

    def test_the_agent_budget_starts_when_the_display_comes_up(self):
        """And not when polling does, or a slow display shortens it.

        The budget bounds "how long after the display", because that is
        when vdagent starts. Measured from entry instead, a guest whose
        surfaces appeared at 25 seconds would get 65 of the 90 for the
        agent, and the lane's failure mode would be a flake blamed on
        the firewall allowlist. Here the agent arrives 80 seconds after
        a display that took 25: inside its own budget, outside a shared
        wall clock.
        """
        replies = ([_status([], False)] * 25
                   + [_status([0], False)] * 80
                   + [_status([0], True)])
        self.assertIsNone(self._check(replies, require_agent=True))

    def test_a_late_display_still_gets_the_whole_agent_budget(self):
        """The timeout half of the test above.

        An agent that never connects must be reported a full
        AGENT_BUDGET after the surfaces appeared, not after the run
        started. The clock is asserted and not just the exit code,
        because both versions exit 1 with the same message -- only the
        instant differs.
        """
        replies = [_status([], False)] * 25 + [_status([0], False)]
        code, stderr, elapsed = self._verdict(replies, require_agent=True)
        self.assertEqual(1, code)
        self.assertIn('agent_connected is still false', stderr)
        self.assertGreaterEqual(elapsed, 25 + self.smoke.AGENT_BUDGET)

    def test_a_status_rpc_failure_is_still_an_rpc_failure(self):
        """Exit 2, not 1: the lane distinguishes a broken harness from
        a failed assertion.
        """
        self.assertEqual(2, self._exit_code(
            [self.smoke.RyllRpcError('nope', 'no status', 'status')],
            require_agent=True))


class HelloChecksTheMajorVersionTestCase(testtools.TestCase):
    """Only the major version is asserted, and it is asserted.

    The lane builds ryll from its default branch, so the minor version
    moves without warning and a check on it failed every run the day
    the protocol went from 1.0 to 1.1. The major version is the one
    that means the verbs are different, so a v2 server has to fail
    rather than be polled for surfaces it will never report.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.smoke = _load('tools', 'direct-qemu', 'smoke-client.py')

    def _hello(self, protocol_version, error=None):
        class _Client:
            def hello(self, client_name=None, timeout=None):
                if error is not None:
                    raise error
                return {'server_name': 'ryll',
                        'protocol_version': protocol_version}

        captured = io.StringIO()
        code = None
        try:
            with contextlib.redirect_stderr(captured):
                self.smoke._check_hello(_Client())
        except SystemExit as exit_:
            code = exit_.code
        return code, captured.getvalue()

    def test_a_newer_minor_version_is_accepted(self):
        code, stderr = self._hello('1.7')
        self.assertIsNone(code)
        self.assertNotIn('ERROR', stderr)
        self.assertNotIn('ASSERT FAIL', stderr)

    def test_an_older_minor_version_is_accepted(self):
        self.assertIsNone(self._hello('1.0')[0])

    def test_a_different_major_version_is_refused(self):
        code, stderr = self._hello('2.0')
        self.assertEqual(1, code)
        self.assertIn('expected protocol major version 1', stderr)

    def test_a_busy_socket_is_a_harness_fault(self):
        """Exit 2, which the lane reads as the harness and not the product."""
        error = self.smoke.RyllRpcError('busy', 'in use', 'hello')
        self.assertEqual(2, self._hello('1.0', error=error)[0])

    def test_a_refused_hello_is_an_assertion_failure(self):
        error = self.smoke.RyllRpcError('protocol_version_mismatch', 'no', 'hello')
        self.assertEqual(1, self._hello('1.0', error=error)[0])

    def test_a_malformed_version_is_refused(self):
        """And named as malformed, not as the wrong major version."""
        code, stderr = self._hello('banana')
        self.assertEqual(1, code)
        self.assertIn('malformed protocol version', stderr)


class OvirtDriverPassesTheFlagTestCase(testtools.TestCase):
    """The flag exists only if the oVirt lane passes it."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.driver = _load('tools', 'ovirt-e2e', 'drive-console.py')

    def test_the_first_session_requires_the_agent(self):
        recorded = []

        def run(arguments, **kwargs):
            recorded.append(arguments)
            return mock.Mock(returncode=0, stdout='')

        with mock.patch.object(self.driver.subprocess, 'run', run):
            self.driver._run_smoke_client(
                '/smoke-client.py', '/sock', '/dev/null', require_agent=True)
        self.assertIn('--require-agent', recorded[0])

    def test_the_socket_path_stays_last(self):
        """The flag is inserted, so a wrong index would consume it.

        argparse takes the positional wherever it falls, so getting
        this wrong does not error -- it silently passes the socket path
        as the flag's value and the flag as the socket.
        """
        recorded = []

        def run(arguments, **kwargs):
            recorded.append(arguments)
            return mock.Mock(returncode=0, stdout='')

        with mock.patch.object(self.driver.subprocess, 'run', run):
            self.driver._run_smoke_client(
                '/smoke-client.py', '/sock', '/dev/null', require_agent=True)
        self.assertEqual('/sock', recorded[0][-1])
        self.assertEqual('/smoke-client.py', recorded[0][1])

    def test_the_default_does_not_require_the_agent(self):
        """The held call uses the default; see its comment for why."""
        recorded = []

        def run(arguments, **kwargs):
            recorded.append(arguments)
            return mock.Mock(returncode=0, stdout='')

        with mock.patch.object(self.driver.subprocess, 'run', run):
            self.driver._run_smoke_client(
                '/smoke-client.py', '/sock', '/dev/null')
        self.assertNotIn('--require-agent', recorded[0])

    def test_the_lane_requires_it_exactly_once(self):
        """The first session, not the held one.

        Read from the source rather than by driving main(), which needs
        an oVirt engine. The held call is deliberately left on the
        default: an agent that reconnected across a multi-minute hold
        would make it flaky while proving nothing the first call has
        not.
        """
        with open(os.path.join(
                _ROOT, 'tools', 'ovirt-e2e', 'drive-console.py')) as f:
            text = f.read()
        calls = [line for line in text.splitlines()
                 if '_run_smoke_client(' in line
                 and not line.lstrip().startswith('#')
                 and 'def _run_smoke_client' not in line]
        self.assertEqual(2, len(calls))
        self.assertEqual(1, text.count('require_agent=True'))

    def test_no_sextant_lane_requires_the_agent(self):
        """Their guest has no vdagent, so they would fail on every run."""
        for parts in (('tools', 'proxmox-e2e', 'drive-console.py'),
                      ('tools', 'sf-e2e', 'drive-happy-path.py'),
                      ('.github', 'workflows',
                       'direct-qemu-functional.yml')):
            path = os.path.join(_ROOT, *parts)
            if not os.path.exists(path):
                continue
            with open(path) as f:
                self.assertNotIn('--require-agent', f.read(),
                                 os.path.join(*parts))


class SmokeClientIsBoundedTestCase(testtools.TestCase):
    """A wedged client must be diagnosed, not waited on.

    --require-agent trebled the client's worst case, and the oVirt lane
    pays it twice: the first session, then the held session's surfaces
    wait. Unbounded, a client that never returns consumed the job's
    whole 60 minutes and presented as a lane that hung, with nothing
    saying which of the two calls it hung in.
    """

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.driver = _load('tools', 'ovirt-e2e', 'drive-console.py')
        self.smoke = _load('tools', 'direct-qemu', 'smoke-client.py')

    def test_the_call_is_bounded(self):
        recorded = []

        def run(arguments, **kwargs):
            recorded.append(kwargs.get('timeout'))
            return mock.Mock(returncode=0, stdout='')

        with mock.patch.object(self.driver.subprocess, 'run', run):
            self.driver._run_smoke_client(
                '/smoke-client.py', '/sock', '/dev/null', require_agent=True)
        self.assertEqual(
            [self.driver.SMOKE_CLIENT_TIMEOUT], recorded)

    def test_the_bound_is_above_every_deadline_the_client_enforces(self):
        """Derived from the client's own budgets, not restated.

        A timeout that could fire on a merely slow guest would turn a
        diagnosable assertion failure -- "the agent channel did not
        come up" -- into an undiagnosable one, so raising a budget
        without raising this bound has to fail here.
        """
        self.assertGreater(
            self.driver.SMOKE_CLIENT_TIMEOUT,
            self.smoke.SURFACE_BUDGET + self.smoke.AGENT_BUDGET)

    def test_a_wedged_client_is_named_as_a_harness_fault(self):
        """And not as a failed SPICE session, which it is not.

        The lane's two realistic faults are the proxy's agent-message
        allowlist and the guest's missing vdagent; a client that never
        returned is neither, and saying so is what stops the reader
        starting with the proxy.
        """
        def run(arguments, **kwargs):
            raise subprocess.TimeoutExpired(
                arguments, kwargs['timeout'], output='partial output')

        with mock.patch.object(self.driver.subprocess, 'run', run):
            error = self.assertRaises(
                SystemExit, self.driver._run_smoke_client,
                '/smoke-client.py', '/sock', '/dev/null', require_agent=True)
        self.assertIn('did not finish within', str(error))
        self.assertIn('wedged', str(error))
