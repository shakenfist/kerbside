import importlib.util
import io
import sys
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import testtools


# precache-image.py lives in tools/ovirt-e2e/ (outside the importable
# package) and its filename contains a hyphen, so load it by path. It
# imports shakenfist_client inside main(), and that is deliberately not a
# test dependency: the script runs with the CI runner's system-wide client.
# Each test supplies a fake module instead.
_PRECACHE_PATH = (
    Path(__file__).resolve().parents[3] / 'tools' / 'ovirt-e2e' / 'precache-image.py')


def _load_tool():
    spec = importlib.util.spec_from_file_location('ovirt_precache_image', _PRECACHE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


precache_image = _load_tool()


class PrecacheImageTestCase(testtools.TestCase):
    def run_tool(self, client, argv=('rocky:8', 'runner-ns', '--poll', '7', '--timeout', '30'), clock=None):
        # A fake monotonic clock advancing a second per reading, so that a
        # wait which never ends -- as a broken state check would make it --
        # reaches the timeout at once rather than spinning on the real one.
        clock = clock or iter(range(100000))
        # Every duration the script reports must come off time.monotonic(),
        # because a wall clock can be stepped by NTP mid-wait. The wall
        # clock here jumps a million seconds a reading, so code that reads
        # it instead fails the tests that assert elapsed seconds rather
        # than passing on a clock that happens to advance too.
        wall = iter(range(0, 10 ** 9, 10 ** 6))
        apiclient = mock.Mock()
        apiclient.Client.return_value = client
        package = mock.Mock(apiclient=apiclient)
        out = io.StringIO()
        with mock.patch.dict(sys.modules, {'shakenfist_client': package,
                                           'shakenfist_client.apiclient': apiclient}), \
                mock.patch.object(sys, 'argv', ['precache-image.py', *argv]), \
                mock.patch.object(precache_image.time, 'sleep') as self.sleep, \
                mock.patch.object(precache_image.time, 'monotonic', side_effect=lambda: next(clock)), \
                mock.patch.object(precache_image.time, 'time', side_effect=lambda: next(wall)), \
                redirect_stdout(out):
            rc = precache_image.main()
        return rc, out.getvalue()

    def test_waits_until_the_artifact_is_created(self):
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.side_effect = [{'state': 'initial'}, {'state': 'initial'},
                                           {'state': 'created'}]
        rc, out = self.run_tool(client)

        self.assertEqual(0, rc)
        # In the namespace the lane's instances are created in, which is
        # what makes the instance's disk resolve to this artifact.
        client.cache_artifact.assert_called_once_with('rocky:8', namespace='runner-ns')
        self.assertEqual(3, client.get_artifact.call_count)
        client.get_artifact.assert_called_with('a1')
        # Waiting the poll interval before each check, not hammering the API.
        self.assertEqual([mock.call(7)] * 3, self.sleep.call_args_list)
        # The state the request came back in, which the throttled progress
        # log no longer prints and a reader needs as a t=0 baseline.
        self.assertIn('as artifact a1 (initial)', out)
        self.assertIn('rocky:8 is cached', out)
        self.assertNotIn('::warning::', out)

    def test_an_already_created_artifact_returns_at_once(self):
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'created'}
        rc, out = self.run_tool(client)

        self.assertEqual(0, rc)
        client.get_artifact.assert_not_called()

    def test_a_failed_fetch_warns_and_does_not_fail_the_job(self):
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'state': 'error'}
        rc, out = self.run_tool(client)

        self.assertEqual(0, rc)
        self.assertIn('::warning::', out)
        self.assertIn('state error', out)

    def test_a_deleted_artifact_warns_and_does_not_fail_the_job(self):
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'state': 'deleted'}
        rc, out = self.run_tool(client)

        self.assertEqual(0, rc)
        self.assertIn('::warning::', out)
        self.assertIn('state deleted', out)

    def test_a_failed_read_mid_wait_warns_and_does_not_fail_the_job(self):
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.side_effect = Exception('502 bad gateway')
        rc, out = self.run_tool(client)

        self.assertEqual(0, rc)
        self.assertIn('::warning::', out)
        self.assertIn('could not read artifact a1 (502 bad gateway)', out)

    def test_a_failed_request_warns_and_does_not_fail_the_job(self):
        client = mock.Mock()
        client.cache_artifact.side_effect = Exception('403 forbidden')
        rc, out = self.run_tool(client)

        self.assertEqual(0, rc)
        self.assertIn('::warning::', out)
        self.assertIn('403 forbidden', out)

    def test_gives_up_waiting_after_the_timeout(self):
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'state': 'initial'}
        rc, out = self.run_tool(client, clock=iter(range(0, 1000, 20)))

        self.assertEqual(0, rc)
        self.assertIn('still initial after 30 seconds', out)

    def test_a_timeout_in_initial_says_the_fetch_was_never_picked_up(self):
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'state': 'initial', 'uuid': 'a1'}
        rc, out = self.run_tool(client, clock=iter(range(0, 1000, 20)))

        self.assertEqual(0, rc)
        self.assertIn('never left initial', out)
        self.assertIn('Final artifact record: {"state": "initial", "uuid": "a1"}', out)

    def test_a_timeout_while_fetching_blames_speed_not_queueing(self):
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'state': 'creating', 'blobs': {}}
        rc, out = self.run_tool(client, clock=iter(range(0, 1000, 20)))

        self.assertEqual(0, rc)
        self.assertIn('still creating', out)
        self.assertIn('too slowly', out)
        self.assertNotIn('never left initial', out)
        # Both timeout readings dump the record, not just the initial one.
        self.assertIn('Final artifact record: {"blobs": {}, "state": "creating"}', out)

    def test_a_timeout_in_an_unexpected_state_does_not_guess_at_a_cause(self):
        # A record with no 'state' key. A hint that sends the next reader
        # after the mirror for something that is not a fetch at all is
        # worse than no hint.
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'uuid': 'a1'}
        rc, out = self.run_tool(client, clock=iter(range(0, 1000, 20)))

        self.assertEqual(0, rc)
        self.assertIn('still None after 30 seconds', out)
        self.assertIn('not a state this script expects', out)
        self.assertNotIn('too slowly', out)
        self.assertNotIn('never left initial', out)

    def test_a_timeout_in_a_state_the_script_has_never_heard_of(self):
        # The forward-compatibility case the third hint branch exists for:
        # a state Shaken Fist adds after this script was written. Unlike a
        # missing key it names itself in the warning, and it must still not
        # be labelled as either known cause.
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'state': 'queued', 'uuid': 'a1'}
        rc, out = self.run_tool(client, clock=iter(range(0, 1000, 20)))

        self.assertEqual(0, rc)
        self.assertIn('still queued after 30 seconds', out)
        self.assertIn('not a state this script expects', out)
        self.assertNotIn('too slowly', out)
        self.assertNotIn('never left initial', out)

    def test_the_dumped_record_is_the_one_the_warning_describes(self):
        # Dumped from the loop's last read, so it cannot disagree with the
        # state the warning above it names, and costs no second API call
        # against an under-cloud that is by then suspect. The two responses
        # differ, so dumping the cache request's response instead -- which
        # has the same state -- fails here.
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'state': 'initial', 'uuid': 'a1', 'blobs': {}}
        rc, out = self.run_tool(client, clock=iter(range(0, 1000, 20)))

        self.assertEqual(0, rc)
        self.assertIn('Final artifact record: {"blobs": {}, "state": "initial", "uuid": "a1"}', out)
        # The dump is not a read of its own: one read per poll and no more.
        self.assertEqual(self.sleep.call_count, client.get_artifact.call_count)

    def test_a_timeout_on_the_first_check_dumps_the_cache_response(self):
        # Nothing has been read yet, so the record the dump has is the one
        # the cache request returned. It is still a record, and the branch
        # must not go looking for a loop read that never happened.
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial', 'blobs': {}}
        rc, out = self.run_tool(client, clock=iter([0, 500]))

        self.assertEqual(0, rc)
        client.get_artifact.assert_not_called()
        self.assertIn('still initial after 30 seconds', out)
        self.assertIn('Final artifact record: {"blobs": {}, "state": "initial", "uuid": "a1"}', out)

    def test_an_unprintable_artifact_record_does_not_fail_the_job(self):
        # The dump exists to make a timeout readable and must not be able to
        # turn a warning into a failed step. default=str covers an odd
        # value, so what is left is an odd shape: keys sort_keys cannot
        # order against each other.
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = {'state': 'initial', 1: 'an integer key'}
        rc, out = self.run_tool(client, clock=iter(range(0, 1000, 20)))

        self.assertEqual(0, rc)
        self.assertIn('still initial after 30 seconds', out)
        self.assertIn('Could not print the final artifact record as JSON', out)
        # Falling back to repr, not to nothing: the record is the thing the
        # branch is for, and an unencodable one is still readable.
        self.assertIn('an integer key', out)

    def test_a_non_mapping_response_warns_rather_than_tracebacks(self):
        # A client that answers a read with something that is not a mapping
        # -- None, a list, an error envelope -- is the shape that gets past
        # a guard around the call but not around the field access. The
        # script's promise is that it never fails the job, so this is a
        # warning like any other API trouble.
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.return_value = None
        rc, out = self.run_tool(client)

        self.assertEqual(0, rc)
        self.assertIn('::warning::', out)
        self.assertIn('could not read artifact a1', out)

    def test_a_non_mapping_cache_response_warns_rather_than_tracebacks(self):
        # The same shape from the cache request itself, where the uuid is
        # read as well as the state.
        client = mock.Mock()
        client.cache_artifact.return_value = ['an error envelope']
        rc, out = self.run_tool(client)

        self.assertEqual(0, rc)
        self.assertIn('::warning::', out)
        self.assertIn('the cache request failed', out)
        client.get_artifact.assert_not_called()

    def test_identical_states_do_not_print_a_line_per_poll(self):
        # The run behind #773 carried ~150 identical `initial` lines, which
        # is what made the one state worth reading easy to miss.
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.side_effect = [{'state': 'initial'}] * 5 + [{'state': 'created'}]
        rc, out = self.run_tool(client, argv=('rocky:8', 'runner-ns', '--poll', '7', '--timeout', '2000'))

        self.assertEqual(0, rc)
        # Six polls, one progress line: the change to `created`. The five
        # identical `initial` reads say nothing new, and twelve seconds of
        # fake clock is not a minute.
        self.assertEqual(['  12s: created'],
                         [line for line in out.splitlines() if line.startswith('  ')])

    def test_the_heartbeat_survives_a_poll_slower_than_the_poll_interval(self):
        # A loop period far longer than --poll, which is what a struggling
        # under-cloud API produces -- and the regime this logging exists
        # for. Measured against args.poll rather than the last line printed,
        # every one of these heartbeats is dropped: #773 sat in `initial`
        # for 25 minutes, so no state change printed either and the step's
        # log would have been silent throughout.
        client = mock.Mock()
        client.cache_artifact.return_value = {'uuid': 'a1', 'state': 'initial'}
        client.get_artifact.side_effect = [{'state': 'initial'}] * 9 + [{'state': 'created'}]
        # Two clock readings an iteration, 25 seconds apart: a 50 second
        # period against a 7 second poll.
        rc, out = self.run_tool(client, argv=('rocky:8', 'runner-ns', '--poll', '7', '--timeout', '2000'),
                                clock=iter(range(0, 100000, 25)))
        progress = [line for line in out.splitlines() if line.startswith('  ')]

        self.assertEqual(0, rc)
        # A heartbeat each minute across the 500 seconds the ten polls span
        # -- not one line per poll, and not nothing -- then the change.
        self.assertEqual(['  100s: initial', '  200s: initial', '  300s: initial',
                          '  400s: initial', '  500s: created'], progress)
