import importlib.util
from pathlib import Path

import testtools


# tools/direct-qemu/qmp-client.py is outside the importable package and
# is stdlib only, so it loads here by path, as
# test_sf_e2e_tools.py does with check-unit-sandbox.py.
_TOOLS = Path(__file__).resolve().parents[4] / 'tools' / 'direct-qemu'
_spec = importlib.util.spec_from_file_location(
    'direct_qemu_qmp_client', _TOOLS / 'qmp-client.py')
qmp_client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qmp_client)


def _channel(channel_type, port):
    """One query-spice channel, as qemu reports it."""
    return {'connection-id': -1667494565, 'channel-type': channel_type,
            'channel-id': 0, 'host': '', 'port': port}


# The five channels ryll opens, in the order run 50943697075 saw them,
# which is the run #870 was filed from: main, display and cursor are up
# when the client can draw, and webdav and inputs arrive afterwards.
_MAIN = _channel(1, '57136')
_DISPLAY = _channel(2, '57140')
_CURSOR = _channel(4, '57142')
_WEBDAV = _channel(11, '57156')
_INPUTS = _channel(3, '57158')


class _FakeQMP(object):
    """Answers query-spice from a script, then repeats its last answer."""

    def __init__(self, replies):
        self._replies = list(replies)
        self.polls = 0

    def execute(self, command, arguments=None):
        if command != 'query-spice':
            raise AssertionError('unexpected command %r' % command)
        self.polls += 1
        if len(self._replies) > 1:
            channels = self._replies.pop(0)
        else:
            channels = self._replies[0]
        return {'channels': channels}


# One channel arriving per poll, which is ryll's shape: the set is
# complete only in hindsight, and the first three polls look exactly
# like a finished session. A wait that returns before two polls agree
# hands back whichever prefix it stopped on, so the tests below assert
# on the whole set rather than only on having waited.
_ARRIVING = [
    [_MAIN],
    [_MAIN, _DISPLAY],
    [_MAIN, _DISPLAY, _CURSOR],
    [_MAIN, _DISPLAY, _CURSOR, _WEBDAV],
    [_MAIN, _DISPLAY, _CURSOR, _WEBDAV, _INPUTS],
]

_COMPLETE = sorted(qmp_client.format_channels(
    {'channels': [_MAIN, _DISPLAY, _CURSOR, _WEBDAV, _INPUTS]}))


class _FakeClock(object):
    """A clock that only moves when the code under test sleeps."""

    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


def _settle(replies, settle_for=3.0, deadline=60.0, interval=0.5):
    qmp = _FakeQMP(replies)
    clock = _FakeClock()
    return qmp, clock, qmp_client.settled_channels(
        qmp, settle_for, deadline, interval=interval,
        now=clock.now, sleep=clock.sleep)


class SettledChannelsTestCase(testtools.TestCase):
    """The baseline a rotation check compares against.

    verify-ticket-rotation.sh asserts that replacing a guest's SPICE
    password leaves a connected client alone, and proves it by
    comparing qemu's channel set against a baseline for equality. The
    baseline therefore has to be the set the session settles on, not
    the set it has the instant it can draw -- a prefix there makes a
    healthy session fail (#870), and a subset comparison would stop the
    assertion noticing a channel qemu really did drop.
    """

    def test_the_late_channels_are_in_the_settled_set(self):
        """The arrival order that broke the lane returns all five.

        The settle window is shorter than the arrival takes, so a wait
        that counted elapsed time without comparing the sets would
        return inside the arrival and hand back a prefix -- which is
        the baseline #870's lane recorded.
        """
        _qmp, _clock, channels = _settle(_ARRIVING, settle_for=1.0)
        self.assertEqual(_COMPLETE, channels)

    def test_a_growing_set_is_not_settled(self):
        """Equal to the poll before is the only thing that counts.

        Nothing about a set says whether another channel is coming, so
        two polls agreeing is the only evidence there is.
        """
        qmp, _clock, channels = _settle(_ARRIVING, settle_for=1.0)
        self.assertEqual(_COMPLETE, channels)
        self.assertGreater(qmp.polls, len(_ARRIVING))

    def test_it_waits_the_whole_settle_window(self):
        """A lull between two arrivals must not read as settled.

        ryll's channels arrive about a tenth of a second apart, so a
        wait that ended at the first repeat would end inside the
        session's own gaps.
        """
        qmp, clock, _channels = _settle(
            [[_MAIN, _DISPLAY]], settle_for=3.0, interval=0.5)
        self.assertGreaterEqual(clock.t, 3.0)
        self.assertGreaterEqual(qmp.polls, 7)

    def test_a_set_that_never_settles_times_out(self):
        """And says so, rather than returning whatever it last saw."""
        churn = [[_MAIN], [_MAIN, _DISPLAY]] * 500
        exc = self.assertRaises(qmp_client.ChannelsNotSettled, _settle, churn, 3.0, 10.0)
        self.assertIn('did not hold still', str(exc))

    def test_unsettled_exits_1_and_a_socket_timeout_exits_2(self):
        """The builtin TimeoutError is what a wedged qemu's socket
        raises, and it must stay a broken socket, not a refusal.
        """
        import socket
        from unittest import mock

        class _Client(object):
            def __init__(self, exc):
                self.exc = exc

            def execute(self, command, arguments=None):
                raise self.exc

            def close(self):
                pass

        for exc, code in ((qmp_client.ChannelsNotSettled('x'), 1),
                          (socket.timeout('timed out'), 2)):
            with mock.patch.object(qmp_client, 'QMPClient',
                                   return_value=_Client(exc)):
                self.assertEqual(
                    code, qmp_client.main(
                        ['--socket', '/x', 'spice-channels']))

    def test_an_empty_set_never_settles(self):
        """No channels at all is a session arriving, not a stable one.

        qemu lists nothing before the first channel links, and two such
        polls in a row are equal. Counting that as settled would hand
        back an empty baseline, which every later comparison would
        fail.
        """
        self.assertRaises(qmp_client.ChannelsNotSettled, _settle, [[]], 3.0, 10.0)

    def test_the_rotation_check_asks_for_a_settled_baseline(self):
        """The fix is only in effect if the caller asks for it.

        qmp-client.py defaults --settle-for to 0, which is the
        unwaiting behaviour every other caller wants, so the rotation
        check losing the flag would silently restore the race.
        """
        script = (_TOOLS / 'verify-ticket-rotation.sh').read_text()
        self.assertIn('--settle-for "${BASELINE_SETTLE_SECONDS}"', script)
        self.assertIn('BASELINE_SETTLE_SECONDS="${BASELINE_SETTLE_SECONDS:-3}"',
                      script)
