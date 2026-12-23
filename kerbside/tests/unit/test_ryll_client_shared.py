import importlib.util
import os
import re
import socket

import testtools

# tools/ is repository data, not package data, so no wheel carries it.
from kerbside.tests.unit.test_docs_links import _repo_root


_ROOT = _repo_root()

# The one implementation, and the shim that reaches it from the
# unpackaged half of the tree.
_CANONICAL = os.path.join(
    'tempest-plugin', 'kerbside_tempest_plugin', 'ryll_client.py')
_SHIM = os.path.join('tools', 'lib', 'ryll_client.py')

# Every script that drives ryll's control socket directly. The lane
# drivers are not here: they run tools/direct-qemu/smoke-client.py as a
# subprocess rather than speaking the protocol themselves.
_SPEAKERS = (
    os.path.join('tools', 'direct-qemu', 'smoke-client.py'),
    os.path.join('tools', 'shaped-link', 'capture-quality.py'),
    os.path.join('tools', 'shaped-link', 'keydraw-latency.py'),
    os.path.join('loadtests', 'latency', 'orchestrator.py'),
)

# What an inline copy of the protocol looks like. A script that grew one
# again would frame its own requests, and a protocol change in ryll would
# have to find it (#679).
_INLINE_PROTOCOL = (
    ('its own request framing', re.compile(r"json\.dumps\(\s*\{'id'")),
    ('its own hello version', re.compile(r"'protocol_version':\s*'")),
    ('its own socket reads', re.compile(r"\.recv\(")),
)


def _load_shim():
    path = os.path.join(_ROOT, _SHIM)
    spec = importlib.util.spec_from_file_location('ryll_client', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SharedClientReachesTheCanonicalFileTestCase(testtools.TestCase):
    """The shim re-exports the packaged implementation, not a copy."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.shim = _load_shim()

    def test_the_client_comes_from_the_tempest_plugin(self):
        self.assertEqual('kerbside_tempest_plugin.ryll_client',
                         self.shim.RyllClient.__module__)

    def test_the_client_is_the_file_in_this_checkout(self):
        """And not an installed copy from site-packages.

        A stale wheel on the path would make every other test here
        assert against code this checkout does not contain.
        """
        import kerbside_tempest_plugin.ryll_client as canonical
        self.assertEqual(os.path.join(_ROOT, _CANONICAL),
                         os.path.abspath(canonical.__file__))

    def test_importing_it_pulls_in_no_tempest(self):
        """The rigs under tools/ run on hosts with no tempest installed."""
        import kerbside_tempest_plugin
        with open(kerbside_tempest_plugin.__file__) as f:
            self.assertEqual('', f.read().strip())


class FramingPrimitivesTestCase(testtools.TestCase):
    """The primitives the multi-threaded rigs share, over a real socket."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')
        self.shim = _load_shim()
        self.ours, self.theirs = socket.socketpair()
        self.addCleanup(self.ours.close)
        self.addCleanup(self.theirs.close)

    def test_a_request_frames_as_one_ndjson_line(self):
        frame = self.shim.frame_request(7, 'status', {'a': 1})
        self.assertTrue(frame.endswith(b'\n'))
        self.assertEqual(1, frame.count(b'\n'))
        self.ours.sendall(frame)
        self.assertEqual(
            {'id': 7, 'method': 'status', 'params': {'a': 1}},
            self.shim.read_frame(self.theirs, bytearray()))

    def test_frames_split_across_reads_are_reassembled(self):
        """A screenshot response arrives as one line over many chunks."""
        frame = self.shim.frame_request(1, 'screenshot', {'pad': 'x' * 200000})
        buf = bytearray()
        self.ours.sendall(frame)
        self.ours.close()
        self.assertEqual(200000,
                         len(self.shim.read_frame(self.theirs, buf)
                             ['params']['pad']))

    def test_several_frames_in_one_read_are_kept(self):
        """What is left in the buffer is the start of the next frame."""
        buf = bytearray()
        self.ours.sendall(self.shim.frame_request(1, 'a', {})
                          + self.shim.frame_request(2, 'b', {}))
        self.assertEqual(1, self.shim.read_frame(self.theirs, buf)['id'])
        self.ours.close()
        self.assertEqual(2, self.shim.read_frame(self.theirs, buf)['id'])

    def test_end_of_stream_is_a_catchable_close(self):
        """The rigs' reader threads end on this rather than on a crash."""
        self.ours.close()
        self.assertRaises(
            self.shim.RyllConnectionClosed,
            self.shim.read_frame, self.theirs, bytearray())

    def test_hello_params_carry_the_shared_protocol_version(self):
        self.assertEqual(
            {'client_name': 'a-rig',
             'protocol_version': self.shim.CLIENT_PROTOCOL_VERSION},
            self.shim.hello_params('a-rig'))


class NoScriptFramesItsOwnRequestsTestCase(testtools.TestCase):
    """The guard: one implementation, and every speaker reaches it."""

    def setUp(self):
        super().setUp()
        if _ROOT is None:
            self.skipTest('not running from a repository checkout')

    def _read(self, relative):
        path = os.path.join(_ROOT, relative)
        if not os.path.exists(path):
            self.skipTest('%s is missing; not a checkout' % path)
        with open(path) as f:
            return f.read()

    def test_every_speaker_imports_the_shared_client(self):
        for speaker in _SPEAKERS:
            self.assertIn(
                'from ryll_client import', self._read(speaker),
                '%s does not import the shared client' % speaker)

    def test_no_speaker_carries_its_own_protocol(self):
        for speaker in _SPEAKERS:
            text = self._read(speaker)
            code = '\n'.join(line for line in text.splitlines()
                             if not line.lstrip().startswith('#'))
            for what, pattern in _INLINE_PROTOCOL:
                self.assertIsNone(
                    pattern.search(code),
                    '%s carries %s; use tools/lib/ryll_client.py'
                    % (speaker, what))

    def test_the_canonical_file_reads_the_socket_once(self):
        code = '\n'.join(
            line for line in self._read(_CANONICAL).splitlines()
            if not line.lstrip().startswith('#'))
        self.assertEqual(1, len(re.findall(r'\.recv\(', code)))

    def test_the_loadtest_image_carries_no_second_orchestrator(self):
        """It runs the one in the tree the image already holds.

        A copy at /srv/orchestrator.py cannot import tools/lib, which it
        resolves relative to itself, so copying it in would mean either
        a broken image or a second copy of the client beside it.
        """
        dockerfile = self._read(os.path.join('loadtests', 'latency',
                                             'Dockerfile'))
        self.assertIsNone(
            re.search(r'^(COPY|ADD)\s+\S*orchestrator\.py', dockerfile,
                      re.MULTILINE))
        self.assertIn(
            '/srv/kerbside/loadtests/latency/orchestrator.py',
            self._read(os.path.join('loadtests', 'latency',
                                    'makeconsole.sh')))
