"""Import path to the one ryll control-socket client in this tree.

The implementation is
``tempest-plugin/kerbside_tempest_plugin/ryll_client.py``, which cannot
move: the tempest plugin is an installable package and cannot import
from ``tools/`` or ``loadtests/``, so the shared file has to sit on the
packaged side and be reached from this one. This module is that reach --
it puts ``tempest-plugin/`` on ``sys.path`` and re-exports the client --
so every script under ``tools/`` and ``loadtests/`` speaks the protocol
through one file rather than its own copy of the framing (#679).

Importing ``kerbside_tempest_plugin.ryll_client`` pulls in no tempest:
the package's ``__init__.py`` is empty and the client is stdlib-only.

Usage from a script two directories down, for example
``tools/direct-qemu/smoke-client.py``::

    sys.path.insert(0, os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', 'lib'))
    from ryll_client import RyllClient, RyllError
"""

import os
import sys


def _plugin_root():
    """The directory holding the kerbside_tempest_plugin package.

    Resolved from this file rather than from the working directory,
    because the lane drivers run from wherever their workflow put them.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.normpath(os.path.join(here, '..', '..', 'tempest-plugin'))
    if not os.path.isdir(os.path.join(root, 'kerbside_tempest_plugin')):
        raise ImportError(
            'the shared ryll client is not at %s; this shim must be used '
            'from a kerbside checkout' % root)
    return root


sys.path.insert(0, _plugin_root())

from kerbside_tempest_plugin.ryll_client import (  # noqa: E402
    CLIENT_PROTOCOL_VERSION,
    RyllClient,
    RyllConnectionClosed,
    RyllError,
    RyllRpcError,
    RyllTimeout,
    frame_request,
    hello_params,
    parse_protocol_version,
    read_frame,
)

__all__ = [
    'CLIENT_PROTOCOL_VERSION',
    'RyllClient',
    'RyllConnectionClosed',
    'RyllError',
    'RyllRpcError',
    'RyllTimeout',
    'frame_request',
    'hello_params',
    'parse_protocol_version',
    'read_frame',
]
