# A base class for VDI console source drivers
#
# kerbside.db imports MintedTicket from here, and the drivers import db, so
# this module, like the package's __init__, must not import db or a driver
# at module level.

from abc import ABC
from collections import namedtuple

# How to reach a console which is only reachable through an HTTP CONNECT
# proxy: dial proxy_uri, ask it for connect_host, and speak TLS on port
# through the tunnel. connect_host is a credential, like a ticket.
Tunnel = namedtuple('Tunnel', ['proxy_uri', 'connect_host', 'port'])


def tunnel_complete(tunnel):
    """Whether a Tunnel names a proxy, a connect host and a usable port."""
    if not isinstance(tunnel.proxy_uri, str) or not tunnel.proxy_uri:
        return False
    if not isinstance(tunnel.connect_host, str) or not tunnel.connect_host:
        return False

    # bool is a subclass of int, so True would otherwise pass as port 1.
    if not isinstance(tunnel.port, int) or isinstance(tunnel.port, bool):
        return False
    return 0 < tunnel.port < 65536


# A console ticket minted by a source, valid until expires (epoch seconds),
# the Tunnel to reach the console through, or None to dial it directly, and
# the certificate subject of the host the ticket was minted on, or None.
#
# host_subject is the answer to a console row going stale: the row records
# the subject of the host the console was discovered on, and a VM which has
# migrated since mints somewhere else. A source which knows which host it
# minted on reports that host's subject here, and it is what the backend leg
# is pinned against for the session. None leaves the row's subject standing,
# which is what a source that cannot tell gives.
MintedTicket = namedtuple(
    'MintedTicket', ['ticket', 'expires', 'tunnel', 'host_subject'],
    defaults=[None, None])


class ConsoleTicketUnavailable(Exception):
    """A source could not mint a console ticket. The message carries no secret."""


class BaseSource(ABC):
    # Set to True by sources which can mint a console ticket on demand.
    MINTS_TICKETS = False

    # Set to False by sources whose consoles can only be reached through kerbside.
    DIRECT_CONSOLES = True

    # Set by a source which finds while being built that it cannot work, for
    # example because its upstream is unreachable or misconfigured.
    errored = False

    def __init__(self, **kwargs):
        ...

    def __call__(self):
        ...

    def close(self):
        ...

    def mint_console_ticket(self, uuid, lifetime, remaining):
        """Mint a ticket for connecting to a console.

        Returns a MintedTicket whose ticket is valid until expires (epoch
        seconds). lifetime is the requested validity in seconds. Sources
        honour it where their API allows, and otherwise report the shorter
        expiry the upstream actually granted. A source whose console is
        reached through a CONNECT proxy also returns the Tunnel it minted
        with the ticket. The two are stored and reused together, so expires
        must cover both: when they expire separately, it is the earlier of
        the two. Only sources with MINTS_TICKETS set implement this. Failure
        raises, never returns None: the source raises ConsoleTicketUnavailable
        for what it can diagnose itself, and lets its API client's exceptions
        through otherwise.

        remaining is how many seconds the caller will still wait, counted
        from this call rather than from when the caller began: a mint which
        queued behind another for the same console (see minting.py) is
        handed what is left after that wait, not the whole deadline. A
        driver whose mint changes state on the source -- Proxmox's sets the
        VM's SPICE password -- measures its own give-up point against this,
        so that it does not make that change for a caller which has gone.
        A driver which only asks for a ticket has nothing to protect and
        may ignore it.
        """
        raise NotImplementedError()
