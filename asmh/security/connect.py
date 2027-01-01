"""One TCP connection to a name whose addresses were checked (FR-RS-04, NFR-SE-01; P2C-04): the one way out of the research route, the
dependency fetcher, the egress proxy and the model gateway.

The caller resolves a name once, has :class:`asmh.security.egress.EgressPolicy` refuse the request when any address of it is not public, and
hands the checked addresses to :func:`connect_checked`. Nothing is resolved here, so a connection goes only to an address that was checked (DNS
rebinding cannot swap it). Every address gets its turn, IPv4 first: a name with an IPv6 address stays reachable on a host without IPv6, and one
dead address of several stops nothing. All tries together stay within the caller's one time limit."""
from __future__ import annotations

import ipaddress
import socket
import time
from typing import Callable, Sequence

TRY_S = 10.0                       # what one address gets at most while another is left to try

Connect = Callable[[str, int], socket.socket]


def resolve(host: str, port: int) -> list[str]:
    """Every address DNS has for the name, once each; none when it does not resolve."""
    try:
        return in_order({ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except socket.gaierror:
        return []


def in_order(addresses: Sequence[str] | set[str]) -> list[str]:
    """The addresses in the order they are tried: IPv4, then IPv6, each in a fixed order."""
    return sorted(set(addresses), key=lambda a: (ipaddress.ip_address(a).version, a))


def connect_checked(addresses: Sequence[str], port: int, timeout_s: float, connect: Connect | None = None) -> tuple[socket.socket, str]:
    """(the socket, the address it leads to) for the first of the CHECKED ``addresses`` that answers. ``connect`` replaces the TCP connect (tests).
    When none answers: the last error, with what each address said."""
    left, end, said = in_order(addresses), time.monotonic() + timeout_s, []
    if not left:
        raise OSError("no checked address to connect to")
    while left:
        addr, rest = left.pop(0), end - time.monotonic()
        try:
            if rest <= 0:
                raise TimeoutError("no time left")
            if connect is not None:
                return connect(addr, port), addr
            sock = socket.create_connection((addr, port), timeout=min(TRY_S, rest / (len(left) + 1)) if left else rest)
            sock.settimeout(timeout_s)                       # of what is read later: not the share of this try
            return sock, addr
        except OSError as e:
            said.append(f"{addr}: {type(e).__name__}: {e}")
            if not left:
                if len(said) > 1:
                    e.add_note("tried " + "; ".join(said)[:1000])
                raise
    raise AssertionError("unreachable")


__all__ = ["connect_checked", "in_order", "resolve"]
