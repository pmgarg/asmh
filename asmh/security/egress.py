"""Egress policy of the benchmark environment and of run sandboxes (LLD C19.2; S0.3.7; P26 metadata floor).

Default deny. A destination is allowed only when its canonical host and port are on the allow-list AND, after DNS
resolution, every resolved address is a public unicast address outside the deny floor (cloud metadata, link-local,
loopback, private, carrier-grade NAT, multicast, reserved, IPv4 embedded in IPv6 forms that map to any of these).
Hosts are canonicalised before matching: case, trailing dot, IDNA, and numeric IPv4 spellings (decimal, octal, hex,
short forms) are normalised, so a spelling trick cannot reach a refused address or slip past the allow-list.

`decide(host, port)` checks the name; `decide_resolved(host, port, addresses)` is the second check the gateway makes
after resolving (risk R22: DNS rebinding and redirects). Redirects are never followed by the gateway.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from asmh.core.api import ValidationError

METADATA_NAMES = frozenset({"metadata", "metadata.goog", "metadata.google.internal", "instance-data",
                            "instance-data.ec2.internal", "metadata.azure.com", "metadata.tencentyun.com",
                            "metadata.platformequinix.com"})
_EXTRA_DENY_V4 = [ipaddress.ip_network(n) for n in ("100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15",
                                                    "100.100.100.200/32")]
_EXTRA_DENY_V6 = [ipaddress.ip_network(n) for n in ("fd00:ec2::254/128", "64:ff9b:1::/48")]
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    host: str = ""


def _parse_ipv4_loose(s: str) -> ipaddress.IPv4Address | None:
    """inet_aton-style parsing (what many resolvers accept): 1-4 parts, each decimal, 0x hex or 0 octal."""
    parts = s.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for p in parts:
        if not p:
            return None
        try:
            if p.lower().startswith("0x"):
                v = int(p[2:], 16) if p[2:] else 0
            elif len(p) > 1 and p.startswith("0"):
                v = int(p, 8)
            else:
                v = int(p, 10)
        except ValueError:
            return None
        nums.append(v)
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for n in head:
        value = value * 256 + n
    value = value * 256 ** (4 - len(head)) + last
    return ipaddress.IPv4Address(value)


def canonical_host(host: str) -> str:
    """Lower-case IDNA name without trailing dot, or the canonical text of an IP address. Raises on garbage."""
    if not isinstance(host, str) or not host.strip():
        raise ValidationError("empty host")
    h = host.strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    h = h.rstrip(".")
    try:
        return str(ipaddress.ip_address(h.split("%")[0]))
    except ValueError:
        pass
    v4 = _parse_ipv4_loose(h)
    if v4 is not None:
        return str(v4)
    try:
        name = h.encode("idna").decode("ascii").lower()
    except UnicodeError as e:
        raise ValidationError(f"host {host!r} is not a valid name") from e
    if len(name) > 253 or not all(_LABEL.match(lbl) for lbl in name.split(".")):
        raise ValidationError(f"host {host!r} is not a valid name")
    return name


def _embedded_v4(a: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    out = []
    if a.ipv4_mapped:
        out.append(a.ipv4_mapped)
    if a.sixtofour:
        out.append(a.sixtofour)
    if a.teredo:
        out.extend(a.teredo)
    packed = a.packed
    if packed[:12] == bytes(12) and packed[12:] != bytes(4):           # IPv4-compatible ::a.b.c.d
        out.append(ipaddress.IPv4Address(packed[12:]))
    if a in ipaddress.ip_network("64:ff9b::/96"):                       # NAT64 well-known prefix
        out.append(ipaddress.IPv4Address(packed[12:]))
    return out


def address_refused(addr: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Reason the address is on the deny floor, or None for a public unicast address."""
    a = ipaddress.ip_address(addr) if isinstance(addr, str) else addr
    if isinstance(a, ipaddress.IPv6Address):
        for v4 in _embedded_v4(a):
            r = address_refused(v4)
            if r:
                return f"embedded IPv4 {v4}: {r}"
        if any(a in n for n in _EXTRA_DENY_V6):
            return "cloud metadata / reserved IPv6"
    elif any(a in n for n in _EXTRA_DENY_V4):
        return "cloud metadata / shared or reserved IPv4"
    for attr in ("is_loopback", "is_link_local", "is_private", "is_multicast", "is_reserved", "is_unspecified"):
        if getattr(a, attr):
            return attr[3:].replace("_", "-")
    if not a.is_global:
        return "not globally routable"
    return None


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


class EgressPolicy:
    """Allow-list of (canonical host, port). Entries must be DNS names: an IP literal on the list would bypass the
    resolution check and is refused at construction, as is any metadata name."""

    def __init__(self, allow: Iterable[str]):
        entries = set()
        for item in allow:
            host, sep, port = str(item).rpartition(":")
            if not sep or not port.isdigit() or not 0 < int(port) < 65536:
                raise ValidationError(f"allow-list entry {item!r} must be host:port")
            h = canonical_host(host)
            if _is_ip(h):
                raise ValidationError(f"allow-list entry {item!r}: IP literals are not allowed, use a DNS name")
            if h in METADATA_NAMES or h.endswith(".internal"):
                raise ValidationError(f"allow-list entry {item!r} is on the metadata deny floor")
            entries.add((h, int(port)))
        self.entries = frozenset(entries)

    def decide(self, host: str, port: int) -> Decision:
        try:
            h = canonical_host(host)
        except ValidationError as e:
            return Decision(False, str(e))
        if h in METADATA_NAMES or h.endswith(".internal"):
            return Decision(False, "metadata name on the deny floor", h)
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            ip = None
        if ip is not None:
            r = address_refused(ip)
            return Decision(False, f"IP literal ({r or 'not on the allow-list'})", h)
        if (h, int(port)) not in self.entries:
            return Decision(False, "not on the allow-list (default deny)", h)
        return Decision(True, "allow-listed", h)

    def decide_resolved(self, host: str, port: int, addresses: Iterable[str]) -> Decision:
        d = self.decide(host, port)
        if not d.allowed:
            return d
        addrs = list(addresses)
        if not addrs:
            return Decision(False, "name did not resolve", d.host)
        for a in addrs:
            r = address_refused(a)
            if r:
                return Decision(False, f"resolved address {a} refused ({r})", d.host)
        return Decision(True, "allow-listed; every resolved address public", d.host)


# Deny floor for cloud instance-metadata endpoints (FR-POL-09 amendment A-P26-4; reference kernel semantic.is_metadata_host,
# review rounds 23 and 24): recognised by ADDRESS at every IPv4 embedding position of RFC 6052 and SIIT / IPv4-mapped
# forms, by the whole link-local ranges, and by documented alias names (any name whose first label is "metadata").
METADATA_FLOOR_NAMES = METADATA_NAMES | {"metadata.packet.net"}
_METADATA_NETS = tuple(ipaddress.ip_network(n) for n in ("169.254.0.0/16", "100.100.100.200/32", "192.0.0.192/32",
                                                          "fd00:ec2::254/128", "fe80::/10"))


def _all_embedded_v4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    n = int(ip)
    out = list(_embedded_v4(ip))
    if ip.teredo:
        out += [ip.teredo[0], ip.teredo[1]]
    if (n >> 32) == 0 and n > 1:
        out.append(ipaddress.IPv4Address(n & 0xFFFFFFFF))
    if ip in ipaddress.ip_network("64:ff9b:1::/48"):
        out.append(ipaddress.IPv4Address(n & 0xFFFFFFFF))

    def bits(a: int, b: int) -> int:
        return (n >> (128 - b)) & ((1 << (b - a)) - 1)
    for parts in (((32, 64),), ((40, 64), (72, 80)), ((48, 64), (72, 88)), ((56, 64), (72, 96)), ((72, 104),),
                  ((96, 128),)):
        v = 0
        for a, b in parts:
            v = (v << (b - a)) | bits(a, b)
        out.append(ipaddress.IPv4Address(v))
    return out


def is_metadata_host(host: str) -> bool:
    """True for any address or alias of a cloud instance-metadata service. `host` should be canonical
    (`canonical_host`); a value that cannot be canonicalised is still checked as text."""
    try:
        h = canonical_host(host)
    except ValidationError:
        h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    if h in METADATA_FLOOR_NAMES or h.split(".")[0] == "metadata":
        return True
    try:
        ip = ipaddress.ip_address(h.strip("[]").split("%")[0])
    except ValueError:
        return False
    cands = [ip] + (_all_embedded_v4(ip) if isinstance(ip, ipaddress.IPv6Address) else [])
    return any(a in n for a in cands for n in _METADATA_NETS if a.version == n.version)


def connect_first(connect: Callable[[str, int], Any], addresses: Iterable[str], port: int) -> tuple[Any, str]:
    """SEC-12: (the connection, the address used), trying each checked address in turn (a host with an IPv6 address was unreachable from a
    host without IPv6). The last failure is raised when none answers."""
    failure: OSError = OSError("no address to connect to")
    for a in addresses:
        try:
            return connect(a, port), a
        except OSError as e:
            failure = e
    raise failure


def resolve_all(host: str, port: int) -> list[str]:
    """Every address of the name, once, in the resolver's order (RFC 6724: what this host can reach first); [] when it does not resolve."""
    try:
        return list(dict.fromkeys(ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)))
    except socket.gaierror:
        return []
