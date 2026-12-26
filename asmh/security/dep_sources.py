"""Approved dependency sources and the guarded fetcher (re-review CP16-04; FR-RL-01, FR-POL-07, NFR-SE-01, LLD C19.5).

Before this, an approved registry was only a name: the controller reached it at a caller-supplied URL and downloaded
artefacts from whatever URL the registry metadata named. Now:

* `RegistrySource` binds a registry identity (ecosystem, name) to its approved endpoint configuration:
  - the API base (HTTPS);
  - the artefact hosts and CDN hosts it may serve files from;
  - whether it publishes publisher provenance.
  It comes from the organisation's approved configuration (`OrgContext.registry_sources`, beside the approved
  registry names), never from the registry or the requester.
* `GuardedFetcher` is the only network path of the dependency controller. For every request, and again for every
  redirect hop, it checks before connecting:
  - the scheme is HTTPS;
  - the destination is the approved API (path prefix included) or an approved artefact/CDN host and port;
  - `EgressPolicy` passes: the canonical host is on the allow-list and not on the metadata deny floor, and every
    resolved address is public (the same checks as the run egress proxy).
  It then connects to an address it checked (asmh.security.connect: no second lookup, so DNS rebinding cannot swap it) and verifies the
  server certificate for the host name. Redirects are never followed by a library. Each hop is a new checked
  request, at most `max_redirects`.
  Every hop is kept in `trail` (URL, host, address, status, decision) for the evidence.

Hash and closure binding are unchanged (asmh/security/dep_controller.py): an artefact whose bytes do not hash to the
registry's published sha256 is never stored, and admission binds the exact sha256.
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from asmh.core.api import Outage, PolicyDenied, ValidationError
from asmh.security.connect import connect_checked, resolve
from asmh.security.egress import EgressPolicy, canonical_host

REDIRECTS = (301, 302, 303, 307, 308)
CONNECT_S = 30.0                     # to connect, over all addresses of a host
PROVENANCE_KINDS = ("pep740", "none")


def _host_port(netloc_url: str) -> tuple[str, int]:
    u = urllib.parse.urlsplit(netloc_url)
    if u.scheme != "https" or not u.hostname:
        raise ValidationError(f"{netloc_url!r}: approved dependency sources are HTTPS URLs")
    if u.username or u.password:
        raise ValidationError(f"{netloc_url!r}: credentials in a source URL are refused")
    return canonical_host(u.hostname), int(u.port or 443)


@dataclass(frozen=True)
class RegistrySource:
    """The approved endpoint configuration of one registry identity."""
    ecosystem: str
    registry: str
    api: str                                  # e.g. https://pypi.org  (or https://proxy.corp/pypi)
    artefact_hosts: tuple[str, ...]           # "host:port" of the artefact store and permitted CDN hosts
    provenance: str = "none"                  # pep740 | none

    def __post_init__(self):
        if not self.ecosystem or not self.registry:
            raise ValidationError("a registry source names its ecosystem and registry")
        h, p = _host_port(self.api)
        if urllib.parse.urlsplit(self.api).query or urllib.parse.urlsplit(self.api).fragment:
            raise ValidationError("the API base has no query or fragment")
        if self.provenance not in PROVENANCE_KINDS:
            raise ValidationError(f"provenance is one of {PROVENANCE_KINDS}")
        EgressPolicy([f"{h}:{p}", *self.artefact_hosts])        # validates every entry (no IP literal, no metadata)

    @classmethod
    def from_config(cls, ecosystem: str, registry: str, cfg: Mapping[str, Any]) -> "RegistrySource":
        return cls(ecosystem, registry, str(cfg["api"]).rstrip("/"), tuple(str(h) for h in cfg["artefact_hosts"]),
                   str(cfg.get("provenance") or "none"))

    @property
    def api_host(self) -> str:
        h, p = _host_port(self.api)
        return f"{h}:{p}"

    def allow(self) -> list[str]:
        return sorted({self.api_host, *(f"{canonical_host(h.rpartition(':')[0])}:{int(h.rpartition(':')[2])}"
                                        for h in self.artefact_hosts)})

    def as_dict(self) -> dict[str, Any]:
        return {"ecosystem": self.ecosystem, "registry": self.registry, "api": self.api,
                "artefact_hosts": sorted(self.artefact_hosts), "provenance": self.provenance}


def _default_tls(sock: socket.socket, host: str) -> socket.socket:
    return ssl.create_default_context().wrap_socket(sock, server_hostname=host)


@dataclass
class GuardedFetcher:
    """See the module docstring. `resolve`, `connect` and `tls` are the transport (defaults: DNS, TCP, TLS with
    certificate verification); the destination checks are not injectable."""
    source: RegistrySource
    resolve: Callable[[str, int], list[str]] = resolve
    connect: Callable[[str, int], socket.socket] | None = None
    tls: Callable[[socket.socket, str], socket.socket] = _default_tls
    timeout_s: float = 60
    max_redirects: int = 5
    max_bytes: int = 512 * 1024 * 1024
    trail: list[dict[str, Any]] = field(default_factory=list)

    def _check(self, url: str, *, api: bool) -> tuple[str, int, list[str], str]:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https":
            raise PolicyDenied(f"{url}: dependency sources are reached over HTTPS only")
        if u.username or u.password or not u.hostname:
            raise PolicyDenied(f"{url}: not a plain https://host/path URL")
        host, port = canonical_host(u.hostname), int(u.port or 443)
        if api:
            base = urllib.parse.urlsplit(self.source.api)
            prefix = base.path.rstrip("/") + "/"
            if f"{host}:{port}" != self.source.api_host or not (u.path + "/").startswith(prefix):
                raise PolicyDenied(f"{url}: not the approved API endpoint {self.source.api} of registry "
                                   f"{self.source.registry}")
        policy = EgressPolicy(self.source.allow())
        d = policy.decide(host, port)
        if not d.allowed:
            raise PolicyDenied(f"{url}: {host}:{port} is not an approved destination of registry "
                               f"{self.source.registry} ({d.reason})")
        addrs = self.resolve(d.host, port)
        if not addrs:                   # an approved destination whose name does not resolve now: an outage, no decision
            raise Outage(f"{url}: {d.host} does not resolve now")
        d = policy.decide_resolved(d.host, port, addrs)
        if not d.allowed:
            raise PolicyDenied(f"{url}: {d.reason}")
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        return d.host, port, list(addrs), path

    def get(self, url: str, *, api: bool, accept: str = "*/*") -> tuple[int, bytes, str]:
        """(status, body, final URL). 404 and other statuses are returned; destinations that are not approved raise
        PolicyDenied before any connection."""
        for _hop in range(self.max_redirects + 1):
            entry: dict[str, Any] = {"url": url, "api": api}
            try:
                host, port, addrs, path = self._check(url, api=api)
            except PolicyDenied as e:
                self.trail.append({**entry, "decision": "REFUSED", "reason": str(e)[:300]})
                raise
            entry.update(host=host, port=port, decision="ALLOWED")
            sock, entry["address"] = connect_checked(addrs, port, CONNECT_S, self.connect)
            try:
                sock.settimeout(self.timeout_s)
                s = self.tls(sock, host)
                conn = http.client.HTTPConnection(host, port, timeout=self.timeout_s)
                conn.sock = s
                conn.request("GET", path, headers={"Host": host if port == 443 else f"{host}:{port}",
                                                   "Accept": accept, "User-Agent": "asmh-dependency-controller",
                                                   "Accept-Encoding": "identity", "Connection": "close"})
                r = conn.getresponse()
                status, loc = r.status, r.getheader("Location")
                body = r.read(self.max_bytes + 1) if status not in REDIRECTS else b""
                conn.close()
            finally:
                sock.close()
            entry["status"] = status
            self.trail.append(entry)
            if len(body) > self.max_bytes:
                raise PolicyDenied(f"{url}: response larger than {self.max_bytes} bytes")
            if status in REDIRECTS:
                if not loc:
                    raise PolicyDenied(f"{url}: redirect without a Location")
                url = urllib.parse.urljoin(url, loc)
                continue                    # the next hop is checked like the first (destination, address, scheme)
            return status, body, url
        raise PolicyDenied(f"more than {self.max_redirects} redirects")


def usable(fetcher: Any, registry: str, url: str, *, api: bool, accept: str = "*/*") -> tuple[int, bytes, str]:
    """The fetcher's answer. A source that does not answer usably now (no connection, a cut answer, 5xx, a rate limit) is an Outage
    (SW2-04): no fact about the dependency and no decision on it."""
    try:
        status, body, final = fetcher.get(url, api=api, accept=accept)
    except (OSError, http.client.HTTPException) as e:
        raise Outage(f"registry {registry} did not answer for {url}: {type(e).__name__}: {e}"[:500]) from e
    if status in (408, 425, 429) or status >= 500 or (status == 403 and b"rate limit" in body[:4096].lower()):      # GitHub's 403
        raise Outage(f"registry {registry} answered {status} for {url}")
    return status, body, final


def json_answer(registry: str, path: str, body: bytes) -> Any:
    """The source's JSON document; anything else in its place (a proxy's page) is an Outage."""
    try:
        return json.loads(body)
    except ValueError as e:
        raise Outage(f"registry {registry}: the answer for {path} is not JSON ({e})") from None


# The public PyPI as an approved source (an organisation that approves it puts this in OrgContext.registry_sources).
PYPI_ORG = RegistrySource("pypi", "pypi.org", "https://pypi.org", ("files.pythonhosted.org:443",), "pep740")
