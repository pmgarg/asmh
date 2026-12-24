"""Workstream B's side of the phase 2 research composition (P2-3 w3 ask, handoff phase2-w3-research.md batch 2;
FR-RS-04, FR-RS-08, LLD C09.14 G03, C19.2).

Three pieces, each a port the research module (asmh.research, C09) or A's composition root calls:

* `ResearchEgress(allow)`: the network transport of the research broker (`transport(url) -> (status, content_type,
  body)`). It is the research egress route, held on the control-plane side; no agent sandbox reaches it.
  - HTTPS on port 443 only, a plain DNS host, no user info;
  - the host is on the broker's allow-list (the same domain-or-subdomain rule as the broker) and not on the metadata
    deny floor;
  - every resolved address is public (`EgressPolicy.decide_resolved`, the run egress proxy's own check);
  - it connects to the address it checked (no second lookup, so DNS rebinding cannot swap it) and verifies the
    certificate for the host name;
  - it never follows a redirect: a 3xx comes back as that status with an empty body, which the broker records as
    SOURCE_UNAVAILABLE;
  - it sends no credential, cookie or caller header, asks for an uncompressed body and reads at most `max_bytes + 1`
    bytes (the broker refuses anything larger).
  The broker decides host policy before calling the transport; the transport checks again, so a broker
  misconfiguration cannot widen what is reachable either. Every request is kept in `trail` for the fetch evidence.

* `run_profile_of(engine)`: the run -> trust-zone profile port for `proposal_committers(run_profile=)`. The profile
  is the one the C19 sandbox manager actually launched the run with: the run's ACTIVE `record:sandbox`, written by
  `asmh-sandbox-manager`. No record, a destroyed sandbox, or a record from any other writer gives None, so the
  research committer refuses the spike (fail closed). A project-level list says what MAY run, never what this run IS.

* `experiment_plan_check(check_experiment_plan, ExperimentPlan, experiment_budget_of)`: the research_experiment
  plan check for `SandboxManager(profile_checks={"research_experiment": ...})`. It turns the VM plan the manager is
  about to launch into C09's `ExperimentPlan` (stores and modes from the plan's drives, its network class, identity
  and routes; lifetime per_task because the manager creates one sandbox per run and a run serves one task) and adds
  the run's separate experiment budget from `experiment_budget_of(run_id) -> (usd, shared_with_product_budget)`.
  Any problem refuses the sandbox. The manager refuses every research_experiment run when no check is composed.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.security.egress import METADATA_NAMES, EgressPolicy, canonical_host

EXPERIMENT_PROFILE = "research_experiment"
SANDBOX_WRITER = "asmh-sandbox-manager"
USER_AGENT = "asmh-research-broker"
MAX_BYTES = 2 * 1024 * 1024


def _default_resolve(host: str, port: int) -> list[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except socket.gaierror:
        return []


def _default_tls(sock: socket.socket, host: str) -> socket.socket:
    return ssl.create_default_context().wrap_socket(sock, server_hostname=host)


def _plain_domain(entry: str) -> str:
    h = canonical_host(str(entry))
    if not h or ":" in h or "/" in h or h in METADATA_NAMES or h.endswith(".internal") or "." not in h:
        raise ValidationError(f"research egress allow-list entry {entry!r} is not a plain public DNS name")
    EgressPolicy([f"{h}:443"])                       # refuses IP literals and metadata names the same way
    return h


@dataclass
class ResearchEgress:
    """See the module docstring. `resolve`, `connect` and `tls` are the transport (defaults: DNS, TCP, TLS with
    certificate verification); the destination checks are not injectable."""
    allow: Iterable[str]
    resolve: Callable[[str, int], list[str]] = _default_resolve
    connect: Callable[[str, int], socket.socket] = lambda a, p: socket.create_connection((a, p), 30)
    tls: Callable[[socket.socket, str], socket.socket] = _default_tls
    timeout_s: float = 30
    max_bytes: int = MAX_BYTES
    trail: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self):
        self.allow = frozenset(_plain_domain(d) for d in self.allow)
        if not self.allow:
            raise ValidationError("research egress needs a non-empty allow-list (default deny)")

    def _check(self, url: str) -> tuple[str, str, str]:
        if not isinstance(url, str):
            raise PolicyDenied("research egress: the URL must be a string")
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https":
            raise PolicyDenied(f"{url}: research sources are fetched over HTTPS only")
        if u.username or u.password or not u.hostname or u.port not in (None, 443):
            raise PolicyDenied(f"{url}: not a plain https://host/path URL on port 443")
        host = canonical_host(u.hostname)
        if not any(host == d or host.endswith("." + d) for d in self.allow):
            raise PolicyDenied(f"{url}: {host} is not on the research egress allow-list (default deny)")
        policy = EgressPolicy([f"{host}:443"])
        addrs = self.resolve(host, 443)
        d = policy.decide_resolved(host, 443, addrs)
        if not d.allowed:
            raise PolicyDenied(f"{url}: {d.reason}")
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        return host, addrs[0], path

    def __call__(self, url: str) -> tuple[int, str, bytes]:
        entry: dict[str, Any] = {"url": url}
        try:
            host, addr, path = self._check(url)
        except PolicyDenied as e:
            self.trail.append({**entry, "decision": "REFUSED", "reason": str(e)[:300]})
            raise
        entry.update(host=host, address=addr, decision="ALLOWED")
        sock = self.connect(addr, 443)
        try:
            sock.settimeout(self.timeout_s)
            s = self.tls(sock, host)
            conn = http.client.HTTPConnection(host, 443, timeout=self.timeout_s)
            conn.sock = s
            conn.request("GET", path, headers={"Host": host, "Accept": "text/*, application/json, application/xml",
                                               "User-Agent": USER_AGENT, "Accept-Encoding": "identity",
                                               "Connection": "close"})
            r = conn.getresponse()
            status, ctype = r.status, r.getheader("Content-Type", "")
            body = b"" if 300 <= status < 400 else r.read(self.max_bytes + 1)   # a redirect is never followed
            conn.close()
        finally:
            sock.close()
        entry.update(status=status, bytes=len(body))
        self.trail.append(entry)
        return status, ctype, body


def _writer_of(engine: Any, run_id: str) -> str | None:
    store = getattr(engine, "store", engine)
    last = None
    for ev in store.iter_events():
        s = ev.envelope.get("subject") or {}
        if s.get("type") == "record:sandbox" and s.get("id") == run_id:
            last = (ev.envelope.get("actor") or {}).get("id")
    return last


def _run_id(run: Any) -> str | None:
    if isinstance(run, str):
        return run
    for attr in ("run_id", "entity_id", "id"):
        v = getattr(run, attr, None)
        if isinstance(v, str) and v:
            return v
    return None


def run_profile_of(engine: Any) -> Callable[[Any], str | None]:
    """run (object or id) -> the trust-zone profile of its ACTIVE sandbox as the sandbox manager recorded it."""
    def run_profile(run: Any) -> str | None:
        rid = _run_id(run)
        if rid is None:
            return None
        with engine.store.read() as u:
            rec = u.projections.get("record:sandbox", rid)
        if rec is None:
            return None
        d = thaw(rec.data)
        if d.get("status") != "ACTIVE" or d.get("run_id") != rid or _writer_of(engine, rid) != SANDBOX_WRITER:
            return None
        prof = d.get("profile")
        return prof if isinstance(prof, str) else None
    return run_profile


def experiment_plan_check(check_experiment_plan: Callable[[Any], list[str]], plan_type: Callable[..., Any],
                          experiment_budget_of: Callable[[str], "tuple[float, bool] | None"],
                          ) -> Callable[[str, "str | None", Any], list[str]]:
    """(run_id, task_id, VmPlan) -> problems, for SandboxManager(profile_checks={EXPERIMENT_PROFILE: ...})."""
    def check(run_id: str, task_id: "str | None", plan: Any) -> list[str]:
        if not isinstance(task_id, str) or not task_id:
            return ["a research experiment sandbox belongs to one research task; the run names none"]
        if getattr(plan, "role", None) != EXPERIMENT_PROFILE:
            return [f"the research_experiment check was asked about profile {getattr(plan, 'role', None)!r}"]
        budget = experiment_budget_of(run_id)
        if budget is None:
            usd, shared = 0.0, False
        else:
            usd, shared = budget
        mounts = tuple((str(d["drive_id"]), "ro" if d.get("is_read_only") else "rw") for d in plan.drives)
        exp = plan_type(task_id=task_id, mounts=mounts, network=plan.network, identity=plan.identity,
                        routes=tuple(plan.routes), lifetime="per_task", experiment_budget_usd=usd,
                        product_budget_shared=bool(shared))
        out = list(check_experiment_plan(exp))
        if budget is None:
            out.append("no experiment budget is reserved for this run (G03, fail closed)")
        return out
    return check
