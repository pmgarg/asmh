"""Secret broker (S1.5.2; LLD C19.2; NFR-SE-03; threat B3).

A sandbox never holds a secret. It names a credential HANDLE; the egress proxy asks the broker to turn the handle into
one header on one request to one allow-listed host, after checking that the handle is granted to the run's project
and role and is bound to that host. The broker reads the value from the vault only at that moment, logs the use with
the run ID and the handle (never the value) and hands the proxy the value so it can also scrub it from the response.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.egress import canonical_host
from asmh.security.telemetry import RedactingSink

_HANDLE = re.compile(r"^cred:[a-z0-9][a-z0-9._-]{0,62}\Z")
_HEADER = re.compile(r"^[A-Za-z0-9-]{1,64}\Z")
FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection", "proxy-authorization",
                               "cookie", "set-cookie"})


@dataclass(frozen=True)
class CredentialGrant:
    handle: str                       # cred:<name>, what the sandbox may name
    project_id: str
    roles: frozenset[str]             # execution profiles allowed to use it
    hosts: frozenset[str]             # canonical host:port it may be sent to (https only)
    header: str = "Authorization"
    scheme: str = "Bearer"            # value prefix; "" sends the raw secret
    secret_ref: str = ""              # vault reference; never leaves the broker

    def __post_init__(self):
        if not _HANDLE.match(self.handle):
            raise ValidationError(f"credential handle {self.handle!r} must match cred:<name>")
        if not _HEADER.match(self.header) or self.header.lower() in FORBIDDEN_HEADERS:
            raise ValidationError(f"credential header {self.header!r} not allowed")
        if not self.roles or not self.hosts or not self.secret_ref or not self.project_id:
            raise ValidationError("a grant names its project, roles, hosts and secret reference")
        norm = set()
        for h in self.hosts:
            host, sep, port = h.rpartition(":")
            if not sep or not port.isdigit():
                raise ValidationError(f"grant host {h!r} must be host:port")
            norm.add(f"{canonical_host(host)}:{int(port)}")
        object.__setattr__(self, "hosts", frozenset(norm))
        object.__setattr__(self, "roles", frozenset(self.roles))


@dataclass(frozen=True)
class Injection:
    header: str
    value: str
    secret: str                       # for response scrubbing; never logged


class SecretBroker:
    def __init__(self, grants: Iterable[CredentialGrant], vault: Callable[[str], str],
                 log: Callable[[Mapping[str, Any]], None]):
        self._grants: dict[str, CredentialGrant] = {}
        for g in grants:
            if g.handle in self._grants:
                raise ValidationError(f"duplicate credential handle {g.handle}")
            self._grants[g.handle] = g
        self._vault, self._log = vault, RedactingSink(log)
        self._revoked: set[str] = set()

    def revoke_run(self, run_id: str) -> None:
        """credentials.revoke (K2 R14): no further injection for this run, whatever its token says. Idempotent."""
        if run_id not in self._revoked:
            self._revoked.add(run_id)
            self._log({"event": "broker.revoke_run", "run_id": run_id})

    def handles(self) -> frozenset[str]:
        return frozenset(self._grants)

    def inject(self, *, run_id: str, project_id: str, role: str, handle: str, host: str, port: int) -> Injection:
        entry = {"event": "broker.inject", "run_id": run_id, "project_id": project_id, "role": role,
                 "handle": handle, "host": f"{host}:{port}"}
        g = self._grants.get(handle)
        reason = None
        if run_id in self._revoked:
            reason = "run credentials revoked"
        elif g is None:
            reason = "unknown credential handle"
        elif g.project_id != project_id:
            reason = "handle not granted to this project"
        elif role not in g.roles:
            reason = f"handle not granted to role {role}"
        elif f"{canonical_host(host)}:{int(port)}" not in g.hosts:
            reason = "handle not bound to this host"
        if reason:
            self._log({**entry, "decision": "DENY", "reason": reason})
            raise PolicyDenied(f"credential {handle}: {reason}")
        secret = self._vault(g.secret_ref)
        if not secret or "\n" in secret or "\r" in secret:
            self._log({**entry, "decision": "DENY", "reason": "vault returned no usable value"})
            raise PolicyDenied(f"credential {handle}: vault returned no usable value")
        self._log({**entry, "decision": "ALLOW", "header": g.header})
        return Injection(g.header, f"{g.scheme} {secret}" if g.scheme else secret, secret)
