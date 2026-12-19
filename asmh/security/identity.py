"""Workload identity issuer: 15-minute, lease-bound run tokens (S1.5.3; NFR-SE-02, NFR-SE-03; LLD C19.2; boundary B2).

A run token is a compact JWS (HS256, key held by the issuer in Z2) with claims
`{iss, sub: run-workload, aud, run_id, task_id, project_id, fencing_token, iat, nbf, exp, jti}`.

* `issue` only for a run that holds a valid lease with that fencing token (`LeaseView`); `exp` is at most 15 minutes
  and never later than the lease expiry; the audience is one of the services that accept `run-workload` in
  trust-zones.yaml (control-plane run API, egress proxy, broker).
* `renew` re-checks the lease: a revoked or re-leased run (new fencing token) gets nothing.
* `verify` accepts only `alg: HS256` with a known key id (no `none`, no algorithm switching), checks the signature in
  constant time, the issuer, the audience, nbf/exp with a small skew, and that the lease is still current for the
  fencing token; it returns `asmh.policy.authz.RunToken`, which the API authorizer then binds to the run's own
  endpoints and current fencing token.
* Project isolation: `require_project(token, project_id)` and `ProjectScoped` refuse any access whose project differs
  from the token's, for every store wrapper that takes a project id.
* `EngineRunLeases(engine)` is the `LeaseView` over the control plane's own state: a run's lease is its task's CURRENT
  lease (`lease_token`, `lease_id`, `lease_expires`, written only by the scheduler's lease effects), never a value the
  run reports. `api_token_verifier(issuer, human=...)` is the API's bearer verifier: a valid run token becomes a
  `RunToken`; a run token whose lease has moved on raises Conflict (409, stale fencing); anything else is offered to
  the human (OIDC) verifier, and an unverifiable token is None (401).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import Conflict, PolicyDenied, ValidationError, is_id

ISSUER = "asmh-identity"
SUBJECT = "run-workload"
MAX_TTL_S = 15 * 60
SKEW_S = 30


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _unb64(s: str) -> bytes:
    if not isinstance(s, str) or not s or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                                              for c in s):
        raise ValueError("bad base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def run_audiences() -> frozenset[str]:
    from asmh.security.sandbox import trust_zones
    return frozenset(n for n, s in trust_zones()["services"].items() if SUBJECT in s.get("accepts_identities", ()))


class LeaseView(Protocol):
    def lease(self, run_id: str) -> tuple[int, float] | None:
        """(fencing_token, lease_expiry_epoch_s) of the run's current lease, or None (no lease, ended, revoked)."""


@dataclass(frozen=True)
class IssuedToken:
    token: str
    claims: Mapping[str, Any]


class WorkloadIdentityIssuer:
    def __init__(self, keys: Mapping[str, bytes], active_kid: str, leases: LeaseView, *,
                 clock: Callable[[], float] = time.time):
        if active_kid not in keys:
            raise ValidationError("active key id not in the key set")
        if any(len(k) < 32 for k in keys.values()):
            raise ValidationError("run-token keys must be at least 256 bits")
        self._keys, self._kid, self.leases, self.clock = dict(keys), active_kid, leases, clock
        self._audiences = run_audiences()

    def _sign(self, header: Mapping[str, Any], claims: Mapping[str, Any]) -> str:
        h = _b64(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
        c = _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
        sig = hmac.new(self._keys[header["kid"]], f"{h}.{c}".encode(), hashlib.sha256).digest()
        return f"{h}.{c}.{_b64(sig)}"

    def issue(self, *, run_id: str, task_id: str, project_id: str, fencing_token: int, audience: str,
              ttl_s: int = MAX_TTL_S) -> IssuedToken:
        if audience not in self._audiences:
            raise PolicyDenied(f"audience {audience!r} does not accept run identities")
        if not (is_id(run_id, "run") and is_id(task_id, "tsk") and is_id(project_id, "prj")):
            raise ValidationError("run, task and project ids are required")
        if isinstance(fencing_token, bool) or not isinstance(fencing_token, int):
            raise ValidationError("fencing token must be an integer")
        now = self.clock()
        lease = self.leases.lease(run_id)
        if lease is None or lease[0] != fencing_token or lease[1] <= now:
            raise PolicyDenied("no valid lease for this run and fencing token: no identity is issued")
        self._check_binding(run_id, task_id, project_id, PolicyDenied)
        exp = int(min(now + min(ttl_s, MAX_TTL_S), lease[1]))
        claims = {"iss": ISSUER, "sub": SUBJECT, "aud": audience, "run_id": run_id, "task_id": task_id,
                  "project_id": project_id, "fencing_token": fencing_token, "iat": int(now), "nbf": int(now),
                  "exp": exp, "jti": _b64(os.urandom(16))}
        return IssuedToken(self._sign({"alg": "HS256", "typ": "JWT", "kid": self._kid}, claims), claims)

    def renew(self, token: str, audience: str) -> IssuedToken:
        c = self.verify_claims(token, audience)
        return self.issue(run_id=c["run_id"], task_id=c["task_id"], project_id=c["project_id"],
                          fencing_token=c["fencing_token"], audience=audience)

    def verify_claims(self, token: str, audience: str) -> dict[str, Any]:
        try:
            h64, c64, s64 = token.split(".")
            header, claims, sig = json.loads(_unb64(h64)), json.loads(_unb64(c64)), _unb64(s64)
        except (ValueError, AttributeError, TypeError):
            raise PolicyDenied("malformed run token") from None
        if not isinstance(header, dict) or header.get("alg") != "HS256" or header.get("kid") not in self._keys:
            raise PolicyDenied("run token algorithm or key id refused")
        want = hmac.new(self._keys[header["kid"]], f"{h64}.{c64}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(want, sig):
            raise PolicyDenied("run token signature invalid")
        if not isinstance(claims, dict) or claims.get("iss") != ISSUER or claims.get("sub") != SUBJECT:
            raise PolicyDenied("run token issuer or subject refused")
        if claims.get("aud") != audience:
            raise PolicyDenied("run token audience mismatch")
        now = self.clock()
        if not isinstance(claims.get("exp"), int) or not isinstance(claims.get("nbf"), int):
            raise PolicyDenied("run token without exp/nbf")
        if claims["exp"] - claims.get("iat", claims["nbf"]) > MAX_TTL_S:
            raise PolicyDenied("run token lifetime exceeds 15 minutes")
        if now > claims["exp"] + SKEW_S or now + SKEW_S < claims["nbf"]:
            raise PolicyDenied("run token expired or not yet valid")
        lease = self.leases.lease(claims.get("run_id", ""))
        if lease is None or lease[0] != claims.get("fencing_token") or lease[1] <= now:
            raise Conflict("run token no longer matches the run's current lease", run_id=claims.get("run_id"))
        self._check_binding(claims.get("run_id", ""), claims.get("task_id"), claims.get("project_id"), PolicyDenied)
        return claims

    def _check_binding(self, run_id: str, task_id: Any, project_id: Any, err: type) -> None:
        """cp22 Fpolicy-09: the task and project claims are the run's COMMITTED task and project, never the caller's
        word (require_project / ProjectScoped trust the project claim). A lease view that can read the run's record
        (EngineRunLeases.binding) is asked; one that cannot (a bare test LeaseView) is not."""
        binding = getattr(self.leases, "binding", None)
        if not callable(binding):
            return
        b = binding(run_id)
        if b is None or tuple(b) != (task_id, project_id):
            raise err("the run token's task or project is not the run's committed task and project")

    def verify(self, token: str, audience: str = "control_plane_run_api"):
        from asmh.policy.api import RunToken
        c = self.verify_claims(token, audience)
        return RunToken(c["run_id"], c["project_id"], c["fencing_token"])


def require_project(token: Any, project_id: str) -> None:
    """Project isolation: a run identity reaches only its own project's data."""
    if getattr(token, "project_id", None) != project_id:
        raise PolicyDenied("cross-project access refused", project_id=project_id)


class EngineRunLeases:
    """LeaseView over the transition engine's projections: execution_run.task_id -> the task's current lease."""

    def __init__(self, engine: Any):
        self.engine = engine

    def lease(self, run_id: str) -> tuple[int, float] | None:
        if not is_id(run_id, "run"):
            return None
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task_id = None if run is None else run.data.get("task_id")
            task = u.projections.get("task", task_id) if isinstance(task_id, str) else None
        # cp22 Fpolicy-09: a task lends its lease only to the run it names as current (no default to the asked run)
        if task is None or task.data.get("current_run_id") != run_id:
            return None
        # checkpoint 24 round 2 (FR-RT-06 "cancel ... releases the lease"): a CANCELLED run holds no lease. K2 T19
        # (cancel confirmed) has no lease.release effect, so the task kept lease_id/lease_expires and the cancelled
        # run's token (and broker injections bound to it) stayed valid until the lease expired, up to its TTL later.
        if run is None or run.state == "CANCELLED" or task.state == "CANCELLED":
            return None
        tok, lid, exp = task.data.get("lease_token"), task.data.get("lease_id"), task.data.get("lease_expires")
        if (lid is None or isinstance(tok, bool) or not isinstance(tok, int)
                or isinstance(exp, bool) or not isinstance(exp, (int, float))):
            return None
        return tok, float(exp)


    def binding(self, run_id: str) -> tuple[str, str] | None:
        """(task id, project id) of the run's committed record, or None (cp22 Fpolicy-09)."""
        if not is_id(run_id, "run"):
            return None
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
        if run is None:
            return None
        return run.data.get("task_id"), run.data.get("project_id")


def api_token_verifier(issuer: WorkloadIdentityIssuer, human: Callable[[str], Any] | None = None,
                       audience: str = "control_plane_run_api") -> Callable[[str], Any]:
    """Bearer verifier for the K4 API (asmh.api TokenVerifier): run token -> RunToken, stale lease -> Conflict,
    otherwise the human verifier's answer (None when there is none or it does not know the token)."""

    def verify(bearer: str):
        try:
            return issuer.verify(bearer, audience)
        except PolicyDenied:
            pass                                   # not a valid run token for this audience: maybe a human token
        return None if human is None else human(bearer)
    return verify


class ProjectScoped:
    """Wrap a store whose reads and writes take a project id: every call must name the token's project."""

    def __init__(self, store: Any, token: Any):
        self._store, self._token = store, token

    def __getattr__(self, name: str):
        fn = getattr(self._store, name)
        if not callable(fn):
            raise AttributeError(name)

        def call(project_id: str, *args, **kw):
            require_project(self._token, project_id)
            return fn(project_id, *args, **kw)
        return call
