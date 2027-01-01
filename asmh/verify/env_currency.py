"""Checkpoint 22 Fverify-07 (owner decision 2026-12-18): verification environment currency (K3 sections 1 and 3).

K3 binds every evidence record to ``environment_digest`` ("digest of microVM image, dependency lockfile and
configuration") and section 3 makes evidence STALE when any bound version, the environment included, is not the one in
force. Until now the composed readers compared a record with the digest the job or system record had itself recorded,
so a change of the verifier never made evidence STALE. Here:

* :func:`environment_identity` is the identity of the verification environment, read LIVE from the composition (never
  from an evidence or job record): the executor's identity (verifier image digest ``image_id`` and the executor's
  isolation flags, boot and class), the digest of the dependency lockfile the verifier image is built from, and the
  digest of the verification configuration in force. Its ``record_digest`` is the ``environment_digest`` every new
  evidence record binds (VerifierService ``identity_of``) and the one a gate compares against.
* :class:`EnvironmentCurrency` (one per project plane) pins the project's approved environment at its first
  verification (``record:verification_environment_pin``, version 1) and answers ``current_digest()`` for the readers'
  ``environment_digest_of`` port: the live digest when it is the pinned one; None (nothing is CURRENT: every record
  reads STALE, fail closed) when the live environment differs from the pin; ``Unavailable`` (an AsmhError: a guard
  refuses, a worker waits, the control plane keeps running) when the executor or a component cannot be read.
  The live identity is cached for at most ``ttl_s`` seconds (bounded by MAX_TTL_S; a failure is cached as a failure for
  the same time, so a hung Docker does not stall every guard) and every verification re-reads it fresh.
* :meth:`EnvironmentCurrency.verification_identity` is the verifier's ``identity_of``: a fresh read, the first pin,
  and a refusal (Unavailable) to verify in an environment other than the pinned one.
* :func:`recover_environment` is the bounded manual recovery (no automatic task re-verification: a later CR): a human
  owner approves the live environment as the new pin (at most MAX_REPINS per project, with a reason); verifying tasks
  whose recorded obligation set was produced elsewhere have it set aside so the pending request is verified again on
  the same frozen candidate; SUCCEEDED build tasks whose evidence was produced elsewhere and that are not merged go back
  to planning by K2 T20 (dependency.new_version: the verification environment); and a project in VERIFICATION whose
  latest system verification ran elsewhere gets a new system verification request. Nothing is ever marked current.
* :class:`EnvironmentChange` (internal review SW3-10) is the way there from a running project: the plane's workers ask the
  owner ONE question per change (pinned digest to live digest) and verify nothing meanwhile; the owner's GRANT of exactly
  that question runs :func:`recover_environment` with that owner, a DENY keeps the pin (the pinned environment must come
  back). At MAX_REPINS the question says that a change request is needed; no decision of it re-pins.
"""
from __future__ import annotations

import hashlib
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import (quotas, AsmhError, Command, Conflict, PolicyDenied, Unavailable, ValidationError, new_id,
                           record_digest, thaw)

PIN_RECORD = "verification_environment_pin"
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
DEFAULT_TTL_S = 5.0
MAX_TTL_S = 60.0
MAX_REPINS = 3                       # owner re-pins of one project's verification environment (then a CR)
RECOVERY_ROLE = "owner"
DEFAULT_LOCKFILE = Path(__file__).resolve().parents[2] / "evals" / "runner-image" / "requirements.txt"
ENVIRONMENT_DEP = "verification_environment"


def file_digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verification_config(harness_version: str) -> dict:
    """The verification configuration in force: the verifier's isolation profiles, readiness and boot settings and the
    versioned verification policy thresholds (asmh.verify.policy), with the harness version that composed them."""
    from asmh.verify import policy as VP
    from asmh.verify import service as S
    return {"harness_version": str(harness_version), "isolation_flags": list(S.ISOLATION_FLAGS),
            "in_process_flags": list(S.IN_PROCESS_FLAGS), "blackbox_flags": list(S.BLACKBOX_FLAGS),
            "driver_ready_s": S.DRIVER_READY_S, "boot": S.BOOT, "driver_boot": S.DRIVER_BOOT,
            "verify_policy": {"version": VP.POLICY_VERSION, "thresholds": dict(VP.POLICY)}}


def _unavailable(what: str, e: BaseException) -> Unavailable:
    return Unavailable(f"verification environment: {what} cannot be read ({type(e).__name__}: {str(e)[:300]}); "
                       f"fail closed")


def environment_identity(executor: Any, lockfile: Path, config_of: Callable[[], Mapping], *,
                         executor_errors: bool = False) -> dict:
    """The live identity of the verification environment (module doc). Raises Unavailable when any part is unreadable;
    with ``executor_errors`` an executor outage propagates as itself (ExecutorUnavailable: the verification path's
    infrastructure failure, Fe2e-04), not as Unavailable."""
    from asmh.verify.service import ExecutorUnavailable
    try:
        ident = dict(executor.identity())
    except (ExecutorUnavailable, OSError, subprocess.SubprocessError) as e:
        if executor_errors:
            raise
        raise _unavailable("the executor identity", e) from e
    if not ident.get("image_id") and not ident.get("isolation"):
        raise Unavailable("verification environment: the executor identity names no image and no isolation class")
    try:
        lock = file_digest(lockfile)
    except OSError as e:
        raise _unavailable(f"the dependency lockfile {lockfile}", e) from e
    try:
        conf = record_digest(thaw(dict(config_of())))
    except AsmhError:
        raise
    except Exception as e:  # noqa: BLE001 - a configuration that cannot be read is never "unchanged"
        raise _unavailable("the verification configuration", e) from e
    return {**thaw(ident), "dependency_lockfile": lock, "verification_config": conf}


def pin_record_id(project_id: str) -> str:
    d = int(record_digest({"verification_environment_pin": project_id})[7:], 16)
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    return "art_0" + "".join(alphabet[(d >> (5 * i)) & 31] for i in range(25))


def pinned(engine: Any, project_id: str) -> tuple[dict | None, int]:
    """(pin data, version) of the project's pinned verification environment; (None, 0) before its first verification.
    A pin whose digest is not the digest of its identity is refused (Unavailable: fail closed)."""
    with engine.store.read() as u:
        p = u.projections.get(f"record:{PIN_RECORD}", pin_record_id(project_id))
    if p is None:
        return None, 0
    d = thaw(p.data)
    if d.get("project_id") != project_id or record_digest(d.get("identity")) != d.get("digest"):
        raise Unavailable(f"the verification environment pin of {project_id} does not verify (fail closed)")
    return d, p.version


class EnvironmentCurrency:
    """One project's verification environment currency (module doc)."""

    def __init__(self, engine: Any, project_id: str, executor: Any, *, lockfile: Path | None = None,
                 config_of: Callable[[], Mapping] | None = None, harness_version: str = "",
                 clock: Callable[[], str] | None = None, ttl_s: float = DEFAULT_TTL_S,
                 monotonic: Callable[[], float] = time.monotonic):
        if not (0 <= float(ttl_s) <= MAX_TTL_S):
            raise ValidationError(f"verification environment cache TTL must be within 0..{MAX_TTL_S} s")
        self.engine, self.project_id, self.executor = engine, project_id, executor
        self.lockfile = Path(lockfile) if lockfile is not None else DEFAULT_LOCKFILE
        self.config_of = config_of or (lambda: verification_config(harness_version))
        self.clock = clock or (lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        self.ttl_s, self.monotonic = float(ttl_s), monotonic
        self._lock = threading.Lock()
        self._cached: tuple[float, dict | None, Unavailable | None] | None = None

    # ------------------------------------------------------------------ the live identity
    def identity(self, *, fresh: bool = False, executor_errors: bool = False) -> dict:
        """The live identity; cached for ttl_s (a failure too). ``fresh``: always read now (and refresh the cache)."""
        now = self.monotonic()
        with self._lock:
            c = self._cached
            if not fresh and c is not None and now - c[0] < self.ttl_s:
                if c[2] is not None:
                    raise c[2]
                return dict(c[1])
        try:
            ident = environment_identity(self.executor, self.lockfile, self.config_of, executor_errors=executor_errors)
        except Unavailable as e:
            with self._lock:
                self._cached = (now, None, e)
            raise
        with self._lock:
            self._cached = (now, ident, None)
        return dict(ident)

    def digest(self, *, fresh: bool = False) -> str:
        return record_digest(self.identity(fresh=fresh))

    # ------------------------------------------------------------------ pin
    def pin(self) -> dict | None:
        return pinned(self.engine, self.project_id)[0]

    def ensure_pinned(self, identity: Mapping) -> dict:
        """The project's pin; at its first verification the live identity is pinned (version 1, as the controller)."""
        pin, _v = pinned(self.engine, self.project_id)
        if pin is not None:
            return pin
        ident = thaw(dict(identity))
        data = {"digest": record_digest(ident), "identity": ident, "pinned_at": self.clock(), "by": dict(CONTROLLER),
                "repins": 0, "history": []}
        try:
            self.engine.put_record(PIN_RECORD, pin_record_id(self.project_id), data, project_id=self.project_id,
                                   actor=dict(CONTROLLER), idempotency_key=f"pin:{data['digest']}", expected_version=0)
        except Conflict:
            pass                                    # pinned concurrently: the committed pin decides below
        pin, _v = pinned(self.engine, self.project_id)
        if pin is None:
            raise Unavailable(f"the verification environment of {self.project_id} could not be pinned")
        return pin

    # ------------------------------------------------------------------ the readers' and the verifier's ports
    def current_digest(self) -> str | None:
        """``environment_digest_of`` of the composed readers: the live digest when it is the pinned one (or nothing is
        pinned yet); None when the live environment is not the pinned one (every record reads STALE); Unavailable when
        the environment cannot be read."""
        live = self.digest()
        pin = self.pin()
        if pin is not None and pin["digest"] != live:
            return None
        return live

    def problem(self, *, unavailable: bool = True) -> str | None:
        """Why the environment is not current for this project now (None: it is the pinned one). Never raises.
        ``unavailable`` False: an unreadable environment is not reported here (the verification itself then meets the
        executor outage, Fe2e-04)."""
        try:
            live = self.digest()
            pin = self.pin()
        except Unavailable as e:
            return f"ENVIRONMENT_UNAVAILABLE: {e.detail}" if unavailable else None
        if pin is not None and pin["digest"] != live:
            return (f"ENVIRONMENT_CHANGED: the verification environment {live} is not the project's pinned "
                    f"environment {pin['digest']}; fresh verification needs the owner's re-pin (recover_environment)")
        return None

    def verification_identity(self) -> dict:
        """VerifierService ``identity_of``: read fresh, pin at the first verification, refuse any other environment."""
        ident = self.identity(fresh=True, executor_errors=True)
        pin = self.ensure_pinned(ident)
        if pin["digest"] != record_digest(ident):
            raise Unavailable(f"ENVIRONMENT_CHANGED: verification refused: the live verification environment "
                              f"{record_digest(ident)} is not the pinned environment {pin['digest']} of project "
                              f"{self.project_id}; the owner re-pins it (recover_environment) before fresh verification")
        return ident

    # ------------------------------------------------------------------ owner re-pin
    @quotas.one_act
    def repin(self, principal: Mapping, reason: str, *, human_roles: Callable[[str], Any]) -> dict:
        """The owner approves the live environment as the project's pin (bounded by MAX_REPINS; a reason is required)."""
        pid = str((principal or {}).get("id") or "")
        if (principal or {}).get("kind") != "human" or RECOVERY_ROLE not in set(human_roles(pid) or ()):
            raise PolicyDenied("only a human owner re-pins a project's verification environment")
        if not str(reason or "").strip():
            raise ValidationError("a re-pin of the verification environment needs a reason")
        ident = self.identity(fresh=True)
        live = record_digest(ident)
        pin, version = pinned(self.engine, self.project_id)
        if pin is None:
            return self.ensure_pinned(ident)
        if pin["digest"] == live:
            return pin                                   # nothing changed: no re-pin, nothing counted
        if int(pin.get("repins", 0)) >= MAX_REPINS:
            raise PolicyDenied(f"the verification environment of {self.project_id} was re-pinned {MAX_REPINS} times "
                               f"already: a further change needs a change request")
        data = {"digest": live, "identity": thaw(ident), "pinned_at": self.clock(),
                "by": {"kind": "human", "id": pid}, "reason": str(reason)[:1000], "repins": int(pin.get("repins", 0)) + 1,
                "history": list(pin.get("history") or []) + [{"digest": pin["digest"], "pinned_at": pin["pinned_at"]}]}
        self.engine.put_record(PIN_RECORD, pin_record_id(self.project_id), data, project_id=self.project_id,
                               actor={"kind": "human", "id": pid}, idempotency_key=f"repin:{version}:{live}",
                               expected_version=version)
        self._cached = None
        return pinned(self.engine, self.project_id)[0]


class EnvironmentChange:
    """SW3-10 (module doc). ``waits``: A's WaitBounds. Trusts: the owner's decision of this change's own escalation
    (WaitBounds.owner_decision: its key and digest name both environments), the approver's owner role in the trusted
    directory (``repin`` checks it) and the live identity, read fresh: a third environment is another question."""

    def __init__(self, currency: EnvironmentCurrency, waits: Any, *, human_roles: Callable[[str], Any]):
        self.currency, self.waits, self.human_roles = currency, waits, human_roles

    @staticmethod
    def key(old: str, new: str) -> str:
        return f"environment-change:{old.split(':', 1)[-1][:16]}:{new.split(':', 1)[-1][:16]}"

    def blocked(self) -> str | None:
        """Why nothing is verified now: the live environment is not the pinned one. None too while it cannot be read (the
        verification itself then meets the outage)."""
        why = self.currency.problem(unavailable=False)
        return why if why and why.startswith("ENVIRONMENT_CHANGED") else None

    def step(self) -> list[dict]:
        """Ask, or use the owner's decision; [] when nothing is asked and nothing was recovered."""
        pid = self.currency.project_id
        try:
            pin = self.currency.pin()
            if pin is None:
                return []
            if self.blocked() is None:
                return self._finish(pin)
            live = self.currency.digest(fresh=True)
        except Unavailable:
            return []
        if live == pin["digest"]:
            return []
        key, spent = self.key(pin["digest"], live), int(pin.get("repins", 0)) >= MAX_REPINS
        dec = self.waits.owner_decision(pid, key)
        if dec is not None and dec[0] == "GRANTED" and not spent:
            return self._recover(key, dec)
        base = {"action": "WAITING", "environment": live, "pinned": pin["digest"]}
        if dec is not None:
            return [dict(base, reason=f"the owner decided ({dec[0]}): the pinned environment stays, or a change request")]
        b = self.waits.escalate(
            pid, key, f"the verification environment changed from {pin['digest']} to {live} (verifier image, its lockfile or "
            "its settings); nothing is verified in it. " + (
                f"It was re-pinned {MAX_REPINS} times already: a further change needs a change request, or bring the pinned "
                "environment back" if spent else
                "GRANT: verify in the new environment from now on (evidence made in the old one is made again). DENY: keep "
                "the pinned environment, which must then be brought back"),
            details={"pinned": pin["digest"], "live": live, "repins": int(pin.get("repins", 0))}, hold=False)
        return [dict(base, reason="ENVIRONMENT_CHANGED: the owner decides", escalation=b.get("escalation"),
                     bound=b["action"])]

    def _finish(self, pin: Mapping) -> list[dict]:
        """The live environment is the pinned one. A change that was undone is settled, refused or still open (the owner has
        nothing left to do), and a re-pin whose recovery a crash cut short is completed: its GRANT is still unused."""
        pid, asked = self.currency.project_id, "environment-change:"       # also one about an environment before a re-pin
        for w in self.waits.denied(pid):
            if str(w["key"]).startswith(asked):
                self.waits.dispose(pid, w["key"], approval=w["escalation"])
        for key in self.waits.escalated(pid, asked):       # V-SDD-03: still asked, or lapsed: there is nothing left to answer
            self.waits.settle(pid, key)
        old = (pin.get("history") or [{}])[-1].get("digest")
        if not old:
            return []
        key = self.key(old, pin["digest"])
        dec = self.waits.owner_decision(pid, key)
        return self._recover(key, dec) if dec is not None and dec[0] == "GRANTED" else []

    def _recover(self, key: str, dec: tuple) -> list[dict]:
        _, approval, by = dec
        out = recover_environment(self.currency, {"id": (by or {}).get("id"), "kind": (by or {}).get("kind")},
                                  f"escalation {approval} granted", human_roles=self.human_roles)
        # FR-05-5: a task that was being changed all the time is left for the next turn (`_finish`), so the grant stays; a refusal would
        # only be repeated
        if not any(e["busy"] for e in out["errors"]):
            self.waits.dispose(self.currency.project_id, key, approval=approval)
        return [{"action": "ENVIRONMENT_REPINNED", **out}]


def _merged_tasks(view: Any, project_id: str) -> set[str]:
    return {str(p.data.get("task")) for p in view.projections("record:merge_request")
            if p.data.get("project_id") == project_id and p.data.get("status") == "MERGED"}


def recover_environment(currency: EnvironmentCurrency, principal: Mapping, reason: str, *,
                        human_roles: Callable[[str], Any]) -> dict:
    """The bounded manual recovery after a verification environment change (module doc). Returns what it did."""
    from asmh.core.api import ReadView
    from asmh.verify.not_selected import not_selected
    from asmh.verify.obligations import BUILD_TASK_KINDS
    from asmh.verify.system import REQUEST_RECORD, SYSTEM_RECORD
    pin = currency.repin(principal, reason, human_roles=human_roles)
    eng, pid, digest = currency.engine, currency.project_id, pin["digest"]
    out: dict[str, Any] = {"pin": digest, "reverify": [], "returned": [], "system_request": None, "errors": []}
    with eng.store.read() as u:
        view = ReadView(u)
        lost = not_selected(view, pid)
        tasks = [t.entity_id for t in view.projections("task")
                 if t.data.get("project_id") == pid and t.entity_id not in lost and t.data.get("kind") in BUILD_TASK_KINDS]
        merged = _merged_tasks(view, pid)
        prj = view.projection("project", pid)
        sys_recs = [thaw(p.data) for p in view.projections(f"record:{SYSTEM_RECORD}")
                    if p.data.get("project_id") == pid and p.data.get("by") == CONTROLLER["id"]]

    def recover(tid: str) -> None:
        with eng.store.read() as u:
            t = u.projections.get("task", tid)
        state, version, d = t.state, t.version, thaw(t.data)
        job = d.get("verification_job") or {}
        obs = d.get("obligation_set")
        run_id = d.get("current_run_id")
        elsewhere = job.get("by") == CONTROLLER["id"] and job.get("environment_digest") not in (None, digest)
        if (state == "VERIFYING" and elsewhere and isinstance(obs, Mapping) and obs.get("run_id") == run_id
                and job.get("run_id") == run_id):
            prior = [x for x in d.get("superseded_obligation_sets") or [] if isinstance(x, Mapping)]
            entry = dict(obs, superseded_at=currency.clock(), environment_changed=job.get("environment_digest"))
            eng.record_data("task", tid, {"obligation_set": None, "superseded_obligation_sets": prior + [entry]},
                            expected_version=version, project_id=pid, actor=dict(CONTROLLER),
                            note="verification controller: environment re-pinned by the owner; verify again")
            out["reverify"].append(tid)
        elif state == "SUCCEEDED" and elsewhere and tid not in merged:
            eng.transition(Command("task", tid, "T20", version, dict(CONTROLLER), f"T20:env:{tid}:{digest}", pid,
                                   guard_inputs={"changed": [tid], "dependency": ENVIRONMENT_DEP}))
            out["returned"].append(tid)

    for tid in tasks:
        for last in (False, False, True):              # FR-05-5: a task that another writer changed in between is read again
            try:
                recover(tid)
                break
            except AsmhError as e:
                if last or not isinstance(e, Conflict):
                    out["errors"].append({"task": tid, "error": f"{type(e).__name__}: {e}", "busy": isinstance(e, Conflict)})
                    break
    latest = max(sys_recs, key=lambda r: (r.get("verified_at") or "", r.get("request_id") or ""), default=None)
    if (prj is not None and prj.state == "VERIFICATION" and latest is not None
            and latest.get("environment_digest") != digest):
        rid = new_id("art")
        eng.put_record(REQUEST_RECORD, rid, {"subject": {"machine": "project", "id": pid}, "transition_id": "P10",
                                             "event_id": None, "scope": "system", "run_id": None,
                                             "enqueued_at": currency.clock(), "by": CONTROLLER["id"],
                                             "reason": "verification environment re-pinned by the owner"},
                       project_id=pid, actor=dict(CONTROLLER), idempotency_key=f"env-system:{digest}")
        out["system_request"] = rid
    return out


__all__ = ["DEFAULT_LOCKFILE", "DEFAULT_TTL_S", "ENVIRONMENT_DEP", "EnvironmentChange", "EnvironmentCurrency", "MAX_REPINS", "MAX_TTL_S",
           "PIN_RECORD", "environment_identity", "file_digest", "pin_record_id", "pinned", "recover_environment",
           "verification_config"]
