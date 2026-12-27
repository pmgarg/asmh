"""Project capability register and convergence stall rule (S1.2.10; LLD C03.6; FR-TG-08; SR-17; K2 effect registry owner
C03.convergence; K5 artifacts/capability-register.schema.json).

The register is ONE controller record per project, `record:capability_register` keyed by the project id, validated
against K5 on every write. Who may change what:

* `define()` (the planner's admitted capability list): names, requirement refs, importance, preserve, DESCOPED. It
  never sets a status: a new capability starts NOT_STARTED and an existing one keeps its status.
* status, evidence_ids and reopened_count change ONLY on evidence events: the in-transaction effect
  `capability_register.update` (T12: the task's evidence just committed) and `on_evidence()` (the evidence store
  appended, revoked or staled a record). Both derive the status by SR-17 from the criteria of the capability's
  requirements and the CURRENT signed evidence per criterion (an injected `criterion_results(view, project_id,
  criteria) -> {criterion: (outcome PASS|FAIL|None, [evidence ids])}`, B's evidence store at the composition root;
  none wired fails closed):
  all PASS -> VERIFIED; once VERIFIED, any FAIL or missing/stale -> REGRESSED (reopened_count + 1);
  else IN_PROGRESS if some PASS, else NOT_STARTED; DESCOPED stays DESCOPED.
* `close_cycle()` (each planning cycle) appends {objectives (<= 3), verified_delta, regressed_delta, open_defects,
  spend_usd, mix} with the deltas computed here from the statuses since the previous cycle (never supplied), then
  evaluates convergence:

```
convergence(register, k = 3, f = 0.25):
  if all in-scope capabilities VERIFIED and none REGRESSED: CONVERGED
  if the last k cycles gained no net verified capability: STALLED
  if spend since the last net gain > f * project budget: STALLED
  if net gain in the last cycle and open defects falling: STABILISING
  otherwise PROGRESSING
on STALLED: project.on_hold = true, hold_reason = CONVERGENCE_STALLED, escalation with the register and the last k cycles
```

Checkpoint 23 pass 3 (escalation class, after P3-ER-02): with the plane's WaitBounds (``waits``, composed by the control
plane) the STALLED escalation IS a bounded persistent wait (key :data:`STALL_WAIT_KEY`, the project held as before): the
owner's ESCALATION is bound to the wait's escalation digest, asked again when it lapses undecided (EXPIRED, REVOKED,
STALE: ``reask_lapsed``, the ``persistent_waits`` job), its GRANT + hold release is used once (a later STALLED cycle is
a new generation and a new ask, never answered by the old decision), and a DENY is durable (the project is not held or
asked again by a later STALLED cycle; listed as the owner's pending item by ``WaitBounds.denied``; the owner re-opens
it). Before, the ask was an approval idempotent on its payload that nothing re-asked or listed once it lapsed.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import (AsmhError, Conflict, EffectContext, PolicyDenied, ReadView, Unavailable, ValidationError, is_id,
                           thaw)
from asmh.schemas.registry import k5
from asmh.sched.planning import (GROWTH_FLOOR, check_candidates, current_requirements, derive_priorities, derived_class, mix_of,
                                 repair_streak, score_candidate, weights_digest)

RECORD = "capability_register"
OWNER = "C03.convergence"
SCHEMA = "artifacts/capability-register.schema.json"
CONVERGENCE = {"id": "asmh-convergence", "kind": "service"}
WINDOW_K = 3                      # LLD C03.6 k (TBC)
SPEND_F = 0.25                    # LLD C03.6 f (TBC)
RULE = "C03.6 convergence(k=3, f=0.25)"
HOLD_REASON = "CONVERGENCE_STALLED"
STALL_WAIT_KEY = "convergence-stalled"   # WaitBounds key of the project's STALLED escalation (one per project)
PUBLIC = ("artifact_type", "schema_version", "project_id", "version", "created_at", "produced_by", "capabilities",
          "cycles", "convergence", "planning")

CriterionResults = Callable[[Any, str, list[str]], Mapping[str, tuple[str | None, list[str]]]]


def derive_status(current: str, results: Mapping[str, tuple[str | None, list[str]]], was_verified: bool) -> str:
    """SR-17 (asmh_ref semantic.derive_capability)."""
    if current == "DESCOPED":
        return "DESCOPED"
    vals = [r[0] for r in results.values()]
    if vals and all(v == "PASS" for v in vals):
        return "VERIFIED"
    if was_verified and any(v != "PASS" for v in vals):
        return "REGRESSED"
    return "IN_PROGRESS" if any(v == "PASS" for v in vals) else "NOT_STARTED"


def convergence(capabilities: list[dict], cycles: list[dict], budget_usd: float | None,
                k: int = WINDOW_K, f: float = SPEND_F) -> dict:
    scope = [c for c in capabilities if c["status"] != "DESCOPED"]
    net = [c["verified_delta"] - c["regressed_delta"] for c in cycles]
    stalled = 0
    for n in reversed(net):
        if n > 0:
            break
        stalled += 1
    last_gain = max((i for i, n in enumerate(net) if n > 0), default=-1)
    spend_since = sum(c["spend_usd"] for c in cycles[last_gain + 1:])
    if scope and all(c["status"] == "VERIFIED" for c in scope):
        state = "CONVERGED"
    elif len(cycles) >= k and sum(net[-k:]) <= 0:
        state = "STALLED"
    elif budget_usd and spend_since > f * budget_usd:
        state = "STALLED"
    elif (len(cycles) >= 2 and net[-1] > 0
          and cycles[-1]["open_defects"] < cycles[-2]["open_defects"]):
        state = "STABILISING"
    else:
        state = "PROGRESSING"
    return {"state": state, "stalled_cycles": stalled, "rule": RULE}


def _ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ProjectCapabilities:
    def __init__(self, engine: Any, *, criterion_results: CriterionResults | None = None,
                 hold: Callable[[str, str], Any] | None = None,
                 escalate: Callable[[str, Mapping[str, Any]], Any] | None = None,
                 clock: Callable[[], datetime] | None = None,
                 cycle_facts: Callable[[str], Mapping[str, Any]] | None = None, waits: Any = None):
        self.engine, self.criterion_results = engine, criterion_results
        self.hold, self.escalate = hold, escalate
        self.waits = waits                  # the plane's WaitBounds: the STALLED ask is a bounded wait (see module doc)
        # FR-TG-08 (CP19-07, S1.2.10): the control plane evaluates convergence each planning cycle. `cycle_facts(pid)`
        # -> {"open_defects": int, "spent_usd": float (the project's cumulative spend)} from committed state; a new
        # planning cycle closes the previous one with them first (none composed: refused, fail closed)
        self.cycle_facts = cycle_facts
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def effects(self) -> dict[str, Callable[[EffectContext], None]]:
        return {"capability_register.update": self.update_effect}

    def guards(self) -> dict[str, Callable[[Any], Any]]:
        return {"capabilities_verified": self.capabilities_verified}

    def capabilities_verified(self, ctx: Any):
        """P10 (SR-17, S1.16.1): every in-scope capability is VERIFIED, derived NOW from the CURRENT evidence in the
        committing transaction (INV-16), never from the stored status alone: a capability whose evidence went stale
        since the register was last written does not count."""
        pid = ctx.entity.entity_id if ctx.machine == "project" else ctx.entity.data.get("project_id")
        p = ctx.view.projection(f"record:{RECORD}", pid)
        if p is None or not p.data.get("capabilities"):
            return False, "no capability register"
        try:
            caps = self._derive(ctx.view, pid, thaw(p.data))["capabilities"]
        except AsmhError as exc:
            return False, exc.detail
        bad = sorted(c["id"] for c in caps if c["status"] not in ("VERIFIED", "DESCOPED"))
        scope = [c for c in caps if c["status"] != "DESCOPED"]
        return (bool(scope) and not bad), f"capabilities not VERIFIED: {bad}" if bad else "no capability in scope"

    # ------------------------------------------------------------------------------------------------ reading
    def register(self, project_id: str) -> dict | None:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", project_id)
        return None if p is None else thaw(p.data)

    @staticmethod
    def _criteria(view, refs: Iterable[Mapping[str, Any]]) -> tuple[list[str], list[str]]:
        """(the criteria that verify the capability now, its refs without an approved requirement): a superseded version's criteria cannot
        verify it, those of the version that replaced it must (V-P1B-04)."""
        now, missing = current_requirements(view, refs)
        return sorted({c for r in now for c in r.data.get("criteria") or [] if isinstance(c, str)}), missing

    # ------------------------------------------------------------------------------------------------ define
    def define(self, project_id: str, capabilities: list[Mapping[str, Any]], *, actor: Mapping[str, str],
               idempotency_key: str) -> dict:
        """The planner's admitted capability list. Statuses are never taken from it."""
        cur = self.register(project_id)
        self._requirements_named(project_id, capabilities)
        old = {c["id"]: c for c in (cur or {}).get("capabilities", [])}
        caps = []
        for c in capabilities:
            c = thaw(c)
            if "status" in c and c["status"] != "DESCOPED":
                raise PolicyDenied(f"{c.get('id')}: a capability's status is derived from evidence (SR-17), "
                                   f"only DESCOPED may be declared")
            prev = old.get(c.get("id"), {})
            entry = {"id": c.get("id"), "name": c.get("name"), "requirement_refs": c.get("requirement_refs"),
                     "status": "DESCOPED" if c.get("status") == "DESCOPED" else prev.get("status", "NOT_STARTED"),
                     "evidence_ids": prev.get("evidence_ids", []), "reopened_count": prev.get("reopened_count", 0)}
            for opt in ("preserve", "importance", "depends_on"):
                if opt in c:
                    entry[opt] = c[opt]
            if prev.get("_verified"):
                entry["_verified"] = True
            caps.append(entry)
        data = {**(cur or {}), "capabilities": caps}
        data.setdefault("cycles", [])
        data.setdefault("convergence", {"state": "PROGRESSING", "stalled_cycles": 0, "rule": RULE})
        data.setdefault("_cycle_statuses", {})
        return self._put(project_id, data, actor, idempotency_key)

    def _requirements_named(self, project_id: str, capabilities: Iterable[Mapping[str, Any]]) -> None:
        """Refused in the planner's run: a capability in scope that names a requirement nobody approved, or none that still holds, could
        never be verified."""
        errs = []
        with self.engine.store.read() as u:
            view = ReadView(u)
            for c in capabilities:
                refs = [r for r in c.get("requirement_refs") or () if isinstance(r, Mapping) and "id" in r and "version" in r]
                if c.get("status") == "DESCOPED" or not refs:
                    continue
                now, missing = current_requirements(view, refs)
                if missing:
                    errs.append(f"{c.get('id')}: {missing} is no approved requirement; name the approved requirements with their versions")
                elif not now:
                    errs.append(f"{c.get('id')}: the owner withdrew every requirement it names; send it with status DESCOPED")
        if errs:
            raise ValidationError("; ".join(errs), reasons=errs)

    def _derived_now(self, project_id: str) -> dict | None:
        """The register with every status derived from what is committed now: a planning cycle is not planned or closed on a status that a
        new requirement version has made out of date since the last evidence event. While the evidence cannot be read the recorded
        statuses stand, as before: nothing is completed on them (P10 derives its own and refuses)."""
        cur = self.register(project_id)
        if cur is None or self.criterion_results is None or all(c["status"] in ("NOT_STARTED", "DESCOPED") for c in cur["capabilities"]):
            return cur                                     # nothing that a new version could have made out of date
        try:
            with self.engine.store.read() as u:
                return self._derive(ReadView(u), project_id, cur)
        except Unavailable:
            return cur

    # ------------------------------------------------------------------------------------------------ evidence events
    def update_effect(self, ctx: EffectContext) -> None:
        """T12 (capability_register.update): the verified task's evidence committed in this transaction."""
        me = ctx.view.projection(ctx.machine, ctx.entity_id)
        pid = (me.data.get("project_id") if me is not None else None) or ctx.command.project_id
        p = ctx.view.projection(f"record:{RECORD}", pid)
        if p is None:
            return                                         # no register defined yet: nothing to derive
        data = self._derive(ctx.view, pid, thaw(p.data))
        data = self._public_checked(pid, data, p.version + 1)
        ctx.put_entity(f"record:{RECORD}", pid, "RECORDED", data, p.version)

    def on_evidence(self, project_id: str, *, idempotency_key: str) -> dict:
        """An evidence event outside T12 (appended, revoked, or stale after a new version)."""
        cur = self.register(project_id)
        if cur is None:
            raise Conflict(f"project {project_id} has no capability register")
        with self.engine.store.read() as u:
            data = self._derive(ReadView(u), project_id, cur)
        if data == cur:
            return cur                                     # nothing derived differently: no event
        return self._put(project_id, data, CONVERGENCE, idempotency_key)

    def _derive(self, view, project_id: str, data: dict) -> dict:
        if self.criterion_results is None:
            raise Unavailable("capability register: no evidence source wired (fail closed)")
        caps = []
        for c in data["capabilities"]:
            criteria, missing = self._criteria(view, c["requirement_refs"])
            res = dict(self.criterion_results(view, project_id, criteria)) if criteria else {}
            res = {k: res.get(k, (None, [])) for k in criteria} | {ref: (None, []) for ref in missing}
            was = bool(c.get("_verified"))
            st = derive_status(c["status"], res, was)
            c = {**c, "status": st, "evidence_ids": sorted({e for r in res.values() for e in r[1]})}
            if st == "VERIFIED":
                c["_verified"] = True
            if st == "REGRESSED" and data_status(data, c["id"]) != "REGRESSED":
                c["reopened_count"] = c.get("reopened_count", 0) + 1
            caps.append(c)
        return {**data, "capabilities": caps}

    # ------------------------------------------------------------------------------------------------ SR-24 planning
    def plan_cycle(self, project_id: str, candidates: list[Mapping[str, Any]], *, actor: Mapping[str, str],
                   idempotency_key: str) -> list[str]:
        """SR-24 (S1.16.6): derive this cycle's priorities from the planner's candidates and store them in the
        register's `planning` block. The planner's `selected` and `score` are ignored; the repair streak comes from
        the cycle history. Returns the selected objectives in priority order."""
        cur = self._derived_now(project_id)
        if cur is None or not cur.get("capabilities"):
            raise Conflict(f"project {project_id} has no capability register: SR-24 needs it before the first "
                           f"planning cycle")
        if self._close_open_cycle(project_id, cur, idempotency_key):
            cur = self.register(project_id)
        caps = cur["capabilities"]
        id_of = {c["id"]: c["id"] for c in caps} | {c["name"]: c["id"] for c in caps}
        cands = check_candidates(thaw(candidates), set(id_of))
        status = {k: next(c["status"] for c in caps if c["id"] == v) for k, v in id_of.items()}
        streak = repair_streak(cur["cycles"])
        sel, errs = derive_priorities(cands, status, streak)
        if errs:
            raise ValidationError("; ".join(errs), reasons=errs)
        planning = {"candidates": [{**c, "score": score_candidate(c), "selected": c["objective"] in sel}
                                   for c in cands],
                    "policy": {"weights_digest": weights_digest(), "repair_streak": streak,
                               "growth_floor": GROWTH_FLOOR}}
        by_obj = {c["objective"]: c for c in cands}
        plan = {"cycle": len(cur["cycles"]) + 1, "selected": sel,
                "capability_of": {o: id_of[by_obj[o]["capability"]] for o in sel if "capability" in by_obj[o]},
                "mix": mix_of(derived_class(by_obj[o], status) for o in sel)}
        self._put(project_id, {**cur, "planning": planning, "_plan": plan}, actor, idempotency_key)
        return sel

    def _close_open_cycle(self, project_id: str, cur: Mapping[str, Any], idempotency_key: str) -> bool:
        """FR-TG-08: a planning cycle that was planned and not yet closed is closed before the next one is planned,
        with its own selection as objectives, the open defects now and the spend since the last closed cycle (the
        convergence evaluation, hold and escalation run there)."""
        plan = cur.get("_plan") or {}
        if plan.get("cycle") != len(cur.get("cycles") or []) + 1:
            return False                                   # nothing planned, or that cycle is already closed
        if self.cycle_facts is None:
            raise Unavailable(f"project {project_id}: planning cycle {plan['cycle']} is open and no cycle facts are "
                              "composed to close it (FR-TG-08, fail closed)")
        facts = dict(self.cycle_facts(project_id) or {})
        before = sum(float(c.get("spend_usd", 0.0)) for c in cur.get("cycles") or [])
        self.close_cycle(project_id, objectives=list(plan.get("selected") or [])[:3],
                         open_defects=int(facts.get("open_defects", 0)),
                         spend_usd=max(0.0, float(facts.get("spent_usd", 0.0)) - before),
                         idempotency_key=f"{idempotency_key}:close-cycle-{plan['cycle']}")
        return True

    # ------------------------------------------------------------------------------------------------ cycles
    def close_cycle(self, project_id: str, *, objectives: list[str], open_defects: int, spend_usd: float,
                    mix: Mapping[str, int] | None = None, idempotency_key: str) -> dict:
        cur = self._derived_now(project_id)
        if cur is None:
            raise Conflict(f"project {project_id} has no capability register")
        if len(objectives) > 3:
            raise ValidationError("a planning cycle selects at most three objectives (P01 §3.2)")
        before = cur.get("_cycle_statuses", {})
        now = {c["id"]: c["status"] for c in cur["capabilities"]}
        verified = sum(1 for i, s in now.items() if s == "VERIFIED" and before.get(i) != "VERIFIED")
        regressed = sum(1 for i, s in now.items() if s == "REGRESSED" and before.get(i) != "REGRESSED")
        cycle = {"cycle": len(cur["cycles"]) + 1, "objectives": list(objectives), "verified_delta": verified,
                 "regressed_delta": regressed, "open_defects": int(open_defects), "spend_usd": float(spend_usd)}
        plan = cur.get("_plan") or {}
        if mix is None and plan.get("cycle") == cycle["cycle"]:
            mix = plan["mix"]                              # the derived classes of this cycle's SR-24 selection
        if mix is not None:
            cycle["mix"] = dict(mix)
        cycles = cur["cycles"] + [cycle]
        with self.engine.store.read() as u:
            prj = u.projections.get("project", project_id)
        budget = ((prj.data.get("budget") or {}).get("cost_usd") if prj is not None else None)
        conv = convergence(cur["capabilities"], cycles, budget)
        data = {**cur, "cycles": cycles, "convergence": conv, "_cycle_statuses": now}
        out = self._put(project_id, data, CONVERGENCE, idempotency_key)
        if conv["state"] == "STALLED":
            self._stall(project_id, out, prj)
        return out

    def _stall(self, project_id: str, register: dict, prj) -> None:
        if self.waits is None and (self.hold is None or self.escalate is None):
            raise Unavailable("convergence STALLED but no hold/escalation path is wired (fail closed)")
        details = {"reason": HOLD_REASON, "convergence": register["convergence"],
                   "capabilities": [{k: c[k] for k in ("id", "status", "reopened_count")}
                                    for c in register["capabilities"]],
                   "cycles": register["cycles"][-WINDOW_K:]}
        if self.waits is not None:
            # the owner DENIED this stall's escalation and released the hold: a durable disposition (listed by
            # WaitBounds.denied, re-opened only by the owner): neither held again nor asked again by a later cycle
            if any(d.get("key") == STALL_WAIT_KEY for d in self.waits.denied(project_id)):
                return
            # held, as before (hold=True), with the stall's own hold reason; the hold and the ask in one transaction
            self.waits.escalate(project_id, STALL_WAIT_KEY,
                                f"{HOLD_REASON}: {register['convergence'].get('reason') or 'no net verified gain'} "
                                "(the owner decides: GRANT: planning continues; DENY: it stays held)",
                                details=details, hold_reason=HOLD_REASON)
            return
        if prj is None or not prj.data.get("on_hold"):
            self.hold(project_id, HOLD_REASON)
        self.escalate(project_id, details)

    # ------------------------------------------------------------------------------------------------ writing
    def _public_checked(self, project_id: str, data: dict, version: int) -> dict:
        data = {**data, "artifact_type": "CapabilityRegister", "schema_version": "1.0.0-draft.3",
                "project_id": project_id, "version": version, "created_at": data.get("created_at") or _ts(self.clock()),
                "produced_by": {"principal": {"id": CONVERGENCE["id"], "kind": "service"}}}
        public = {k: v for k, v in data.items() if k in PUBLIC}
        public["capabilities"] = [{k: v for k, v in c.items() if not k.startswith("_")} for c in data["capabilities"]]
        k5().validate(SCHEMA, public)
        return data

    def _put(self, project_id: str, data: dict, actor: Mapping[str, str], key: str) -> dict:
        if not is_id(project_id, "prj"):
            raise ValidationError("project_id")
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RECORD}", project_id)
        version = p.version if p is not None else 0
        data = self._public_checked(project_id, data, version + 1)
        self.engine.put_record(RECORD, project_id, data, project_id=project_id, actor=actor, idempotency_key=key,
                               expected_version=version)
        return self.register(project_id)


def data_status(data: Mapping[str, Any], cap_id: str) -> str | None:
    return next((c["status"] for c in data["capabilities"] if c["id"] == cap_id), None)
