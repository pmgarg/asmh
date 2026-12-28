"""N-version implementation for critical components (S5.3.1, S5.4.1; LLD C03.8; FR-TG-11, FR-TG-13 MC; P03 §5.6).

A build task of a MANDATORY requirement marked critical is built by n independent candidates, and controller evidence decides which one goes
into the product:

1. `NVersion.step` freezes, before any candidate exists, the obligations every candidate must pass (with their criteria and the requirement
   versions), the metrics with their weights and the equal budget: `record:nversion_group`, written once. The candidate tasks come in a later
   commit, which also asks for the cancellation of the task they replace and lets its dependants wait for the candidates.
2. The candidates are ordinary IMPLEMENTATION tasks: own worktree, ports, database and run (asmh.sched.parallel), each verified on its own.
3. `gate`, asked by the integration worker, holds every merge of the group until all candidates have ended. Then the ported rule SR-19
   (nversion_rules) derives the winner from the signed evidence store and the controller's own measurements of the candidates' commits. The
   winner goes on to its merge; the others are closed. A tie is the owner's question; without an acceptable candidate nothing is merged.

What it trusts: records only the controllers write. A candidate's words, or a selection record's own `mandatory_pass`, `metrics`, `selected`
and `outcome`, decide nothing (CX-8, AU7-H01). Below runtime phase 5 every step does nothing and a selection is refused: there one version
plus TEST_REVIEW is the rule (capability-availability.yaml)."""
from __future__ import annotations

import math
from datetime import datetime
from typing import Any, Callable, Mapping, Sequence

from asmh.arch.api import current_design_record
from asmh.core.api import RUNTIME_PHASE, Conflict, PreconditionFailed, ReadView, ValidationError, budget_account, record_digest, thaw
from asmh.sched.nversion_rules import derive_selection
from asmh.sched.replanner import stable_id
from asmh.schemas import k5
from asmh.verify.api import design_compilation, task_expected

PHASE = 5
STORIES = ("S5.3.1", "S5.4.1")
GROUP, SELECTION = "nversion_group", "nversion_selection"
CONTROLLER = {"id": "asmh-integration-controller", "kind": "service"}
HIGH = ("HIGH", "CRITICAL")
UNSTARTED = ("PENDING", "BLOCKED", "READY")
ENDED = ("SUCCEEDED", "FAILED_TERMINAL", "CANCELLED", "INVALIDATED")
# what the integration controller measures itself on a candidate's commit, and what the budget account says
MEASURED = ("source size", "largest file size", "files", "spent_usd")
METRICS = ({"name": "source size", "direction": "MIN", "weight": 1},)
# what a candidate takes over from the task it replaces
SPEC = ("kind", "role", "objective", "completion_check", "authorization_basis", "requirement_refs", "acceptance_criteria_refs", "component_refs",
        "interface_refs", "depends_on", "required_policies", "risk_class", "data_class", "budget", "workspace", "tree", "priority", "max_attempts",
        "created_by")


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def critical(view: Any, task: Any) -> bool:
    """A build task whose risk class is HIGH or CRITICAL (the controller's: never below the project's own) with an approved requirement that
    is MANDATORY and marked critical (C03.8, FR-TG-11). Every MANDATORY requirement carries that mark, so the risk class decides."""
    if task.data.get("kind") != "IMPLEMENTATION" or task.data.get("risk_class") not in HIGH:
        return False
    reqs = [view.projection("requirement", r["id"]) for r in task.data.get("requirement_refs") or ()]
    return any(r is not None and r.state == "APPROVED" and r.data.get("priority") == "MANDATORY" and r.data.get("critical") is True for r in reqs)


def frozen_criteria(view: Any, project_id: str, task_id: str, task: Mapping[str, Any], *, phase: int) -> dict[str, Any]:
    """What a candidate of this task must pass now: its obligations with their contracts, and the requirement versions. {} without a design."""
    comp, _why = design_compilation(current_design_record(view, project_id))
    if comp is None:
        return {}
    ids = {e["id"] for e in task_expected(view, comp, task_id, task, phase=phase) if e.get("mandatory")}
    return {"obligations": {o["id"]: thaw(o) for o in comp.get("test_obligations") or () if o["id"] in ids},
            "requirements": sorted([r["id"], int(p.data.get("version", 1))] for r in task.get("requirement_refs") or ()
                                   if (p := view.projection("requirement", r["id"])) is not None)}


def _of_group(view: Any, group_id: str) -> list[Any]:
    out = [t for t in view.projections("task") if (t.data.get("nversion_group") or {}).get("group_id") == group_id]
    return sorted(out, key=lambda t: t.data["nversion_group"]["candidate_no"])


def _group(view: Any, project_id: str, group_id: str) -> Any:
    p = view.projection(f"record:{GROUP}", stable_id("art", f"{GROUP}:{project_id}:{group_id}"))
    return p if p is not None and p.data.get("project_id") == project_id else None


def _selection(view: Any, project_id: str, group_id: str) -> Any:
    p = view.projection(f"record:{SELECTION}", stable_id("art", f"{SELECTION}:{project_id}:{group_id}"))
    return p if p is not None and p.data.get("project_id") == project_id else None


def winner(view: Any, project_id: str, group_id: str) -> str | None:
    """The task the group's selection put into the product, or None: not decided (or nothing was acceptable)."""
    p = _selection(view, project_id, group_id)
    return None if p is None else p.data.get("winner")


def not_selected(view: Any, project_id: str) -> set[str]:
    """The candidates that lost their group's selection: verified work that stays out of the product on purpose. They are no build work that
    is missing from the increment, and no verified build of a criterion."""
    won = {p.data["group_id"]: p.data["winner"] for p in view.projections(f"record:{SELECTION}")
           if p.data.get("project_id") == project_id and p.data.get("winner")}
    return {t.entity_id for t in view.projections("task") if t.data.get("project_id") == project_id
            and (g := (t.data.get("nversion_group") or {}).get("group_id")) in won and t.entity_id != won[g]}


def unselected(engine: Any, project_id: str, task_id: str) -> str:
    """Why this task's work must not be merged now: it is a candidate that its group's selection did not choose, or not yet. "" otherwise."""
    with engine.store.read() as u:
        view = ReadView(u)
        t = view.projection("task", task_id)
        gid = ((t.data.get("nversion_group") if t is not None else None) or {}).get("group_id")
        won = winner(view, project_id, gid) if gid else task_id
    return "" if won == task_id else f"candidate of {gid}; selected: {won or 'none yet'} (SR-19)"


class NVersion:
    """Opens the groups of a project. `approved(project_id)`: the project's policy allows the N-fold cost of its critical components (K5
    activation.approved_by_policy); without it they are built once, as below phase 5."""

    def __init__(self, engine: Any, *, clock: Callable[[], datetime], approved: Callable[[str], bool], n: int = 2,
                 metrics: Sequence[Mapping[str, Any]] = METRICS, enabled_phase: int = RUNTIME_PHASE):
        if isinstance(n, bool) or not isinstance(n, int) or not 2 <= n <= 5:
            raise ValidationError("an N-version group has 2 to 5 candidates (K5 nversion-selection)")
        self.engine, self.clock, self.approved, self.n, self.enabled_phase = engine, clock, approved, n, enabled_phase
        self.metrics = [{"name": m["name"], "direction": m["direction"], "weight": m["weight"]} for m in metrics]
        bad = [m for m in self.metrics if m["name"] not in MEASURED or m["direction"] not in ("MIN", "MAX") or isinstance(m["weight"], bool)
               or not isinstance(m["weight"], (int, float)) or not 0 < m["weight"] < math.inf]
        if bad or not self.metrics or len({m["name"] for m in self.metrics}) != len(self.metrics):
            raise ValidationError(f"selection metrics are what the controller measures itself, each once, with a weight above 0: {MEASURED}, not {bad}")

    def _due(self, view: Any, task: Any) -> bool:
        d = task.data
        return (self.enabled_phase >= PHASE and task.state in UNSTARTED and not d.get("nversion_group") and not d.get("cancel_requested")
                and not d.get("attempt") and not d.get("current_run_id") and self.approved(d.get("project_id")) is True and critical(view, task))

    def waits(self, view: Any, task: Any) -> str:
        """Why the scheduler must not lease this task: its candidates are built instead. "" = nothing to wait for."""
        return f"critical component: {self.n} candidates are built instead of this task (FR-TG-11)" if self._due(view, task) else ""

    def step(self, project_id: str) -> list[dict[str, Any]]:
        """One round, before the scheduler's: freeze the criteria of a critical build task, then (a later instant) add its candidates."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            due = [t.entity_id for t in view.projections("task") if t.data.get("project_id") == project_id and self._due(view, t)]
        out = []
        for task_id in sorted(due):
            try:
                out.append(self.open(project_id, task_id))
            except (PreconditionFailed, Conflict) as e:
                out.append({"action": "WAITING", "task": task_id, "reason": str(e)})
        return out

    def open(self, project_id: str, task_id: str) -> dict[str, Any]:
        """Freeze the group of this task, or add its candidates once the criteria are frozen."""
        gid, now = f"NV-{task_id}", _iso(self.clock())
        with self.engine.store.read() as u:
            view = ReadView(u)
            task, rec = view.projection("task", task_id), _group(view, project_id, f"NV-{task_id}")
            if task is None or task.data.get("project_id") != project_id or not self._due(view, task):
                raise PreconditionFailed(f"task {task_id} is not an unstarted critical build task of this project (FR-TG-11)")
            data = thaw(task.data)
            crit = frozen_criteria(view, project_id, task_id, data, phase=self.enabled_phase)
            existing = _of_group(view, gid)
        if not crit.get("obligations"):
            raise PreconditionFailed(f"SR-19: no mandatory obligation to compare candidates of {task_id} by: the design in force names none")
        if rec is None:
            if existing:
                raise Conflict(f"SR-19: candidates of {gid} existed before the selection criteria were frozen")
            body = {"group_id": gid, "spec_task": task_id, "n": self.n, "criteria": crit, "metrics": self.metrics, "budget": data["budget"],
                    "digest": record_digest({"criteria": crit, "metrics": self.metrics}), "frozen_at": now}
            self.engine.put_record(GROUP, stable_id("art", f"{GROUP}:{project_id}:{gid}"), body, project_id=project_id, actor=dict(CONTROLLER),
                                   idempotency_key="freeze")
            return {"action": "FROZEN", "task": task_id, "group": gid}
        if rec.data["digest"] != record_digest({"criteria": crit, "metrics": thaw(rec.data["metrics"])}):
            raise Conflict(f"SR-19: what the candidates of {gid} must pass changed after it was frozen; the task has to be planned again")
        if now <= rec.data["frozen_at"]:
            return {"action": "WAITING", "task": task_id, "reason": "the criteria are frozen; the candidates come after that instant"}
        ids = [stable_id("tsk", f"{gid}:{no}") for no in range(1, rec.data["n"] + 1)]
        base = {k: data[k] for k in SPEC if k in data}
        items = [("task", t, {**base, "budget": thaw(rec.data["budget"]), "attempt": 0, "created_at": now,
                              "client_ref": f"{data.get('client_ref', task_id)}-v{no}",
                              "nversion_group": {"group_id": gid, "candidate_no": no, "n": rec.data["n"]}}) for no, t in enumerate(ids, 1)]

        def patches(u: Any) -> list[tuple[str, str, Mapping[str, Any]]]:
            v = ReadView(u)
            if not self._due(v, spec := v.projection("task", task_id)):
                raise Conflict(f"task {task_id} was started or replaced meanwhile")
            return [("task", task_id, {"cancel_requested": True, "cancel_reason": f"replaced by the candidates of {gid}"}),
                    *_rewire(v, project_id, {spec.entity_id}, ids)]
        self.engine.create_many(items, project_id=project_id, actor=dict(CONTROLLER), idempotency_key="candidates", scope_id=rec.entity_id,
                                request_digest=rec.data["digest"], patches=patches)
        return {"action": "OPENED", "task": task_id, "group": gid, "candidates": ids}


def _rewire(view: Any, project_id: str, old: set[str], new: Sequence[str]) -> list[tuple[str, str, Mapping[str, Any]]]:
    """What waits for one of `old` waits for `new` instead (its place in the list kept). A task that began has its start already."""
    out = []
    for t in view.projections("task"):
        deps = list(t.data.get("depends_on") or ())
        if t.data.get("project_id") == project_id and t.state in UNSTARTED and set(deps) & old:
            out.append(("task", t.entity_id, {"depends_on": list(dict.fromkeys(x for d in deps for x in (new if d in old else [d])))}))
    return out


def _spent(view: Any, task_id: str) -> float:
    """What the runs of this task cost, from the budget accounts."""
    accounts = (budget_account(view, "run", r.entity_id) for r in view.projections("execution_run") if r.data.get("task_id") == task_id)
    return round(sum(float((a.get("spent") or {}).get("cost_usd") or 0) for a in accounts if a), 6)


def select_candidate(selection: Mapping[str, Any], *, evidence: Mapping[str, Mapping[str, Any]], phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """The selection with the DERIVED `selected` and `outcome` (SR-19) in place of whatever it says itself. A selection that is not valid as a
    whole is refused: criteria frozen after a candidate, unequal budgets, a shared workspace, evidence that is not in the store, no frozen
    obligation set."""
    if phase < PHASE:
        raise PreconditionFailed(f"N-version selection is available from phase {PHASE} (runtime phase {phase})", rule="SR-19")
    win, outcome, errors = derive_selection(selection, evidence)
    if errors:
        raise PreconditionFailed("; ".join(errors), rule="SR-19")
    return {**{k: v for k, v in selection.items() if k != "selected"}, "outcome": outcome, **({} if win is None else {"selected": win})}


class Selector:
    """The selection of one project's groups, with the integration controller's own readers: `evidence(task)` (rows of the signed store with
    their status; FR-TG-13: only what the controller itself observed counts), `obligations(task)` (the verification outcome) and `measure(commit)` (sizes of a commit that is in the repository host, or
    None while it is not)."""

    def __init__(self, engine: Any, *, clock: Callable[[], str], evidence: Callable[[str], list], obligations: Callable[[str], Any],
                 measure: Callable[[str], Mapping[str, float] | None], waits: Any = None):
        self.engine, self.clock, self.evidence, self.obligations = engine, clock, evidence, obligations
        self.measure, self.waits = measure, waits

    def gate(self, project_id: str, task_id: str) -> dict[str, Any] | None:
        """What the merge request of this task has to do with its group: None (no group, or it won) or the action that keeps it out."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            t = view.projection("task", task_id)
            g = thaw((t.data.get("nversion_group") if t is not None else None) or {})
            if not g:
                return None
            won, tasks = winner(view, project_id, g["group_id"]), _of_group(view, g["group_id"])
        if won is None:
            if self.engine.deployed_phase < PHASE:
                return {"action": "WAITING", "reason": f"a candidate of {g['group_id']} is not merged below phase {PHASE} (FR-TG-11)"}
            if busy := [x.entity_id for x in tasks if x.state not in ENDED]:
                return {"action": "WAITING", "reason": f"candidates of {g['group_id']} are still at work: {busy}", "task_bounded": True}
            try:
                out = self.select(project_id, g["group_id"])
            except PreconditionFailed as e:
                return {"action": "WAITING", "reason": f"no candidate of {g['group_id']} can be selected: {e.detail}"}
            if (won := out.get("winner")) is None:
                return {"action": "WAITING", **out}
        return None if won == task_id else {"action": "NOT_SELECTED", "reason": f"candidate {won} of {g['group_id']} was selected (SR-19)"}

    def select(self, project_id: str, group_id: str) -> dict[str, Any]:
        """Derive and record the selection. {"winner": task id} or {"reason": ...} while it waits for a commit or for the owner."""
        sel, evidence, tasks, version = self._facts(project_id, group_id)
        if absent := [c["task_id"] for c in sel["candidates"] if c["mandatory_pass"] and c["metrics"] is None]:
            return {"reason": f"the commits of {absent} are not in the repository host yet: nothing measured"}
        for c in sel["candidates"]:
            c["metrics"] = c["metrics"] or {}
        done = select_candidate(sel, evidence=evidence, phase=self.engine.deployed_phase)
        no, asked = done.get("selected"), None
        if done["outcome"] == "HUMAN_TIEBREAK":
            no, asked = self._tiebreak(project_id, group_id, done, evidence)
            if no is None:
                return {"reason": asked, "owner_ask": True}
        win = None if no is None else next(c["task_id"] for c in done["candidates"] if c["candidate_no"] == no)
        self._record(project_id, group_id, done, win, asked, tasks, version)
        return {"winner": win} if win else {"reason": f"no candidate of {group_id} passes every frozen obligation (NONE_ACCEPTABLE)"}

    def _facts(self, project_id: str, group_id: str) -> tuple[dict, dict, list, int]:
        with self.engine.store.read() as u:
            view = ReadView(u)
            rec, prior = _group(view, project_id, group_id), _selection(view, project_id, group_id)
            tasks = [t for t in _of_group(view, group_id) if t.data.get("project_id") == project_id]
            if rec is None or rec.version != 1:
                raise PreconditionFailed(f"SR-19: the criteria of {group_id} were never frozen, or changed after that", rule="SR-19")
            if len(tasks) != rec.data["n"]:
                raise PreconditionFailed(f"SR-19: {group_id} has {len(tasks)} candidates, not {rec.data['n']}", rule="SR-19")
            now = {t.entity_id: record_digest({"criteria": frozen_criteria(view, project_id, t.entity_id, thaw(t.data), phase=self.engine.deployed_phase),
                                               "metrics": thaw(rec.data["metrics"])}) for t in tasks if t.state == "SUCCEEDED"}
            spent = {t.entity_id: _spent(view, t.entity_id) for t in tasks}
            spec = view.projection("task", rec.data["spec_task"])
        if changed := sorted(t for t, d in now.items() if d != rec.data["digest"]):
            raise PreconditionFailed(f"SR-19: what {changed} must pass changed after the criteria were frozen", rule="SR-19")
        evidence: dict[str, dict] = {}
        cands = []
        for t in tasks:
            tid, commit = t.entity_id, (t.data.get("verification_job") or {}).get("candidate")
            rows, seen = [], None
            if t.state == "SUCCEEDED" and commit:
                seen = self.measure(commit)
                rows = self.evidence(tid)
                own = thaw(t.data.get("obligation_set") or {})
                channel = {o.get("evidence_id"): o.get("channel") for o in own.get("observed") or ()}
                facts = None if seen is None else {**seen, "spent_usd": spent[tid]}
                for r in rows:
                    if r["id"] in evidence:
                        raise PreconditionFailed(f"SR-19: evidence {r['id']} is cited by two candidates", rule="SR-19")
                    evidence[r["id"]] = {"current": r.get("current") is True, "signed": r.get("outcome") is not None, "candidate": r.get("candidate"),
                                         "obligation_id": r["obligation_id"], "outcome": r.get("outcome"),
                                         "channel": channel.get(r["id"]) or "UNKNOWN", "metrics": facts or {}}
            passed = bool(rows) and getattr(self.obligations(tid), "outcome", None) == "PASS"
            if not passed:
                rows = []                                   # nothing of a candidate that is not verified is compared
            names = [m["name"] for m in rec.data["metrics"]]
            cands.append({"candidate_no": t.data["nversion_group"]["candidate_no"], "task_id": tid, "candidate_ref": commit or "",
                          "created_at": t.data["created_at"], "budget_usd": t.data["budget"]["cost_usd"], "spent_usd": spent[tid],
                          "workspace": f"projects/{project_id}/inc/{tid}", "mandatory_pass": passed,
                          "metrics": {} if not passed else None if seen is None else {k: v for k, v in facts.items() if k in names},
                          "evidence_ids": [r["id"] for r in rows]})
        crit = {"digest": rec.data["digest"], "frozen_at": rec.data["frozen_at"], "mandatory_obligations": sorted(rec.data["criteria"]["obligations"]),
                "metrics": thaw(rec.data["metrics"])}
        sel = {"artifact_type": "NVersionSelection", "schema_version": "1.0.0-draft.3", "project_id": project_id,
               "version": 1 + (0 if prior is None else prior.version), "created_at": self.clock(), "produced_by": {"principal": dict(CONTROLLER)},
               "group_id": group_id, "subject": "IMPLEMENTATION", "spec_refs": thaw(spec.data["requirement_refs"]), "n": rec.data["n"],
               "activation": {"reason": "RISK_HIGH", "approved_by_policy": True}, "criteria": crit, "candidates": cands}
        return sel, evidence, tasks, 0 if prior is None else prior.version

    def _tiebreak(self, project_id: str, group_id: str, sel: Mapping[str, Any], evidence: Mapping) -> tuple[int | None, str]:
        """The owner's choice between candidates that are equal by the frozen metrics: GRANTED takes the one the question names, DENIED leaves
        the next one. (candidate_no, approval id) or (None, why it waits)."""
        def ends(cs: list) -> str:
            return derive_selection({**sel, "candidates": cs}, evidence)[1]
        fit = [c for c in sel["candidates"] if ends([c]) == "SELECTED"]
        top = [c for c in fit if all(ends([c, o]) == "HUMAN_TIEBREAK" or derive_selection({**sel, "candidates": [c, o]}, evidence)[0] == c["candidate_no"]
                                     for o in fit if o is not c)]
        said = ""
        for i, c in enumerate(top[:-1]):
            if self.waits is None:
                return None, f"the candidates {[x['task_id'] for x in top]} are equal by the frozen metrics and no owner question is composed"
            key = f"nversion:{group_id}:{c['candidate_no']}"
            dec = self.waits.owner_decision(project_id, key)
            if dec is None:
                rest = [x["task_id"] for x in top[i + 1:]]
                why = (f"candidates of a critical component are equal by the frozen metrics: {c['task_id']} ({c['candidate_ref'][:12]}) and {rest}. "
                       f"GRANTED takes {c['task_id']} into the product; DENIED leaves it out")
                self.waits.escalate(project_id, key, why, details={"group": group_id, "candidate": c["candidate_ref"]}, hold=False, deny_ends=True)
                return None, why
            said = dec[1]
            if self.waits.owner_granted(project_id, key):
                return c["candidate_no"], said
        return top[-1]["candidate_no"], said

    def _record(self, project_id: str, group_id: str, sel: Mapping[str, Any], win: str | None, approval: str | None, tasks: list, version: int) -> None:
        body = {**sel, "candidates": [{k: v for k, v in c.items() if k != "candidate_ref"} for c in sel["candidates"]]}
        k5().validate("artifacts/nversion-selection.schema.json", body)
        rid = stable_id("art", f"{SELECTION}:{project_id}:{group_id}")
        with self.engine.store.read() as u:
            prior = ReadView(u).projection(f"record:{SELECTION}", rid)
        if win is None and prior is not None and thaw(prior.data["selection"])["candidates"] == body["candidates"]:
            return                                          # said already; nothing of it changed
        states = {t.entity_id: (t.state, (t.data.get("verification_job") or {}).get("candidate")) for t in tasks}

        def then(ctx: Any) -> None:
            for tid, was in states.items():                 # decided on these candidates, not on one that moved meanwhile
                t = ctx.view.projection("task", tid)
                if (t.state, (t.data.get("verification_job") or {}).get("candidate")) != was:
                    raise Conflict(f"candidate {tid} changed while {group_id} was decided: decide again")
            if win is None:
                return
            lost = [("task", tid, {"cancel_requested": True, "cancel_reason": f"{win} was selected in {group_id}"}) for tid, (state, _c) in states.items()
                    if state == "FAILED_TERMINAL"]
            for _m, tid, patch in [*lost, *_rewire(ctx.view, project_id, set(states), [win])]:
                t = ctx.view.projection("task", tid)
                ctx.put_entity("task", tid, t.state, {**thaw(t.data), **patch}, t.version)
        self.engine.put_record(SELECTION, rid, {"group_id": group_id, "winner": win, "approval": approval, "selection": body,
                                                "commits": {c["task_id"]: c["candidate_ref"] for c in sel["candidates"]}},
                               project_id=project_id, actor=dict(CONTROLLER), idempotency_key=f"select:{version + 1}", expected_version=version, then=then)


__all__ = ["GROUP", "METRICS", "NVersion", "SELECTION", "Selector", "critical", "frozen_criteria", "not_selected", "select_candidate", "unselected", "winner"]
