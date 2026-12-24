"""Phase 2 product validation on the running control plane (S2.8.1, S2.8.3; FR-VR-34, FR-VR-38; LLD C13.23 "Defects and routing",
C13.24 "Cross-version defects (K09)", C13.14).

``compose(cp)`` gives the verification plane's ProductValidation its phase 2 part (:class:`asmh.verify.phase2_product.Phase2Product`)
and ``register_jobs`` adds the ``product_defects`` maintenance job, both only when the control plane's deployed phase
(``ControlPlane.deployed_phase``, default the deployed ``RUNTIME_PHASE``) is 2 or later; otherwise None and nothing.

:class:`ProductDefects` is the verification controller's work on committed defect tickets, idempotent and restart-safe:

1. every ticket has its regression scenario (a crash between the session and its scenario is repaired here);
2. a scenario a human ACCEPTED (:meth:`review`) enters the protected suite as a critical test and its TEST_REVIEW approval is
   requested; it is ADMITTED only when a person granted exactly that body. A denied one is REJECTED;
3. each mandatory OPEN ticket gets one ``record:defect_route`` and a control-plane task of the kind its root cause calls for
   (:data:`ROUTE_TASKS`), opened in the record's own transaction; the task's reason names the tickets, so a ticket is never routed
   twice. A SPEC_GAP triage re-routes the ticket to requirement clarification. OBLIGATION_REPAIR belongs to a human QA: no task;
4. a route CLOSES only on committed evidence: a later PASS session of the ticket's stage, on a build the defect never affected, in
   which its regression check is NOT_RECURRED (the build it was verified fixed in). A passing test suite, a merged task or an
   agent's word closes nothing. A later recurrence REOPENS it with a new task. The ticket of the defective artifact itself stays
   OPEN (LLD C13.23: the fixed build is another subject); closing that needs :meth:`ProductValidationService.close_ticket`.

Trusted: tickets, sessions, scenarios and routes only as the verification controller committed them for this project
(``committed_writes``: an altered or older projection, a foreign writer or project is refused, never skipped)."""
from __future__ import annotations

from functools import partial
from typing import Any, Callable, Mapping

from asmh.core.api import RUNTIME_PHASE, ReadView, Unavailable, ValidationError, new_id, thaw
from asmh.sched.project import open_planning_task
from asmh.verify.api import (PHASE2_PRODUCT, SESSION_RECORD, TICKET_RECORD, VERIFICATION_CONTROLLER,
                             Phase2Product, committed_writes, request_test_review, route_work_item)

ROUTE_RECORD = "defect_route"
TICKET_REASON = "DEFECT_TICKET"
ROUTE_TASKS = {"IMPLEMENTATION_REPAIR": "PLANNING", "ARCHITECTURE_REDESIGN": "DESIGN", "RESEARCH": "RESEARCH",
               "REQUIREMENT_CLARIFICATION": "ELICITATION", "OBLIGATION_REPAIR": None}
JOB, EVERY_S = "product_defects", 30.0


def product_phase(cp: Any) -> int:
    p = getattr(cp, "deployed_phase", None)
    return RUNTIME_PHASE if p is None else int(p)


def compose(cp: Any) -> Phase2Product | None:
    """The phase 2 part of product validation on ``cp``, or None before phase 2 (phase 1 behaviour unchanged)."""
    if product_phase(cp) < PHASE2_PRODUCT:
        return None
    return Phase2Product(cp.engine, cp.clock.iso, human_roles=cp.directory.human_roles,
                         protected_store_of=lambda pid: cp.protected_store_of(pid) if cp.protected_store_of else None)


def register_jobs(cp: Any, project_id: str, jobs: Any) -> None:
    if product_phase(cp) >= PHASE2_PRODUCT:
        jobs.register(JOB, EVERY_S, lambda: len(ProductDefects(cp, project_id).step()))


class ProductDefects:
    def __init__(self, cp: Any, project_id: str):
        part = compose(cp)
        if part is None:
            raise Unavailable(f"product defect routing is a phase {PHASE2_PRODUCT} capability")
        self.cp, self.pid, self.phase2 = cp, project_id, part

    # ------------------------------------------------------------------ committed facts
    def _view(self, fn: Callable[[ReadView], Any]) -> Any:
        with self.cp.store.read() as u:
            return fn(ReadView(u))

    def _committed(self, view: ReadView, record_type: str) -> list[tuple[str, int, dict]]:
        return [(p.entity_id, p.version, committed_writes(view, record_type, p.entity_id, self.pid)[-1])
                for p in view.projections(f"record:{record_type}") if p.data.get("project_id") == self.pid]

    def tickets(self) -> dict[str, dict]:
        """{ticket id: {rid, version, status, order, record}} as committed."""
        rows = self._view(lambda v: self._committed(v, TICKET_RECORD))
        return {d["ticket_id"]: {"rid": rid, "version": ver, **{k: d[k] for k in ("status", "order", "record")}}
                for rid, ver, d in sorted(rows, key=lambda x: x[2]["order"])}

    def routes(self) -> dict[str, dict]:
        return {d["ticket"]: {**d, "rid": rid, "version": ver} for rid, ver, d in
                self._view(lambda v: self._committed(v, ROUTE_RECORD))}

    # ------------------------------------------------------------------ the human review of a scenario
    def review(self, scenario_id: str, principal: Mapping, *, decision: str, reason: str, criterion: str | None = None,
               obligation_id: str | None = None) -> dict:
        """A human's decision on a PROPOSED scenario. ACCEPT names the criterion of an APPROVED requirement (its version in force
        is read here, never taken from the caller) and an obligation of the current design that covers it."""
        requirement = None
        if decision == "ACCEPT":
            if criterion not in set(self.cp._approved_criteria(self.pid)):
                raise ValidationError(f"criterion {criterion!r} is not in an APPROVED requirement of this project")
            ob = self.cp._obligation(self.pid, str(obligation_id))
            if ob is None or criterion not in (ob.get("criteria") or ()):
                raise ValidationError(f"obligation {obligation_id!r} of the current design does not cover {criterion}")
            rid = str(criterion).partition(".")[0]
            p = self._view(lambda v: v.projection("requirement", rid))
            requirement = {"id": rid, "version": p.data.get("version", p.version)}
        return self.phase2.suite(self.pid).review(scenario_id, principal, decision=decision, reason=reason, criterion=criterion,
                                                  obligation_id=obligation_id, requirement=requirement)

    # ------------------------------------------------------------------ one round
    def step(self) -> list[dict]:
        tickets = self.tickets()
        out = [{"action": "SCENARIO_PROPOSED", "scenario": s} for s in
               self.phase2.propose(self.pid, [t["record"] for t in tickets.values()])]
        out += self._admissions()
        out += self._triage(tickets)
        return out + self._route(self.tickets())

    def _admissions(self) -> list[dict]:
        store = self.cp.protected_store_of(self.pid) if self.cp.protected_store_of else None
        suite, out = self.phase2.suite(self.pid), []
        for sid, e in sorted(suite.entries.items()):
            if e.status not in ("REVIEWED", "SUBMITTED"):
                continue
            if store is None:
                out.append({"action": "WAITING", "scenario": sid, "reason": "no protected test store is composed (fail closed)"})
                continue
            if e.status == "REVIEWED":
                ob = self.cp._obligation(self.pid, e.review["obligation_id"])
                if ob is None:
                    out.append({"action": "WAITING", "scenario": sid,
                                "reason": f"obligation {e.review['obligation_id']} is not in the current design"})
                    continue
                suite.submit(store, sid, obligation=ob, approved_criteria=self.cp._approved_criteria(self.pid),
                             request_review=lambda h, rec: request_test_review(self.cp.approvals, self.cp.store, self.pid, store, h))
                out.append({"action": "TEST_REVIEW_REQUESTED", "scenario": sid, "approval": suite.entries[sid].approval})
                continue
            a = self._view(lambda v: v.projection("approval", str(e.approval)))
            rec = None if a is None or a.data.get("project_id") != self.pid else {**thaw(a.data), "id": a.entity_id, "state": a.state}
            now = suite.bind_review(store, sid, rec)
            if now != "SUBMITTED":
                out.append({"action": {"REVIEWED": "TEST_REVIEW_LAPSED"}.get(now, now), "scenario": sid})
        return out

    def _triage(self, tickets: Mapping[str, dict]) -> list[dict]:
        """A SPEC_GAP review is recorded on its K5 ticket (P09 §2.3) once."""
        suite, out = self.phase2.suite(self.pid), []
        for tid, t in tickets.items():
            tri = suite.triage(t["record"]["regression_test"])
            if tri is None or t["record"].get("triage") == tri:
                continue
            rec = {**t["record"], "triage": tri}
            self.cp.engine.put_record(TICKET_RECORD, t["rid"], {"ticket_id": tid, "record": rec, "status": t["status"],
                                                                "order": t["order"]},
                                      project_id=self.pid, actor=dict(VERIFICATION_CONTROLLER),
                                      idempotency_key=f"dt-triage:{tid}:{t['version']}", expected_version=t["version"])
            out.append({"action": "TRIAGED", "ticket": tid, "class": tri["class"]})
        return out

    def _fix(self, ticket: Mapping, sessions: list[dict]) -> dict | None:
        """The first later PASS session on a build the defect never affected in which its regression check did not recur."""
        r = ticket["record"]
        order = {s["record"]["session"]: s["order"] for s in sessions}
        seen = [order.get(o.get("session")) for o in r.get("occurrences") or [{"session": r["session"]}]]
        if not seen or None in seen:
            return None                           # an occurrence without its session: nothing can be "later" than it
        for s in sessions:
            q = s["record"]
            subject = (q.get("binding") or {}).get("artifact")
            if (s["order"] > max(seen) and q.get("verdict") == "PASS" and q.get("stage") == r["stage"]
                    and subject and subject not in (r.get("affected") or [r["subject"]])
                    and (q.get("regressions") or {}).get(r["regression_test"]) == "NOT_RECURRED"):
                return {"session": q["session"], "subject": subject}
        return None

    def _route(self, tickets: Mapping[str, dict]) -> list[dict]:
        sessions = sorted((d for _rid, _v, d in self._view(lambda v: self._committed(v, SESSION_RECORD))), key=lambda d: d["order"])
        routes, out, todo = self.routes(), [], {}
        for tid, t in tickets.items():
            r, have = t["record"], routes.get(tid)
            w = route_work_item(r, triage=r.get("triage"))
            seen = len(r.get("occurrences") or [1])
            if t["status"] == "CLOSED":                       # a human closed it on the same artifact (K09, RV16-APV-c)
                if have is not None and have["status"] != "CLOSED":
                    out.append(self._put(tid, have, {**_kept(have), "status": "CLOSED",
                                                     "closed_by": {"session": r.get("closed_by"), "subject": r["subject"]}}))
                continue
            fix = self._fix(t, sessions)
            if fix is not None:
                if have is not None and have["status"] != "CLOSED":
                    out.append(self._put(tid, have, {**_kept(have), "status": "CLOSED", "closed_by": fix}))
                continue
            if have is not None and have["status"] != "CLOSED" and have["route"] == w["route"]:
                continue
            if have is None and not r.get("mandatory", True):
                continue
            body = {"ticket": tid, "regression_test": r["regression_test"], "class": r["class"], "route": w["route"],
                    "owner": w["owner"], "step": w["step"], "mandatory": bool(r.get("mandatory", True)), "occurrences": seen,
                    "status": "ROUTED" if have is None or have["status"] != "CLOSED" else "REOPENED", "closed_by": None,
                    "report": _report(r)}
            todo.setdefault(ROUTE_TASKS[w["route"]], []).append((tid, have, body))
        for kind, rows in todo.items():
            fresh = [x for x in rows if not self._cited(x[0], x[2])]
            for n, (tid, have, body) in enumerate(rows):
                reasons = [{"type": TICKET_REASON, "id": t, "occurrence": b["occurrences"], "route": b["route"]} for t, _h, b in fresh]
                # the task commits in the transaction of the round's first route record
                then = partial(_open, self.pid, kind, reasons) if kind is not None and fresh and n == 0 else None
                out.append({**self._put(tid, have, body, then=then), "task_kind": kind})
        return out

    def _cited(self, ticket_id: str, body: Mapping) -> bool:
        """A task already opened for this ticket, occurrence and route (a crash after the first record of a round)."""
        return self._view(lambda v: any(
            isinstance(x, Mapping) and (x.get("type"), x.get("id"), x.get("occurrence"), x.get("route"))
            == (TICKET_REASON, ticket_id, body["occurrences"], body["route"])
            for t in v.projections("task") if t.data.get("project_id") == self.pid for x in t.data.get("reason") or ()))

    def _put(self, tid: str, have: Mapping | None, body: Mapping, then=None) -> dict:
        rid, ver = (new_id("art"), 0) if have is None else (have["rid"], have["version"])
        self.cp.engine.put_record(ROUTE_RECORD, rid, dict(body), project_id=self.pid, actor=dict(VERIFICATION_CONTROLLER),
                                  idempotency_key=f"defect-route:{tid}:{ver}", expected_version=ver,
                                  **({"then": then} if then is not None else {}))
        return {"action": body["status"], "ticket": tid, "route": body["route"]}


def _open(project_id: str, kind: str, reasons: list[dict], ctx: Any) -> None:
    open_planning_task(ctx, project_id, kind, reason=reasons)


def _kept(have: Mapping) -> dict:
    return {k: v for k, v in have.items() if k not in ("rid", "version", "project_id")}


def _report(ticket: Mapping) -> dict:
    """What a planning, design, research or elicitation agent may see of the defect (FR-VR-39): its class, criteria and, for a
    defect exploration found with synthetic input, the place and the public steps. A failed QA journey or check is named by its
    criteria only: its id, steps and expected values are protected."""
    found = ticket["class"] not in ("JOURNEY_FAILED", "CHECK_FAILED")
    steps = []
    for s in (ticket.get("reproduction") or []) if found else []:
        a = s.get("action") if isinstance(s, Mapping) and isinstance(s.get("action"), Mapping) else s
        if isinstance(a, Mapping):
            steps.append({k: a[k] for k in ("op", "page", "control", "name", "command", "fn", "args", "stdin", "body") if k in a})
    return {"stage": ticket["stage"], "criteria": list(ticket.get("criteria") or []),
            "where": ticket.get("where") if found else None, "steps": steps[:20]}


__all__ = ["JOB", "ProductDefects", "ROUTE_RECORD", "ROUTE_TASKS", "TICKET_REASON", "compose", "product_phase", "register_jobs"]
