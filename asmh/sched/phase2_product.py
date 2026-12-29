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
   OPEN (LLD C13.23: the fixed build is another subject); closing that needs :meth:`ProductValidationService.close_ticket`;
5. an ARCHITECTURE_REDESIGN names the nearest affected decision of the design in force (FR-AC-08, asmh.sched.phase2_adaptation). When
   that decision was adapted, a later build verified since holds the defect again, and a session on it says so, the route is REOPENED
   one ancestor up. MAX_REWORK rounds per owner decision, and a redesign task that ended with the decision unchanged, are the
   owner's: an ESCALATION that holds the project.

Trusted: tickets, sessions, scenarios and routes only as the verification controller committed them for this project
(``committed_writes``: an altered or older projection, a foreign writer or project is refused, never skipped)."""
from __future__ import annotations

from functools import partial
from typing import Any, Callable, Mapping

from asmh.core.api import RUNTIME_PHASE, AsmhError, ReadView, Unavailable, ValidationError, new_id, thaw
from asmh.arch.api import current_design_record, design_record_digest
from asmh.sched import phase2_adaptation as AD
from asmh.sched.design_stage import MAX_REWORK
from asmh.sched.project import is_control_plane_task, open_planning_task
from asmh.verify.api import (DECIDABLE_FINDINGS, MAX_OBSERVATIONS, NOT_A_DEFECT, PHASE2_PRODUCT, SESSION_RECORD, TICKET_RECORD, VERIFICATION_CONTROLLER,
                             Phase2Product, committed_writes, observations, request_test_review, route_work_item, seen,
                             test_signature_of, threat_model)

ROUTE_RECORD = "defect_route"
DESIGN_REVIEW = "signed_design_review"            # a person's signed approval of one design, with its packet (CR-0077)
TICKET_REASON = "DEFECT_TICKET"
ROUTE_TASKS = {"IMPLEMENTATION_REPAIR": "PLANNING", "ARCHITECTURE_REDESIGN": "DESIGN", "RESEARCH": "RESEARCH",
               "REQUIREMENT_CLARIFICATION": "ELICITATION", "OBLIGATION_REPAIR": None}
REDESIGN = "ARCHITECTURE_REDESIGN"
ENDED = ("SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL")
JOB, EVERY_S = "product_defects", 30.0


def product_phase(cp: Any) -> int:
    p = getattr(cp, "deployed_phase", None)
    return RUNTIME_PHASE if p is None else int(p)


def compose(cp: Any) -> Phase2Product | None:
    """The phase 2 part of product validation on ``cp``, or None before phase 2 (phase 1 behaviour unchanged)."""
    if product_phase(cp) < PHASE2_PRODUCT:
        return None
    return Phase2Product(cp.engine, cp.clock.iso, human_roles=cp.directory.human_roles,
                         protected_store_of=lambda pid: cp.protected_store_of(pid) if cp.protected_store_of else None,
                         versions_of=partial(versions_in_force, cp), design_review_of=partial(signed_design_review, cp),
                         timings_of=lambda pid: cp.calibration_ports.get(pid))


def versions_in_force(cp: Any, project_id: str) -> dict | None:
    """The versions a decision about a finding holds for (CR-0077): the design's with its digest, those of the requirements it was compiled from, and the digest of
    the requirements that the QA person's signature on the manifest names too, by which the verification service checks it (V-WDD-02)."""
    comp = cp._compilation(project_id)
    if not comp:
        return None
    with cp.store.read() as u:
        said, design = threat_model.requirements_digest(ReadView(u), project_id), current_design_record(ReadView(u), project_id)
    return {"design": comp["version"], "design_digest": design_record_digest(design.data), "requirements": [dict(r) for r in comp["requirement_versions"]], "requirements_digest": said}


def signed_design_review(cp: Any, project_id: str) -> dict | None:
    """The signed approval of the design in force, for the verification service, which checks it itself (None: nobody signed one)."""
    with cp.store.read() as u:
        view = ReadView(u)
        design = current_design_record(view, project_id)
        digest = design_record_digest(design.data) if design is not None else None
        kept = next((p for p in view.projections(f"record:{DESIGN_REVIEW}") if p.data.get("project_id") == project_id
                     and p.data["design"] == design.entity_id and p.data["digest"] == digest), None) if digest else None
        return thaw(kept.data["proof"]) if kept is not None else None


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
               obligation_id: str | None = None, basis: str | None = None, signed: str | None = None, proof: Mapping | None = None) -> dict:
        """A human's decision on a PROPOSED scenario. ACCEPT names the criterion of an APPROVED requirement (its version in force
        is read here, never taken from the caller) and an obligation of the current design that covers it."""
        requirement, no_defect = None, {}
        if decision == NOT_A_DEFECT:
            if why := self.not_dismissible(scenario_id):
                raise ValidationError(f"CR-0077: {why}")
            if basis not in {b["ref"] for b in self.bases()}:
                raise ValidationError(f"CR-0077: {basis!r} is no criterion of an approved requirement and no interface of the design in force")
            no_defect = {"versions": self.phase2.versions_of(self.pid), "basis": basis, "observed": self.observed(scenario_id),
                         "covers": [o["seen"] for o in self.covers(scenario_id)], "signed": signed, "proof": proof}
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
                                                  obligation_id=obligation_id, requirement=requirement, **no_defect)

    # what a person needs to call a finding no defect (CR-0077), all of it read from the committed records
    def bases(self) -> list[dict]:
        """What can make the observed behaviour right: a criterion of an APPROVED requirement or an interface of the design in force."""
        design = self.cp._compilation(self.pid) or {}
        return [{"ref": c, "kind": "criterion"} for c in sorted(self.cp._approved_criteria(self.pid))] + [
            {"ref": str(i["id"]), "kind": "interface"} for i in design.get("interfaces") or ()]

    def observed(self, scenario_id: str) -> dict:
        """The candidates and the sessions (with the digest of their signed evidence) that showed the finding."""
        records = {d["record"]["session"]: d["record"] for _rid, _v, d in self._view(lambda v: self._committed(v, SESSION_RECORD))}
        ids = [o["session"] for t in self._of(scenario_id) for o in t["record"]["occurrences"] if o["session"] in records]
        return {"sessions": [{"session": s, "evidence": records[s]["evidence_digest"], "candidate": records[s]["binding"]["artifact"]} for s in dict.fromkeys(ids)]}

    def covers(self, scenario_id: str) -> list[dict]:
        """Every observation of the finding on record, each once: what a person is shown, and all that their decision covers (CR-0077)."""
        out: dict[str, dict] = {}
        for t in self._of(scenario_id):
            r = t["record"]
            for o in (o for repro in (r["reproduction"], *(x.get("reproduction") for x in r["occurrences"])) for o in observations(repro)):
                if o:
                    out.setdefault(d := seen(r["class"], r.get("where"), o), {"seen": d, "class": r["class"], "where": r.get("where"), "steps": o})
        return list(out.values())

    def not_dismissible(self, scenario_id: str) -> str:
        """Why this finding cannot be called no defect now ('' = it can): while the session that showed it last also failed something mandatory
        (a start, a journey, a check, a comparison), that is repaired first, so no genuine defect is explained away beside it."""
        sessions = self.observed(scenario_id)["sessions"]
        if not sessions:
            return "no recorded session shows this finding"
        if not 0 < (n := len(self.covers(scenario_id))) <= MAX_OBSERVATIONS:
            return f"it was observed in {n} different ways, and a person decides about 1 to {MAX_OBSERVATIONS}: the product is repaired"
        last = sessions[-1]["session"]
        bad = sorted({f"{t['record']['class']} {t['record'].get('where')}" for t in self.tickets().values() if t["record"].get("mandatory", True)
                      and t["record"]["class"] not in DECIDABLE_FINDINGS and any(o["session"] == last for o in t["record"]["occurrences"])})
        return f"the same session also failed what is mandatory, which is repaired first: {'; '.join(bad[:5])}" if bad else ""

    def _of(self, scenario_id: str) -> list[dict]:
        return [t for t in self.tickets().values() if t["record"].get("regression_test") == scenario_id]

    def withdraw(self, scenario_id: str, principal: Mapping, *, reason: str) -> dict:
        """CR-0068. Whether the defect is closed is read from the committed tickets and sessions, never taken from the caller: a person
        closed its ticket, or a later PASS session of another build showed that it did not recur (the ticket of the defective build
        itself stays OPEN then, LLD C13.23), or a later build no longer offers what the test acts on and passed everything else."""
        sessions = sorted((d for _rid, _v, d in self._view(lambda v: self._committed(v, SESSION_RECORD))), key=lambda d: d["order"])
        mine = [t for t in self.tickets().values() if t["record"].get("regression_test") == scenario_id]
        closed = bool(mine) and all(t["status"] == "CLOSED" or self._fix(t, sessions) is not None or self._fix(t, sessions, removed=True) is not None
                                   for t in mine)
        return self.phase2.suite(self.pid).withdraw(scenario_id, principal, reason=reason, defect="CLOSED" if closed else "OPEN" if mine else None)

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
            try:
                out += self._admission(suite, store, sid, e)
            except Unavailable:
                raise
            except AsmhError as x:                          # one scenario's refusal keeps none of the others and no route waiting
                out.append({"action": "WAITING", "scenario": sid, "reason": f"{type(x).__name__}: {str(x)[:300]}"})
        return out

    def _admission(self, suite: Any, store: Any, sid: str, e: Any) -> list[dict]:
        if e.status == "REVIEWED":
            if self.cp._compilation(self.pid) is None:
                return [{"action": "WAITING", "scenario": sid, "reason": "no valid design is in force"}]
            gone = self._gone(e.review)
            if gone:
                suite.reopen(sid, gone)
                return [{"action": "SCENARIO_ASKED_AGAIN", "scenario": sid, "reason": gone}]
            suite.submit(store, sid, obligation=self.cp._obligation(self.pid, e.review["obligation_id"]),
                         approved_criteria=self.cp._approved_criteria(self.pid),
                         request_review=lambda h, rec: request_test_review(self.cp.approvals, self.cp.store, self.pid, store, h))
            return [{"action": "TEST_REVIEW_REQUESTED", "scenario": sid, "approval": suite.entries[sid].approval}]
        a = self._view(lambda v: v.projection("approval", str(e.approval)))
        rec = None if a is None or a.data.get("project_id") != self.pid else {**thaw(a.data), "id": a.entity_id, "state": a.state}
        now = suite.bind_review(store, sid, rec, partial(self._signature, store))
        return [] if now == "SUBMITTED" else [{"action": {"REVIEWED": "TEST_REVIEW_LAPSED"}.get(now, now), "scenario": sid}]

    def _signature(self, store: Any, handle: str) -> dict | None:
        """The owner's signed yes to this test in the log, for the verification controller's service (CR-0093, DEC28-01)."""
        facts = store.review_facts(VERIFICATION_CONTROLLER, handle, purpose="TEST_REVIEW binding of a regression scenario (FR-VR-06)")
        return self._view(lambda v: test_signature_of(v, self.pid, facts))

    def _gone(self, review: Mapping) -> str:
        """What the acceptance bound the test to and is not in force any more ('' = all of it still is)."""
        ob, criterion, req = self.cp._obligation(self.pid, review["obligation_id"]), review["criterion"], review["requirement"]
        if ob is None or criterion not in (ob.get("criteria") or ()):
            return f"obligation {review['obligation_id']} of the current design does not cover {criterion} any more"
        now = self._view(lambda v: v.projection("requirement", str(req["id"])))
        if criterion not in set(self.cp._approved_criteria(self.pid)) or now is None or now.data.get("version", now.version) != req["version"]:
            return f"criterion {criterion} is not in version {req['version']} of an approved requirement any more"
        return ""

    def _triage(self, tickets: Mapping[str, dict]) -> list[dict]:
        """A SPEC_GAP review is recorded on its K5 ticket (P09 §2.3) once, and NOT_A_DEFECT closes it (CR-0077): found again after the
        versions changed, it is a new defect with a question of its own."""
        suite, out = self.phase2.suite(self.pid), []
        for tid, t in tickets.items():
            said = getattr(suite.entries.get(t["record"]["regression_test"]), "review", None) or {}
            if said.get("decision") == NOT_A_DEFECT and t["status"] == "OPEN":
                rec = {**t["record"], "closed_by_human": dict(said["by"]), "close_reason": f"{NOT_A_DEFECT}: {said['reason']}"}
                self.cp.engine.put_record(TICKET_RECORD, t["rid"], {"ticket_id": tid, "record": rec, "status": "CLOSED", "order": t["order"]},
                                          project_id=self.pid, actor=dict(VERIFICATION_CONTROLLER),
                                          idempotency_key=f"dt-no-defect:{tid}:{t['version']}", expected_version=t["version"])
                out.append({"action": NOT_A_DEFECT, "ticket": tid})
                continue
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

    def _fix(self, ticket: Mapping, sessions: list[dict], removed: bool = False) -> dict | None:
        """The first later PASS session on a build the defect never affected in which its regression check did not recur. ``removed``
        (for a withdrawal only, CR-0068): the first one whose every other check passed and in which that test found nothing to act on."""
        r = ticket["record"]
        order = {s["record"]["session"]: s["order"] for s in sessions}
        seen = [order.get(o.get("session")) for o in r.get("occurrences") or [{"session": r["session"]}]]
        if not seen or None in seen:
            return None                           # an occurrence without its session: nothing can be "later" than it
        for s in sessions:
            q = s["record"]
            subject = (q.get("binding") or {}).get("artifact")
            rest = ((q.get("comparisons") or {}).get("without_regression_replay") or {}).get("verdict") == "PASS"
            verdict, answer = ("UNVERIFIABLE", "NOT_CHECKED") if removed else ("PASS", "NOT_RECURRED")
            if (s["order"] > max(seen) and q.get("verdict") == verdict and (rest or not removed) and q.get("stage") == r["stage"]
                    and subject and subject not in (r.get("affected") or [r["subject"]])
                    and (q.get("regressions") or {}).get(r["regression_test"]) == answer):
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
            again = have is not None and have["status"] != "CLOSED" and have["route"] == w["route"]
            if again and (w["route"] != REDESIGN or not self._recurred(have, r)):
                continue
            if have is None and not r.get("mandatory", True):
                continue
            ad: dict = {}
            if w["route"] == REDESIGN:
                named, wait = self._adaptation(tid, have, r)
                if named is None:
                    out += wait
                    continue
                ad = {"adaptation": named}
            body = {"ticket": tid, "regression_test": r["regression_test"], "class": r["class"], "route": w["route"],
                    "owner": w["owner"], "step": w["step"], "mandatory": bool(r.get("mandatory", True)), "occurrences": seen,
                    "status": "ROUTED" if have is None or have["status"] != "CLOSED" and not again else "REOPENED", "closed_by": None,
                    "report": _report(r), **ad}
            todo.setdefault(ROUTE_TASKS[w["route"]], []).append((tid, have, body))
        for kind, rows in todo.items():
            fresh = [x for x in rows if not self._cited(x[0], x[2])]
            for n, (tid, have, body) in enumerate(rows):
                reasons = [{"type": TICKET_REASON, "id": t, "occurrence": b["occurrences"], "route": b["route"],
                            **({"adaptation": b["adaptation"]} if "adaptation" in b else {})} for t, _h, b in fresh]
                # the task commits in the transaction of the round's first route record
                then = partial(_open, self.pid, kind, reasons) if kind is not None and fresh and n == 0 else None
                out.append({**self._put(tid, have, body, then=then), "task_kind": kind})
        return out

    # ------------------------------------------------------------------ the decision a redesign adapts (FR-AC-08)
    def _tasks(self, view: ReadView, have: Mapping) -> list[Any]:
        """The redesign tasks of the route's round in force."""
        return [t for t in view.projections("task") if t.data.get("project_id") == self.pid and is_control_plane_task(t.data) and any(
            isinstance(x, Mapping) and x.get("type") == TICKET_REASON and x.get("id") == have["ticket"] and x.get("route") == have["route"]
            and x.get("occurrence") == have["occurrences"]
            and (x.get("adaptation") or {}).get("round") == (have.get("adaptation") or {}).get("round")
            for x in t.data.get("reason") or ())]

    def _recurred(self, have: Mapping, ticket: Mapping) -> bool:
        """Whether an open redesign route needs another round: its task is over and changed nothing, or the decision was adapted and a
        build that SUCCEEDED since holds the defect again (a new artifact, seen in a session committed after that build)."""
        def due(view: ReadView) -> bool:
            tasks = self._tasks(view, have)
            if any(t.state not in ENDED for t in tasks):
                return False
            ad = have.get("adaptation")
            if ad is None or not self._adapted(view, have):
                return bool(tasks)
            old, now = ad["design"], AD.current_design_record(view, self.pid)
            built = [t.last_seq for t in view.projections("task") if t.data.get("project_id") == self.pid and t.state == "SUCCEEDED"
                     and t.data.get("kind") in AD.BUILDS and t.last_seq > now.last_seq]
            known = {o.get("subject") for o in ticket["occurrences"][:have["occurrences"]]}
            seqs = {p.data["record"]["session"]: p.last_seq for p in view.projections(f"record:{SESSION_RECORD}")
                    if p.data.get("project_id") == self.pid}
            return bool(built) and old["digest"] != AD.design_record_digest(now.data) and any(
                o.get("subject") not in known and seqs.get(o.get("session"), 0) > min(built)
                for o in ticket["occurrences"][have["occurrences"]:])
        return self._view(due)

    def _adapted(self, view: ReadView, have: Mapping) -> bool:
        return all(AD.adapted(view, self.pid, have, t) for t in AD.targets_of(have))

    def _adaptation(self, tid: str, have: Mapping | None, ticket: Mapping) -> tuple[dict | None, list[dict]]:
        """(the decision to adapt with its round, []) or (None, what the owner is asked)."""
        key = f"defect-route:{tid}"
        w = self.cp.waits.record(self.pid, key) or {}
        gen = int(w.get("generation", 0))
        if w.get("status") == "ESCALATED":
            if self.cp.waits.owner_granted(self.pid, key):
                gen += 1
            elif self.cp.waits.held(self.pid, key):
                return None, []
        done = [] if have is None else [d["adaptation"] for d in self._view(
            lambda v: committed_writes(v, ROUTE_RECORD, have["rid"], self.pid)) if d.get("route") == REDESIGN and d.get("adaptation")]
        rounds = {a["round"] for a in done if a["generation"] == gen}
        changed = have is None or not done or self._view(lambda v: self._adapted(v, have))
        why = "its redesign task ended and the decision it named is unchanged" if rounds and not changed and have["status"] != "CLOSED" \
            else f"it came back after {len(rounds)} redesigns" if len(rounds) >= MAX_REWORK else None
        if why is not None:
            b = self.cp.waits.escalate(self.pid, key, f"product defect {ticket['class']} at {_report(ticket)['where'] or 'a protected check'}: "
                                       f"{why}. The owner decides (GRANT + release: another bounded round of redesign; DENY: it stays held)",
                                       details={"ticket": tid, "rounds": len(rounds)})
            return None, [{"action": "DEFECT_ESCALATED", "ticket": tid, "route": REDESIGN}] \
                if b["action"] in ("WAIT_ESCALATED", "ESCALATION_REASKED") else []

        def named(view: ReadView) -> dict | None:
            prior = have if have is not None and have.get("adaptation") else None
            about = AD.localise(view, self.pid, _report(ticket)) if prior is None else [
                {k: t[k] for k in ("criterion", "interface") if k in t} for t in AD.targets_of(prior)]
            return AD.feedback(view, self.pid, [{**t, "step": AD.next_step(view, self.pid, prior, t)} for t in about])
        ad = self._view(named)
        if ad is None:                                # no readable design: nothing to name, and the commit decides on what there is
            ad = {"design": None, "decisions": []}
        use, go = AD.root_grant(self.cp, self.pid, ad if ad["decisions"] else None, f"product defect {ticket['class']}")
        return ({**ad, "round": 1 + max((a["round"] for a in done), default=0), "generation": gen, **({"root_grant": use} if use else {})}
                if go else None), []

    def _cited(self, ticket_id: str, body: Mapping) -> bool:
        """A task already opened for this ticket, occurrence and route (a crash after the first record of a round)."""
        return self._view(lambda v: any(
            isinstance(x, Mapping) and (x.get("type"), x.get("id"), x.get("occurrence"), x.get("route"), (x.get("adaptation") or {}).get("round"))
            == (TICKET_REASON, ticket_id, body["occurrences"], body["route"], (body.get("adaptation") or {}).get("round"))
            for t in v.projections("task") if t.data.get("project_id") == self.pid for x in t.data.get("reason") or ()))

    def _put(self, tid: str, have: Mapping | None, body: Mapping, then=None) -> dict:
        rid, ver = (new_id("art"), 0) if have is None else (have["rid"], have["version"])
        self.cp.engine.put_record(ROUTE_RECORD, rid, dict(body), project_id=self.pid, actor=dict(VERIFICATION_CONTROLLER),
                                  idempotency_key=f"defect-route:{tid}:{ver}", expected_version=ver,
                                  **({"then": then} if then is not None else {}))
        return {"action": body["status"], "ticket": tid, "route": body["route"]}


def _open(project_id: str, kind: str, reasons: list[dict], ctx: Any) -> None:
    if kind == "DESIGN":
        return AD.open_design(project_id, reasons, ctx)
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
