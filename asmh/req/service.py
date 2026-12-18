"""RequirementsService: commits C06 records through the transition engine (S1.7.1-S1.7.5, S1.16.9, S1.17.7).

The service never writes a projection directly: entities are created with `engine.create`, data changes are
`engine.record_data` events and state changes are K2 transitions (Q01, Q06, T07), whose guards are re-evaluated in
the committing transaction (C06 registers REQUIREMENT_GUARDS; other predicates belong to their owners). Approvals
(C04, workstream B) and verification jobs (C13, workstream D) are reached through the ports below; the in-transaction
`approval.request(SPEC)` effect of Q01 receives the binding and the assumptions to acknowledge in the command payload.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import Command, Conflict, NotFound, PolicyDenied, TransitionEngine, ValidationError, new_id, record_digest, thaw
from asmh.req import intake, records
from asmh.req.review import apply_quality_review, review_rounds, stakeholder_map_digest, stakeholder_map_problems

ACTOR = {"id": "asmh-requirements", "kind": "service"}


class ApprovalPort(Protocol):
    def request(self, kind: str, subject: Mapping[str, Any], *, binds_digest: str, requested_by: str,
                must_acknowledge: list[str] = ...) -> str: ...


class JobPort(Protocol):
    def order_review(self, subject: Mapping[str, Any], *, rubric_family: str, project_id: str) -> str: ...


class RequirementsService:
    def __init__(self, engine: TransitionEngine, *, approvals: ApprovalPort, jobs: JobPort,
                 clock: Callable[[], str], operator_allowed: Callable[[str], bool] = lambda project_id: False,
                 checkpoint: Callable[[str], Any] | None = None):
        """`operator_allowed(project_id)`: may a service principal (the evaluation operator, CR-0012 amendment 1)
        do the owner's spec submit on this project? The composition answers True only for evaluation projects;
        the default refuses every service principal, so production is unchanged."""
        self.engine, self.approvals, self.jobs, self.now = engine, approvals, jobs, clock
        self.operator_allowed = operator_allowed
        # `checkpoint(run_id)`: writes a RUN checkpoint of the run (asmh.adapters.api.run_checkpointer over A's
        # Checkpoints.write). A blocking consultation suspends the run (T07), whose guard checkpoint_current needs a
        # checkpoint at the current task and run versions; the service takes it just before T07. Without the port
        # nothing is checkpointed and the guard refuses the suspension (never relaxed).
        self.checkpoint = checkpoint

    # ------------------------------------------------------------------------------------------- reads
    def get(self, machine: str, entity_id: str):
        with self.engine.store.read() as u:
            p = u.projections.get(machine, entity_id)
        if p is None:
            raise NotFound(f"no {machine} {entity_id}")
        return p

    def _put(self, machine: str, entity_id: str, data: Mapping[str, Any], note: str):
        p = self.get(machine, entity_id)
        changed = {k: v for k, v in thaw(data).items() if thaw(p.data).get(k) != v}
        return self.engine.record_data(machine, entity_id, changed, expected_version=p.version,
                                       project_id=p.data.get("project_id") or "", actor=ACTOR, note=note)

    # ------------------------------------------------------------------------------------------- requirements
    def draft(self, task: Mapping[str, Any], body: Mapping[str, Any], *, idempotency_key: str,
              elicitation_report: Mapping[str, Any] | None = None, elicitation_ref: Mapping[str, str] | None = None,
              reports: tuple = (), req_id: str | None = None) -> str:
        rid = req_id or new_id("req")
        data = records.requirement_draft(req_id=rid, project_id=task["project_id"], task=task, body=body,
                                         reports=reports, elicitation_report=elicitation_report,
                                         elicitation_ref=elicitation_ref, created_at=self.now())
        self.engine.create("requirement", rid, project_id=task["project_id"], actor=ACTOR,
                           idempotency_key=idempotency_key, data=data)
        return rid

    def revise_draft(self, req_id: str, task: Mapping[str, Any], body: Mapping[str, Any], *,
                     elicitation_report: Mapping[str, Any] | None = None,
                     elicitation_ref: Mapping[str, str] | None = None, reports: tuple = ()) -> str:
        """Replace the content of a DRAFT requirement (CR-0016 revision 2 rework of an ELICITATION run): the same id
        and version, every check of a new draft applied, the history kept as data events. Only a DRAFT."""
        p = self.get("requirement", req_id)
        if p.state != "DRAFT" or p.data.get("project_id") != task["project_id"]:
            raise ValidationError(f"{req_id} is {p.state}: only a DRAFT requirement of this project is revised")
        data = records.requirement_draft(req_id=req_id, project_id=task["project_id"], task=task, body=body,
                                         reports=reports, elicitation_report=elicitation_report,
                                         elicitation_ref=elicitation_ref, created_at=self.now(),
                                         version=int(p.data.get("version") or 1))
        gone = [k for k in ("quality_characteristic", "target", "parent", "depends_on", "elicitation_report")
                if k in p.data and k not in data]
        if gone:
            raise ValidationError(f"a revision cannot drop {gone}: draft a new requirement instead")
        self._put("requirement", req_id, data, "DRAFT requirement revised (rework)")
        return req_id

    def new_version(self, old_id: str, task: Mapping[str, Any], body: Mapping[str, Any], *, idempotency_key: str,
                    reports: tuple = ()) -> str:
        old = self.get("requirement", old_id)
        rid = new_id("req")
        data = records.new_version(thaw(old.data), old.state, new_id=rid, task=task, body=body, reports=reports,
                                   created_at=self.now())
        self.engine.create("requirement", rid, project_id=task["project_id"], actor=ACTOR,
                           idempotency_key=idempotency_key, data=data)
        return rid

    def derive(self, task: Mapping[str, Any], body: Mapping[str, Any], *, idempotency_key: str,
               req_id: str | None = None) -> str:
        parent = self.get("requirement", body["parent"]["id"])
        rid = req_id or new_id("req")
        data = records.requirement_derive(req_id=rid, project_id=task["project_id"], task=task, body=body,
                                          parent=thaw(parent.data), parent_state=parent.state, created_at=self.now())
        if not data["needs_spec_approval"]:       # the agent's parent_criteria are not trusted (FR-RQ-11)
            data["scope_job"] = self.jobs.order_review({"type": "requirement", "id": rid},
                                                       rubric_family="derivation_scope",
                                                       project_id=task["project_id"])
        self.engine.create("requirement", rid, project_id=task["project_id"], actor=ACTOR,
                           idempotency_key=idempotency_key, data=data)
        return rid

    def record_scope_review(self, req_id: str, *, verdict: str, review_ref: str, calibrated: bool,
                            decided_by: Mapping[str, str] | None = None, idempotency_key: str) -> str:
        """Apply the REQUIREMENT_REVIEW result; within scope -> Q06 (guards re-checked), otherwise the child needs Q01
        and a SPEC approval. Returns the requirement state."""
        p = self.get("requirement", req_id)
        if p.state != "DRAFT":
            raise ValidationError(f"{req_id} is {p.state}")
        data = records.record_scope_review(p.data, verdict=verdict, review_ref=review_ref, calibrated=calibrated,
                                           decided_by=decided_by)
        p = self._put("requirement", req_id, data, "scope review recorded")
        if not data["scope_review"]["within_scope"]:
            return p.state
        r = self.engine.transition(Command("requirement", req_id, "Q06", p.version, ACTOR, idempotency_key,
                                           p.data["project_id"], payload={"review_ref": review_ref}))
        return r.state

    def current_review(self, req_id: str, *, elicitation_report: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """The automated review (FR-RQ-07) of the requirement's current content: the attached one when it binds the
        current content, else a fresh deterministic review, attached (attach_review of the project's DRAFT set; a
        derived child alone). Q01 accepts only this review."""
        p, report = self.get("requirement", req_id), elicitation_report
        cur = self.attached_review(p.entity_id)
        if cur is not None:
            return thaw(cur)
        if not thaw(p.data).get("derived_from"):
            got = self.attach_review(p.data["project_id"], report=report)
            if got is not None and self.attached_review(p.entity_id) is not None:
                return thaw(got)
        review, _ = review_rounds([thaw(p.data)], thaw(report) if report else None, max_rounds=0)
        self._put("requirement", p.entity_id, {"review": review, "review_set": [p.entity_id],
                                               "review_binding": records.spec_binding(p.data)},
                  "automated specification review attached (FR-RQ-07)")
        return review

    def attached_review(self, req_id: str) -> dict[str, Any] | None:
        """The automated review attached to the requirement's CURRENT content (FR-RQ-07), or None: a review
        attached before the content changed (a clarification, say) is not the current one."""
        d = thaw(self.get("requirement", req_id).data)
        if records.review_binding_problem(d):
            return None
        return d["review"]

    def linked_report(self, req_id: str) -> dict[str, Any] | None:
        """The elicitation report the requirement links (`elicitation_report` {artifact_id, digest}), resolved from
        the recorded `record:elicitation_report` and checked against the link's digest; None when nothing is linked.
        A link that does not resolve to the recorded report is refused (never read as "no ambiguity")."""
        link = thaw(self.get("requirement", req_id).data).get("elicitation_report") or None
        if not link:
            return None
        with self.engine.store.read() as u:
            r = u.projections.get("record:elicitation_report", link.get("artifact_id", ""))
        if r is None or r.data.get("digest") != link.get("digest"):
            raise ValidationError(f"the elicitation report {link.get('artifact_id')} linked from {req_id} is not "
                                  f"the recorded one")
        return thaw(r.data)["report"]

    def submit_attached_spec(self, req_id: str, *, actor: Mapping[str, str], idempotency_key: str,
                             version: int | None = None, report_ref: Mapping[str, Any] | None = None) -> str:
        """The owner's spec submit (Q01) on the attached automated review of the current content, as the spec/submit
        API and the evaluation operator (CR-0012 amendment 1) do it. The linked elicitation report is resolved by its
        reference. A human actor was authorised by the API (B's ApiAuthorizer); a service actor only where
        `operator_allowed(project)` (evaluation projects); the actor is recorded as `spec_submitted_by` (Q01 itself
        runs as this service, see submit_spec)."""
        p = self.get("requirement", req_id)
        pid = p.data["project_id"]
        kind = (actor or {}).get("kind")
        if kind != "human" and not (kind == "service" and self.operator_allowed(pid)):
            raise PolicyDenied(f"{(actor or {}).get('id')!r} may not submit a SPEC on project {pid}: only the owner "
                               f"(or the evaluation operator on an evaluation project)")
        if version is not None and p.data.get("version") != version:
            raise Conflict(f"requirement {req_id} is at version {p.data.get('version')}, not {version}")
        if report_ref is not None:
            # K4 spec/submit names the elicitation report by reference (artifactRef): it must be the report this
            # requirement links, never a stand-in for it (cp22 F-runtime-01)
            link = thaw(p.data).get("elicitation_report") or None
            named = {"artifact_id": report_ref.get("artifact_id"), "digest": report_ref.get("digest")}
            if not link or named != {"artifact_id": link.get("artifact_id"), "digest": link.get("digest")}:
                raise ValidationError(f"the elicitation report {named['artifact_id']} named in the submit is not the "
                                      f"one linked from {req_id}")
        review = self.attached_review(req_id)
        if review is None:
            raise ValidationError(f"requirement {req_id} has no automated review attached to its current version")
        return self.submit_spec(req_id, review=review, elicitation_report=self.linked_report(req_id),
                                idempotency_key=idempotency_key, submitted_by=dict(actor), version=version)

    def submit_spec(self, req_id: str, *, review: Mapping[str, Any], elicitation_report: Mapping[str, Any] | None,
                    idempotency_key: str, assumptions: Mapping[str, Mapping[str, Any]] | None = None,
                    submitted_by: Mapping[str, str] | None = None, version: int | None = None) -> str:
        """Q01. `review` must be the automated review (FR-RQ-07) of the requirement's CURRENT content and version, as
        this service produces it (attach_review; for a derived child, the review of that requirement alone): any
        other review, or one of an earlier version, is refused. `version`, when given, must be the current version.
        The attached review is recorded with the content binding it was made for, and Q01 commits on that exact
        projection version (optimistic concurrency), so the review, the version and the SPEC approval's binds
        (requirement_binds: version + spec_binding) are one version. The review report is attached first (a data event); Q01 then re-checks the guards in its own
        transaction and records approval.request(SPEC) with what the approval binds. The Q01 command actor is always
        this service (ACTOR): B's approval.request records the command actor as the SPEC approval's requester, and
        separation of duties refuses a requester as approver, so a single owner who submits must still be able to
        grant. The submitting principal is recorded separately: requirement data `spec_submitted_by` and the Q01
        payload `submitted_by`."""
        p = self.get("requirement", req_id)
        if version is not None and p.data.get("version") != version:
            raise Conflict(f"requirement {req_id} is at version {p.data.get('version')}, not {version}")
        linked = self.linked_report(req_id)
        if linked is not None:
            # cp22 F-runtime-01: the BLOCKING-ambiguity check reads the RECORDED linked report; a caller-supplied
            # report is accepted only when it is that report
            if elicitation_report is not None and thaw(elicitation_report) != linked:
                raise ValidationError(f"the elicitation report supplied for {req_id} is not the linked, recorded one")
            elicitation_report = linked
        errs = records.spec_submit_problems(p.data, p.state, review, elicitation_report)
        if errs:
            raise ValidationError("; ".join(errs))
        own = self.current_review(req_id, elicitation_report=elicitation_report)
        if thaw(review) != own:
            raise ValidationError(f"the review submitted for {req_id} is not the automated review of its current "
                                  f"version {p.data.get('version')} (FR-RQ-07): a review of other content, another "
                                  "version or one not produced by this service is refused")
        asm = assumptions if assumptions is not None else records.report_assumptions(
            [elicitation_report] if elicitation_report else [])
        p = self.get("requirement", req_id)
        # for a requirement that links its report, `elicitation_report` is now that RECORDED report (above), so a
        # caller can never lower the BLOCKING-ambiguity flag with a report of its own (cp22 F-runtime-01)
        patch = {"review": own, "review_binding": records.spec_binding(p.data),
                 "blocking_ambiguity": bool(records.blocking_open(elicitation_report))}
        if submitted_by:
            patch["spec_submitted_by"] = dict(submitted_by)
        p = self._put("requirement", req_id, patch, "automated review attached")
        req = records.spec_approval_request(p.data, asm)
        payload = {"approval": req, **({"submitted_by": dict(submitted_by)} if submitted_by else {})}
        r = self.engine.transition(Command("requirement", req_id, "Q01", p.version, ACTOR,
                                           idempotency_key, p.data["project_id"], payload=payload))
        return r.state

    def apply_quality_review(self, req_ids: list[str], result: Mapping[str, Any]) -> dict[str, list[str]]:
        """S1.17.7: record the independent 29148 review on each requirement; defects block Q01 (spec_submit)."""
        reqs = {r: thaw(self.get("requirement", r).data) for r in req_ids}
        defects = apply_quality_review(reqs, result)
        set_defects = defects.get("SET", [])
        for r in req_ids:
            own = defects.get(r, []) + [f"set {d}" for d in set_defects]
            self._put("requirement", r, {"quality_defects": own, "quality_review": result.get("job_id")},
                      "requirement quality review recorded")
        return defects

    # ------------------------------------------------------------------- human REQUIREMENT_REVIEW (cp22 F-runtime-02)
    def record_stakeholder_map(self, project_id: str, smap: list, *, recorded_by: Mapping[str, str],
                               idempotency_key: str) -> int:
        """C06.7 stakeholder map, recorded at discovery (project DISCOVERY or REQUIREMENTS, before SPEC) by the human
        owner confirming the stakeholders (C07.2 step 1): every class CONSULTED, SIMULATED or NOT_APPLICABLE, with a
        reason where needed (stakeholder_map_problems). A malformed map is refused. A new map changes the requirement
        set digest, so every requirement-quality review made before it is stale. Returns the record version."""
        from asmh.req import review as RV
        if (recorded_by or {}).get("kind") != "human":
            raise PolicyDenied("the stakeholder map is confirmed by the human owner, not by an agent or a service")
        pj = self.get("project", project_id)
        if pj.state not in ("DISCOVERY", "REQUIREMENTS"):
            raise ValidationError(f"project is {pj.state}: the stakeholder map is recorded at discovery")
        m = thaw(smap)
        if not isinstance(m, list) or not all(isinstance(e, dict) for e in m):
            raise ValidationError("the stakeholder map is a list of class entries")
        errs = stakeholder_map_problems(m)
        if errs:
            raise ValidationError("stakeholder map refused: " + "; ".join(errs[:6]))
        with self.engine.store.read() as u:
            prior = u.projections.get(f"record:{RV.MAP_RECORD}", project_id)
        data = {"map": m, "digest": stakeholder_map_digest(m), "recorded_by": dict(recorded_by),
                "recorded_at": self.now()}
        return self.engine.put_record(RV.MAP_RECORD, project_id, data, project_id=project_id, actor=ACTOR,
                                      idempotency_key=idempotency_key,
                                      expected_version=prior.version if prior is not None else 0).version

    def record_quality_review(self, project_id: str, *, reviewer: Mapping[str, str], verdicts: Mapping[str, str],
                              idempotency_key: str) -> tuple[str, str]:
        """The human-backed REQUIREMENT_REVIEW (C06.7, FR-RQ-13; owner decision 2026-12-18, Option B interim): the
        reviewer's verdict on each 29148 characteristic of every requirement of the project's current set, and on the
        set's completeness and consistency, recorded as `record:requirement_review` bound to the exact set digest
        (requirements, their content bindings and the stakeholder map). The reviewer is a human, never an author of
        the set and never a simulated stakeholder; a missing or unknown verdict is refused. FAIL and UNVERIFIABLE are
        recorded as `quality_defects` on the DRAFT/PROPOSED members (they block Q01 and SPEC approval). A REVIEW
        approval of the record is requested; the reviewer grants it through the approval API (or denies it).
        Returns (review id, REVIEW approval id)."""
        from asmh.req import review as RV
        who = dict(reviewer or {})
        if who.get("kind") != "human" or not isinstance(who.get("id"), str) or not who["id"]:
            raise PolicyDenied("the REQUIREMENT_REVIEW is decided by a human: agents, services and the evaluation "
                               "operator are refused (C06.7; cp22 F-runtime-02)")
        with self.engine.store.read() as u:
            from asmh.core.api import ReadView
            view = ReadView(u)
            entries, map_digest, digest = records.current_review_set(view, project_id)
            m = u.projections.get(f"record:{RV.MAP_RECORD}", project_id)
            members = {p.entity_id: p for p in u.projections.list("requirement")
                       if p.data.get("project_id") == project_id and RV.in_review_set(p.state, p.data)}
        if m is None:
            raise ValidationError("no stakeholder map recorded at discovery: the requirement set cannot be reviewed")
        if not entries:
            raise ValidationError(f"project {project_id} has no requirement to review")
        if who["id"] in RV.simulated_stakeholders(thaw(m.data).get("map")):
            raise PolicyDenied(f"{who['id']} is a simulated stakeholder: a simulated persona never approves anything")
        authors = {a for e in entries for a in e["authors"]}
        if who["id"] in authors:
            raise PolicyDenied(f"{who['id']} authored a requirement of the set: the review must be independent")
        items = RV.quality_items([e["id"] for e in entries])
        v = thaw(verdicts) if isinstance(verdicts, Mapping) else None
        if v is None:
            raise ValidationError("verdicts is a mapping {item: PASS|FAIL|UNVERIFIABLE}")
        bad = RV.verdict_problems(items, v)
        if bad:
            raise ValidationError("requirement-quality review refused: " + "; ".join(bad[:6]))
        defects = RV.verdict_defects(items, v)
        rid = new_id("art")
        rec = {"assurance_type": "REQUIREMENT_REVIEW", "set": entries, "stakeholder_map_digest": map_digest,
               "set_digest": digest, "items": items, "verdicts": {i: v[i] for i in items}, "reviewer": who,
               "defects": defects, "outcome": "DEFECTS" if defects else "PASS", "recorded_at": self.now()}
        stored = self.engine.put_record(RV.QUALITY_RECORD, rid, rec, project_id=project_id, actor=ACTOR,
                                        idempotency_key=idempotency_key)
        ptr = {"review_id": rid, "digest": record_digest(thaw(stored.data))}
        for e in entries:
            p = members[e["id"]]
            if p.state == "APPROVED":
                continue                     # an approved version is never re-gated by a later review
            own = defects.get(e["id"], []) + [f"set {d}" for d in defects.get("SET", [])]
            self._put("requirement", e["id"], {"quality_review": ptr, "quality_defects": own},
                      "independent requirement-quality review recorded (C06.7)")
        apr = self.approvals.request("REVIEW", {"type": RV.QUALITY_SUBJECT, "id": rid},
                                     binds_digest=RV.review_binding(thaw(stored.data)), requested_by=ACTOR["id"])
        return rid, apr

    def clarify(self, task: Mapping[str, Any], body: Mapping[str, Any]) -> str:
        req = self.get("requirement", body["requirement_ref"]["id"])
        t = self.get("task", task["id"])
        cons = thaw(t.data).get("consultations") or {}
        con = cons.get(body["consultation_id"])
        if con is None:
            raise ValidationError(f"consultation {body['consultation_id']} unknown for task {task['id']}")
        data = records.clarification(req.data, req.state, task=task, body=body, consultation=con)
        self._put("requirement", req.entity_id, data, "clarification applied")
        cons[body["consultation_id"]] = {**con, "used": True}
        self._put("task", task["id"], {"consultations": cons}, "consultation answer applied")
        return req.entity_id

    # ------------------------------------------------------------------------------------------- consultation
    def consult(self, task: Mapping[str, Any], run_id: str | None, body: Mapping[str, Any], *,
                idempotency_key: str, consultation_id: str | None = None) -> str:
        """Record the consultation on the task, suspend the run when blocking (T07 coupled with R05, reason
        CONSULTATION) and request the owner's ASK approval.

        cp22 F-runtime-04: a blocking consultation is recorded BY T07 (its payload carries the record, which the
        engine writes into the task's `consultations` in the same event), so no crash or error after T07 can leave a
        task SUSPENDED for a consultation nobody can see, and a refused T07 records nothing. The ASK is requested
        after T07 (T07's escalation.create stamps the escalation generation the task's binds carry); a crash in
        between leaves the recorded consultation without `approval`, which a redelivered proposal or
        `ensure_consultation_asks` (a maintenance job of the composed plane) completes."""
        ref = body.get("requirement_ref")
        req = self.get("requirement", ref["id"]) if ref else None
        cid = consultation_id or new_id("evd")
        t0 = thaw(self.get("task", task["id"]).data).get("consultations") or {}
        rec = t0.get(cid)
        if rec is None:
            rec = intake.consultation_record(consultation_id=cid, task=task, run_id=run_id, body=body,
                                             requirement=thaw(req.data) if req else None,
                                             requirement_state=req.state if req else None)
            if rec["blocking"]:                   # suspend: the run's checkpoint is current for the task as it is
                t = self.get("task", task["id"])  # now, and T07 itself records the consultation
                if run_id and self.checkpoint is not None and thaw(t.data).get("current_run_id") == run_id:
                    self.checkpoint(run_id)       # checkpoint_current (T07): taken now, at these versions
                    t = self.get("task", task["id"])
                self.engine.transition(Command("task", task["id"], "T07", t.version, ACTOR, idempotency_key,
                                               task["project_id"], payload={"reason": "CONSULTATION",
                                                                            "consultation_id": cid,
                                                                            "consultation": rec}))
            else:
                self._put("task", task["id"], {"consultations": {**t0, cid: rec}}, "consultation requested")
        if not rec.get("approval"):
            self._request_ask(task["id"], cid)
        return cid

    def _request_ask(self, task_id: str, cid: str) -> str:
        """The owner's ASK for one recorded consultation, bound to the record as it was proposed (without its
        `approval`). An ASK already requested for exactly that record (a crash before it was written back) is
        reused, so the owner is never asked twice."""
        t = self.get("task", task_id)
        cons = thaw(t.data).get("consultations") or {}
        rec = cons[cid]
        if rec.get("approval"):
            return rec["approval"]
        digest = record_digest({k: v for k, v in rec.items() if k != "approval"})
        with self.engine.store.read() as u:
            prior = sorted(a.entity_id for a in u.projections.list("approval")
                           if a.data.get("kind") == "ASK" and a.state in ("REQUESTED", "GRANTED")
                           and thaw(a.data.get("subject") or {}) == {"type": "task", "id": task_id}
                           and digest in list((a.data.get("binds") or {}).get("artifact_digests") or ()))
        aid = prior[0] if prior else self.approvals.request("ASK", {"type": "task", "id": task_id},
                                                            binds_digest=digest, requested_by=task_id)
        t = self.get("task", task_id)
        cons = thaw(t.data).get("consultations") or {}
        cons[cid] = {**cons[cid], "approval": aid}
        self._put("task", task_id, {"consultations": cons}, "consultation ASK recorded")
        return aid

    def ensure_consultation_asks(self, project_id: str) -> list[str]:
        """Maintenance (cp22 F-runtime-04): request the ASK of every OPEN consultation of the project's tasks that has
        none (a crash between T07, or the record, and the request). Returns the consultation ids it completed."""
        with self.engine.store.read() as u:
            tasks = [p for p in u.projections.list("task")
                     if p.data.get("project_id") == project_id and p.data.get("consultations")]
        done = []
        for p in tasks:
            for cid, rec in sorted((thaw(p.data).get("consultations") or {}).items()):
                if rec.get("status") == "OPEN" and not rec.get("approval"):
                    self._request_ask(p.entity_id, cid)
                    done.append(cid)
        return done

    def answer(self, task_id: str, consultation_id: str, *, choice: str, principal: Mapping[str, str],
               changes_scope: bool = False) -> dict[str, Any]:
        t = self.get("task", task_id)
        cons = thaw(t.data).get("consultations") or {}
        if consultation_id not in cons:
            raise NotFound(f"consultation {consultation_id}")
        rec = intake.answer_consultation(cons[consultation_id], choice=choice, principal=principal,
                                         changes_scope=changes_scope, at=self.now())
        cons[consultation_id] = rec
        self._put("task", task_id, {"consultations": cons}, "consultation answered")
        return rec

    # ------------------------------------------------------------------------------------------- discovery
    def escalate_refused_constraint(self, record_id: str, reason: str, *, by: str) -> int:
        """CR-0024: escalate a refused constraint to the owner as a verifier capability gap (e.g. the composition
        found no verification route for its rewrite: D's obligation_route). Idempotent; returns the record version.
        Nothing is deleted or weakened; the owner decides."""
        from asmh.req import constraints as RC
        p = self.get(f"record:{RC.REFUSED_RECORD}", record_id)
        data = RC.escalation_update(p.data, reason, by=by)
        if data == thaw(p.data):
            return p.version
        return self.engine.put_record(RC.REFUSED_RECORD, record_id, data, project_id=p.data["project_id"],
                                      actor=ACTOR, idempotency_key=f"refused-constraint:{record_id}:{p.version}:"
                                                                   "ESCALATED", expected_version=p.version).version

    def attach_review(self, project_id: str, *, report: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
        """FR-RQ-07 automated specification review (S1.7.1): run the deterministic review over the project's DRAFT
        requirements (and the latest elicitation report, when given) and attach the report {rounds, unambiguity,
        completeness, consistency, testability, findings} to each of them as a data event. Nothing is submitted:
        Q01 (submit_spec, the spec/submit API) reads the attached report, and findings go to the human with it. The
        set is re-reviewed whenever it changes (a new draft or report), so the attached report is always the
        current set's. Returns the review, or None when the project has no DRAFT requirement."""
        with self.engine.store.read() as u:
            drafts = sorted((p for p in u.projections.list("requirement")
                             if p.data.get("project_id") == project_id and p.state == "DRAFT"
                             and not p.data.get("derived_from")), key=lambda p: p.entity_id)
        if not drafts:
            return None
        review, _ = review_rounds([thaw(p.data) for p in drafts], thaw(report) if report else None, max_rounds=0)
        review = self._with_request_coverage(project_id, review)
        for p in drafts:
            self._put("requirement", p.entity_id, {"review": review, "review_set": [d.entity_id for d in drafts],
                                                   "review_binding": records.spec_binding(p.data)},
                      "automated specification review attached (FR-RQ-07)")
        return review

    def _with_request_coverage(self, project_id: str, review: Mapping[str, Any]) -> dict[str, Any]:
        """CR-0021: the request coverage report (asmh.req.coverage) joins the automated review: attached as
        review["coverage"] (so the review digest SPEC approval binds covers it, and requirement_binds binds its own
        digest and refuses it once stale), its MISSING / STALE_CITATION / UNRESOLVED findings FAIL completeness and
        its CHANGED_VALUE / REVERSED / CONTRADICTION findings FAIL consistency. An entry of the elicitation report that
        names a request part with a proposed resolution gets an owner resolution request (record + ASK approval)."""
        from asmh.core.api import ReadView
        from asmh.req import coverage
        with self.engine.store.read() as u:
            report = coverage.project_report(ReadView(u), project_id)
        out = thaw(review)
        if report is None:
            return out
        self._request_resolutions(project_id)
        with self.engine.store.read() as u:
            report = coverage.project_report(ReadView(u), project_id)
        out["coverage"] = report
        kinds = {f["kind"] for f in report["findings"]}
        if kinds & {"MISSING", "STALE_CITATION", "UNRESOLVED"}:
            out["completeness"] = "FAIL"
        if kinds & {"CHANGED_VALUE", "REVERSED", "CONTRADICTION"}:
            out["consistency"] = "FAIL"
        out["findings"] = list(out.get("findings") or []) + [f["message"] for f in report["findings"]]
        return out

    def _request_resolutions(self, project_id: str) -> list[str]:
        """CR-0021 section 6: for each elicitation-report ambiguity or conflict that names a request part and carries a
        proposed resolution (status no longer OPEN), record the resolution bound to the part and request digests and
        request the owner's ASK approval of it, once per exact record. Only the owner's grant resolves it (B)."""
        from asmh.core.api import ReadView
        from asmh.req import coverage
        with self.engine.store.read() as u:
            view = ReadView(u)
            got = coverage.accepted_request(view, project_id)
            if got is None:
                return []
            _, entries = coverage.report_entries(coverage.project_reports(view, project_id))
        rid, text = got
        parts = coverage.request_parts(text)
        by_id = {p["id"]: p for p in parts}
        made = []
        for e in entries:
            if e.get("status") == "OPEN" or not str(e.get("resolution") or "").strip():
                continue
            for name in e.get("names") or ():
                for part in ([by_id[name]] if name in by_id else [p for p in parts if p["statement"] == name]):
                    rec = coverage.resolution_record(project_id=project_id, request_id=rid, request_text=text,
                                                     part=part, entry=e)
                    aid = coverage.resolution_id(rec)
                    with self.engine.store.read() as u:
                        if u.projections.get(f"record:{coverage.RESOLUTION_RECORD}", aid) is not None:
                            continue                               # already requested for exactly this record
                    try:
                        self.engine.put_record(coverage.RESOLUTION_RECORD, aid, rec, project_id=project_id,
                                               actor=ACTOR, idempotency_key=f"request-resolution:{aid}",
                                               expected_version=0)
                    except Conflict:
                        continue                                   # already requested for exactly this record
                    self.approvals.request("ASK", {"type": coverage.RESOLUTION_SUBJECT, "id": aid},
                                           binds_digest=coverage.resolution_binds_digest(rec), requested_by=ACTOR["id"])
                    made.append(aid)
        return made

    def submit_discovery(self, task: Mapping[str, Any], body: Mapping[str, Any], *, brownfield: bool) -> str:
        """Record the minimal discovery report on the project and request the DISCOVERY approval bound to its digest
        (P02 then needs that approval to be current)."""
        pj = self.get("project", task["project_id"])
        ref = dict(pj.data.get("request_ref") or {})
        with self.engine.store.read() as u:
            rec = u.projections.get("record:project_request", str(ref.get("artifact_id", "")))
        why = intake.accepted_request_problem(task["project_id"], pj.data, rec)
        if why:
            raise PolicyDenied(f"discovery report refused: {why}")
        sub = intake.discovery_submission(task=task, body=body, project_state=pj.state, brownfield=brownfield,
                                          accepted_request=intake.request_ref_of(rec))
        self._put("project", task["project_id"], {"discovery_report": sub["report"],
                                                  "discovery_report_digest": sub["binds_digest"]},
                  "discovery report submitted")
        return self.approvals.request("DISCOVERY", {"type": "project", "id": task["project_id"],
                                                    "field": "discovery_report"},
                                      binds_digest=sub["binds_digest"], requested_by=task["id"])
