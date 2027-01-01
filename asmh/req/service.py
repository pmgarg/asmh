"""RequirementsService: commits C06 records through the transition engine (S1.7.1-S1.7.5, S1.16.9, S1.17.7).

The service never writes a projection directly: entities are created with `engine.create`, data changes are
`engine.record_data` events and state changes are K2 transitions (Q01, Q06, T07), whose guards are re-evaluated in
the committing transaction (C06 registers REQUIREMENT_GUARDS; other predicates belong to their owners). Approvals
(C04, workstream B) and verification jobs (C13, workstream D) are reached through the ports below; the in-transaction
`approval.request(SPEC)` effect of Q01 receives the binding and the assumptions to acknowledge in the command payload.
"""
from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import AsmhError, Command, Conflict, NotFound, PolicyDenied, PreconditionFailed, ReadView, TransitionEngine, ValidationError, named_in, new_id, quotas, record_digest, same_json, thaw
from asmh.req import intake, records
from asmh.req import withdrawal as WD
from asmh.req.review import apply_quality_review, review_rounds, stakeholder_map_digest, stakeholder_map_problems

ACTOR = {"id": "asmh-requirements", "kind": "service"}
OPERATOR_ID = "asmh-eval-operator"            # CR-0012 evaluation operator: never a human reviewer
USES = ("HUMAN", "DEVELOPMENT")              # DEVELOPMENT: a scripted development stand-in, never qualified evidence
MAP_WAIT = "stakeholder-map"                  # P2-RV-01: WaitBounds key of a submitted set waiting for its stakeholder map
MAX_REVIEW_REASKS = 3                         # TBC (owner-tunable): re-asks of a decided review's lapsed REVIEW approval
WITHDRAWABLE = ("DRAFT", "PROPOSED")              # RUN-09: what the owner's requirement review may withdraw (Q05)
SETTLEMENT_RECORD = "requirement_review_settlement"   # CP23-04: one row per (review, ask): RECORDED -> SETTLED | VOID
# checkpoint 27 / CP26-01: the consumer's durable acknowledgement of a signed decision it applied, one per signed digest
# (record_digest of the signed map / review decision as delivered), created only in the application's own transaction
DECISION_ACK_RECORD = "owner_decision_ack"


def settlement_id(review_id: str, ask: str) -> str:
    """Deterministic id of the settlement row of the decision of ``review_id`` answering ``ask`` (every process and
    restart finds the same row; one row per ask)."""
    import hashlib
    h = hashlib.sha256(f"requirement-review-settlement\x00{review_id}\x00{ask}".encode()).digest()
    return new_id("art", ms=0, rand=h[:10])


def _ts(value: Any):
    from datetime import datetime
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


class ReviewRevoked(ValidationError):
    """Checkpoint 23 pass 2 P2-RV-03: the owner REVOKED the review's REVIEW grant. A revocation is the owner's decision,
    never a lapse: nothing re-asks it by itself (and no kept signature answers it); the owner re-opens the review
    (``reopen_quality_review``), or the set is revised (a new set, a new review)."""


class ReviewEscalated(ValidationError):
    """Fcold-03: a decided requirement review whose REVIEW approval lapsed past the bound was escalated to the owner."""


class DecisionAlreadyApplied(PolicyDenied):
    """Checkpoint 27 / CP26-01: this exact signed decision (its signed digest) was applied before; a second delivery
    of it is a duplicate and is never applied again (nothing is recorded)."""


def stable_consultation_id(task_id: str, key: str) -> str:
    """Owner decision 7: the id of the recovery consultation of one failure (same task and failure key, same id), so a
    crash between the record and its ASK never opens a second consultation."""
    import hashlib
    h = hashlib.sha256(f"recovery-consultation\x00{task_id}\x00{key}".encode()).digest()
    return new_id("evd", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def decision_ack_id(digest: str) -> str:
    """The acknowledgement's deterministic entity id, derived from the signed digest (``sha256:<hex>``): every process
    and restart finds the same one, and a second acknowledgement of the same digest is the same entity (create-only
    conflicts). The record itself carries the full digest, checked on read."""
    import hashlib
    if not isinstance(digest, str) or not digest.startswith("sha256:") or len(digest) != 71:
        raise ValidationError(f"not a signed decision digest: {digest!r}")
    h = hashlib.sha256(f"owner-decision-ack\x00{digest}".encode()).digest()
    return new_id("art", ms=0, rand=h[:10])


def _state_of(u: Any, approval: Any) -> str | None:
    a = u.projections.get("approval", approval) if isinstance(approval, str) and approval else None
    return a.state if a is not None else None


FINISHED_TASK = frozenset({"SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL"})


class ApprovalPort(Protocol):
    def request(self, kind: str, subject: Mapping[str, Any], *, binds_digest: str, requested_by: str,
                must_acknowledge: list[str] = ...) -> str: ...


class JobPort(Protocol):
    def order_review(self, subject: Mapping[str, Any], *, rubric_family: str, project_id: str) -> str: ...


@quotas.one_act
class RequirementsService:
    def __init__(self, engine: TransitionEngine, *, approvals: ApprovalPort, jobs: JobPort,
                 clock: Callable[[], str], operator_allowed: Callable[[str], bool] = lambda project_id: False,
                 checkpoint: Callable[[str], Any] | None = None,
                 human_roles: Callable[[str], Any] | None = None, reviewer_trust: Any = None,
                 waits: Any = None, task_ask: Callable[[str, str], str] | None = None,
                 ask_state: Callable[[str, str], str] | None = None,
                 other_person: Callable[[str, str], str | None] | None = None):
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
        # checkpoint 23 B2: `human_roles(principal id)` -> roles of an authenticated HUMAN in the trusted directory (B's
        # owner-maintained Directory.human_roles). The REQUIREMENT_REVIEW and the stakeholder map are decided only by
        # such humans; without the port nobody is (fail closed).
        self.human_roles = human_roles
        # checkpoint 23 fix wave Fruntime-01: the owner's reviewer register (asmh.evals.reviewers.ReviewerTrust over
        # governance/reviewers/register.json) that authenticates a signed requirement review or stakeholder map. Only
        # that path records `use: HUMAN`; without it no decision is HUMAN (fail closed).
        self.reviewer_trust = reviewer_trust
        # CR-0083: `other_person(who, author)`: why the owner's register does not show them to be two people now; None if it does
        self.other_person = other_person
        # Fcold-03: `waits` = the plane's WaitBounds (bounded owner ESCALATION, checkpoint 23 B7). A decided review
        # whose REVIEW approval lapsed is asked again at most MAX_REVIEW_REASKS times, then escalated to the owner (a
        # GRANTED escalation allows another bounded round of re-asks); never a silent dead end.
        self.waits = waits
        # phase 2: a check of each criterion this plane deploys (asmh.req.linter.status_only_problem, set by the
        # composition): a criterion no protected test can verify is the author's to fix, before the design is compiled
        self.criterion_check: Callable[[Mapping[str, Any]], str | None] | None = None
        # phase 3 (S3.2.1): the full discovery checks (asmh.discovery.api.review_report, set by the composition)
        self.discovery_review: Callable[[Any, str, Mapping[str, Any]], dict[str, Any]] | None = None
        # RUN-05: the plane's ASK for one consultation of a task: `task_ask(task, consultation)` requests it bound to the
        # task's CURRENT binds, which is what A01 compares a grant with; `ask_state(task, approval)` is LIVE, ENDED or STALE.
        self.task_ask, self.ask_state = task_ask, ask_state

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

    def _check_criteria(self, body: Mapping[str, Any]) -> None:
        if self.criterion_check is not None:
            bad = [f"AC{n}: {why}" for n, c in enumerate(body.get("acceptance_criteria") or (), 1)
                   if isinstance(c, Mapping) and (why := self.criterion_check(c))]
            if bad:
                raise ValidationError("; ".join(bad))

    def _check_loop(self, data: Mapping[str, Any]) -> None:
        """FR-15-1 (C10.11): the design of a requirement comes after what it depends on and before the parts whose ``parent`` it is. Content
        that closes a loop is its author's to correct here; approved, no design could be made of it."""
        first = data["id"]
        with self.engine.store.read() as u:
            live = {p.entity_id: p.data for p in u.projections.list("requirement")
                    if p.data.get("project_id") == data["project_id"] and p.state not in records.NOT_CURRENT}
        after: dict[str, list[str]] = {}
        for rid, d in {**live, first: data}.items():
            after.setdefault(rid, []).extend(x["id"] if isinstance(x, Mapping) else x for x in d.get("depends_on") or ())
            if up := (d.get("parent") or (d.get("derived_from") or {}).get("parent") or {}).get("id"):
                after.setdefault(up, []).append(rid)
        came: dict[str, str] = {}
        todo = [first]
        while todo:
            at = todo.pop()
            for to in after.get(at, ()):
                if to == first:
                    path = [at]
                    while path[-1] != first:
                        path.append(came[path[-1]])
                    raise ValidationError(f"{' -> '.join(['this requirement', *list(reversed(path))[1:], 'this requirement'])} is a loop: a requirement is designed after those in its depends_on and "
                                          "before those that name it as their parent. Leave out the parent or the depends_on that closes it (a part "
                                          "names its parent only, it does not depend on it too)")
                if to not in came:
                    came[to] = at
                    todo.append(to)

    # ------------------------------------------------------------------------------------------- requirements
    def draft(self, task: Mapping[str, Any], body: Mapping[str, Any], *, idempotency_key: str,
              elicitation_report: Mapping[str, Any] | None = None, elicitation_ref: Mapping[str, str] | None = None,
              reports: tuple = (), req_id: str | None = None) -> str:
        self._check_criteria(body)
        rid = req_id or new_id("req")
        data = records.requirement_draft(req_id=rid, project_id=task["project_id"], task=task, body=body,
                                         reports=reports, elicitation_report=elicitation_report,
                                         elicitation_ref=elicitation_ref, created_at=self.now())
        self._check_loop(data)
        self.engine.create("requirement", rid, project_id=task["project_id"], actor=ACTOR,
                           idempotency_key=idempotency_key, data=data)
        return rid

    def revise_draft(self, req_id: str, task: Mapping[str, Any], body: Mapping[str, Any], *,
                     elicitation_report: Mapping[str, Any] | None = None,
                     elicitation_ref: Mapping[str, str] | None = None, reports: tuple = ()) -> str:
        """Replace the content of a DRAFT requirement (CR-0016 revision 2 rework of an ELICITATION run): the same id
        and version, every check of a new draft applied, the history kept as data events. Only a DRAFT."""
        self._check_criteria(body)
        p = self.get("requirement", req_id)
        if p.state != "DRAFT" or p.data.get("project_id") != task["project_id"]:
            raise ValidationError(f"{req_id} is {p.state}: only a DRAFT requirement of this project is revised")
        if elicitation_ref is None and p.data.get("elicitation_report"):
            # paid run 51895543022: the link is the controller's (no field of a draft carries it), and a rework task has
            # no report of its own before it submits one. The revision keeps the recorded report the draft links;
            # refused instead, the denied draft could never be revised and the run stalled
            elicitation_ref, elicitation_report = thaw(p.data)["elicitation_report"], self.linked_report(req_id)
        data = records.requirement_draft(req_id=req_id, project_id=task["project_id"], task=task, body=body,
                                         reports=reports, elicitation_report=elicitation_report,
                                         elicitation_ref=elicitation_ref, created_at=self.now(),
                                         version=int(p.data.get("version") or 1))
        self._check_loop(data)
        gone = [k for k in ("quality_characteristic", "target", "parent", "depends_on")
                if k in p.data and k not in data]
        if gone:
            raise ValidationError(f"a revision cannot drop {gone}: draft a new requirement instead (the owner "
                                  "withdraws this one in the requirement review)")
        # Fruntime-02: the defects of the requirement review that sent it back are answered by this revision; the
        # revised content gets a new review of the new set (its set digest changes), so they no longer block Q01
        data = {**data, "quality_defects": [], "quality_review": None, "clarifications": records.kept_clarifications(p.data, data)}
        self._put("requirement", req_id, data, "DRAFT requirement revised (rework)")
        old = WD.proposal_id(req_id, int(p.data.get("version") or 1), records.spec_binding(p.data))
        with self.engine.store.read() as u:
            w = u.projections.get(f"record:{WD.RECORD}", old)
        if w is not None and w.data.get("status") == "OPEN" and records.spec_binding(self.get("requirement", req_id).data) != w.data["spec_binding"]:
            self.engine.put_record(WD.RECORD, old, {**{k: v for k, v in thaw(w.data).items() if k != "project_id"}, "status": "SUPERSEDED"},
                                   project_id=task["project_id"], actor=ACTOR, idempotency_key=f"withdrawal-superseded:{old}",
                                   expected_version=w.version)
        return req_id

    def new_version(self, old_id: str, task: Mapping[str, Any], body: Mapping[str, Any], *, idempotency_key: str,
                    reports: tuple = ()) -> str:
        self._check_criteria(body)
        old = self.get("requirement", old_id)
        rid = new_id("req")
        data = records.new_version(thaw(old.data), old.state, new_id=rid, task=task, body=body, reports=reports,
                                   created_at=self.now())
        self._check_loop(data)
        self.engine.create("requirement", rid, project_id=task["project_id"], actor=ACTOR,
                           idempotency_key=idempotency_key, data=data)
        return rid

    def derive(self, task: Mapping[str, Any], body: Mapping[str, Any], *, idempotency_key: str,
               req_id: str | None = None) -> str:
        self._check_criteria(body)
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
        ref = (thaw(p.data).get("derived_from") or {}).get("parent") or {}
        try:
            parent = thaw(self.get("requirement", ref["id"]).data) if ref.get("id") else None
        except NotFound:
            parent = None                     # unknown parent: the derivation_scope items fail (closed)
        data = records.record_scope_review(p.data, verdict=verdict, review_ref=review_ref, calibrated=calibrated,
                                           decided_by=decided_by, parent=parent)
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
        review, _ = review_rounds([thaw(p.data)], thaw(report) if report else None, max_rounds=0,
                                  criterion_check=self.criterion_check)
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
            if elicitation_report is not None and not same_json(thaw(elicitation_report), linked):
                raise ValidationError(f"the elicitation report supplied for {req_id} is not the linked, recorded one")
            elicitation_report = linked
        errs = records.spec_submit_problems(p.data, p.state, review, elicitation_report)
        from asmh.core.api import ReadView
        with self.engine.store.read() as u:
            recorded = records.project_blocking_open(ReadView(u), p.data["project_id"])
        if recorded:
            errs.append(f"BLOCKING ambiguity open in the project's recorded elicitation report: {recorded}")
        errs += self.spec_held(p.data["project_id"])                     # SW3-05
        if errs:
            raise ValidationError("; ".join(errs))
        own = self.current_review(req_id, elicitation_report=elicitation_report)
        if not same_json(thaw(review), own):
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
        # checkpoint 23 B2 (C06.7): the set is submitted once no member is DRAFT: its human REQUIREMENT_REVIEW is
        # opened now (the maintenance job `requirement_review` opens it too, should this fail or crash here)
        try:
            self.ensure_quality_review(p.data["project_id"])
        except AsmhError:
            pass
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
    def _held(self, pid: str, project_id: str | None) -> frozenset[str]:
        """The person's roles in the trusted directory; in a project (phase 7, P7-IR07) without the owner's, if another person owns it."""
        if self.human_roles is None:
            return frozenset()
        if project_id is None:
            return frozenset(self.human_roles(pid) or ())
        with self.engine.store.read() as u:
            quotas.rely(ReadView(u), project_id, pid)
            without = quotas.withheld_roles(ReadView(u), project_id, pid)
        return frozenset(self.human_roles(pid) or ()) - without

    def _authenticated_human(self, who: Mapping[str, Any], roles: frozenset[str], what: str, project_id: str | None = None) -> dict[str, str]:
        """(`project_id`: and, phase 7, of the organisation the project belongs to.) The principal as an authenticated human holding one of `roles` in the trusted directory (the composed
        `human_roles` port, B's owner-maintained Directory), never as the caller describes it. Agents, services and the
        evaluation operator hold no human roles; no port composed: refused (fail closed). checkpoint 23 B2."""
        w = dict(who or {})
        pid = w.get("id")
        if w.get("kind") != "human" or not isinstance(pid, str) or not pid or pid == OPERATOR_ID:
            raise PolicyDenied(f"{what} is decided by a human: agents, services and the evaluation operator are "
                               "refused (C06.7; cp22 F-runtime-02)")
        if project_id is not None:
            with self.engine.store.read() as u:
                if why := quotas.stranger(ReadView(u), project_id, pid, platform=lambda: self.engine.platform_person(pid)):
                    raise PolicyDenied(f"{what}: {why}")
        held = self._held(pid, project_id)
        if not held & roles:
            raise PolicyDenied(f"{pid} is not an authenticated human with a {sorted(roles)} role in the trusted "
                               f"directory: {what} refused" + ("" if self.human_roles is not None
                                                                 else " (no directory port composed: fail closed)"))
        return {"id": pid, "kind": "human"}

    def record_stakeholder_map(self, project_id: str, smap: list, *, recorded_by: Mapping[str, str],
                               idempotency_key: str, use: str = "DEVELOPMENT") -> int:
        """C06.7 stakeholder map, recorded at discovery (project DISCOVERY or REQUIREMENTS, before SPEC), confirmed by
        an owner of the trusted directory (C07.2 step 1): every class CONSULTED, SIMULATED or NOT_APPLICABLE, with a
        reason where needed (stakeholder_map_problems). A malformed map is refused. A new map changes the requirement
        set digest, so every requirement-quality review made before it is stale.

        This in-process path takes the principal the CALLER names, so it is a development stand-in: the record is
        labelled DEVELOPMENT (never qualified evidence) and `use` HUMAN is refused here (checkpoint 23 fix wave
        Fruntime-01): a HUMAN map comes only through :meth:`record_signed_stakeholder_map`. Returns the version."""
        if use != "DEVELOPMENT":
            raise PolicyDenied("use HUMAN is set only by the authenticated signed path (record_signed_stakeholder_map); "
                               "a caller-named principal is a DEVELOPMENT stand-in (Fruntime-01)")
        who = self._authenticated_human(recorded_by, frozenset({"owner"}), "the stakeholder map (owner confirms it)", project_id)
        return self._store_map(project_id, smap, who, "DEVELOPMENT", {"path": "DEVELOPMENT_STAND_IN"},
                               idempotency_key)

    def record_signed_stakeholder_map(self, project_id: str, signed: Mapping[str, Any], *,
                                      idempotency_key: str) -> int:
        """The owner's stakeholder map confirmation signed with their own OWNER_APPROVER key (tools/reviewer_cli.py
        stakeholder-map): verified against the composed reviewer register; the recorder is the SIGNER (also an owner
        of the trusted directory), the label HUMAN, and the signed confirmation is kept for qualified re-verification."""
        from asmh.req import signed_review as SR
        body = SR.verify_map(signed, self.reviewer_trust, project_id=project_id)
        ack = self._unapplied(signed)
        who = self._authenticated_human({"id": body["confirmed_by"]["identity"], "kind": "human"},
                                        frozenset({"owner"}), "the stakeholder map (owner confirms it)", project_id)
        try:
            return self._store_map(project_id, body["map"], who, SR.HUMAN,
                                   {"path": SR.SIGNED, "signed": thaw(dict(signed))}, idempotency_key,
                                   ack=(ack, "stakeholder-map", {"type": "stakeholder_map", "id": project_id}, who))
        except Conflict:
            self._unapplied(signed)                 # applied meanwhile (a concurrent delivery): a duplicate
            raise

    def signed_again_for(self, project_id: str, signed: Any) -> tuple[str, str] | None:
        """(kind, record id) when ``signed`` names a stakeholder map or a requirement review of the project that is decided with a signature
        in force and the file is no copy of a decision applied before: it can only be the same decision signed again. Read from what the file says, trusted for nothing."""
        from asmh.req import review as RV
        from asmh.req import signed_review as SR
        body = signed.get("body") if isinstance(signed, Mapping) else None
        if not isinstance(body, Mapping) or body.get("project_id") != project_id:
            return None
        try:
            self._unapplied(signed)
        except (ValidationError, DecisionAlreadyApplied):
            return None                                          # the steps that follow say what it is
        is_map = body.get("format") == SR.MAP_FORMAT
        rid = project_id if is_map else str(body.get("review_id"))
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RV.MAP_RECORD if is_map else RV.QUALITY_RECORD}", rid)
            if p is None or p.data.get("project_id") != project_id or (p.data.get("authentication") or {}).get("path") != SR.SIGNED:
                return None
            if is_map:
                return ("stakeholder-map", rid) if same_json(body.get("map"), p.data.get("map")) else None
            ask = u.projections.get("approval", str(body.get("ask")))
        return None if p.data.get("status") != "DECIDED" or ask is None or ask.state != "GRANTED" else ("requirement-review", rid)

    def record_signed_again(self, project_id: str, signed: Mapping[str, Any]) -> str:
        """FR-04-8: the unchanged map confirmation or requirement review, signed again by the same person with an ACTIVE key after the
        first key was revoked. It is verified like the first one and must be word for word what the record holds; it decides nothing and
        changes no record. The signature is kept with its acknowledgement, for the qualified reading. Returns the acknowledgement's id."""
        from asmh.core.api import ReadView
        from asmh.req import review as RV
        from asmh.req import signed_review as SR
        kind, rid = self.signed_again_for(project_id, signed) or (None, None)
        if kind is None:
            raise PolicyDenied("no decision of this project that was recorded with this content waits for another signature")
        digest = self._unapplied(signed)
        with self.engine.store.read() as u:
            rec = thaw(u.projections.get(f"record:{RV.MAP_RECORD if kind == 'stakeholder-map' else RV.QUALITY_RECORD}", rid).data)
            asks = [] if kind == "stakeholder-map" else SR.asks_of(ReadView(u), rid, rec)
        if kind == "stakeholder-map":
            body = SR.verify_map_of(rec, signed, self.reviewer_trust, project_id=project_id)
            who = self._authenticated_human({"id": body["confirmed_by"]["identity"], "kind": "human"}, frozenset({"owner"}), "the stakeholder map", project_id)
        else:
            ask = signed["body"].get("ask")
            if ask not in asks:
                raise PolicyDenied(f"the decision answers {ask}, which this review was never settled with")
            body = SR.verify_decision_of(rec, signed, self.reviewer_trust, project_id=project_id, review_id=rid, ask=ask)
            who = self._authenticated_human({"id": body["reviewer"]["identity"], "kind": "human"}, RV.REVIEWER_ROLES, "the REQUIREMENT_REVIEW", project_id)
        return self.engine.put_record(DECISION_ACK_RECORD, decision_ack_id(digest), {
            "decision_digest": digest, "kind": kind, "applied_to": {"type": "signed-again", "id": rid}, "signer": dict(who),
            "applied_at": self.now(), "signed": thaw(dict(signed)), "note": "the recorded decision signed again: nothing else changed"},
            project_id=project_id, actor=ACTOR, idempotency_key=f"decision-ack:{digest}", expected_version=0).entity_id

    # ------------------------------------------------------------------ consumer acknowledgement (checkpoint 27)
    def decision_ack(self, digest: str) -> dict | None:
        """The durable acknowledgement of the signed decision ``digest`` (its record), or None: never applied here."""
        with self.engine.store.read() as u:
            a = u.projections.get(f"record:{DECISION_ACK_RECORD}", decision_ack_id(digest))
        if a is None:
            return None
        if a.data.get("decision_digest") != digest:      # an id collision of 80 bits: never another decision's
            raise Conflict(f"acknowledgement {a.entity_id} is not the one of {digest} (fail closed)")
        return thaw(a.data)

    def _unapplied(self, signed: Any) -> str:
        """The signed digest of ``signed`` when it was never applied; DecisionAlreadyApplied when it was (CP26-01: a
        second delivery of the same decision is refused, never applied twice)."""
        if not isinstance(signed, Mapping):
            raise ValidationError("not a signed decision")
        digest = record_digest(thaw(dict(signed)))
        prior = self.decision_ack(digest)
        if prior is not None:
            raise DecisionAlreadyApplied(f"signed decision {digest} was applied already ({prior.get('kind')} "
                                         f"{(prior.get('applied_to') or {}).get('id')} at {prior.get('applied_at')}): "
                                         "a duplicate delivery is never applied again", digest=digest)
        return digest

    def _put_ack(self, ctx: Any, project_id: str, ack: tuple) -> None:
        """In the application's own transaction: the acknowledgement of the signed decision, create-only (a second
        one for the same digest conflicts and aborts the whole transaction: nothing is applied twice)."""
        digest, kind, applied_to, who = ack
        ctx.put_entity(f"record:{DECISION_ACK_RECORD}", decision_ack_id(digest), "RECORDED",
                       {"decision_digest": digest, "kind": kind, "applied_to": dict(applied_to),
                        "signer": dict(who), "applied_at": self.now(), "project_id": project_id}, 0)

    def _store_map(self, project_id: str, smap: Any, who: Mapping[str, str], use: str,
                   authentication: Mapping[str, Any], idempotency_key: str, ack: tuple | None = None) -> int:
        from asmh.req import review as RV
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
        data = {"map": m, "digest": stakeholder_map_digest(m), "recorded_by": dict(who), "use": use,
                "authentication": thaw(dict(authentication)), "recorded_at": self.now()}
        version = self.engine.put_record(RV.MAP_RECORD, project_id, data, project_id=project_id, actor=ACTOR,
                                         idempotency_key=idempotency_key,
                                         expected_version=prior.version if prior is not None else 0,
                                         then=(lambda ctx: self._put_ack(ctx, project_id, ack)) if ack else None
                                         ).version
        self.ensure_quality_review(project_id)
        return version

    def _review_state(self, project_id: str):
        """(entries, map record or None, set digest, members by id) of the project's requirement set now."""
        from asmh.core.api import ReadView
        from asmh.req import review as RV
        with self.engine.store.read() as u:
            view = ReadView(u)
            entries, _, digest = records.current_review_set(view, project_id)
            m = u.projections.get(f"record:{RV.MAP_RECORD}", project_id)
            members = {p.entity_id: p for p in u.projections.list("requirement")
                       if p.data.get("project_id") == project_id and RV.in_review_set(p.state, p.data)}
        return entries, m, digest, members

    def _review_approvals(self, review_id: str) -> list:
        from asmh.req import review as RV
        with self.engine.store.read() as u:
            return [a for a in u.projections.list("approval") if a.data.get("kind") == "REVIEW"
                    and thaw(a.data.get("subject") or {}) == {"type": RV.QUALITY_SUBJECT, "id": review_id}]

    def open_quality_review(self, project_id: str) -> tuple[str, str]:
        """Open the human REQUIREMENT_REVIEW of the project's CURRENT requirement set (controller act; C06.7,
        FR-RQ-13; checkpoint 23 B2): `record:requirement_review` status OPEN, bound to the exact set digest (every
        member's id, version, spec_binding and authors, and the stakeholder map digest), with the complete checklist
        (each requirement x the eight 29148 characteristics, and the set's completeness and consistency), and ONE
        REVIEW approval request for it (subject `requirement_review`, binds = review_binding: project, set digest and
        checklist; the set's authors are its authors, so B's separation of duties refuses them as approvers). Nothing
        is decided here. Idempotent per set digest (the id is derived from it). A review whose request can no longer
        be decided (EXPIRED, STALE, REVOKED) before it was decided gets a new request. Returns (review id, approval
        id)."""
        from asmh.req import review as RV
        entries, m, digest, members = self._review_state(project_id)
        if m is None:
            raise ValidationError("no stakeholder map recorded at discovery: the requirement set cannot be reviewed")
        if not entries:
            raise ValidationError(f"project {project_id} has no requirement to review")
        rid = RV.review_id(project_id, digest)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
        if p is None:
            rec = {"assurance_type": "REQUIREMENT_REVIEW", "status": "OPEN", "set": entries,
                   "independent_of": RV.authors_under_review((q.state, q.data) for q in members.values()),
                   "stakeholder_map_digest": thaw(m.data).get("digest"), "set_digest": digest,
                   "items": RV.quality_items([e["id"] for e in entries]), "opened_at": self.now()}
            with self.engine.store.read() as u:
                proposed = WD.standing(ReadView(u), project_id, entries)
            if RV.set_digest(entries, rec["stakeholder_map_digest"], proposed) != digest:
                raise Conflict(f"the requirement set of {project_id} changed while its review was opened: retried")
            if proposed:
                rec["withdrawal_proposals"] = proposed
            try:
                self.engine.put_record(RV.QUALITY_RECORD, rid, rec, project_id=project_id, actor=ACTOR,
                                       idempotency_key=f"requirement-review-open:{rid}", expected_version=0)
            except Conflict:
                pass                                       # opened by another process meanwhile
            with self.engine.store.read() as u:
                p = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
        d = thaw(p.data)
        asks = self._review_approvals(rid)
        live = sorted((a.data.get("created_at", ""), a.entity_id) for a in asks
                      if a.state in ("REQUESTED", "GRANTED", "DENIED"))
        if live:
            return rid, live[-1][1]
        # P2-RV-03: a REVOKED ask is the owner's decision, not a lapse: asked again only once the owner re-opened it
        reopened = {x.get("revoked") for x in d.get("reopened") or ()}
        revoked = sorted(a.entity_id for a in asks if a.state == "REVOKED" and a.entity_id not in reopened)
        if revoked:
            raise ReviewRevoked(f"the owner revoked the REVIEW approval {revoked[-1]} of requirement review {rid}: "
                                "not asked again until the owner re-opens it (signed owner operation "
                                f"REQUIREMENT_REVIEW_CONTROL reopen: review={rid}, approval={revoked[-1]}) or the set "
                                "is revised")
        if d.get("status") == "DECIDED":
            # Fcold-03: the decision is kept (the record is never decided twice), but its REVIEW approval lapsed
            # (EXPIRED, REVOKED, STALE: a crash between the decision and the grant, or nobody granted in time). The
            # same binding (unchanged set) is asked again, at most MAX_REVIEW_REASKS times; after that the owner is
            # asked through the plane's bounded ESCALATION, never a silent dead end
            lapsed = [a for a in asks if a.state in ("EXPIRED", "STALE")]     # P2-RV-03: REVOKED is no lapse
            key = f"requirement-review:{rid}"
            allowed = MAX_REVIEW_REASKS
            if self.waits is not None:
                w = self.waits.record(project_id, key) or {}
                gen = int(w.get("generation", 0))
                # the owner GRANTED an earlier escalation of this review and released the hold: ask again (bounded)
                if self.waits.released_decision(project_id, key) == "GRANTED":
                    allowed = MAX_REVIEW_REASKS * (gen + 2)
                elif w and w.get("status") != "ESCALATED":
                    # P3-RV-07: re-opened by the owner after a DENY (WaitBounds.reopen: a new generation): bounded
                    allowed = MAX_REVIEW_REASKS * (gen + 1)
            if len(lapsed) > allowed:
                reason = (f"requirement review {rid} was decided ({d.get('outcome')}) but its REVIEW approval lapsed "
                          f"{len(lapsed)} times without a decision (bound {allowed} re-asks)")
                if self.waits is None:
                    raise ValidationError(reason + "; no escalation (WaitBounds) port composed")
                b = self.waits.escalate(project_id, key, reason,
                                        details={"review_id": rid, "lapsed": sorted(a.entity_id for a in lapsed)})
                if b.get("action") == "DENIED":
                    # P3-RV-07: the owner DENIED this escalation: a durable disposition (no re-ask by itself; the
                    # owner re-opens it with ControlPlane.reopen_wait, or the set is revised)
                    raise ReviewEscalated(f"{reason}; the owner DENIED its escalation {b.get('escalation')}: held "
                                          f"until the owner re-opens it ({key})")
                raise ReviewEscalated(reason)
        authors = sorted(RV.barred(d))
        apr = self.approvals.request("REVIEW", {"type": RV.QUALITY_SUBJECT, "id": rid},
                                     binds_digest=RV.review_binding(d), requested_by=ACTOR["id"], authors=authors)
        return rid, apr

    def reopen_quality_review(self, project_id: str, *, by: Mapping[str, str],
                              revoked: tuple[str, str] | None = None) -> tuple[str, str]:
        """P2-RV-03: the human OWNER re-opens the current set's requirement review whose REVIEW grant they revoked: a
        NEW ask (a new approval id) that only a NEW decision answers (a kept signature answers the ask it was signed
        for, never this one). `revoked`: the (review, revoked approval) the owner named in their signed operation
        (asmh.sched.owner_operations): another current one is refused, and a repeat after a crash only completes the ask.
        Returns (review id, the new ask)."""
        from asmh.req import review as RV
        who = self._authenticated_human(by, frozenset({"owner"}), "re-opening a revoked requirement review", project_id)
        entries, m, digest, _ = self._review_state(project_id)
        rid = RV.review_id(project_id, digest)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
        if p is None:
            raise ValidationError(f"no requirement review of the current set of {project_id}")
        asks = self._review_approvals(rid)
        d = thaw(p.data)
        done = {x.get("revoked") for x in d.get("reopened") or ()}
        if revoked is not None:
            if revoked[0] != rid or revoked[1] not in {a.entity_id for a in asks if a.state == "REVOKED"}:
                raise ValidationError(f"{revoked[1]} is not a revoked grant of the current requirement review {rid}")
            if revoked[1] in done:
                return self.open_quality_review(project_id)
        if any(a.state in ("REQUESTED", "GRANTED", "DENIED") for a in asks):
            raise ValidationError(f"requirement review {rid} has a live ask: nothing to re-open")
        open_ = sorted(a.entity_id for a in asks if a.state == "REVOKED" and a.entity_id not in done)
        if not open_:
            raise ValidationError(f"requirement review {rid} has no revoked ask to re-open")
        self.engine.put_record(RV.QUALITY_RECORD, rid, {
            **{k: x for k, x in d.items() if k != "project_id"},
            "reopened": [*(d.get("reopened") or ()), *({"revoked": r, "by": who, "at": self.now()} for r in open_)]},
            project_id=project_id, actor=ACTOR, idempotency_key=f"requirement-review-reopen:{rid}:{open_[-1]}",
            expected_version=p.version)
        return self.open_quality_review(project_id)

    def review_needs(self, project_id: str) -> list[dict]:
        """Checkpoint 23 pass 2 P2-RV-01: what only a PERSON can do now for the requirement review of the project (the
        conductor's pending human work; never a silent STALLED): the stakeholder map the owner must confirm (the set is
        submitted, its SPEC approvals are held until the map and the review exist), and a review whose grant the owner
        revoked (re-open it, or revise the set). An open REVIEW ask and an ESCALATION are open approvals already."""
        from asmh.req import review as RV
        entries, m, digest, members = self._review_state(project_id)
        states = {p.state for p in members.values()}
        if not entries or "PROPOSED" not in states:
            return []
        if m is None:
            w = (self.waits.record(project_id, MAP_WAIT) if self.waits is not None else None) or {}
            return [{"kind": "STAKEHOLDER_MAP", "project_id": project_id,
                     "action": "the owner confirms the project's stakeholder map (C06.7: tools/reviewer_cli.py "
                               "stakeholder-map on <review dir>/<project>/stakeholder-map-packet.json); the "
                               "requirement review and every SPEC approval wait for it",
                     "wait": w.get("status"), "since": w.get("first_seen")}]
        rid = RV.review_id(project_id, digest)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
        asks = self._review_approvals(rid) if p is not None else []
        if p is None or any(a.state in ("REQUESTED", "GRANTED", "DENIED") for a in asks):
            return []
        reopened = {x.get("revoked") for x in thaw(p.data).get("reopened") or ()}
        revoked = sorted(a.entity_id for a in asks if a.state == "REVOKED" and a.entity_id not in reopened)
        if revoked:
            return [{"kind": "REQUIREMENT_REVIEW_REVOKED", "project_id": project_id, "review_id": rid,
                     "approval": revoked[-1],
                     "action": "the owner revoked the review's grant: the owner re-opens it "
                               f"(tools/reviewer_cli.py owner-operation, REQUIREMENT_REVIEW_CONTROL reopen, targets "
                               f"review={rid}, approval={revoked[-1]}, reason) or the set is revised"}]
        return []

    def ensure_quality_review(self, project_id: str) -> list[str]:
        """The production trigger (checkpoint 23 B2): when the project's requirement set is SUBMITTED (no DRAFT member,
        at least one PROPOSED member awaiting SPEC approval) and the stakeholder map is recorded, the human
        REQUIREMENT_REVIEW of exactly that set is open with its REVIEW request. Called after every SPEC submit (Q01)
        and stakeholder map, and as a maintenance job (a clarification, a crash between Q01 and the request).
        Returns what it opened ([] when nothing was due)."""
        # CP23-04: a recorded decision whose effects were not (all) applied (a crash, an error) is settled first, from
        # the store, re-verified; before, a REQUESTED ask of a DECIDED review made this job return for ever
        settled = self.reconcile_quality_reviews(project_id) + self._review_without_withdrawn(project_id)
        return self._ensure_quality_review(project_id) + settled

    def _ensure_quality_review(self, project_id: str) -> list[str]:
        from asmh.req import review as RV
        entries, m, digest, members = self._review_state(project_id)
        states = {p.state for p in members.values()}
        if m is not None and self.waits is not None:
            self.waits.clear(project_id, MAP_WAIT)             # a counting map wait ends once the map is recorded
        if m is None and entries and "DRAFT" not in states and "PROPOSED" in states and self.waits is not None:
            # P2-RV-01: the set is submitted and its SPEC approvals are held, but nobody confirmed the stakeholder map:
            # a bounded wait on the plane clock (no per-round write), escalated to the owner at the bound
            b = self.waits.observe(project_id, MAP_WAIT, "the requirement set is submitted but no stakeholder map is "
                                   "recorded: the owner confirms it (C06.7)", count=False)
            return [f"stakeholder map awaited ({b['action']})"] if b["action"] != "WAITING" else []
        if m is None or not entries or "DRAFT" in states or "PROPOSED" not in states:
            return []
        rid = RV.review_id(project_id, digest)
        if any(a.state in ("REQUESTED", "GRANTED", "DENIED") for a in self._review_approvals(rid)):
            return []
        try:
            rid, apr = self.open_quality_review(project_id)
        except ReviewRevoked:
            return []                                    # the owner's revocation stands (review_needs reports it)
        except ReviewEscalated as exc:
            return [f"escalated: {exc}"]
        except (ValidationError, Conflict):
            return []
        return [f"opened requirement review {rid} (REVIEW {apr})"]

    def record_quality_review(self, project_id: str, *, reviewer: Mapping[str, str], verdicts: Mapping[str, Any],
                              idempotency_key: str, review_id: str | None = None, use: str = "DEVELOPMENT",
                              notes: str = "", grant: bool = True) -> tuple[str, str]:
        """The REQUIREMENT_REVIEW decided through an in-process port that names its own principal (C06.7, FR-RQ-13;
        checkpoint 23 B2): a verdict {verdict PASS|FAIL|UNVERIFIABLE, evidence} on EVERY item of the open review of the
        project's CURRENT set (`review_id`, when given, must be that review: a stale one is refused). The reviewer is
        an authenticated human of the trusted directory with the owner or reviewer role, never an author of the set, a
        simulated stakeholder or the evaluation operator; a missing, unknown or evidence-less verdict is refused. FAIL
        and UNVERIFIABLE are recorded as `quality_defects` on the DRAFT/PROPOSED members.

        Checkpoint 23 fix wave Fruntime-01: the principal here is whatever the composing code names, so the record is
        a DEVELOPMENT stand-in (never qualified evidence) and `use` HUMAN is refused: a HUMAN review comes only through
        :meth:`record_signed_quality_review`, whose reviewer is the signer of a register-verified signature.
        Returns (review id, REVIEW approval id)."""
        if use != "DEVELOPMENT":
            raise PolicyDenied("use HUMAN is set only by the authenticated signed path (record_signed_quality_review); "
                               "a caller-named principal is a DEVELOPMENT stand-in (Fruntime-01)")
        return self._decide_quality_review(project_id, reviewer, verdicts, idempotency_key=idempotency_key,
                                           review_id=review_id, use="DEVELOPMENT",
                                           authentication={"path": "DEVELOPMENT_STAND_IN"}, notes=notes,
                                           grant=grant)

    def quality_review_packet(self, project_id: str) -> dict:
        """The packet of the project's open REQUIREMENT_REVIEW (the current set), for the person who decides it
        (tools/reviewer_cli.py requirement-review): review id, set digest, binding, checklist and each member's
        content. Opens the review (and its REVIEW request) when it is due."""
        from asmh.core.api import ReadView
        from asmh.req import coverage
        from asmh.req import review as RV
        from asmh.req import signed_review as SR
        entries, m, _, members = self._review_state(project_id)
        states = {p.state for p in members.values()}
        if m is None or not entries or "DRAFT" in states or "PROPOSED" not in states:
            raise ValidationError(f"no requirement review is due for {project_id} (no stakeholder map, or the set is "
                                  "not submitted)")
        rid, apr = self.open_quality_review(project_id)
        with self.engine.store.read() as u:
            rec = thaw(u.projections.get(f"record:{RV.QUALITY_RECORD}", rid).data)
            reqs = {e["id"]: thaw(u.projections.get("requirement", e["id"]).data) for e in rec["set"]}
            parents = self._parents(u, reqs)
            a = u.projections.get("approval", apr)
            questions = coverage.open_questions(coverage.project_report(ReadView(u), project_id))
        # P2-RV-03: the packet names the ask a decision answers (only an open one: a decided ask takes no decision)
        return SR.build_packet(rid, rec, reqs, RV.review_binding(rec),
                               ask=apr if a is not None and a.state == "REQUESTED" else None, questions=questions, parents=parents)

    @staticmethod
    def _parents(u: Any, reqs: Mapping[str, Mapping[str, Any]]) -> dict[str, dict]:
        """requirement id -> the data of the requirement it derives from or has as its parent."""
        out = {}
        for rid, d in reqs.items():
            ref = d.get("parent") or (d.get("derived_from") or {}).get("parent")
            up = u.projections.get("requirement", str((ref or {}).get("id") if isinstance(ref, Mapping) else ref or ""))
            if up is not None and up.data.get("project_id") == d.get("project_id"):
                out[rid] = thaw(up.data)
        return out

    def record_signed_quality_review(self, project_id: str, signed: Mapping[str, Any], *,
                                     idempotency_key: str) -> tuple[str, str]:
        """The person's REQUIREMENT_REVIEW signed with their OWN owner-registered reviewer key (tools/reviewer_cli.py
        requirement-review; checkpoint 23 fix wave Fruntime-01). The signature is verified against the composed
        reviewer register (ACTIVE key, INDEPENDENT_VERIFIER or OWNER_APPROVER) over a decision of exactly the
        project's CURRENT open review (review id, set digest, binding and checklist); the reviewer is the SIGNER (who
        must also be a human of the trusted directory with the owner or reviewer role, independent of the set); the
        label is HUMAN; the signed decision is kept in the record (`authentication`) for qualified re-verification.
        No register composed, a bad or revoked signature, a foreign or stale review: refused, nothing recorded."""
        from asmh.req import review as RV
        from asmh.req import signed_review as SR
        entries, m, digest, members = self._review_state(project_id)
        rid = RV.review_id(project_id, digest)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
        if p is None:
            raise ValidationError(f"no open requirement review of the current set of {project_id}")
        rec = thaw(p.data)
        # P2-RV-03: a signed decision answers exactly the ask now open for this review, once; an expired or revoked
        # ask's decision (an older copy kept on disk) never answers a later ask
        ask = sorted((a.data.get("created_at", ""), a.entity_id) for a in self._review_approvals(rid)
                     if a.state == "REQUESTED")
        body = SR.verify_decision(signed, self.reviewer_trust, project_id=project_id, review_id=rid,
                                  set_digest=digest, binding=RV.review_binding(rec), items=list(rec["items"]),
                                  ask=ask[-1][1] if ask else None, proposals=rec.get("withdrawal_proposals"))
        who = {"id": str(body["reviewer"]["identity"]), "kind": "human"}
        if fixed := [r for r in body.get("withdraw") or () if self.get("requirement", r).state not in WITHDRAWABLE]:
            raise ValidationError(f"cannot withdraw {fixed}: an approved requirement is changed by a change request, not by the "
                                  "review of the set")
        if held := sorted({q.entity_id for q in members.values() if q.entity_id not in (body.get("withdraw") or ())
                           and any(f'"{r}"' in json.dumps([thaw(q.data).get(k) for k in ("depends_on", "parent", "derived_from")])
                                   for r in body.get("withdraw") or ())}):
            raise ValidationError(f"cannot withdraw {body['withdraw']}: {held} depend on what is withdrawn; have them revised first")
        ack = self._unapplied(signed)               # checkpoint 27 / CP26-01: after verification, before any effect
        try:
            return self._decide_quality_review(project_id, who, body["verdicts"], idempotency_key=idempotency_key,
                                               review_id=rid, use=SR.HUMAN,
                                               authentication={"path": SR.SIGNED, "signed": thaw(dict(signed))},
                                               notes=str(body.get("notes") or ""), security=body.get("security"),
                                               ack=(ack, "requirement-review",
                                                    {"type": RV.QUALITY_RECORD, "id": rid, "ask": body.get("ask")},
                                                    who))
        except Conflict:
            self._unapplied(signed)                 # applied meanwhile (a concurrent delivery): a duplicate
            raise

    def _decide_quality_review(self, project_id: str, reviewer: Mapping[str, str], verdicts: Mapping[str, Any], *,
                               idempotency_key: str, review_id: str | None, use: str,
                               authentication: Mapping[str, Any], notes: str,
                               grant: bool = True, ack: tuple | None = None, security: Mapping[str, Any] | None = None) -> tuple[str, str]:
        from asmh.req import review as RV
        from asmh.req import security as SEC
        who = self._authenticated_human(reviewer, RV.REVIEWER_ROLES, "the REQUIREMENT_REVIEW", project_id)
        if use not in USES:
            raise ValidationError(f"use is one of {USES}")
        entries, m, digest, members = self._review_state(project_id)
        if m is None:
            raise ValidationError("no stakeholder map recorded at discovery: the requirement set cannot be reviewed")
        if not entries:
            raise ValidationError(f"project {project_id} has no requirement to review")
        if named_in(who["id"], RV.simulated_stakeholders(thaw(m.data).get("map"))):
            raise PolicyDenied(f"{who['id']} is a simulated stakeholder: a simulated persona never approves anything")
        if named_in(who["id"], RV.authors_under_review((q.state, q.data) for q in members.values())):
            raise PolicyDenied(f"{who['id']} authored a requirement of the set that nobody approved yet: the review must be independent")
        for q in members.values():
            author = RV.human_author(q.data) if q.state != "APPROVED" else None
            if author and (why := records.not_shown(self.other_person, who["id"], author)):
                raise PolicyDenied(f"the review of {q.entity_id} must be independent: {why} (CR-0083)")
        current = RV.review_id(project_id, digest)
        if review_id is not None and review_id != current:
            raise ValidationError(f"requirement review {review_id} is not the review of the current requirement set "
                                  "(the set or the stakeholder map changed since it was opened: stale)")
        rid, apr = self.open_quality_review(project_id)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
            ask = u.projections.get("approval", apr)
        # P2-RV-02: ONE role rule, checked here before anything is recorded: the decider holds the role the review's
        # REVIEW ask is requested for (so the same human can settle it); an ask requested for another role is refused
        need = (thaw(ask.data).get("required_role") if ask is not None else None)
        if need not in RV.REVIEWER_ROLES or need not in self._held(who["id"], project_id):
            raise PolicyDenied(f"{who['id']} does not hold the role {need!r} the REVIEW ask {apr} of requirement review "
                               f"{rid} needs: nothing recorded (P2-RV-02)")
        d = thaw(p.data)
        if use != "HUMAN" and (open_ := WD.unanswered(d.get("withdrawal_proposals") or ())):
            raise PolicyDenied(f"an agent proposes to withdraw {[x['requirement'] for x in open_]}: only the owner's signed decision answers "
                               "that (RUN-09), never a caller-named principal")
        items = list(d["items"])
        v = thaw(verdicts) if isinstance(verdicts, Mapping) else None
        if v is None:
            raise ValidationError("verdicts is a mapping {item: {verdict: PASS|FAIL|UNVERIFIABLE, evidence: text}}")
        bad = RV.verdict_problems(items, v)
        if bad:
            raise ValidationError("requirement-quality review refused: " + "; ".join(bad[:6]))
        got = {i: {"verdict": v[i]["verdict"], "evidence": str(v[i]["evidence"])[:2000]} for i in items}
        if d.get("status") == "DECIDED":
            if d.get("reviewer") != who or d.get("verdicts") != got or d.get("use") != use or use == "HUMAN" and d.get("security") != thaw(security):
                by = (d.get("reviewer") or {}).get("id", "")
                lapsed = [q.entity_id for q in members.values() if q.state == "PROPOSED" and q.data.get("supersedes") and RV.human_author(q.data)
                          and records.not_shown(self.other_person, by, RV.human_author(q.data))]
                raise PolicyDenied(f"requirement review {rid} is decided already by {d.get('reviewer')}: it is never decided again or otherwise"
                                   + (f". It does not count now, because the register does not show {by} to be another person than the author; "
                                      + records.way_on(lapsed[0]) if lapsed else ""))
            stored = p
            if ack is not None:
                # the same decision signed again (another signed digest: e.g. a re-signature with an ACTIVE key after a
                # VOID row): its acknowledgement commits with the row it may create, or alone when nothing changes
                self._ensure_settlement_row(project_id, rid, apr, who=who, use=use, grant=grant,
                                            authentication=authentication, outcome=thaw(stored.data).get("outcome"),
                                            ack=ack)
                self._quality_pointers(project_id, rid)
                return rid, apr
        else:
            defects = RV.verdict_defects(items, got)
            # CR-0084: whether each requirement is security-relevant: the signer's answers, or in a development run the rule's own
            if use == "HUMAN":
                answered = {"security": thaw(security), "security_by": SEC.PERSON} if security is not None else {}
            else:
                with self.engine.store.read() as u:
                    reqs = {e["id"]: thaw(members[e["id"]].data) for e in entries}
                    parents = self._parents(u, reqs)
                answered = {"security": SEC.corrected((SEC.proposal(r, q, parents.get(r)) for r, q in reqs.items()), by=SEC.RULE), "security_by": SEC.RULE}
            # CP23-04: the decision and its settlement row ('recorded, not yet settled') commit together, so a crash
            # after this write is completed by the next maintenance round, never consumed with its ask left open
            row = self._row_data(rid, apr, who=who, use=use, grant=grant, authentication=authentication,
                                 outcome="DEFECTS" if defects else "PASS")
            stored = self.engine.put_record(RV.QUALITY_RECORD, rid, {
                **{k: x for k, x in d.items() if k != "project_id"}, "status": "DECIDED", "verdicts": got,
                "reviewer": who, "use": use, "authentication": thaw(dict(authentication)), "approval": apr,
                "defects": defects, "outcome": "DEFECTS" if defects else "PASS", "notes": str(notes)[:2000], **answered,
                "decided_at": self.now()},
                project_id=project_id, actor=ACTOR, idempotency_key=idempotency_key, expected_version=p.version,
                then=lambda ctx: (self._settlement_row(ctx, project_id, row),
                                  self._put_ack(ctx, project_id, ack) if ack is not None else None))
        self._ensure_settlement_row(project_id, rid, apr, who=who, use=use, grant=grant,
                                    authentication=authentication, outcome=thaw(stored.data).get("outcome"))
        self._quality_pointers(project_id, rid)
        return rid, apr

    # ------------------------------------------------------------------------------- settlement (CP23-04)
    # The decision and its settlement row commit in ONE transaction (``put_record(..., then=)``); the effects (quality
    # pointers, the REVIEW grant/deny by the reviewer, every SPEC denial on DEFECTS) are applied idempotently and the
    # row is marked SETTLED only once all of them are; every maintenance round reconciles RECORDED rows. K2 unchanged:
    # the row is a controller record (no lifecycle), the effects are the existing A01/A02 decisions.
    def _settlement_row(self, ctx: Any, project_id: str, row: Mapping[str, Any]) -> None:
        """In the decision's own transaction: the durable 'recorded, not yet settled' row of (review, ask)."""
        ctx.put_entity(f"record:{SETTLEMENT_RECORD}", settlement_id(row["review_id"], row["ask"]), "RECORDED",
                       {**thaw(dict(row)), "project_id": project_id}, 0)

    def _row_data(self, rid: str, apr: str, *, who: Mapping[str, str], use: str, grant: bool,
                  authentication: Mapping[str, Any], outcome: str | None) -> dict:
        with self.engine.store.read() as u:
            a = u.projections.get("approval", apr)
        return {"review_id": rid, "ask": apr, "binds_digest": a.data.get("binds_digest") if a is not None else None,
                "reviewer": dict(who), "use": use, "grant": bool(grant), "outcome": outcome,
                "authentication": thaw(dict(authentication)), "status": "RECORDED", "recorded_at": self.now()}

    def _ensure_settlement_row(self, project_id: str, rid: str, apr: str, ack: tuple | None = None,
                               **kw: Any) -> None:
        """The same decision recorded again for ``apr`` (a re-ask answered by the same reviewer, a re-signature with an
        ACTIVE key after a VOID row; checkpoint 27: never the same signed decision twice, see ``ack``): its row is
        created when absent, and a VOID row of an ask that is still REQUESTED is replaced by this freshly verified
        decision. A RECORDED or SETTLED row is kept. ``ack`` (a signed decision's acknowledgement) commits in the
        row's transaction, or alone (create-only) when no row is written."""
        sid = settlement_id(rid, apr)
        for _ in range(3):
            with self.engine.store.read() as u:
                cur = u.projections.get(f"record:{SETTLEMENT_RECORD}", sid)
                a = u.projections.get("approval", apr)
            if cur is not None and (cur.data.get("status") != "VOID" or a is None or a.state != "REQUESTED"):
                if ack is not None:
                    self.engine.put_record(DECISION_ACK_RECORD, decision_ack_id(ack[0]),
                                           {"decision_digest": ack[0], "kind": ack[1], "applied_to": dict(ack[2]),
                                            "signer": dict(ack[3]), "applied_at": self.now(),
                                            "note": "the decision it carries was recorded before: nothing changed"},
                                           project_id=project_id, actor=ACTOR,
                                           idempotency_key=f"decision-ack:{ack[0]}", expected_version=0)
                return
            data = self._row_data(rid, apr, **kw)
            try:
                self.engine.put_record(SETTLEMENT_RECORD, sid, data, project_id=project_id, actor=ACTOR,
                                       idempotency_key=f"settlement:{record_digest(data)}",
                                       expected_version=cur.version if cur is not None else 0,
                                       then=(lambda ctx: self._put_ack(ctx, project_id, ack)) if ack else None)
                return
            except Conflict:
                if ack is not None and self.decision_ack(ack[0]) is not None:
                    raise
                continue

    def _quality_pointers(self, project_id: str, rid: str) -> None:
        """Each member of the decided review's set (while it is the CURRENT set) names the record and its defects;
        idempotent (an unchanged pointer writes nothing)."""
        from asmh.req import review as RV
        entries, _, digest, members = self._review_state(project_id)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
        if p is None or p.data.get("status") != "DECIDED" or RV.review_id(project_id, digest) != rid:
            return
        rec = thaw(p.data)
        ptr = {"review_id": rid, "digest": record_digest(rec)}
        for e in entries:
            q = members[e["id"]]
            if q.state == "APPROVED":
                continue                     # an approved version is never re-gated by a later review
            own = rec["defects"].get(e["id"], []) + [f"set {x}" for x in rec["defects"].get("SET", [])]
            if thaw(q.data).get("quality_review") == ptr and list(q.data.get("quality_defects") or ()) == own:
                continue
            self._put("requirement", e["id"], {"quality_review": ptr, "quality_defects": own},
                      "independent requirement-quality review recorded (C06.7)")

    def settle_quality_review(self, review_id: str, approval_id: str, binds_digest: str, *, grant: bool,
                              decider: Mapping[str, str] | None = None) -> list[str]:
        """B's decision of the review's REVIEW approval by its REVIEWER (the record's reviewer: the authenticated
        signer, or the development stand-in; never another principal): granted only when the human grants and the
        outcome is PASS; denied otherwise. Checkpoint 23 fix wave Fruntime-02: on DEFECTS, the SPEC approval of every
        PROPOSED member the review gates is DENIED too (pass 2: also the members without a defect of their own, marked
        `returned_with_set`: they are resubmitted with the revised set, never reworked on their own; left PROPOSED,
        their approvals stopped being current once a sibling changed), by the same human (A02, then Q03: DRAFT); the
        requirements agent revises it through the existing CR-0016 SPEC_DENIED rework loop (bounded per stage kind
        and escalated to the owner when exhausted), the defects shown on the requirement; the revised set gets a new
        review. Returns what was done.

        CP23-04: this applies the decision's durable settlement row (recorded with the decision) idempotently, through
        the same reconciler every maintenance round runs; a crash or an error part-way is completed by the next round,
        never left as a DECIDED review with a REQUESTED ask. ``grant=False`` (the human withholds the grant) is kept
        on the row before anything is applied."""
        from asmh.req import review as RV
        with self.engine.store.read() as u:
            r = u.projections.get(f"record:{RV.QUALITY_RECORD}", review_id)
        rec = thaw(r.data) if r is not None else {}
        if rec.get("status") != "DECIDED":
            raise ValidationError(f"requirement review {review_id} is not decided: nothing to settle")
        if decider is not None and dict(decider).get("id") != (rec.get("reviewer") or {}).get("id"):
            raise PolicyDenied("only the reviewer who decided the requirement review settles its REVIEW approval")
        pid = rec["project_id"]
        sid = settlement_id(review_id, approval_id)
        row = self._legacy_row(pid, review_id, approval_id) or self._row(sid)
        if row is None:
            raise ValidationError(f"no recorded decision of requirement review {review_id} answers {approval_id}")
        if row.data.get("binds_digest") != binds_digest:
            raise Conflict("binds_digest does not match the recorded decision's ask (something bound changed)")
        if not grant and row.data.get("grant") and row.data.get("status") == "RECORDED":
            try:
                self.engine.put_record(SETTLEMENT_RECORD, sid, {**{k: x for k, x in thaw(row.data).items()
                                                                   if k != "project_id"}, "grant": False},
                                       project_id=pid, actor=ACTOR, idempotency_key=f"settlement-withhold:{sid}",
                                       expected_version=row.version)
            except Conflict:
                pass                                      # settled meanwhile: the row as it is decides
        return self._apply_settlement(pid, sid)

    def reconcile_quality_reviews(self, project_id: str) -> list[str]:
        """CP23-04: settle every recorded-but-unsettled requirement review decision of the project (the
        ``requirement_review`` and ``signed_requirement_review`` maintenance jobs, the conductor before it asks a
        person). Re-verifies each before its first effect; a lapsed, superseded or no longer authentic decision is
        VOID and grants nothing. Returns what was done."""
        from asmh.req import review as RV
        out: list[str] = []
        with self.engine.store.read() as u:
            decided = [(p.entity_id, p.data.get("approval")) for p in u.projections.list(f"record:{RV.QUALITY_RECORD}")
                       if p.data.get("project_id") == project_id and p.data.get("status") == "DECIDED"]
        for rid, apr in decided:
            if apr:
                self._legacy_row(project_id, rid, apr)
        with self.engine.store.read() as u:
            rows = sorted((p.data.get("recorded_at") or "", p.entity_id)
                          for p in u.projections.list(f"record:{SETTLEMENT_RECORD}")
                          if p.data.get("project_id") == project_id and p.data.get("status") == "RECORDED")
        for _, sid in rows:
            out += self._apply_settlement(project_id, sid)
        return out

    def resign_asks(self, project_id: str) -> list[str]:
        """The open REVIEW asks whose recorded decision was VOIDed because its signature no longer verifies (a revoked
        key, an altered row): the reviewer signs the same ask again (the file channel lists it in owner_steps)."""
        with self.engine.store.read() as u:
            rows = [thaw(p.data) for p in u.projections.list(f"record:{SETTLEMENT_RECORD}")
                    if p.data.get("project_id") == project_id and p.data.get("status") == "VOID"
                    and p.data.get("void_kind") == "SIGNER"]
            return sorted(r["ask"] for r in rows
                          if (u.projections.get("approval", r.get("ask")) or SimpleNamespace(state=None)).state
                          == "REQUESTED")

    def _row(self, sid: str):
        with self.engine.store.read() as u:
            return u.projections.get(f"record:{SETTLEMENT_RECORD}", sid)

    def _legacy_row(self, project_id: str, rid: str, apr: str):
        """ABSENT row (a decision recorded before CP23-04, or whose row was lost): only a SIGNED decision whose ask is
        the record's own ``approval`` and still REQUESTED gets a row, from the record's own kept signature (re-verified
        before any effect like every row). A DEVELOPMENT record without a row carries no grant intent: nothing."""
        from asmh.req import review as RV
        from asmh.req import signed_review as SR
        sid = settlement_id(rid, apr)
        with self.engine.store.read() as u:
            cur = u.projections.get(f"record:{SETTLEMENT_RECORD}", sid)
            p = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
            a = u.projections.get("approval", apr)
        if cur is not None or p is None or a is None or a.state != "REQUESTED":
            return cur
        rec = thaw(p.data)
        auth = rec.get("authentication") or {}
        if rec.get("status") != "DECIDED" or rec.get("approval") != apr or auth.get("path") != SR.SIGNED:
            return None
        data = self._row_data(rid, apr, who=rec["reviewer"], use=rec.get("use"), grant=True, authentication=auth,
                              outcome=rec.get("outcome"))
        try:
            return self.engine.put_record(SETTLEMENT_RECORD, sid, {**data, "legacy": True}, project_id=project_id,
                                          actor=ACTOR, idempotency_key=f"settlement-legacy:{sid}", expected_version=0)
        except Conflict:
            return self._row(sid)

    def _settlement_problem(self, project_id: str, row: Mapping[str, Any], rec: Mapping[str, Any],
                            a: Any) -> tuple[str, str] | None:
        """Before the FIRST effect: why this recorded decision may not be applied now, as (kind, reason): VOID (a
        lapsed or superseded ask, a row that is not what was recorded), SIGNER (the kept signature no longer verifies:
        a revoked key, an altered row: VOID and the owner is told), WAIT (nothing to verify with: retried)."""
        from asmh.req import review as RV
        from asmh.req import signed_review as SR
        rid, ask = row.get("review_id"), row.get("ask")
        _, _, digest, _ = self._review_state(project_id)
        if rec.get("status") != "DECIDED" or rec.get("project_id") != project_id:
            return "VOID", f"requirement review {rid} is not a decided review of {project_id}"
        if RV.review_id(project_id, digest) != rid or rec.get("set_digest") != digest:
            return "VOID", (f"requirement review {rid} is superseded: the requirement set or the stakeholder map "
                            "changed since it was decided (its ask is stale; the current set has its own review)")
        ad = thaw(a.data)
        if ad.get("kind") != "REVIEW" or ad.get("subject") != {"type": RV.QUALITY_SUBJECT, "id": rid} \
                or ad.get("project_id") != project_id:
            return "VOID", f"{ask} is not the REVIEW ask of requirement review {rid}"
        if not row.get("binds_digest") or ad.get("binds_digest") != row.get("binds_digest") \
                or RV.review_binding(rec) not in list((ad.get("binds") or {}).get("artifact_digests") or ()):
            return "VOID", f"the ask {ask} binds another digest than the recorded decision of {rid}"
        try:
            expired = _ts(ad["expires_at"]) <= _ts(self.now())
        except (KeyError, TypeError, ValueError):
            expired = True
        if expired:
            return "VOID", f"the ask {ask} expired before the decision was settled (a new ask needs a new decision)"
        newest = sorted((x.data.get("created_at", ""), x.entity_id) for x in self._review_approvals(rid)
                        if x.state == "REQUESTED")
        if not newest or newest[-1][1] != ask:
            return "VOID", f"the ask {ask} is not the open ask of requirement review {rid} any more"
        who = dict(rec.get("reviewer") or {})
        if dict(row.get("reviewer") or {}) != who or row.get("outcome") != rec.get("outcome") \
                or row.get("use") != rec.get("use"):
            return "SIGNER", f"the settlement row of {ask} is not the recorded decision of {rid} (altered)"
        try:
            self._authenticated_human(who, RV.REVIEWER_ROLES, "settling the REQUIREMENT_REVIEW", project_id)
        except PolicyDenied as exc:
            return "SIGNER", str(exc)
        if ad.get("required_role") not in self._held(who["id"], project_id):
            return "SIGNER", f"{who.get('id')} no longer holds the role {ad.get('required_role')!r} of {ask}"
        auth = row.get("authentication") or {}
        if rec.get("use") == SR.HUMAN or auth.get("path") == SR.SIGNED:
            if self.reviewer_trust is None:
                return "WAIT", "no reviewer register composed: a signed decision cannot be re-verified (fail closed)"
            try:
                if auth.get("path") != SR.SIGNED or not auth.get("signed"):
                    raise PolicyDenied("the row holds no signed decision")
                body = SR.verify_decision(auth["signed"], self.reviewer_trust, project_id=project_id, review_id=rid,
                                          set_digest=digest, binding=RV.review_binding(rec),
                                          items=list(rec["items"]), ask=ask, proposals=rec.get("withdrawal_proposals"))
                got = {i: {"verdict": body["verdicts"][i]["verdict"],
                           "evidence": str(body["verdicts"][i]["evidence"])[:2000]} for i in rec["items"]}
                if got != rec.get("verdicts") or str(body["reviewer"]["identity"]) != who.get("id"):
                    raise PolicyDenied("the signed decision is not what the record holds")
            except (AsmhError, KeyError, TypeError) as exc:
                return "SIGNER", f"the kept signed decision of {ask} does not verify now: {exc}"
        elif auth.get("path") != "DEVELOPMENT_STAND_IN" or rec.get("use") != "DEVELOPMENT":
            return "SIGNER", f"the settlement row of {ask} has no authentication of the recorded decision"
        return None

    def _put_row(self, project_id: str, sid: str, patch: Mapping[str, Any]) -> None:
        for _ in range(3):
            cur = self._row(sid)
            if cur is None:
                return
            data = {**{k: x for k, x in thaw(cur.data).items() if k != "project_id"}, **thaw(dict(patch))}
            try:
                self.engine.put_record(SETTLEMENT_RECORD, sid, data, project_id=project_id, actor=ACTOR,
                                       idempotency_key=f"settlement:{cur.version}:{record_digest(data)}",
                                       expected_version=cur.version)
                return
            except Conflict:
                continue

    def _apply_settlement(self, project_id: str, sid: str) -> list[str]:
        """Apply one recorded decision: (1) re-verify it, (2) the quality pointers, (3) the REVIEW grant/deny by the
        reviewer, (4) on DEFECTS every gated SPEC denial; then SETTLED. Each step is skipped when already applied (an
        ask decided by exactly this reviewer the way the decision says; a SPEC approval no longer REQUESTED), so a
        replay never decides anything twice. An effect that fails is a bounded wait (WaitBounds: escalated to the
        owner at the plane's bound), never a silent log line."""
        from asmh.req import review as RV
        row = self._row(sid)
        if row is None:
            return []
        d = thaw(row.data)
        if d.get("status") == "SETTLED":
            return list(d.get("effects") or ())
        if d.get("status") != "RECORDED":
            return []
        rid, ask = d.get("review_id"), d.get("ask")
        key = f"requirement-review-settlement:{rid}"
        if self.waits is not None and self.waits.held(project_id, key):
            return [f"requirement review {rid}: settlement of {ask} escalated to the owner (held)"]
        with self.engine.store.read() as u:
            r = u.projections.get(f"record:{RV.QUALITY_RECORD}", rid)
            a = u.projections.get("approval", ask)
        rec = thaw(r.data) if r is not None else {}
        who = dict(rec.get("reviewer") or {})
        want = "GRANTED" if d.get("grant") and rec.get("outcome") == "PASS" else "DENIED"
        label = f" (requirement review {rid}, {rec.get('use')})"
        out: list[str] = []
        if a is None:
            return self._void(project_id, sid, d, "VOID", f"the ask {ask} does not exist")
        if a.state == "REQUESTED":
            why = self._settlement_problem(project_id, d, rec, a)
            if why is not None:
                if why[0] == "WAIT":
                    return [f"requirement review {rid}: {ask} not settled yet: {why[1]}"]
                return self._void(project_id, sid, d, *why)
            self._quality_pointers(project_id, rid)
            try:
                if want == "GRANTED":
                    self.approvals.grant(ask, who, a.data["binds_digest"])
                else:
                    self.approvals.deny(ask, who, notes=str(rec.get("notes") or ""))
            except AsmhError as exc:
                if not self._decided_by(ask, want, who):
                    return self._settle_failed(project_id, rid, key, [f"REVIEW {ask}: {exc}"])
            out.append(f"{'granted' if want == 'GRANTED' else 'denied'} {ask} by {who.get('id')}{label}")
        elif not self._decided_by(ask, want, who):
            return self._void(project_id, sid, d, "VOID", f"the ask {ask} is {a.state} (not decided by this decision "
                                                          "of its reviewer): the decision is not applied")
        if want == "DENIED" and rec.get("outcome") == "DEFECTS":
            failed: list[str] = []
            with self.engine.store.read() as u:
                reqs = [q for q in u.projections.list("requirement")
                        if q.data.get("project_id") == project_id and q.state == "PROPOSED"
                        and isinstance(q.data.get("quality_review"), Mapping)
                        and q.data["quality_review"].get("review_id") == rid]
            for q in sorted(reqs, key=lambda q: q.entity_id):
                spec = q.data.get("pending_spec_approval")
                with self.engine.store.read() as u:
                    sa = u.projections.get("approval", spec) if spec else None
                if sa is None or sa.state != "REQUESTED":
                    continue                       # denied before a crash (or no longer open): nothing to redo
                own = list(q.data.get("quality_defects") or ())
                try:
                    if not own:          # returned with its set: nothing of its own to revise (spec_denial skips it)
                        self._put("requirement", q.entity_id, {"returned_with_set": rid},
                                  "returned with its requirement set (requirement review DEFECTS)")
                    self.approvals.deny(spec, who, notes=str(rec.get("notes") or ""))
                    out.append(f"denied SPEC {spec} of {q.entity_id} by {who.get('id')}: "
                               + (f"requirement-quality defects {own[:4]} (Q03: back to DRAFT for revision)" if own
                                  else "returned with its set (no defect of its own; resubmitted with the revised "
                                       "set)"))
                except AsmhError as exc:
                    if not self._decided_by(spec, "DENIED", who):
                        failed.append(f"SPEC {spec} of {q.entity_id} not denied: {exc}"[:500])
            if not failed:
                done, failed = self._withdraw(project_id, rid, d, rec, who)
                out += done
            if failed:
                return out + self._settle_failed(project_id, rid, key, failed)
        done, failed = self._answer_proposals(project_id, rid, d, rec, who)
        out += done
        if failed:
            return out + self._settle_failed(project_id, rid, key, failed)
        self._put_row(project_id, sid, {"status": "SETTLED", "settled_at": self.now(), "effects": out})
        if self.waits is not None:
            self.waits.clear(project_id, key)
        return out

    def _withdraw(self, project_id: str, rid: str, row: Mapping[str, Any], rec: Mapping[str, Any],
                  who: Mapping[str, str]) -> tuple[list[str], list[str]]:
        """RUN-09: the requirements the owner's signed decision withdraws leave the set (K2 Q05, the owner's own act: the actor
        is the signer, and the kept signature is verified again here, whatever the stored row says). Before, a requirement
        the reviewer found unnecessary stayed a DRAFT for ever and held every other SPEC back. Only content the decision
        was made for: one revised since is left alone and said so. Returns (done, failed)."""
        from asmh.req import review as RV
        from asmh.req import signed_review as SR
        signed = (row.get("authentication") or {}).get("signed")
        if not ((signed or {}).get("body") or {}).get("withdraw"):
            return [], []
        try:
            body = SR.verify_decision(signed, self.reviewer_trust, project_id=project_id, review_id=rid,
                                      set_digest=rec["set_digest"], binding=RV.review_binding(rec),
                                      items=list(rec["items"]), ask=row.get("ask"),
                                      proposals=rec.get("withdrawal_proposals"))
            if body["reviewer"]["identity"] != who.get("id"):
                raise PolicyDenied("the signed decision is not its reviewer's")
        except AsmhError as exc:
            return [], [f"withdrawal of {signed['body']['withdraw']}: {exc}"[:500]]
        bound = {e["id"]: e.get("spec_binding") for e in rec["set"]}
        done, failed = [], []
        for r in body["withdraw"]:
            q = self.get("requirement", r)
            if q.state == "WITHDRAWN":
                continue                               # withdrawn before a crash: nothing to redo
            if q.state not in WITHDRAWABLE or records.spec_binding(q.data) != bound.get(r):
                done.append(f"{r} not withdrawn: it was changed since requirement review {rid}")
                continue
            try:
                self.engine.transition(Command("requirement", r, "Q05", q.version, dict(who), f"requirement-withdraw:{rid}:{r}",
                                               project_id, guard_inputs={"session": True, "requirement_review": rid},
                                               payload={"review_id": rid, "ask": row.get("ask")}))
                done.append(f"withdrew {r} by {who.get('id')} (Q05, requirement review {rid})")
            except AsmhError as exc:
                failed.append(f"{r} not withdrawn: {exc}"[:500])
        return done, failed

    def propose_withdrawal(self, task: Mapping[str, Any], req_id: str, reason: str, *, run_id: str | None = None) -> str:
        """Decision 14: record an agent's proposal to withdraw the DRAFT or PROPOSED requirement ``req_id`` as it is now
        (asmh/req/withdrawal.py). Changes no state: the owner's signed review accepts or refuses it. The defects of the last review
        are answered by the proposal (as by a revision), so the set can be submitted and the owner is asked."""
        q = self.get("requirement", req_id)
        d = thaw(q.data)
        if d.get("project_id") != task["project_id"]:
            raise ValidationError(f"{req_id} is not a requirement of this project. Nothing was recorded.")
        if q.state not in WITHDRAWABLE or d.get("derived_from"):
            raise ValidationError(f"{req_id} is {'a derived requirement' if d.get('derived_from') else q.state}: only a DRAFT or PROPOSED requirement "
                                  "of the request is proposed for withdrawal. Nothing was recorded.")
        if self.reviewer_trust is None:
            raise PolicyDenied("no owner's signed review is composed here, so nobody could answer the proposal: revise the requirement instead")
        reason = " ".join(str(reason or "").split())
        if len(reason) < 10 or reason == " ".join(str(d.get("statement") or "").split()):
            raise ValidationError(f"`statement` says why {req_id} is wrong and has to go; it is not the requirement's own text. Nothing was recorded.")
        with self.engine.store.read() as u:
            view = ReadView(u)
            entries = records.current_review_set(view, task["project_id"])[0]
            others = {e["id"] for e in entries} - {req_id} - {p["requirement"] for p in WD.unanswered(WD.standing(view, task["project_id"], entries))}
            needs = sorted(p.entity_id for p in u.projections.list("requirement") if p.entity_id in others and any(
                f'"{req_id}"' in json.dumps(thaw(p.data).get(k)) for k in ("depends_on", "parent", "derived_from")))
            binding = records.spec_binding(d)
            wid = WD.proposal_id(req_id, int(d.get("version") or 1), binding)
            prior = u.projections.get(f"record:{WD.RECORD}", wid)
        if prior is not None and prior.data.get("status") != "OPEN":
            raise ValidationError(f"the withdrawal of {req_id} with this content was {str(prior.data.get('status')).lower()} "
                                  f"({(thaw(prior.data).get('answer') or {}).get('by', 'its content changed since')}): it is not proposed again. Revise it.")
        if not others:
            raise ValidationError("a set keeps at least one requirement: revise this one instead. Nothing was recorded.")
        if needs:
            raise ValidationError(f"{needs} depend on {req_id}: revise them first. Nothing was recorded.")
        if prior is None:
            by = {"role": task.get("role"), "task": task["id"], "run": run_id}
            self.engine.put_record(WD.RECORD, wid, {"requirement": req_id, "version": int(d.get("version") or 1), "spec_binding": binding,
                                                    "reason": reason[:1000], "proposed_by": by, "proposed_at": self.now(), "status": "OPEN",
                                                    "title": d.get("title"), "answers_defects": list(d.get("quality_defects") or ())},
                                   project_id=task["project_id"], actor=ACTOR, idempotency_key=f"withdrawal-proposal:{wid}", expected_version=0)
        if d.get("quality_defects"):
            self._put("requirement", req_id, {"quality_defects": [], "quality_review": None}, f"withdrawal proposed ({wid}): the owner decides")
        return wid

    def _answer_proposals(self, project_id: str, rid: str, row: Mapping[str, Any], rec: Mapping[str, Any],
                          who: Mapping[str, str]) -> tuple[list[str], list[str]]:
        """The owner's signed answers to the withdrawals proposed in review ``rid`` are kept with each proposal: ACCEPTED (the
        requirement is WITHDRAWN), REFUSED, or SUPERSEDED (its content changed before the acceptance applied). The signature is
        verified again. Returns (done, failed)."""
        from asmh.req import review as RV
        from asmh.req import signed_review as SR
        if not WD.unanswered(rec.get("withdrawal_proposals") or ()):
            return [], []
        try:
            body = SR.verify_decision((row.get("authentication") or {}).get("signed"), self.reviewer_trust, project_id=project_id, review_id=rid,
                                      set_digest=rec["set_digest"], binding=RV.review_binding(rec), items=list(rec["items"]),
                                      ask=row.get("ask"), proposals=rec["withdrawal_proposals"])
            if body["reviewer"]["identity"] != who.get("id"):
                raise PolicyDenied("the signed decision is not its reviewer's")
        except AsmhError as exc:
            return [], [f"answers to the proposed withdrawals: {exc}"[:500]]
        done, failed = [], []
        for a in body["withdrawal_answers"]:
            try:
                p = self.get(f"record:{WD.RECORD}", a["id"])
                if p.data.get("status") != "OPEN":
                    continue                               # answered before a crash
                status = a["answer"]
                if status == "ACCEPTED" and self.get("requirement", a["requirement"]).state != "WITHDRAWN":
                    status = "SUPERSEDED"
                self.engine.put_record(WD.RECORD, a["id"], {
                    **{k: v for k, v in thaw(p.data).items() if k != "project_id"}, "status": status,
                    "answer": {"by": who.get("id"), "answer": a["answer"], "review_id": rid, "ask": row.get("ask"), "at": self.now()}},
                    project_id=project_id, actor=dict(who), idempotency_key=f"withdrawal-answer:{a['id']}:{p.version}", expected_version=p.version)
                done.append(f"proposed withdrawal of {a['requirement']} {status} by {who.get('id')}")
            except AsmhError as exc:
                failed.append(f"answer to {a['id']} not kept: {exc}"[:500])
        return done, failed

    def _review_without_withdrawn(self, project_id: str) -> list[str]:
        """RUN-09: drafts whose attached automated review (FR-RQ-07, with the request coverage) still speaks of a set with a
        withdrawn requirement are reviewed again as the set they now are, so a part of the request only the withdrawn one
        carried is reported missing before anybody submits. Waits until every denied member is a DRAFT again (Q03)."""
        with self.engine.store.read() as u:
            mine = [p for p in u.projections.list("requirement") if p.data.get("project_id") == project_id]
            spec = {p.entity_id: u.projections.get("approval", p.data.get("pending_spec_approval") or "") for p in mine
                    if p.state == "PROPOSED"}
        gone = {p.entity_id for p in mine if p.state == "WITHDRAWN"}
        stale = sorted(p.entity_id for p in mine if p.state == "DRAFT" and not p.data.get("derived_from")
                       and gone & set(p.data.get("review_set") or ()))
        if not stale or any(a is not None and a.state == "DENIED" for a in spec.values()):
            return []
        self.attach_review(project_id, report=self.linked_report(stale[0]))
        return [f"requirement set reviewed again without {sorted(gone)}"]

    def _decided_by(self, approval_id: str, state: str, who: Mapping[str, str]) -> bool:
        with self.engine.store.read() as u:
            a = u.projections.get("approval", approval_id)
        return a is not None and a.state == state and (a.data.get("approver") or {}).get("id") == who.get("id")

    def _void(self, project_id: str, sid: str, row: Mapping[str, Any], kind: str, reason: str) -> list[str]:
        """The decision grants nothing. A decision whose ask stays open but whose authority no longer verifies
        (SIGNER: a revoked key, an altered row) is told to the owner (an ask-only escalation); the reviewer re-signs
        the same open ask with an ACTIVE key, or the set is revised. A lapsed or superseded ask needs nothing more:
        the existing re-ask (bounded) or the new set's review asks again."""
        self._put_row(project_id, sid, {"status": "VOID", "void_kind": kind, "reason": str(reason)[:1000],
                                        "voided_at": self.now()})
        note = f"requirement review {row.get('review_id')}: the recorded decision of {row.get('ask')} is VOID: {reason}"
        if kind == "SIGNER":
            if self.waits is None:
                return [note[:1000] + "; no escalation (WaitBounds) port composed"]
            self.waits.escalate(project_id, f"requirement-review-void:{row.get('review_id')}:{row.get('ask')}",
                                note[:1000], details={"review_id": row.get("review_id"), "ask": row.get("ask")},
                                hold=False)
        return [note[:1000]]

    def _settle_failed(self, project_id: str, rid: str, key: str, failed: list[str]) -> list[str]:
        """An effect could not be applied this round: the row stays RECORDED (retried next round); a bounded wait,
        escalated to the owner at the plane's bound (never only a log line)."""
        note = f"requirement review {rid} not settled: " + "; ".join(failed)[:800]
        if self.waits is None:
            return [note + "; no escalation (WaitBounds) port composed"]
        b = self.waits.observe(project_id, key, note)
        return [f"{note} ({b.get('action')})"]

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
        reused, so the owner is never asked twice; one that expired, or is bound to an earlier state of the task, is asked
        again (the question is still open)."""
        t = self.get("task", task_id)
        cons = thaw(t.data).get("consultations") or {}
        rec = cons[cid]
        if rec.get("approval") and (self.ask_state is None or self.ask_state(task_id, rec["approval"]) != "STALE"):
            return rec["approval"]
        if self.task_ask is not None:
            return self._ask_recorded(task_id, cid, self.task_ask(task_id, cid))
        digest = record_digest({k: v for k, v in rec.items() if k != "approval"})
        with self.engine.store.read() as u:
            prior = sorted(a.entity_id for a in u.projections.list("approval")
                           if a.data.get("kind") == "ASK" and a.state in ("REQUESTED", "GRANTED")
                           and thaw(a.data.get("subject") or {}) == {"type": "task", "id": task_id}
                           and digest in list((a.data.get("binds") or {}).get("artifact_digests") or ()))
        aid = prior[0] if prior else self.approvals.request("ASK", {"type": "task", "id": task_id},
                                                            binds_digest=digest, requested_by=task_id)
        return self._ask_recorded(task_id, cid, aid)

    def _ask_recorded(self, task_id: str, cid: str, aid: str) -> str:
        t = self.get("task", task_id)
        cons = thaw(t.data).get("consultations") or {}
        prior = [a for a in [*(cons[cid].get("asks") or []), cons[cid].get("approval")] if a and a != aid]
        cons[cid] = {**cons[cid], "approval": aid, **({"asks": prior} if prior else {})}
        self._put("task", task_id, {"consultations": cons}, "consultation ASK recorded")
        return aid

    def ensure_consultation_asks(self, project_id: str) -> list[str]:
        """Maintenance (cp22 F-runtime-04): request the ASK of every OPEN consultation of the project's tasks that has
        none (a crash between T07, or the record, and the request) or, of a task not finished yet, whose ASK lapsed. A
        recovery consultation has its own job. Returns the consultation ids it completed."""
        with self.engine.store.read() as u:
            tasks = [p for p in u.projections.list("task")
                     if p.data.get("project_id") == project_id and p.data.get("consultations")]
        done = []
        for p in tasks:
            for cid, rec in sorted((thaw(p.data).get("consultations") or {}).items()):
                aid = rec.get("approval")
                if rec.get("status") == "OPEN" and not rec.get("recovery") and (
                        not aid or p.state not in FINISHED_TASK and self.ask_state is not None
                        and self.ask_state(p.entity_id, aid) == "STALE"):
                    self._request_ask(p.entity_id, cid)
                    done.append(cid)
        return done

    def open_questions(self, project_id: str) -> list[dict[str, Any]]:
        """RUN-05: the agents' questions the owner has not answered, with what a signed answer names (the conductor's human
        dependency; the owner operation CONSULTATION / answer). A question the owner said no to (its ASK is DENIED) takes no answer
        any more: it is `denied_questions`' (V-SEE-03)."""
        return [{"kind": "OWNER_QUESTION", "task": task, "consultation": cid, "question": rec["question"],
                 "options": list(rec["options"]), "digest": intake.question_digest(rec), "blocking": bool(rec.get("blocking")),
                 "action": "the owner signs an owner operation CONSULTATION / answer naming the consultation, this digest and one "
                           "option as its choice (tools/reviewer_cli.py owner-operation)"}
                for task, cid, rec, denied in self._questions(project_id) if not denied]

    def denied_questions(self, project_id: str) -> list[dict[str, Any]]:
        """V-SEE-03: the blocking questions whose ASK the owner denied. Nothing asks them again, and their task stays suspended."""
        return [{"kind": "OWNER_DENIED_QUESTION", "question": rec["question"], "task": task, "consultation": cid,
                 "action": "the owner denied this question, so its task stays suspended: cancel the task, or change the requirements"}
                for task, cid, rec, denied in self._questions(project_id) if denied and rec.get("blocking")]

    def _questions(self, project_id: str) -> list[tuple[str, str, dict, bool]]:
        with self.engine.store.read() as u:
            return [(p.entity_id, cid, rec, _state_of(u, rec.get("approval")) == "DENIED")
                    for p in u.projections.list("task") if p.data.get("project_id") == project_id and p.state not in FINISHED_TASK
                    for cid, rec in sorted((thaw(p.data).get("consultations") or {}).items())
                    if rec.get("status") == "OPEN" and not rec.get("recovery")]

    def asked_as_question(self, approval: Mapping[str, Any]) -> bool:
        """V-SEE-03: the owner sees this approval as a question with its options, so a yes or no to it would decide nothing (or end the
        question): the ASK of an open question, and the ESCALATION of a task that is suspended until its question is answered."""
        s = thaw(approval.get("subject") or {})
        if s.get("type") != "task" or approval.get("kind") not in ("ASK", "ESCALATION"):
            return False
        with self.engine.store.read() as u:
            t = u.projections.get("task", str(s.get("id")))
        if t is None:
            return False
        mine = [r for r in (thaw(t.data).get("consultations") or {}).values() if r.get("status") == "OPEN" and not r.get("recovery")]
        if approval["kind"] == "ASK":
            return any(approval["id"] == r.get("approval") for r in mine)
        return t.state == "SUSPENDED" and t.data.get("suspension_reason") == "CONSULTATION" and any(r.get("blocking") for r in mine)

    def answer_question(self, project_id: str, target: Mapping[str, Any], principal: Mapping[str, str]) -> dict[str, Any]:
        """RUN-05 (FR-RQ-06): the owner's authenticated answer (a signed owner operation): the consultation's ASK is granted by
        the owner and the option they chose recorded with it; T11 then resumes a suspended task, whose next run reads the
        answer. The grant comes first: a refused one (not an authorised human, a denied ask) records nothing. Safe to repeat."""
        if set(target) != {"consultation", "digest", "choice"}:
            raise ValidationError("an answer names exactly the consultation, its digest and the choice")
        cid = str(target["consultation"])
        with self.engine.store.read() as u:
            found = [(p.entity_id, p.state, thaw(p.data)["consultations"][cid]) for p in u.projections.list("task")
                     if p.data.get("project_id") == project_id and cid in (p.data.get("consultations") or {})]
        if not found:
            raise NotFound(f"consultation {cid} of project {project_id}")
        task_id, state, rec = found[0]
        if rec.get("recovery"):
            raise ValidationError(f"consultation {cid} is a recovery consultation: the owner's grant of its ASK answers it")
        if intake.question_digest(rec) != target["digest"]:
            raise ValidationError(f"consultation {cid} is not the question this answer was signed for (another digest)")
        if rec["status"] == "ANSWERED" and rec["answer"] == target["choice"]:
            return rec
        intake.answer_consultation(rec, choice=target["choice"], principal=principal, at=self.now())    # refused: nothing done
        if state not in FINISHED_TASK:
            ask = self.get("approval", self._request_ask(task_id, cid))
            if ask.state == "REQUESTED":
                try:
                    self.approvals.grant(ask.entity_id, principal, ask.data["binds_digest"])
                except PreconditionFailed as e:
                    raise PolicyDenied(f"{principal.get('id')} may not answer consultation {cid}: "
                                       f"{(e.extensions or {}).get('failed') or e}"[:1000]) from None
            elif ask.state != "GRANTED":
                raise ValidationError(f"the ASK {ask.entity_id} of consultation {cid} is {ask.state}")
        return self.answer(task_id, cid, choice=target["choice"], principal=principal)

    def open_recovery_consultation(self, task_id: str, recovery: Mapping[str, Any], *,
                                   ask: Callable[[], str], ask_state: Callable[[str], str]) -> dict[str, Any]:
        """Owner decision 7 (FR-VR-21, LLD C03.5): open the consultation on the requirement a failed task misunderstood
        (asmh.req.recovery_consultation), once per failure (`recovery["key"]`), and see that its ASK is asked.
        `ask()` requests the owner's ASK of the task bound to the task's current binds and returns its id;
        `ask_state(id)` is LIVE (REQUESTED or GRANTED at the current binds), ENDED (DENIED: the owner's no; never
        asked again) or STALE (anything else, an expired ask included: asked again). Idempotent."""
        from asmh.req import recovery_consultation as RC
        t = self.get("task", task_id)
        found = RC.consultation_for(t.data, recovery["key"])
        action = "KEPT"
        if found is None:
            d = thaw(t.data)
            ref = next((r for r in d.get("requirement_refs") or () if isinstance(r, Mapping)
                        and isinstance(r.get("id"), str)), None)
            req = None
            if ref is not None:
                try:
                    req = self.get("requirement", ref["id"])
                except NotFound:
                    req = None
            cid = stable_consultation_id(task_id, recovery["key"])
            rec = RC.consultation_record(consultation_id=cid, task_id=task_id, task=d, recovery=recovery,
                                         requirement=thaw(req.data) if req is not None else None,
                                         requirement_state=req.state if req is not None else None)
            self._put("task", task_id, {"consultations": {**(d.get("consultations") or {}), cid: rec}}, RC.NOTE)
            action = "OPENED"
        else:
            cid, rec = found
        aid = rec.get("approval")
        state = ask_state(aid) if isinstance(aid, str) and aid else "STALE"
        if state == "STALE" and not (rec.get("status") == "ANSWERED" and rec.get("answer") == RC.HOLD_OPTION):
            aid = ask()
            t = self.get("task", task_id)
            cons = thaw(t.data).get("consultations") or {}
            prior = [a for a in [*(cons[cid].get("asks") or []), cons[cid].get("approval")] if a and a != aid]
            cons[cid] = {**cons[cid], "approval": aid, "asks": prior}
            self._put("task", task_id, {"consultations": cons}, "recovery consultation ASK recorded")
            action = "ASKED" if action == "KEPT" else action
            state = "LIVE"
        return {"task": task_id, "consultation": cid, "approval": aid, "action": action, "ask": state}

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

    def spec_held(self, project_id: str) -> list[str]:
        """SW3-05: why no requirement of the project is submitted (Q01) now: a constraint the request states and the
        verifier refused waits for its rewrite or for the owner. Empty when nothing waits."""
        from asmh.core.api import ReadView
        from asmh.req import constraints as RC
        with self.engine.store.read() as u:
            return RC.unsettled(ReadView(u), project_id)

    def settle_escalated_constraints(self, project_id: str) -> list[str]:
        """Internal review SW3-05 (CR-0024: "the constraint then goes to the owner"): maintenance. Each ESCALATED constraint
        is ONE ask-only bounded wait of the owner (asked again when it lapses), and the owner's decision is used once:
        GRANT = the owner drops the constraint, DENY = one more rewrite (A's DesignStageController opens the ELICITATION
        rework). Trusts: the wait's own escalation, whose key and digest bind this record's content (WaitBounds)."""
        from asmh.core.api import ReadView
        from asmh.req import constraints as RC
        if self.waits is None:
            return []
        out = []
        with self.engine.store.read() as u:
            lost = [(p.entity_id, p.data["rewritten_as"]) for p in ReadView(u).projections(f"record:{RC.REFUSED_RECORD}")
                    if p.data.get("project_id") == project_id and RC.uncarried(ReadView(u), p.data)]
        for cid, rid in sorted(lost):                           # FR-04-6: withdrawn with its requirement, which named no constraint
            self.escalate_refused_constraint(cid, f"requirement {rid}, which carried it, was withdrawn", by=ACTOR["id"])
        with self.engine.store.read() as u:
            view = ReadView(u)
            rows = [(p.entity_id, p.version, thaw(p.data)) for p in view.projections(f"record:{RC.REFUSED_RECORD}")
                    if p.data.get("project_id") == project_id]
        for cid, version, d in sorted(rows):
            for past in d.get("decisions") or ():               # used; also after a crash between the two writes
                self.waits.dispose(project_id, past["wait"], approval=past["approval"])
            if d.get("status") != "ESCALATED":
                continue
            key = RC.escalation_key(cid, d)
            dec = self.waits.owner_decision(project_id, key)
            if dec is None:
                why = str((d.get("escalation") or {}).get("reason") or "")
                r = self.waits.escalate(
                    project_id, key, f"the request's constraint \"{str(d.get('statement'))[:300]}\" cannot be verified as "
                    f"rewritten ({why}). GRANT: drop this constraint from the product. DENY: keep it, the requirements "
                    "agent gets one more rewrite. No requirement is submitted before the decision",
                    details={"constraint": cid, "statement": d.get("statement"), "attempts": (d.get("attempts") or [])[-3:],
                             "escalation": d.get("escalation")}, hold=False)
                if r["action"] in ("WAIT_ESCALATED", "ESCALATION_REASKED"):
                    out.append(f"refused constraint {cid}: the owner is asked ({r['escalation']})")
                continue
            state, approval, by = dec
            data = RC.decided(d, drop=state == "GRANTED", approval=approval, by=by, key=key, at=self.now())
            try:
                self.engine.put_record(RC.REFUSED_RECORD, cid, data, project_id=project_id, actor=ACTOR,
                                       idempotency_key=f"refused-constraint:{cid}:decision:{approval}",
                                       expected_version=version)
            except Conflict:
                continue
            self.waits.dispose(project_id, key, approval=approval)
            out.append(f"refused constraint {cid}: {data['decisions'][-1]['outcome']} by the owner")
        return out

    def constraint_needs(self, project_id: str) -> list[dict]:
        """SW3-05: a constraint sent back for a rewrite after the project left REQUIREMENTS: no agent writes requirements
        any more, so it is a person's item, never silent."""
        from asmh.core.api import ReadView
        from asmh.req import constraints as RC
        with self.engine.store.read() as u:
            view = ReadView(u)
            prj, back = view.projection("project", project_id), RC.sent_back(view, project_id)
        if prj is None or back is None or prj.state in ("DISCOVERY", "REQUIREMENTS"):
            return []
        return [{"kind": "REFUSED_CONSTRAINT", "constraint": c, "statement": f["statement"],
                 "action": "the owner changes the requirement that must carry this constraint"} for c, f in back[1].items()]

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
        review, _ = review_rounds([thaw(p.data) for p in drafts], thaw(report) if report else None, max_rounds=0,
                                  criterion_check=self.criterion_check)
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
        from asmh.req import coverage
        made = []
        for aid, rec in self.proposed_resolutions(project_id).items():
            with self.engine.store.read() as u:
                if u.projections.get(f"record:{coverage.RESOLUTION_RECORD}", aid) is not None:
                    continue             # asked already; a lapsed or lost ask is the plane's (LapsedQuestions, below)
            try:
                self.engine.put_record(coverage.RESOLUTION_RECORD, aid, rec, project_id=project_id, actor=ACTOR,
                                       idempotency_key=f"request-resolution:{aid}", expected_version=0)
            except Conflict:
                continue                                           # already requested for exactly this record
            self.approvals.request("ASK", {"type": coverage.RESOLUTION_SUBJECT, "id": aid},
                                   binds_digest=coverage.resolution_binds_digest(rec), requested_by=ACTOR["id"])
            made.append(aid)
        return made

    def ensure_resolution_asks(self, project_id: str) -> list[str]:
        """Maintenance: request the ASK of every recorded resolution in force that has none (a crash between its record
        and its request). Returns the resolution ids it asked about."""
        from asmh.req import coverage
        proposed = self.proposed_resolutions(project_id)
        with self.engine.store.read() as u:
            asked = {s["id"] for a in u.projections.list("approval") if (s := a.data.get("subject") or {})
                     and s.get("type") == coverage.RESOLUTION_SUBJECT}
            lost = [i for i in proposed if i not in asked
                    and u.projections.get(f"record:{coverage.RESOLUTION_RECORD}", i) is not None]
        for aid in lost:
            self.approvals.request("ASK", {"type": coverage.RESOLUTION_SUBJECT, "id": aid},
                                   binds_digest=coverage.resolution_binds_digest(proposed[aid]), requested_by=ACTOR["id"])
        return lost

    def proposed_resolutions(self, project_id: str) -> dict[str, dict[str, Any]]:
        """resolution id -> its record, for every ambiguity or conflict of the elicitation reports in force that names a
        request part of the accepted request and carries a proposed resolution (status no longer OPEN)."""
        from asmh.core.api import ReadView
        from asmh.req import coverage
        with self.engine.store.read() as u:
            view = ReadView(u)
            got = coverage.accepted_request(view, project_id)
            if got is None:
                return {}
            _, entries = coverage.report_entries(coverage.project_reports(view, project_id))
        rid, text = got
        parts = coverage.request_parts(text)
        by_id = {p["id"]: p for p in parts}
        out = {}
        for e in entries:
            if e.get("status") == "OPEN" or not str(e.get("resolution") or "").strip():
                continue
            for name in e.get("names") or ():
                for part in ([by_id[name]] if name in by_id else [p for p in parts if p["statement"] == name]):
                    rec = coverage.resolution_record(project_id=project_id, request_id=rid, request_text=text,
                                                     part=part, entry=e)
                    out[coverage.resolution_id(rec)] = rec
        return out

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
        check = getattr(self, "baseline_problem", None)          # phase 2: the plane's index of the existing repository
        rep = body.get("report") if isinstance(body, Mapping) else None
        if brownfield and check is not None and isinstance(rep, Mapping) and (
                why := check(task["project_id"], rep.get("brownfield_baseline"))):
            raise ValidationError(f"discovery report refused: {why}")
        sub = intake.discovery_submission(task=task, body=body, project_state=pj.state, brownfield=brownfield,
                                          accepted_request=intake.request_ref_of(rec))
        full: dict[str, Any] = {}
        if self.discovery_review is not None:
            with self.engine.store.read() as u:
                full = self.discovery_review(ReadView(u), task["project_id"], sub["report"])
        self._put("project", task["project_id"], {"discovery_report": sub["report"],
                                                  "discovery_report_digest": sub["binds_digest"],
                                                  **({"discovery_summary": full["summary"]} if full else {})},
                  "discovery report submitted")
        return self.approvals.request("DISCOVERY", {"type": "project", "id": task["project_id"],
                                                    "field": "discovery_report"},
                                      binds_digest=sub["binds_digest"], requested_by=task["id"],
                                      **({"must_acknowledge": full["must_acknowledge"]} if full else {}))
