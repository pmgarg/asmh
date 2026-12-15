"""C09 research controller (S2.3.1, S2.3.2, S2.6.1, S2.6.2, S2.7.3, S2.7.10; LLD C09.5, C09.9, C09.10, C09.14 to
C09.17; SR-09, SR-12, SR-13, SR-16; FR-RS-02, FR-RS-06, FR-RS-08, FR-RS-11, FR-RS-13 to FR-RS-15, FR-RS-17).

The controller's side of research, between the research agent's proposals and the guards that read the outcome. It
is a port of the reference kernel's commit_research_plan_update, commit_research_evidence_add,
commit_spike_report_submit, commit_claim_verdict_submit/_apply_claim_verdicts, replay_spike and the
research_resolved predicate, over the real store (TransitionEngine.put_record). Every derived value (claim status,
answers, applicability, source quality and freshness, spike status, audit, outcome) is computed here from records
the controller holds; the agent's values are dropped or refused (SR-00).

Records (all `record:<type>`, project-scoped, versioned, hash-chained):

* research_plan      {plan, submitted_by}: the same layout A's design stage uses, so approvals bound to
                     content_digest(plan record) keep binding (asmh.sched.design_stage.granted_on).
* research_control   {task_id, plan_id, ledger_id, spikes, reports, history, run_ids, flags}: controller history.
* claim_ledger       {ledger, derivations, task_id}: K5 claim-ledger + controller source derivations.
* claim_check        {ledger_id, ledger_digest, verdicts, relevance, report_statements, report_digest, checker, status}.
* spike_report       {report, status, spec_digest, subtask_spec_digest, experiment_digest, task_id}.
* research_report    {report, status, audit, extraction_report_digest, audit_claims_digest, task_id}.
* research_evidence  K5 ResearchEvidence entity body (level 1 output, FR-RS-02).

Ports (composed by workstream A; absent = fail closed):
  approvals.granted(project_id, kinds, subject_id, digest) -> approval id | None   (GRANTED, current, bound)
  judge_route(family, judge) -> "JUDGE" | "HUMAN_REVIEW"                          (C13.9 JudgeRegistry.route)
  human_roles(principal_id) -> roles                                               (B's role store)
  indexed_repositories(project_id) -> repository ids indexed by C08
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Protocol

from asmh.core.api import RUNTIME_PHASE, NotFound, PolicyDenied, ValidationError, new_id, record_digest, thaw
from asmh.research import semantics as S
from asmh.research.broker import SourceCatalog, derive_source, fetch_log
from asmh.schemas.registry import k5

RESEARCH_PLAN = "research_plan"
CONTROL = "research_control"
CLAIM_LEDGER = "claim_ledger"
CLAIM_CHECK = "claim_check"
SPIKE = "spike_report"
REPORT = "research_report"
EVIDENCE = "research_evidence"
CONTROLLER = {"id": "asmh-research-controller", "kind": "service"}
CLAIM_CHECK_FAMILY = "claim_check"
CHECKER_ROLE = "verifier"                 # semantic_judge profile, a different role and session (FR-RS-06)
QA_ROLES = frozenset({"qa", "owner"})
EXPERIMENT_PROFILE = "research_experiment"
AGENT_CLAIM_FIELDS = ("answers", "passage_verdicts", "independent_origins", "checked_by")


class Approvals(Protocol):
    def granted(self, project_id: str, kinds: Iterable[str], subject_id: str, digest: str) -> str | None: ...


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def plan_record_digest(record_data: Mapping) -> str:
    """content_digest of A's design stage: the record's content without its project_id address."""
    return record_digest({k: v for k, v in thaw(record_data).items() if k != "project_id"})


def subtask_subject(plan_id: str, subtask_id: str) -> str:
    """Approval subject of one subtask's waiver (structural fix type 4: the approval names THIS subtask)."""
    return f"{plan_id}#{subtask_id}"


class ResearchController:
    def __init__(self, engine: Any, *, catalog: SourceCatalog, approvals: Approvals | None = None,
                 judge_route: Callable[[str, Mapping], str] | None = None,
                 human_roles: Callable[[str], Iterable[str]] = lambda _id: (),
                 indexed_repositories: Callable[[str], Iterable[str]] = lambda _pid: (),
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 spike_rel_tol_max: float = S.SPIKE_REL_TOL_MAX, phase: int = RUNTIME_PHASE):
        self.engine, self.catalog, self.approvals = engine, catalog, approvals
        self.judge_route = judge_route or (lambda family, judge: "HUMAN_REVIEW")
        self.human_roles, self.indexed_repositories, self.clock = human_roles, indexed_repositories, clock
        self.spike_rel_tol_max = spike_rel_tol_max
        self.phase = phase

    # ================================================================== store helpers
    _view: Any = None                         # a ReadView when bound by on_view (guards read the transaction's view)

    def on_view(self, view: Any, approvals: Approvals | None = None) -> "ResearchController":
        """A read-only controller over a guard's ReadView (P05 and dependency guards evaluate inside the
        transition's transaction; they must not open a second read). Any write through it is refused."""
        c = copy.copy(self)
        c._view = view
        if approvals is not None:
            c.approvals = approvals
        return c

    def _get(self, rt: str, rid: str | None):
        if rid is None:
            return None
        if self._view is not None:
            return self._view.projection(f"record:{rt}", rid)
        with self.engine.store.read() as u:
            return u.projections.get(f"record:{rt}", rid)

    def _list(self, rt: str, project_id: str) -> list:
        if self._view is not None:
            rows = [p for p in self._view.projections(f"record:{rt}") if p.data.get("project_id") == project_id]
        else:
            with self.engine.store.read() as u:
                rows = [p for p in u.projections.list(f"record:{rt}") if p.data.get("project_id") == project_id]
        return sorted(rows, key=lambda p: (p.last_seq, p.entity_id))

    def _put(self, rt: str, rid: str, data: Mapping, project_id: str, actor: Mapping, key: str):
        if self._view is not None:
            raise PolicyDenied("a view-bound research controller is read-only")
        prior = self._get(rt, rid)
        return self.engine.put_record(rt, rid, data, project_id=project_id, actor=dict(actor), idempotency_key=key,
                                      expected_version=prior.version if prior is not None else 0)

    def control(self, project_id: str, task_id: str) -> dict:
        p = self._get(CONTROL, control_id(task_id))
        if p is None:
            return {"task_id": task_id, "plan_id": None, "ledger_id": None, "spikes": [], "reports": [],
                    "history": {"ran": {}, "unknowns": []}, "run_ids": [], "flags": {}}
        d = thaw(p.data)
        d.pop("project_id", None)
        return d

    def _put_control(self, project_id: str, task_id: str, c: Mapping, key: str):
        return self._put(CONTROL, control_id(task_id), c, project_id, CONTROLLER, f"ctl:{key}")

    def plan(self, task_id: str) -> dict | None:
        c = self._get(CONTROL, control_id(task_id))
        rec = self._get(RESEARCH_PLAN, (c.data.get("plan_id") if c else None))
        return thaw(rec.data["plan"]) if rec is not None else None

    def ledger(self, ledger_id: str | None) -> tuple[dict | None, dict]:
        rec = self._get(CLAIM_LEDGER, ledger_id)
        if rec is None:
            return None, {}
        return thaw(rec.data["ledger"]), thaw(rec.data.get("derivations") or {})

    def _eval_ledger(self, ledger: Mapping, derivations: Mapping) -> dict:
        """The ledger with controller derivations merged into its sources (catalog_org, url_host): the form
        derive_claim reads."""
        led = copy.deepcopy(dict(ledger))
        out = []
        for s in led.get("sources") or []:
            d = dict(derivations.get(s["source_id"]) or {})
            co = d.pop("checked_origin", None)
            out.append(dict(s, **d, **({"origin_experiment": co} if co else {})))
        led["sources"] = out
        return led

    @staticmethod
    def _validate(schema: str, obj: Mapping) -> None:
        errs = sorted(e.message for e in k5().validator(f"artifacts/{schema}.schema.json").iter_errors(thaw(obj)))
        if errs:
            raise ValidationError(f"{schema} violates K5: {errs[:3]}")

    # ================================================================== research_plan.update (SR-09)
    def commit_plan_update(self, *, project_id: str, task_id: str, run_id: str, plan: Mapping, actor: Mapping,
                           idempotency_key: str):
        plan = thaw(plan)
        if plan.get("outcome") not in (None, "IN_PROGRESS"):
            raise PolicyDenied("SR-00: the research outcome is derived by the controller; an agent may write only "
                               "IN_PROGRESS", issues=[f"outcome={plan.get('outcome')}"])
        if any(s.get("evidence_accepted") is not None for s in plan.get("subtasks") or []):
            raise PolicyDenied("SR-00: evidence_accepted is derived (SR-09); the agent may not set it")
        self._validate("research-plan", plan)
        if plan.get("project_id") != project_id:
            raise ValidationError("the research plan names another project")
        c = self.control(project_id, task_id)
        E = S.plan_check(plan) + S.plan_history_problems(plan, c["history"])
        plan_id = c["plan_id"] or new_id("art")
        nodes = {x["id"]: x for x in plan.get("subtasks") or []}
        for x in plan.get("subtasks") or []:
            if x.get("status") == "WAIVED" and not self._waiver_ok(project_id, plan_id, x):
                E.append(f"SR-09: subtask {x['id']} WAIVED without a GRANTED RISK_ACCEPTANCE or REVIEW approval "
                         "naming this subtask and bound to its current definition")
        ledger, der = self.ledger(c["ledger_id"])
        spike_sts = self._replayed_spike_subtasks(c, nodes)
        E += S.sr09_research_plan(plan, ledger, accepted=S.accepted_subtasks(plan, ledger, spike_sts))
        if E:
            raise ValidationError("research plan refused: " + "; ".join(E), issues=E)
        rec = self._put(RESEARCH_PLAN, plan_id, {"plan": plan, "submitted_by": dict(actor)}, project_id, actor,
                        idempotency_key)
        c.update(plan_id=plan_id, history=S.advance_history(plan, c["history"]),
                 run_ids=sorted(set(c["run_ids"]) | {run_id}))
        self._put_control(project_id, task_id, c, f"plan:{idempotency_key}")
        return rec

    def _waiver_ok(self, project_id: str, plan_id: str, x: Mapping) -> bool:
        w = x.get("waiver") or {}
        if not w.get("approval") or self.approvals is None:
            return False
        got = self.approvals.granted(project_id, ("RISK_ACCEPTANCE", "REVIEW"), subtask_subject(plan_id, x["id"]),
                                     S.subtask_spec_digest(x))
        return got is not None and got == w["approval"]

    def _replayed_spike_subtasks(self, c: Mapping, nodes: Mapping) -> set[str]:
        out = set()
        for sid in c.get("spikes") or []:
            r = self._get(SPIKE, sid)
            if r is None or r.data.get("status") != "REPLAYED_CONSISTENT":
                continue
            st = r.data["report"].get("subtask_id")
            if r.data.get("subtask_spec_digest") == S.subtask_spec_digest(nodes.get(st)):
                out.add(st)
        return out

    # ================================================================== research_evidence.add (claim ledger)
    def add_evidence(self, *, project_id: str, task_id: str, run_id: str, ledger: Mapping, actor: Mapping,
                     idempotency_key: str):
        """The research agent's claim ledger (AT-FR-RS-06): claims must be PROPOSED; answer links, passage verdicts,
        origins and checker fields are dropped; applicability is reset to UNKNOWN until the independent check;
        source quality and freshness are re-derived from the catalog and THIS run's fetch log."""
        led = thaw(ledger)
        bad = [c.get("id") for c in led.get("claims") or [] if c.get("status") != "PROPOSED"]
        if bad:
            raise PolicyDenied("SR-12: claim status is assigned only by the independent claim checker; a research "
                               "agent may submit PROPOSED claims only", issues=bad)
        self._validate("claim-ledger", led)
        if led.get("project_id") != project_id:
            raise ValidationError("the claim ledger names another project")
        c = self.control(project_id, task_id)
        fetched = {r["url"]: r["digest"] for r in fetch_log(self.engine, project_id, task_id, run_id)}
        replayed = self._replayed_origins(c)
        derivations = {}
        sources = []
        for s in led.get("sources") or []:
            d = derive_source(s, catalog=self.catalog, fetched=fetched, replayed_origins=replayed,
                              indexed_repositories=self.indexed_repositories(project_id))
            derivations[s["source_id"]] = {k: d[k] for k in ("catalog_org", "url_host", "snapshot_digest",
                                                             "declared_quality", "declared_fresh")}
            sources.append(dict(s, quality=d["quality"], fresh=d["fresh"]))
        led["sources"] = sources
        for cl in led.get("claims") or []:
            for k in AGENT_CLAIM_FIELDS:
                cl.pop(k, None)
            cl["applicability"] = dict(cl.get("applicability") or {}, match="UNKNOWN")
        self._validate("claim-ledger", led)
        lid = c["ledger_id"] or new_id("art")
        rec = self._put(CLAIM_LEDGER, lid, {"ledger": led, "derivations": derivations, "task_id": task_id},
                        project_id, actor, idempotency_key)
        c.update(ledger_id=lid, run_ids=sorted(set(c["run_ids"]) | {run_id}))
        self._put_control(project_id, task_id, c, f"ledger:{idempotency_key}")
        return rec

    def _replayed_origins(self, c: Mapping) -> set[str]:
        """Spike evidence of THIS task that the controller replayed consistent: its origin id is the spike id."""
        return {sid for sid in c.get("spikes") or []
                if (r := self._get(SPIKE, sid)) is not None and r.data.get("status") == "REPLAYED_CONSISTENT"}

    # ================================================================== claim check (FR-RS-06, J05)
    def claim_check_input(self, project_id: str, task_id: str) -> dict:
        """The bundle the independent checker sees: the ledger with its digest, the stored snapshots of every
        cited source, and the plan's subtask definitions with their specification digests. Nothing from the
        research agent's session beyond the ledger itself."""
        c = self.control(project_id, task_id)
        rec = self._get(CLAIM_LEDGER, c["ledger_id"])
        if rec is None:
            raise NotFound(f"task {task_id} has no claim ledger")
        plan = self.plan(task_id) or {"subtasks": []}
        return {"project_id": project_id, "task_id": task_id, "ledger_id": rec.entity_id,
                "ledger_digest": ledger_digest(rec.data), "ledger": thaw(rec.data["ledger"]),
                "snapshots": {sid: d.get("snapshot_digest") for sid, d in thaw(rec.data.get("derivations") or {}).items()},
                "subtasks": [{"id": s["id"], "question": s.get("question"), "type": s.get("type"),
                              "addresses": s.get("addresses"), "spec_digest": S.subtask_spec_digest(s)}
                             for s in plan.get("subtasks") or []],
                "report": self._latest_report_for_check(project_id, task_id)}

    def _latest_report_for_check(self, project_id, task_id):
        reps = [r for r in self._list(REPORT, project_id) if r.data.get("task_id") == task_id]
        if not reps:
            return None
        r = reps[-1]
        rep = thaw(r.data["report"])
        return {"report_id": r.entity_id, "report": rep, "report_version_digest": S.report_version_digest(rep)}

    def submit_claim_check(self, *, project_id: str, task_id: str, result: Mapping, idempotency_key: str):
        """A CLAIM_CHECK job's result. The checker must be a different role and session from the research agent.
        With a calibrated claim-check judge the verdicts apply at once; otherwise (always before phase 4) the check
        is stored AWAITING_HUMAN and only a QA decision applies it."""
        r = thaw(result)
        checker = r.get("checker") or {}
        c = self.control(project_id, task_id)
        if checker.get("role") != CHECKER_ROLE or not checker.get("session_id") or checker["session_id"] in c["run_ids"]:
            raise PolicyDenied("FR-RS-06: the claim checker must be an independent verifier session, not the "
                               "research agent's", issues=[str(checker)])
        rec = self._get(CLAIM_LEDGER, r.get("ledger_id"))
        if rec is None or rec.data.get("task_id") != task_id:
            raise NotFound("claim check names no ledger of this task")
        if r.get("ledger_digest") != ledger_digest(rec.data):
            raise ValidationError("SR-12: verdicts bound to a superseded ledger digest")
        route = self.judge_route(CLAIM_CHECK_FAMILY, checker.get("judge") or {})
        status = "PENDING_APPLY" if route == "JUDGE" else "AWAITING_HUMAN"
        cid = new_id("art")
        body = {"task_id": task_id, "ledger_id": rec.entity_id, "ledger_digest": r["ledger_digest"],
                "verdicts": r.get("verdicts") or [], "relevance": r.get("relevance") or [],
                "report_statements": r.get("report_statements"), "report_digest": r.get("report_digest"),
                "checker": checker, "status": status}
        self._put(CLAIM_CHECK, cid, body, project_id, {"id": checker.get("identity", "claim-checker"), "kind": "service"},
                  idempotency_key)
        if route == "JUDGE":
            self._apply(project_id, cid, method="ENTAILMENT_JUDGE", key=f"apply:{idempotency_key}")
        return cid

    def decide_claim_check(self, *, project_id: str, check_id: str, decision: str, principal: Mapping,
                           idempotency_key: str):
        """A human QA decision on an AWAITING_HUMAN claim check (uncalibrated judge fallback)."""
        if not isinstance(principal, Mapping) or principal.get("kind") != "human" \
                or not set(self.human_roles(str(principal.get("id")))) & QA_ROLES:
            raise PolicyDenied("only a registered human QA reviewer or owner decides a claim check")
        chk = self._get(CLAIM_CHECK, check_id)
        if chk is None or chk.data.get("project_id") != project_id or chk.data.get("status") != "AWAITING_HUMAN":
            raise NotFound(f"no claim check {check_id} awaiting a human decision")
        d = thaw(chk.data)
        d.pop("project_id", None)
        if decision != "PASS":
            d.update(status="REJECTED", decided_by=dict(principal))
            return self._put(CLAIM_CHECK, check_id, d, project_id, principal, idempotency_key)
        d.update(status="PENDING_APPLY", decided_by=dict(principal))
        self._put(CLAIM_CHECK, check_id, d, project_id, principal, idempotency_key)
        return self._apply(project_id, check_id, method="HUMAN", key=f"apply:{idempotency_key}")

    def _apply(self, project_id: str, check_id: str, *, method: str, key: str):
        chk = thaw(self._get(CLAIM_CHECK, check_id).data)
        rec = self._get(CLAIM_LEDGER, chk["ledger_id"])
        if ledger_digest(rec.data) != chk["ledger_digest"]:
            raise ValidationError("SR-12: ledger changed since the claim check")
        task_id = chk["task_id"]
        led, der = thaw(rec.data["ledger"]), thaw(rec.data.get("derivations") or {})
        plan = self.plan(task_id) or {"subtasks": []}
        nodes = {x["id"]: x for x in plan.get("subtasks") or []}
        for cl in led["claims"]:
            ans = []
            for r in chk["relevance"]:
                st = r.get("subtask_id")
                if r.get("claim_id") != cl["id"] or r.get("verdict") != "ANSWERS" or st not in (cl.get("subtask_ids") or []) or st not in nodes:
                    continue
                addr = nodes[st].get("addresses") or []
                us = (sorted(set(r["unknown_ids"]) & set(addr)) if r.get("unknown_ids") is not None
                      else list(addr) if len(addr) == 1 else [])
                ans.append({"subtask_id": st, "subtask_digest": S.subtask_spec_digest(nodes[st]), "unknowns": us})
            cl["answers"] = ans
            cl["passage_verdicts"] = [{k: v[k] for k in ("source_id", "side", "valid_quote", "entailment")}
                                      for v in chk["verdicts"] if v["claim_id"] == cl["id"]]
            ap = [v.get("applicability") for v in chk["verdicts"] if v["claim_id"] == cl["id"] and v.get("applicability")]
            if ap:
                cl["applicability"]["match"] = ap[0]
            for v in chk["verdicts"]:
                if v["claim_id"] == cl["id"] and v.get("checked_origin") and v["source_id"] in der:
                    der[v["source_id"]]["checked_origin"] = str(v["checked_origin"])     # H03: origin by the checker
            ev = self._eval_ledger(led, der)
            d = S.derive_claim(cl, {s["source_id"]: s for s in ev["sources"]})
            cl["status"], cl["independent_origins"] = d["status"], d["independent_origins"]
            cl["checked_by"] = {"identity": str(chk["checker"].get("identity", "claim-checker")), "method": method}
        errs = S.sr12_claims(self._eval_ledger(led, der))
        if errs:
            raise ValidationError("SR-12 refused: " + "; ".join(errs), issues=errs)
        self._validate("claim-ledger", led)
        out = self._put(CLAIM_LEDGER, rec.entity_id, {"ledger": led, "derivations": der, "task_id": task_id},
                        project_id, CONTROLLER, key)
        if chk.get("report_statements") is not None:
            self._audit_report(project_id, task_id, led, chk["report_statements"], chk.get("report_digest"), key)
        chk.pop("project_id", None)
        chk["status"] = "APPLIED"
        self._put(CLAIM_CHECK, check_id, chk, project_id, CONTROLLER, f"{key}:done")
        return out

    # ================================================================== research_report.submit and audit (SR-13)
    def submit_report(self, *, project_id: str, task_id: str, report: Mapping, actor: Mapping, idempotency_key: str):
        rep = thaw(report)
        for k in ("audit", "extraction_report_digest", "extracted_statements"):
            if k in rep:
                raise PolicyDenied(f"SR-13: {k} is set by the synthesis audit, never by the writer")
        self._validate("research-report", rep)
        c = self.control(project_id, task_id)
        if rep["plan"]["artifact_id"] != c["plan_id"] or rep["claim_ledger"]["artifact_id"] != c["ledger_id"]:
            raise ValidationError("the research report must cite this task's own research plan and claim ledger")
        rid = new_id("art")
        rec = self._put(REPORT, rid, {"report": rep, "status": "SUBMITTED", "task_id": task_id}, project_id, actor,
                        idempotency_key)
        c["reports"] = list(c["reports"]) + [rid]
        self._put_control(project_id, task_id, c, f"report:{idempotency_key}")
        return rec

    def _audit_report(self, project_id, task_id, ledger, statements, extraction_digest, key):
        reps = [r for r in self._list(REPORT, project_id) if r.data.get("task_id") == task_id]
        if not reps:
            return
        r = reps[-1]                                  # the LATEST report (RV7-H06-c)
        rep = thaw(r.data["report"])
        rv = S.report_version_digest(rep)
        audited = dict(rep, extracted_statements=statements, extraction_report_digest=extraction_digest)
        audit = S.derive_report_audit(dict(audited, report_version_digest=rv), ledger)
        self._put(REPORT, r.entity_id, {"report": rep, "status": "AUDITED", "task_id": task_id,
                                        "extracted_statements": statements,
                                        "extraction_report_digest": extraction_digest,
                                        "audit": dict(audit, by=dict(CONTROLLER)),
                                        "audit_claims_digest": S.report_claims_digest(audited, ledger)},
                  project_id, CONTROLLER, f"{key}:audit")

    def audit_pass(self, project_id: str, task_id: str) -> bool:
        """The LATEST report is audited PASS against its current version and the claim content it relied on."""
        reps = [r for r in self._list(REPORT, project_id) if r.data.get("task_id") == task_id]
        if not reps:
            return False
        last = reps[-1].data
        if last.get("status") != "AUDITED" or (last.get("audit") or {}).get("status") != "PASS":
            return False
        rep = thaw(last["report"])
        if last.get("extraction_report_digest") != S.report_version_digest(rep):
            return False
        led, _ = self.ledger(self.control(project_id, task_id)["ledger_id"])
        audited = dict(rep, extracted_statements=thaw(last.get("extracted_statements") or []))
        return led is None or last.get("audit_claims_digest") == S.report_claims_digest(audited, led)

    # ================================================================== spikes (SR-16, H07, FR-RS-08, FR-RS-15)
    def submit_spike(self, *, project_id: str, task_id: str, report: Mapping, profile: str, actor: Mapping,
                     idempotency_key: str):
        rep = thaw(report)
        if profile != EXPERIMENT_PROFILE:
            raise PolicyDenied(f"spike_report.submit needs the {EXPERIMENT_PROFILE} profile (FR-RS-08)")
        if rep.get("status") != "CLAIMED" or "replay" in rep:
            raise PolicyDenied("SR-16: agent may only submit CLAIMED; replay status is derived by the controller")
        self._validate("spike-report", rep)
        c = self.control(project_id, task_id)
        plan = self.plan(task_id) or {"subtasks": []}
        node = next((x for x in plan["subtasks"] if x["id"] == rep.get("subtask_id")), None)
        if not node or node.get("type") != "SPIKE":
            raise ValidationError(f"SR-16: spike report names {rep.get('subtask_id')!r}, which is not a SPIKE subtask "
                                  "of this task's committed plan (audit H07)")
        for sid in c["spikes"]:
            r = self._get(SPIKE, sid)
            if r is not None and r.data["report"].get("subtask_id") == rep["subtask_id"] and r.data.get("status") != "REPLAY_FAILED":
                raise ValidationError(f"SR-16: subtask {rep['subtask_id']} already has a live spike report")
        exp = S.experiment_digest(rep)
        for r in self._list(SPIKE, project_id):
            if r.data.get("experiment_digest") == exp and r.data.get("status") != "REPLAY_FAILED" \
                    and (r.data.get("task_id"), r.data["report"].get("subtask_id")) != (task_id, rep.get("subtask_id")):
                raise ValidationError("SR-16: this experiment already backs another SPIKE subtask; one experiment cannot "
                                      "answer two subtasks (RV10-H07-a)")
        sid = new_id("art")
        rec = self._put(SPIKE, sid, {"report": rep, "status": "CLAIMED", "spec_digest": S.spike_spec_digest(rep),
                                     "subtask_spec_digest": S.subtask_spec_digest(node), "experiment_digest": exp,
                                     "task_id": task_id}, project_id, actor, idempotency_key)
        c["spikes"] = list(c["spikes"]) + [sid]
        self._put_control(project_id, task_id, c, f"spike:{idempotency_key}")
        return rec

    def replay_spike(self, *, project_id: str, spike_id: str, replay: Mapping, idempotency_key: str) -> str:
        """The verification controller's replay result (C09.9, SR-16). The tolerance is policy; the replay may only
        tighten it. A replay against a redefined subtask or a changed stored record fails."""
        r = self._get(SPIKE, spike_id)
        if r is None or r.data.get("project_id") != project_id:
            raise NotFound(f"no spike report {spike_id}")
        d = thaw(r.data)
        d.pop("project_id", None)
        rec = dict(d["report"], replay=thaw(replay))
        plan = self.plan(d["task_id"]) or {"subtasks": []}
        node = next((x for x in plan["subtasks"] if x["id"] == rec.get("subtask_id")), None)
        if d.get("spec_digest") != S.spike_spec_digest(rec) or d.get("subtask_spec_digest") != S.subtask_spec_digest(node):
            status = "REPLAY_FAILED"
        else:
            status = S.derive_spike(rec, max_rel_tol=self.spike_rel_tol_max)
        rec["status"] = status
        d.update(report=rec, status=status)
        self._put(SPIKE, spike_id, d, project_id, CONTROLLER, idempotency_key)
        return status

    # ================================================================== outcome and resolution (C09.10, C09.14 G16)
    def mark(self, *, project_id: str, task_id: str, flag: str, idempotency_key: str) -> None:
        """Controller observations that end research: BUDGET_EXHAUSTED (C02.5 ledger) or SOURCE_UNAVAILABLE (broker)."""
        if flag not in ("budget_exhausted", "source_unavailable"):
            raise ValidationError(f"unknown research flag {flag}")
        c = self.control(project_id, task_id)
        c["flags"] = dict(c["flags"], **{flag: True})
        self._put_control(project_id, task_id, c, f"flag:{flag}:{idempotency_key}")

    def outcome(self, project_id: str, task_id: str) -> str:
        c = self.control(project_id, task_id)
        plan = self.plan(task_id)
        if plan is None:
            return "IN_PROGRESS"
        led, _ = self.ledger(c["ledger_id"])
        out = S.derive_outcome(plan, led, self.audit_pass(project_id, task_id),
                               budget_exhausted=bool(c["flags"].get("budget_exhausted")),
                               source_unavailable=bool(c["flags"].get("source_unavailable")),
                               required_unknowns=c["history"]["unknowns"])
        # FR-RS-03 / C09.10: before phase 5 (capability research_level2) a level 2 or 3 selection ends with
        # EXPERT_REVIEW_REQUIRED and a human decision, whatever the evidence derived; the evidence still feeds the
        # expert. SOURCE_UNAVAILABLE and IN_PROGRESS keep their meaning.
        if self.phase < S.AUTOMATED_LEVEL2_FROM_PHASE and (plan.get("level") or 0) >= 2 \
                and out not in ("SOURCE_UNAVAILABLE", "IN_PROGRESS"):
            return "EXPERT_REVIEW_REQUIRED"
        return out

    def resolution(self, project_id: str, task_id: str) -> tuple[bool, str]:
        """FR-RS-11 / P05: the task's plan resolves on SUFFICIENT with a PASSing audit, or with the approval its
        outcome needs bound to the plan's CURRENT digest; SOURCE_UNAVAILABLE never."""
        c = self.control(project_id, task_id)
        rec = self._get(RESEARCH_PLAN, c["plan_id"])
        if rec is None:
            return False, f"research task {task_id} has no research plan"
        out = self.outcome(project_id, task_id)
        kinds = []
        if self.approvals is not None:
            dg = plan_record_digest(rec.data)
            kinds = [k for k in ("REVIEW", "RISK_ACCEPTANCE") if self.approvals.granted(project_id, (k,), rec.entity_id, dg)]
        return S.resolution(out, audit_pass=self.audit_pass(project_id, task_id), approval_kinds_bound=kinds)

    def project_resolved(self, project_id: str, research_task_ids: Iterable[str]) -> tuple[bool, str]:
        """The project leaves research only when EVERY required research task resolves (FR-RS-11)."""
        ids = list(research_task_ids)
        if not ids:
            return False, "no research task"
        for t in ids:
            ok, why = self.resolution(project_id, t)
            if not ok:
                return False, f"research task {t}: {why}"
        return True, ""

    def dependency_ok(self, project_id: str, research_task_id: str) -> tuple[bool, str]:
        """S2.6.2: a dependant of a research task may start only when that research resolved; a FAILED or
        unresolved research task blocks its dependants."""
        return self.resolution(project_id, research_task_id)

    # ================================================================== level 1 output (FR-RS-02)
    def record_level1_evidence(self, *, project_id: str, task_id: str, run_id: str, question: str,
                               stopping_reason: str, created_by: Mapping, idempotency_key: str):
        """ResearchEvidence for a level 1 task: the broker's snapshots of this run as sources, the task's short
        claim ledger, and a derived outcome (SUFFICIENT only when at least one claim is SUPPORTED by the independent
        check and no claim is CONTESTED or CONTRADICTED; SOURCE_UNAVAILABLE when nothing could be fetched)."""
        log = fetch_log(self.engine, project_id, task_id, run_id)
        c = self.control(project_id, task_id)
        led, der = self.ledger(c["ledger_id"])
        if not log:
            outcome = "SOURCE_UNAVAILABLE"
        elif led and any(cl["status"] == "SUPPORTED" for cl in led["claims"]) \
                and not any(cl["status"] in ("CONTESTED", "CONTRADICTED", "PROPOSED") for cl in led["claims"]):
            outcome = "SUFFICIENT"
        else:
            outcome = "INCONCLUSIVE"
        qual = {s["source_id"]: s for s in (led or {}).get("sources") or []}
        by_url = {(s.get("identity") or {}).get("url"): s for s in qual.values()}
        sources, seen = [], set()
        for i, f in enumerate(log, 1):
            if (f["url"], f["digest"]) in seen:
                continue
            seen.add((f["url"], f["digest"]))
            q = (by_url.get(f["url"]) or {}).get("quality", "UNVERIFIED")
            sources.append({"source_id": (by_url.get(f["url"]) or {}).get("source_id", f"SRC-F{i}"), "url": f["url"],
                            "retrieved_at": f["at"], "content_digest": f["digest"],
                            "source_type": SOURCE_TYPE.get(q, "OTHER"), "credibility": CREDIBILITY.get(q, "TERTIARY")})
        eid = new_id("art")
        body = {"id": eid, "version": 1, "project_id": project_id, "data_class": "SPEC", "created_at": _iso(self.clock()),
                "created_by": dict(created_by), "level": 1, "question": question, "sources": sources,
                "outcome": outcome, "stopping_reason": stopping_reason}
        if c["ledger_id"]:
            body["claim_ledger"] = {"artifact_id": c["ledger_id"], "digest": ledger_digest(self._get(CLAIM_LEDGER, c["ledger_id"]).data)}
        if not sources:
            raise ValidationError("FR-RS-02: level 1 research produced no fetched source; ResearchEvidence needs sources")
        errs = sorted(e.message for e in k5().validator("entities/research-evidence.schema.json").iter_errors(body))
        if errs:
            raise ValidationError(f"research-evidence violates K5: {errs[:3]}")
        return self._put(EVIDENCE, eid, {"evidence": body, "task_id": task_id}, project_id, CONTROLLER, idempotency_key)

    def level1_linked(self, project_id: str, task_id: str) -> bool:
        """AT-FR-RS-02: the level 1 task has linked ResearchEvidence with at least one source."""
        return any(r.data.get("task_id") == task_id and r.data["evidence"].get("sources")
                   for r in self._list(EVIDENCE, project_id))


SOURCE_TYPE = {"PRIMARY_OFFICIAL": "OFFICIAL_DOCS", "PRIMARY_SOURCE_CODE": "SOURCE_CODE", "PRIMARY_PEER_REVIEWED": "PAPER",
               "PRIMARY_PREPRINT": "PAPER"}
CREDIBILITY = {"PRIMARY_OFFICIAL": "PRIMARY", "PRIMARY_SOURCE_CODE": "PRIMARY", "PRIMARY_PEER_REVIEWED": "PRIMARY",
               "PRIMARY_PREPRINT": "PRIMARY", "SECONDARY": "SECONDARY"}


def control_id(task_id: str) -> str:
    return S.derived_id("art", f"research_control:{task_id}")


def ledger_digest(record_data: Mapping) -> str:
    return record_digest(thaw(record_data).get("ledger"))
