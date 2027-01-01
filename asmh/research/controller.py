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
* research_evidence  K5 ResearchEvidence entity body (level 1 output, FR-RS-02), one per task. A K5 research plan
                     starts at level 2, so a level 1 task has no plan: its question is the task's objective.

Ports (composed by workstream A; absent = fail closed):
  approvals.granted(project_id, kinds, subject_id, digest) -> approval id | None   (GRANTED, current, bound)
  judge_route(family, judge) -> "JUDGE" | "HUMAN_REVIEW"                          (C13.9 JudgeRegistry.route)
  human_roles(principal_id) -> roles                                               (B's role store)
  indexed_repositories(project_id) -> repository ids indexed by C08
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Protocol

from asmh.core.api import (RUNTIME_PHASE, Conflict, NotFound, PolicyDenied, ReadView, ValidationError, bytes_digest, new_id,
                           quotas, record_digest, thaw)
from asmh.research import semantics as S
from asmh.research import quantities as Q
from asmh.research.broker import (FETCH_RECORD, FetchedSource, SourceCatalog, as_model_input, derive_source, fetch_log,
                                  snapshot_text)
from asmh.research.checker import APPLICABILITY, ENTAILMENTS, RELEVANCE, passage_problem
from asmh.research.deep import adr as decisions, control as L2, discovery, frontier, ledger as rounds_ledger, plan as deep_plan, rounds, rubrics
from asmh.research.semantics import url_host
from asmh.schemas.registry import k5

RESEARCH_PLAN = "research_plan"
CONTROL = "research_control"
DEPTH = "research_depth"                  # the controller's selected depth of a task (asmh.sched.phase2_research writes it)
CLAIM_LEDGER = "claim_ledger"
CLAIM_CHECK = "claim_check"
SPIKE = "spike_report"
REPORT = "research_report"
EVIDENCE = "research_evidence"
CONTROLLER = {"id": "asmh-research-controller", "kind": "service"}
CLAIM_CHECK_FAMILY = "claim_check"
CHECKER_ROLE = "verifier"                 # semantic_judge profile, a different role and session (FR-RS-06)
JOB_ORDERER = {"id": "asmh-verification-controller", "kind": "service"}        # AUTH-4: the only orderer of a job
JOB_BINDING = "claim_check_order"         # job task data: {task_id, ledger_id, ledger_digest, report_id, report_digest}
LIVE_JOB_RUN = frozenset({"RUNNING", "SUSPENDED", "RESUMING"})
QA_ROLES = frozenset({"qa", "owner"})
EXPERT_ROUTE_ROLES = frozenset({"owner", "architect", "expert"})        # as for the depth (C09.1)
EXPERIMENT_PROFILE = "research_experiment"
RESEARCH_OF = "research_of"               # task data of an experiment task: the research task whose plan it runs
LEVEL1_NODE = "LEVEL-1"                   # the task's own question, for level 1 research (no plan)
ENDED = frozenset({"SUCCEEDED", "FAILED_TERMINAL", "CANCELLED", "INVALIDATED"})
AGENT_CLAIM_FIELDS = ("answers", "passage_verdicts", "independent_origins", "checked_by")


class Approvals(Protocol):
    def granted(self, project_id: str, kinds: Iterable[str], subject_id: str, digest: str) -> str | None: ...


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def plan_record_digest(record_data: Mapping) -> str:
    """content_digest of A's design stage: the record's content without its project_id address."""
    return record_digest({k: v for k, v in thaw(record_data).items() if k != "project_id"})


def plan_task(view: Any, plan_id: str) -> str | None:
    """The research task whose plan this is; None: no plan of this pipeline (a phase 1 plane has none)."""
    return next((str(p.data.get("task_id")) for p in view.projections(f"record:{CONTROL}") if p.data.get("plan_id") == plan_id), None)


def plan_of(view: Any, task_id: str) -> str | None:
    """The committed plan of this research task; None: it has none."""
    c = view.projection(f"record:{CONTROL}", control_id(task_id))
    return c.data.get("plan_id") if c is not None else None


def reporting_run(report: Mapping) -> str:
    """The run behind an experiment report: the committer accepts a report only from the run it names."""
    return str(((report.get("produced_by") or {}).get("principal") or {}).get("id")).partition(":")[2]


def research_found(view: Any, plan_id: str) -> str | None:
    """V-TCC-02: the digest of what the research of this plan found so far (its claims with the status the independent check gave them, its
    experiments, its reports); None: nothing yet, or no plan of this pipeline. A person's REVIEW of a plan binds it beside the plan, so a yes
    never covers evidence that came after it."""
    c = next((p for p in view.projections(f"record:{CONTROL}") if p.data.get("plan_id") == plan_id), None)
    if c is None:
        return None
    rows = [(CLAIM_LEDGER, c.data.get("ledger_id")), *((SPIKE, x) for x in c.data.get("spikes") or ()),
            *((REPORT, x) for x in c.data.get("reports") or ())]
    got = {f"{rt}/{rid}": plan_record_digest(p.data) for rt, rid in rows if rid and (p := view.projection(f"record:{rt}", rid)) is not None}
    return record_digest(got) if got else None


def subtask_subject(plan_id: str, subtask_id: str) -> str:
    """Approval subject of one subtask's waiver (structural fix type 4: the approval names THIS subtask)."""
    return f"{plan_id}#{subtask_id}"


class ResearchController:
    def __init__(self, engine: Any, *, catalog: SourceCatalog | Callable[[str], SourceCatalog], approvals: Approvals | None = None,
                 judge_route: Callable[[str, Mapping], str] | None = None,
                 human_roles: Callable[[str], Iterable[str]] = lambda _id: (),
                 indexed_repositories: Callable[[str], Iterable[str]] = lambda _pid: (),
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 spike_rel_tol_max: float = S.SPIKE_REL_TOL_MAX, phase: int = RUNTIME_PHASE,
                 selected_level: Callable[[Any, str, str], int | None] | None = None,
                 report_body: Callable[[str, str], bytes | None] | None = None,
                 experiment_open: Callable[[str, str, Any], str | None] = lambda _pid, _task_id, _view: None, rounds_open: bool = False,
                 reproduction: Callable[[Any, str, str], Mapping[str, Any] | None] = lambda _view, _pid, _task_id: None):
        self.engine, self.approvals = engine, approvals
        # project id -> its curated catalog, read at use (one catalog for every project when given as such)
        self.catalog_of = catalog if callable(catalog) else (lambda _pid: catalog)
        self.judge_route = judge_route or (lambda family, judge: "HUMAN_REVIEW")
        self.human_roles, self.indexed_repositories, self.clock = human_roles, indexed_repositories, clock
        self.spike_rel_tol_max = spike_rel_tol_max
        self.phase = phase
        # C09.1: (view, project_id, task_id) -> the depth the CONTROLLER selected for the task, None = not selected yet.
        # Without the port nothing says a task is level 1, so a task without a plan is on the expert route.
        self.selected_level = selected_level
        # (run id, digest) -> the report body the run uploaded. With the port, a report without its body is refused: the
        # audit could not read what it audits.
        self.report_body = report_body
        # (project_id, research task id, view or None) -> why an experiment of it can still end with something new (asmh.sched.experiments)
        self.experiment_open = experiment_open
        # the scheduler opens the rounds that `next_round` gives: only then does anything wait for one
        self.rounds_open = rounds_open
        # (view or None, project_id, research task id) -> {contract, frozen, problems} of a level 3 reproduction (asmh.research.paper); None: there is none
        self.reproduction = reproduction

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

    # ================================================================== research level (C09.1)
    def _task(self, task_id: str):
        if self._view is not None:
            return self._view.projection("task", task_id)
        with self.engine.store.read() as u:
            return u.projections.get("task", task_id)

    def root(self, task_id: str) -> str:
        """The research task whose plan, ledger and spikes this task works on: itself, or for a task the control plane
        opened to run the SPIKE nodes of a plan in the research_experiment profile, the task of that plan, and for a round
        that goes on with a research (deep.rounds) the task it goes on with (written on
        the task at its creation; a planner's proposal has no such field)."""
        t = self._task(task_id)
        d = t.data if t is not None else {}
        return str(d.get(RESEARCH_OF) or d.get(rounds.ROUND_OF) or task_id)

    def _selected(self, project_id: str, task_id: str) -> int | None:
        if self.selected_level is None:
            return None
        if self._view is not None:
            v = self.selected_level(self._view, project_id, task_id)
        else:
            with self.engine.store.read() as u:
                v = self.selected_level(ReadView(u), project_id, task_id)
        return v if type(v) is int and 0 <= v <= 3 else None

    def level(self, project_id: str, task_id: str) -> int | None:
        """The level that decides the route: the higher of the controller's selection and the committed plan's (a K5
        research plan is level 2 or 3; level 1 research has no plan, its output is ResearchEvidence, FR-RS-02). An
        agent's plan can raise the level, never lower it. None = unknown: never the automated route."""
        plan = self.plan(task_id)
        sel = self._selected(project_id, task_id)
        if plan is not None:
            return max(int(plan.get("level") or 0), sel or 0)
        return sel

    def _nodes(self, task_id: str) -> dict[str, dict]:
        """The questions a claim may answer, by id: the plan's subtasks, or for level 1 the task's own objective (read
        from the committed task, so the agent cannot swap it for an easier question)."""
        plan = self.plan(task_id)
        if plan is not None:
            return {x["id"]: x for x in plan.get("subtasks") or []}
        t = self._task(task_id)
        q = str((t.data.get("objective") if t is not None else None) or "")
        return {LEVEL1_NODE: {"id": LEVEL1_NODE, "question": q, "type": "READ", "addresses": [LEVEL1_NODE]}} if q else {}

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
        sel = self._selected(project_id, task_id)
        if sel is not None and int(plan.get("level") or 0) < sel:
            E.append(f"C09.1: the controller selected level {sel}; a plan of level {plan.get('level')} lowers it")
        plan_id = c["plan_id"] or new_id("art")
        nodes = {x["id"]: x for x in plan.get("subtasks") or []}
        for x in plan.get("subtasks") or []:
            if x.get("status") == "WAIVED" and not self._waiver_ok(project_id, plan_id, x):
                E.append(f"SR-09: subtask {x['id']} WAIVED without a GRANTED RISK_ACCEPTANCE or REVIEW approval "
                         "naming this subtask and bound to its current definition")
        ledger, der = self.ledger(c["ledger_id"])
        spike_sts = self._replayed_spike_subtasks(c, nodes)
        E += S.sr09_research_plan(plan, ledger, accepted=S.accepted_subtasks(plan, ledger, spike_sts))
        if self.automated and not any(e.startswith("plan_check") for e in E):       # S5.3.2, S5.2.1, S5.2.2: judged against the version before
            prior = self.plan(task_id)
            found, c["deep"] = L2.judge_update(
                prior, plan, c.get("deep") or {}, ledger=ledger, reads=self._reads(project_id, task_id),
                accepted=S.accepted_subtasks(prior or plan, ledger, spike_sts), failed_spikes=self._failed_spike_subtasks(c),
                requirement_changed=self._requirements_changed(task_id))
            E += found
        if E:
            raise ValidationError("research plan refused: " + "; ".join(E), issues=E)
        rec = self._put(RESEARCH_PLAN, plan_id, {"plan": plan, "submitted_by": dict(actor)}, project_id, actor,
                        idempotency_key)
        c.update(plan_id=plan_id, history=S.advance_history(plan, c["history"]),
                 run_ids=sorted(set(c["run_ids"]) | {run_id}))
        self._put_control(project_id, task_id, c, f"plan:{idempotency_key}")
        return rec

    @property
    def automated(self) -> bool:
        """The research_level2 capability is deployed (phase 5): the rules of the automated level 2 and 3 apply."""
        return self.phase >= S.AUTOMATED_LEVEL2_FROM_PHASE

    def _reads(self, project_id: str, task_id: str) -> list[str]:
        """Every address this research fetched, in the order of the broker's log (experiments fetch nothing)."""
        return [str(r.data.get("url")) for r in self._list(FETCH_RECORD, project_id)
                if r.data.get("task_id") == task_id and r.data.get("outcome") == "FETCHED"]

    def _failed_spike_subtasks(self, c: Mapping) -> set[str]:
        return {r.data["report"].get("subtask_id") for sid in c.get("spikes") or () if (r := self._get(SPIKE, sid)) is not None
                and r.data.get("status") == "REPLAY_FAILED"}

    def _requirements_changed(self, task_id: str) -> list[str]:
        """The requirements of the task that have a newer APPROVED version than the one it was created for."""
        t, out = self._task(task_id), []
        for x in (t.data.get("requirement_refs") if t is not None else None) or ():
            if not isinstance(x, Mapping):
                continue
            if self._view is not None:
                r = self._view.projection("requirement", str(x.get("id")))
            else:
                with self.engine.store.read() as u:
                    r = u.projections.get("requirement", str(x.get("id")))
            if r is not None and r.state == "APPROVED" and int(r.data.get("version", r.version)) > int(x.get("version") or 0):
                out.append(r.entity_id)
        return out

    def admit_fetch(self, *, project_id: str, task_id: str, url: str) -> None:
        """C09.4, C09.6: from phase 5 a level 2 or 3 research reads a page only for a subtask that is committed as RUNNING, within its scope and
        its rounds. Asked before the broker is; level 1 has no plan and nothing to ask."""
        if not self.automated or (self.plan(task_id) is None and (self.level(project_id, task_id) or 0) < 2):
            return
        host = url_host(url)
        why = frontier.fetch_refusal(self.plan(task_id), quality=getattr(self._entry_of(project_id, url), "quality", None), host=host, attempts=sum(
            r.data.get("task_id") == task_id for r in self._list(FETCH_RECORD, project_id)))
        if why:
            raise PolicyDenied(f"C09.4: {why}", issues=[host or "no host"])

    def _entry_of(self, project_id: str, url: str) -> Any:
        """The catalogue's entry of an address' host, or None."""
        host = url_host(url)
        return next((e for e in self.catalog_of(project_id).entries if host and any(host == d or host.endswith("." + d) for d in e.domains)), None)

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
                     idempotency_key: str, stopping_reason: str | None = None):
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
        for cl in led.get("claims") or []:              # derived like the quality: a model cannot compute a digest
            for p in (*(cl.get("supporting") or ()), *(cl.get("contradicting") or ())):
                p["quote_digest"] = bytes_digest(str(p.get("quote") or "").encode("utf-8"))
        c = self.control(project_id, task_id)
        prior, prior_der = self.ledger(c["ledger_id"])
        several = self.automated and c["plan_id"] is not None         # several runs hand in evidence for one plan: what is settled stays
        listed = {s["source_id"] for s in led.get("sources") or ()}
        known = [s for s in (prior or {}).get("sources") or () if s["source_id"] not in listed] if several else []
        E = S.ledger_shape_problems({**led, "sources": [*(led.get("sources") or ()), *known]})
        E += [] if several else S.dropped_contradictions(prior, led)
        if E:
            raise ValidationError("claim ledger refused: " + "; ".join(E), issues=E)
        log = {r["url"]: r for r in fetch_log(self.engine, project_id, task_id, run_id)}
        fetched = {u: r["digest"] for u, r in log.items()}
        replayed = self._replayed_origins(c)
        derivations = {}
        sources = []
        for s in led.get("sources") or []:
            d = derive_source(s, catalog=self.catalog_of(project_id), fetched=fetched, replayed_origins=replayed,
                              indexed_repositories=self.indexed_repositories(project_id))
            derivations[s["source_id"]] = {k: d[k] for k in ("catalog_org", "url_host", "snapshot_digest",
                                                             "declared_quality", "declared_fresh")}
            sources.append(dict(s, quality=d["quality"], fresh=d["fresh"]))
        led["sources"] = sources
        at_url = {s["source_id"]: (s.get("identity") or {}).get("url") for s in sources}
        for cl in led.get("claims") or []:
            for k in AGENT_CLAIM_FIELDS:
                cl.pop(k, None)
            cl["applicability"] = dict(cl.get("applicability") or {}, match="UNKNOWN")
            for p in (*(cl.get("supporting") or ()), *(cl.get("contradicting") or ())):
                if (r := log.get(at_url.get(p["source_id"]))) is not None:
                    p["retrieved_at"] = r["at"]
            if c["plan_id"] is None:                 # level 1: every claim is judged against the task's own question
                cl["subtask_ids"] = [LEVEL1_NODE]
        if several:
            led, derivations = rounds_ledger.merge(prior, prior_der, led, derivations)
            if E := S.dropped_contradictions(prior, led):
                raise ValidationError("claim ledger refused: " + "; ".join(E), issues=E)
        self._validate("claim-ledger", led)
        lid = c["ledger_id"] or new_id("art")
        rec = self._put(CLAIM_LEDGER, lid, {"ledger": led, "derivations": derivations, "task_id": task_id},
                        project_id, actor, idempotency_key)
        c.update(ledger_id=lid, run_ids=sorted(set(c["run_ids"]) | {run_id}))
        if several:                                   # since which version of the ledger a claim says what it says (an ADR cites a version)
            was = {x["id"]: discovery.statement_digest(x) for x in (prior or {}).get("claims") or ()}
            old = (c.get("deep") or {}).get("said") or {}
            c["deep"] = {**L2.empty(), **(c.get("deep") or {}), "said": {
                x["id"]: old[x["id"]] if x["id"] in old and was.get(x["id"]) == discovery.statement_digest(x) else rec.version for x in led["claims"]}}
        if stopping_reason:
            c["stopping_reason"] = str(stopping_reason)
        self._put_control(project_id, task_id, c, f"ledger:{idempotency_key}")
        self.record_level1_evidence(project_id=project_id, task_id=task_id)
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
        return {"project_id": project_id, "task_id": task_id, "ledger_id": rec.entity_id,
                "ledger_digest": ledger_digest(rec.data), "ledger": thaw(rec.data["ledger"]),
                "snapshots": {sid: d.get("snapshot_digest") for sid, d in thaw(rec.data.get("derivations") or {}).items()},
                "subtasks": [{"id": s["id"], "question": s.get("question"), "type": s.get("type"),
                              "addresses": s.get("addresses"), "spec_digest": S.subtask_spec_digest(s)}
                             for s in self._nodes(task_id).values()],
                "request": self._check_request(c, task_id),
                "report": self._latest_report_for_check(project_id, task_id)}

    def _check_request(self, c: Mapping, task_id: str) -> dict:
        """What the check is requested for: the research plan, or the task's research record at level 1 (no plan)."""
        r = self._get(RESEARCH_PLAN, c["plan_id"]) or self._get(CONTROL, control_id(task_id))
        return {"artifact_id": r.entity_id, "digest": plan_record_digest(r.data)}

    def _latest_report_for_check(self, project_id, task_id):
        reps = [r for r in self._list(REPORT, project_id) if r.data.get("task_id") == task_id]
        if not reps:
            return None
        r = reps[-1]
        rep = thaw(r.data["report"])
        return {"report_id": r.entity_id, "report": rep, "report_version_digest": S.report_version_digest(rep),
                "body": r.data.get("body"),
                "audited": r.data.get("status") == "AUDITED"}

    def claim_check_job(self, project_id: str, task_id: str, job_id: str, run_id: str) -> dict:
        """The CLAIM_CHECK job behind a submission, from committed state only (AUTH-4, FR-RS-06). Trusted: the task and
        run projections and the task's first event. Refused: no such job or run; another project's; a task of another
        kind, role or assurance type; a job not created and ordered by the verification controller; a job bound to
        another research task; a run that is not the job's current live run under a live lease; the research agent's
        own run. Returns the job's order (its ledger and report binding) and the run's committed judge identity."""
        with self.engine.store.read() as u:
            t, r = u.projections.get("task", str(job_id)), u.projections.get("execution_run", str(run_id))
        if t is None or r is None:
            raise PolicyDenied("FR-RS-06: a claim check is submitted only by a committed CLAIM_CHECK job and its run",
                               issues=[f"job={job_id} run={run_id}"])
        d, rd = t.data, r.data
        basis = d.get("authorization_basis") or {}
        order = thaw(d.get(JOB_BINDING) or {})
        first = self.engine.store.entity_history("task", t.entity_id)[0]
        checks = {
            "the job belongs to this project": d.get("project_id") == project_id == rd.get("project_id"),
            "a VERIFICATION_JOB of type CLAIM_CHECK with role verifier":
                (d.get("kind"), d.get("assurance_type"), d.get("role")) == ("VERIFICATION_JOB", "CLAIM_CHECK", CHECKER_ROLE),
            "ordered and created by the verification controller":
                basis.get("kind") == "ASSURANCE_ORDER" and dict(basis.get("ordered_by") or {}) == JOB_ORDERER
                and dict(d.get("created_by") or {}) == JOB_ORDERER and dict(first.actor or {}) == JOB_ORDERER,
            "ordered for this research task": order.get("task_id") == task_id and bool(order.get("ledger_digest")),
            "the run is the job's current live run": rd.get("task_id") == t.entity_id
                and d.get("current_run_id") == r.entity_id and t.state == "RUNNING" and r.state in LIVE_JOB_RUN,
            "the job's lease is live": isinstance(d.get("lease_expires"), (int, float))
                and d["lease_expires"] > self.clock().timestamp(),
            "an independent verifier session, not the research agent's":
                t.entity_id != task_id and r.entity_id not in self.control(project_id, task_id)["run_ids"]}
        bad = [k for k, ok in checks.items() if not ok]
        if bad:
            raise PolicyDenied("FR-RS-06: the claim check is not from an independent verifier job: not " + "; not ".join(bad),
                               issues=bad)
        return {"order": order, "checker": {"identity": f"{CHECKER_ROLE}:{r.entity_id}", "session_id": r.entity_id,
                                            "job_id": t.entity_id, "role": CHECKER_ROLE,
                                            "judge": {"model": thaw(rd.get("model") or {})}}}

    def submit_claim_check(self, *, project_id: str, task_id: str, job_id: str, run_id: str, result: Mapping,
                           idempotency_key: str):
        """A CLAIM_CHECK job's result. Who checked is read from committed state (`claim_check_job`), never from the
        submission (a `checker` member is ignored). The controller repeats the deterministic half of the check on its
        own snapshots: a quote is valid only when the job says so AND `passage_problem` finds nothing. With a
        calibrated claim-check judge the verdicts apply at once; otherwise (always before phase 4) the check is
        stored AWAITING_HUMAN and only a QA decision applies it."""
        r = thaw(result)
        job = self.claim_check_job(project_id, task_id, job_id, run_id)
        checker, order = job["checker"], job["order"]
        rec = self._get(CLAIM_LEDGER, r.get("ledger_id"))
        if rec is None or rec.data.get("task_id") != task_id or rec.data.get("project_id") != project_id:
            raise NotFound("claim check names no ledger of this task")
        if r.get("ledger_digest") != ledger_digest(rec.data):
            raise ValidationError("SR-12: verdicts bound to a superseded ledger digest")
        if order.get("ledger_id") != rec.entity_id or order["ledger_digest"] != r["ledger_digest"]:
            raise ValidationError("SR-12: the job was ordered for another ledger version")
        ledger, der = thaw(rec.data["ledger"]), thaw(rec.data.get("derivations") or {})
        relevance = r.get("relevance") or []
        E = S.verdict_problems(ledger, r.get("verdicts") or [])
        E += [f"SR-12: unknown verdict value {v}" for v in r.get("verdicts") or []
              if v.get("entailment") not in ENTAILMENTS or v.get("applicability") not in (None, *APPLICABILITY)]
        E += [f"J05: unknown relevance value {v}" for v in relevance if v.get("verdict") not in (*RELEVANCE, "ABSTAIN")]
        E += S.origin_conflicts(r.get("verdicts") or [])
        rep_dg = r.get("report_digest")
        if (r.get("report_statements") is None) != (rep_dg is None):
            E.append("SR-13: report statements and the digest of the report they were extracted from come together")
        if rep_dg is not None and rep_dg != order.get("report_digest"):
            E.append("SR-13: the extraction is of another report version than the job was ordered for")
        if order.get("report_digest") and rep_dg is None:
            E.append("SR-13: the job was ordered for a report but extracted no statements from it")
        if E:
            raise ValidationError("claim check refused: " + "; ".join(E), issues=E)
        verdicts = self._recheck_passages(ledger, der, r["verdicts"])
        route = self.judge_route(CLAIM_CHECK_FAMILY, checker["judge"])
        status = "PENDING_APPLY" if route == "JUDGE" else "AWAITING_HUMAN"
        # one submission per job: a retry of the same body is answered with the first, anything else is refused
        cid = S.derived_id("art", f"claim_check:{job_id}")
        sub = record_digest({k: v for k, v in r.items() if k != "checker"})
        prior = self._get(CLAIM_CHECK, cid)
        if prior is not None:
            if prior.data.get("submission_digest") == sub and prior.data["checker"].get("session_id") == run_id:
                return cid
            raise Conflict(f"claim check job {job_id} already submitted its verdicts")
        body = {"submission_digest": sub, "task_id": task_id, "ledger_id": rec.entity_id, "ledger_digest": r["ledger_digest"],
                "verdicts": verdicts, "relevance": relevance,
                "report_statements": r.get("report_statements"), "report_digest": rep_dg,
                "checker": checker, "status": status}
        if route == "JUDGE":
            body["applied_ledger_digest"] = ledger_digest({"ledger": self._checked_ledger(body, "ENTAILMENT_JUDGE")[1]})
        self._put(CLAIM_CHECK, cid, body, project_id, {"id": checker["identity"], "kind": "agent_role"},
                  idempotency_key)
        if route == "JUDGE":
            self._apply(project_id, cid)
        return cid

    def _recheck_passages(self, ledger: Mapping, der: Mapping, verdicts: Iterable[Mapping]) -> list[dict]:
        """Verdict n for (claim, source, side) is about that key's passage n. An invalid quote has no entailment."""
        queue: dict[tuple, list] = {}
        for c in ledger.get("claims") or []:
            for side in ("SUPPORTING", "CONTRADICTING"):
                for p in c.get(side.lower()) or []:
                    queue.setdefault((c["id"], p["source_id"], side), []).append((c, p))
        texts: dict[str, str | None] = {}
        out = []
        for v in verdicts:
            c, p = queue[(v["claim_id"], v["source_id"], v["side"])].pop(0)
            dg = (der.get(v["source_id"]) or {}).get("snapshot_digest")
            if v["source_id"] not in texts:
                texts[v["source_id"]] = snapshot_text(self._view if self._view is not None else self.engine, dg) if dg else None
            why = passage_problem(c, p, v["side"], der, texts[v["source_id"]], v.get("entailment"), discovery.located if self.automated else None)
            w = dict(v)
            if why is not None or v.get("valid_quote") is not True:
                w.update(valid_quote=False, entailment="ABSTAIN")
                w["invalid_reason"] = why or "the checker found the quote invalid"
            out.append(w)
        return out

    @quotas.one_act
    def decide_claim_check(self, *, project_id: str, check_id: str, decision: str, principal: Mapping,
                           idempotency_key: str, rationale: str | None = None):
        """A human QA decision on an AWAITING_HUMAN claim check (uncalibrated judge fallback)."""
        if not isinstance(principal, Mapping) or principal.get("kind") != "human" \
                or not set(quotas.roles_for(self.human_roles, project_id)(str(principal.get("id")))) & QA_ROLES:
            raise PolicyDenied("only a registered human QA reviewer or owner decides a claim check")
        chk = self._get(CLAIM_CHECK, check_id)
        if chk is None or chk.data.get("project_id") != project_id or chk.data.get("status") != "AWAITING_HUMAN":
            raise NotFound(f"no claim check {check_id} awaiting a human decision")
        d = thaw(chk.data)
        d.pop("project_id", None)
        if rationale:
            d["rationale"] = str(rationale)
        if decision != "PASS":
            d.update(status="REJECTED", decided_by=dict(principal))
            return self._put(CLAIM_CHECK, check_id, d, project_id, principal, idempotency_key)
        _, led, _ = self._checked_ledger(d, "HUMAN")             # verdicts that can't be recorded are refused here, before they count as decided
        d.update(status="PENDING_APPLY", decided_by=dict(principal), applied_ledger_digest=ledger_digest({"ledger": led}))
        self._put(CLAIM_CHECK, check_id, d, project_id, principal, idempotency_key)
        return self._apply(project_id, check_id)

    def resume_claim_check(self, *, project_id: str, check_id: str, principal: Mapping):
        """Finish a check whose human PASS was recorded but not applied (a crash between the two)."""
        chk = self._get(CLAIM_CHECK, check_id)
        if chk is None or chk.data.get("project_id") != project_id or chk.data.get("status") != "PENDING_APPLY" \
                or dict(chk.data.get("decided_by") or {}) != dict(principal):
            raise NotFound(f"no claim check {check_id} decided by this person and waiting to be applied")
        return self._apply(project_id, check_id)

    def finish_claim_checks(self, project_id: str) -> list[str]:
        """FR-15-4: every check whose PASS is on record is applied by the controller itself, whatever stopped it: nobody is asked for that
        decision again. One that can no longer be applied (its ledger changed) counts as none, so the current ledger is checked."""
        done = []
        for chk in self._list(CLAIM_CHECK, project_id):
            if chk.data.get("status") != "PENDING_APPLY":
                continue
            try:
                self._apply(project_id, chk.entity_id)
            except ValidationError as e:
                d = {k: v for k, v in thaw(chk.data).items() if k != "project_id"}
                self._put(CLAIM_CHECK, chk.entity_id, {**d, "status": "REJECTED", "rationale": str(e)[:500]}, project_id, CONTROLLER,
                          f"apply:{chk.entity_id}:refused")
            done.append(chk.entity_id)
        return done + self.record_stopping(project_id)

    def _checked_ledger(self, chk: Mapping, method: str) -> tuple[Any, dict, dict]:
        """(the ledger's record, the ledger with the check's verdicts applied, its derivations); nothing is written."""
        rec = self._get(CLAIM_LEDGER, chk["ledger_id"])
        if ledger_digest(rec.data) != chk["ledger_digest"]:
            raise ValidationError("SR-12: ledger changed since the claim check")
        task_id = chk["task_id"]
        led, der = thaw(rec.data["ledger"]), thaw(rec.data.get("derivations") or {})
        nodes = self._nodes(task_id)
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
            cl["passage_verdicts"] = S.refile(cl, [v for v in chk["verdicts"] if v["claim_id"] == cl["id"]])
            cl["applicability"]["match"] = S.worst_applicability(v for v in chk["verdicts"] if v["claim_id"] == cl["id"])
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
        return rec, led, der

    def _apply(self, project_id: str, check_id: str):
        """Several commits; a stop between any two of them is finished by :meth:`finish_claim_checks`, which writes what is still missing."""
        chk, key = thaw(self._get(CLAIM_CHECK, check_id).data), f"apply:{check_id}"
        task_id, method = chk["task_id"], "HUMAN" if chk.get("decided_by") else "ENTAILMENT_JUDGE"
        out = rec = self._get(CLAIM_LEDGER, chk["ledger_id"])
        if chk.get("applied_ledger_digest") and ledger_digest(rec.data) == chk["applied_ledger_digest"]:
            led = thaw(rec.data["ledger"])                       # written before the stop
        else:
            rec, led, der = self._checked_ledger(chk, method)
            out = self._put(CLAIM_LEDGER, rec.entity_id, {"ledger": led, "derivations": der, "task_id": task_id},
                            project_id, CONTROLLER, key)
        if chk.get("report_statements") is not None:
            self._audit_report(project_id, task_id, led, chk["report_statements"], chk.get("report_digest"), key)
        chk.pop("project_id", None)
        chk.update(status="APPLIED", applied_ledger_digest=ledger_digest({"ledger": led}))
        self.record_level1_evidence(project_id=project_id, task_id=task_id)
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
        body = {}
        if self.report_body is not None:
            # the versions it was written against, as the controller holds them (an agent cannot know a record's digest)
            rep["plan"]["digest"] = plan_record_digest(self._get(RESEARCH_PLAN, c["plan_id"]).data)
            rep["claim_ledger"]["digest"] = ledger_digest(self._get(CLAIM_LEDGER, c["ledger_id"]).data)
            body = {"body": self._body_text(str(actor.get("id")).partition(":")[2], rep["body_digest"])}
        rid = new_id("art")
        rec = self._put(REPORT, rid, {"report": rep, "status": "SUBMITTED", "task_id": task_id, **body}, project_id, actor,
                        idempotency_key)
        c["reports"] = list(c["reports"]) + [rid]
        self._put_control(project_id, task_id, c, f"report:{idempotency_key}")
        return rec

    def _body_text(self, run_id: str, digest: str) -> str:
        data = self.report_body(run_id, digest)
        if data is None or bytes_digest(data) != digest:
            raise ValidationError("SR-13: body_digest is not the digest of a file this run uploaded: a report is audited on its body")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ValidationError("SR-13: the report body is not UTF-8 text") from None
        if not text.strip() or len(text) > REPORT_BODY_MAX:
            raise ValidationError(f"SR-13: the report body must have 1 to {REPORT_BODY_MAX} characters, so that the audit reads all of it")
        return text

    def _audit_report(self, project_id, task_id, ledger, statements, extraction_digest, key):
        reps = [r for r in self._list(REPORT, project_id) if r.data.get("task_id") == task_id]
        if not reps:
            return
        r = reps[-1]                                  # the LATEST report (RV7-H06-c)
        rep = thaw(r.data["report"])
        rv = S.report_version_digest(rep)
        audited = dict(rep, extracted_statements=statements, extraction_report_digest=extraction_digest)
        audit = S.derive_report_audit(dict(audited, report_version_digest=rv), ledger)
        stated = {c["id"]: c.get("statement") or "" for c in ledger.get("claims") or []}
        over = [s["text"][:60] for s in statements if s.get("material") and s.get("kind", "FACT") == "FACT"
                and s.get("verdict") == "SUPPORTED" and not Q.stated(s["text"], stated.get(s.get("matched_claim"), ""))]
        over += self._silent_conflicts(rep, ledger, statements)
        if over:                                      # a number the claim does not state is not supported by it (R5)
            audit = {"status": "FAIL", "unsupported": list(audit["unsupported"]) + over}
        self._put(REPORT, r.entity_id, {"report": rep, "status": "AUDITED", "task_id": task_id,
                                        **({"body": r.data["body"]} if "body" in r.data else {}),
                                        "extracted_statements": statements,
                                        "extraction_report_digest": extraction_digest,
                                        "audit": dict(audit, by=dict(CONTROLLER)),
                                        "audit_claims_digest": S.report_claims_digest(audited, ledger)},
                  project_id, CONTROLLER, f"{key}:audit")

    @staticmethod
    def _silent_conflicts(report: Mapping, ledger: Mapping, statements: Iterable[Mapping]) -> list[str]:
        """FR-RS-06 "contradicting evidence shall be recorded and resolved or reported", C09.5 "must label CONTESTED ones":
        a contested or contradicted claim needs its resolution text in the ledger or a statement of the report that labels it
        contested; a contested claim the report cites needs that label whatever its resolution says."""
        labelled = {s.get("matched_claim") for s in statements if s.get("verdict") == "LABELLED_CONTESTED"}
        cited = set(report.get("cited_claims") or ())
        return [f"{c['id']} is {c['status']} and the report neither labels nor resolves it" for c in ledger.get("claims") or ()
                if c.get("status") in ("CONTESTED", "CONTRADICTED") and c["id"] not in labelled
                and (c["id"] in cited or not str(c.get("resolution") or "").strip())]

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
        n = len(json.dumps({k: rep.get(k) for k in SPIKE_SHOWN}, ensure_ascii=False))
        if n > SPIKE_SHOWN_MAX:
            raise ValidationError(f"SR-16: {', '.join(SPIKE_SHOWN)} have {n} characters together, at most {SPIKE_SHOWN_MAX}, so that the "
                                  "claim check reads all of them: put long scripts and data in committed files")
        c = self.control(project_id, task_id)
        plan = self.plan(task_id) or {"subtasks": []}
        node = next((x for x in plan["subtasks"] if x["id"] == rep.get("subtask_id")), None)
        if not node or node.get("type") != "SPIKE":
            raise ValidationError(f"SR-16: spike report names {rep.get('subtask_id')!r}, which is not a SPIKE subtask "
                                  "of this task's committed plan (audit H07)")
        if self.automated:
            E = [] if self._accepted_action(c, node) else [f"C09.4: {node['id']} has no ACCEPTED reflection outcome for what it asks now"]
            if E := E + frontier.comparable_problems(rep):
                raise ValidationError("SR-16: " + "; ".join(E), issues=E)
        for sid in c["spikes"]:
            r = self._get(SPIKE, sid)
            if r is not None and r.data["report"].get("subtask_id") == rep["subtask_id"] and r.data.get("status") != "REPLAY_FAILED":
                if r.data.get("status") == "CLAIMED" and self._run_lost(r.data["report"]):
                    # V-UBB-01: the files a replay needs come with the run's result, and that run ended without one
                    self.replay_spike(project_id=project_id, spike_id=sid, idempotency_key=f"replay:lost:{sid}",
                                      replay={"by": dict(CONTROLLER), "rel_tol": self.spike_rel_tol_max, "metrics": []})
                    continue
                raise ValidationError(f"SR-16: subtask {rep['subtask_id']} already has a live spike report, which stands: hand in "
                                      "`research_plan.update` with what it showed and end the run")
        exp = S.experiment_digest(rep)
        for r in self._list(SPIKE, project_id):
            if r.data.get("experiment_digest") == exp and r.data.get("status") != "REPLAY_FAILED" \
                    and (r.data.get("task_id"), r.data["report"].get("subtask_id")) != (task_id, rep.get("subtask_id")) \
                    and self._asks_now(project_id, str(r.data.get("task_id"))):       # V-ZAE-03: not of a plan that was replaced or withdrawn
                raise ValidationError("SR-16: this experiment already backs another SPIKE subtask; one experiment cannot "
                                      "answer two subtasks (RV10-H07-a)")
        sid = new_id("art")
        rec = self._put(SPIKE, sid, {"report": rep, "status": "CLAIMED", "spec_digest": S.spike_spec_digest(rep),
                                     "subtask_spec_digest": S.subtask_spec_digest(node), "experiment_digest": exp,
                                     "task_id": task_id}, project_id, actor, idempotency_key)
        c["spikes"] = list(c["spikes"]) + [sid]
        self._put_control(project_id, task_id, c, f"spike:{idempotency_key}")
        return rec

    @staticmethod
    def _accepted_action(c: Mapping, node: Mapping) -> bool:
        return ((c.get("deep") or {}).get("accepted") or {}).get(node["id"]) == frontier.action_key(node)

    def _asks_now(self, project_id: str, task_id: str) -> bool:
        """This research task still asks its question: the rule that ends its experiments too (asmh.sched.experiments)."""
        from asmh.research.proposals import asks_no_more
        with self.engine.store.read() as u:
            return asks_no_more(ReadView(u), project_id, task_id) is None

    def _run_lost(self, report: Mapping) -> bool:
        with self.engine.store.read() as u:
            r = u.projections.get("execution_run", reporting_run(report))
        return r is not None and r.state in ("EXPIRED", "FAILED", "CANCELLED")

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

    def experiments_planned(self, task_id: str) -> list[dict[str, Any]]:
        """The SPIKE and REPRODUCTION subtasks of the committed plan."""
        return [x for x in (self.plan(task_id) or {}).get("subtasks") or [] if x.get("type") in ("SPIKE", "REPRODUCTION")]

    def ready_experiments(self, project_id: str, task_id: str) -> list[str]:
        """The SPIKE and REPRODUCTION subtasks of the committed plan that may run now (SR-09, C09.8 Eq. 3): PENDING, and every
        dependency SUCCEEDED with accepted evidence (the independent check's answers, a consistent replay) or waived. None
        while a claim check of the current ledger can still change that evidence."""
        plan, c = self.plan(task_id), self.control(project_id, task_id)
        if plan is None or (c["ledger_id"] is not None and not self._ended(project_id, task_id)):
            return []
        nodes = {x["id"]: x for x in plan.get("subtasks") or []}
        led, _ = self.ledger(c["ledger_id"])
        ready = S.ready_frontier(plan, S.accepted_subtasks(plan, led, self._replayed_spike_subtasks(c, nodes)))
        return [i for i in ready if nodes[i].get("type") in ("SPIKE", "REPRODUCTION") and (
            not self.automated or self._accepted_action(c, nodes[i]) and not L2.cycles_spent(plan, c.get("deep") or {}))]

    def _ended(self, project_id: str, task_id: str) -> bool:
        """The task ended and no claim check of its current ledger can still change the outcome (a ledger no job has
        checked yet waits for one: the controller orders it)."""
        if self.at_work(project_id, task_id):
            return False
        c = self.control(project_id, task_id)
        rec = self._get(CLAIM_LEDGER, c["ledger_id"])
        if rec is None or not any(x.get("status") == "PROPOSED" for x in rec.data["ledger"].get("claims") or ()):
            return True
        dg = ledger_digest(rec.data)
        checks = [k for k in self._list(CLAIM_CHECK, project_id)
                  if k.data.get("task_id") == task_id and k.data.get("ledger_digest") == dg]
        if checks:
            return all(k.data.get("status") == "REJECTED" for k in checks)
        jobs = [j for j in self._tasks(project_id) if (j.data.get(JOB_BINDING) or {}).get("task_id") == task_id
                and j.data[JOB_BINDING].get("ledger_digest") == dg]
        return bool(jobs) and all(j.state in ENDED for j in jobs)

    def at_work(self, project_id: str, task_id: str) -> str | None:
        """Why this research still hands in evidence: it, or a round that goes on with it, has not ended."""
        t = self._task(task_id)
        if t is None or t.state not in ENDED:
            return f"research task {task_id} has not ended ({'gone' if t is None else t.state})"
        return next((f"round {r.entity_id} of research task {task_id} has not ended ({r.state})" for r in self._rounds(project_id, task_id)
                     if r.state not in ENDED), None)

    def _rounds(self, project_id: str, task_id: str) -> list:
        return sorted((t for t in self._tasks(project_id) if t.data.get(rounds.ROUND_OF) == task_id), key=lambda t: int(t.data.get("research_round") or 0)) \
            if self.automated else []

    def open_work(self, project_id: str, task_id: str) -> str | None:
        """V-TCC-02: why this research can still find something, so that nobody decides about its outcome yet; None: it has ended."""
        if why := self._busy(project_id, task_id):
            return why
        n = self.next_round(project_id, task_id) if self.rounds_open else None
        return None if n is None else f"research task {task_id} goes on with round {n['research_round']} ({n['research_purpose']})"

    def _busy(self, project_id: str, task_id: str) -> str | None:
        if why := self.at_work(project_id, task_id):
            return why
        if not self._ended(project_id, task_id):
            return f"the independent check of the claims of research task {task_id} is open"
        rep = self._latest_report_for_check(project_id, task_id)
        led, _ = self.ledger(self.control(project_id, task_id)["ledger_id"])
        if rep is not None and not rep["audited"] and (led or {}).get("claims"):          # without claims no check is ordered
            jobs = {j.entity_id: j.state in ENDED for j in self._tasks(project_id) if (b := j.data.get(JOB_BINDING) or {}).get("task_id") == task_id
                    and b.get("report_digest") == rep["report_version_digest"]}
            waits = any(k.data.get("status") in ("AWAITING_HUMAN", "PENDING_APPLY") and (k.data.get("checker") or {}).get("job_id") in jobs
                        for k in self._list(CLAIM_CHECK, project_id))
            if waits or not jobs or not all(jobs.values()):
                return f"the independent audit of the report of research task {task_id} is open"
        return self.experiment_open(project_id, task_id, self._view)

    def _tasks(self, project_id: str) -> list:
        if self._view is not None:
            return [p for p in self._view.projections("task") if p.data.get("project_id") == project_id]
        with self.engine.store.read() as u:
            return [p for p in u.projections.list("task") if p.data.get("project_id") == project_id]

    def _observed(self, project_id: str, task_id: str, c: Mapping) -> tuple[bool, bool]:
        """(budget_exhausted, source_unavailable) from committed records: the controller's flags; the task's own
        BUDGET_EXHAUSTED suspension or failure (C02.5); a source a DECISIVE claim needs that cannot be read (C09.10): the
        claim's own status, or level 1 research whose every fetch failed and which has no claim at all. A page that could
        not be fetched and that no claim needs decides nothing: the evidence there is does."""
        t = self._task(task_id)
        d = t.data if t is not None else {}
        spent = bool(c["flags"].get("budget_exhausted")) or "BUDGET_EXHAUSTED" in (
            (d.get("suspension_reason") if t is not None and t.state == "SUSPENDED" else None),
            (d.get("last_failure_class") if t is not None and t.state == "FAILED_TERMINAL" else None))
        log = [str(r.data.get("outcome")) for r in self._list(FETCH_RECORD, project_id) if r.data.get("task_id") == task_id]
        led, _ = self.ledger(c["ledger_id"])
        claims = (led or {}).get("claims") or ()
        gone = any(x.get("materiality") == "DECISIVE" and x.get("status") == "SOURCE_UNAVAILABLE" for x in claims) or (
            not claims and self.plan(task_id) is None and (self.level(project_id, task_id) or 0) < 2
            and "FETCHED" not in log and any(o.startswith("UNAVAILABLE") for o in log))
        if self.automated and (plan := self.plan(task_id)) is not None:
            spent = spent or L2.cycles_spent(plan, c.get("deep") or {})
            read = set(self._reads(project_id, task_id))
            failed = {str(r.data.get("url")) for r in self._list(FETCH_RECORD, project_id) if r.data.get("task_id") == task_id
                      and str(r.data.get("outcome")).startswith("UNAVAILABLE")} - read
            urls = {s["source_id"]: (s.get("identity") or {}).get("url") for s in (led or {}).get("sources") or ()}
            gone = gone or any(x.get("materiality") == "DECISIVE" and x.get("status") == "UNSUPPORTED"
                               and any(urls.get(p["source_id"]) in failed for p in x.get("supporting") or ()) for x in claims)
        return spent, bool(c["flags"].get("source_unavailable")) or gone

    def outcome(self, project_id: str, task_id: str) -> str:
        """The derived outcome (C09.10). Trusts committed records only. Unknown level, or a level 2 or 3 selection
        before phase 5 (FR-RS-03, capability research_level2): EXPERT_REVIEW_REQUIRED and a human decision, whatever
        the evidence derived; the evidence still feeds the expert."""
        c = self.control(project_id, task_id)
        plan, lvl = self.plan(task_id), self.level(project_id, task_id)
        spent, gone = self._observed(project_id, task_id, c)
        if gone:
            return "SOURCE_UNAVAILABLE"
        if plan is None:
            if lvl is None or lvl >= 2 or self.phase < S.AUTOMATED_LEVEL1_FROM_PHASE:
                return "IN_PROGRESS" if lvl is None and c["ledger_id"] is None else "EXPERT_REVIEW_REQUIRED"
            led, _ = self.ledger(c["ledger_id"])
            out = S.derive_level1_outcome(led, self._nodes(task_id).get(LEVEL1_NODE), budget_exhausted=spent)
        else:
            if self.phase < S.AUTOMATED_LEVEL2_FROM_PHASE:
                return "EXPERT_REVIEW_REQUIRED"
            if (c.get("deep") or {}).get("expert"):                 # S5.3.6: a person sent it to an expert
                return "EXPERT_REVIEW_REQUIRED"
            led, _ = self.ledger(c["ledger_id"])
            out = S.derive_outcome(dict(plan, level=lvl), led, self.audit_pass(project_id, task_id), budget_exhausted=spent,
                                   required_unknowns=c["history"]["unknowns"])
            if out == "SUFFICIENT" and self._must_still(project_id, task_id, c, plan, led):
                out = "BUDGET_EXHAUSTED" if spent else "IN_PROGRESS"
        return "INCONCLUSIVE" if out == "IN_PROGRESS" and self._ended(project_id, task_id) else out

    # ------------------------------------------------------------------ level 2 and 3 from phase 5 (S5.2.1, S5.2.2, S5.4.4)
    def next_round(self, project_id: str, task_id: str) -> dict[str, Any] | None:
        """The task data of the next round of this research (C09.3), once everything of the last one is checked; None: there is none.
        {research_round_of, research_round, research_purpose, research_subtasks, research_state}."""
        plan, root = self.plan(task_id), self._task(task_id)
        if not self.automated or plan is None or root is None or (self.level(project_id, task_id) or 0) < 2 or self._busy(project_id, task_id):
            return None
        c, before = self.control(project_id, task_id), self._rounds(project_id, task_id)
        spent, gone = self._observed(project_id, task_id, c)
        if spent or gone or (c.get("deep") or {}).get("expert") or any(t.state != "SUCCEEDED" for t in (root, *before[-1:])):
            return None
        led, _ = self.ledger(c["ledger_id"])
        now = self._round_state(project_id, task_id, c, plan, led)
        if len(before) >= frontier.limit(plan, "t_max", frontier.T_MAX) or before and before[-1].data.get("research_state") == now:
            return None
        nodes = {x["id"]: x for x in plan["subtasks"]}
        ready = S.ready_frontier(plan, S.accepted_subtasks(plan, led, self._replayed_spike_subtasks(c, nodes)))
        what = rounds.purpose(plan, led, c.get("deep") or {}, ready=ready, unanswered=self._unanswered(c, plan, led),
                              must=self._must_still(project_id, task_id, c, plan, led), audited=self.audit_pass(project_id, task_id))
        return what and {rounds.ROUND_OF: task_id, "research_round": len(before) + 1, "research_purpose": what[0], "research_subtasks": what[1],
                         "research_state": now}

    def adr_problems(self, project_id: str, adr: Mapping, *, draft: bool = False) -> list[str]:
        """S5.1.3 (FR-RS-03, FR-RS-10): what an ADR lacks that cites level 2 or 3 research, beside SR-04. `draft`: only what its author can mend,
        asked in the run that hands it in; otherwise also what must hold when it is accepted and at every later look (on the guard's view and
        with its approvals: `on_view`). An ADR that cites no such research has nothing to answer here."""
        E = []
        for tid, plan, led in self._cited_research(project_id, adr):
            if led is None:
                E.append(f"C09.11: the research plan {plan.entity_id} has no claim ledger: there is no evidence to cite")
                continue
            c = self.control(project_id, tid)
            since = (c.get("deep") or {}).get("said") or {}
            E += decisions.draft_problems(adr, plan=(plan.entity_id, plan.version), ledger=(led.entity_id, led.version), draft=draft,
                                          claims={x["id"]: int(since.get(x["id"], led.version)) for x in led.data["ledger"].get("claims") or ()})
            if not draft and self.open_work(project_id, tid) is None:
                level = self.level(project_id, tid) or 0
                E += decisions.decision_problems(
                    adr, level=level, outcome=self.outcome(project_id, tid), report=self.audit_pass(project_id, tid) if c.get("reports") else None,
                    reproduction=self.reproduction(self._view, project_id, tid) if level >= 3 else None)
        return E + ([] if draft else self.adr_waits(project_id, adr))

    def adr_waits(self, project_id: str, adr: Mapping) -> list[str]:
        """The part of `adr_problems` that others still cure: the research that works, an expert's REVIEW, the reproduction of the paper. The ADR is
        not accepted meanwhile, and nobody refuses it for that."""
        E = []
        for tid, _plan, _led in self._cited_research(project_id, adr):
            level = self.level(project_id, tid) or 0
            E += decisions.waits_for(level=level, open_work=self.open_work(project_id, tid), expert=self.expert_review(project_id, tid),
                                     reproduction=self.reproduction(self._view, project_id, tid) if level >= 3 else None)
        return E

    def _cited_research(self, project_id: str, adr: Mapping) -> list[tuple[str, Any, Any]]:
        """(research task, plan record, ledger record or None) of every research with a plan whose plan or ledger this ADR names; none before phase 5."""
        refs, out = {str(x.get("id")) for x in adr.get("evidence_refs") or ()}, []
        for p in self._list(CONTROL, project_id) if self.automated else ():
            plan, led = self._get(RESEARCH_PLAN, p.data.get("plan_id")), self._get(CLAIM_LEDGER, p.data.get("ledger_id"))
            if plan is not None and refs & {plan.entity_id, *([led.entity_id] if led is not None else [])}:
                out.append((str(p.data.get("task_id")), plan, led))
        return out

    @quotas.one_act
    def choose_expert_route(self, *, project_id: str, task_id: str, principal: Mapping, why: str, idempotency_key: str, withdraw: bool = False) -> None:
        """S5.3.6 (FR-SM-14): a person sends a level 2 or 3 research to an expert although the automated route is there. No further round is run;
        when the work at hand has ended its outcome is EXPERT_REVIEW_REQUIRED, whatever the evidence says, and only a GRANTED REVIEW of
        exactly that research resolves it. `withdraw` gives it back to the automated route."""
        if not isinstance(principal, Mapping) or principal.get("kind") != "human" or not set(quotas.roles_for(self.human_roles, project_id)(str(principal.get("id")))) & EXPERT_ROUTE_ROLES:
            raise PolicyDenied(f"FR-SM-14: only a person with one of the roles {', '.join(sorted(EXPERT_ROUTE_ROLES))} chooses the route of a research")
        if not self.automated:
            raise PolicyDenied("FR-SM-14: before phase 5 every level 2 or 3 research is on the expert route: there is nothing to choose")
        t = self._task(task_id)
        if t is None or t.data.get("project_id") != project_id or t.data.get("kind") != "RESEARCH" or self.root(task_id) != task_id:
            raise NotFound(f"no research task {task_id} in this project")
        if (self.level(project_id, task_id) or 0) < 2:
            raise ValidationError(f"FR-SM-14: research task {task_id} is not of level 2 or 3; raise its depth first (C09.1)")
        if not str(why).strip():
            raise ValidationError("FR-SM-14: the reason for the choice is recorded with it")
        c = self.control(project_id, task_id)
        c["deep"] = {**L2.empty(), **(c.get("deep") or {}), "expert": None if withdraw else {"by": str(principal["id"]), "why": str(why)[:2000]}}
        self._put_control(project_id, task_id, c, f"route:{idempotency_key}")

    def expert_route(self, project_id: str, task_id: str) -> bool:
        """This level 2 or 3 research goes to an expert: always before phase 5, afterwards where a person chose it."""
        return (self.level(project_id, task_id) or 0) >= 2 and (
            not self.automated or bool((self.control(project_id, task_id).get("deep") or {}).get("expert")))

    def expert_review(self, project_id: str, task_id: str) -> str | None:
        """The GRANTED REVIEW of this research as it is now (its plan and what it found), or None."""
        rec = self.resolution_subject(project_id, task_id)
        return None if rec is None or self.approvals is None else self.approvals.granted(project_id, ("REVIEW",), rec.entity_id, plan_record_digest(rec.data))

    def _round_state(self, project_id: str, task_id: str, c: Mapping, plan: Mapping, led: Mapping | None) -> str:
        reps = [r for r in self._list(REPORT, project_id) if r.data.get("task_id") == task_id]
        return rounds.state(plan, led, {i: str(r.data.get("status")) for i in c.get("spikes") or () if (r := self._get(SPIKE, i)) is not None},
                            thaw({k: (reps[-1].data.get("audit") or {}).get(k) for k in ("status", "unsupported")}) if reps else None)

    @staticmethod
    def _unanswered(c: Mapping, plan: Mapping, led: Mapping | None) -> list[str]:
        nodes = {s["id"]: s for s in plan["subtasks"]}
        answered = {u for x in (led or {}).get("claims") or () if x.get("status") == "SUPPORTED" and x.get("materiality") == "DECISIVE"
                    for i in x.get("subtask_ids") or () if i in nodes and nodes[i]["status"] == "SUCCEEDED" for u in S.answered_unknowns(x, nodes[i])}
        return [u for u in c["history"]["unknowns"] if u not in answered]

    def brief(self, project_id: str, task: Mapping[str, Any]) -> list[tuple[str, str]]:
        """(ref, text) for the context of a run of level 2 or 3 research: the rules it is held to, where the research stands, and what the pages
        read so far point to (inside the envelope for data). Empty for every other task, and before phase 5."""
        if not self.automated or task.get("kind") != "RESEARCH" or task.get(RESEARCH_OF):
            return []
        tid = str(task.get(rounds.ROUND_OF) or task.get("id"))
        if (self.level(project_id, tid) or 0) < 2:
            return []
        c, plan = self.control(project_id, tid), self.plan(tid)
        led, _ = self.ledger(c["ledger_id"])
        nodes = {s["id"]: s for s in (plan or {}).get("subtasks") or ()}
        holds = {} if plan is None else deep_plan.triggers(plan, plan, led, requirement_changed=self._requirements_changed(tid), off_topic=L2.off_topic(
            plan, led, S.accepted_subtasks(plan, led, self._replayed_spike_subtasks(c, nodes)), self._failed_spike_subtasks(c)))
        out = [("research-rules", rounds.text(
            plan, what=task.get("research_purpose"), subtasks=list(task.get("research_subtasks") or ()), holds=holds, deep=c.get("deep") or {},
            unanswered=[] if plan is None else self._unanswered(c, plan, led), must=[] if plan is None else self._must_still(project_id, tid, c, plan, led)))]
        if data := self.leads(project_id, tid):
            dg = bytes_digest(data.encode("utf-8"))
            out.append(("research-leads", as_model_input(FetchedSource(dg, "", "", dg, "", "text/plain", data))))
        return out

    def leads(self, project_id: str, task_id: str) -> str:
        """What the pages read so far point to (S5.4.4): superseded sources, pages a search read and nobody named, notices, citations both ways."""
        c = self.control(project_id, task_id)
        led, der = self.ledger(c["ledger_id"])
        pages = {}
        for r in self._list(FETCH_RECORD, project_id):
            if r.data.get("task_id") == task_id and r.data.get("outcome") == "FETCHED":
                pages[str(r.data["url"])] = snapshot_text(self._view if self._view is not None else self.engine, r.data["digest"]) or ""
        sources = (led or {}).get("sources") or ()
        return rounds.leads(sources, superseded=self.superseded(project_id, task_id), said={u: n for u, t in pages.items() if (n := discovery.notices(t))},
                            cited=discovery.traverse(sources, pages, lambda u: self._entry_of(project_id, u) is not None),
                            unfiled=discovery.unfiled(led, (c.get("deep") or {}).get("searches") or {}))

    def superseded(self, project_id: str, task_id: str) -> dict[str, str]:
        """source id -> why the controller holds it for SUPERSEDED (C09.13)."""
        led, _ = self.ledger(self.control(project_id, task_id)["ledger_id"])
        return discovery.superseded((led or {}).get("sources") or (), self._reads(project_id, task_id), lambda u: self._entry_of(project_id, u))

    def _must_still(self, project_id: str, task_id: str, c: Mapping, plan: Mapping, led: Mapping | None) -> list[str]:
        """What FR-RS-16 still needs before the decisive claims are enough."""
        lone = discovery.unsearched(plan, led, (c.get("deep") or {}).get("searches") or {})
        old = discovery.outdated(led, self.superseded(project_id, task_id))
        return ([f"nobody has searched for what contradicts {', '.join(lone)}"] if lone else []) + \
               ([f"{', '.join(old)} rest only on superseded sources"] if old else [])

    def stopping(self, project_id: str, task_id: str) -> dict[str, str] | None:
        """{outcome, reason} of a level 2 or 3 research that has ended (C09.10); None: it has not, or it has no plan."""
        c, plan = self.control(project_id, task_id), self.plan(task_id)
        if not self.automated or plan is None or self.open_work(project_id, task_id):
            return None
        out, deep, (led, _) = self.outcome(project_id, task_id), c.get("deep") or {}, self.ledger(c["ledger_id"])
        by = f"it has had its {deep.get('cycles')} cycles (t_max)" if L2.cycles_spent(plan, deep) else \
            "replans in a row brought no new supported claim" if L2.replans_spent(plan, led, deep) else ""
        return {"outcome": out, "reason": rubrics.reason(
            out, unanswered=self._unanswered(c, plan, led), level=self.level(project_id, task_id) or 2,
            contested=[x["id"] for x in (led or {}).get("claims") or () if x.get("status") == "CONTESTED" and x.get("materiality") == "DECISIVE"],
            must=[*self._must_still(project_id, task_id, c, plan, led), *(f"open gap {i['id']} ({i.get('gap_type')})" for i in plan.get("ephemeral_rubric") or ()
                                                                         if i.get("gap_type") != "NONE")], audited=self.audit_pass(project_id, task_id),
            stopped_by=by, asked_by=str((deep.get("expert") or {}).get("by") or ""))}

    def record_stopping(self, project_id: str) -> list[str]:
        """The stopping outcome and its reason on record, for every research of the project that has ended (asked at every step)."""
        done = []
        for p in self._list(CONTROL, project_id) if self.automated else ():
            tid = str(p.data.get("task_id"))
            now = self.stopping(project_id, tid) if p.data.get("plan_id") else None
            c = self.control(project_id, tid)
            if now is None or (c.get("deep") or {}).get("stopped") == now:
                continue
            c["deep"] = {**L2.empty(), **(c.get("deep") or {}), "stopped": now}
            self._put_control(project_id, tid, c, f"stopped:{tid}:{p.version}")
            done.append(f"research {tid} ended {now['outcome']}")
        return done

    def resolution_subject(self, project_id: str, task_id: str):
        """The record an approval about this research binds: its plan (level 2 or 3), its ResearchEvidence (level 1),
        when it produced neither, the controller's own research record of the task, and when it submitted nothing at
        all, the controller's record of its selected depth."""
        c = self.control(project_id, task_id)
        return self._get(RESEARCH_PLAN, c["plan_id"]) or self._get(EVIDENCE, evidence_id(task_id)) \
            or self._get(CONTROL, control_id(task_id)) or self._get(DEPTH, S.derived_id("art", f"{DEPTH}:{task_id}"))

    def resolution(self, project_id: str, task_id: str) -> tuple[bool, str]:
        """FR-RS-11 / P05: the research resolves on SUFFICIENT with a PASSing audit, or with the approval its outcome
        needs bound to the CURRENT digest of its subject record, once the research has ended (`open_work`); SOURCE_UNAVAILABLE never. Level 1 has no plan and
        no synthesis report: its audit is the independent check of every claim (SUFFICIENT needs it) and its linked
        ResearchEvidence, which must be about the current ledger."""
        t = self._task(task_id)
        if t is None or t.data.get("project_id") != project_id or t.data.get("kind") != "RESEARCH":
            return False, f"no research task {task_id} in this project"
        rec = self.resolution_subject(project_id, task_id)
        if rec is None:
            return False, f"research task {task_id} has no research plan and no evidence"
        if why := self.open_work(project_id, task_id):
            return False, why
        out = self.outcome(project_id, task_id)
        kinds = []
        if self.approvals is not None:
            dg = plan_record_digest(rec.data)
            kinds = [k for k in ("REVIEW", "RISK_ACCEPTANCE") if self.approvals.granted(project_id, (k,), rec.entity_id, dg)]
        audited = self.audit_pass(project_id, task_id) if self.plan(task_id) is not None \
            else self.level1_linked(project_id, task_id)
        return S.resolution(out, audit_pass=audited, approval_kinds_bound=kinds)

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
    def record_level1_evidence(self, *, project_id: str, task_id: str):
        """The ResearchEvidence of a level 1 task (one record per task, a new version when its content changes): the
        broker's snapshots of the task's runs as sources, the task's claim ledger by digest and the derived outcome.
        Written by the controller after every ledger and every applied claim check, never by the agent. None for a task
        with a plan, without a ledger, or without a single fetched source (K5 needs one: such a task has no evidence and
        cannot resolve as SUFFICIENT)."""
        c = self.control(project_id, task_id)
        lrec = self._get(CLAIM_LEDGER, c["ledger_id"])
        t = self._task(task_id)
        if c["plan_id"] is not None or lrec is None or t is None:
            return None
        log = [f for f in fetch_log(self.engine, project_id, task_id) if f["run_id"] in c["run_ids"]]
        if not log:
            return None
        out = S.derive_level1_outcome(thaw(lrec.data["ledger"]), self._nodes(task_id).get(LEVEL1_NODE))
        by_url = {(s.get("identity") or {}).get("url"): s for s in lrec.data["ledger"].get("sources") or ()}
        sources, seen = [], set()
        for i, f in enumerate(log, 1):
            if (f["url"], f["digest"]) in seen:
                continue
            seen.add((f["url"], f["digest"]))
            q = (by_url.get(f["url"]) or {}).get("quality", "UNVERIFIED")
            sources.append({"source_id": (by_url.get(f["url"]) or {}).get("source_id", f"SRC-F{i}"), "url": f["url"],
                            "retrieved_at": f["at"], "content_digest": f["digest"],
                            "source_type": SOURCE_TYPE.get(q, "OTHER"), "credibility": CREDIBILITY.get(q, "TERTIARY")})
        eid = evidence_id(task_id)
        prior = self._get(EVIDENCE, eid)
        body = {"project_id": project_id, "data_class": "SPEC",
                "created_at": prior.data["created_at"] if prior is not None else _iso(self.clock()),
                "created_by": dict(CONTROLLER), "level": 1, "question": str(t.data.get("objective") or ""),
                "sources": sources, "outcome": "INCONCLUSIVE" if out == "IN_PROGRESS" else out,
                "stopping_reason": str(c.get("stopping_reason") or "none stated"),
                "claim_ledger": {"artifact_id": c["ledger_id"], "digest": ledger_digest(lrec.data)},
                "task_id": task_id}
        if prior is not None and {k: v for k, v in thaw(prior.data).items() if k in body} == body:
            return prior
        errs = sorted(e.message for e in k5().validator("entities/research-evidence.schema.json").iter_errors(
            {**{k: v for k, v in body.items() if k != "task_id"}, "id": eid, "version": (prior.version if prior else 0) + 1}))
        if errs:
            raise ValidationError(f"research-evidence violates K5: {errs[:3]}")
        return self._put(EVIDENCE, eid, body, project_id, CONTROLLER,
                         f"evidence:{record_digest(body)}:{prior.version if prior else 0}")

    def level1_linked(self, project_id: str, task_id: str) -> bool:
        """AT-FR-RS-02: the level 1 task has linked ResearchEvidence with sources, about its CURRENT claim ledger."""
        r = self._get(EVIDENCE, evidence_id(task_id))
        lrec = self._get(CLAIM_LEDGER, self.control(project_id, task_id)["ledger_id"])
        return (r is not None and lrec is not None and r.data.get("project_id") == project_id
                and r.data.get("task_id") == task_id and bool(r.data.get("sources"))
                and (r.data.get("claim_ledger") or {}).get("digest") == ledger_digest(lrec.data))


SOURCE_TYPE = {"PRIMARY_OFFICIAL": "OFFICIAL_DOCS", "PRIMARY_SOURCE_CODE": "SOURCE_CODE", "PRIMARY_PEER_REVIEWED": "PAPER",
               "PRIMARY_PREPRINT": "PAPER"}
CREDIBILITY = {"PRIMARY_OFFICIAL": "PRIMARY", "PRIMARY_SOURCE_CODE": "PRIMARY", "PRIMARY_PEER_REVIEWED": "PRIMARY",
               "PRIMARY_PREPRINT": "PRIMARY", "SECONDARY": "SECONDARY"}


REPORT_BODY_MAX = 20_000                  # characters: the claim check is shown the whole body
SPIKE_SHOWN = ("subtask_id", "hypothesis", "setup", "commands", "metrics", "conclusion")       # of a spike report, to who judges its claims
SPIKE_SHOWN_MAX = 20_000                  # characters of these together: the claim check is shown all of them


def control_id(task_id: str) -> str:
    return S.derived_id("art", f"research_control:{task_id}")


def evidence_id(task_id: str) -> str:
    return S.derived_id("art", f"research_evidence:{task_id}")


def ledger_digest(record_data: Mapping) -> str:
    return record_digest(thaw(record_data).get("ledger"))
