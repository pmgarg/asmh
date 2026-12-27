"""A phase 2 control plane with C09 research composed (asmh.sched.phase2_research), driven end to end: real store, K2
engine, scheduler, proposal pipeline behind the B2 run endpoints, dispatcher, verification controller and research broker.
Doubles: the network (a dictionary of pages, or B's ResearchEgress in a live run), what an agent writes, and the runtime's
start records of tests/dev/test_integration_flow.py. Shared by test_phase2_research.py and research_level1_run.py."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest import mock

from asmh.adapters.api import ProbeLedger, RuntimeCatalogue, RuntimeGuards
from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.policy.api import Directory
from asmh.research import api as R
from asmh.sched.api import PlannerAdmission
from asmh.sched.phase2_research import ResearchSettings, depth_id
from tests.dev import test_integration_flow as IF
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.research_world import CATALOG, PG_DOC, PG_TEXT, DictTransport, ScriptedJudge, World

QA = {"id": "quinn", "kind": "human"}
DIRECTORY = Directory({"olivia": {"kind": "human", "roles": ["owner"]}, "pat": {"kind": "human", "roles": ["product_owner"]},
                       "rita": {"kind": "human", "roles": ["reviewer"]}, "quinn": {"kind": "human", "roles": ["qa"]},
                       "builder-1": {"kind": "agent_role", "roles": ["owner"]}})
QUESTION = "Does the Serializable isolation level of PostgreSQL 16 prevent lost updates?"
LAB, LAB_DOC = "Isolation Lab", "https://lab.example.org/study/iso.html"
LAB_NO = "Under Serializable isolation we still observed lost updates in three workloads."
EXPERIMENT_BUDGET = {"tokens": 0, "cost_usd": 0.5, "wall_seconds": 600}


def settings(pages=None, transport=None, **kw):
    return ResearchSettings(catalog=R.SourceCatalog.from_mapping(CATALOG),
                            transport=transport or DictTransport({PG_DOC: PG_TEXT} if pages is None else pages),
                            claim_check_budget=dict(IF.BUDGET), **kw)


def contested_settings(pg=PG_TEXT, lab=LAB_NO, **kw):
    """Two catalogued publishers whose pages disagree."""
    return ResearchSettings(catalog=R.SourceCatalog.from_mapping({**CATALOG, LAB: {"quality": "PRIMARY_PEER_REVIEWED", "domains": ["lab.example.org"]}}),
                            transport=DictTransport({PG_DOC: pg, LAB_DOC: f"A field study.\n{lab}\nEND"}),
                            claim_check_budget=dict(IF.BUDGET), **kw)


class Plane:
    def __init__(self, research=None, phase=2, evidence=None, store=None, **cp_kw):
        clock = IF.Clock()
        clock.at = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=5)   # outbox rows carry wall time
        real = RuntimeGuards(RuntimeCatalogue([], ProbeLedger())).guards()     # the completion gate is C's real one here
        cp_kw.setdefault("runtime_guards", {n: real[n] for n in ("run_result_valid", "proposals_settled")})
        self.p = IF.Platform(store or InMemoryStateStore(), clock=clock, evidence=evidence, directory=DIRECTORY,
                             deployed_phase=phase, research_settings=research or settings(), brownfield_verified=lambda bb: True, **cp_kw)
        self.cp = self.p.cp
        self.vc = self.cp.verification(verifier=None, publisher=None)
        self.ids = self.cp.run_identity(IF.RUN_KEYS, "k1")
        self.b2 = self.cp.run_endpoints(policy=IF.AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=self.ids,
                                        pipeline=self.cp.proposal_pipeline(decide=IF.ProposalDecider()))
        self.research = self.cp.phase2_research

    @property
    def prj(self):
        return self.p.prj

    # ---------------------------------------------------------------- project setups
    def _specified(self, brownfield, research_needed=()):
        real = IF.discovery_report

        def report(pid):
            r = real(pid)
            r["report"]["feasibility"]["research_needed"] = list(research_needed)
            if not brownfield:
                r["report"].pop("brownfield_baseline", None)
            return r
        with mock.patch.object(IF, "discovery_report", report):
            elic = IF.to_requirements(self.p)
        rid, apr = IF.approved_requirement(self.p, elic)
        self.p.grant(apr, IF.OWNER)
        self.p.fire("requirement", rid, "Q02")
        return rid

    def new_product(self):
        """REQUIREMENTS -> RESEARCH (P03): a new product, so its RESEARCH task has depth 2."""
        self._specified(brownfield=False)
        IF.fire_project(self.p.eng, self.prj, "P03", actor=IF.SVC, key="p03")
        return self.p.task_of("RESEARCH").entity_id

    def brownfield(self, question=QUESTION):
        """A verified brownfield baseline: no project research; the planner's graph has one RESEARCH task and one build task
        that depends on it. Returns (research task, build task)."""
        def to_design(p):
            IF.fire_project(p.eng, p.prj, "P04", actor=IF.SVC, key="p04")
            assert p.state("project", p.prj) == "DESIGN"
        real = IF.discovery_report

        def report(pid):
            r = real(pid)
            r["report"]["feasibility"]["research_needed"] = []
            return r
        with mock.patch.object(IF, "to_design", to_design), mock.patch.object(IF, "discovery_report", report):
            rid, planner = IF.to_planning(self.p)
        res = {"client_ref": "res-1", "objective": question, "completion_check": "an answer with cited sources",
               "kind": "RESEARCH", "role": "research", "requirement_refs": [{"id": rid, "version": 1}],
               "acceptance_criteria_refs": [], "depends_on": [], "required_policies": [], "risk_class": "LOW",
               "budget": dict(IF.BUDGET)}
        sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
               "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}
        self.cp.capabilities.plan_cycle(self.prj, [{"objective": o, "class": "GROWTH", "capability": "CAP-1", "signals": sig}
                                                   for o in ("o1", question)], actor=IF.SVC, idempotency_key="plan-2")
        PlannerAdmission(self.p.eng, self.p.leases).submit(
            planner.entity_id, planner.data["lease_token"],
            {"objectives": ["o1", question], "add_tasks": [res, {**IF.build_item(rid), "depends_on": ["res-1"], "budget": dict(IF.BUDGET)}], "remove_task_ids": []},
            idempotency_key="g1")
        return self.p.task_of("RESEARCH").entity_id, self.p.task_of("IMPLEMENTATION").entity_id

    # ---------------------------------------------------------------- the platform's own turns
    def step(self):
        """One conductor turn: the design-stage controller (which runs the research plane's step), then the scheduler."""
        done = self.cp.design_stage.step(self.prj)
        self.cp.scheduler(self.prj).tick()
        return done

    def state(self, tid):
        return self.p.state("task", tid)

    def data(self, tid):
        return thaw(self.p.proj("task", tid).data)

    def start(self, tid):
        """LEASED -> RUNNING. Returns (run id, fencing token)."""
        assert self.state(tid) == "LEASED", self.state(tid)
        tok = IF.run_task(self.p, tid)
        return self.data(tid)["current_run_id"], tok

    def bearer(self, tid, run, tok):
        return self.ids.issue(run_id=run, task_id=tid, project_id=self.prj, fencing_token=tok,
                              audience="control_plane_run_api").token

    def propose(self, tid, run, tok, kind, body):
        r = IF._b2_call(self.p, self.b2, "proposals", run, self.bearer(tid, run, tok),
                        {"task_id": tid, "proposal_id": new_id("prp"), "kind": kind, "target": {"entity": "artifact"}, "body": body})
        return r.body

    def finish(self, tid, run, tok):
        """The run's result, then the verification controller's turn. Returns the task's state."""
        res = {"task_id": tid, "status": "COMPLETED", "commit": "0" * 40, "changed_files": [], "artifacts": [], "local_tests": [],
               "proposal_ids": [], "final_message": "done", "claims": [],
               "usage": {"tokens_in": 10, "tokens_out": 5, "cost_usd": 0.0, "wall_seconds": 1.0}}
        r = IF._b2_call(self.p, self.b2, "result", run, self.bearer(tid, run, tok), res)
        self.result = r.body
        self.cp.dispatcher.drain()
        self.vc.work(self.prj)
        return self.state(tid)

    # ---------------------------------------------------------------- what the agents write
    def bodies(self):
        w = object.__new__(World)
        w.prj = self.prj
        return w

    def by_run(self, run, art):
        return dict(art, produced_by={"principal": {"id": f"research:{run}", "kind": "agent_role"}})

    def evidence_body(self, run, claims=None, sources=None):
        w = self.bodies()
        led = w.ledger(claims or [w.pg_claim(subtasks=["Q"])], sources or [w.pg_source()])
        return {"question": QUESTION, "level": 1, "sources": [{"url": s["identity"].get("url")} for s in led["sources"]],
                "stopping_reason": "answered from primary documentation", "claim_ledger": self.by_run(run, led)}

    def research_run(self, tid, claims=None, sources=None, url=PG_DOC):
        """The level 1 research run: fetch through the broker, submit the claims, end."""
        run, tok = self.start(tid)
        text = self.research.fetch(run, tok, url)
        ack = self.propose(tid, run, tok, "research_evidence.add", self.evidence_body(run, claims, sources))
        assert ack["status"] == "ACCEPTED", ack
        assert self.finish(tid, run, tok) == "SUCCEEDED", self.result
        return run, text

    def contested_research(self, tid):
        """A checked level 1 answer with eligible evidence on both sides (`contested_settings`): CLM-1 is CONTESTED."""
        w = self.bodies()
        claim = w.pg_claim(subtasks=["Q"], contradicting=[w.passage("SRC-2", LAB_NO)])
        run, tok = self.start(tid)
        for url in (PG_DOC, LAB_DOC):
            self.research.fetch(run, tok, url)
        lab = {"source_id": "SRC-2", "version": "1", "origin_experiment": "o-lab", "identity": {"authors_or_org": LAB, "url": LAB_DOC}}
        ack = self.propose(tid, run, tok, "research_evidence.add", self.evidence_body(run, [claim], [w.pg_source(), lab]))
        assert ack["status"] == "ACCEPTED", ack
        assert self.finish(tid, run, tok) == "SUCCEEDED", self.result
        self.step()
        self.check_run(tid, ScriptedJudge(entail={(claim["statement"], LAB_NO): "CONTRADICTS"}))
        self.step()

    def check_job(self):
        return next(t.entity_id for t in self.p.tasks("VERIFICATION_JOB") if t.data.get("assurance_type") == "CLAIM_CHECK"
                    and t.state not in ("SUCCEEDED", "CANCELLED", "INVALIDATED"))

    def verdict_body(self, tid, judge=None):
        """What an independent checker answers for the claims it is given (its verdicts scripted by `judge`)."""
        b = self.cp.research.claim_check_input(self.prj, tid)
        chk = R.ClaimChecker("x", "x", judge or ScriptedJudge(), snapshot=lambda d: R.snapshot_text(self.p.eng, d)).check(b)
        out = {"ledger": {"artifact_id": b["ledger_id"], "digest": b["ledger_digest"]}, "verdicts": chk["verdicts"]}
        if chk["relevance"]:
            out["relevance"] = chk["relevance"]
        return out

    def check_run(self, tid, judge=None, decision="PASS"):
        """The CLAIM_CHECK job's own run submits its verdicts; a human QA decides. Returns (job, run)."""
        job = self.check_job()
        run, tok = self.start(job)
        ack = self.propose(job, run, tok, "claim_verdict.submit", self.verdict_body(tid, judge))
        assert ack["status"] == "ACCEPTED", ack
        assert self.finish(job, run, tok) == "SUCCEEDED", self.result
        if decision:
            self.cp.verification_decision(job, decision, "checked against the snapshot", dict(QA))
        return job, run

    def depth(self, tid):
        with self.p.store.read() as u:
            r = u.projections.get("record:research_depth", depth_id(tid))
        return None if r is None else thaw(r.data)

    def dumps(self, tid):
        return json.dumps(self.data(tid), sort_keys=True, default=str)
