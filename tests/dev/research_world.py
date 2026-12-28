"""Test world for the C09 research controller (phase 2 w3): a real store and transition engine, the research broker
over a dictionary transport (the network port), a dictionary approval store (the approval port A composes with
asmh.sched.design_stage.granted_on) and a scripted judge. None of these doubles is used by production code."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone

from asmh.core.api import InMemoryStateStore, bytes_digest, new_id
from asmh.core.transitions import TransitionEngine
from asmh.research import api as R
from asmh.verify.api import ClaimCheckJobService
from tests.dev.k5_fixtures import K5_RUN_STARTED, k5_project, k5_run, k5_task

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
PG_ORG = "PostgreSQL Global Development Group"
PG_DOC = "https://www.postgresql.org/docs/16/transaction-iso.html"
PG_TEXT = ("Transaction Isolation\nThe Serializable isolation level provides the strictest transaction isolation.\n"
           "Serializable isolation prevents lost updates and write skew.\nMeasured p95 commit latency was 31 ms on the reference setup.\n")
PG_OTHER = "https://www.postgresql.org/docs/16/mvcc-caveats.html"
PG_OTHER_TEXT = "Caveats\nSome commands are not MVCC-safe, for example TRUNCATE.\n"
SCOPE = {"source_classes": ["ENGINEERING_DOCS"], "time_window": "2020 to 2026", "exclusions": []}
CATALOG = {PG_ORG: {"quality": "PRIMARY_OFFICIAL", "current_version": "16", "domains": ["postgresql.org"], "version_pattern": "/docs/{v}/"}}
AGENT = {"id": "research:run-research-1", "kind": "agent_role"}
QA = {"id": "quinn", "kind": "human"}


class DictTransport:
    def __init__(self, pages):
        self.pages, self.calls = dict(pages), []

    def __call__(self, url):
        self.calls.append(url)
        if url not in self.pages:
            raise ConnectionError("unreachable")
        v = self.pages[url]
        return v if isinstance(v, tuple) else (200, "text/html; charset=utf-8", v.encode("utf-8"))


class Approvals:
    def __init__(self):
        self.rows = {}

    def grant(self, kind, subject, digest):
        aid = new_id("apr")
        self.rows[(kind, subject, digest)] = aid
        return aid

    def granted(self, project_id, kinds, subject_id, digest):
        return next((v for (k, s, d), v in self.rows.items() if k in kinds and s == subject_id and d == digest), None)


class ScriptedJudge:
    config = {"provider": "scripted", "model": "judge", "model_version": "1", "prompt_digest": "sha256:" + "0" * 64}

    def __init__(self, entail=None, relevance=None):
        self.entail = entail or {}
        self.rel = relevance or {}

    def entailment(self, statement, passage):
        """entail: {(statement, quote fragment): verdict}; default SUPPORTS."""
        return next((v for (st, frag), v in self.entail.items() if st == statement and frag in passage), "SUPPORTS")

    def applicability(self, statement, context, passage):
        return "MATCH"

    def relevance(self, statement, question, unknowns):
        return self.rel.get((statement, question), ("ANSWERS", None))


@dataclass
class World:
    pages: dict = field(default_factory=lambda: {PG_DOC: PG_TEXT, PG_OTHER: PG_OTHER_TEXT})
    judge_route: str = "HUMAN_REVIEW"
    phase: int = 2                       # the deployed phase of these stories: level 1 is the automated route; a plan
    #                                      (K5: level 2 or 3) is automated only from phase 5 (tests say phase=5)
    selected: int | None = 1             # the depth the controller selected (C09.1); None = not selected

    def __post_init__(self):
        self.store = InMemoryStateStore()
        self.engine = TransitionEngine(self.store, guards={}, effects={})
        self.prj = new_id("prj")
        self.task = new_id("tsk")
        self.run = new_id("run")
        self.transport = DictTransport(self.pages)
        self.catalog = R.SourceCatalog.from_mapping(CATALOG)
        self.broker = R.ResearchBroker(self.engine, self.transport, self.catalog, clock=lambda: NOW)
        self.approvals = Approvals()
        self.ctl = R.ResearchController(self.engine, catalog=self.catalog, approvals=self.approvals,
                                        judge_route=lambda fam, judge: self.judge_route,
                                        human_roles=lambda pid: ("qa",) if pid == "quinn" else (), clock=lambda: NOW,
                                        phase=self.phase, selected_level=lambda view, prj, task: self.selected)
        self.n = 0
        self.jobs = ClaimCheckJobService(self.engine, clock=lambda: "2026-12-14T12:00:00.000Z")
        self.put("project", self.prj, "RESEARCH", k5_project())
        self.put("task", self.task, "RUNNING", k5_task(kind="RESEARCH", role="research", current_run_id=self.run))
        self.put("execution_run", self.run, "RUNNING", k5_run(self.task, **K5_RUN_STARTED))

    def put(self, machine, eid, state, data, actor=None):
        """Place an entity in a K2 state (the machine's own transitions are tested in the scheduler suites). The K5
        check of the engine applies."""
        from asmh.core.transitions import Command
        actor = actor or {"id": "fixture", "kind": "service"}
        with self.engine.store.transaction() as u:
            cur = u.projections.get(machine, eid)
            v = cur.version if cur else 0
            old = dict(cur.data) if cur else {}
            self.engine._write_entity(u, Command(machine, eid, "", v, actor, "", self.prj), machine, eid, state,
                                      {**old, **data, "project_id": self.prj}, v, causation_id=None, note="fixture")

    def end(self, state="SUCCEEDED"):
        """The research run ended: only then does anything about its outcome count (FR-RS-11)."""
        self.put("task", self.task, state, {})
        return self

    def order_job(self):
        """The controller's CLAIM_CHECK job for the current ledger and report (a real order through asmh.verify)."""
        b = self.ctl.claim_check_input(self.prj, self.task)
        rep = b["report"] or {}
        return self.jobs.order(project_id=self.prj, research_task_id=self.task, ledger_id=b["ledger_id"],
                               ledger_digest=b["ledger_digest"], request_id=b["request"]["artifact_id"],
                               request_digest=b["request"]["digest"], report_id=rep.get("report_id"),
                               report_digest=rep.get("report_version_digest"),
                               budget={"cost_usd": 1, "tokens": 1000, "wall_seconds": 60})

    def job_run(self, job=None, lease_s=600, **run):
        job = job or self.order_job()
        rid = new_id("run")
        self.put("execution_run", rid, "RUNNING", {**k5_run(job, **K5_RUN_STARTED), **run})
        self.put("task", job, "RUNNING", {"current_run_id": rid, "lease_token": 1, "lease_id": f"{job}#1",
                                          "lease_expires": NOW.timestamp() + lease_s})
        return job, rid

    def key(self):
        self.n += 1
        return f"k{self.n}"

    # ------------------------------------------------------------------ records
    def plan(self, subtasks, unknowns=("U1",), **kw):
        p = {"artifact_type": "ResearchPlan", "schema_version": "1.0.0-draft.3", "project_id": self.prj, "version": 1,
             "created_at": "2026-12-14T12:00:00.000Z", "produced_by": {"principal": AGENT}, "question": "Which storage engine?",
             "level": 2, "unknowns": list(unknowns), "iteration": 0,
             "limits": {"budget": {"cost_usd": 1, "tokens": 1000, "wall_seconds": 60}, "inner_rounds": 1, "reflection_rounds": 2, "t_max": 5},
             "persistent_rubric": [{"id": f"R{i}", "name": "n", "guidance": "g", "kind": "PERSISTENT", "mandatory": True} for i in (1, 2, 3)],
             "ephemeral_rubric": [{"id": "E1", "name": "done", "guidance": "stop", "kind": "EPHEMERAL", "mandatory": True, "gap_type": "NONE"}],
             "subtasks": [dict({"executed": False, "status": "PENDING", "depends_on": []}, **s) for s in subtasks],
             "reflections": [{"iteration": 1, "action_ids": [s["id"] for s in subtasks], "verdict": "ACCEPT", "reason": "r",
                              "outcomes": [{"action_id": s["id"], "result": "ACCEPTED"} for s in subtasks]}],
             "executions": [], "replans": [], "outcome": "IN_PROGRESS"}
        if self.phase >= 5:                  # a plan of the automated level 2: its scope, 4 to 6 persistent items (C09.2, C09.7)
            p["scope"] = copy.deepcopy(SCOPE)
            p["persistent_rubric"].append({"id": "R4", "name": "n", "guidance": "g", "kind": "PERSISTENT", "mandatory": True})
        p.update(kw)
        return p

    def std_plan(self):
        search = [{"id": "ST-4", "question": "What contradicts it?", "depth": 1, "type": "VERIFY_CLAIM", "depends_on": ["ST-1"], "addresses": ["U1"],
                   "evidence_ids": ["CLM-1"]}] if self.phase >= 5 else []                  # FR-RS-16
        return self.plan([*search, {"id": "ST-1", "question": "Does serializable isolation prevent lost updates?", "depth": 0, "type": "SEARCH", "addresses": ["U1"]},
                          {"id": "ST-2", "question": "Is p95 below 50 ms?", "depth": 1, "type": "SPIKE", "depends_on": ["ST-1"], "addresses": ["U1"]},
                          {"id": "ST-3", "question": "synthesis", "depth": 2, "type": "SYNTHESIS", "depends_on": ["ST-2"], "addresses": ["U1"]}])

    def commit(self, plan, run=None):
        return self.ctl.commit_plan_update(project_id=self.prj, task_id=self.task, run_id=run or self.run, plan=copy.deepcopy(plan),
                                           actor=AGENT, idempotency_key=self.key())

    @staticmethod
    def set(plan, executed=None, **status):
        p = copy.deepcopy(plan)
        for s in p["subtasks"]:
            if s["id"] in status:
                s["status"] = status[s["id"]]
        if executed:
            p["executions"].append({"iteration": len(p["executions"]) + 1, "action_ids": list(executed)})
        return p

    def passage(self, src, quote, lines=None):
        p = {"source_id": src, "locator": {"source_id": src, "kind": "LINE_RANGE" if lines else "URL_FRAGMENT", "value": lines or "#iso"},
             "quote": quote, "quote_digest": bytes_digest(quote.encode()), "retrieved_at": "2026-12-14T12:00:00.000Z"}
        return p

    def ledger(self, claims, sources):
        return {"artifact_type": "ClaimLedger", "schema_version": "1.0.0-draft.3", "project_id": self.prj, "version": 1,
                "created_at": "2026-12-14T12:00:00.000Z", "produced_by": {"principal": AGENT},
                "claims": [dict({"supporting": [], "contradicting": [], "status": "PROPOSED", "applicability": {"match": "MATCH"},
                                 "experimental_strength": {"grade": "MODERATE"}, "materiality": "DECISIVE"}, **c) for c in claims],
                "sources": [dict({"version": "16", "origin_experiment": "pg-docs", "checked_at": "2026-12-14T12:00:00.000Z",
                                  "quality": "UNVERIFIED", "fresh": False}, **s) for s in sources]}

    def pg_source(self, sid="SRC-1", **kw):
        return dict({"source_id": sid, "identity": {"authors_or_org": PG_ORG, "url": PG_DOC}}, **kw)

    def pg_claim(self, cid="CLM-1", subtasks=("ST-1",), statement="Serializable isolation prevents lost updates", **kw):
        q = "Serializable isolation prevents lost updates and write skew."
        return dict({"id": cid, "statement": statement, "subtask_ids": list(subtasks), "supporting": [self.passage("SRC-1", q)]}, **kw)

    def add_evidence(self, ledger, run=None):
        return self.ctl.add_evidence(project_id=self.prj, task_id=self.task, run_id=run or self.run, ledger=ledger,
                                     actor=AGENT, idempotency_key=self.key())

    def fetch(self, url=PG_DOC, run=None):
        self.ctl.admit_fetch(project_id=self.prj, task_id=self.task, url=url)
        return self.broker.fetch(project_id=self.prj, task_id=self.task, run_id=run or self.run, url=url)

    def checker(self, judge=None, session="job"):
        return R.ClaimChecker("claim-checker", session, judge if judge is not None else ScriptedJudge(),
                              snapshot=lambda d: R.snapshot_text(self.engine, d))

    def check(self, judge=None, statements=None, qa=True, job_run=None, change=None):
        b = self.ctl.claim_check_input(self.prj, self.task)
        job, run = job_run or self.job_run()
        res = self.checker(judge, run).check(b)
        if b["report"] is not None:
            res["report_statements"] = self.GOOD_STATEMENTS if statements is None else statements
            res["report_digest"] = b["report"]["report_version_digest"]
        if change is not None:
            change(res)
        cid = self.submit(res, job, run)
        if qa and self.judge_route != "JUDGE":
            self.ctl.decide_claim_check(project_id=self.prj, check_id=cid, decision="PASS", principal=QA, idempotency_key=self.key())
        return cid

    def submit(self, res, job, run):
        return self.ctl.submit_claim_check(project_id=self.prj, task_id=self.task, job_id=job, run_id=run, result=res,
                                           idempotency_key=self.key())

    def claims(self):
        led, _ = self.ctl.ledger(self.ctl.control(self.prj, self.task)["ledger_id"])
        return {c["id"]: c for c in led["claims"]}

    def spike(self, subtask="ST-2", value=31.0, profile="research_experiment", hypothesis="Postgres meets p95 < 50 ms", commands=("bench --pg",)):
        rep = {"artifact_type": "SpikeReport", "schema_version": "1.0.0-draft.3", "project_id": self.prj, "version": 1,
               "created_at": "2026-12-14T12:00:00.000Z", "produced_by": {"principal": AGENT}, "subtask_id": subtask,
               "hypothesis": hypothesis, "options": ["postgres", "sqlite"], "setup": "docker", "environment_digest": "sha256:" + "1" * 64,
               "commands": list(commands), "seeds": [1], "metrics": [{"name": "p95_ms", "option": "postgres", "value": value, "unit": "ms", "runs": 5}, *self._sqlite(200.0, unit="ms", runs=5)],
               "conclusion": "meets", "limitations": [], "status": "CLAIMED"}
        return self.ctl.submit_spike(project_id=self.prj, task_id=self.task, report=rep, profile=profile, actor=AGENT, idempotency_key=self.key())

    def _sqlite(self, value, **more):
        """From phase 5 every option is measured (C09.15)."""
        return [{"name": "p95_ms", "option": "sqlite", "value": value, **more}] if self.phase >= 5 else []

    def replay(self, spike_id, value=32.5, rel_tol=0.1):
        return self.ctl.replay_spike(project_id=self.prj, spike_id=spike_id, idempotency_key=self.key(),
                                     replay={"by": R.CONTROLLER, "rel_tol": rel_tol, "metrics": [{"name": "p95_ms", "option": "postgres", "value": value}, *self._sqlite(200.0)]})

    def report(self, recommendation="Use Postgres", cited=("CLM-1",)):
        rep = {"artifact_type": "ResearchReport", "schema_version": "1.0.0-draft.3", "project_id": self.prj, "version": 1,
               "created_at": "2026-12-14T12:00:00.000Z", "produced_by": {"principal": AGENT},
               "plan": {"artifact_id": self.ctl.control(self.prj, self.task)["plan_id"], "digest": "sha256:" + "0" * 64},
               "claim_ledger": {"artifact_id": self.ctl.control(self.prj, self.task)["ledger_id"], "digest": "sha256:" + "0" * 64},
               "question": "Which storage engine?", "recommendation": recommendation, "body_digest": "sha256:" + "2" * 64,
               "cited_claims": list(cited)}
        return self.ctl.submit_report(project_id=self.prj, task_id=self.task, report=rep, actor=AGENT, idempotency_key=self.key())

    def start(self, p, *ids):
        """C09.4: a subtask is committed as RUNNING before its tools are used."""
        p = self.set(p, list(ids), **dict.fromkeys(ids, "RUNNING"))
        self.commit(p)
        return p

    def prune(self, p, *ids, trigger="TASK_FAILED_OR_OFF_TOPIC"):
        p = self.set(p, None, **dict.fromkeys(ids, "PRUNED"))
        p["replans"].append({"iteration": 1, "trigger": trigger, "ops": [{"op": "PRUNE", "subtask": i} for i in ids], "rationale": "the search failed"})
        return p

    def search_against(self, p, url=PG_OTHER):
        """The search for what contradicts CLM-1 (FR-RS-16)."""
        p = self.start(p, "ST-4")
        self.fetch(url)
        p = self.set(p, None, **{"ST-4": "SUCCEEDED"})
        self.commit(p)
        return p

    GOOD_STATEMENTS = [{"text": "Serializable isolation prevents lost updates", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "FACT"},
                       {"text": "Use Postgres", "material": True, "verdict": "SUPPORTED", "matched_claim": "CLM-1", "kind": "RECOMMENDATION"}]

    def happy_path(self):
        """Drive one research task to SUFFICIENT (the reference scenario.research path on the real store)."""
        p = self.std_plan()
        self.commit(p)
        if self.phase >= 5:
            p = self.start(p, "ST-1")
        p = self.set(p, ["ST-1"] if self.phase < 5 else None, **{"ST-1": "SUCCEEDED"})
        self.fetch()
        self.add_evidence(self.ledger([self.pg_claim(subtasks=["ST-1", "ST-2"])], [self.pg_source()]))
        self.check()
        self.commit(p)
        if self.phase >= 5:
            p = self.search_against(p)
        p = self.set(p, ["ST-2"], **{"ST-2": "RUNNING"})
        self.commit(p)
        sp = self.spike()
        assert self.replay(sp.entity_id) == "REPLAYED_CONSISTENT"
        p = self.set(p, None, **{"ST-2": "SUCCEEDED"})
        self.commit(p)
        self.report()
        self.check(statements=self.GOOD_STATEMENTS)
        p = self.set(p, ["ST-3"], **{"ST-3": "SUCCEEDED"})
        self.commit(p)
        return p
