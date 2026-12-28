"""Level 2 research on the complete control plane of phase 5 (S5.2.1, S5.2.2, S5.3.2, S5.1.3, S5.3.6): leases, B2 proposals, broker, claim-check jobs with a
person's decision, rounds that the scheduler opens, P05 and the ADR. Scripted agents; the network is a dictionary of pages."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import PolicyDenied, PreconditionFailed, bytes_digest
from asmh.research import api as R
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_research_world import PG_DOC, settings
from tests.dev.research_world import PG_OTHER, PG_OTHER_TEXT, PG_TEXT, World
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_phase2_research import plane, records  # noqa: F401

ANSWER = b"Serializable isolation prevents lost updates (CLM-1). Use Postgres."
STATEMENTS = World.GOOD_STATEMENTS


class Research:
    """One level 2 research of a new product: what its scripted agent writes, run by run."""

    def __init__(self, f):
        task = f.new_product()
        self.f, self.w = f, f.bodies()
        self.w.phase, self.w.task = 5, task
        self.task = self.w.task
        f.research.output_of = lambda _run, _digest: ANSWER
        self.plan = {**self.w.plan([
            {"id": "ST-1", "question": "Does serializable isolation prevent lost updates?", "depth": 0, "type": "SEARCH", "addresses": ["U1"]},
            {"id": "ST-4", "question": "What contradicts it?", "depth": 1, "type": "VERIFY_CLAIM", "depends_on": ["ST-1"], "addresses": ["U1"], "evidence_ids": ["CLM-1"]},
            {"id": "ST-3", "question": "synthesis", "depth": 2, "type": "SYNTHESIS", "depends_on": ["ST-1"], "addresses": ["U1"]}]), "project_id": f.prj}

    # one run
    def run(self, tid):
        self.tid, (self.r, self.tok) = tid, self.f.start(tid)
        return self

    def say(self, kind, body, status="ACCEPTED"):
        ack = self.f.propose(self.tid, self.r, self.tok, kind, body)
        assert ack["status"] == status, ack
        return json.dumps(ack.get("errors"))

    def commit(self, executed=None, status="ACCEPTED", **now):
        p = self.w.set(self.plan, executed, **now)
        got = self.say("research_plan.update", {"plan": self.f.by_run(self.r, p)}, status)
        self.plan = p if status == "ACCEPTED" else self.plan
        return got

    def evidence(self, *claims, status="ACCEPTED"):
        return self.say("research_evidence.add", {**self.f.evidence_body(self.r, list(claims)), "level": 2}, status)

    def fetch(self, url=PG_DOC):
        return self.f.research.fetch(self.r, self.tok, url)

    def end(self):
        assert self.f.finish(self.tid, self.r, self.tok) == "SUCCEEDED", self.f.result
        self.f.step()

    def check(self, statements=None):
        body = self.f.verdict_body(self.task)
        rep = self.f.cp.research.claim_check_input(self.f.prj, self.task)["report"]
        if rep:
            body.update(report_digest=rep["report_version_digest"], report_statements=statements or STATEMENTS)
        job = self.f.check_job()
        run, tok = self.f.start(job)
        ack = self.f.propose(job, run, tok, "claim_verdict.submit", body)
        assert ack["status"] == "ACCEPTED", ack
        assert self.f.finish(job, run, tok) == "SUCCEEDED", self.f.result
        self.f.cp.verification_decision(job, "PASS", "read the pages", {"id": "quinn", "kind": "human"})
        self.f.step()

    def rounds(self):
        return sorted((t for t in self.f.p.tasks("RESEARCH") if t.data.get(R.ROUND_OF) == self.task), key=lambda t: t.data["research_round"])

    def asked(self):
        """The approvals that somebody was asked for about this research."""
        plan = self.f.cp.research.control(self.f.prj, self.task)["plan_id"]
        return [(a.data["kind"], a.state) for a in self.f.p.listing("approval") if (a.data.get("subject") or {}).get("id") == plan]

    # the three runs of the honest case
    def first(self):
        self.f.step()
        self.run(self.task)
        self.commit()
        self.commit(["ST-1"], **{"ST-1": "RUNNING"})
        self.fetch()
        self.evidence(self.w.pg_claim())
        self.commit(**{"ST-1": "SUCCEEDED"})
        self.end()

    def against(self):
        self.run(self.rounds()[-1].entity_id)
        self.commit(["ST-4"], **{"ST-4": "RUNNING"})
        self.fetch(PG_OTHER)
        self.commit(**{"ST-4": "SUCCEEDED"})
        self.end()

    def synthesis(self):
        self.run(self.rounds()[-1].entity_id)
        c = self.f.cp.research.control(self.f.prj, self.task)
        dg = "sha256:" + "0" * 64
        self.say("research_report.submit", {"report": self.f.by_run(self.r, {
            "artifact_type": "ResearchReport", "schema_version": "1.0.0-draft.3", "project_id": self.f.prj, "version": 1, "created_at": "2026-12-14T12:00:00.000Z",
            "plan": {"artifact_id": c["plan_id"], "digest": dg}, "claim_ledger": {"artifact_id": c["ledger_id"], "digest": dg},
            "question": "Which storage engine?", "recommendation": "Use Postgres", "body_digest": bytes_digest(ANSWER),
            "cited_claims": ["CLM-1"]})})
        self.commit(["ST-3"], **{"ST-3": "SUCCEEDED"})
        self.end()


@pytest.fixture
def research(plane):  # noqa: F811
    return lambda **kw: Research(plane(settings({PG_DOC: PG_TEXT, PG_OTHER: PG_OTHER_TEXT}, **kw), phase=5))


def p05(f, key):
    IF.fire_project(f.p.eng, f.prj, "P05", actor=IF.SVC, key=key)


def test_at_fr_rs_05_a_level_2_research_runs_in_rounds_until_it_is_sufficient_and_p05_needs_no_expert(research):
    """AT-FR-RS-05, FR-RS-09, FR-SM-14: search, the search against the claim, the report; each run after the check of what the last one found."""
    x = research()
    f = x.f
    x.first()
    assert f.data(x.task)["route"] is None and x.rounds() == []                     # the check of the claims comes first
    with pytest.raises(PreconditionFailed):
        p05(f, "r5-a")
    x.check()
    (one,) = x.rounds()
    assert (one.data["research_purpose"], list(one.data["research_subtasks"])) == ("SEARCH", ["ST-4"]) and one.state == "LEASED"
    f.step()
    assert len(x.rounds()) == 1
    x.against()
    assert [r.data["research_purpose"] for r in x.rounds()] == ["SEARCH", "SYNTHESIS"]
    x.synthesis()
    with pytest.raises(PreconditionFailed):                                          # the audit of the report is open
        p05(f, "r5-b")
    x.check()
    assert f.cp.research.outcome(f.prj, x.task) == "SUFFICIENT" and len(x.rounds()) == 2
    assert x.asked() == []
    p05(f, "r5-c")
    assert f.p.state("project", f.prj) == "DESIGN"


def test_at_fr_rs_09_no_page_is_read_before_its_subtask_is_committed_as_running(research):
    """AT-FR-RS-09: through the broker's own entry; a later part of a page that was read is no new page."""
    x = research()
    x.f.step()
    x.run(x.task)
    with pytest.raises(PolicyDenied, match="commit the research plan first"):
        x.fetch()
    x.commit()
    with pytest.raises(PolicyDenied, match="is RUNNING"):
        x.fetch()
    x.commit(["ST-1"], **{"ST-1": "RUNNING"})
    assert "Serializable isolation prevents lost updates" in x.fetch()
    x.evidence(x.w.pg_claim())
    x.commit(**{"ST-1": "SUCCEEDED"})
    x.f.research.fetch(x.r, x.tok, PG_DOC, 10)
    with pytest.raises(PolicyDenied, match="is RUNNING"):
        x.fetch(PG_OTHER)


def test_at_fr_rs_05_each_run_is_shown_the_rules_and_where_the_research_stands(research):
    """AT-FR-RS-05: the same findings port that every other task's context comes from."""
    x = research()
    f = x.f
    shown = lambda tid: dict(f.research.findings({**f.data(tid), "id": tid}))  # noqa: E731
    f.step()
    assert "The first `research_plan.update` has `scope`" in shown(x.task)["research-rules"]
    x.first()
    x.check()
    got = shown(x.rounds()[0].entity_id)
    assert "Do the subtasks that are ready now: ST-4" in got["research-rules"] and "research-findings/" + x.task not in got
    assert "Cycles left: " in got["research-rules"]


def test_at_fr_rs_05_a_research_that_finds_nothing_more_ends_and_the_owner_is_asked_once(research):
    """AT-FR-RS-05, FR-RS-11: a round that changes nothing is the last one; only then is the risk put to the owner."""
    x = research()
    f = x.f
    x.first()
    x.check()
    x.run(x.rounds()[0].entity_id)
    x.commit(["ST-4"], **{"ST-4": "RUNNING"})                        # it starts the search and reads nothing
    x.end()
    assert [r.data["research_purpose"] for r in x.rounds()] == ["SEARCH", "REPLAN"] and x.asked() == []
    x.run(x.rounds()[1].entity_id)
    x.commit()                                                       # the same plan again: nothing moves
    x.end()
    for _ in range(3):
        f.step()
    assert len(x.rounds()) == 2 and f.cp.research.outcome(f.prj, x.task) == "INCONCLUSIVE"
    assert x.asked() == [("RISK_ACCEPTANCE", "REQUESTED")]
    with pytest.raises(PreconditionFailed):
        p05(f, "r5-a")
    (a,) = [a for a in f.p.listing("approval") if a.data.get("kind") == "RISK_ACCEPTANCE" and a.state == "REQUESTED"]
    f.p.grant(a.entity_id, IF.OWNER)
    p05(f, "r5-b")


def test_at_fr_sm_14_a_person_sends_the_research_to_an_expert_and_no_round_follows(research):
    """AT-FR-SM-14: the REVIEW is asked then, and resolves it."""
    x = research()
    f = x.f
    x.first()
    f.cp.research.choose_expert_route(project_id=f.prj, task_id=x.task, principal=IF.OWNER, why="it is our core", idempotency_key="expert")
    x.check()
    f.step()
    assert x.rounds() == [] and x.asked() == [("REVIEW", "REQUESTED")]
    with pytest.raises(PreconditionFailed):
        p05(f, "r5-a")
    (a,) = [a for a in f.p.listing("approval") if a.data.get("kind") == "REVIEW" and a.state == "REQUESTED"]
    f.p.grant(a.entity_id, IF.REVIEWER)
    p05(f, "r5-b")
    assert f.p.state("project", f.prj) == "DESIGN"


def test_at_fr_sm_14_level_1_research_resolves_at_p05_in_phase_5_too(plane):  # noqa: F811
    """AT-FR-SM-14: a project without any research plan (design_stage.research_resolved refused it: "no research plan")."""
    from asmh.core.api import Command, GuardContext, ReadView
    f = plane(phase=5)
    res, _ = f.brownfield()
    f.step()
    f.research_run(res)
    f.step()
    f.check_run(res)
    f.step()
    with f.p.store.read() as u:
        view = ReadView(u)
        pj = view.projection("project", f.prj)
        cmd = Command("project", f.prj, "P05", pj.version, IF.SVC, "k", f.prj)
        assert f.p.eng.guards["research_resolved"](GuardContext(view, cmd, "project", pj, f.p.eng.k2.transition("P05"), None)) == (True, "")


# ------------------------------------------------------------------------------------------------ the decision (S5.1.3)
def sufficient(x):
    x.first()
    x.check()
    x.against()
    x.synthesis()
    x.check()
    p05(x.f, "p05")
    x.f.step()
    x.run(x.f.p.task_of("DESIGN").entity_id)
    c, get = x.f.cp.research.control(x.f.prj, x.task), x.f.cp.research._get
    refs = [{"id": i, "version": get(k, i).version} for k, i in (("research_plan", c["plan_id"]), ("claim_ledger", c["ledger_id"]))]
    return {"title": "Storage", "context": "one server", "choice": "postgres", "unresolved_limitations": [], "evidence_refs": refs, "options": [
        {"name": "postgres", "pros": ["no lost updates (CLM-1)"], "cons": [], "evidence_claims": ["CLM-1"]},
        {"name": "sqlite", "pros": [], "cons": ["one writer at a time, where CLM-1 needs many"], "evidence_claims": ["CLM-1"]}]}


def test_at_fr_rs_03_the_adr_of_a_level_2_decision_is_checked_in_the_run_and_accepted(research):
    """AT-FR-RS-03: the author is told what is missing; the honest ADR is accepted."""
    x = research()
    a = sufficient(x)
    no = x.say("adr.draft", {**a, "options": [a["options"][0], {"name": "sqlite", "pros": ["simple"], "cons": []}]}, "REJECTED")
    assert "option 'sqlite' cites no claim" in no
    assert "must name the research plan" in x.say("adr.draft", {**a, "evidence_refs": a["evidence_refs"][1:]}, "REJECTED")
    x.say("adr.draft", a)
    x.f.step()
    assert len(records(x.f, "adr_acceptance")) == 1 and records(x.f, "adr_refusal") == []


def test_at_fr_rs_03_an_adr_that_waits_for_an_expert_is_neither_accepted_nor_refused(research):
    """AT-FR-RS-03: what others still owe (level 3) is no fault of the ADR."""
    x = research()
    a, ds = sufficient(x), x.f.cp.design_stage
    x.say("adr.draft", a)
    asked, ds.research = ds.research, lambda _v, _p, _a, part: [] if part == "DRAFT" else ["needs a GRANTED REVIEW"]
    x.f.step()
    assert records(x.f, "adr_acceptance") == records(x.f, "adr_refusal") == []
    ds.research = lambda _v, _p, _a, part: ["out of tolerance"] if part == "ALL" else []
    ds.step(x.f.prj)
    assert [r.data["why"] for r in records(x.f, "adr_refusal")] == [("out of tolerance",)] and callable(asked)
