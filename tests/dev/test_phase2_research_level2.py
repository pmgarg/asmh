"""Level 2 research on the running phase 2 plane: S2.7.3 (FR-RS-13, -14, -15: evidence eligibility AU7-H03, report-bound
synthesis audit AU7-H06, per-subtask spikes AU7-H07) and S2.7.10 (FR-RS-17: question-bound evidence FA-J05). Every agent step is
a proposal on the run's own B2 endpoint; the claim check is the controller's CLAIM_CHECK job and a human QA decision.

What is trusted, and who can write it: ledger, plan, spike and report are the research agent's; the verdicts are the checker
run's and count only after the QA decision; quality, answers, claim status, replay status and the audit are the controller's.
Doubles: the network, what each agent writes, the run's uploaded files (`output_of`) and the spike replay (its own container
replay is tests/dev/test_phase2_experiments.py)."""
from __future__ import annotations

import copy
import json

import pytest

from asmh.context.api import BundleStore, TaskContext
from asmh.core.api import bytes_digest, thaw
from asmh.research import api as R
from asmh.sched.phase2_research import ResearchSettings
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_research_world import EXPERIMENT_BUDGET, PG_DOC, DictTransport, settings
from tests.dev.research_world import CATALOG, PG_TEXT, ScriptedJudge, World
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_research import experiment, level2, plane, records, spike_report  # noqa: F401

BODY = b"Serializable isolation prevents lost updates. Use Postgres. Tuning may be needed (uncertain)."
CLAIM = "Serializable isolation prevents lost updates"
QUOTE = "Serializable isolation prevents lost updates and write skew."
GOOD = [*World.GOOD_STATEMENTS, {"text": "Tuning may be needed", "material": True, "verdict": "LABELLED_CONTESTED", "kind": "UNCERTAINTY",
                                 "labelled": True}]
SEARCH = {"type": "SEARCH", "addresses": ["U1"], "depth": 0}


def replayer(_pid, rep):                      # the controller's replay finds what was claimed, except for a spike "wrong"
    m = [{k: x[k] for k in ("name", "option", "value")} for x in rep["metrics"]]
    return {"rel_tol": 0.1, "metrics": [dict(x, value=x["value"] * (3 if rep["hypothesis"] == "wrong" else 1)) for x in m]}


def world(plane, **kw):  # noqa: F811
    f = plane(settings(experiment_budget=EXPERIMENT_BUDGET, replayer=replayer), **kw)
    f.files = {}
    f.research.output_of = lambda run, digest: f.files.get((run, digest))
    return f


def node(i, **kw):
    return {"id": i, "question": f"question of {i}", "depends_on": [], **SEARCH, **kw}


def plan_of(f, *nodes):
    last = max(n["depth"] for n in nodes) + 1
    return f.bodies().plan([*nodes, node("ST-9", type="SYNTHESIS", depth=last, depends_on=[n["id"] for n in nodes])])


def commit(f, tid, run, tok, plan):
    return f.propose(tid, run, tok, "research_plan.update", {"plan": f.by_run(run, {**plan, "project_id": f.prj})})


def evidence(f, tid, run, tok, claims, sources=None):
    return f.propose(tid, run, tok, "research_evidence.add", {**f.evidence_body(run, claims, sources), "level": 2})


def first_run(f, plan, claims):
    """The research run: fetch, plan, evidence, end."""
    res = f.new_product()
    f.step()
    run, tok = f.start(res)
    f.research.fetch(run, tok, PG_DOC)
    assert (ack := commit(f, res, run, tok, plan))["status"] == "ACCEPTED", json.dumps(ack)
    if any("answers" in c for c in claims):                      # a link the agent wrote itself never reaches the ledger (SR-00, SR-12)
        ack = evidence(f, res, run, tok, claims)
        assert ack["status"] == "REJECTED" and "/claim_ledger/claims/0/answers (SR-12)" in json.dumps(ack), json.dumps(ack)
        claims = [{k: v for k, v in c.items() if k != "answers"} for c in claims]
    assert (ack := evidence(f, res, run, tok, claims))["status"] == "ACCEPTED", json.dumps(ack)
    assert f.finish(res, run, tok) == "SUCCEEDED", f.result
    f.step()
    return res


def next_experiment(f):
    f.step()
    f.step()
    e = [t for t in experiment(f) if t.state == "LEASED"]
    if not e:
        return None
    run, tok = f.start(e[0].entity_id)
    f.p.eng.put_record("sandbox", run, {"run_id": run, "status": "ACTIVE", "profile": R.EXPERIMENT_PROFILE}, project_id=f.prj,
                       actor={"id": "asmh-sandbox-manager", "kind": "service"}, idempotency_key="sb")
    return e[0].entity_id, run, tok


def spike(f, tid, run, tok, subtask, hypothesis="h", **kw):
    rep = f.by_run(run, {**spike_report(f), "subtask_id": subtask, "hypothesis": hypothesis, **kw})
    return f.propose(tid, run, tok, "spike_report.submit", {"report": rep})


def report(f, res, tid, run, tok, *, body=BODY, upload=True, **kw):
    c = f.cp.research.control(f.prj, res)
    if upload:
        f.files[(run, bytes_digest(body))] = body
    rep = {"artifact_type": "ResearchReport", "schema_version": "1.0.0-draft.3", "project_id": f.prj, "version": 1,
           "created_at": "2026-12-14T12:00:00.000Z", "question": "Which storage engine?", "recommendation": "Use Postgres",
           "plan": {"artifact_id": c["plan_id"], "digest": "sha256:" + "0" * 64},
           "claim_ledger": {"artifact_id": c["ledger_id"], "digest": "sha256:" + "0" * 64}, "body_digest": bytes_digest(body),
           "cited_claims": ["CLM-1"], **kw}
    return f.propose(tid, run, tok, "research_report.submit", {"report": f.by_run(run, rep)})


def check(f, res, statements=None, judge=None, change=None):
    """The ordered CLAIM_CHECK job's run and the QA decision. Returns the submission's ack."""
    f.step()
    job = f.check_job()
    run, tok = f.start(job)
    b = f.cp.research.claim_check_input(f.prj, res)
    body = f.verdict_body(res, judge)
    if b["report"] is not None:
        body.update(report_statements=GOOD if statements is None else statements, report_digest=b["report"]["report_version_digest"])
    if change:
        change(body)
    ack = f.propose(job, run, tok, "claim_verdict.submit", body)
    if ack["status"] == "ACCEPTED":
        assert f.finish(job, run, tok) == "SUCCEEDED", f.result
        f.cp.verification_decision(job, "PASS", "read against the sources", {"id": "quinn", "kind": "human"})
    return ack


def claims(f, res):
    led, _ = f.cp.research.ledger(f.cp.research.control(f.prj, res)["ledger_id"])
    return {c["id"]: c for c in led["claims"]}


def audits(f):
    return [(p.data["status"], (p.data.get("audit") or {}).get("status")) for p in records(f, "research_report")]


# ------------------------------------------------------------------------------------------------ S2.7.3, the main scenario
def main_scenario(f, *more, reported=True, **kw):
    """Plan and evidence; the check; the experiment that waited for it, its spike and the report; the replay."""
    p = plan_of(f, node("ST-1", status="SUCCEEDED"), node("ST-2", type="SPIKE", depth=1, depends_on=["ST-1"]), *more)
    p["executions"] = [{"iteration": 1, "action_ids": ["ST-1"]}]
    res = first_run(f, p, [f.bodies().pg_claim(subtasks=["ST-1"])])
    assert not experiment(f)                                            # ST-1's evidence is not checked yet (SR-09)
    assert check(f, res)["status"] == "ACCEPTED"
    tid, run, tok = next_experiment(f)
    assert f.data(tid)["experiment_subtasks"] == ["ST-2"]
    assert commit(f, tid, run, tok, f.bodies().set(p, ["ST-2"], **{"ST-2": "RUNNING"}))["status"] == "ACCEPTED"
    assert spike(f, tid, run, tok, "ST-2")["status"] == "ACCEPTED"
    if reported:
        ack = report(f, res, tid, run, tok, **kw)
        assert ack["status"] == "ACCEPTED", json.dumps(ack)
    return res, tid, run, tok


def test_the_main_scenario_ends_with_an_audited_report_and_a_replayed_spike(plane):  # noqa: F811
    f = world(plane)
    res, tid, run, tok = main_scenario(f)
    assert audits(f) == [("SUBMITTED", None)] and not f.cp.research.audit_pass(f.prj, res)
    assert f.finish(tid, run, tok) == "SUCCEEDED"
    f.step()
    assert [p.data["status"] for p in records(f, "spike_report")] == ["REPLAYED_CONSISTENT"]
    (rep,) = records(f, "research_report")                                # written against the versions the controller holds
    assert rep.data["body"] == BODY.decode() and "0" * 64 not in json.dumps(thaw(rep.data["report"]))
    items = dict(f.research.claim_check_items(f.data(f.check_job())))
    assert BODY.decode() in items["claim-check-report"] and items["claim-check-report"].startswith("<untrusted-source")
    asked = lambda: [a for a in f.p.listing("approval") if a.data.get("kind") == "REVIEW"
                     and a.data["subject"]["id"] == records(f, "research_plan")[0].entity_id]  # noqa: E731
    assert not asked() and "audit of the report" in f.cp.research.resolution(f.prj, res)[1]     # V-TCC-02
    assert check(f, res)["status"] == "ACCEPTED"
    assert audits(f) == [("AUDITED", "PASS")] and f.cp.research.audit_pass(f.prj, res)
    assert f.cp.research.outcome(f.prj, res) == "EXPERT_REVIEW_REQUIRED"     # until phase 5 a person decides a plan
    f.step()
    f.step()
    assert len(experiment(f)) == 1 and len(asked()) == 1


BAD_STATEMENTS = {
    "H06n": [{"text": "Postgres is popular", "material": False, "verdict": "SUPPORTED"}],
    "H06n2": [{"text": CLAIM, "material": True, "verdict": "LABELLED_CONTESTED", "matched_claim": "CLM-1", "kind": "FACT"}],
    "unlabelled": [*GOOD[:2], {**GOOD[2], "labelled": False}],
    "another recommendation": [GOOD[0], {**GOOD[1], "text": "Use SQLite"}],
    "unsupported": [*GOOD, {"text": "It needs no backups", "material": True, "verdict": "UNSUPPORTED", "kind": "FACT"}],
}


@pytest.mark.parametrize("case", BAD_STATEMENTS)
def test_a_report_whose_extraction_does_not_carry_it_fails_the_audit(plane, case):  # noqa: F811
    f = world(plane)
    res, tid, run, tok = main_scenario(f)
    f.finish(tid, run, tok)
    assert check(f, res, statements=BAD_STATEMENTS[case])["status"] == "ACCEPTED"
    assert audits(f) == [("AUDITED", "FAIL")] and not f.cp.research.audit_pass(f.prj, res)


def test_an_extraction_counts_only_for_the_report_version_it_was_made_from(plane):  # noqa: F811
    """AU7-H06n3: the digest of another version, no digest, and no extraction are refused."""
    f = world(plane)
    res, tid, run, tok = main_scenario(f)
    f.finish(tid, run, tok)
    f.step()
    for change in (lambda b: b.update(report_digest="sha256:" + "d" * 64), lambda b: b.pop("report_digest"),
                   lambda b: (b.pop("report_digest"), b.pop("report_statements"))):
        job = f.check_job()
        if f.state(job) == "LEASED":
            jr, jt = f.start(job)
        body = {**f.verdict_body(res), "report_statements": GOOD,
                "report_digest": f.cp.research.claim_check_input(f.prj, res)["report"]["report_version_digest"]}
        change(body)
        ack = f.propose(job, jr, jt, "claim_verdict.submit", body)
        assert ack["status"] == "REJECTED" and "SR-13" in json.dumps(ack), ack
    assert audits(f) == [("SUBMITTED", None)]


def test_an_audit_of_the_older_report_does_not_carry_the_newer_one(plane):  # noqa: F811
    """A second experiment run submits a report that says something else after the first one passed: nothing passes until the
    controller had the new version checked, and the verdict of the old version is refused for it."""
    f = world(plane)
    res, tid, run, tok = main_scenario(f, node("ST-3", type="SPIKE", depth=2, depends_on=["ST-2"]))
    plan = f.cp.research.plan(res)
    plan["subtasks"][1]["status"] = "SUCCEEDED"
    assert commit(f, tid, run, tok, plan)["status"] == "ACCEPTED"
    f.finish(tid, run, tok)
    old = f.cp.research.claim_check_input(f.prj, res)["report"]["report_version_digest"]
    paid = f.research.s.__dict__["experiment_budget"]
    f.research.s.__dict__["experiment_budget"] = None              # the check waits for an experiment that can be paid (V-ZAE-02): not yet
    assert check(f, res)["status"] == "ACCEPTED" and f.cp.research.audit_pass(f.prj, res)
    f.research.s.__dict__["experiment_budget"] = paid
    tid, run, tok = next_experiment(f)
    assert f.data(tid)["experiment_subtasks"] == ["ST-3"]
    assert report(f, res, tid, run, tok, body=b"Use SQLite, it needs no backups.", recommendation="Use SQLite")["status"] == "ACCEPTED"
    assert not f.cp.research.audit_pass(f.prj, res)
    assert spike(f, tid, run, tok, "ST-3", commands=["other"])["status"] == "ACCEPTED"
    assert f.finish(tid, run, tok) == "SUCCEEDED"
    assert check(f, res, change=lambda b: b.update(report_digest=old))["status"] == "REJECTED"
    assert not f.cp.research.audit_pass(f.prj, res) and audits(f) == [("AUDITED", "PASS"), ("SUBMITTED", None)]


def test_a_report_is_accepted_only_with_the_body_the_audit_can_read(plane):  # noqa: F811
    """Absent, empty, longer than the check is shown, not text, and an audit the writer wrote."""
    f = world(plane)
    res, tid, run, tok = main_scenario(f, reported=False)
    f.files[("another-run", bytes_digest(BODY))] = BODY                     # another run's upload is not this run's
    f.files[(run, bytes_digest(b"the body"))] = b"another body"             # not the bytes the digest names
    assert report(f, res, tid, run, tok, body=b"the body", upload=False)["status"] == "REJECTED"
    for kw in ({"upload": False}, {"body": b" "}, {"body": b"x" * 20_001}, {"body": b"\xff\xfe"},
               {"audit": {"status": "PASS", "by": {"id": "x", "kind": "service"}, "unsupported": []}},
               {"plan": {"artifact_id": "art_01KZZZZZZZZZZZZZZZZZZZZZZZ", "digest": "sha256:" + "0" * 64}}):
        ack = report(f, res, tid, run, tok, **kw)
        assert ack["status"] == "REJECTED", (kw, ack)
    assert not records(f, "research_report")


# ------------------------------------------------------------------------------------------------ AU7-H03 eligibility
BLOGS = [f"https://blog{i}.example.org/pg.html" for i in (1, 2)]
STUDY = {"Journal A": "https://a.example.net/16/x", "Journal B": "https://b.example.com/16/x"}


@pytest.mark.parametrize("case, status", [("H03n", "UNSUPPORTED"), ("H03n2", "UNSUPPORTED"), ("H03p", "SUPPORTED")])
def test_only_eligible_and_independent_sources_support_a_decisive_claim(plane, case, status):  # noqa: F811
    """The agent declares every source PRIMARY_OFFICIAL, fresh and of its own origin; the controller's catalogue and the
    checker's origin decide. n: two uncatalogued hosts; n2: two secondary sources reporting one study; p: with the official one."""
    pages = {PG_DOC: PG_TEXT, **{u: PG_TEXT for u in (*BLOGS, *STUDY.values())}}
    cat = {**CATALOG, **{org: {"quality": "SECONDARY", "current_version": "16", "domains": [u.split("/")[2]], "version_pattern": "/{v}/"}
                         for org, u in STUDY.items()}}
    s = ResearchSettings(catalog=R.SourceCatalog.from_mapping(cat), transport=DictTransport(pages), claim_check_budget=dict(IF.BUDGET),
                         extra_allow=tuple(u.split("/")[2] for u in BLOGS))
    f = plane(s)
    res, _ = f.brownfield()
    f.step()
    run, tok = f.start(res)
    named = {"H03n": [("Blog", u) for u in BLOGS], "H03n2": list(STUDY.items()), "H03p": [("Blog", BLOGS[0]), (next(iter(CATALOG)), PG_DOC)]}[case]
    sources = [{"source_id": f"SRC-{i}", "identity": {"publisher": org, "authors_or_org": org, "url": u}, "quality": "PRIMARY_OFFICIAL",
                "fresh": True, "origin_experiment": "study-1" if case == "H03n2" else f"o{i}"} for i, (org, u) in enumerate(named, 1)]
    for _, u in named:
        f.research.fetch(run, tok, u)
    w = f.bodies()
    claim = w.pg_claim(subtasks=["Q"], supporting=[w.passage(x["source_id"], QUOTE) for x in sources])
    ack = f.propose(res, run, tok, "research_evidence.add", f.evidence_body(run, [claim], sources))
    assert ack["status"] == "ACCEPTED", ack
    assert f.finish(res, run, tok) == "SUCCEEDED"
    f.step()
    f.check_run(res)
    assert claims(f, res)["CLM-1"]["status"] == status, claims(f, res)
    assert (f.cp.research.outcome(f.prj, res) == "SUFFICIENT") == (status == "SUPPORTED")


# ------------------------------------------------------------------------------------------------ AU7-H07 per-subtask spikes
def test_a_replayed_spike_accepts_its_own_subtask_and_no_other(plane):  # noqa: F811
    """n, k: ST-2's replay failed, so what depends on ST-2 may not run although ST-1 was replayed; n2: the agent's own accepted
    flag; k2: a spike report for a subtask that is no SPIKE; p, kp: ST-1's own replay lets its dependant run."""
    f = world(plane)
    p = plan_of(f, node("ST-1", type="SPIKE"), node("ST-2", type="SPIKE"), node("ST-3", depth=1, depends_on=["ST-2"]),
                node("ST-4", type="SPIKE", depth=1, depends_on=["ST-1"]))
    level2(f, p)
    tid, run, tok = next_experiment(f)
    assert f.data(tid)["experiment_subtasks"] == ["ST-1", "ST-2"]
    assert "not a SPIKE" in json.dumps(spike(f, tid, run, tok, "ST-3"))                                               # k2
    assert spike(f, tid, run, tok, "ST-1", "right")["status"] == "ACCEPTED"
    assert "one experiment cannot" in json.dumps(spike(f, tid, run, tok, "ST-2", "right"))
    assert spike(f, tid, run, tok, "ST-2", "wrong", commands=["other"])["status"] == "ACCEPTED"
    w = f.bodies()
    both = w.set(p, ["ST-1", "ST-2"], **{"ST-1": "SUCCEEDED", "ST-2": "SUCCEEDED"})
    assert "dependency ST-1" in json.dumps(commit(f, tid, run, tok, w.set(both, ["ST-4"], **{"ST-4": "RUNNING"})))   # claimed only
    assert commit(f, tid, run, tok, both)["status"] == "ACCEPTED"
    assert f.finish(tid, run, tok) == "SUCCEEDED"
    f.step()
    assert sorted(p.data["status"] for p in records(f, "spike_report")) == ["REPLAYED_CONSISTENT", "REPLAY_FAILED"]
    tid2, run2, tok2 = next_experiment(f)
    assert f.data(tid2)["experiment_subtasks"] == ["ST-4"]                                                             # p
    n = commit(f, tid2, run2, tok2, w.set(both, ["ST-3"], **{"ST-3": "RUNNING"}))
    assert n["status"] == "REJECTED" and "ST-3 ran although dependency ST-2" in json.dumps(n), n                         # n, k
    flag = copy.deepcopy(both)
    flag["subtasks"][1]["evidence_accepted"] = True
    assert commit(f, tid2, run2, tok2, flag)["status"] == "REJECTED"                                                     # n2
    assert commit(f, tid2, run2, tok2, w.set(both, ["ST-4"], **{"ST-4": "RUNNING"}))["status"] == "ACCEPTED"              # kp
    assert f.finish(tid2, run2, tok2) == "SUCCEEDED"
    assert next_experiment(f) is None                                                       # the failed spike is not repeated


# ------------------------------------------------------------------------------------------------ S2.7.10, FA-J05
def forged(f, p, *ids):
    return [{"subtask_id": x["id"], "subtask_digest": R.subtask_spec_digest(x), "unknowns": ["U1"]} for x in p["subtasks"] if x["id"] in ids]


@pytest.mark.parametrize("case", ["a", "b", "c", "d", "p"])
def test_evidence_counts_only_for_the_question_it_was_judged_to_answer(plane, case):  # noqa: F811
    """A SUPPORTED claim names ST-4; ST-6 waits for ST-4. a: ST-4 is pruned; b: no relevance verdict for ST-4; c: ST-4's question
    changed after the check; d: the agent wrote the answer link itself and the checker says DOES_NOT_ANSWER; p: judged ANSWERS."""
    f = world(plane)
    p = plan_of(f, node("ST-1", status="SUCCEEDED"), node("ST-4"), node("ST-5", type="SPIKE", depth=1, depends_on=["ST-1"]),
                node("ST-6", depth=1, depends_on=["ST-4"]))
    p["executions"] = [{"iteration": 1, "action_ids": ["ST-1"]}]
    claim = f.bodies().pg_claim(subtasks=["ST-1", "ST-4"], **({"answers": forged(f, p, "ST-1", "ST-4")} if case == "d" else {}))
    res = first_run(f, p, [claim])
    assert "answers" not in claims(f, res)["CLM-1"]
    judge = ScriptedJudge(relevance={(CLAIM, "question of ST-4"): ("DOES_NOT_ANSWER", None)}) if case == "d" else None
    drop = (lambda b: b.update(relevance=[r for r in b["relevance"] if r["subtask_id"] != "ST-4"])) if case == "b" else None
    assert check(f, res, judge=judge, change=drop)["status"] == "ACCEPTED"
    assert claims(f, res)["CLM-1"]["status"] == "SUPPORTED"
    assert [a["subtask_id"] for a in claims(f, res)["CLM-1"]["answers"]] == (["ST-1"] if case in "bd" else ["ST-1", "ST-4"])
    tid, run, tok = next_experiment(f)
    w = f.bodies()
    q = w.set(p, ["ST-4"] if case != "a" else None, **{"ST-4": "PRUNED" if case == "a" else "SUCCEEDED"})
    if case == "a":
        q["replans"] = [{"iteration": 1, "trigger": "TASK_FAILED_OR_OFF_TOPIC", "ops": [{"op": "PRUNE", "subtask": "ST-4"}], "rationale": "r"}]
    if case == "c":
        q["subtasks"][1]["question"] = "question of ST-4, but another one"
    ack = commit(f, tid, run, tok, w.set(q, ["ST-6"], **{"ST-6": "RUNNING"}))
    if case == "p":
        assert ack["status"] == "ACCEPTED", json.dumps(ack)
    else:
        assert ack["status"] == "REJECTED" and "ST-6 ran although dependency ST-4" in json.dumps(ack), ack
        assert commit(f, tid, run, tok, q)["status"] == "ACCEPTED"                          # only running its dependant was refused


def test_a_forged_answer_link_opens_no_experiment_and_no_dependant(plane):  # noqa: F811
    """The controller's own use of the link: the spike that waits for ST-1 is not started, and at level 1 the research is not
    sufficient."""
    f = world(plane)
    p = plan_of(f, node("ST-1", status="SUCCEEDED"), node("ST-5", type="SPIKE", depth=1, depends_on=["ST-1"]))
    p["executions"] = [{"iteration": 1, "action_ids": ["ST-1"]}]
    res = first_run(f, p, [f.bodies().pg_claim(subtasks=["ST-1"], answers=forged(f, p, "ST-1"))])
    no = ScriptedJudge(relevance={(CLAIM, "question of ST-1"): ("DOES_NOT_ANSWER", None)})
    assert check(f, res, judge=no)["status"] == "ACCEPTED"
    assert claims(f, res)["CLM-1"]["status"] == "SUPPORTED" and next_experiment(f) is None

    g = plane()
    res, build = g.brownfield()
    g.step()
    q = {"id": R.LEVEL1_NODE, "question": g.data(res)["objective"], "type": "READ", "addresses": [R.LEVEL1_NODE]}
    link = [{"subtask_id": R.LEVEL1_NODE, "subtask_digest": R.subtask_spec_digest(q), "unknowns": [R.LEVEL1_NODE]}]
    run, tok = g.start(res)
    g.research.fetch(run, tok, PG_DOC)
    say = lambda **kw: g.propose(res, run, tok, "research_evidence.add", g.evidence_body(run, [g.bodies().pg_claim(subtasks=["Q"], **kw)]))
    assert (ack := say(answers=link))["status"] == "REJECTED" and "/claim_ledger/claims/0/answers (SR-12)" in json.dumps(ack), ack
    assert say()["status"] == "ACCEPTED" and g.finish(res, run, tok) == "SUCCEEDED"
    g.step()
    g.check_run(res, ScriptedJudge(relevance={(CLAIM, q["question"]): ("DOES_NOT_ANSWER", None)}))
    g.step()
    assert claims(g, res)["CLM-1"]["status"] == "SUPPORTED" and g.cp.research.outcome(g.prj, res) == "INCONCLUSIVE"
    assert g.state(build) == "BLOCKED"


def test_the_experiment_run_is_shown_the_checked_ledger_its_report_cites(plane):  # noqa: F811
    f = world(plane)
    _, tid, run, _ = main_scenario(f, reported=False)
    t = f.data(tid)
    with f.p.store.read() as u:
        items = TaskContext(f.p.store, bundles=BundleStore(), model_of=lambda _t: (None, None), gateway_allows=lambda _c: True,
                            proposal_kinds_of=lambda _r, _k: [])._research_plan(u, f.prj, {}, t)
    refs = [i.ref for i in items]
    assert [r.split("/")[0] for r in refs] == ["claim-ledger", "research-plan"] and "SUPPORTED" in items[0].text


@pytest.mark.parametrize("which", ("research", "claim_check"))
def test_a_refused_budget_suspends_the_run_and_nothing_starts_it_again(plane, policy_trust, signed_base, which):  # noqa: F811
    """Review 4 R4B-4, FR-CP-07: on a plane with the run admission barrier (every real one), a model call the run's budget
    refuses suspends the task and asks the owner once; the scheduler starts no second run. Trusts the plane's own budget
    ledger. The checkpoint port writes the real one's record for a run without a work tree (runflow.run_checkpointer)."""
    from asmh.core.api import BudgetExhausted, InMemoryStateStore
    store = InMemoryStateStore()
    f = world(plane, store=store, policy_engine=IF._policy_engine(IF._loaded(policy_trust, signed_base), store))
    assert f.cp.budget.admission is not None
    f.cp.run_checkpoint = lambda r: f.cp.checkpoints.write(run_id=r, context_bundle_digest="sha256:" + "c" * 64, bundle_only=True)
    if which == "research":
        tid = f.new_product()
        f.step()
    else:
        first_run(f, plan_of(f, node("ST-1")), [f.bodies().pg_claim(subtasks=["ST-1"])])
        tid = f.check_job()
    run, _tok = f.start(tid)

    def seen():
        return (f.p.state("task", tid), f.p.state("execution_run", run), len(f.p.listing("execution_run")),
                len([a for a in f.p.listing("approval") if a.data.get("kind") == "ESCALATION"]))
    runs, asks = seen()[2:]
    with pytest.raises(BudgetExhausted) as e:
        f.cp.budget.reserve_or_suspend(run, {"tokens": 10**7}, purpose="model", idempotency_key="over")
    assert e.value.extensions["suspended"] is True, e.value.extensions
    f.step()
    assert seen() == ("SUSPENDED", "SUSPENDED", runs, asks + 1)
    f.p.clock.advance(seconds=7200)                                  # past the lease that the defect waited for
    f.step()
    assert seen() == ("SUSPENDED", "SUSPENDED", runs, asks + 1)
