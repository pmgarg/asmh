"""S2.3.1, S2.3.2, S2.7.3, S2.7.10 (FR-RS-02, -04, -06, -08, -13, -15, -17) in one chain on the composed phase 2 plane. Every agent
step runs in a REAL Pi container: the research run, the independent claim check and the build run that uses the answer. No
research policy stands in code: the owner's signed catalogue opens the sources, and a signed file decides the claim check.
Doubles: the model (scripted) and the web pages.

What is trusted, and who can write it: the claims and quotes are the research agent's, the verdicts the checker run's; both are
untrusted. Status, quality, answers and outcome are the controller's, from its own snapshots and catalogue, after the owner's
decision. The build run is told the status in the controller's words, outside the untrusted envelope."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import thaw
from asmh.research import api as R
from asmh.sched.phase2_research import ResearchSettings
from tests.dev import test_integration_flow as IF
from tests.dev.phase2_research_world import PG_DOC, DictTransport
from tests.dev.research_world import PG_TEXT, ScriptedJudge
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_research import plane, records  # noqa: F401
from tests.dev.test_phase2_research_sources import OWN, Desk, call, pi, pi_image, wait_for  # noqa: F401

LAB, LAB_DOC = "Isolation Lab", "https://lab.example.org/study/iso.html"
NO = "Under Serializable isolation we still observed lost updates in three workloads."
LAB_TEXT = f"A field study of PostgreSQL.\n{NO}\nEND"
YES = "Serializable isolation prevents lost updates and write skew."
CATALOG = {"catalog": {**OWN["catalog"], LAB: {"quality": "PRIMARY_PEER_REVIEWED", "domains": ["lab.example.org"]}}}
CLAIM = "Serializable isolation prevents lost updates"


@pytest.fixture
def chain(pi, tmp_path):  # noqa: F811
    def make(content=CATALOG):
        root = tmp_path / "decisions"
        root.mkdir()
        net = DictTransport({PG_DOC: PG_TEXT, LAB_DOC: LAB_TEXT})
        f, t, model = pi(net, policy=ResearchSettings(transport=net), plane_kw={"requirement_review_dir": root})
        res, build = f.brownfield()
        d = Desk(f, root)
        f.step()
        d.job()
        assert "applied decision.json" in d.place(d.catalog(content))
        return SimpleNamespace(f=f, t=t, model=model, res=res, build=build, desk=d, net=net)
    return make


def launch(x, tid, *script, stay=False):
    """The task's leased run in its container, with this script. Returns (run, the answers its tools got)."""
    f = x.f
    run = f.data(tid)["current_run_id"]
    x.seen = len(x.model.requests)
    x.model.script += [*script, {"text": "done"}]
    x.t.launcher.launch(run)
    f.cp.dispatcher.drain()
    with f.p.store.read() as u:
        errs = [(i.effect, i.last_error) for i in u.outbox.items() if i.last_error]
    assert f.p.state("execution_run", run) == "RUNNING", (errs, thaw(f.p.proj("execution_run", run).data))
    assert wait_for(lambda: f.p.state("execution_run", run) != "RUNNING"), x.model.tool_results()[-3:]
    f.cp.dispatcher.drain()
    f.vc.work(f.prj)
    return run, x.model.tool_results()


def asked(x):
    """What the model of the last launched run was shown before its first answer."""
    return json.dumps(x.model.requests[x.seen], ensure_ascii=False)


def sources(f, *orgs):
    w = f.bodies()
    known = {"pg": w.pg_source(), "lab": {"source_id": "SRC-2", "version": "1", "identity": {"authors_or_org": LAB, "url": LAB_DOC}}}
    return [dict(known[o], origin_experiment=f"o-{o}", quality="PRIMARY_OFFICIAL", fresh=True,
                 checked_at="2026-12-14T12:00:00.000Z") for o in orgs]


def research(x, claim, orgs, urls=(PG_DOC, LAB_DOC)):
    run = x.f.data(x.res)["current_run_id"]
    body = x.f.evidence_body(run, [claim], sources(x.f, *orgs))
    return launch(x, x.res, *(call("fetch_source", url=u) for u in urls), call("propose", kind="research_evidence.add", body=body))


def claim_check(x, judge):
    x.f.step()
    job = x.f.check_job()
    _, got = launch(x, job, call("propose", kind="claim_verdict.submit", body=x.f.verdict_body(x.res, judge)))
    assert '"ACCEPTED"' in got[-1], got
    assert x.f.state(job) == "SUCCEEDED"
    x.desk.job()
    done = x.desk.place(x.desk.sign("claim-check", "--job", job, "--verdict", "PASS", "--rationale", "read against both pages"))
    assert "applied decision.json" in done, done
    x.f.step()
    return job


def ledger(f):
    (led,) = records(f, "claim_ledger")
    return led.data["ledger"]


def requested(f, kind):
    return [a for a in f.p.listing("approval") if a.data.get("kind") == kind and a.state == "REQUESTED"
            and (a.data.get("subject") or {}).get("id") in {p.entity_id for p in records(f, "research_evidence")}]


def test_two_eligible_sources_that_disagree_reach_the_builder_as_a_contested_claim(chain):
    x = chain()
    f, w = x.f, x.f.bodies()
    both = w.pg_claim(subtasks=["Q"], supporting=[w.passage("SRC-1", YES)], contradicting=[w.passage("SRC-2", NO)])
    for p in (*both["supporting"], *both["contradicting"]):                      # a model computes no digest: the controller does
        p["quote_digest"] = "sha256:" + "0" * 64
    run, got = research(x, both, ("pg", "lab"))
    assert all(g.startswith("<untrusted-source") for g in got[:2]) and NO in got[1] and '"ACCEPTED"' in got[2], got
    assert {thaw(r.data)["run_id"] for r in records(f, "research_fetch")} == {run}
    assert {s["quality"] for s in ledger(f)["sources"]} == {"PRIMARY_OFFICIAL", "PRIMARY_PEER_REVIEWED"}     # the catalogue's
    claim_check(x, ScriptedJudge(entail={(CLAIM, NO): "CONTRADICTS"}))
    assert YES in asked(x) and NO in asked(x) and f.data(x.res)["objective"] in asked(x)       # the checker saw both and the question
    (c,) = ledger(f)["claims"]
    assert c["status"] == "CONTESTED" and [a["subtask_id"] for a in c["answers"]] == [R.LEVEL1_NODE]
    # FR-RS-02: the task's linked evidence; FR-RS-06: contested is not SUFFICIENT, a person decides, the dependant waits
    (ev,) = records(f, "research_evidence")
    assert ev.data["task_id"] == x.res and ev.data["outcome"] == "EXPERT_REVIEW_REQUIRED"
    assert {s["url"] for s in ev.data["sources"]} == {PG_DOC, LAB_DOC}
    assert f.state(x.build) == "BLOCKED"
    (review,) = requested(f, "REVIEW")
    f.p.grant(review.entity_id, IF.REVIEWER)
    f.step()
    assert f.state(x.build) == "LEASED"
    launch(x, x.build)
    shown = asked(x)
    at = shown.index("Research evidence of task")
    head, _, data = shown[at:].partition("<untrusted-source")
    assert "outcome EXPERT_REVIEW_REQUIRED" in head and "CONTESTED, eligible evidence disagrees" in head and "CLM-1" in head
    assert "may be used as a fact" not in head and NO in data and YES in data


def test_a_supported_claim_reaches_the_builder_as_a_fact_and_one_that_answers_nothing_waits_for_the_owner(chain):
    x = chain()
    f, w = x.f, x.f.bodies()
    research(x, w.pg_claim(subtasks=["Q"], supporting=[w.passage("SRC-1", YES)]), ("pg",), urls=(PG_DOC,))
    claim_check(x, ScriptedJudge(relevance={(CLAIM, f.data(x.res)["objective"]): ("DOES_NOT_ANSWER", None)}))
    (c,) = ledger(f)["claims"]
    assert c["status"] == "SUPPORTED" and c["answers"] == () and f.state(x.build) == "BLOCKED"      # true, but not the question
    assert records(f, "research_evidence")[0].data["outcome"] == "INCONCLUSIVE"
    (risk,) = requested(f, "RISK_ACCEPTANCE")
    f.p.grant(risk.entity_id, IF.OWNER)
    f.step()
    launch(x, x.build)
    assert "outcome INCONCLUSIVE" in asked(x) and "may be used as a fact: CLM-1" in asked(x)


@pytest.mark.parametrize("case", ["not_opened", "not_fetched", "misquoted", "agent_status"])
def test_what_the_chain_refuses(chain, case):
    """not_opened: the owner's catalogue has no such publisher, so the page is refused and its claim is UNSUPPORTED; not_fetched:
    a source this run never read; misquoted: words the snapshot does not have; agent_status: the agent's own SUPPORTED."""
    x = chain(OWN if case == "not_opened" else CATALOG)
    f, w = x.f, x.f.bodies()
    quote = {"misquoted": "Serializable isolation always prevents lost updates."}.get(case, NO if case == "not_opened" else YES)
    src = "lab" if case == "not_opened" else "pg"
    claim = w.pg_claim(subtasks=["Q"], supporting=[w.passage("SRC-2" if src == "lab" else "SRC-1", quote)],
                       **({"status": "SUPPORTED"} if case == "agent_status" else {}))
    if case == "agent_status":
        run = f.data(x.res)["current_run_id"]
        _, got = launch(x, x.res, call("fetch_source", url=PG_DOC),
                        call("propose", kind="research_evidence.add", body=f.evidence_body(run, [claim], sources(f, src))))
        assert '"ACCEPTED"' not in got[1] and not records(f, "claim_ledger") and f.state(x.build) == "BLOCKED"
        return
    _, got = research(x, claim, (src,), urls={"not_opened": (LAB_DOC,), "not_fetched": (LAB_DOC,)}.get(case, (PG_DOC,)))
    if case == "not_opened":
        assert "allow-list" in got[0] and not x.net.calls
    claim_check(x, ScriptedJudge())                                                      # a checker that would believe all of it
    (c,) = ledger(f)["claims"]
    assert c["status"] == "UNSUPPORTED" and f.state(x.build) == "BLOCKED" and not f.cp.research.resolution(f.prj, x.res)[0]
    if case != "not_fetched":
        (item,) = f.research.findings(f.data(x.build) | {"id": x.build})
        assert "UNSUPPORTED, no eligible evidence" in item[1]
