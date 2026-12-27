"""Review findings R4 and R5 (phase 2): the applicability of a claim over ALL its passages, the number check, and the
independence of the claim checker. What each check trusts is the controller's committed records (ledger, broker
snapshots, job task and run), never a value the research agent or the checking job states."""
from __future__ import annotations

import itertools

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id
from asmh.research import quantities as Q
from asmh.research import semantics as S
from tests.dev.k5_fixtures import k5_task
from tests.dev.research_world import PG_DOC, ScriptedJudge, World

ST = "Serializable isolation prevents lost updates"
Q1 = "Serializable isolation prevents lost updates and write skew."
Q2 = "The Serializable isolation level provides the strictest transaction isolation."


# ------------------------------------------------------------------------------------------------ R5 numbers
@pytest.mark.parametrize("statement,quote,ok", [
    ("latency is 31 ms", "latency was 31ms", True), ("latency is 31 ms", "latency was 0.031 s", True),
    ("latency is 31 ms", "latency was 31 s", False), ("latency is 5 ms", "latency was 95 ms", False),
    ("latency is 31 ms", "31 users were asked", False),
    ("1,500 requests", "1500 requests", True), ("1,500 requests", "1.5 requests", False), ("500 rows", "1,500 rows", False),
    ("error rate 5%", "error rate 5", False), ("error rate 5%", "error rate 5 %", True),
    ("change of -3 dB", "change of 3 dB", False), ("1e6 rows", "1,000,000 rows", True), ("1e6 rows", "1e-6 rows", False),
    ("since v2.3.1", "since 2.3.1", True), ("since 2.3", "since 2.3.1", False), ("p95 is 31 ms", "p99 is 31 ms", False),
    ("costs $5", "costs 5 EUR", False), ("it is fast", "it is very fast", True),
    # V-P2-03: a unit behind a space or a hyphen, rates, calendar units, a version's last zero
    ("kept 3 years", "kept 3 months", False), ("3 years", "3 days", False), ("100 Gbps", "100 Mbps", False),
    ("version 1.10", "version 1.1", False), ("Python 3.10", "Python 3.1", False), ("Python 3.1", "Python 3.10", False),
    ("a 2-second timeout", "2 minutes", False), ("5 USD", "5 EUR", False), ("5 dollars", "5 euros", False),
    ("64-bit", "64 bytes", False), ("100 MB/s", "100 Mbit/s", False), ("10-fold", "10 percent", False),
    ("1 MBps", "1 Mbps", False), ("31 ms", "31", False), ("costs $5", "costs 5 euros", False),
    ("a 2-second timeout", "2 seconds", True), ("2 seconds", "a 2-second timeout", True), ("1 year", "12 months", True),
    ("100 Gbps", "100 Gbit/s", True), ("8 Mbps", "1 MB/s", True), ("version 1.10", "Python 1.10", True),
    ("1.10 s", "1.1 s", True), ("64-bit", "64 bits", True), ("31 users", "31 clients", True),
    ("10-20 ms", "between 10 ms and 20 ms", True), ("$5", "5 dollars", True), ("5 USD", "$5", True),
    ("2-core machine", "2 cores", True), ("1,500 rows", "1500 rows", True), ("1.5k rows", "1500 rows", True),
    ("3-year", "3 years", True), ("ratio 1.5", "ratio 1.5", True), ("10-fold", "10 times", True),
    ("0.50%", "0.5 percent", True), ("a 3-tier design", "three tiers with 3 layers", True)])
def test_number_check(statement, quote, ok):
    assert Q.stated(statement, quote) is ok


# ------------------------------------------------------------------------------------------------ R4 applicability
def _v(a, side="SUPPORTING"):
    v = {"side": side, "valid_quote": True, "entailment": "SUPPORTS"}
    return v if a is None else dict(v, applicability=a)


def test_worst_applicability_wins_in_every_order():
    vals = ("MATCH", "PARTIAL", "MISMATCH", "UNKNOWN", None, "garbage")
    rank = {"MATCH": 0, "PARTIAL": 1, "UNKNOWN": 2, None: 2, "garbage": 2, "MISMATCH": 3}
    for combo in itertools.product(vals, repeat=3):
        want = ("MATCH", "PARTIAL", "UNKNOWN", "MISMATCH")[max(rank[x] for x in combo)]
        assert S.worst_applicability(_v(a) for a in combo) == want, combo
    assert S.worst_applicability([]) == "UNKNOWN"


class ByQuote(ScriptedJudge):
    def __init__(self, table):
        super().__init__()
        self.table = table

    def applicability(self, statement, context, passage):
        return next(v for k, v in self.table.items() if k in passage)


@pytest.mark.parametrize("order", [1, -1])
def test_one_mismatching_passage_makes_the_decisive_claim_unsupported_in_both_orders(order):
    w = World()
    w.fetch()
    ps = [w.passage("SRC-1", Q1), w.passage("SRC-1", Q2)][::order]
    w.add_evidence(w.ledger([w.pg_claim(supporting=ps)], [w.pg_source()]))
    w.check(judge=ByQuote({"write skew": "MATCH", "strictest": "MISMATCH"}))
    c = w.claims()["CLM-1"]
    assert (c["applicability"]["match"], c["status"]) == ("MISMATCH", "UNSUPPORTED")
    assert w.ctl.outcome(w.prj, w.task) == "INCONCLUSIVE"


# ------------------------------------------------------------------------------------------------ the controller rechecks
def _ready(claims=None):
    w = World()
    w.fetch()
    w.add_evidence(w.ledger(claims(w) if claims else [w.pg_claim()], [w.pg_source()]))
    return w


@pytest.mark.parametrize("quote", ["Postgres never loses data.", " ", "p95 commit latency was 1 ms", "update"])
def test_a_job_cannot_declare_an_invalid_quote_valid(quote):
    w = _ready(lambda w: [w.pg_claim(supporting=[w.passage("SRC-1", quote)])])

    def lie(res):
        res["verdicts"][0].update(valid_quote=True, entailment="SUPPORTS", applicability="MATCH")
    w.check(change=lie)
    c = w.claims()["CLM-1"]
    assert c["passage_verdicts"][0]["valid_quote"] is False and c["status"] == "UNSUPPORTED"


@pytest.mark.parametrize("change,match", [
    (lambda r: r["verdicts"].clear(), "verdict"),
    (lambda r: r["verdicts"].append(dict(r["verdicts"][0])), "verdict"),
    (lambda r: r["verdicts"].append(dict(r["verdicts"][0], claim_id="CLM-9")), "no passage"),
    (lambda r: r["verdicts"][0].update(entailment="YES"), "unknown verdict"),
    (lambda r: r["verdicts"][0].update(applicability="YES"), "unknown verdict"),
    (lambda r: r.update(report_statements=[], report_digest=None), "come together"),
    (lambda r: r.update(ledger_digest="sha256:" + "0" * 64), "superseded")])
def test_incomplete_or_altered_results_are_refused(change, match):
    w = _ready()
    with pytest.raises(ValidationError, match=match):
        w.check(change=change)
    assert w.claims()["CLM-1"]["status"] == "PROPOSED"


def test_contradicting_evidence_stays_recorded():
    """A later ledger may not drop the claim, the contradicting passage or its DECISIVE materiality."""
    con = lambda w: [w.passage("SRC-1", Q2)]              # noqa: E731
    w = _ready(lambda w: [w.pg_claim(contradicting=con(w))])
    for claims in ([], [w.pg_claim()], [w.pg_claim("CLM-2", contradicting=con(w))],
                   [w.pg_claim(contradicting=con(w), materiality="CONTEXT")]):
        with pytest.raises(ValidationError):
            w.add_evidence(w.ledger(claims, [w.pg_source()]))
    w.add_evidence(w.ledger([w.pg_claim(contradicting=con(w))], [w.pg_source()]))


def test_duplicate_ids_and_unlisted_sources_are_refused():
    w = World()
    w.fetch()
    for claims, sources in (([w.pg_claim(), w.pg_claim()], [w.pg_source()]), ([w.pg_claim()], [w.pg_source(), w.pg_source()]),
                            ([w.pg_claim()], [w.pg_source("SRC-2")])):
        with pytest.raises(ValidationError, match="SR-12"):
            w.add_evidence(w.ledger(claims, sources))


# ------------------------------------------------------------------------------------------------ R13 checker identity
def _res(w, job, run):
    return w.checker(None, run).check(w.ctl.claim_check_input(w.prj, w.task))


def test_only_a_controller_ordered_live_job_of_this_task_may_submit():
    w = _ready()
    job, run = w.job_run()
    refuse = lambda j, r: _refused(w, j, r)              # noqa: E731
    refuse("tsk_" + "0" * 26, run)                                                    # absent
    refuse(job, "run_" + "0" * 26)
    refuse(w.task, w.run)                                                             # the research task itself
    refuse(job, w.run)                                                                # the research agent's session
    forged = new_id("tsk")                                                            # same record, other creator
    with w.engine.store.read() as u:
        d = dict(u.projections.get("task", job).data)
    w.put("task", forged, "RUNNING", d, actor={"id": "planner:run_x", "kind": "agent_role"})
    refuse(forged, w.job_run(forged)[1])
    old = run                                                                         # an older run of the job
    job, run = w.job_run(job)
    refuse(job, old)
    w.put("task", job, "RUNNING", {"lease_expires": 1.0})                             # expired lease
    refuse(job, run)
    job, run = w.job_run(job)
    w.put("execution_run", run, "COMPLETED", {})                                      # not live
    refuse(job, run)
    other = new_id("tsk")                                                             # ordered for another research task
    w.put("task", other, "RUNNING", k5_task(kind="RESEARCH", role="research"))
    w.jobs.order(project_id=w.prj, research_task_id=other, ledger_id="art_" + "0" * 26, ledger_digest="sha256:" + "1" * 64,
                 request_id="art_" + "0" * 26, request_digest="sha256:" + "1" * 64, report_id=None, report_digest=None,
                 budget={"cost_usd": 1, "tokens": 1, "wall_seconds": 1})
    refuse(*w.job_run(w.jobs.jobs(w.prj, other)[0].entity_id))
    assert w.claims()["CLM-1"]["status"] == "PROPOSED"
    w.check(job_run=w.job_run(job))
    assert w.claims()["CLM-1"]["status"] == "SUPPORTED"


def _refused(w, job, run):
    with pytest.raises(PolicyDenied, match="FR-RS-06"):
        w.submit(_res(w, job, run), job, run)


def test_the_submitted_checker_identity_is_ignored():
    w = _ready()
    job, run = w.job_run()
    res = dict(_res(w, job, run), checker={"identity": "qualified", "session_id": "x", "role": "verifier", "judge": {"model": "best"}})
    cid = w.submit(res, job, run)
    got = w.ctl._get("claim_check", cid).data["checker"]
    assert got["session_id"] == run and got["identity"] == f"verifier:{run}" and got["judge"]["model"]["model_id"] == "claude-haiku-5-5"


def test_job_order_is_idempotent_per_version_and_refuses_foreign_or_missing_records():
    w = _ready()
    job = w.order_job()
    assert w.order_job() == job
    kw = dict(research_task_id=w.task, ledger_id="art_" + "0" * 26, ledger_digest="sha256:" + "1" * 64,
              request_id="art_" + "0" * 26, request_digest="sha256:" + "1" * 64, report_id=None, report_digest=None,
              budget={"cost_usd": 1, "tokens": 1, "wall_seconds": 1})
    with pytest.raises(PolicyDenied, match="another project"):
        w.jobs.order(project_id=new_id("prj"), **kw)
    with pytest.raises(ValidationError, match="missing"):
        w.jobs.order(project_id=w.prj, **dict(kw, ledger_digest=""))
    w.add_evidence(w.ledger([w.pg_claim(statement=ST + ".")], [w.pg_source()]))
    assert w.order_job() != job
    assert PG_DOC in w.transport.calls
