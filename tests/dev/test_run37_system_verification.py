"""Real-model run 37: the merged product reached VERIFICATION and system verification recorded UNVERIFIABLE forever. It
required a level 2 result for EVERY in-scope criterion, but the CLI-only criteria (CR-0018: install, build) have no
protected test, and any level that only routes to HUMAN_REVIEW or is NOT_RUN turned the run outcome UNVERIFIABLE.

System verification now judges the integrated candidate by the obligation rule, as T12 and the merge tree do (SR-10 over
the expected obligations of the in-scope non-CLI criteria, clean build PASS, no FAIL/ERROR, no gap), and takes each
CLI-only criterion from the CURRENT MERGE_CANDIDATE product-validation session of the integrated tree, signed for the
integrated candidate. Negative cases: a FAIL stays FAIL; an ERROR, a gap, a missing obligation, an uncovered criterion, a
CLI criterion with no product validation composed, no current session, or a FAILed journey stay UNVERIFIABLE with the
reason; P12's reader treats the CLI records as current only with the product suite in force."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import ReadView
from asmh.thread.api import evidence_status
from asmh.verify.api import SystemVerification, system_evidence, system_jobs, system_scope
from asmh.verify.service import CheckResult, FrozenCandidate, RegressionSelection, VerificationRun
from asmh.verify.system import system_versions
from tests.dev import test_installer_state as IS
from tests.dev.test_cli_only_criteria import itf
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_run32_cli_journey_evidence import POLICY, World
from tests.dev.test_verify_build_jobs import PRODUCT, Build
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

REQUEST = "art_01J00000000000000000000037"
SHA = "c" * 40
CAND = FrozenCandidate(SHA, "t" * 40, "/x", {"a.py": "sha256:" + "a" * 64})
DIGEST = CAND.digest


# ---------------------------------------------------------------- the scope: what a system run must show

def _comp():
    c = compilation("prj_x", "req_A", [("TO-API", 2, ["req_A.AC1"]), ("TO-PKG", 2, ["req_A.AC2"]),
                                         ("TO-BOTH", 2, ["req_A.AC1", "req_A.AC3"])])
    c["interfaces"] = [itf("submit", "API_OPERATION", ["req_A.AC1", "req_A.AC3"], {"method": "POST", "path": "/x"},
                           "POST /x"),
                       itf("install", "CLI_COMMAND", ["req_A.AC2"], {"argv": "install.sh TARGET"}, "install")]
    return c


def test_scope_leaves_cli_only_criteria_to_product_validation_and_finds_uncovered_ones():
    sc = system_scope(_comp(), ("req_A.AC1", "req_A.AC2", "req_A.AC3", "req_A.AC4"))
    assert sc["cli_criteria"] == ("req_A.AC2",)
    assert [e["id"] for e in sc["expected"]] == ["TO-API", "TO-BOTH"]          # TO-PKG is CLI-only: not expected
    assert all(e["mandatory"] and e["requires_controller_observation"] for e in sc["expected"])
    assert sc["level2"] == ("req_A.AC1", "req_A.AC3", "req_A.AC4")
    assert sc["uncovered"] == ("req_A.AC4",)                                   # no obligation, not CLI-only
    assert sc["obligation_criteria"] == {"TO-API": ["req_A.AC1"], "TO-BOTH": ["req_A.AC1", "req_A.AC3"]}


# ---------------------------------------------------------------- the rule (SystemVerification._judge)

def _r(level, check, outcome, ob=None, crit=None, fc=None):
    return CheckResult(level, check, outcome, fc, obligation_id=ob, criterion=crit, profile="candidate_blackbox")


def _run(results, gaps=(), outcome="UNVERIFIABLE"):
    return VerificationRun(CAND, (1, 2, 4), RegressionSelection("FULL_SUITE", (), "x"),
                           tuple(results), tuple(gaps), {"identity": "x"}, outcome)


GOOD = [_r(1, "build", "PASS"), _r(2, "t_api", "PASS", "TO-API", "req_A.AC1"),
        _r(4, "judge", "UNVERIFIABLE", fc="NOT_RUN")]                          # level 4 routes to HUMAN_REVIEW: tolerated
EXP = [{"id": "TO-API", "kind": "CRITERION", "ref": "req_A.AC1", "mandatory": True, "requires_controller_observation": True}]


class Product:
    def __init__(self, ids=None, why=()):
        self.ids, self.why, self.calls = ids, list(why), []

    def publish_system_cli_evidence(self, project_id, **kw):
        self.calls.append(kw)
        return (dict(self.ids) if self.ids is not None
                else {f"TO-PKG#{c}": f"evd_{c}" for c in kw["criteria"]}), list(self.why)


def judge(results, *, expected=EXP, cli=(), uncovered=(), product=None, ids=None, gaps=(), crit=("req_A.AC1",)):
    sv = SystemVerification(None, None, None, lambda: "t", product=product)
    plan = SimpleNamespace(criteria=tuple(c for c in crit if c not in cli))
    return sv._judge("prj_x", _run(results, gaps), {"TO-API": "evd_api"} if ids is None else ids, plan,
                     tuple(crit) + tuple(cli), expected, tuple(cli), tuple(uncovered), "tree-1")


def test_the_run_37_shape_passes_with_cli_evidence_of_the_integrated_candidate():
    p = Product()
    outcome, problems, cli_ids, missing = judge(GOOD, cli=("req_A.AC2",), product=p)
    assert (outcome, problems, missing) == ("PASS", [], [])
    assert cli_ids == {"TO-PKG#req_A.AC2": "evd_req_A.AC2"}
    assert p.calls == [{"tree": "tree-1", "candidate": SHA, "candidate_digest": DIGEST, "criteria": ("req_A.AC2",)}]


def test_without_product_validation_a_cli_only_criterion_is_unverifiable_never_pass():
    outcome, problems, _ids, missing = judge(GOOD, cli=("req_A.AC2",))
    assert outcome == "UNVERIFIABLE" and missing == ["req_A.AC2"]
    assert any("no product validation is composed" in x for x in problems)


def test_a_cli_criterion_product_validation_cannot_cover_stays_unverifiable_with_its_reason():
    p = Product(ids={}, why=["req_A.AC2: no CURRENT MERGE_CANDIDATE product validation session of tree tree-1"])
    outcome, problems, _ids, missing = judge(GOOD, cli=("req_A.AC2",), product=p)
    assert outcome == "UNVERIFIABLE" and missing == ["req_A.AC2"] and problems[0].startswith("req_A.AC2: no CURRENT")


@pytest.mark.parametrize("results,gaps,want", [
    (GOOD[:1] + [_r(2, "t_api", "FAIL", "TO-API", "req_A.AC1", "TEST_FAILED")], (), "FAIL"),
    (GOOD + [_r(3, "mutation", "FAIL", fc="MUTATION_SCORE")], (), "FAIL"),           # any FAIL in the run is fatal
    (GOOD + [_r(2, "t_other", "ERROR", "TO-X", "req_A.AC9", "TIMEOUT")], (), "UNVERIFIABLE"),
    (GOOD, ("unsupported claim: x",), "UNVERIFIABLE"),
    ([_r(1, "build", "FAIL", fc="BUILD_ERROR")], (), "FAIL"),
    (GOOD[1:], (), "UNVERIFIABLE"),                                                # no clean build PASS
    (GOOD[:1], (), "UNVERIFIABLE"),                                                # expected obligation not observed
])
def test_fail_error_gaps_and_missing_obligations_stay_fatal(results, gaps, want):
    outcome, problems, _ids, _missing = judge(results, gaps=gaps)
    assert outcome == want and problems


def test_a_candidate_reported_result_cannot_satisfy_a_tier_2_obligation():
    inproc = [_r(1, "build", "PASS"), CheckResult(2, "t", "PASS", None, obligation_id="TO-API", criterion="req_A.AC1",
                                                  profile="candidate_in_process")]
    outcome, problems, _ids, missing = judge(inproc)
    assert outcome == "UNVERIFIABLE" and missing == ["req_A.AC1"]
    assert any("not observed" in x for x in problems)


def test_uncovered_criteria_and_an_empty_scope_are_never_pass():
    assert judge(GOOD, uncovered=("req_A.AC4",))[0] == "UNVERIFIABLE"
    outcome, problems, _ids, _m = judge([_r(1, "build", "PASS")], expected=[], ids={}, crit=())
    assert outcome == "UNVERIFIABLE" and any("INV-14" in x for x in problems)


def test_without_a_design_scope_the_strict_rule_still_applies():
    assert judge(GOOD, expected=None)[0] == "UNVERIFIABLE"                       # run outcome UNVERIFIABLE
    assert judge(GOOD[:2], expected=None)[0] == "UNVERIFIABLE"


# ---------------------------------------------------------------- composed: Docker verifier, B's store, P12 reader

@pytest.fixture
def s(producer, verifier, tmp_path):  # noqa: F811
    b = Build(producer, verifier, tmp_path)
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12", act
    b.sjobs = system_jobs(b.p.eng, repo_of=lambda pid: b.repo, product_of=lambda pid: PRODUCT,
                          protected_store_of=lambda pid: b.store)
    yield b
    b.evidence.close()


@needs_grader
def test_system_job_carries_the_design_scope_and_a_cli_criterion_needs_product_evidence(s):
    kw = s.sjobs({"request_id": REQUEST, "subject": {"machine": "project", "id": s.p.prj}})
    assert kw["expected"][0]["id"] == "TO-ADD" and kw["cli_criteria"] == () and kw["uncovered"] == ()
    assert kw["plan"].criteria == (s.crit,) and kw["criteria"] == (s.crit,)
    cli = f"{s.rid}.AC2"
    bare = SystemVerification(s.p.eng, s.verifier, s.vc.publisher, s.p.clock.iso)
    rec = bare.verify(s.p.prj, REQUEST, **dict(kw, criteria=kw["criteria"] + (cli,), cli_criteria=(cli,)))
    assert rec["outcome"] == "UNVERIFIABLE" and rec["criteria_without_evidence"] == [cli]
    assert set(rec["evidence"]) == {"TO-ADD"} and rec["expected"] == ["TO-ADD"] and rec["cli_criteria"] == [cli]
    # the same candidate with the CLI criterion covered by product validation: PASS, the CLI evidence cited
    sv = SystemVerification(s.p.eng, s.verifier, s.vc.publisher, s.p.clock.iso, product=Product())
    rec = sv.verify(s.p.prj, REQUEST[:-1] + "8", **dict(kw, criteria=kw["criteria"] + (cli,), cli_criteria=(cli,)))
    assert rec["outcome"] == "PASS", rec["problems"]
    assert rec["evidence"][f"TO-PKG#{cli}"] == f"evd_{cli}" and not rec["criteria_without_evidence"]


# ---------------------------------------------------------------- the CLI records of the integrated candidate

@pytest.fixture
def w(producer, verifier, tmp_path):  # noqa: F811
    x = World(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def _system_record(w, ids, candidate, digest):
    return {"candidate": candidate, "candidate_digest": digest, "environment_digest": "sha256:" + "7" * 64,
            "evidence": ids}


@IS.needs_grader
def test_the_merge_session_of_the_integrated_tree_signs_cli_records_for_the_integrated_candidate(w):
    w.register()
    snap = w.snapshot()
    s = w.session(snap)
    assert s.verdict == "PASS", s.record["reasons"]
    merge, mdigest = "e" * 40, "sha256:" + "e" * 64                       # the baseline's merge commit (tree = session's)
    ids, why = w.pv.publish_system_cli_evidence(w.p.prj, tree="tree-" + snap.commit[:12], candidate=merge,
                                                candidate_digest=mdigest, criteria=[w.crit])
    assert why == [] and list(ids) == [f"TO-PKG#{w.crit}"]
    (rec,) = w.records()
    assert rec["subject"]["source_commit"] == merge and rec["subject"]["artifact_digests"] == [mdigest]
    assert rec["test_suite"]["suite_id"] == "asmh-product-validation" and rec["obligation_id"] == "TO-PKG"
    assert rec["observation"]["channel"] == "CONTROLLER_OBSERVED"
    again, _ = w.pv.publish_system_cli_evidence(w.p.prj, tree="tree-" + snap.commit[:12], candidate=merge,
                                                candidate_digest=mdigest, criteria=[w.crit])
    assert again == ids                                                    # idempotent
    store = w.evidence.store(w.p.prj)
    with w.p.store.read() as u:
        view = ReadView(u)
        # (checkpoint 23 Fverify-03 setup: the live verifier environment is a required argument; no verifier runs here)
        cur = system_versions(view, w.p.prj, _system_record(w, ids, merge, mdigest), None, POLICY["digest"], None,
                              product_suite=w.pv.product_suite(w.p.prj))
        bare = system_versions(view, w.p.prj, _system_record(w, ids, merge, mdigest), None, POLICY["digest"], None)
    assert evidence_status(rec, cur, store.revoked_ids()) == "CURRENT"
    assert evidence_status(rec, bare, store.revoked_ids()) == "STALE"     # no product suite in force: fail closed


@IS.needs_grader
def test_no_cli_record_without_a_current_passing_session_of_that_tree(w):
    w.register()
    snap = w.snapshot()
    w.session(snap)
    ids, why = w.pv.publish_system_cli_evidence(w.p.prj, tree="tree-other", candidate="e" * 40,
                                                candidate_digest="sha256:" + "e" * 64, criteria=[w.crit])
    assert ids == {} and "no CURRENT MERGE_CANDIDATE" in why[0]
    ids, why = w.pv.publish_system_cli_evidence(w.p.prj, tree=None, candidate="e" * 40,
                                                candidate_digest="sha256:" + "e" * 64, criteria=[w.crit])
    assert ids == {} and "no verified baseline tree" in why[0]
    bad = w.snapshot("writes_nothing")
    s = w.session(bad)
    ids, why = w.pv.publish_system_cli_evidence(w.p.prj, tree="tree-" + bad.commit[:12], candidate="f" * 40,
                                                candidate_digest="sha256:" + "f" * 64, criteria=[w.crit])
    assert ids == {} and s.verdict != "PASS" and why and w.records() == []


@IS.needs_grader
def test_p12_reader_counts_the_cli_records_only_with_the_product_suite(w):
    from asmh.verify.system import SYSTEM_RECORD
    from asmh.verify.jobs import CONTROLLER
    w.register()
    snap = w.snapshot()
    w.session(snap)
    merge, mdigest = "e" * 40, "sha256:" + "e" * 64
    ids, _ = w.pv.publish_system_cli_evidence(w.p.prj, tree="tree-" + snap.commit[:12], candidate=merge,
                                              candidate_digest=mdigest, criteria=[w.crit])
    with w.p.store.read() as u:
        from asmh.verify.system import in_scope_criteria
        crit, versions = in_scope_criteria(ReadView(u), w.p.prj)
    w.p.eng.put_record(SYSTEM_RECORD, "art_01J0000000000000000000SYS1",
                       {"project_id": w.p.prj, "request_id": REQUEST, "by": CONTROLLER["id"], "candidate": merge,
                        "candidate_digest": mdigest, "environment_digest": "sha256:" + "7" * 64, "criteria": list(crit),
                        "evidence": dict(ids), "outcome": "PASS", "verified_at": w.p.clock.iso()},
                       project_id=w.p.prj, actor=dict(CONTROLLER), idempotency_key="system:test")
    # cp22 Fverify-01: the P12 reader counts a system record only for the CURRENT integrated candidate, so the merge
    # commit it verified is the project's latest verified baseline (as the integration controller records it)
    from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
    w.p.eng.put_record("verified_baseline", "art_01J000000000000000000BASE1", {
        "commit": merge, "tree": "tree-" + snap.commit[:12], "verified_commit": snap.commit, "target_branch": "main",
        "evidence": [], "sequence": 1}, project_id=w.p.prj, actor=dict(INTEGRATION_CONTROLLER),
        idempotency_key="baseline:test")
    kw = dict(evidence_store_of=w.evidence.store, protected_store_of=lambda pid: None, evidence_status=evidence_status,
              policy_digest_of=lambda pid: POLICY["digest"], environment_digest_of=None)   # Fverify-03 setup
    with_pv, without = system_evidence(product_suite_of=w.pv.product_suite, **kw), system_evidence(**kw)
    with w.p.store.read() as u:
        assert with_pv(ReadView(u), w.p.prj) == ["PASS"]
        assert without(ReadView(u), w.p.prj) == ["STALE"]
