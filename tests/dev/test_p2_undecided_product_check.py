"""V-XDD-01, its second half: a product check of the merged tree that is neither PASS nor FAIL is the same every round. It is run once more, then the
owner is asked at once with its reasons (before: after 200 rounds, and what they granted changed nothing). GRANTED runs it again. On a real trial."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import SqliteStateStore
from asmh.evals.qa_review import CORRECTION_FILE, QaManifestChannel
from asmh.verify import journeys as J
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_verify_service import needs_grader

WHY = "write verification: NOT_RUN for operation(s) ['pay_expense']"


@needs_grader
def test_an_undecided_product_check_runs_once_more_and_then_asks_the_owner(tmp_path, producer, verifier, base_registry, monkeypatch):  # noqa: F811
    judged, doubt = J.derive_product_verdict, [True]

    def verdict(obs, manifest):
        v = judged(obs, manifest)
        return {**v, "verdict": "UNVERIFIABLE", "reasons": [WHY]} if doubt[0] and v["verdict"] == "PASS" else v
    monkeypatch.setattr(J, "derive_product_verdict", verdict)
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, rec, _op, _agents = IF.trial(SqliteStateStore(tmp_path / "plane.db"), evidence=ev, rounds=60, work=tmp_path / "w", merges=True,
                                        policy_registry=base_registry, conductor_opts={"human_wait_s": 0})
        assert rec.outcome == "AWAITING_HUMAN" and rec.rounds < 60, (rec.outcome, rec.rounds, rec.blockers)
        pv, (mr_id,) = p.plane.product, [i for i, m in p.plane.integration.project_requests().items() if m.status == "AWAITING_VERIFICATION"]

        def sessions():
            return [s for s in pv.service(p.prj).sessions if s.record["stage"] == "MERGE_CANDIDATE"]

        def asked():
            esc = p.cp.waits.record(p.prj, f"merge:{mr_id}")["escalation"]
            return esc["approval"], esc
        assert [s.verdict for s in sessions()] == ["UNVERIFIABLE"] * 2 and pv.manifest_doubts(p.prj) == [WHY]
        first, esc = asked()
        assert WHY in esc["reason"] and esc["details"]["session"] == sessions()[-1].id and "GRANTED runs it once more" in esc["reason"]
        assert [r["action"] for r in p.plane.worker.work(p.prj)] == ["HELD"] and len(sessions()) == 2
        # QA is given the packet although their manifest is in force: with another one they can decide it
        channel = QaManifestChannel(tmp_path / "qa", lambda: None, {"suite": {}, "digest": "x"}, require_use="DEVELOPMENT", log=(said := []).append)
        assert channel.step(pv, p.prj) == [] and WHY in said[0]
        assert json.loads((channel.folder(p.prj) / CORRECTION_FILE).read_text())["project_id"] == p.prj

        def let_go(approval):
            p.grant(approval)
            p.cp.waits.release_holds(p.prj)
            return p.plane.worker.work(p.prj)
        (r,) = let_go(first)                                                     # still undecided: one more run, one new question
        second, esc = asked()
        assert r["action"] == "UNDECIDED" and len(sessions()) == 3 and second != first and esc["details"]["session"] == sessions()[-1].id
        doubt[0] = False
        (r,) = let_go(second)
        assert sessions()[-1].verdict == "PASS" and len(sessions()) == 4 and r["action"] not in ("UNDECIDED", "HELD"), r
        assert pv.manifest_doubts(p.prj) == []
    finally:
        ev.close()


@pytest.mark.parametrize("verdict,pending,defects,want", [("UNVERIFIABLE", [], [], ["why"]), ("FAIL", [], [], []), ("PASS", [], [], []),
                                                          ("UNVERIFIABLE", ["apr"], [], []), ("UNVERIFIABLE", [], ["tck"], [])])
def test_only_a_check_with_nothing_else_to_wait_for_is_undecided(verdict, pending, defects, want):
    from asmh.verify.product_loop import ProductValidation
    pv = ProductValidation.__new__(ProductValidation)
    pv.awaiting_review = lambda pid, s: pending
    pv.service = lambda pid: SimpleNamespace(open_mandatory_defects=lambda subject: defects)
    assert pv.undecided("prj", SimpleNamespace(verdict=verdict, record={"binding": {"artifact": "t"}, "reasons": ["why"]})) == want
