"""CR-0078 (P2C-06): a change that breaks an accepted architecture rule is not merged; it goes back to its builder with the evidence. What
the target branch already broke, a check nobody can decide and an operation a later task builds refuse nothing."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.sched.phase2_gates import _EXIT, GateControl
from tests.dev import test_p2_lane_b_composed as LB
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import GOOD, needs_grader

BACK = {"calc/deep.py": "def f():\n    import server\n    return server\n"}             # core imports service
RULE = [{"kind": "LAYERING", "ref": LB.LAYERS}]


def rounds(f, n=3):
    return [a for _ in range(n) for w in ("integration", "phase2") for a in f.worker(w)]


@needs_grader
def test_a_change_that_breaks_a_rule_goes_back_to_its_builder(flow):  # noqa: F811
    f = flow(extra=BACK)
    adr = f.adr(RULE)
    assert f.verify()[0]["action"] == "T12"
    (wait,) = f.worker("integration")
    assert wait["action"] == "WAITING"
    f.worker("phase2")
    (out,) = f.worker("integration")
    assert out["action"] == "RETURNED_TO_PLANNING" and adr in str(out["reasons"]) and "calc.deep" in str(out["reasons"]), out
    (rec,) = f.rows("architecture_evaluation")
    assert [b["kind"] for b in rec["broken"]] == ["LAYERING"] and rec["already"] == []
    assert f.gate_items("ARC-1")[0]["result"]["outcome"] == "FAIL"


@needs_grader
def test_what_the_target_branch_already_broke_does_not_refuse_the_change(flow, monkeypatch):  # noqa: F811
    real = LB.Flow._candidate

    def candidate(self, tmp_path, extra):
        wc = real(self, tmp_path, extra)
        LB.git(wc, "checkout", "-q", "main")                          # the same violation is on main before the change
        for k, v in {**BACK, "calc/__init__.py": GOOD, "server.py": (wc / "server.py").read_text() if (wc / "server.py").exists() else "X = 1\n"}.items():
            (wc / k).parent.mkdir(parents=True, exist_ok=True)
            (wc / k).write_text(v)
        LB.git(wc, "add", "-A")
        LB.git(wc, "commit", "-qm", "old code")
        LB.git(wc, "checkout", "-q", "cand")
        LB.git(wc, "merge", "-q", "-X", "ours", "main", "-m", "take main")
        self.sha = LB.git(wc, "rev-parse", "HEAD")
        return wc
    monkeypatch.setattr(LB.Flow, "_candidate", candidate)
    f = flow()
    f.adr(RULE)
    assert f.verify()[0]["action"] == "T12"
    f.merge()
    (rec,) = f.rows("architecture_evaluation")
    assert rec["broken"] == [] and len(rec["already"]) == 1
    assert f.gate_items("ARC-1")[0]["result"]["outcome"] == "FAIL"           # the signed evidence still says so


@needs_grader
def test_a_rule_nobody_can_decide_refuses_nothing(flow):  # noqa: F811
    f = flow()
    f.adr([{"kind": "LAYERING", "ref": "json:" + json.dumps({"layers": [{"name": "ui", "modules": ["ui"]}, {"name": "core", "modules": ["calc"]}]})}])
    assert f.verify()[0]["action"] == "T12"
    f.merge()
    assert f.rows("architecture_evaluation")[0]["broken"] == [] and f.gate_items("ARC-1")[0]["result"]["outcome"] == "FAIL"


@pytest.mark.parametrize("have, before, broken", [
    (set(), None, []), ({"REQ-2.AC1"}, None, ["IFC-2"]), ({"REQ-2.AC1"}, ["IFC-2: GET /b not in the OpenAPI document"], [])])
def test_a_missing_operation_counts_once_its_task_is_merged(monkeypatch, have, before, broken):
    """Without a plane: the rule is asked for one evaluation at a time."""
    row = lambda ev: {"check_id": "ADR-1@1#0:CONTRACT_TEST", "adr": {"id": "ADR-1"}, "kind": "CONTRACT_TEST", "verdict": "FAIL", "evidence": ev}  # noqa: E731
    g, put = GateControl.__new__(GateControl), []
    comp = {"interfaces": [{"id": "IFC-1"}, {"id": "IFC-2"}], "test_obligations": [{"interfaces": ["IFC-2"], "criteria": ["REQ-2.AC1"]}]}
    monkeypatch.setattr(GateControl, "_design", staticmethod(lambda *_a: comp))
    monkeypatch.setattr(GateControl, "_delivered", staticmethod(lambda *_a: have))
    g._results = lambda *_a: [row(before)] if before else [{**row([]), "verdict": "UNVERIFIABLE"}]

    class Read:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False
    g.cp = SimpleNamespace(store=SimpleNamespace(read=Read), phase2=SimpleNamespace(files=lambda *_a: {}),
                           engine=SimpleNamespace(put_record=lambda _k, _i, body, **_kw: put.append(body)))
    g.composed = {"p": {"host": SimpleNamespace(tree_of=lambda c: "t", export_tree=lambda t, d: d)}}
    mr = SimpleNamespace(task="tsk", requested_commit="c", integration=SimpleNamespace(record={"tree": "t", "target_revision": "b"}))
    g._record_broken("p", mr, "s", [SimpleNamespace(check_id="ADR-1@1#0:CONTRACT_TEST")], [row(["IFC-2: GET /b not in the OpenAPI document"])])
    assert [e.partition(":")[0] for b in put[0]["broken"] for e in b["evidence"]] == broken


def test_a_command_that_failed_before_and_after_is_one_violation():
    assert _EXIT.sub("", "alembic check -> exit 1") == _EXIT.sub("", "alembic check -> exit -9") == "alembic check"
