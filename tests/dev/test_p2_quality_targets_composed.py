"""S2.2.3 on the composed phase 2 plane (FR-AC-03; LLD C13.19): the QUALITY gate lists every non-functional target with its
check and its result.

What it trusts: the APPROVED requirements (the owner's), the event log's times, the exact merge tree, and the answer times the
verifier's own driver measured on that tree (the attempt record, written only by the verification controller). A number the
candidate prints is never read. Probed: a missed target, a target nothing measures, a target of a metric whose tests left no
record, a target set after coding started, more targets than an evidence record's text holds."""
from __future__ import annotations

import pytest

from asmh.arch.quality import quality_gate
from asmh.core.api import PreconditionFailed, ReadView, record_digest
from asmh.sched.integration.worker import merge_checks
from asmh.sched.phase2_gates import NOTHING_MEASURES
from asmh.verify.api import latency, measures
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import needs_grader

MET = [("performance efficiency", "p95 add latency <= 5000 ms"), ("maintainability", "import cycles <= 0 count")]
UNMEASURED = [("reliability", "availability >= 99.9 %"),
              *(("security", f"open findings of class {n} {'x' * 60} <= 0 count") for n in range(22))]


def merged(f):
    f.worker("integration")                       # the merge tree is verified; its targets are not measured yet
    first = f.worker("integration")
    f.worker("phase2")
    return first, f.worker("integration")


@needs_grader
def test_measured_targets_pass_the_design_the_verifier_and_the_merge_and_unmeasured_ones_are_listed_unverifiable(flow):  # noqa: F811
    """The MET targets were approved before the design: P07 and T12 accept their obligations only because the gate measures
    them. The others were approved after the design was accepted (P07 refuses a design that verifies one)."""
    f = flow(nfrs=MET, late_nfrs=UNMEASURED)
    assert f.verify()[0]["action"] == "T12"
    (waiting,), (done,) = merged(f)
    assert waiting["action"] == "WAITING" and "is not measured on this tree yet" in waiting["reason"]
    assert done["action"] == "AUTHORISED", done
    (ev,) = f.gate_items("QLT-1")
    (q,) = f.rows("quality_evaluation")
    assert ev["result"]["outcome"] == "UNVERIFIABLE" == q["verdict"]
    assert q["digest"] in ev["result"]["details"] and q["digest"] == record_digest(
        {k: q[k] for k in ("project_id", "merge_request", "commit", "tree", "suite", "verdict", "targets")})
    rows = {r["target"]: r for r in q["targets"]}
    assert sorted(rows) == sorted(f.nfrs + f.late_nfrs)
    assert all(r["check"]["kind"] and r["check"]["ref"] and r["set_at"] for r in rows.values())
    speed, cycles = (rows[r] for r in f.nfrs)
    assert speed["verdict"] == cycles["verdict"] == "PASS" and speed["measured"] > 0 and "TO-ADD" in speed["measurement_ref"]
    assert "answers of the merge tree's protected tests" in speed["why"]
    assert {(rows[r]["verdict"], rows[r]["why"], rows[r]["measured"]) for r in f.late_nfrs} == {
        ("UNVERIFIABLE", NOTHING_MEASURES, None)}
    # ---- a target approved only after the change's coding started fails; never approved: no time, late
    gates = f.p.cp.phase2.gates
    with f.p.store.read() as u:
        targets = gates.targets(ReadView(u), f.p.prj)
    assert not [t for t in gates.dated(targets, f.task) if "late" in t]
    unknown = gates.dated([{**targets[0], "version": 7}], f.task)
    assert "after coding started" in unknown[0]["late"]
    late = quality_gate(unknown, {targets[0]["id"]: {"value": 1, "by": "asmh-verification-controller"}})
    assert late["rows"][0]["verdict"] == "FAIL" == late["verdict"]
    # ---- another tree has no measurement; a plane without the gate refuses what was routed to it
    assert {r.code for r in gates.unmet(f.p.prj, "0" * 40)} == {"QUALITY_NOT_MEASURED"}
    bare = merge_checks(f.p.cp.engine, evidence_store_of=lambda pid: None, evidence_status=None, current_versions_of=None,
                        policy_allows=None, policy_version=None)
    assert {r.code for r in bare.quality_targets(f.task, q["tree"])} == {"QUALITY_NOT_MEASURED"}


@needs_grader
@pytest.mark.parametrize("target", ["max response time <= 0.000001 s", "python modules <= 1 count"])
def test_a_missed_target_refuses_the_merge_although_every_test_passes(flow, target):  # noqa: F811
    f = flow(nfrs=[("performance efficiency", target)])
    assert f.verify()[0]["action"] == "T12"
    _, (out,) = merged(f)
    (q,) = f.rows("quality_evaluation")
    assert q["verdict"] == "FAIL" and f.gate_items("QLT-1")[0]["result"]["outcome"] == "FAIL"
    assert out["action"] == "RETURNED_TO_PLANNING" and f"target {f.nfrs[0]} is FAIL" in str(out), out


@needs_grader
def test_the_design_is_refused_for_a_target_nothing_measures(flow):  # noqa: F811
    with pytest.raises(PreconditionFailed) as e:
        flow(nfrs=[("reliability", "availability >= 99.9 %")])
    assert "needs a measurement harness" in str(e.value.extensions["failed"])


@pytest.mark.parametrize("target,how", [
    ("p95 add latency <= 5000 ms", "RESPONSE_TIME"), ("latency < 1 s", "RESPONSE_TIME"), ("import cycles <= 0 count", "TREE"),
    ("latency >= 5 ms", None), ("latency under load <= 5 ms", None), ("concurrent user latency <= 5 ms", None),
    ("p99.9 latency <= 5 ms", None), ("latency <= 5 requests", None), ("import cycles <= 0 %", None), ("availability >= 99 %", None),
    ("fast", None), (None, None)])
def test_what_the_gate_measures(target, how):
    r = {"kind": "NON_FUNCTIONAL", "quality_characteristic": "performance efficiency", "target": target}
    assert measures(r) == how and measures({**r, "kind": "FUNCTIONAL"}) is None
    assert measures({**r, "quality_characteristic": "speed"}) is None


@pytest.mark.parametrize("metric,unit,samples,want", [
    ("p95 latency", "ms", [1.0] * 19 + [90.0], 1.0), ("p95 latency", "ms", [1.0] * 18 + [90.0], 90.0),
    ("latency", "s", [1000.0, 2000.0], 2.0), ("mean response time", "ms", [1.0, 3.0], 2.0), ("median latency", "ms", [1.0, 2.0, 9.0], 2.0),
    ("p99 latency", "ms", [], None)])
def test_response_time_metrics(metric, unit, samples, want):
    assert latency(metric, unit, samples)[0] == want


def test_other_metrics_and_units_are_no_response_time():
    assert latency("latency", "requests", [1.0]) is None and latency("availability", "%", [1.0]) is None
    assert latency(None, "ms", [1.0]) is None
