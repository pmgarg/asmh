"""S2.2.3 on the composed phase 2 plane (FR-AC-03; LLD C13.19): the QUALITY gate lists every non-functional target with its
check and its result.

What it trusts: the APPROVED requirements (the owner's), the event log's times, the exact merge tree, and what the
verifier observed on that tree: its driver's answer times and the kernel's peak memory of the product's sandbox (the attempt
record, written only by the verification controller). A number the
candidate prints is never read. Probed: a missed target, a target nothing measures, a target of a metric whose tests left no
record, a target set after coding started, more targets than an evidence record's text holds."""
from __future__ import annotations

import copy
import io
import subprocess
import sys
import tarfile

import pytest

from asmh.arch.quality import quality_gate
from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView, ValidationError, record_digest
from asmh.sched.integration.worker import merge_checks
from asmh.sched.phase2_gates import NOTHING_MEASURES
from asmh.verify.api import latency, measures, of_run
from asmh.verify.behaviour import measured
from asmh.verify.microvm import peak_memory_of
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import needs_grader

MET = [("performance efficiency", "p95 add latency <= 5000 ms"), ("maintainability", "import cycles <= 0 count"),
       ("performance efficiency", "product memory usage <= 512 MB"), ("performance efficiency", "add throughput >= 0.5 requests/s"),
       ("maintainability", "source size <= 5 MB")]
UNMEASURED = [("reliability", "availability >= 99.9 %"),
              *(("security", f"open findings of class {n} {'x' * 60} <= 0 count") for n in range(22))]


def merged(f):
    f.worker("integration")                       # the merge tree is verified; its targets are not measured yet
    first = f.worker("integration")
    f.worker("phase2")
    return first, f.worker("integration")


@needs_grader
def test_measured_targets_pass_the_design_the_verifier_and_the_merge_and_unmeasured_ones_are_listed_unverifiable(flow, monkeypatch):  # noqa: F811
    """The MET targets were approved before the design: P07 and T12 accept their obligations only because the gate measures
    them. The others were approved after the design was accepted (P07 refuses a design that verifies one)."""
    f = flow(nfrs=MET, late_nfrs=UNMEASURED)
    (refused,) = f.verify()                       # the signed check is the first to refuse a criterion that no obligation verifies
    assert refused["action"] == "WAITING" and "no obligation of the design verifies it" in refused["reason"]
    monkeypatch.setattr("asmh.verify.build_jobs.methods_problem", lambda *_a, **_kw: None)       # from here the merge gate stands alone
    assert f.verify()[0]["action"] == "T12"
    (waiting,), (done,) = merged(f)
    assert waiting["action"] == "WAITING" and "is not measured on this tree yet" in waiting["reason"]
    assert done["action"] == "AUTHORISED", done
    (ev,) = f.gate_items("QLT-1")
    (q,) = f.rows("quality_evaluation")
    assert ev["result"]["outcome"] == "UNVERIFIABLE" == q["verdict"]
    assert q["digest"] in ev["result"]["details"] and q["digest"] == record_digest(
        {k: q[k] for k in ("project_id", "merge_request", "attempt", "commit", "tree", "suite", "rules", "verdict", "targets")})
    rows = {r["target"]: r for r in q["targets"]}
    assert sorted(rows) == sorted(f.nfrs + f.late_nfrs)
    assert all(r["check"]["kind"] and r["check"]["ref"] and r["set_at"] for r in rows.values())
    speed, cycles, memory, pace, size = (rows[r] for r in f.nfrs)
    assert {rows[r]["verdict"] for r in f.nfrs} == {"PASS"}, rows
    assert 1 < memory["measured"] < 512 and "whole sandbox" in memory["why"]
    assert pace["measured"] > 0.5 and "one client" in pace["why"]
    archive = subprocess.run(["git", "-C", str(f.host.repo), "archive", q["tree"]], capture_output=True, check=True).stdout
    assert size["measured"] * 10 ** 6 == sum(m.size for m in tarfile.open(fileobj=io.BytesIO(archive)))
    assert speed["measured"] > 0 and "TO-ADD" in speed["measurement_ref"]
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
def test_a_verification_under_other_approvals_is_made_again_a_bounded_number_of_times(flow, monkeypatch):  # noqa: F811
    """P2-IR03: numbers measured before the approvals changed do not let the tree merge. It is verified again; what never settles goes to the owner."""
    f = flow(nfrs=[("performance efficiency", "p95 add latency <= 5000 ms")])
    assert f.verify()[0]["action"] == "T12"
    gates = f.p.cp.phase2.gates
    f.worker("integration")
    f.worker("phase2")
    (first,) = f.rows("quality_evaluation")
    mr = f.request()
    assert first["verdict"] == "PASS" and gates.outdated(f.p.prj, mr.id) is None and not gates.unmet(f.p.prj, first["tree"], f.task, mr.id)
    with monkeypatch.context() as mp:                                                # each kind of input has its own reason
        mp.setattr(gates, "_in_force", lambda _project: lambda _obligation: [("another", "test")])
        assert "with other protected tests of" in gates.outdated(f.p.prj, mr.id)
    with monkeypatch.context() as mp:
        mp.setattr(gates.composed[f.p.prj]["environment"], "current_digest", lambda: "sha256:" + "0" * 64, raising=False)
        assert "in another environment" in gates.outdated(f.p.prj, mr.id)
    now = ["sha256:" + "1" * 64]
    monkeypatch.setattr(gates, "approved_inputs", lambda _view, _project: now[0])
    assert "before the approved design or requirements changed" in gates.outdated(f.p.prj, mr.id)
    assert "QUALITY_NOT_MEASURED" in {r.code for r in gates.unmet(f.p.prj, first["tree"], f.task, mr.id)}
    (again,) = f.worker("integration")
    assert f.request().integration.attempt_id != mr.integration.attempt_id and f.request().intent is None, again
    f.worker("phase2")
    assert len(f.rows("quality_evaluation")) == 2 and not gates.unmet(f.p.prj, first["tree"], f.task, mr.id)
    now[0] = "sha256:" + "2" * 64
    f.worker("integration")
    third = f.request().integration.attempt_id
    now[0] = "sha256:" + "3" * 64
    (stop,) = f.worker("integration")
    assert stop["action"] == "WAITING" and "verified 3 times on this target revision" in stop["reason"] and f.request().integration.attempt_id == third, stop


@needs_grader
@pytest.mark.parametrize("target", ["max response time <= 0.000001 s", "python modules <= 1 count",
                                    "peak memory <= 1 MB", "add throughput >= 1000000 requests/s", "source size <= 10 bytes"])
def test_a_missed_target_refuses_the_merge_although_every_test_passes(flow, target):  # noqa: F811
    f = flow(nfrs=[("performance efficiency", target)])
    assert f.verify()[0]["action"] == "T12"
    _, (out,) = merged(f)
    (q,) = f.rows("quality_evaluation")
    assert q["verdict"] == "FAIL" and f.gate_items("QLT-1")[0]["result"]["outcome"] == "FAIL"
    assert out["action"] == "RETURNED_TO_PLANNING" and f"target {f.nfrs[0]} is FAIL" in str(out), out


@needs_grader
def test_where_only_the_service_signs_a_merge_waits_for_its_evaluation(flow):  # noqa: F811
    """With the verification controller's service this plane has no signer. What it finds itself is no evidence (DEC28B-03): the merge waits, with the
    service's own reason, until the service's signed evaluation of exactly this tree is stored."""
    f = flow(nfrs=[("performance efficiency", "p95 add latency <= 5000 ms")])
    ports = f.p.cp.phase2.gates.composed[f.p.prj]
    signs = ports["publisher"]
    ports["publisher"] = pub = copy.copy(signs)
    pub.producer = None
    assert f.verify()[0]["action"] == "T12"
    f.worker("integration")

    def held():
        acts = f.worker("phase2")
        assert not [a for a in acts if a["action"] in ("ERROR", "GATE_EVIDENCE")] and not f.gate_items("QLT-1"), acts
        (a,) = f.worker("integration")
        assert a["action"] == "WAITING" and "signed no evaluation of this tree" in str(a), a
        return str(a)
    held()                                                           # nothing here can ask the service

    def no(**_what):
        raise PolicyDenied("the candidate was never shown to this service")
    pub.publish_gate = no
    assert "the candidate was never shown to this service" in held()
    asked = []

    def service(*, gate, commit, tree, other, environment_digest, about, outcome="PASS", **_what):
        """What asmh/verify/controller_gates.py answers for ITEMS of this gate, signed with this trial's key."""
        asked.append((gate, tree, other))
        with f.p.store.read() as u:
            suites = f.p.cp.phase2.gates.suites(ReadView(u), f.p.prj, f.p.listing("record:merge_request")[0].entity_id)
        name = {"ARCHITECTURE": "asmh-architecture-checks", "QUALITY": "asmh-quality-targets"}[gate]
        items = {"ARCHITECTURE": ("ARC-1", "ARC-3"), "QUALITY": ("QLT-1",)}[gate]
        ids = [signs.store.append_evidence(signs.producer.produce(signs.tree_record(
            scope="GATE_ITEM", commit=commit, tree=tree, outcome=outcome, suite={"suite_id": name, "digest": suites[name]}, environment_digest=environment_digest,
            details="measured", logs_digest="sha256:" + "0" * 64, gate_item={"gate": gate, "item": i}))) for i in items]
        rows = [{"target": f.nfrs[0], "verdict": outcome, "why": "measured", "measured": 1.0}] if gate == "QUALITY" else []
        return {"evidence": ids, "outcomes": {i: outcome for i in items}, "value": {"verdict": outcome, "rows": rows} if gate == "QUALITY" else {"results": []}}
    pub.publish_gate = service
    acts = f.worker("phase2")
    assert {a["item"] for a in acts if a["action"] == "GATE_EVIDENCE"} >= {"ARC-1", "ARC-3", "QLT-1"}, acts
    (mr,) = f.p.listing("record:merge_request")
    assert {(t, o) for _g, t, o in asked} == {(mr.data["integration"]["record"]["tree"], mr.data["integration"]["record"]["target_revision"])}
    assert not f.rows("gate_statement")                              # nothing unsigned beside it
    (done,) = f.worker("integration")
    assert done["action"] == "AUTHORISED", done


@needs_grader
def test_the_design_is_refused_for_a_target_nothing_measures(flow, monkeypatch):  # noqa: F811
    """CR-0090: its author is told once and may show the same criterion another way; the same design again stops at its gate."""
    design, told = IF.accepted_design, []

    def again(*args, **kw):
        try:
            return design(*args, **kw)
        except ValidationError as e:
            told.append(str(e))
            return design(*args, **kw)
    monkeypatch.setattr(IF, "accepted_design", again)
    with pytest.raises(PreconditionFailed) as e:
        flow(nfrs=[("reliability", "availability >= 99.9 %")])
    assert len(told) == 1 and "needs a measurement harness" in told[0] and "Never leave the criterion out" in told[0]
    assert "needs a measurement harness" in str(e.value.extensions["failed"])


@pytest.mark.parametrize("target,how", [
    ("p95 add latency <= 5000 ms", "RESPONSE_TIME"), ("latency < 1 s", "RESPONSE_TIME"), ("import cycles <= 0 count", "TREE"),
    ("peak memory <= 64 MiB", "MEMORY"), ("memory >= 1 MB", None), ("memory leak <= 1 MB", None), ("memory <= 5 ms", None),
    ("memory usage under load <= 5 MB", None), ("add throughput >= 50 requests/s", "THROUGHPUT"), ("throughput >= 50 rps", "THROUGHPUT"),
    ("throughput <= 50 rps", None), ("concurrent throughput >= 50 rps", None), ("throughput >= 50 MB", None),
    ("source size <= 2 MB", "TREE"), ("files >= 1 count", "TREE"), ("package size <= 2 MB", None),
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


def seen(ms=(10.0, 30.0), answered=None, span=100.0, mem=50_000_000):
    return {"latency_ms": list(ms), "peak_memory_bytes": mem,
            "load": {"answered": len(ms) if answered is None else answered, "span_ms": span, "max_ms": max(ms)}}


@pytest.mark.parametrize("target,rows,want", [
    (("memory", "<=", "MB"), [seen(), seen(mem=70_000_000)], 70.0), (("memory", "<=", "MiB"), [seen(mem=1024 ** 2)], 1.0),
    (("memory", "<=", "MB"), [seen(), seen(mem=None)], None), (("memory", "<=", "MB"), [], None), (("memory", "<=", "MB"), [seen(mem=0)], None),
    (("throughput", ">=", "requests/s"), [seen()], 20.0), (("throughput", ">=", "requests/s"), [seen(span=20.0)], pytest.approx(1000 / 30)),
    (("throughput", ">=", "requests/minute"), [seen([5.0] * 25, span=1000.0)], 1500.0),
    (("throughput", ">=", "requests/s"), [seen([5.0] * 25, answered=5, span=1000.0)], 5.0),
    (("throughput", ">=", "requests/s"), [seen(), {}], None), (("throughput", ">=", "requests/s"), [seen(answered=0)], None),
    (("latency", "<=", "ms"), [seen(), None], None), (("latency", "<=", "ms"), [seen()], 30.0)])
def test_a_run_shows_the_safe_side_of_a_bound_and_a_part_of_the_observations_shows_nothing(target, rows, want):
    metric, op, unit = target
    value, why = of_run(metric, op, unit, rows)
    assert value == want and why


def test_answers_that_failed_on_the_server_carry_no_throughput():
    ex = [{"status": s, "ms": 10.0, "start_ms": i * 20.0} for i, s in enumerate((200, 404, 500, 503))]
    assert measured(ex) == {"latency_ms": [10.0] * 4, "load": {"answered": 2, "span_ms": 70.0, "max_ms": 10.0}}
    assert measured([{**ex[0], "ms": None}])["load"] is None and measured(ex[2:])["load"] is None


def test_a_microvm_states_its_whole_memory_from_the_host_and_an_ended_one_none():
    p = subprocess.Popen([sys.executable, "-c", "x = bytearray(60_000_000); print(1, flush=True); input()"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE)
    try:
        p.stdout.readline()
        assert 60_000_000 < peak_memory_of(p) < 200_000_000
    finally:
        p.kill()
        p.communicate()
    assert peak_memory_of(p) is None


def test_other_metrics_and_units_are_no_response_time():
    assert latency("latency", "requests", [1.0]) is None and latency("availability", "%", [1.0]) is None
    assert latency(None, "ms", [1.0]) is None
