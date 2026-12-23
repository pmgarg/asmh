"""Checkpoint 24 round 2: the acceptance clauses stated "across the eval suite" (design/baseline/09-acceptance-tests.md)
on the $0 eval suite: the phase 1 trial project driven by the conductor on C's REAL runtime (PiTrial: a Pi container
per run, B's sandbox manager and K6 decisions, the budgeted model gateway, the run endpoints) with the scripted model
as the only double. The audit is the production one (asmh.evals.suite_audit), composed by default by the Conductor
when its launcher carries the runtime's telemetry collector (PiTrial.bind composes it by default).

* AT-FR-CP-07: every run's gateway billing (usage) records reconcile with the budget ledger's settled model spend
  within 1%, the project and suite totals too, and no reservation of an ended run is left open;
* AT-FR-RT-09 / AT-NFR-OB-01: every run of the suite has a complete trace (one tree per task, the run under the task
  root, every required attribute, model calls traced);
* AT-NFR-PF-02: the trace analysis puts control-plane time under 10% of run wall time over the suite;
* AT-FR-DT-02: for every delivered digest (phase 1: the verified merged commit; release and deployment start in phase
  4) the backward query reaches exactly the approved requirement versions, and every MANDATORY requirement's
  criteria reach CURRENT PASS evidence.

The real eval suite (the registered corpus run with real models) is the owner's paid run; the same audit is composed
into it (QualifiedTrialRunner's conductor) and its result is in each TrialRecord.audit.

Trust anchors (owner rule): the audit reads committed records written by the gateway (usage), A's ledger
(reservations), B's trace deriver/validator (links) and B's signed evidence store (EVIDENCE node versions), and the
spans the collector stored with identity re-stamped from the authenticated run. Probes below: ABSENT (no spans at
all), EMPTY (a run with no trace), OLDER COPY (an approves link to a since revoked SPEC approval),
ALTERED WITH ITS OWN METADATA (a usage record whose cost is changed together with its record), ALTERNATE PATH (a span
reported for another task's run is re-stamped and cannot complete it)."""
from __future__ import annotations

import json
import pytest

from asmh.core.api import InMemoryStateStore, thaw
from asmh.evals.suite_audit import project_audit, suite_audit
from tests.dev import test_integration_flow as F
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence  # noqa: F401 (fixture)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader


@needs_grader
def test_at_eval_suite_clauses_hold_on_the_scripted_suite(evidence, base_registry, tmp_path, pi_image):  # noqa: F811
    """Proves AT-FR-CP-07, AT-FR-RT-09, AT-NFR-OB-01, AT-NFR-PF-02 and AT-FR-DT-02 (the eval-suite clauses, each as
    stated in the module docstring) on the $0 eval suite run on the real runtime; then the probes."""
    p, rec, op, rt = F.trial(InMemoryStateStore(), evidence=evidence, rounds=400, work=tmp_path / "w", merges=True,
                             policy_registry=base_registry, pi=True)
    if rec.outcome != "DONE":                        # diagnosis of a non-DONE suite: every task, run and pending effect
        with p.store.read() as u:
            diag = {"tasks": {t.entity_id: (t.data.get("kind"), t.state, t.data.get("current_run_id"))
                              for t in u.projections.list("task") if t.data.get("project_id") == p.prj},
                    "runs": {r.entity_id: (r.state, str(r.data.get("error") or r.data.get("failure") or "")[:300])
                             for r in u.projections.list("execution_run") if r.data.get("project_id") == p.prj},
                    "outbox": [(i.effect, i.state, i.attempts, (i.last_error or "")[:300])
                               for i in u.outbox.items() if i.state != "DONE"][-20:]}
        raise AssertionError(json.dumps({"outcome": rec.outcome, "blockers": rec.blockers, "errors": rec.errors[-10:],
                                         **diag}, default=str)[:20000])
    a = rec.audit                                   # composed by default: the conductor audited the project at its end
    assert a is not None and a.get("error") is None, a
    with p.store.read() as u:
        runs = [r for r in u.projections.list("execution_run") if r.data.get("project_id") == p.prj]
    started = [r for r in runs if r.state not in ("REQUESTED", "NEGOTIATING", "REJECTED")]
    assert len(started) >= 7 and a["trace"]["runs"] == len(started), (a["trace"], [r.state for r in runs])
    # AT-FR-CP-07: per run and in total within 1%, with real spend booked on every run that called the model
    led = a["ledger"]
    assert led["ok"], led["problems"]
    assert all(r["calls"] > 0 and r["ok"] for r in led["runs"].values()), led["runs"]
    assert led["ledger_usd"] > 0 and led["relative_diff"] <= 0.01, led  # AT-FR-CP-07: POSITIVE scripted-suite-ledger-reconciles-within-one-percent
    # AT-FR-RT-09 / AT-NFR-OB-01
    assert a["trace"]["ok"], a["trace"]["problems"]  # AT-FR-RT-09: POSITIVE scripted-suite-every-run-has-a-complete-trace  # AT-NFR-OB-01: POSITIVE scripted-suite-trace-completeness-holds
    # AT-NFR-PF-02
    assert a["overhead"]["ok"] and a["overhead"]["ratio"] < 0.10, {k: v for k, v in a["overhead"].items() if k != "runs"}  # AT-NFR-PF-02: POSITIVE scripted-suite-control-plane-share-under-ten-percent
    # AT-FR-DT-02
    th = a["thread"]
    assert th["ok"], th["problems"]
    assert th["delivered"] and all(th["reached"][c] for c in th["delivered"]), th  # AT-FR-DT-02: POSITIVE scripted-suite-backward-query-reaches-approved-requirements
    assert th["mandatory"], "the trial's spec has MANDATORY requirements"
    s = suite_audit([a])
    assert s["ok"] and s["projects"] == 1 and s["runs"] == len(started), s["problems"]

    spans = list(rt.trial.telemetry.spans)
    # ---- probes (trust anchors) --------------------------------------------------------------------------------
    # ABSENT: no spans at all -> every run's trace is missing, overhead cannot be computed
    none = project_audit(p.cp, p.prj, spans=[])
    assert not none["trace"]["ok"] and not none["overhead"]["ok"] and none["ledger"]["ok"]  # AT-NFR-PF-02: NEGATIVE no-spans-control-plane-share-not-measurable
    # EMPTY: one run's spans dropped -> that run's trace is incomplete
    one = sorted(a["ledger"]["runs"])[0]
    dropped = project_audit(p.cp, p.prj, spans=[x for x in spans if x.attributes.get("asmh.run_id") != one])
    assert any(one in q for q in dropped["trace"]["problems"]), dropped["trace"]["problems"]  # AT-FR-RT-09: NEGATIVE run-with-spans-dropped-has-incomplete-trace  # AT-NFR-OB-01: NEGATIVE dropped-run-spans-fail-trace-completeness
    # ALTERNATE PATH: another run's spans re-sent claiming the dropped run's identity are re-stamped by the collector
    # with the identity of the run they were authenticated for, so they never complete the dropped run's trace
    from asmh.api.api import Collector
    other = sorted(a["ledger"]["runs"])[1]
    other_task = next(x.attributes["asmh.task_id"] for x in spans if x.attributes.get("asmh.run_id") == other)
    col = Collector(pricing=lambda m: (1.0, 1.0, 1.0, 1.0))
    col.ingest(p.prj, other_task, other, [
        {"name": x.name, "span_id": x.span_id, "parent_id": None if x.name == "asmh.run" else x.parent_id,
         "start": x.start_ns / 1e9, "end": x.end_ns / 1e9,
         "attributes": {**x.attributes, "asmh.run_id": one}}
        for x in spans if x.attributes.get("asmh.run_id") == other and x.name != "asmh.task"])
    claimed = project_audit(p.cp, p.prj, spans=[x for x in spans if x.attributes.get("asmh.run_id") != one]
                            + [x for x in col.spans if x.name != "asmh.task"])
    assert any(one in q for q in claimed["trace"]["problems"]), claimed["trace"]["problems"]
    # ... and re-sent for the run they were authenticated for, they make two run spans there: not a measurable trace
    assert not claimed["trace"]["ok"] and not claimed["overhead"]["runs"][other]["ok"], claimed["overhead"]["runs"][other]
    assert all(x.attributes.get("asmh.run_id") == other for x in col.spans if x.name != "asmh.task")
    # ALTERED WITH ITS OWN METADATA: a usage record rewritten (cost and its record together) no longer reconciles
    with p.store.read() as u:
        usage = [x for x in u.projections.list("record:usage_record") if x.data.get("project_id") == p.prj]
    victim = usage[0]
    data = {**thaw(victim.data), "cost_usd": float(victim.data["cost_usd"]) * 3 + 0.01}
    p.eng.put_record("usage_record", victim.entity_id, data, project_id=p.prj,
                     actor={"id": "asmh-model-gateway", "kind": "service"}, idempotency_key="probe-altered",
                     expected_version=victim.version)
    altered = project_audit(p.cp, p.prj, spans=spans)
    assert not altered["ledger"]["ok"] and any(victim.data["run_id"] in q for q in altered["ledger"]["problems"])  # AT-FR-CP-07: NEGATIVE altered-usage-record-fails-suite-reconciliation
    assert not suite_audit([altered])["ok"]
    # OLDER COPY: the validated approves link names the SPEC approval at the version it had when GRANTED; once the
    # owner revokes it (A05: a new version of the approval record) that older copy approves nothing, and the backward
    # query misses the requirement version it approved
    with p.store.read() as u:
        spec = [x for x in u.projections.list("approval") if x.data.get("project_id") == p.prj
                and x.data.get("kind") == "SPEC" and x.state == "GRANTED"]
    assert spec, "the trial's requirements were approved by SPEC grants"
    p.approvals.revoke(spec[0].entity_id, F.OWNER)
    stale = project_audit(p.cp, p.prj, spans=spans)
    assert not stale["thread"]["ok"], stale["thread"]  # AT-FR-DT-02: NEGATIVE revoked-spec-approval-breaks-backward-query
    # and an empty suite proves nothing
    assert not suite_audit([])["ok"]
