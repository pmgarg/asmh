"""Checkpoint 22 full review, area runtime (F-runtime-01, 03, 04, 05, 06, 07): regression tests on the composed
plane (memory and sqlite stores). Each asserts the corrected behaviour; on the unfixed code each fails (recorded in
the checkpoint 22 fix report)."""
from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict, ValidationError, thaw
from asmh.policy.api import HumanToken, openapi
from tests.dev.k1_support import BUNDLE, BUNDLE_DIGEST, POLICY_BUNDLE
from tests.dev.test_integration_flow import (OWNER, RUN_KEYS, AllowAll, Platform, _b2_call, run_task,
                                             to_implementation, to_requirements)
from tests.dev.test_req_proposals import ctx, draft_body, p, report, store  # noqa: F401 (fixtures)

ALL = frozenset(openapi()["x-asmh-roles"])


def _owner_api(p):
    return p.cp.api(verify_token=lambda b: HumanToken(OWNER["id"], ALL, {p.prj: ALL}))


def _spec_submit(p, rid, ref, key):
    return _owner_api(p).handle("POST", f"/v1/projects/{p.prj}/spec/submit",
                                headers={"Authorization": "Bearer t", "Idempotency-Key": key},
                                body={"requirement_versions": [{"id": rid, "version": 1}],
                                      "elicitation_report": dict(ref)})


def _blocked_draft(p):
    elic = to_requirements(p).entity_id
    amb = {"id": "AMB-1", "text": "approve or auto-approve?", "severity": "BLOCKING", "affects": [], "status": "OPEN"}
    rep = report(p.prj, ambiguities=[amb])
    rep["validation_outcome"] = "BLOCKED"
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": rep}, key="er1"))
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    return rid, thaw(p.proj("requirement", rid).data)


# ------------------------------------------------------------------------------------------- F-runtime-01 (P1)
def test_k4_spec_submit_refuses_a_requirement_with_an_open_blocking_ambiguity(p):
    rid, d = _blocked_draft(p)
    assert d["blocking_ambiguity"] is True
    r = _spec_submit(p, rid, d["elicitation_report"], "spec-submit-0001")
    after = p.proj("requirement", rid)
    assert r.status == 400 and "BLOCKING" in str(r.body), r.body
    assert after.state == "DRAFT" and after.data.get("blocking_ambiguity") is True
    with p.cp.store.read() as u:
        assert not [a for a in u.projections.list("approval") if a.data.get("kind") == "SPEC"]


def test_k4_spec_submit_refuses_a_report_other_than_the_linked_one(p):
    elic = to_requirements(p).entity_id
    p.c["elicitation_report.submit"](ctx(p, elic, "elicitation_report.submit", {"report": report(p.prj)}, key="er1"))
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body(), key="d1"))["id"]
    link = thaw(p.proj("requirement", rid).data)["elicitation_report"]
    r = _spec_submit(p, rid, {**link, "digest": "sha256:" + "e" * 64}, "spec-submit-0002")
    assert r.status == 400 and "linked" in str(r.body), r.body
    assert p.proj("requirement", rid).state == "DRAFT"
    # positive control: the linked report, with no BLOCKING ambiguity, reaches SPEC approval on the same path
    r = _spec_submit(p, rid, link, "spec-submit-0003")
    assert r.status == 200 and p.proj("requirement", rid).state == "PROPOSED", r.body


def test_submit_spec_never_lowers_a_recorded_blocking_ambiguity_from_a_caller_report(p):
    rid, d = _blocked_draft(p)
    review = p.req.attached_review(rid)
    with pytest.raises(ValidationError, match="linked|BLOCKING"):
        p.req.submit_spec(rid, review=review, elicitation_report=report(p.prj), idempotency_key="s1")
    with pytest.raises(ValidationError, match="BLOCKING"):
        p.req.submit_spec(rid, review=review, elicitation_report=None, idempotency_key="s2")
    after = p.proj("requirement", rid)
    assert after.state == "DRAFT" and after.data.get("blocking_ambiguity") is True


# ------------------------------------------------------------------------------------------- F-runtime-03 (P2)
def _b2(p):
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    return impl, run, tok, bearer, p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE,
                                                      run_identity=ids)


def _events_since(p, n0):
    with p.cp.store.read() as u:
        return u.events.since(n0)


def test_a_malformed_run_result_is_recorded_and_fails_the_run_output_invalid(store):  # noqa: F811
    p = Platform(store)
    impl, run, tok, bearer, b2 = _b2(p)
    with p.cp.store.read() as u:
        n0 = u.events.last_seq()
    r = _b2_call(p, b2, "result", run, bearer, {"task_id": impl, "status": "COMPLETED", "bogus": 1})
    assert r.status == 400 and r.body.get("failure_class") == "OUTPUT_INVALID"
    assert p.state("execution_run", run) == "FAILED"                      # FR-RT-08: the run is marked failed
    new = _events_since(p, n0)
    failed = [e for e in new if e.type == "run.transitioned" and e.subject_id == run
              and thaw(e.payload)["command"]["payload"].get("failure", {}).get("class") == "OUTPUT_INVALID"
              and thaw(e.payload)["command"]["payload"].get("issues")]           # the schema error, recorded
    rejected = [e for e in new if e.type == "request.rejected" and e.subject_id == run]
    assert failed, [(e.type, e.subject_id, dict(e.payload)) for e in new]
    assert rejected and "OUTPUT_INVALID" in str(rejected[0].payload)          # the schema error is recorded
    assert p.state("task", impl) in ("FAILED_RETRYABLE", "FAILED_TERMINAL")
    # a later valid result on the failed run changes nothing
    r2 = _b2_call(p, b2, "result", run, bearer, {"task_id": impl, "status": "COMPLETED", "bogus": 2})
    assert r2.status in (400, 409) and p.state("execution_run", run) == "FAILED"


def test_a_result_for_another_task_fails_the_run_output_invalid(store):  # noqa: F811
    p = Platform(store)
    impl, run, tok, bearer, b2 = _b2(p)
    r = _b2_call(p, b2, "result", run, bearer, {"task_id": "tsk_01J00000000000000000000009", "status": "FAILED",
                                               "failure": {"class": "UNKNOWN", "detail": "x"}})
    assert r.status == 400 and r.body.get("failure_class") == "OUTPUT_INVALID"
    assert p.state("execution_run", run) == "FAILED"


def test_a_stale_b2_request_is_logged_as_an_event(store):  # noqa: F811
    p = Platform(store)
    impl, run, tok, bearer, b2 = _b2(p)
    with p.cp.store.read() as u:
        n0 = u.events.last_seq()
    r = _b2_call(p, b2, "heartbeat", run, bearer, {"ts": p.clock.iso()}, token=tok + 7)
    assert r.status == 409 and r.body.get("reason") == "STALE_FENCING_TOKEN"
    rej = [e for e in _events_since(p, n0) if e.type == "request.rejected" and e.subject_id == run]
    assert rej and "STALE_FENCING_TOKEN" in str(rej[0].payload)
    assert p.state("execution_run", run) == "RUNNING"                     # a stale request changes nothing else


# ------------------------------------------------------------------------------------------- F-runtime-04 (P2)
def test_a_crash_after_t07_leaves_a_recorded_consultation_whose_ask_the_maintenance_sweep_requests(p):
    elic = to_requirements(p).entity_id
    rid = p.c["requirement.draft"](ctx(p, elic, "requirement.draft", draft_body()))["id"]
    run_task(p, elic)
    run_id = p.proj("task", elic).data["current_run_id"]
    p.cp.checkpoints.write(run_id=run_id, context_bundle_digest="sha256:" + "c" * 64)
    crit_id = thaw(p.proj("requirement", rid).data)["criteria"][0]
    q = {"requirement_ref": {"id": rid, "version": 1}, "criterion_ref": crit_id,
         "question": "Can a manager approve their own expense?", "options": ["no", "yes"], "blocking": True}
    real = p.req.task_ask                    # RUN-05: the plane requests the ASK

    def crash(*a, **k):
        raise RuntimeError("approval service unavailable after T07 committed")
    p.req.task_ask = crash
    with pytest.raises(RuntimeError):
        p.c["consultation.request"](ctx(p, elic, "consultation.request", q, key="q1"))
    p.req.task_ask = real
    t = p.proj("task", elic)
    cons = thaw(t.data).get("consultations") or {}
    assert t.state == "SUSPENDED" and len(cons) == 1, (t.state, cons)    # the question is never lost
    (cid, rec), = cons.items()
    assert rec["status"] == "OPEN" and not rec.get("approval")
    jobs = p.cp.maintenance(p.prj)
    out = jobs.run_due()
    assert out.get("consultation_ask") == "RAN", out
    rec = thaw(p.proj("task", elic).data)["consultations"][cid]
    with p.cp.store.read() as u:
        asks = [a for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]
    assert rec.get("approval") and [a.entity_id for a in asks] == [rec["approval"]]
    # idempotent: a second sweep requests nothing more
    p.req.ensure_consultation_asks(p.prj)
    with p.cp.store.read() as u:
        assert len([a for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]) == 1


def test_a_crash_between_the_ask_request_and_its_record_is_not_requested_twice(p):
    elic = to_requirements(p).entity_id
    run_task(p, elic)
    run_id = p.proj("task", elic).data["current_run_id"]
    p.cp.checkpoints.write(run_id=run_id, context_bundle_digest="sha256:" + "c" * 64)
    q = {"question": "Which currency?", "options": ["EUR", "USD"], "blocking": True}
    real_put = p.req._put
    calls = {"n": 0}

    def crash_put(machine, eid, data, note):
        if note == "consultation ASK recorded":
            calls["n"] += 1
            raise RuntimeError("crash after the ASK was requested")
        return real_put(machine, eid, data, note)
    p.req._put = crash_put
    with pytest.raises(RuntimeError):
        p.c["consultation.request"](ctx(p, elic, "consultation.request", q, key="q2"))
    p.req._put = real_put
    assert calls["n"] == 1 and p.proj("task", elic).state == "SUSPENDED"
    p.req.ensure_consultation_asks(p.prj)
    with p.cp.store.read() as u:
        asks = [a.entity_id for a in u.projections.list("approval") if a.data.get("kind") == "ASK"]
    (rec,) = thaw(p.proj("task", elic).data)["consultations"].values()
    assert len(asks) == 1 and rec["approval"] == asks[0]


# ------------------------------------------------------------------------------------------- F-runtime-05 (P2)
def test_context_bundles_survive_a_process_restart(tmp_path):
    from asmh.context.api import BundleStore
    d = tmp_path / "bundles"
    before = BundleStore(directory=d)
    ref = before.put(SimpleNamespace(blob=BUNDLE, digest=BUNDLE_DIGEST, ref="bundle/1"))
    after = BundleStore(directory=d)                     # the same plane after a process restart
    assert after.find(BUNDLE_DIGEST) == ref and after.resolve(ref) == BUNDLE
    # a tampered file is never served
    (f,) = [x for x in d.iterdir() if not x.name.endswith(".ref")]
    f.write_bytes(BUNDLE + b" ")
    again = BundleStore(directory=d)
    assert again.find(BUNDLE_DIGEST) is None
    with pytest.raises(Exception):
        again.resolve(ref)


def test_pi_trial_keeps_its_context_bundles_under_its_root(tmp_path):
    from asmh.adapters.trial import PiTrial
    from tests.dev.test_runflow import PROFILE
    t = PiTrial(root=tmp_path / "pi", model_profiles=[PROFILE], require_qualification=False, probe=False)
    try:
        t.bundles.put(SimpleNamespace(blob=BUNDLE, digest=BUNDLE_DIGEST, ref="bundle/1"))
        t2 = PiTrial(root=tmp_path / "pi", model_profiles=[PROFILE], require_qualification=False, probe=False)
        try:
            assert t2.bundles.find(BUNDLE_DIGEST) == "bundle/1"
        finally:
            t2.close()
    finally:
        t.close()


# ------------------------------------------------------------------------------------------- F-runtime-06 (P3)
PROJECT = {"name": "p", "scope": "s", "kind": "GREENFIELD", "risk_class": "LOW", "profile_ids": ["web"],
           "owners": ["olivia"]}
HDR = {"Authorization": "Bearer t", "Idempotency-Key": "create-project-0001"}


def _projects(p):
    with p.cp.store.read() as u:
        return [x.entity_id for x in u.projections.list("project") if x.data.get("name") == "p"]


def test_a_k4_retry_after_a_restart_replays_the_first_answer(store):  # noqa: F811
    p = Platform(store)
    api = lambda: p.cp.api(verify_token=lambda b: HumanToken("olivia", ALL, {}))     # noqa: E731
    r1 = api().handle("POST", "/v1/projects", headers=HDR, body=PROJECT)
    r2 = api().handle("POST", "/v1/projects", headers=HDR, body=PROJECT)          # a new API object: a restart
    assert r1.status == 201 and r2.status == 201 and r2.body.get("id") == r1.body.get("id")
    assert r2.headers.get("Idempotent-Replay") == "true" and len(_projects(p)) == 1
    r3 = api().handle("POST", "/v1/projects", headers=HDR, body={**PROJECT, "scope": "other"})
    assert r3.status == 409 and len(_projects(p)) == 1


def test_concurrent_deliveries_of_one_k4_key_run_the_handler_once(store):  # noqa: F811
    p = Platform(store)
    api = p.cp.api(verify_token=lambda b: HumanToken("olivia", ALL, {}))
    real = p.cp.engine.create
    gate = threading.Barrier(2)

    def slow_create(*a, **k):
        try:
            gate.wait(timeout=1)
        except threading.BrokenBarrierError:
            pass
        return real(*a, **k)
    p.cp.engine.create = slow_create
    out = []
    ts = [threading.Thread(target=lambda: out.append(api.handle("POST", "/v1/projects", headers=HDR, body=PROJECT)))
          for _ in range(2)]
    [t.start() for t in ts]
    [t.join(10) for t in ts]
    assert sorted(r.status for r in out) == [201, 201] and len(_projects(p)) == 1


# ------------------------------------------------------------------------------------------- F-runtime-07 (P3)
def _profile(over):
    import json
    from pathlib import Path
    d = json.loads((Path(__file__).resolve().parents[2]
                    / "asmh/schemas/examples/artifacts/model-profile/valid-min.json").read_text())
    d.update(over)
    return d


def test_the_context_bundle_is_built_against_the_routed_model_s_pinned_profile():
    from asmh.adapters.trial import context_model_port
    from asmh.router.api import ModelProfiles
    a = {"provider": "anthropic", "model_id": "model-a", "model_version": "1", "data_class_permissions": ["SPEC"]}
    b = {"provider": "anthropic", "model_id": "model-b", "model_version": "2", "data_class_permissions": ["SOURCE_CODE"]}
    from asmh.core.api import new_id
    pa, pb = new_id("art"), new_id("art")
    profiles = ModelProfiles({pa: _profile(a), pb: _profile(b)})
    routed = {"PLANNING": ({k: a[k] for k in ("provider", "model_id", "model_version")}, pa),
              "IMPLEMENTATION": ({k: b[k] for k in ("provider", "model_id", "model_version")}, pb)}
    port = context_model_port(lambda t: routed[t["kind"]], profiles, a)          # bind-time document: model a
    m, doc = port({"kind": "IMPLEMENTATION"})
    assert m["model_id"] == "model-b" and doc["model_id"] == "model-b"
    assert doc["data_class_permissions"] == ["SOURCE_CODE"]
    with pytest.raises((ValidationError, Conflict)):
        context_model_port(lambda t: (routed["PLANNING"][0], new_id("art")), profiles, a)({"kind": "PLANNING"})
    # without a profile store the bind-time document is the only profile (a fixed model port)
    assert context_model_port(lambda t: routed["PLANNING"], None, a)({"kind": "PLANNING"})[1] == a
