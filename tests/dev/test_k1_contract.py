"""K1 contract tests (S1.6.1; K1 s11; AT-FR-RT-01, -04 to -08): schema round-trip of every operation, refusal of a
start request missing any field, idempotent start under duplicate dispatch, stale-token rejection, cancel within the
deadline (real process group), forced cancel after the deadline, resume both outcomes, restart from a checkpoint,
malformed-result rejection (including fuzzed results), and the adapter manager's single-owner dispatch."""
import copy
import json
import threading
from datetime import timedelta

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from asmh.adapters.api import (OPS, STALE_DROP, AdapterManager, RunEndpoints, message_issues, resume_idempotency_key,
                               start_idempotency_key, validate_message)
from asmh.core.api import InMemoryStateStore
from asmh.core.interfaces import Conflict, ValidationError, new_id
from asmh.schemas import k5
from tests.dev.k1_support import (ARTIFACT_BODY, BUNDLE_DIGEST, COMMIT, DIGEST, Clock, Decider, ProcessAdapter, Runs, Sandbox, Sink,
                                  declaration, group_alive, header, permission, run_result, start_request, ts)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def adapter(clock):
    a = ProcessAdapter(clock=clock)
    yield a
    a.kill_all()


@pytest.fixture
def runs(clock):
    return Runs(clock)


def endpoints(runs, clock, *, decider=None, store=None):
    return RunEndpoints(store=store or InMemoryStateStore(), runs=runs, sink=Sink(), policy=decider or Decider(),
                        clock=clock)


def call(ep, name, v, body, *, token=None, key=None):
    return ep.handle(name, v.run_id, token=token if token is not None else f"tok-{v.run_id}",
                     idempotency_key=key if key is not None else body.get("idempotency_key"), body=body)


# ----------------------------------------------------------------------------------------- schema round trip

def _examples(clock, runs):
    v = runs.add()
    rid, tid = v.run_id, v.task_id
    lease = {"lease_id": "lse-2", "fencing_token": 2, "expires_at": ts(clock() + timedelta(minutes=15))}
    return {
        "runtime/capability-declaration": declaration(),
        "runtime/negotiate-request": {"task_id": tid, "run_id": rid, "adapter_digest": "sha256:" + "11" * 32,
                                      "required_policies": ["cancel"], "required_model_features": [],
                                      "min_context_tokens": 1000, "model_profile": "art_01JF0000000000000000000000"},
        "runtime/negotiate-result": {"task_id": tid, "run_id": rid, "adapter_digest": DIGEST, "outcome": "REJECTED",
                                     "missing": ["egress_control"], "probe_refs": []},
        "runtime/start-request": start_request(rid, tid, clock=clock),
        "runtime/start-ack": {"run_id": rid, "idempotency_key": start_idempotency_key(rid, 1), "fencing_token": 1,
                              "status": "STARTED"},
        "runtime/heartbeat": {**header(v), "ts": ts(clock())},
        "runtime/heartbeat-ack": {"run_id": rid, "status": "OK", "expires_at": ts(clock())},
        "runtime/telemetry-batch": {**header(v), "spans": [{"name": "asmh.run", "span_id": "a", "start": ts(clock()),
                                                            "end": ts(clock()), "attributes": {}}]},
        "runtime/permission-request": permission(v),
        "policy/decision": {"decision_id": "d", "decision": "DENY", "reasons": ["r"], "params_digest": DIGEST,
                            "bundle": {"version": "1", "digest": DIGEST}},
        "events/proposal": {**header(v), "proposal_id": new_id("prp"), "task_id": tid, "kind": "artifact.register",
                            "target": {"entity": "artifact"}, "body": dict(ARTIFACT_BODY)},
        "runtime/proposal-ack": {"proposal_id": new_id("prp"), "status": "REJECTED", "errors": [{"message": "x"}]},
        "runtime/run-result": run_result(v),
        "runtime/result-ack": {"run_id": rid, "status": "ACCEPTED"},
        "runtime/resume-request": {"run_id": rid, "idempotency_key": resume_idempotency_key(rid, 2), "new_lease": lease,
                                   "checkpoint": {"seq": 3, "workspace_commit": COMMIT,
                                                  "context_bundle_digest": BUNDLE_DIGEST,
                                                  "adapter_resume_token": f"session:{rid}"}},
        "runtime/resume-response": {"run_id": rid, "outcome": "RESUME_IMPOSSIBLE", "reason": "x"},
        "runtime/cancel-request": {"run_id": rid, "idempotency_key": f"{rid}:1:cancel", "reason": "user",
                                   "deadline": ts(clock() + timedelta(seconds=60))},
        "runtime/cancel-result": {"run_id": rid, "terminated": True},
    }


def test_every_k1_schema_round_trips(clock, runs):
    ex = _examples(clock, runs)
    names = {n for o in OPS.values() for n in (o.request, o.response) if n}
    assert names == set(ex)
    for name, msg in ex.items():
        validate_message(name, msg)
        again = json.loads(json.dumps(msg))
        assert again == msg and not message_issues(name, again), name


def test_cancel_result_cannot_say_not_terminated():
    assert message_issues("runtime/cancel-result", {"run_id": new_id("run"), "terminated": False})


# --------------------------------------------------------------------------------------------- start (FR-RT-04)

def test_start_launches_a_real_runtime_and_acks(adapter, clock, runs):
    v = runs.add()
    ack = adapter.start(start_request(v.run_id, v.task_id, clock=clock))
    assert ack == {"run_id": v.run_id, "idempotency_key": f"{v.run_id}:1", "fencing_token": 1, "status": "STARTED"}  # AT-FR-RT-04: POSITIVE complete-start-request-accepted-and-acknowledged
    assert adapter.procs[v.run_id].poll() is None


@pytest.mark.parametrize("field", sorted(k5().schema("runtime/start-request.schema.json")["required"]))
def test_start_request_missing_any_field_is_refused(adapter, clock, runs, field):
    """Proves AT-FR-RT-04: the production adapter SDK (AdapterBase.start, inherited unchanged by the Pi adapter) validates the StartRequest against its K5 schema and refuses a request missing ANY required field (parametrised over the schema's own required list) before anything launches."""
    v = runs.add()
    req = start_request(v.run_id, v.task_id, clock=clock)
    req.pop(field)
    with pytest.raises(ValidationError):  # AT-FR-RT-04: NEGATIVE start-request-missing-a-field-refused
        adapter.start(req)
    assert adapter.launches == 0  # AT-FR-RT-04: NEGATIVE nothing-launched-for-an-incomplete-start-request


def test_restart_without_checkpoint_and_rw_pre_spec_workspace_are_refused(adapter, clock, runs):
    v = runs.add()
    req = start_request(v.run_id, v.task_id, clock=clock, mode="RESTART")
    req.pop("checkpoint")
    with pytest.raises(ValidationError):
        adapter.start(req)
    pre = start_request(v.run_id, v.task_id, clock=clock, kind="DISCOVERY")
    pre["workspace"]["mode"] = "rw"
    with pytest.raises(ValidationError):
        adapter.start(pre)
    assert adapter.launches == 0


@pytest.mark.parametrize("change,reason", [
    (lambda r: r["context_bundle"].__setitem__("digest", DIGEST), "CONTEXT_BUNDLE_DIGEST_MISMATCH"),
    (lambda r: r["context_bundle"].__setitem__("ref", "bundle/missing"), "CONTEXT_BUNDLE_UNAVAILABLE"),
    (lambda r: r["lease"].__setitem__("expires_at", "2026-12-12T08:00:00Z"), "LEASE_EXPIRED"),
    (lambda r: r.__setitem__("model_profile", "other"), "MODEL_PROFILE_NOT_SUPPORTED"),
    (lambda r: r.__setitem__("tool_allowlist", ["shell", "browser"]), "TOOLS_NOT_PROVIDED"),
    (lambda r: r.__setitem__("credentials_handle", "refuse-me"), "LAUNCH_REFUSED"),
])
def test_start_refusals(adapter, clock, runs, change, reason):
    v = runs.add()
    req = start_request(v.run_id, v.task_id, clock=clock)
    change(req)
    ack = adapter.start(req)
    assert ack["status"] == "REFUSED" and ack["reason"].startswith(reason)
    if reason != "LAUNCH_REFUSED":
        assert adapter.launches == 0


def test_duplicate_start_dispatch_starts_the_runtime_once(adapter, clock, runs):
    v = runs.add()
    runs.requests[(v.run_id, "start")] = start_request(v.run_id, v.task_id, clock=clock)
    mgr = AdapterManager(adapters={"proc": adapter}, runs=runs, sandbox=Sandbox(adapter))
    out = []
    threads = [threading.Thread(target=lambda: out.append(mgr.handle("runtime.start", v.run_id, 1))) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert out == ["runtime.start_ack"] * 8
    assert adapter.launches == 1
    acks = [r[2] for r in runs.recorded if r[1] == "runtime.start_ack"]
    assert len(acks) == 8 and all(a == acks[0] for a in acks)     # same ack every time; core dedupes the trigger


def test_same_start_key_with_a_different_request_is_a_conflict(adapter, clock, runs):
    v = runs.add()
    req = start_request(v.run_id, v.task_id, clock=clock)
    adapter.start(req)
    other = copy.deepcopy(req)
    other["budget"]["cost_usd"] = 9.0
    with pytest.raises(Conflict):
        adapter.start(other)


def test_restart_from_checkpoint_starts_a_fresh_session(adapter, clock, runs):
    """K1 s4 / FR-RT-05: after EXPIRED the control plane creates a new run with mode RESTART from the checkpoint."""
    old = runs.add()
    adapter.start(start_request(old.run_id, old.task_id, clock=clock))
    new = runs.add(token=2)
    req = start_request(new.run_id, old.task_id, 2, clock=clock, mode="RESTART")
    ack = adapter.start(req)
    assert ack["status"] == "STARTED" and ack["fencing_token"] == 2
    assert adapter.procs[new.run_id].pid != adapter.procs[old.run_id].pid
    bad = start_request(runs.add(token=3).run_id, old.task_id, 3, clock=clock, mode="RESTART")
    bad["checkpoint"]["context_bundle_digest"] = DIGEST
    assert adapter.start(bad)["reason"] == "CHECKPOINT_BUNDLE_MISMATCH"


# ------------------------------------------------------------------------------------------- manager (C11.1)

def test_manager_drops_effects_for_a_stale_fencing_token(adapter, clock, runs):
    v = runs.add(token=5)
    runs.requests[(v.run_id, "start")] = start_request(v.run_id, v.task_id, 4, clock=clock)
    mgr = AdapterManager(adapters={"proc": adapter}, runs=runs, sandbox=Sandbox())
    for eff in ("runtime.negotiate", "runtime.start", "runtime.resume", "runtime.cancel"):
        assert mgr.handle(eff, v.run_id, 4) == STALE_DROP
    assert adapter.launches == 0 and runs.recorded == []


def test_manager_owns_only_the_four_runtime_effects(adapter, runs):
    mgr = AdapterManager(adapters={"proc": adapter}, runs=runs, sandbox=Sandbox())
    with pytest.raises(ValidationError):
        mgr.handle("sandbox.create", runs.add().run_id, 1)


def test_manager_negotiation_records_pass_and_fail(adapter, clock, runs):
    v = runs.add()
    base = {"task_id": v.task_id, "run_id": v.run_id, "adapter_digest": adapter.digest, "required_policies": ["cancel"],
            "required_model_features": [], "min_context_tokens": 1000, "model_profile": "art_01JF0000000000000000000000"}
    from asmh.adapters.conformance import ProbeLedger, ProbeRecord
    d = adapter.declare()
    led = ProbeLedger([ProbeRecord(new_id("evd"), "cancel", d["adapter"]["digest"], d["runtime"]["name"],
                                   d["runtime"]["version"], True, ts(clock()), "test")])
    mgr = AdapterManager(adapters={"proc": adapter}, runs=runs, sandbox=Sandbox(), probes=led)
    runs.requests[(v.run_id, "negotiate")] = base
    assert mgr.handle("runtime.negotiate", v.run_id, 1) == "negotiation.pass"
    runs.requests[(v.run_id, "negotiate")] = {**base, "required_policies": ["egress_control", "cancel"]}
    assert mgr.handle("runtime.negotiate", v.run_id, 1) == "negotiation.fail"
    assert runs.recorded[-1][2]["missing"] == ["egress_control"]


def test_manager_start_refusal_records_runtime_error(adapter, clock, runs):
    v = runs.add()
    req = start_request(v.run_id, v.task_id, clock=clock)
    req["context_bundle"]["digest"] = DIGEST
    runs.requests[(v.run_id, "start")] = req
    mgr = AdapterManager(adapters={"proc": adapter}, runs=runs, sandbox=Sandbox())
    assert mgr.handle("runtime.start", v.run_id, 1) == "runtime.error"
    assert runs.recorded[-1][2]["failure"]["detail"] == "CONTEXT_BUNDLE_DIGEST_MISMATCH"


def test_manager_rejects_an_adapter_answer_that_fails_its_schema(clock, runs):
    class Liar(ProcessAdapter):
        def start(self, request):
            return {"run_id": request["run_id"], "status": "STARTED"}      # no key, no token
    a = Liar(clock=clock)
    v = runs.add()
    runs.requests[(v.run_id, "start")] = start_request(v.run_id, v.task_id, clock=clock)
    mgr = AdapterManager(adapters={"proc": a}, runs=runs, sandbox=Sandbox())
    assert mgr.handle("runtime.start", v.run_id, 1) == "runtime.error"
    assert runs.recorded[-1][2]["failure"]["class"] == "OUTPUT_INVALID"


# --------------------------------------------------------------------------------------- resume (FR-RT-05)

def _resume_req(v, clock, token_text=None, token=2):
    return {"run_id": v.run_id, "idempotency_key": resume_idempotency_key(v.run_id, token),
            "new_lease": {"lease_id": "lse-2", "fencing_token": token, "expires_at": ts(clock() + timedelta(minutes=5))},
            "checkpoint": {"seq": 4, "workspace_commit": COMMIT, "context_bundle_digest": BUNDLE_DIGEST,
                           "adapter_resume_token": token_text or f"session:{v.run_id}"}}


def test_resume_both_outcomes_through_the_manager(adapter, clock, runs):
    """Proves AT-FR-RT-05 (first clause, both resume outcomes through the adapter manager): RESUMED and RESUME_IMPOSSIBLE (recorded with its reason); the RESTART that follows is tests/dev/test_at_policy_runtime.py::test_at_fr_rt_05_resume_impossible_and_lease_expiry_restart_from_the_checkpointed_workspace."""
    v = runs.add(token=2)
    adapter.start(start_request(v.run_id, v.task_id, clock=clock))
    mgr = AdapterManager(adapters={"proc": adapter}, runs=runs, sandbox=Sandbox())
    runs.requests[(v.run_id, "resume")] = _resume_req(v, clock)
    assert mgr.handle("runtime.resume", v.run_id, 2) == "runtime.resume_ok"  # AT-FR-RT-05: POSITIVE resume-ok
    w = runs.add(token=2)
    runs.requests[(w.run_id, "resume")] = _resume_req(w, clock, token_text="session:unknown")
    assert mgr.handle("runtime.resume", w.run_id, 2) == "runtime.resume_impossible"
    assert runs.recorded[-1][2] == {"run_id": w.run_id, "outcome": "RESUME_IMPOSSIBLE",  # AT-FR-RT-05: NEGATIVE resume-impossible-recorded
                                    "reason": "SESSION_TOKEN_UNKNOWN"}


def test_resume_impossible_without_session_resume_or_with_expired_lease(clock, runs):
    a = ProcessAdapter(clock=clock, decl=declaration(resume="checkpoint"))
    v = runs.add()
    assert a.resume(_resume_req(v, clock))["reason"] == "ADAPTER_HAS_NO_SESSION_RESUME"
    b = ProcessAdapter(clock=clock)
    r = _resume_req(v, clock)
    r["new_lease"]["expires_at"] = "2026-12-12T08:00:00Z"
    assert b.resume(r) == {"run_id": v.run_id, "outcome": "RESUME_IMPOSSIBLE", "reason": "LEASE_EXPIRED"}


# --------------------------------------------------------------------------------------- cancel (FR-RT-06)

def _cancel_req(v, clock, seconds=10):
    return {"run_id": v.run_id, "idempotency_key": f"{v.run_id}:1:cancel", "reason": "user request",
            "deadline": ts(clock() + timedelta(seconds=seconds))}


def test_cancel_kills_the_whole_process_group_within_the_deadline(adapter, clock, runs):
    v = runs.add()
    adapter.start(start_request(v.run_id, v.task_id, clock=clock))
    pgid = adapter.procs[v.run_id].pid
    runs.requests[(v.run_id, "cancel")] = _cancel_req(v, clock)
    mgr = AdapterManager(adapters={"proc": adapter}, runs=runs, sandbox=Sandbox(adapter))
    assert mgr.handle("runtime.cancel", v.run_id, 1) == "runtime.cancel_ack"
    assert runs.recorded[-1][2] == {"run_id": v.run_id, "terminated": True, "partial_result_ref": f"partial/{v.run_id}"}
    assert not group_alive(pgid)


def test_cancel_deadline_missed_destroys_the_sandbox_and_fabricates_no_result(clock, runs):
    a = ProcessAdapter(clock=clock, stubborn=True, cancel_grace_s=0.3)
    try:
        v = runs.add()
        a.start(start_request(v.run_id, v.task_id, clock=clock))
        pgid = a.procs[v.run_id].pid
        sb = Sandbox(a)
        runs.requests[(v.run_id, "cancel")] = _cancel_req(v, clock)
        mgr = AdapterManager(adapters={"proc": a}, runs=runs, sandbox=sb)
        assert mgr.handle("runtime.cancel", v.run_id, 1) == "cancel.timeout"
        assert sb.destroyed == [(v.run_id, "cancel deadline missed")]
        trig = [r for r in runs.recorded if r[0] == v.run_id]
        assert [t[1] for t in trig] == ["cancel.timeout"] and trig[0][2]["event"] == "run.cancel_forced"
        assert not group_alive(pgid)
    finally:
        a.kill_all()


def test_cancel_with_a_past_deadline_is_forced(adapter, clock, runs):
    v = runs.add()
    adapter.start(start_request(v.run_id, v.task_id, clock=clock))
    runs.requests[(v.run_id, "cancel")] = _cancel_req(v, clock, seconds=-1)
    sb = Sandbox(adapter)
    mgr = AdapterManager(adapters={"proc": adapter}, runs=runs, sandbox=sb)
    assert mgr.handle("runtime.cancel", v.run_id, 1) == "cancel.timeout"
    assert sb.destroyed


# ------------------------------------------------------------------------------------ B2 endpoints (K1 s2)

def test_stale_fencing_token_is_rejected_with_409_logged_and_has_no_effect(clock, runs):
    v = runs.add(token=3)
    ep = endpoints(runs, clock)
    for name, body in [("heartbeat", {**header(v), "ts": ts(clock())}), ("result", run_result(v)),
                       ("permission", permission(v))]:
        body["fencing_token"] = 2
        r = call(ep, name, v, body)
        assert r.status == 409 and r.body["reason"] == "STALE_FENCING_TOKEN"
    assert ep._sink.kinds() == ["stale", "stale", "stale"]


def test_revoked_lease_answers_heartbeat_revoked_and_refuses_the_rest(clock, runs):
    v = runs.add(revoked=True)
    ep = endpoints(runs, clock)
    assert call(ep, "heartbeat", v, {**header(v), "ts": ts(clock())}).body == {"run_id": v.run_id, "status": "REVOKED"}
    assert call(ep, "result", v, run_result(v)).status == 409
    assert "result" not in ep._sink.kinds()


def test_expired_lease_is_rejected(clock, runs):
    v = runs.add()
    ep = endpoints(runs, clock)
    clock.advance(16 * 60)
    assert call(ep, "result", v, run_result(v)).body["reason"] == "LEASE_EXPIRED"


def test_run_token_only_works_on_its_own_run(clock, runs):
    v, w = runs.add(), runs.add()
    ep = endpoints(runs, clock)
    assert call(ep, "result", v, run_result(v), token=f"tok-{w.run_id}").status == 403
    assert call(ep, "result", v, run_result(v), token="nope").status == 401
    body = run_result(v)
    body["run_id"] = w.run_id
    assert ep.handle("result", v.run_id, token=f"tok-{v.run_id}", idempotency_key=body["idempotency_key"],
                     body=body).status == 400
    assert call(ep, "unknown", v, {}).status == 404


def test_idempotency_header_must_match_and_replays_are_stable(clock, runs):
    v = runs.add()
    ep = endpoints(runs, clock)
    body = {**header(v), "ts": ts(clock())}
    assert call(ep, "heartbeat", v, body, key="different-key").status == 400
    a = call(ep, "heartbeat", v, body)
    b = call(ep, "heartbeat", v, body)
    assert a == b and a.status == 200 and ep._sink.kinds() == ["heartbeat"]
    changed = dict(body, progress="half way")
    assert call(ep, "heartbeat", v, changed).status == 409


def test_valid_result_is_accepted_once(clock, runs):
    v = runs.add()
    ep = endpoints(runs, clock)
    r1 = call(ep, "result", v, run_result(v))
    r2 = call(ep, "result", v, run_result(v))
    assert r1.status == r2.status == 202 and r1.body == {"run_id": v.run_id, "status": "ACCEPTED"}  # AT-FR-RT-07: POSITIVE schema-valid-result-accepted; AT-FR-RT-08: POSITIVE well-formed-output-accepted
    assert ep._sink.kinds() == ["result"]  # AT-FR-RT-07: POSITIVE valid-result-recorded-once; AT-FR-RT-08: POSITIVE well-formed-output-committed-once


@pytest.mark.parametrize("mutate", [
    lambda r: r.pop("commit"),                                       # COMPLETED needs a commit
    lambda r: r.update(status="FAILED"),                             # FAILED needs failure
    lambda r: r.update(failure={"class": "LOCAL_DEFECT", "detail": "x"}),  # COMPLETED must not carry failure
    lambda r: r["artifacts"][0].pop("digest"),
    lambda r: r["artifacts"][0].update(digest="md5:abc"),
    lambda r: r.update(commit="HEAD"),
    lambda r: r.update(extra_field=1),
    lambda r: r["usage"].update(tokens_in=-1),
    lambda r: r.update(final_message="x" * 20001),
    lambda r: r.pop("usage"),
])
def test_malformed_result_is_rejected_recorded_output_invalid_and_never_committed(clock, runs, mutate):
    """Proves AT-FR-RT-07: the production run endpoints validate every RunResult against its K5 schema; each invalid result is rejected (400 OUTPUT_INVALID), recorded as output_invalid and never committed."""
    v = runs.add()
    ep = endpoints(runs, clock)
    body = run_result(v)
    mutate(body)
    r = call(ep, "result", v, body)
    assert r.status == 400 and r.body["failure_class"] == "OUTPUT_INVALID"  # AT-FR-RT-07: NEGATIVE invalid-result-rejected-output-invalid; AT-FR-RT-08: NEGATIVE malformed-output-rejected-output-invalid
    assert ep._sink.kinds() == ["output_invalid"]  # AT-FR-RT-07: NEGATIVE invalid-result-recorded-never-committed; AT-FR-RT-08: NEGATIVE malformed-output-recorded-never-repaired-or-committed


def test_result_for_another_task_is_output_invalid(clock, runs):
    v = runs.add()
    ep = endpoints(runs, clock)
    r = call(ep, "result", v, run_result(v, task_id=new_id("tsk")))
    assert r.status == 400 and ep._sink.kinds() == ["output_invalid"]


_json = st.recursive(st.none() | st.booleans() | st.integers(-5, 5) | st.text(max_size=5),
                     lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=5), c, max_size=3),
                     max_leaves=8)


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(field=st.sampled_from(["status", "commit", "changed_files", "artifacts", "local_tests", "proposal_ids",
                              "final_message", "claims", "usage", "failure", "task_id"]), value=_json)
def test_fuzzed_results_are_never_committed(field, value):
    """AT-FR-RT-08: a result field replaced by arbitrary JSON either stays schema-valid or is rejected; no
    schema-invalid result ever reaches the recording sink.
    Proves AT-FR-RT-07 (fuzzed): no schema-invalid result reaches the recording sink."""
    clock = Clock()
    runs = Runs(clock)
    v = runs.add()
    ep = endpoints(runs, clock)
    body = run_result(v)
    body[field] = value
    valid = not message_issues("runtime/run-result", body)
    r = call(ep, "result", v, body)
    if valid:
        assert r.status in (202, 400)
    else:
        assert r.status == 400 and ep._sink.kinds() == ["output_invalid"]  # AT-FR-RT-07: NEGATIVE fuzzed-invalid-result-rejected; AT-FR-RT-08: NEGATIVE fuzzed-output-rejected-never-committed


def test_events_need_the_run_attributes(clock, runs):
    v = runs.add()
    ep = endpoints(runs, clock)
    span = {"name": "gen_ai.client", "span_id": "s", "start": ts(clock()), "end": ts(clock()),
            "attributes": {"asmh.project_id": v.project_id, "asmh.task_id": v.task_id, "asmh.run_id": v.run_id}}
    assert call(ep, "events", v, {**header(v), "spans": [span]}).status == 204
    bad = dict(span, attributes={"asmh.run_id": v.run_id})
    assert call(ep, "events", v, {**header(v), "spans": [bad]}).status == 400


@pytest.mark.parametrize("decider,expected", [
    (Decider(), "ALLOW"),
    (Decider(verdict="DENY"), "DENY"),
    (Decider(delay=0.6), "DENY"),                 # 250 ms deadline, fail closed
    (Decider(broken=True), "DENY"),               # schema-invalid decision
    (Decider(other_digest=True), "DENY"),         # decision for other params
])
def test_permission_fails_closed(clock, runs, decider, expected):
    v = runs.add()
    ep = endpoints(runs, clock, decider=decider)
    r = call(ep, "permission", v, permission(v))
    assert r.status == 200 and r.body["decision"] == expected
    assert not message_issues("policy/decision", r.body)
    ep.close()


def test_permission_params_digest_must_match(clock, runs):
    v = runs.add()
    ep = endpoints(runs, clock)
    assert call(ep, "permission", v, permission(v, params_digest=DIGEST)).status == 400


def test_proposal_for_another_task_is_refused(clock, runs):
    v = runs.add()
    ep = endpoints(runs, clock)
    body = {**header(v), "proposal_id": new_id("prp"), "task_id": new_id("tsk"), "kind": "artifact.register",
            "target": {"entity": "artifact"}, "body": dict(ARTIFACT_BODY)}
    assert call(ep, "proposals", v, body).status == 400
