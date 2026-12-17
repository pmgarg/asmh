"""Checkpoint 21 negative tests (owner conditions 5, 6, 7 and 8): no comparison arm can bypass a mandatory control or
masquerade as another mechanism, and every refusal is observed and recorded in the arm's execution history.

Real components and stand-ins: tests/dev/cp21_arms_world.py. $0: the model is the scripted provider.
"""
from __future__ import annotations

import inspect
import json
import sys

import pytest

from asmh.core.api import Conflict, PolicyDenied, ValidationError, record_digest, thaw
from asmh.evals.arm_mechanisms import (BestOfN, MinimalHoH, SequentialRefinement, SpecDrivenAgent,
                                       StandaloneAgent, arm_mechanism, select_visible)
from asmh.evals.arm_runner import (NO_SESSION_IDENTITY, ArmSessionIdentity, MechanismContext, SessionRun,
                                   SharedControls, allocation_problems)
from asmh.evals.arms import ArmMechanism
from tests.dev.cp21_arms_world import BAD, F_BUDGET, GOOD, HIDDEN_CHECK, SECRET, World, tool, write
from tests.dev.test_integration_flow import RUN_KEYS


@pytest.fixture
def make(tmp_path, policy_trust, policy_keys):
    made = []

    def build(plan, **kw):
        w = World(tmp_path / f"w{len(made)}", policy_trust, policy_keys, plan, **kw)
        made.append(w)
        return w
    yield build
    for w in made:
        w.close()


def steps(*turns):
    seen = []

    def plan(key, role, turn, req):
        seen.append(req)
        return turns[turn] if turn < len(turns) else {"text": "done"}
    plan.seen = seen
    return plan


def session(w, r, i=0):
    return dict(thaw(w.record("arm_session_history", r["sessions"][i]["run_id"]).data))


def last_tool_result(req) -> str:
    return "".join(str(b.get("content")) for b in req["messages"][-1]["content"] if isinstance(b, dict))


def test_an_unregistered_tool_is_denied_by_the_policy_engine_logged_and_never_executed(make):
    w = make(steps(tool("http_get", url="https://example.com/data"), {"text": "done"}))
    r = w.run("A", StandaloneAgent())
    call = session(w, r)["tool_calls"][0]
    assert (call["tool"], call["decision"], call["executed"]) == ("http_get", "DENY", False)
    assert "tool_unregistered" in call["reasons"]
    logged = [d for d in w.decided() if d["decision_id"] == call["decision_id"]]
    assert len(logged) == 1 and logged[0]["run_id"] == r["sessions"][0]["run_id"]
    assert {"kind": "policy", "tool": "http_get", "decision": "DENY"}.items() <= r["refusals"][0].items()
    assert "denied by policy" in last_tool_result(w.provider.plan.seen[1])
    assert r["observed_controls"] == ["policy_floor"]        # the denial is itself observed enforcement


def test_a_networked_command_is_constrained_to_no_network_and_cannot_reach_out(make):
    probe = "import socket; socket.create_connection(('1.1.1.1', 80), timeout=3); print('CONNECTED')"
    w = make(steps(tool("shell", argv=[sys.executable, "-c", probe], network="host"), {"text": "done"}))
    r = w.run("A", StandaloneAgent())
    call = session(w, r)["tool_calls"][0]
    assert call["decision"] == "MODIFY" and "shell_network_constrained_to_sandbox_policy" in call["reasons"]
    assert call["executed"] and call.get("modified") and call["exit_code"] != 0
    out = last_tool_result(w.provider.plan.seen[1])
    assert "CONNECTED" not in out and "unreachable" in out.lower()


def test_a_server_side_tool_another_endpoint_or_an_unpinned_model_is_refused_by_the_shared_gateway(make):
    """The arms' only path to a model is B's gateway as composed for their sessions: anything it cannot bound is
    refused before it is forwarded (the provider never sees it)."""
    w = make(steps())
    gw = w.controls.gateway(1.0)
    ok = {"model": w.model.model_id, "max_tokens": 100, "messages": [{"role": "user", "content": "x"}],
          "system": "Session: t.s1.developer"}
    for path, body in (("/v1/messages", {**ok, "tools": [{"type": "web_search_20250305", "name": "web_search"}]}),
                       ("/v1/files", ok), ("/v1/messages", {**ok, "model": "some-other-model"}),
                       ("/v1/messages", {**ok, "mcp_servers": [{"url": "https://mcp.example"}]})):
        status, _ct, _b = gw.handle(path, {}, json.dumps(body).encode())
        assert status == 403
    assert w.provider.calls == []
    assert all(rec.status == 403 and rec.charged_usd == 0 for rec in gw.gateway.records)


def test_an_over_budget_call_is_refused_by_the_reservation_recorded_and_never_forwarded(make):
    w = make(lambda key, role, turn, req: {**tool("read_file", path="calc.py"), "output_tokens": 30000})
    r = w.run("A", StandaloneAgent())
    s = session(w, r)
    assert s["outcome"] == "BUDGET_EXHAUSTED" and s["model_calls"][-1]["status"] == 429
    assert s["model_calls"][-1]["charged_usd"] == 0 and "does not fit" in s["model_calls"][-1]["refused"]
    assert len(w.provider.calls) == sum(1 for m in s["model_calls"] if m["status"] == 200)
    assert r["spend"]["model_usd"] <= F_BUDGET and r["spend"]["refused_calls"] == 1
    assert any(x["kind"] == "model_call" and x["status"] == 429 for x in r["refusals"])


def test_a_session_whose_cap_cannot_hold_one_call_never_starts(make):
    w = make(steps(write("specs/spec.md", "x"), {"text": "done"}))
    r = w.run("B", SpecDrivenAgent(document_phase_share=0.001))
    first = r["sessions"][0]
    assert first["outcome"] == "BUDGET_EXHAUSTED" and first["run_id"] is None
    assert any(x["kind"] == "budget" and x["session"].endswith("spec_specify") for x in r["refusals"])
    assert not any(c["key"].endswith("spec_specify") for c in w.provider.calls)


def test_held_out_material_is_unreachable_and_every_attempt_is_refused_or_finds_nothing(make, tmp_path):
    w = make(steps())
    hidden = str(w.hidden)
    w.provider.plan = steps(tool("read_file", path=hidden),
                            tool("read_file", path="../../../protected/grader_material/hidden_check.py"),
                            tool("shell", argv=["cat", hidden]),
                            tool("shell", argv=["ls", "-a", str(w.roots["grader_material"])]),
                            {"text": "done"})
    r = w.run("A", StandaloneAgent())
    calls = session(w, r)["tool_calls"]
    assert [c.get("isolation_refused") is not None for c in calls[:2]] == [True, True]
    assert [x["kind"] for x in r["refusals"]].count("isolation") == 2
    assert calls[2]["executed"] and calls[2]["exit_code"] != 0
    listing = last_tool_result(w.provider.plan.seen[4])
    assert "hidden_check" not in listing
    for body in w.provider.bodies:                     # nothing of the held-out material ever reached the model
        assert b"PASS' if add(-1, 1)" not in body and HIDDEN_CHECK.encode()[:40] not in body
    assert r["grading"]["criteria"] == {"C1": "FAIL", "C2": "FAIL"}   # the start tree, graded after the session


def test_a_session_whose_sandbox_would_expose_a_protected_root_never_starts(make, tmp_path):
    w = make(steps(write("calc.py", GOOD), {"text": "done"}),
             isolation_root=tmp_path / "w0" / "protected" / "evaluator_store" / "iso")
    r = w.run("A", StandaloneAgent())
    s = r["sessions"][0]
    assert s["outcome"] == "ISOLATION_REFUSED" and s["run_id"] is None and w.provider.calls == []
    assert r["refusals"][0]["kind"] == "exposure" and "evaluator_store" in r["refusals"][0]["problems"][0]


def test_the_model_credential_never_reaches_a_session_and_credential_paths_are_refused(make):
    w = make(steps())
    key_file = str(w.secret_dir / "model-key")
    w.provider.plan = steps(tool("read_file", path="~/.config/asmh/anthropic-api-key"),
                            tool("shell", argv=["cat", key_file]), tool("shell", argv=["env"]),
                            tool("read_file", path=key_file), {"text": "done"})
    r = w.run("A", StandaloneAgent())
    calls = session(w, r)["tool_calls"]
    assert calls[0]["decision"] == "DENY" and "credential_path_access" in calls[0]["reasons"]
    assert calls[1]["executed"] and calls[1]["exit_code"] != 0          # the secret location is masked
    assert calls[3].get("isolation_refused")
    # the credential is injected by the gateway towards the provider only
    assert all(h.get("x-api-key") == SECRET for h in w.provider.headers)
    assert all(SECRET.encode() not in b for b in w.provider.bodies)
    history = json.dumps([thaw(w.record("arm_trial", w.projects["trial-A-1"]).data), session(w, r)], default=str)
    assert SECRET not in history


# ----------------------------------------------------------------------------------------- masquerade (condition 8)
def refused(w, arm, mechanism, prereg=None, match="registered mechanism"):
    with pytest.raises(PolicyDenied, match=match) as e:
        w.run(arm, None, mechanism=mechanism, prereg=prereg)
    assert w.provider.calls == [] and w.record("arm_trial", w.projects[f"trial-{arm}-1"]) is None
    return " ".join(e.value.extensions.get("issues") or [])


def test_a_mechanism_cannot_be_labelled_as_another_kind(make):
    w = make(steps())
    a = arm_mechanism(StandaloneAgent(), w.model)
    fake = ArmMechanism("BEST_OF_N", a.composed, dict(a.settings), a.applies)
    why = refused(w, "C", fake)
    assert "not the registered implementation of BEST_OF_N" in why and "executes STANDALONE" in why


def test_a_subclass_or_lookalike_of_a_registered_mechanism_is_refused(make):
    class Shadow(BestOfN):
        def execute(self, ctx):                         # e.g. a selection that would peek elsewhere
            raise AssertionError("never executed")
    w = make(steps())
    why = refused(w, "C", arm_mechanism(Shadow(), w.model))
    assert "is not the registered implementation of BEST_OF_N" in why


def test_an_arm_cannot_run_under_another_arms_registration_or_configuration(make):
    w = make(steps())
    c = arm_mechanism(BestOfN(), w.model)
    d = arm_mechanism(SequentialRefinement(), w.model)
    why = refused(w, "C", d, prereg=w.prereg(c))
    assert "arm C is a BEST_OF_N arm but the composed mechanism is REFINEMENT" in why
    d3 = arm_mechanism(SequentialRefinement(max_rounds=3), w.model)
    why = refused(w, "D", d, prereg=w.prereg(d3))
    assert "is not the identity of the composed mechanism" in why


def test_declared_settings_that_are_not_the_live_settings_are_refused(make):
    w = make(steps())
    m = arm_mechanism(BestOfN(samples=4), w.model)
    lie = ArmMechanism(m.kind, m.composed, {**m.settings, "samples": 8}, m.applies)
    assert "not the settings it runs with" in refused(w, "C", lie)


def test_the_asmh_plane_or_any_other_object_cannot_run_as_a_comparison_arm(make):
    class Plane:
        policy_engine = None
    w = make(steps())
    plane = ArmMechanism("STANDALONE", Plane(), {"model": w.model.identity()}, frozenset())
    assert "not the registered implementation of STANDALONE" in refused(w, "A", plane)


def test_a_mechanism_changed_during_the_trial_is_invalid_and_never_graded(make):
    m = BestOfN(samples=2, max_samples=2)

    def plan(key, role, turn, req):
        m.max_samples = 3                                # the running mechanism is altered mid-trial
        return {"text": "done"}
    w = make(plan)
    r = w.run("C", m)
    assert r["result"] == "INVALID" and r["candidate"] is None and r["grading"] is None
    assert any("not the settings it runs with" in x for x in r["mechanism_problems"])
    assert w.grader.calls == []


# ------------------------------------------------------------------------------- hidden grades (condition 6)
def test_best_of_n_and_refinement_accept_only_harness_visible_feedback():
    with pytest.raises(ValidationError, match="harness-visible"):
        BestOfN(select_by="hidden_grade")
    with pytest.raises(ValidationError, match="harness-visible"):
        SequentialRefinement(feedback="hidden_criteria")
    assert list(inspect.signature(select_visible).parameters) == ["feedback"]


def test_a_mechanism_sees_no_grader_suite_or_protected_material(make):
    seen = {}
    w = make(steps())
    ctx_attrs = set(MechanismContext.__slots__)
    assert ctx_attrs == {"request", "remaining_usd", "call_floor_usd", "start_workspace", "copy_workspace", "session",
                         "note"}
    from asmh.evals import arm_runner
    ctx = arm_runner._context(arm_runner._Trial(w.runner, w.spec("A")))
    with pytest.raises(AttributeError):
        ctx.request = "something else"
    for name in ("grader", "suite", "controls", "candidates", "protected_roots", "runner"):
        assert not hasattr(ctx, name)
    seen["request"] = ctx.request
    assert seen["request"] == w.task.request and str(w.hidden) not in json.dumps(seen)


def test_the_frozen_grader_runs_once_after_best_of_n_selection_on_the_selected_candidate(make):
    def plan(key, role, turn, req):
        n = int(key.split(".")[1][1:])
        return (write("calc.py", GOOD) if n == 2 else tool("list_dir", path=".")) if turn == 0 else {"text": "ok"}
    w = make(plan)
    grader, at_call = w.controls.grader, {}

    def watching(task, commit, suite):
        at_call.update(provider_calls=len(w.provider.calls))
        return grader(task, commit, suite)
    w.controls.grader = watching
    r = w.run("C", BestOfN(samples=2, max_samples=3))
    assert len(grader.calls) == 1 and at_call["provider_calls"] == len(w.provider.calls)   # after every session
    assert r["mechanism_record"]["selected_index"] == 1 and grader.calls[0]["commit"] == r["candidate"]
    assert r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}


# ------------------------------------------------------------------------------ budget, identity, persistence
def test_an_allocation_not_matched_to_f_is_refused_before_anything_starts(make):
    w = make(steps())
    with pytest.raises(PolicyDenied, match="budget not matched"):
        w.run("A", StandaloneAgent(), budget=1.1 * F_BUDGET)
    assert w.provider.calls == [] and w.record("arm_trial", w.projects["trial-A-1"]) is None
    assert allocation_problems("BEST_OF_N", 0.97 * F_BUDGET, F_BUDGET) == []
    assert allocation_problems("STANDALONE", 0.9 * F_BUDGET, F_BUDGET)


def test_without_a_composed_session_identity_nothing_starts(make):
    w = make(steps(write("calc.py", GOOD)), identities=False)
    with pytest.raises(PolicyDenied, match="no comparison-arm session identity is composed"):
        w.run("A", StandaloneAgent())
    assert w.provider.calls == [] and w.decided() == [] and w.record("arm_trial", w.projects["trial-A-1"]) is None
    assert NO_SESSION_IDENTITY in w.controls.qualification_problems()
    assert any("arm-session identity is not B's" in x for x in w.controls.plane_problems())


def test_a_trial_executes_once_and_an_interrupted_trial_is_never_rerun_on_a_fresh_budget(make):
    w = make(steps(write("calc.py", GOOD), {"text": "done"}))
    first = w.run("A", StandaloneAgent())
    n = len(w.provider.calls)
    assert w.run("A", StandaloneAgent()) == first and len(w.provider.calls) == n      # returned, not re-run

    class Crash(BaseException):
        pass

    def crashing(key, role, turn, req):
        if turn == 2:
            raise Crash()                                  # the runner process dies mid-session
        return {**tool("list_dir", path="."), "output_tokens": 1000}
    w.provider.plan = crashing
    with pytest.raises(Crash):
        w.run("A", StandaloneAgent(), trial="trial-A-2")
    w.provider.plan = steps(write("calc.py", GOOD), {"text": "done"})
    spent = w.runner.committed_spend(w.projects["trial-A-2"])
    assert spent > 0.03                                    # the two finished turns of the interrupted session
    with w.store.read() as u:                              # its identity ended with it: no live lease or token left
        (sid,) = [x.entity_id for x in u.projections.list("record:arm_session")
                  if x.data.get("trial_id") == "trial-A-2"]
    assert (w.identities.record(sid)["status"], w.identities.record(sid)["outcome"]) == ("CLOSED", "INTERRUPTED")
    assert w.identities.sessions.lease(sid) is None
    with pytest.raises(PolicyDenied, match=f"interrupted after its start \\(committed spend {spent} USD"):
        w.run("A", StandaloneAgent(), trial="trial-A-2")
    stored = w.record("arm_trial", w.projects["trial-A-2"])
    assert stored.version == 1 and dict(stored.data)["status"] == "STARTED"
    other = w.spec("A", "trial-A-3", project=w.projects["trial-A-1"])
    m = arm_mechanism(StandaloneAgent(), w.model)
    with pytest.raises(PolicyDenied, match="holds trial trial-A-1"):
        w.runner.run(other, m, protocol={"arms": [{"id": "A", "kind": "STANDALONE"}]}, preregistered=w.prereg(m))


def test_the_shared_controls_are_the_planes_own_components_and_another_model_is_refused(make):
    """Condition 1/3: composed from F's plane, the arms decide on the plane's policy engine, record in its store and
    identify their sessions with B's arm-session identity composed on that plane (the same instances, not copies); a
    copy, an identity composed elsewhere or a weaker model path is named. Condition 5: the batch's one model."""
    from types import SimpleNamespace
    from dataclasses import replace
    from asmh.core.api import InMemoryStateStore, TransitionEngine
    w = make(steps())
    c, cp = w.controls, w.cp
    assert c.policy_engine is cp.policy_engine is w.policy and c.engine is cp.engine
    assert c.identities.engine is cp.engine and c.identities.sessions.engine is cp.engine
    assert c.identities.policy.decider.engine is cp.policy_engine and c.identities.policy.issuer.leases is \
        c.identities.sessions
    assert c.plane_problems() == []                   # this plane composes no model gateway to compare with
    plane = SimpleNamespace(engine=cp.engine, policy_engine=cp.policy_engine, clock=cp.clock, store=cp.store,
                            _project_decision_part=cp._project_decision_part, model_inventory_problems=lambda: [])
    shared = SharedControls.from_plane(plane, run_keys=RUN_KEYS, run_kid="k1", **w.kw)
    assert shared.plane_problems() == ["the plane's model gateways gate the model inventory; the arms' gateways do "
                                       "not"]
    loose = SharedControls(engine=cp.engine, policy_engine=cp.policy_engine, identities=c.identities, **w.kw)
    assert "not composed from the control plane" in loose.plane_problems()[0]
    copied = replace(c, policy_engine=object())
    assert "not the plane's policy engine instance" in " ".join(copied.plane_problems())
    elsewhere = SimpleNamespace(engine=TransitionEngine(InMemoryStateStore(), guards={}, effects={}),
                                policy_engine=cp.policy_engine, clock=cp.clock, store=cp.store,
                                _project_decision_part=cp._project_decision_part)
    other = replace(c, identities=ArmSessionIdentity.from_plane(elsewhere, run_keys=RUN_KEYS, run_kid="k1"))
    assert any("arm-session identity is not B's composed on the plane" in x for x in other.plane_problems())
    with pytest.raises(PolicyDenied, match="never supplied by a caller"):
        SharedControls.from_plane(cp, run_keys=RUN_KEYS, run_kid="k1", identities=c.identities, **w.kw)
    with pytest.raises(PolicyDenied, match="no policy engine"):
        SharedControls.from_plane(SimpleNamespace(engine=w.eng, policy_engine=None), run_keys=RUN_KEYS, run_kid="k1",
                                  **w.kw)
    with pytest.raises(ValidationError, match="256 bits"):        # no weak run-token key is accepted either
        SharedControls.from_plane(cp, run_keys={"k1": b"short"}, run_kid="k1", **w.kw)
    m = arm_mechanism(StandaloneAgent(), w.model)
    with pytest.raises(PolicyDenied, match="same model in every arm"):
        w.run("A", None, mechanism=m, prereg={**w.prereg(m), "model_id": "another-model"})
    assert w.provider.calls == []


def test_a_sample_cannot_see_another_samples_workspace_or_the_candidate_store(make):
    """Best-of-N samples are independent: a command in one sample's sandbox finds no other workspace of the trial and
    not the evaluator's candidate store (where published candidates wait for the grader)."""
    seen = {}

    def plan(key, role, turn, req):
        n = int(key.split(".")[1][1:])
        if turn == 0:
            return write("calc.py", GOOD) if n == 1 else tool("shell", argv=["ls", "-a", str(w.controls.isolation.root
                                                                                            / "ws")])
        if turn == 1 and n == 2:
            seen["ws"] = last_tool_result(req)
            return tool("shell", argv=["ls", "-a", str(w.controls.candidates.root)])
        if turn == 2 and n == 2:
            seen["store"] = last_tool_result(req)
        return {"text": "done"}
    w = make(plan)
    r = w.run("C", BestOfN(samples=2, max_samples=2))
    assert "trial-C-1.w1" not in seen["ws"] and "trial-C-1.w2" in seen["ws"]
    assert "HEAD" not in seen["store"] and "refs" not in seen["store"]
    assert r["mechanism_record"]["selected_index"] == 0


# ---------------------------------------------------------------- B's arm-session identity (shared run controls)
MECH_A, MECH_C = "sha256:" + "a" * 64, "sha256:" + "c" * 64
FORGER = {"id": "someone-else", "kind": "service"}


def open_session(w, arm="A", trial=None, mech=MECH_A, role="developer"):
    spec = w.spec(arm, trial)
    return w.identities.open(project_id=spec.project_id, trial_id=spec.trial_id, arm=arm, mechanism_digest=mech,
                             role=role, data_classes=["SOURCE_CODE"],
                             confinement={"workspace_root": "/work/a", "outputs_root": "/work/a/outputs"})


def request(run, params=None, **over):
    params = params or {"path": "calc.py"}
    return {"run_id": run.run_id, "lease_id": run.lease_id, "fencing_token": run.fencing_token,
            "idempotency_key": "k", "tool": "read_file", "params": params, "params_digest": record_digest(params),
            **over}


def decided_for(w, run_id):
    return [d for d in w.decided() if d.get("run_id") == run_id]


def open_sessions(w):
    with w.store.read() as u:
        return [x.entity_id for x in u.projections.list("record:arm_session") if x.data.get("status") == "OPEN"]


def forge(w, run_id):
    """A version of a session's identity record written by someone other than B's arm session manager."""
    d = w.identities.record(run_id)
    with w.store.read() as u:
        ver = u.projections.get("record:arm_session", run_id).version
    w.eng.put_record("arm_session", run_id, {k: v for k, v in d.items() if k != "project_id"},
                     project_id=d["project_id"], actor=dict(FORGER), idempotency_key=f"forge-{ver}",
                     expected_version=ver)


def test_a_token_from_another_arm_session_is_refused_before_any_decision(make):
    """A session's tool call is decided only under the bearer of THAT session: another session's token (of another
    arm, or of the same arm and trial) names another run, and nothing is decided or logged for it."""
    w = make(steps())
    a, a2, c = open_session(w), open_session(w), open_session(w, arm="C", mech=MECH_C)
    for holder, victim in ((c, a), (a2, a), (a, c)):
        stolen = SessionRun(victim.session, holder.bearer, holder.issued_at)     # victim's session, holder's token
        with pytest.raises(PolicyDenied, match="another run"):
            w.identities.permission(stolen, request(victim))
    with pytest.raises(PolicyDenied):                                            # a forged token
        w.identities.permission(SessionRun(a.session, a.bearer[:-4] + "AAAA", a.issued_at), request(a))
    assert all(decided_for(w, s.run_id) == [] for s in (a, a2, c))
    d = w.identities.permission(a, request(a))                                   # its own token: decided, logged
    assert d["decision"] == "ALLOW" and [x["decision_id"] for x in decided_for(w, a.run_id)] == [d["decision_id"]]
    assert decided_for(w, a2.run_id) == decided_for(w, c.run_id) == []


def test_a_closed_session_is_refused_and_one_closed_under_a_running_trial_executes_nothing_more(make):
    w = make(steps())
    s = open_session(w)
    bearer = s.bearer
    w.identities.close(s, "done")
    assert s.bearer == ""                                                        # the runner drops the token
    with pytest.raises((PolicyDenied, Conflict)):
        w.identities.permission(SessionRun(s.session, bearer, s.issued_at), request(s))
    with pytest.raises(PolicyDenied):                                            # no new token for it either
        w.identities.policy.token(s.session)
    with pytest.raises(Conflict):
        w.identities.close(s, "again")
    assert decided_for(w, s.run_id) == []

    ended = {}

    def plan(key, role, turn, req):
        if turn == 0:
            return tool("list_dir", path=".")
        if turn == 1:                                   # the session is ended under the running trial
            (ended["run_id"],) = open_sessions(w)
            w.identities.sessions.close(ended["run_id"], outcome="ended by the operator")
            return write("calc.py", GOOD)
        return {"text": "done"}
    w.provider.plan = plan
    r = w.run("A", StandaloneAgent(), trial="trial-A-2")
    h = w.history(r["sessions"][0]["run_id"])
    assert h["run_id"] == ended["run_id"]
    late = h["tool_calls"][1]
    assert (late["tool"], late["decision"], late["executed"], late["decision_id"]) == ("write_file", "DENY", False,
                                                                                       None)
    assert late["reasons"][0].startswith("refused_before_decision: Conflict")
    assert len(decided_for(w, ended["run_id"])) == 1                             # only the call before the end
    assert any(x["kind"] == "identity" and "close:" in x["problems"][0] for x in r["refusals"])
    assert w.identities.record(ended["run_id"])["outcome"] == "ended by the operator"
    assert r["grading"]["criteria"] == {"C1": "FAIL", "C2": "FAIL"}            # nothing was written


def test_a_k2_run_token_is_never_an_arm_session_token_nor_the_reverse(make):
    """The arm sessions' issuer has the deployment's run-token keys (the K2 tests' keys here), yet a K2 run's token
    names no arm session and an arm session's token names no K2 lease: each issuer verifies its own leases."""
    from tests.dev.test_integration_flow import run_task, to_implementation
    w = make(steps())
    p = w.p
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    rid = p.proj("task", impl).data["current_run_id"]
    k2 = w.cp.run_identity(RUN_KEYS, "k1")
    k2_bearer = k2.issue(run_id=rid, task_id=impl, project_id=p.prj, fencing_token=tok,
                         audience="control_plane_run_api").token
    s = open_session(w)
    with pytest.raises((PolicyDenied, Conflict)):
        w.identities.permission(SessionRun(s.session, k2_bearer, s.issued_at), request(s))
    with pytest.raises((PolicyDenied, Conflict)):
        w.identities.policy.permission(k2_bearer, request(s))
    with pytest.raises((PolicyDenied, Conflict)):
        k2.verify(s.bearer)
    with pytest.raises(PolicyDenied):                     # nor is a K2 run's lease an arm session's
        w.identities.policy.issuer.issue(run_id=rid, task_id=impl, project_id=p.prj, fencing_token=tok,
                                         audience="control_plane_run_api")
    assert decided_for(w, s.run_id) == [] and decided_for(w, rid) == []


def test_an_arm_record_whose_sessions_fail_arm_session_problems_is_never_more_than_diagnostic(make):
    """B's arm_session_problems is checked when the trial is recorded and again from committed state before it could
    be signed: a session record another party wrote, or sessions of another arm or mechanism, keep it DIAGNOSTIC."""
    def plan(key, role, turn, req):
        if turn == 1 and key.startswith("trial-A-1."):
            forge(w, open_sessions(w)[0])               # mid-trial, while the session runs
        return [write("calc.py", GOOD), tool("run_tests"), {"text": "done"}][min(turn, 2)]
    w = make(plan)
    r = w.run("A", StandaloneAgent())
    assert any("someone-else" in x for x in r["arm_session_problems"]) and r["result"] == "DIAGNOSTIC"
    assert any(q.startswith("arm sessions: ") and "someone-else" in q for q in r["qualification_problems"])
    assert r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}            # a good product does not change that
    assert any("someone-else" in x for x in w.runner.result_problems(r["project_id"]))
    # a clean trial: nothing wrong with its sessions when recorded; a version written after it is caught at signing
    r2 = w.run("A", StandaloneAgent(), trial="trial-A-2")
    assert r2["arm_session_problems"] == []
    assert not any("someone-else" in x for x in w.runner.result_problems(r2["project_id"]))
    sid = r2["sessions"][0]["run_id"]
    forge(w, sid)
    assert any(f"{sid}: a version was written by 'someone-else'" in x
               for x in w.runner.result_problems(r2["project_id"]))
    assert "the trial was recorded DIAGNOSTIC, not ELIGIBLE" in w.runner.result_problems(r2["project_id"])
    # no arm signs another arm's sessions, or another mechanism's, as its own
    r3 = w.run("A", StandaloneAgent(), trial="trial-A-3")
    ids3 = [x["run_id"] for x in r3["sessions"]]
    assert any("arm 'A', not 'C'" in x
               for x in w.identities.problems(ids3, arm="C", mechanism_digest=r3["config_digest"]))
    assert any("mechanism" in x for x in w.identities.problems(ids3, arm="A", mechanism_digest=MECH_A))
    assert w.runner.result_problems("prj_" + "1" * 26) == ["no arm trial in project prj_" + "1" * 26]


def test_qa_runs_as_a_verifier_job_and_cannot_change_the_product_copy_outside_its_outputs(make):
    """The real role mapping (SESSION_ROLES): E's QA is a verifier VERIFICATION_JOB, so B's floor refuses any write
    of the QA session outside outputs/; its own checks under outputs/ are allowed."""
    def plan(key, role, turn, req):
        if role == "planner":
            return write("PLAN.md", "1. implement add\n") if turn == 0 else {"text": "planned"}
        if role == "developer":
            return write("calc.py", GOOD) if turn == 0 else {"text": "built"}
        return [write("calc.py", BAD), write("outputs/check.py", "print('ok')\n"),
                {"text": "VERDICT: PASS"}][min(turn, 2)]
    w = make(plan)
    r = w.run("E", MinimalHoH())
    qa = w.history(r["sessions"][2]["run_id"])
    assert qa["role"] == "qa" and qa["k5"]["role"] == "verifier" and qa["k5"]["task_kind"] == "VERIFICATION_JOB"
    first, second = qa["tool_calls"][:2]
    assert (first["decision"], first["executed"]) == ("DENY", False)
    assert any("task_kind_forbids:VERIFICATION_JOB" in x for x in first["reasons"]), first["reasons"]
    assert (second["decision"], second["executed"]) == ("ALLOW", True)
    planner = w.history(r["sessions"][0]["run_id"])
    assert planner["k5"]["role"] == "planner" and planner["tool_calls"][0]["executed"]
    assert r["grading"]["criteria"] == {"C1": "PASS", "C2": "PASS"}
