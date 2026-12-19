"""CR-0014 (APPROVED 2026-12-13, with the owner's conditions): a profile without a workspace mount works in its own
read-only input store, and the runtime adapter enforces that ON ITS OWN, before any container exists.

Negative tests at the adapter (no container is started for any of them): unauthorised workspace refs (a test author
naming a workspace, a frozen candidate, the protected suite, another store or another run's store), writable modes,
path traversal, a symlink escape in the store directory, a role with no execution profile. Positive and isolation
tests in real Pi containers through PiTrial (ScriptedAgent replaces only the model): a RESEARCH run and a
VERIFICATION_JOB TEST_AUTHORING run complete through the real runtime path; inside the test author's container no
workspace, candidate code, builder output, context bundle or protected suite is visible and its store is read-only;
its test file reaches the control side only as a content-addressed run output named by digest in
protected_test.submit."""
from __future__ import annotations

import json
import os
import time
import subprocess

import pytest

from asmh.adapters.api import PiTrial, ScriptedAgent, k1_workspace_of
from asmh.adapters.container.stores import expected_workspace, workspace_problems
from asmh.adapters.pi.model_channel import unix_transport
from asmh.adapters.sdk import LaunchRefused
from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.req.api import proposal_committers
from asmh.sched.proposals import Committed, ProposalPipeline, planner_committers
from asmh.security.model_routes import ScriptedTransport  # B cp45: a test double declares paid=False
from asmh.security.api import RunRequirements
from asmh.verify.api import order_verification_job
from tests.dev.greenfield import AllowStandIn
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import (OWNER, RUN_KEYS, SVC, approved_requirement, fire_project,
                                             to_requirements)
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, PROFILE, ROUTE
from tests.dev.test_runflow import MINE, MODEL, pinned_routing
from tests.dev.test_scripted_agent import TrialPlatform, real_decider
from tests.dev.k5_fixtures import k5_task

PROFILE_DOC = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE", "PROJECT_MEMORY", "TEST_DATA"],
               "max_output_tokens": 128000, "context_window": 1000000}   # run 20: Pi limits come from it
RUN = "run_01M9QZZZZZZZZZZZZZZZZZZZZZ"
CANDIDATE_MARK = "CANDIDATE-CODE-MARK-7f3a"
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
TEST_BODY = "def test_manager_approves():\n    assert True\n"


# ------------------------------------------------------------------------------------------- pure start check
@pytest.mark.parametrize("profile,ws,why", [
    ("test_author", {"ref": "projects/prj_x", "mode": "ro"}, "no workspace mount"),
    ("test_author", {"ref": "store:frozen_candidate/" + RUN, "mode": "ro"}, "no workspace mount"),
    ("test_author", {"ref": "store:protected_test_store/" + RUN, "mode": "ro"}, "no workspace mount"),
    ("test_author", {"ref": "store:context_bundle/" + RUN, "mode": "ro"}, "no workspace mount"),
    ("test_author", {"ref": "store:assurance_inputs/" + RUN, "mode": "ro"}, "no workspace mount"),
    ("test_author", {"ref": "assurance_inputs/" + RUN, "mode": "ro"}, "no workspace mount"),
    ("test_author", {"ref": "frozen_candidate", "mode": "ro"}, "no workspace mount"),
    ("test_author", {"ref": "protected_test_store", "mode": "ro"}, "no workspace mount"),
    ("test_author", {"ref": "assurance_inputs", "mode": "rw"}, "works ro"),
    ("research", {"ref": "context_bundle", "mode": "rw"}, "works ro"),
    ("research", {"ref": "assurance_inputs", "mode": "ro"}, "no workspace mount"),
    ("research", {"ref": "projects/prj_x", "mode": "ro"}, "no workspace mount"),
    ("builder", {"ref": "context_bundle", "mode": "rw"}, "not in a store"),
    ("planner", {"ref": "assurance_inputs", "mode": "ro"}, "not in a store"),
    ("planner", {"ref": "projects/prj_x", "mode": "rw"}, "works ro"),
    ("test_author", {"ref": "assurance_inputs/../../etc", "mode": "ro"}, "traversal"),
    ("builder", {"ref": "/etc", "mode": "rw"}, "traversal"),
    ("builder", {"ref": "projects\\..\\x", "mode": "rw"}, "traversal"),
    ("verifier", {"ref": "assurance_inputs", "mode": "ro"}, "no Z4 execution profile"),
    ("candidate_build", {"ref": "frozen_candidate", "mode": "ro"}, "no Z4 execution profile"),
    (None, {"ref": "projects/x", "mode": "ro"}, "no Z4 execution profile"),
])
def test_the_start_check_refuses_every_workspace_the_profile_does_not_allow(profile, ws, why):
    problems = workspace_problems(profile, RUN, ws)
    assert problems and why in problems[0], problems


def test_the_allowed_working_directories_follow_the_trust_zones():
    assert expected_workspace("research", RUN) == {"ref": "context_bundle", "mode": "ro"}
    assert expected_workspace("test_author", RUN) == {"ref": "assurance_inputs", "mode": "ro"}
    assert expected_workspace("semantic_judge", RUN) == {"ref": "context_bundle", "mode": "ro"}
    assert expected_workspace("builder", RUN) == {"mode": "rw"} and expected_workspace("planner", RUN) == {"mode": "ro"}
    for profile, ws in (("research", {"ref": "context_bundle", "mode": "ro"}),
                        ("test_author", {"ref": "assurance_inputs", "mode": "ro"}),
                        ("builder", {"ref": "projects/prj_x", "mode": "rw"}),
                        ("planner", {"ref": "projects/prj_x", "mode": "ro"})):
        assert workspace_problems(profile, RUN, ws) == []


# ------------------------------------------------------------------------------------------- adapter, no container
def _request(role, ws, run=RUN):
    return {"run_id": run, "task_id": "tsk_x", "role": role, "task_kind": "VERIFICATION_JOB", "workspace": ws}


def test_the_adapter_refuses_before_anything_is_created(tmp_path, pi_image):  # noqa: F811
    t = PiTrial(root=tmp_path / "trial", model_profiles=[PROFILE], probe=False,
                require_qualification=False)  # not a conformance test: see test_pi_composed_qualification
    a = t.adapter
    a.profile_of = lambda req: "test_author"                    # what the composition derives from committed state
    for ws in ({"ref": "projects/prj_x", "mode": "ro"}, {"ref": "assurance_inputs", "mode": "rw"},
               {"ref": "frozen_candidate", "mode": "ro"}, {"ref": "context_bundle", "mode": "ro"},
               {"ref": "../../outside", "mode": "ro"}):
        with pytest.raises(LaunchRefused, match="WORKSPACE_REFUSED"):
            a._launch(_request("verifier", ws), b"{}")
    assert not any(a._stores.rglob("*")) and not (a.root / "projects").exists()
    a.profile_of = None                                         # no composed profile: the role must name one
    with pytest.raises(LaunchRefused, match="no Z4 execution profile"):
        a._launch(_request("verifier", {"ref": "assurance_inputs", "mode": "ro"}), b"{}")


def test_a_symlink_in_the_store_directory_is_refused(tmp_path, pi_image):  # noqa: F811
    t = PiTrial(root=tmp_path / "trial", model_profiles=[PROFILE], probe=False,
                require_qualification=False)  # not a conformance test: see test_pi_composed_qualification
    a = t.adapter
    d = a.store_dir("assurance_inputs", RUN)
    d.mkdir(parents=True)
    os.symlink(tmp_path, d / "escape")                          # points out of the store
    with pytest.raises(LaunchRefused, match="link escape"):
        a._fill_store("assurance_inputs", RUN, b"{}")
    other = a.store_dir("assurance_inputs", "run_01M9QYYYYYYYYYYYYYYYYYYYYY")
    other.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(tmp_path, other)                                 # the store directory itself is a link
    with pytest.raises(LaunchRefused, match="escapes the adapter's store root"):
        a._fill_store("assurance_inputs", "run_01M9QYYYYYYYYYYYYYYYYYYYYY", b"{}")


# ------------------------------------------------------------------------------------------- real containers
PROBE = ("awk '{print $2}' /proc/self/mounts | grep -E '^/(workspace|task|candidate|protected|asmh/run/ws)' "
         "| sed 's/^/SEEN:/'; test -n \"$(ls -A /workspace 2>/dev/null)\" && echo SEEN:/workspace-content; "
         "test -e /task/context-bundle && echo SEEN:/task/context-bundle; "
         "ls -A /assurance; grep -rl " + CANDIDATE_MARK + " /tmp /home /mnt /srv /root /var /opt /workspace /assurance /asmh/run 2>/dev/null | head -3; "
         "touch /assurance/x 2>/dev/null && echo WROTE; echo PROBE-END")


RESEARCH_PLAN: dict = {}             # task id -> the research_plan.update body its run proposes
RESEARCH_BAD: dict = {}              # task id -> a plan the run proposes first, refused by the submission checks


def _research_plan(p):
    """A level 2 research plan for the trial's project (the run's deliverable: mw.completion_gate, CP17-01)."""
    from tests.dev.stage_fixtures import research_plan_body
    return research_plan_body(p.prj)


def plan(kind, task_id):
    if kind == "RESEARCH":
        return [("shell", "pwd; ls -A; awk '{print $2}' /proc/self/mounts | grep -E '^/workspace' | sed 's/^/SEEN:/'; "
                          "touch x 2>/dev/null && echo WROTE; "
                          "python3 -c \"open('/task/y', 'w')\" 2>/dev/null && echo WROTE"),
                *([("research_plan.update", None, RESEARCH_BAD[task_id])] if task_id in RESEARCH_BAD else []),
                ("research_plan.update", None, RESEARCH_PLAN[task_id]),   # its deliverable (completion gate)
                ("text", "research probe: {{shell}}")]
    if kind == "VERIFICATION_JOB":
        return [("shell", PROBE),
                ("output", "test_approve.py", TEST_BODY),
                ("protected_test.submit", None, {"test": "{{protected_test}}"}),   # replaced by the test's plan()
                ("text", "probe: {{shell}}")]
    return [("text", "nothing")]


@pytest.fixture
def trial(tmp_path, pi_image, base_registry):  # noqa: F811
    from tests.dev.test_integration_flow import Clock
    clock = Clock()
    store = InMemoryStateStore(clock=clock.dt)
    (tmp_path / "model").mkdir()
    (tmp_path / "model").chmod(0o777)
    plans = {}
    agent = ScriptedAgent(tmp_path / "model" / "model.sock", lambda k, tid: plans.get(k, plan)(k, tid))
    t = PiTrial(root=tmp_path / "trial", model_profiles=[PROFILE], clock=lambda: clock.at,
                require_qualification=False)  # not a conformance test: see test_pi_composed_qualification
    p = TrialPlatform(store, clock, workspace_of=lambda run: None, **t.control_plane_kwargs())
    submitted = []

    def protected_test(ctx):                 # D composes the real committer; this one reads the body like D's does
        body = thaw(ctx.body)
        submitted.append((body, t.test_body_of(ctx, body["test"]["body"]["content_digest"])))
        return Committed("record:protected_test", "art_" + ctx.run.run_id.split("_", 1)[1], 1)   # a K5 id

    def research_plan(ctx):
        submitted.append((thaw(ctx.body), None))
        return Committed("record:research_plan", "rpl_" + ctx.run.run_id.split("_", 1)[1], 1)   # a K5 id
    cs = planner_committers(p.eng, p.leases)
    cs.update(proposal_committers(p.req))
    cs.update({"protected_test.submit": protected_test, "research_plan.update": research_plan})
    t.bind(p.cp, model_gateway_for=p.cp.model_gateway_for(
               ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
               transports={ROUTE.name: ScriptedTransport(unix_transport(tmp_path / "model" / "model.sock"))},
               requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"}))),
           run_identity=p.cp.run_identity(RUN_KEYS, "k1"), policy=real_decider(base_registry, store),
           policy_bundle=lambda r: POLICY_BUNDLE,
           routing=pinned_routing(served=lambda prov, mid: mid in ROUTE.gateway.prices), profile_document=PROFILE_DOC, gateway_allows=lambda dc: True,
           state_dirs=(str(tmp_path / "state"),),
           pipeline=ProposalPipeline(store, committers=cs, decide=AllowStandIn(), clock=lambda: clock.at),
           qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [])
    yield t, p, agent, submitted, plans
    t.close()
    agent.close()
    store.close()


def _outbox_errors(p):
    with p.store.read() as u:
        return [(i.effect, i.last_error) for i in u.outbox.items() if i.last_error]


def _finish(p, agent, run, tid):
    assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED"), timeout=200), \
        (p.state("execution_run", run), agent.tool_results(tid), _outbox_errors(p))
    with p.store.read() as u:
        rec = u.projections.get("record:run_result", run)
    return thaw(rec.data)["result"] if rec is not None else None


def test_a_test_author_runs_in_its_read_only_inputs_and_sees_no_candidate(trial):
    t, p, agent, submitted, plans = trial
    assert not set(MINE) & set(p.standins)
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    ws = t.workspace_path(p.prj)                                # builder output in the project workspace
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "approve.py").write_text(f"# {CANDIDATE_MARK}\n")
    tid = new_id("tsk")
    job = order_verification_job(
        ordered_by=CONTROLLER, task_id=tid, project_id=p.prj, assurance_type="TEST_AUTHORING",
        subject_ref={"artifact_id": rid, "digest": "sha256:" + "1" * 64},
        request_ref={"artifact_id": rid, "digest": "sha256:" + "2" * 64},
        objective="Write the protected acceptance test of the approve criterion",
        completion_check="protected_test.submit accepted", requirement_refs=[{"id": rid, "version": 1}],
        risk_class="LOW", budget=dict(BUDGET), created_at="2026-12-13T12:00:00Z")
    p.eng.create("task", tid, project_id=p.prj, actor=CONTROLLER, idempotency_key="job-1",
                 data=k5_task(**({k: v for k, v in job.items() if k not in ("id", "version", "state")} or {})))

    def job_plan(kind, task_id):
        steps = plan(kind, task_id)
        steps[2] = ("protected_test.submit", None, {"test": {
            "artifact_type": "ProtectedTest", "schema_version": "1.0.0-draft.3", "project_id": p.prj,
            "version": 1, "created_at": "2026-12-13T12:00:00.000Z", "status": "PROPOSED",
            "produced_by": {"principal": {"id": "verifier", "kind": "agent_role"}},
            "obligation_id": "TO-APPROVE-1", "criterion": f"{rid}.AC1", "requirement": {"id": rid, "version": 1},
            "interface": "POST /expenses/{id}:approve", "mode": "BLACK_BOX",
            "authoring": {"inputs_digest": "sha256:" + "0" * 64, "job_task_id": task_id, "saw_candidate": False},
            "body": {"content_digest": "{{output:test_approve.py}}", "entry": "test_approve.py", "language": "python"},
            "contract": {"preconditions": [], "inputs": {}, "trigger": {"kind": "CALL", "ref": "approve"},
                         "expected": {}, "assertions": [{"subject": "status", "operator": "EQUALS",
                                                         "expected": "APPROVED"}],
                         "polarity": "POSITIVE", "cleanup": []}}})
        # run 11: a typed digest (even the right one) that names no file written to outputs/ is refused in-run,
        # with how to hand the file back; the run then sends the placeholder
        import copy
        import hashlib
        typed = copy.deepcopy(steps[2])
        typed[2]["test"]["body"]["content_digest"] = "sha256:" + hashlib.sha256(TEST_BODY.encode()).hexdigest()
        return steps[:2] + [typed] + steps[2:]
    plans["VERIFICATION_JOB"] = job_plan
    from asmh.core.api import Command
    t0 = p.proj("task", tid)
    failed = p.eng.check(Command("task", tid, "T01", t0.version, SVC, "chk-t01", p.prj))
    p.tick()
    task = p.proj("task", tid)
    with p.store.read() as u:
        why = [(e.transition_id, e.payload.get("to") or e.payload.get("reason"), e.payload.get("details"))
               for e in u.events.since(0) if e.subject_id == tid]
    assert task.state == "LEASED", (task.state, why, failed, p.state("project", p.prj))
    run = task.data["current_run_id"]
    assert t.workspace_of(run) == k1_workspace_of(p.store)(run) == {"ref": "assurance_inputs", "mode": "ro"}
    assert t.confinement_of(run) == {"workspace_root": "/assurance", "outputs_root": "/tmp/asmh-outputs"}
    if not p.proj("execution_run", run).data.get("profile"):
        # B's SandboxManager reads the job run's profile (the role "verifier" names none): A records it when the
        # verification controller's job is leased (asked of A); here the controller records it the same way
        r = p.proj("execution_run", run)
        p.eng.record_data("execution_run", run, {"profile": "test_author"}, expected_version=r.version,
                          project_id=p.prj, actor=CONTROLLER, note="job profile (C13.14 assurance table)")
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    result = _finish(p, agent, run, tid)
    seen = "\n".join(agent.tool_results(tid))
    assert "PROBE-END" in seen and "SEEN:" not in seen and CANDIDATE_MARK not in seen and "WROTE" not in seen, seen
    assert "assurance-inputs.json" in seen
    assert "is not the digest of a file this run wrote to outputs/" in seen and "{{output:<name>}}" in seen, seen
    assert p.state("execution_run", run) == "COMPLETED", result
    got = [s for s in submitted if "test" in s[0]]
    assert len(got) == 1, (submitted, agent.tool_results(tid)[1:])
    (body, data), = got
    digest = body["test"]["body"]["content_digest"]
    assert data == TEST_BODY.encode() and digest.startswith("sha256:")
    assert any(a["digest"] == digest for a in result["artifacts"])
    assert t.output_of(run, "sha256:" + "f" * 64) is None and t.output_of("run_other", digest) is None
    inputs = json.loads(t.adapter.store_dir("assurance_inputs", run).joinpath("assurance-inputs.json").read_bytes()) \
        if t.adapter.store_dir("assurance_inputs", run).exists() else None
    assert inputs is None or CANDIDATE_MARK not in json.dumps(inputs)


def test_a_research_run_completes_in_its_read_only_context_store(trial):
    t, p, agent, submitted, plans = trial
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    fire_project(p.eng, p.prj, "P03", actor=SVC, key="p03")       # a new product needs level 2 research (C09.1)
    p.tick()
    task = p.task_of("RESEARCH")
    assert task.state == "LEASED", task.state
    RESEARCH_PLAN[task.entity_id] = _research_plan(p)
    bad = _research_plan(p)                     # CP18-01: findings at submit, in the run, nothing committed
    bad["plan"]["subtasks"] = bad["plan"]["subtasks"][:1]
    RESEARCH_BAD[task.entity_id] = bad
    run = task.data["current_run_id"]
    assert t.workspace_of(run) == k1_workspace_of(p.store)(run) == {"ref": "context_bundle", "mode": "ro"}
    assert t.confinement_of(run) == {"workspace_root": "/task", "outputs_root": "/tmp/asmh-outputs"}
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    result = _finish(p, agent, run, task.entity_id)
    assert p.state("execution_run", run) == "COMPLETED", result
    out = "\n".join(agent.tool_results(task.entity_id))
    assert "/task" in out and "context-bundle" in out and "SEEN:" not in out and "WROTE" not in out, out
    assert "REJECTED" in out and "exactly one SYNTHESIS subtask" in out, out        # the model saw the finding
    plans_committed = [b for b, _ in submitted if "plan" in b]
    assert plans_committed == [RESEARCH_PLAN[task.entity_id]], plans_committed    # the refused plan never committed


@pytest.mark.parametrize("hostile", [
    lambda pid: {"ref": f"projects/{pid}", "mode": "ro"},          # the project workspace (candidate code)
    lambda pid: {"ref": "context_bundle", "mode": "rw"},           # its own store, writable
    lambda pid: {"ref": "protected_test_store", "mode": "ro"},     # another trust zone's store
    lambda pid: {"ref": "context_bundle/../../etc", "mode": "ro"},  # traversal
], ids=["project-workspace", "writable-store", "protected-store", "traversal"])
def test_an_unauthorised_workspace_in_the_real_start_request_starts_nothing(trial, hostile):
    """C2/C3 (checkpoint 12) in actual execution: the composed path (launcher, B's SandboxManager, the adapter) is
    given a start request whose K1 workspace the run's profile does not allow (a hostile or broken workspace port).
    The run never starts, no container exists for it and no store directory is filled."""
    import subprocess as sp
    t, p, agent, submitted, plans = trial
    elic = to_requirements(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr, OWNER)
    p.fire("requirement", rid, "Q02")
    fire_project(p.eng, p.prj, "P03", actor=SVC, key="p03")
    p.tick()
    task = p.task_of("RESEARCH")
    run = task.data["current_run_id"]
    t.request_builder._ws = lambda tk: hostile(p.prj)
    acks, start = [], t.adapter.start

    def recording_start(*a, **kw):
        ack = start(*a, **kw)
        acks.append(dict(ack))
        return ack
    t.adapter.start = recording_start
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    time.sleep(2)
    assert p.state("execution_run", run) not in ("RUNNING", "COMPLETED"), p.state("execution_run", run)
    errs = " ".join(str(e) for e in _outbox_errors(p))
    # refused by the adapter's start check, or the start request never left the control plane (K5 schema: a
    # pre-specification run is read-only, a ref has no traversal)
    assert [a for a in acks if a["status"] == "REFUSED" and "WORKSPACE_REFUSED" in a["reason"]] \
        or (not acks and "start-request fails" in errs), (acks, errs)
    names = sp.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True).stdout
    assert run.lower() not in names.lower(), names
    assert not t.adapter.store_dir("context_bundle", run).exists()
    assert not agent.requests                                          # no model call was ever made
