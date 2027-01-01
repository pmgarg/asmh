"""ScriptedAgent (asmh.adapters.api) on PiTrial: a scripted model behind the real Pi runtime, so a trial composes the
whole run path with no stand-in among C's guards (runtime_negotiable, run_result_valid, proposals_settled). A builder
run writes a file, commits it with the shell tool, proposes merge.request naming {{commit}}, and the K1 result the
runtime submits names the same commit (read back with run_result_of)."""
from __future__ import annotations

import subprocess

import pytest

from asmh.adapters.api import PiTrial, ScriptedAgent, k1_workspace_of, run_result_of
from asmh.adapters.scripted_agent import turn_events
from asmh.adapters.pi.model_channel import unix_transport
from asmh.core.api import InMemoryStateStore, ReadView, SqliteStateStore, thaw
from asmh.req.api import proposal_committers
from asmh.sched.proposals import Committed, ProposalPipeline, planner_committers
from asmh.security.model_routes import ScriptedTransport  # B cp45: a test double declares paid=False
from asmh.security.api import RunRequirements
from tests.dev.greenfield import AllowStandIn
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_integration_flow import (DIRECTORY, RUN_KEYS, UNOWNED_EFFECTS, UNOWNED_GUARDS,
                                             CheckpointControlPlane, Clock, Jobs, Platform, standin, standin_effect,
                                             to_implementation)
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, PROFILE, ROUTE
from tests.dev.test_runflow import MINE, MODEL, AllowAll, pinned_routing

PROFILE_DOC = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE", "PROJECT_MEMORY", "TEST_DATA"],
               "max_output_tokens": 128000, "context_window": 1000000}   # run 20: Pi limits come from it
APP = "def approve(expense):\n    expense['status'] = 'APPROVED'\n    return expense\n"


class TrialPlatform(Platform):
    """The integration Platform with the trial's runtime guards (C's, real) instead of their stand-ins."""

    def __init__(self, store, clock, **cp_kw):
        self.store, self.clock, self.jobs, self.evidence = store, clock, Jobs(), None
        self.cp = CheckpointControlPlane(store, DIRECTORY, clock, review_jobs=self.jobs,
                                         standin_guards={n: standin(n) for n in UNOWNED_GUARDS if n not in MINE},
                                         standin_effects={n: standin_effect(n) for n in UNOWNED_EFFECTS}, **cp_kw)
        self.eng, self.leases, self.approvals, self.req = (self.cp.engine, self.cp.leases, self.cp.approvals,
                                                           self.cp.requirements)
        self.owners, self.standins = self.cp.owners, self.cp.standins
        self.prj = None


def _debug(p, agent, run, impl):
    from asmh.adapters.scripted_agent import _system
    with p.store.read() as u:
        rec = u.projections.get("record:run_result", run)
        errs = [(i.effect, i.last_error) for i in u.outbox.items() if i.last_error]
    return (p.state("execution_run", run), len(agent.requests),
            rec and {k: v for k, v in thaw(rec.data).items() if k != "result"}, rec and thaw(rec.data)["result"].get("failure"), rec and thaw(rec.data)["result"].get("final_message"), errs)


def plan(kind, task_id):
    if kind != "IMPLEMENTATION":
        return [("text", "nothing to do")]
    return [("write", "app/approve.py", APP),
            ("commit", "approve expenses"),
            ("merge.request", None, {"source_branch": f"task/{task_id}", "target_branch": "main",
                                     "commit": "{{commit}}"}),
            ("text", "Implemented approve; merge requested for {{commit}}.")]


@pytest.fixture
def trial(tmp_path, pi_image):  # noqa: F811
    yield from _trial(tmp_path, lambda store: AllowAll())


def _trial(tmp_path, policy_of, context_config=None, usage_of=None, profiles=None, routing=None, pi_kw=None, state_file=None):
    """`state_file`: the plane's event log and state as a file on the host. `pi_kw`: extra PiTrial arguments (tests/dev/kvm_eval_trial.py: runtime=MicrovmRuntime(...),
    sandbox_backend=MicrovmSandboxBackend, so every run of the composed plane boots in a Firecracker microVM)."""
    clock = Clock()
    store = SqliteStateStore(state_file, clock=clock.dt) if state_file else InMemoryStateStore(clock=clock.dt)
    (tmp_path / "model").mkdir()
    (tmp_path / "model").chmod(0o777)
    agent = ScriptedAgent(tmp_path / "model" / "model.sock", plan)
    t = PiTrial(root=tmp_path / "trial", model_profiles=[PROFILE], clock=lambda: clock.at,
                require_qualification=False, context_config=context_config,
                **(pi_kw or {}))  # not a conformance test: see test_pi_composed_qualification
    p = TrialPlatform(store, clock, workspace_of=lambda run: None, **t.control_plane_kwargs())
    merges = []
    bare, seed = tmp_path / "product.git", tmp_path / "seed"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    subprocess.run(["git", "clone", "-q", str(bare), str(seed)], check=True, capture_output=True)
    (seed / "README.md").write_text("expense approval\n")
    g = ["git", "-C", str(seed), "-c", "user.name=t", "-c", "user.email=t@x.invalid"]
    subprocess.run(g + ["add", "-A"], check=True)
    subprocess.run(g + ["commit", "-qm", "seed"], check=True)
    subprocess.run(g + ["push", "-q", "origin", "HEAD:main"], check=True, capture_output=True)

    def merge_request(ctx):                      # A/D compose the real merge-request committer; this one records
        merges.append(thaw(ctx.body))
        return Committed("record:merge_request", "art_" + ctx.run.run_id[4:], 1)    # a K5 id, as D's committer
    cs = planner_committers(p.eng, p.leases)
    cs.update(proposal_committers(p.req))
    cs["merge.request"] = merge_request
    t.bind(p.cp, model_gateway_for=p.cp.model_gateway_for(
               ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
               transports={ROUTE.name: ScriptedTransport(unix_transport(tmp_path / "model" / "model.sock"))},
               requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"}))),
           run_identity=p.cp.run_identity(RUN_KEYS, "k1"), policy=policy_of(store), policy_bundle=lambda r: POLICY_BUNDLE,
           routing=routing if routing is not None else pinned_routing(profiles=profiles,
                                                                      served=lambda prov, mid: mid in ROUTE.gateway.prices),
           profile_document=PROFILE_DOC, gateway_allows=lambda dc: True,
           state_dirs=(str(tmp_path / "state"),),
           pipeline=ProposalPipeline(store, committers=cs, decide=AllowStandIn(), clock=lambda: clock.at),
           repo_of=lambda pid: bare,
           qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [],
           usage=usage_of(p) if usage_of is not None else None, profiles=profiles)
    t.bare = bare
    yield t, p, agent, merges
    t.close()
    agent.close()
    store.close()


def test_a_scripted_builder_runs_on_the_real_runtime_path_and_its_merge_request_names_the_result_commit(trial):
    t, p, agent, merges = trial
    assert not set(MINE) & set(p.standins)                     # C's three run guards are real here
    rid, impl = to_implementation(p, budget=BUDGET)
    agent.plan = lambda kind, task_id: plan(kind, task_id) + [
        ("claim", f"{rid}.AC1", "a manager approves a pending expense"),
        ("claim", "req_01M9QNOTTHISTASKXXXXXXXXXX.AC9", "not a criterion of this task")]
    p.tick()
    task = p.proj("task", impl)
    assert task.state == "LEASED"
    run = task.data["current_run_id"]
    assert t.workspace_of(run) == k1_workspace_of(p.store)(run) == {"ref": f"projects/{p.prj}", "mode": "rw"}
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED"), timeout=150), \
        _debug(p, agent, run, impl)
    assert p.state("execution_run", run) == "COMPLETED", agent.tool_results(impl)
    assert p.state("task", impl) == "VERIFYING"                # T06: proposals settled, real guards
    with p.store.read() as u:
        result = run_result_of(ReadView(u), thaw(u.projections.get("task", impl).data), run)
    assert result is not None and len(merges) == 1, (len(agent.requests), list(agent.runs), result["final_message"][:1500])
    assert merges[0]["commit"] == result["commit"] and "app/approve.py" in result["changed_files"]
    with p.store.read() as u:                                  # C6: a scripted run is labelled as such, durably
        rec = thaw(u.projections.get("record:run_result", run).data)
    assert rec["model"]["model_source"] == "TEST_DOUBLE" and rec["model"]["transport"].startswith("unix_transport")
    assert t.adapter.provenance[run] == rec["model"]
    from asmh.adapters.tools import definition_digest        # S1.5.5: every offered tool admitted by digest
    assert t.adapter.tool_admissions[run] == {n: definition_digest(n) for n in
                                              ("read_file", "search", "edit_file", "write_file", "shell")}
    assert result["claims"] == [f"{rid}.AC1: a manager approves a pending expense"]   # the other one is refused
    ws = t.workspace_path(p.prj)                               # a clone of the project repository
    shown = subprocess.run(["git", "-C", str(ws), "show", f"{result['commit']}:app/approve.py"],
                           capture_output=True, text=True)
    assert shown.stdout == APP, shown.stderr
    assert subprocess.run(["git", "-C", str(ws), "show", f"{result['commit']}:README.md"], capture_output=True,
                          text=True).stdout == "expense approval\n"
    # no push from the sandbox (no network, no repository mount): the integration side fetches the candidate
    subprocess.run(["git", "-C", str(t.bare), "fetch", "-q", str(ws), f"{result['commit']}:refs/heads/task/{impl}"],
                   check=True)
    assert [m.get("text") or m["tools"][0]["name"] for m in agent.runs[impl]][:3] == ["write", "shell", "propose"]


def test_the_plan_is_per_task_and_expands_tool_outputs():
    """Model-free unit: turn n of a run is chosen by the number of assistant messages; {{commit}} comes from the
    commit action's tool result of THIS run."""
    a = ScriptedAgent.__new__(ScriptedAgent)
    sha = "a" * 40
    acts = [("commit", "m"), ("merge.request", None, {"commit": "{{commit}}"})]
    first = a._turn(acts, 0, {})
    assert first["tools"][0]["name"] == "shell" and "rev-parse HEAD" in first["tools"][0]["input"]["command"]
    second = a._turn(acts, 1, {"toolu_s0": f"{sha}\n[exit code: 0]"})
    assert second["tools"][0]["input"] == {"kind": "merge.request", "body": {"commit": sha}}
    assert a._turn(acts, 2, {}) == {"text": "done"}
    ev = turn_events(second, 1)
    assert ev[1]["content_block"]["id"] == "toolu_s1"


# ---------------------------------------------------------------------------------------- B's real K6 decider
def run_context(store, run, confinement):
    """The decider's context for a run of these tests, from committed state as A's cp.run_permissions builds it
    (role = the run's profile, K5 task kind); the confinement roots come from the runtime's port
    (asmh.adapters.api.container_confinement_of)."""
    from asmh.adapters.api import run_profile
    with store.read() as u:
        rv = u.projections.get("execution_run", run.run_id)
        task = u.projections.get("task", rv.data["task_id"])
    t = {**thaw(task.data), "id": task.entity_id}
    return {"confinement": confinement(run), "role": run_profile(t, thaw(rv.data)), "task_kind": t["kind"],
            "project": {"id": run.project_id, "profile": ["web_saas"], "risk_class": "LOW",
                        "lifecycle_state": "IMPLEMENTATION"},
            "data_classes": ["SOURCE_CODE"], "context": {"time": "2026-12-13T00:00:00Z"}, "budget": {"remaining_usd": 4.0}}


@pytest.fixture
def decided_trial(tmp_path, pi_image, base_registry):  # noqa: F811
    yield from _trial(tmp_path, lambda store: real_decider(base_registry, store))


def real_decider(registry, store):
    """B's run_permission_decider over the signed base bundle, confined by the container runtime's write roots."""
    from asmh.adapters.api import container_confinement_of
    from asmh.policy.api import PolicyEngine, run_permission_decider
    return run_permission_decider(PolicyEngine(registry, store),
                                  context_of=lambda run: run_context(store, run, container_confinement_of(store)))


def test_write_and_edit_run_through_b_s_real_decider_on_the_signed_base_bundle(decided_trial):
    """Pi's view/write/edit/shell calls ask K6 for the REGISTERED tools (builtin-tools.yaml: read_file, write_file,
    edit_file, shell) with params in their input_schema; the signed base bundle allows them, so the run completes.
    A line-range edit asks once per replaced span, naming the exact lines it replaces."""
    t, p, agent, merges = decided_trial
    rid, impl = to_implementation(p, budget=BUDGET)
    edited = APP.replace("'APPROVED'", "'APPROVED_BY_MANAGER'")
    agent.plan = lambda kind, task_id: [] if kind != "IMPLEMENTATION" else [
        ("write", "app/approve.py", APP),
        ("edit", "app/approve.py", "'APPROVED'", "'APPROVED_BY_MANAGER'"),
        ("edit", "app/approve.py", [[1, 1, "def approve(expense):  # manager approval"]]),
        ("view", "app/approve.py"),
        ("shell", "git status --short"),
        ("commit", "manager approval"),      # the builder's deliverable (stage obligations: an ACCEPTED merge.request)
        ("merge.request", None, {"source_branch": f"task/{task_id}", "target_branch": "main", "commit": "{{commit}}"}),
        ("text", "done")]
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED"), timeout=150), \
        _debug(p, agent, run, impl)
    assert p.state("execution_run", run) == "COMPLETED", agent.tool_results(impl)
    with p.store.read() as u:
        result = run_result_of(ReadView(u), thaw(u.projections.get("task", impl).data), run)
    want = edited.replace("def approve(expense):", "def approve(expense):  # manager approval", 1)
    shown = subprocess.run(["git", "-C", str(t.workspace_path(p.prj)), "show", f"{result['commit']}:app/approve.py"],
                           capture_output=True, text=True)
    assert shown.stdout == want, (shown.stderr, agent.tool_results(impl))
    decided = [e.payload for e in p.store.iter_events() if e.type == "policy.decided"
               and e.payload.get("run_id") == run]
    asked = [(d["input_redacted"]["action"]["target"], d["decision"]) for d in decided]
    assert asked == [("write_file", "ALLOW"), ("edit_file", "ALLOW"), ("edit_file", "ALLOW"), ("read_file", "ALLOW"),
                     ("shell", "ALLOW"), ("shell", "ALLOW")], asked                  # the last one is the commit
    assert thaw(decided[4]["input_redacted"]["action"]["params"]) == {"argv": ["bash", "-c", "git status --short"]}
    assert [thaw(d["input_redacted"]["action"]["params"]) for d in decided[1:3]] == [   # no root in params
        {"path": "app/approve.py", "old": "'APPROVED'", "new": "'APPROVED_BY_MANAGER'"},
        {"path": "app/approve.py", "old": "def approve(expense):", "new": "def approve(expense):  # manager approval"}]
    assert t.confinement_of(run) == {"workspace_root": "/workspace"}


# ------------------------------------------------------------------ S1.6.5 + S1.6.8 on the composed runtime path
def _routed(tmp_path):
    """The trial with the routing table as its model port and the C05.2 profile store composed (A's
    runtime_path(profiles=)): what a production trial binds instead of a fixed model."""
    from asmh.router.api import ModelProfiles
    from tests.dev.test_integration_flow import scripted_profile
    profiles = ModelProfiles({PROFILE: scripted_profile()})
    pin = {"provider": MODEL["provider"], "model_id": MODEL["model_id"], "model_version": MODEL["model_version"],
           "model_profile": {"ref": PROFILE, "digest": profiles.digest(PROFILE)}, "params": {}}
    table = {"entries": {"IMPLEMENTATION": pin}, "data_class_providers": {"SOURCE_CODE": [MODEL["provider"]]},
             "eval_report_ref": "sha256:" + "0" * 64}
    routing = {"table": table, "data_classes_of": lambda task: ["SOURCE_CODE"], "accepted": table,
               "reports": lambda ref: None, "verify_report": lambda r: False,
               "served": lambda prov, mid: mid in ROUTE.gateway.prices}
    return _trial(tmp_path, lambda store: AllowAll(), profiles=profiles, routing=routing), table


def test_a_routed_run_starts_on_the_table_s_pinned_model_and_profile_on_the_composed_path(tmp_path, pi_image):  # noqa: F811
    gen, table = _routed(tmp_path)
    t, p, agent, merges = next(gen)
    try:
        rid, impl = to_implementation(p, budget=BUDGET)
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        t.launcher.launch(run)
        p.cp.dispatcher.drain()
        assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED"), timeout=150), \
            _debug(p, agent, run, impl)
        assert p.state("execution_run", run) == "COMPLETED", agent.tool_results(impl)  # AT-FR-MR-04: POSITIVE needs-met-routed-run-negotiated-and-completes
        r = thaw(p.proj("execution_run", run).data)          # AT-FR-MR-01: on the ExecutionRun, before start
        assert r["model"] == MODEL and r["model_profile"]["artifact_id"] == PROFILE
        with p.store.read() as u:
            route = thaw(u.projections.get("record:run_route", run).data)
            pinned = thaw(u.projections.get("record:model_routing", p.prj).data)
        assert route["model"] == MODEL and route["table_digest"] == t.routed.digest == pinned["digest"]
    finally:
        next(gen, None)


def test_a_task_needing_a_feature_the_pinned_profile_lacks_is_refused_at_negotiation(tmp_path, pi_image):  # noqa: F811
    """AT-FR-MR-04 on the composed path: the routed model's pinned profile (TEXT input only) lacks IMAGES, so K1
    negotiation fails and no runtime process is started."""
    gen, _ = _routed(tmp_path)
    t, p, agent, merges = next(gen)
    try:
        rid, impl = to_implementation(p, budget=BUDGET)
        task = p.proj("task", impl)
        p.eng.record_data("task", impl, {"required_model_features": ["IMAGES"]}, expected_version=task.version,
                          project_id=p.prj, actor={"id": "asmh-planner-test", "kind": "service"},
                          note="test: the task needs image input")
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        t.launcher.launch(run)
        p.cp.dispatcher.drain()
        assert p.state("execution_run", run) == "REJECTED" and not t.live()     # K1 negotiation.fail  # AT-FR-MR-04: NEGATIVE images-task-on-text-profile-refused-at-negotiation
        assert not agent.requests                             # no model call was made  # AT-FR-MR-04: NEGATIVE refused-negotiation-makes-no-model-call
    finally:
        next(gen, None)


# ----------------------------------------------------------- {{ack}}: a propose's ack used by a later action
def test_a_propose_ack_and_its_fields_expand_in_later_actions():
    a = ScriptedAgent.__new__(ScriptedAgent)
    acts = [("dependency.add", None, {"name": "x"}), ("write", "f.txt", "{{ack:status}} {{ack:errors}} [{{ack}}]"),
            ("other.kind", None, {"ref": "{{ack:run_id}}"}), ("text", "{{ack:status}}")]
    ack = '{\n "run_id": "run_01", "status": "ACCEPTED", "errors": [], "committed": {"id": "art_9"}\n}'
    w = a._turn(acts, 1, {"toolu_s0": "[asmh: loop warning]\n" + ack})        # a preamble line before the JSON
    assert w["tools"][0]["input"]["content"] == f"ACCEPTED [] [[asmh: loop warning]\n{ack}]"
    assert a._turn(acts, 2, {"toolu_s0": ack})["tools"][0]["input"]["body"] == {"ref": "run_01"}
    nested = a._turn([acts[0], ("text", "{{ack:committed.id}} {{ack:committed}}")], 1, {"toolu_s0": ack})
    assert nested == {"text": 'art_9 {"id":"art_9"}'}
    later = {"toolu_s0": ack, "toolu_s2": '{"run_id": "run_01", "status": "REJECTED", "errors": ["no"]}'}
    assert a._turn(acts, 3, later) == {"text": "REJECTED"}                    # the latest propose wins
    both = a._turn([*acts[:3], ("text", "{{dependency.add/ack:committed.id}} {{other.kind/ack:status}}")], 3, later)
    assert both == {"text": "art_9 REJECTED"}                                 # an earlier kind's ack is still named by its kind
    plain = a._turn(acts, 1, {"toolu_s0": "[asmh: proposal not delivered: X]"})
    assert plain["tools"][0]["input"]["content"] == "{{ack:status}} {{ack:errors}} [[asmh: proposal not delivered: X]]"


def test_a_real_run_writes_its_own_proposal_ack_into_the_workspace(trial):
    """On the real runtime path: a builder proposes, then writes the ack's status into a file and reads it back."""
    t, p, agent, merges = trial
    rid, impl = to_implementation(p, budget=BUDGET)
    agent.plan = lambda kind, task_id: [
        ("write", "app/approve.py", APP), ("commit", "approve"),
        ("merge.request", None, {"source_branch": f"task/{task_id}", "target_branch": "main", "commit": "{{commit}}"}),
        ("write", "ack.txt", "status={{ack:status}} id={{ack:committed.id}}"), ("shell", "cat ack.txt"),
        ("text", "ack {{shell}}")]
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED"), timeout=150), \
        _debug(p, agent, run, impl)
    with p.store.read() as u:
        result = run_result_of(ReadView(u), thaw(u.projections.get("task", impl).data), run)
    # the proposal-ack the pipeline returned: {proposal_id, status, committed {entity, id, version}}
    assert result is not None and f"ack status=ACCEPTED id=art_{run[4:]}" in result["final_message"], \
        agent.tool_results(impl)

# ------------------------------------------------------------------ S1.5.5: tools admitted by digest at launch
def test_a_run_whose_tools_the_registry_does_not_admit_never_starts(tmp_path, pi_image):  # noqa: F811
    """AT-NFR-SE-04 on the composed path: the registry pins shell to another definition, so the launch is refused
    before any container or model call; with B's packaged registry the same launch admits every offered tool."""
    import json as _json
    from pathlib import Path as _Path
    from asmh.security.tools import ToolRegistry
    doc = _json.loads((_Path(__file__).resolve().parents[2] / "asmh/security/contracts/tool-registry.json").read_text())
    for e in doc["entries"]:
        """Proves AT-NFR-SE-04 (digest-mismatched tool, composed runtime path): the run never starts, no container, no model call."""
        if e["name"] == "shell":
            e["digest"] = "sha256:" + "1" * 64
    gen = _trial(tmp_path, lambda store: AllowAll())
    t, p, agent, merges = next(gen)
    try:
        t.adapter.tool_registry = ToolRegistry.from_records(doc["entries"], doc["version"])
        rid, impl = to_implementation(p, budget=BUDGET)
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        t.launcher.launch(run)
        p.cp.dispatcher.drain()
        assert p.state("execution_run", run) != "RUNNING" and not t.live() and not agent.requests  # AT-NFR-SE-04: NEGATIVE digest-mismatched-tool-run-never-starts
        assert run not in t.adapter.tool_admissions
    finally:
        next(gen, None)


# ------------------------------------------- S1.8.3 on the production path: PiTrial composes the loop monitor
def test_the_trial_composes_the_loop_monitor_so_a_real_run_repeating_a_call_is_suspended_and_its_trajectory_kept(
        trial):
    """A's cold review 4 worker: no production code passed loop_monitor=, so the Pi path had no control-plane loop
    detection and recorded no trajectory (D's MonitorEnforcer audit saw it empty). PiTrial.bind now composes
    RunLoopMonitor by default: the 3rd identical call leaves record:loop_warning, the 4th is denied LOOP_DETECTED and
    the task is SUSPENDED through T07 on the trial's run checkpoint; every requested call is in the run trajectory."""
    t, p, agent, merges = trial
    assert t.loop_monitor is not None
    rid, impl = to_implementation(p, budget=BUDGET)
    agent.plan = lambda kind, task_id: [("shell", "echo same")] * 5 + [("text", "done")]
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert wait_for(lambda: p.state("task", impl) == "SUSPENDED", timeout=150), _debug(p, agent, run, impl)
    with p.store.read() as u:
        warns = [x for x in u.projections.list("record:loop_warning") if x.data.get("run_id") == run]
        traj = u.projections.get("record:run_trajectory", run)
    assert len(warns) == 1 and warns[0].data["count"] == 3
    assert traj is not None and len(thaw(traj.data).get("events") or ()) >= 4, traj and thaw(traj.data)
