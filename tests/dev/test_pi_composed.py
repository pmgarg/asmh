"""S1.6.2 / S1.14.2 / S1.16.7 on the composed control plane: a real Pi container is the build task's runtime.

Everything on the control-plane side is the composition A ships (ControlPlane with B, C and D's guards and effects):
the scheduler leases the build task (T03 with C's runtime_negotiable over the Pi declaration), C's RunLauncher fires
R01, the outbox runs runtime.negotiate and runtime.start through the adapter manager, Pi starts in its sandbox and
reaches the control plane only through its two sockets:

* control.sock: the B2 run endpoints on committed state (EngineRunDirectory: token, current lease, current run),
  permission decisions through the loop monitor, telemetry into the OpenTelemetry collector, the result through
  EngineRunSink (R12 + T06 via the engine, C's run_result_valid against the task's current lease);
* model.sock: the gateway the control plane builds for the run (ControlPlane.model_gateway_for: B's RoutedGateway
  with run_budget = A's BudgetControl), so every model call is reserved on the task's run account first and settled
  from the reported usage.

Only the model is scripted (tests/dev/scripted_model.py) and the probe evidence is a ProbeLedger fixture, as in the
conformance tests. The task ends VERIFYING with the edit made by Pi's harness tools in the task's workspace."""
from __future__ import annotations

import json
import shutil
import subprocess
import time

import pytest

from asmh.adapters.pi.adapter import IMAGE, PiAdapter
from asmh.adapters.pi.model_channel import unix_transport
from asmh.api.telemetry import Collector, completeness
from asmh.core.api import InMemoryStateStore, ReadView, SqliteStateStore, budget_account, bytes_digest, thaw
from asmh.adapters.container.sandbox import ContainerSandboxBackend
from asmh.adapters.workspaces import IncrementWorkspaces
from asmh.adapters.api import container_confinement_of, k1_workspace_of, record_model_provenance
from asmh.adapters.trial import mount_plan_check
from asmh.security.model_routes import ScriptedTransport  # B cp45: a test double declares paid=False
from asmh.security.api import RunRequirements, SandboxManager, sandbox_effects, sandbox_plan
from tests.dev.scripted_model import ScriptedModel
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import ART, Clock, _workspace, to_implementation
from tests.dev.test_pi_adapter import ROOT, LEDGER, LEDGER_RUN, MANIFEST, MREF, PROFILE, ROUTE, out_tokens
from tests.dev.test_runflow import AllowAll, RunPlatform

PI_TOOLS = ["view", "search", "edit", "write", "shell"]
BUDGET = {"tokens": 400000, "cost_usd": 1.0, "wall_seconds": 3600}       # each call's bound: body + 4,096 + 8,192
OBJECTIVE = b'{"manifest": {}, "contents": {"objective": "Fix calc.py so add() adds."}}'


# the builder's deliverable (stage obligations, IMPLEMENTATION row): commit, then merge.request naming that commit
DELIVER = [{"tools": [{"name": "shell", "input": {"command": "git add -A && git -c user.name=pi -c user.email=pi@asmh "
                                                       "commit -qm 'fix add' && git rev-parse HEAD"}}]},
           {"fill_sha": True, "tools": [{"name": "propose", "input": {"kind": "merge.request", "body": {
               "commit": "{{sha}}", "source_branch": "asmh/run", "target_branch": "main"}}}]}]


class PiPlatform(RunPlatform):
    """`script` drives the scripted model double. tools/pi_smoke.py passes script=None with a real route instead
    (route=, ledger=, ledger_run=, transport=None: B's gateway then reaches the provider through PinnedHTTPS), with the
    governance ledger copy and the SMOKE purpose (ledger_path=, reservation_purpose=) its paid gateway re-checks; the
    paid composition itself is refused without a current replay gate pass for ledger_run (model_gateway_for)."""

    def __init__(self, store, clock, root, script, *, route=ROUTE, ledger=LEDGER, ledger_run=LEDGER_RUN,
                 evidence=None, repo=None, bundles=None, context=None, pipeline=None, workspace_port=None,
                 ledger_path=None, reservation_purpose=None, deployed_phase=None):
        self.root = root
        self.workspaces = None                     # repo given: the increment workspace port (S1.17.8) is composed
        (root / "model").mkdir()
        (root / "model").chmod(0o777)
        self.model = ScriptedModel(root / "model" / "model.sock", script) if script is not None else None
        self.collector = Collector(pricing=lambda m: (1.0, 5.0, 0.1, 1.25))
        self.wt = root / "piws" / "wt" / "1"
        self.wt.mkdir(parents=True)
        g = ["git", "-C", str(self.wt), "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q", str(self.wt)], check=True)
        (self.wt / "calc.py").write_text("def add(a, b):\n    return a - b\n")
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "seed"], check=True)
        subprocess.run(["chmod", "-R", "a+rwX", str(root / "piws")], check=True)
        pi = PiAdapter(workspace_root=root / "piws", model_profiles=[PROFILE],
                       bundle_resolver=bundles.resolve if bundles is not None else lambda ref: OBJECTIVE, endpoints=None, token_for=lambda rid: "wl-" + rid,
                       manifest_resolver=lambda ref: MANIFEST if ref == MREF else None,
                       model_gateway_for=lambda req: self.gateway_for(req), clock=lambda: clock.at,
                       run_timeout_s=240, sandbox_plan=lambda run_id: sandbox_plan(self.eng, run_id),
                       model_profile_of=lambda req: {"max_output_tokens": 4096, "context_window": 200000})
        decl = pi.declare()
        super().__init__(store, clock, _workspace(root), adapter=pi, probes_for=decl["capabilities"],
                         tools=lambda task: PI_TOOLS, middleware=lambda task: MREF, telemetry=self.collector,
                         context=(context(self) if context is not None
                                  else lambda r, t: {"ref": "bundle/pi", "digest": bytes_digest(OBJECTIVE)}),
                         sandbox=self._sandbox_manager, evidence=evidence, pipeline=pipeline,
                         workspace_port=workspace_port if repo is None else lambda plat: plat._increment_port(repo),
                         policy=self._run_permissions, deployed_phase=deployed_phase)
        for effect, (owner, fn) in sandbox_effects(self.sandbox).items():   # B's C19 handlers on the plane's outbox
            self.cp.dispatcher.register(effect, owner, fn)
        pi.endpoints = self.b2                     # the adapter's control.sock serves the composed B2 endpoints
        pi.on_model_provenance = lambda rid, prov: record_model_provenance(self.eng, rid, prov)     # C6
        transports = {route.name: ScriptedTransport(unix_transport(root / "model" / "model.sock"))} if self.model is not None else {}
        self.gateway_for = self.cp.model_gateway_for(
            ledger_run=ledger_run, ledger=ledger, routes=(route,), transports=transports,
            requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"})),
            ledger_path=ledger_path, reservation_purpose=reservation_purpose)

    @staticmethod
    def _run_permissions(plat):
        """B's real decider where the plane composes a policy engine (cp.run_permissions), its floor confined by
        the container runtime's write roots; else the test allow-all (this module's own plane has no engine)."""
        import inspect
        rp = getattr(plat.cp, "run_permissions", None)
        if getattr(plat.cp, "policy_engine", None) is None or rp is None \
                or "confinement_of" not in inspect.signature(rp).parameters:
            return AllowAll()
        return rp(confinement_of=container_confinement_of(plat.cp.store))

    def _increment_port(self, repo):
        self.workspaces = IncrementWorkspaces(self.cp.engine, self.cp.increment_workspace, repo=repo,
                                              root=self.root / "piws")
        return self.workspaces

    @staticmethod
    def _sandbox_manager(plat):
        """B's SandboxManager with C's container backend: the adapter manager's SandboxPort and the C19 handler. The
        workspace mount is the increment workspace's ref when that port is composed (the same ref the K1 start
        carries), else the seeded worktree."""
        def ref_of(run):                           # the RequestBuilder (and its port) is composed after the sandbox
            return plat.workspaces.ref_for_run(run) if plat.workspaces is not None else "wt/1"
        import inspect
        kw = {}
        params = inspect.signature(SandboxManager).parameters
        if "workspace_of" in params:   # CR-0014: B checks the K1 workspace (the same {ref, mode} RequestBuilder sends)
            kw["workspace_of"] = k1_workspace_of(plat.cp.store, workspace=lambda t: plat._ws_port(t))
        if "candidate_roots" in params:
            kw["candidate_roots"] = (str(plat.root / "piws"),)
        return SandboxManager(plat.cp.engine, ContainerSandboxBackend(plat.adapter, workspace_ref_of=ref_of),
                              mount_plan_check=mount_plan_check, **kw)

    def close(self):
        for rid in list(self.adapter._runs):
            self.adapter.destroy(rid, reason="test cleanup")
        if self.model is not None:
            self.model.close()
        self.b2.close()


@pytest.fixture(scope="module")
def pi_image():
    if shutil.which("docker") is None:
        pytest.fail("Docker is required for the composed Pi tests (CI python job provides it)")
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode != 0:
        r = subprocess.run([str(ROOT / "tools/build_pi_image.sh"), IMAGE], capture_output=True, text=True, timeout=1200)
        assert r.returncode == 0, r.stderr[-2000:]
    return IMAGE


@pytest.fixture(params=["memory", "sqlite"])
def pip(request, tmp_path, pi_image):
    script = [
        {"tools": [{"name": "view", "input": {"path": "calc.py"}}]},
        {"tools": [{"name": "edit", "input": {"path": "calc.py", "old": "return a - b", "new": "return a + b"}}]},
        *DELIVER,
        {"text": "Fixed add()."},
    ]
    clock = Clock()
    s = (InMemoryStateStore(clock=clock.dt) if request.param == "memory"
         else SqliteStateStore(tmp_path / "s.db", clock=clock.dt))
    p = PiPlatform(s, clock, tmp_path, script)
    yield p
    p.close()
    s.close()


def wait_for(cond, timeout=240):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if cond():
            return True
        time.sleep(0.5)
    return False


def test_a_real_pi_run_drives_the_build_task_to_verifying_on_the_composed_control_plane(pip):
    p = pip
    _, impl = to_implementation(p, budget=BUDGET)
    p.tick()
    t = p.proj("task", impl)
    assert t.state == "LEASED"
    run = t.data["current_run_id"]
    p.tokens["wl-" + run] = run                    # the run's workload token, as the credential broker issues it
    p.launcher.launch(run)
    p.cp.dispatcher.drain()                        # runtime.negotiate -> R03 -> runtime.start -> Pi container
    assert p.state("execution_run", run) == "RUNNING" and p.state("task", impl) == "RUNNING"
    assert thaw(p.proj("execution_run", run).data["runtime"])["name"] == "pi"
    assert wait_for(lambda: p.state("task", impl) == "VERIFYING"), (
        p.state("task", impl), p.state("execution_run", run), p.model.requests[-1:] if p.model.requests else None)

    # the edit was made by Pi's harness tools, in the task's workspace, under permission decisions
    assert (p.wt / "calc.py").read_text() == "def add(a, b):\n    return a + b\n"
    assert len(p.model.requests) == 5                                        # view, edit, commit, propose, end
    sb = sandbox_plan(p.eng, run)                                            # B's C19 plan, created by the outbox
    assert sb["status"] == "ACTIVE" and sb["profile"] == "builder" and sb["stores"] == {
        "workspace": "rw", "context_bundle": "ro"} and sb["backend"]["paths"]["workspace"] == str(p.wt.resolve())
    # every model call was reserved and settled on the run's budget account (A's ledger, via B's gateway)
    with p.store.read() as u:
        acc = budget_account(ReadView(u), "run", run)
    # 10 input tokens a call and what each answer said (CP33-IR07: 4 bytes a token; the propose names a real 40-digit commit)
    commit = subprocess.run(["git", "-C", str(p.wt), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    said = [out_tokens(json.loads(json.dumps(t).replace("{{sha}}", commit))) for t in p.model.script]
    assert acc["spent"]["tokens"] == sum(10 + n for n in said) == 144 and acc["reserved"]["tokens"] == 0, acc
    # the trajectory is the controller's record of the tool calls, and the builder run was audited
    traj = p.trajectory.events(run)
    assert [(e["kind"], e["value"][:10]) for e in traj] == [("FILE_READ", "calc.py"), ("FILE_WRITE", "calc.py"),
                                                           ("COMMAND", "git add -A")], traj   # propose: no K6
    # the result endpoint writes the audit AFTER R12/T06 committed VERIFYING, as a separate write: wait for it (T12 and
    # the merge check refuse until it is there; tests/dev/test_cp28_monitor_audit_order.py)
    assert wait_for(lambda: "monitor_audit" in p.proj("task", impl).data, timeout=60), p.proj("task", impl).data.keys()
    audit = thaw(p.proj("task", impl).data["monitor_audit"])
    assert [(a["run_id"], a["outcome"]) for a in audit] == [(run, "PASS")]   # D's MonitorEnforcer audited the run
    # telemetry arrived through the composed endpoint into the collector: one complete trace tree for the task
    assert completeness(p.collector.spans, tasks=[impl], runs={run: impl}) == []
    names = [s.name for s in p.collector.trace(impl)]
    assert names.count("asmh.run") == 1 and names.count("gen_ai.client") == 5 and names.count("asmh.tool") == 4
    p.adapter.finished(run)


def test_a_pi_run_whose_budget_cannot_take_a_call_never_reaches_the_model(pip):
    """FR-CP-07/08 on the composed path: the task's run budget (2,000 tokens) is below the first call's bound, so
    the gateway refuses it with 429 before forwarding; Pi ends without a model answer and reports FAILED with the
    K5 recovery class BUDGET_EXHAUSTED (LLD C03.5: suspend and escalate), never UNKNOWN. Nothing was spent, no
    reservation is left open and the workspace is unchanged. The run never COMPLETES; how the task moves on a
    FAILED result is A's recovery routing (T07 / T09 / T10 guards on the reported class)."""
    p = pip
    _, impl = to_implementation(p, budget={"tokens": 2000, "cost_usd": 1.0, "wall_seconds": 3600})
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    p.tokens["wl-" + run] = run
    results = []
    orig = p.b2.handle

    def spy(endpoint, run_id, **kw):               # what the runtime reported, as the endpoint received it
        r = orig(endpoint, run_id, **kw)
        if endpoint == "result":
            results.append((kw["body"], r))
        return r
    p.b2.handle = spy
    p.launcher.launch(run)
    p.cp.dispatcher.drain()
    assert p.state("task", impl) == "RUNNING"
    assert wait_for(lambda: not p.adapter.alive(run))
    wait_for(lambda: p.state("execution_run", run) != "RUNNING", timeout=10)
    (body, reply), = results
    assert body["status"] == "FAILED" and body["failure"]["class"] == "BUDGET_EXHAUSTED", body   # not UNKNOWN
    assert p.model.requests == []                                              # the model never saw a request
    assert p.state("task", impl) != "VERIFYING" and p.state("execution_run", run) != "COMPLETED"
    with p.store.read() as u:
        acc = budget_account(ReadView(u), "run", run)
    assert acc is None or (acc["spent"]["tokens"] == 0 and acc["reserved"]["tokens"] == 0), acc
    assert (p.wt / "calc.py").read_text() == "def add(a, b):\n    return a - b\n"


@pytest.mark.parametrize("output,cls", [
    ('429 {"error":{"type":"budget_exhausted","message":"x"}}', "BUDGET_EXHAUSTED"),
    ('403 {"error": {"type": "gateway_refused", "message": "model not pinned"}}', "POLICY"),
    ('502 {"error":{"type":"gateway_upstream_error"}}', "INFRASTRUCTURE"),
    ("Error: something else", "UNKNOWN")])
def test_pi_failure_class_comes_from_the_gateways_error_type(output, cls):
    from asmh.adapters.pi.runtime import gateway_failure_class
    assert gateway_failure_class(output) == cls


def test_a_real_pi_run_edits_the_increment_worktree_of_the_verified_baseline(tmp_path, pi_image, producer,  # noqa: F811
                                                                             verifier):  # noqa: F811
    """S1.17.8 + S1.6.4 on the composed path with a real Pi container: the K1 start's workspace is the task's
    increment worktree (ControlPlane.increment_workspace from the integration controller's verified baseline, its
    signed evidence re-verified in B's store), B's C19 sandbox plan mounts that same worktree rw, and Pi's edit lands
    there on top of the verified commit; the baseline repository's branch is untouched."""
    from asmh.core.api import new_id
    from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
    from tests.dev.test_integration_flow import CONTROLLER_OBSERVED, Evidence
    script = [{"tools": [{"name": "edit", "input": {"path": "calc.py", "old": "return a - b", "new": "return a + b"}}]},
              *DELIVER, {"text": "Fixed add()."}]
    repo = tmp_path / "repo"
    repo.mkdir()
    g = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *a],  # noqa: E731
                                  check=True, capture_output=True, text=True).stdout.strip()
    g("init", "-q", "-b", "main")
    (repo / "calc.py").write_text("def add(a, b):\n    return a - b\n")
    g("add", "-A")
    g("commit", "-q", "-m", "verified")
    commit, tree = g("rev-parse", "HEAD"), g("rev-parse", "HEAD^{tree}")
    clock = Clock()
    s = InMemoryStateStore(clock=clock.dt)
    ev = Evidence(producer, verifier, tmp_path)
    p = PiPlatform(s, clock, tmp_path, script, evidence=ev, repo=repo)
    try:
        _, impl = to_implementation(p, budget=BUDGET)
        rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
        ev.current[p.prj] = {"requirements": {rid: 1}, "commit": commit}
        eid = ev.append(p.prj, rid, commit, "PASS", CONTROLLER_OBSERVED)
        p.eng.put_record("verified_baseline", new_id("art"), {
            "project_id": p.prj, "commit": commit, "tree": tree, "verified_commit": commit, "target_branch": "main",
            "merge_request": "mr-1", "intent": "int_1", "config_digest": "sha256:" + "1" * 64,
            "build_artifacts": {f"candidate:{commit}": ART},     # as record_baseline: the verified candidate archive
            "evidence": [eid], "integration": None, "capability_register_digest": "sha256:" + "4" * 64,
            "sequence": 1}, project_id=p.prj, actor=INTEGRATION_CONTROLLER, idempotency_key="b1")
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        p.tokens["wl-" + run] = run
        p.launcher.launch(run)
        p.cp.dispatcher.drain()
        assert p.state("task", impl) == "RUNNING"
        assert wait_for(lambda: p.state("task", impl) in ("VERIFYING", "FAILED_RETRYABLE", "FAILED_TERMINAL"))
        assert p.state("task", impl) == "VERIFYING", (p.state("task", impl), len(p.model.requests))
        ws = tmp_path / "piws" / "inc" / impl
        assert (ws / "calc.py").read_text() == "def add(a, b):\n    return a + b\n"      # Pi's edit, in the worktree
        assert (p.wt / "calc.py").read_text() == "def add(a, b):\n    return a - b\n"    # not in any other tree
        head = lambda rev: subprocess.run(["git", "-C", str(ws), "rev-parse", rev], capture_output=True,  # noqa: E731
                                          text=True, check=True).stdout.strip()
        assert head("HEAD~1") == commit and head("HEAD") != commit    # Pi's commit, on top of the verified baseline
        assert g("show", "main:calc.py") == "def add(a, b):\n    return a - b"           # the repo branch untouched
        sb = sandbox_plan(p.eng, run)
        assert sb["status"] == "ACTIVE" and sb["backend"]["paths"]["workspace"] == str(ws.resolve())
        assert p.workspaces.record(impl)["evidence"] == [eid]
        p.adapter.finished(run)
    finally:
        p.close()
        ev.close()
        s.close()
