"""Checkpoint 30 wave 2, worker D1: requirement proof for the rows the owner decisions of 2026-12-23 touch.

* Owner decision 3 (no helper agents / subagents in phase 1; FR-RT-12, FR-RT-13): the phase 1 proof is that no subagent
  can start. Every phase 1 runtime declares no subagent support; the plane itself refuses a runtime whose declaration
  says it can start one (T03 / R01 selection and the adapter manager's start and resume), and a task that asks for the
  K1 ``subagent_inheritance`` capability is never leased; the refusal is logged in the project's hash-chained log.
* Owner decision 11 (v1 supports Pi, Anthropic, GitHub, Web/SaaS; deployment target chosen in phase 4; FR-AD-03).
* FR-VR-05 (verification levels by the LLD C13.4 applicability table), FR-VR-07 (affected-set run per task; the
  release part is deferred to phase 4 by owner decision 2) and FR-VR-11 (canonical DSSE evidence; a revoked record no
  longer satisfies any gate), on the composed control plane.

TRUST ANCHOR of the decision 3 check (``asmh.adapters.conformance.subagent_declaration_problems``, used by
``RuntimeCatalogue.qualification_problem`` and ``AdapterManager._unqualified``): the runtime's own K1 capability
declaration (written by the adapter code, K5-schema validated by ``AdapterBase.declare``, cached once per adapter).
A runtime that can start helper agents but declares ``subagents.supported: false`` is not caught by this check; for
the Pi runtime the composed qualification additionally observes the tools a real run offered its model
(``PiTrial.qualify`` -> ``subagent_problems``). Probes: ABSENT (no ``subagents`` member), EMPTY (``{}``), OLDER COPY
(the catalogue reads the declaration once at registration: a declaration changed afterwards is not re-read; the
adapter's own ``declare`` is cached too, so the two agree), ALTERED TOGETHER WITH ITS METADATA (``supported: false``
but a ``subagent_spawn`` hook or the ``subagent_inheritance`` capability), ALTERNATE PATH (the adapter manager's start
for a run whose R01 was fired by someone else).
"""
from __future__ import annotations

import copy
from pathlib import Path

import pytest

from asmh.adapters.api import ProbeRecord, RuntimeCatalogue
from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.sched.api import PlannerAdmission
from asmh.sched.composition import ControlPlane
from asmh.sched.integration.githost import GitHost
from tests.dev.k1_support import BUNDLE, ProcessAdapter, declaration
from tests.dev.test_integration_flow import Clock, build_item, to_planning
from tests.dev.test_runflow import CAPS, RunPlatform

SUB = "subagent_inheritance"


# ====================================================================================== decision 3: FR-RT-13, FR-RT-12
def _probe(p, cap):
    d = p.adapter.declare()
    return ProbeRecord(new_id("evd"), cap, d["adapter"]["digest"], d["runtime"]["name"], d["runtime"]["version"],
                       True, "2026-12-12T08:00:00Z", "test")


def _build_tasks(p, *policy_sets):
    """One planning cycle that adds one build task per policy set; returns their ids in order."""
    rid, planner = to_planning(p)
    items = [dict(build_item(rid), client_ref=f"impl-{i}", required_policies=list(ps))
             for i, ps in enumerate(policy_sets, 1)]
    return list(PlannerAdmission(p.eng, p.leases).submit(
        planner.entity_id, planner.data["lease_token"],
        {"objectives": ["o1"], "add_tasks": items, "remove_task_ids": []}, idempotency_key="g1"))


def _logged_refusals(p, task_id):
    with p.store.read() as u:
        return [thaw(e.payload)["projection"]["data"] for e in u.events.since(0, project_id=p.prj)
                if e.subject_id == task_id and e.envelope["subject"]["type"] == "record:runtime_rejection"]


def _subagent_runtime(clock):
    """A runtime whose K1 declaration says it can start helper agents (the shape a subagent-capable runtime would
    declare): subagents supported with policy inheritance, the subagent_inheritance capability and the subagent_spawn
    hook. Its name sorts before the platform's own runtime, so the catalogue would try it first."""
    d = declaration(runtime={"name": "aaa-subagent-runtime", "version": "1.0"},
                    adapter={"name": "subagent-adapter", "version": "0.1", "digest": "sha256:" + "22" * 32},
                    capabilities=CAPS + [SUB], policy_hooks=["pre_tool", "permission_request", "subagent_spawn"],
                    subagents={"supported": True, "inherit_policy": True})
    return ProcessAdapter(clock=lambda: clock.at, decl=d, bundles={"bundle/1": BUNDLE})


def _platform_with_a_subagent_runtime():
    """Setup: the runflow platform (production ControlPlane, C's catalogue, guards, launcher and adapter manager) with a
    SECOND registered runtime that can start subagents, registered the way RuntimeCatalogue.__init__ registers one, and
    a PASSING probe record of every capability it declares (subagent_inheritance included): nothing but the plane's
    own refusal can keep it from being chosen."""
    clock = Clock()
    p = RunPlatform(InMemoryStateStore(clock=clock.dt), clock)
    sub = _subagent_runtime(clock)
    d = sub.declare()
    p.catalogue._decl[d["adapter"]["digest"]] = d
    p.catalogue.adapters[d["adapter"]["digest"]] = sub
    p.manager._adapters[d["adapter"]["digest"]] = sub
    for cap in d["capabilities"]:
        p.probes.record(ProbeRecord(new_id("evd"), cap, d["adapter"]["digest"], d["runtime"]["name"],
                                    d["runtime"]["version"], True, "2026-12-12T08:00:00Z", "test"))
    return p, sub


def test_at_fr_rt_13_no_subagent_can_start_a_runtime_that_can_spawn_one_is_never_chosen_and_the_refusal_is_logged():
    """Owner decision 3 (2026-12-23): helper agents stay off in phase 1, so AT-FR-RT-13's phase 1 proof is "no
    subagent can start". On the production ControlPlane (C's RuntimeCatalogue / RuntimeGuards, the adapter manager on
    the plane's outbox) with two registered runtimes, the platform's own (declares no subagents) and one that declares
    subagent support with every declared capability's probe passing:
    (1) a build task that asks for the subagent_inheritance capability is never leased (T03 refused on
        runtime_negotiable, no run, no runtime launched) and the refusal, naming decision 3, is the task's
        record:runtime_rejection in the hash-chained log (one record: a second pass logs nothing new);
    (2) a build task that asks for nothing about subagents is leased on the runtime WITHOUT subagents, never on the
        one that can start them (an agent could spawn one without the task asking), although that one sorts first;
    (3) a planner is offered only the subagent-free runtime's policies (subagent_inheritance is never offered)."""
    p, sub = _platform_with_a_subagent_runtime()
    try:
        assert isinstance(p.cp, ControlPlane)              # the production composition root (its scheduler below)
        (asks,) = _build_tasks(p, [SUB])
        sched = p.cp.scheduler(p.prj)
        sched.tick()
        sched.tick()
        t = p.proj("task", asks)
        assert t.state == "READY" and not t.data.get("current_run_id") and sub.launches == p.adapter.launches == 0  # AT-FR-RT-13: NEGATIVE task-asking-for-a-subagent-is-never-leased
        why = [r for r in _logged_refusals(p, asks) if "owner decision 3" in str(r) and "runtime_negotiable" in str(r)]
        assert len(why) == 1 and why[0]["required_policies"] == [SUB], _logged_refusals(p, asks)  # AT-FR-RT-13: NEGATIVE subagent-refusal-logged-with-decision-3
        served = p.catalogue.served_policies()
        assert set(served) == {p.adapter.declare()["runtime"]["name"]} and SUB not in served[p.adapter.declare()["runtime"]["name"]]
    finally:
        p.close()
    p, sub = _platform_with_a_subagent_runtime()
    try:
        (plain,) = _build_tasks(p, ["cancel"])
        p.cp.scheduler(p.prj).tick()
        t = p.proj("task", plain)
        ran_on = thaw(p.proj("execution_run", t.data["current_run_id"]).data)["runtime"]
        assert ran_on["adapter_digest"] != sub.digest, ran_on  # AT-FR-RT-13: NEGATIVE subagent-capable-runtime-never-chosen-for-any-task
        assert t.state == "LEASED" and ran_on == RuntimeCatalogue.runtime_ref(p.adapter.declare())  # AT-FR-RT-13: POSITIVE runtime-without-subagents-runs-the-task
    finally:
        p.close()


def test_fr_rt_13_the_adapter_manager_never_starts_a_subagent_capable_runtime_whoever_fired_r01():
    """AT-FR-RT-13 (owner decision 3), ALTERNATE PATH of the decision 3 check: a run on the subagent-capable runtime whose R01 was committed anyway (a
    catalogue that does not refuse it, standing for whoever fires R01) reaches the adapter manager's runtime.start
    through the plane's outbox: that adapter is never called, the run ends FAILED and the reason (decision 3) is in the
    run's events."""
    p, sub = _platform_with_a_subagent_runtime()
    try:
        assert isinstance(p.cp, ControlPlane)
        p.catalogue.qualification_problem = lambda decl: None if decl is not None else "unknown"   # setup: R01 by anyone
        (impl,) = _build_tasks(p, ["cancel"])
        p.cp.scheduler(p.prj).tick()
        t = p.proj("task", impl)
        run = t.data["current_run_id"]
        assert t.state == "LEASED" and thaw(p.proj("execution_run", run).data)["runtime"]["adapter_digest"] == sub.digest
        p.launcher.launch(run)                                                 # R01 committed for that runtime
        p.cp.dispatcher.drain()                                                # runtime.start reaches the manager
        assert sub.launches == 0 and p.state("execution_run", run) == "FAILED"  # AT-FR-RT-13: NEGATIVE adapter-manager-never-starts-a-subagent-capable-runtime
        with p.store.read() as u:
            evs = [thaw(e.payload) for e in u.events.since(0, project_id=p.prj) if e.subject_id == run]
        assert "owner decision 3" in str(evs)
    finally:
        p.close()


def test_fr_rt_13_decision_3_check_trust_anchor_probes():
    """The five trust-anchor probes of the declaration check (module doc), plus the phase 1 production runtimes."""
    from pathlib import Path
    from asmh.adapters.conformance import ProbeLedger, run_suite, subagent_declaration_problems, subagent_problems
    from asmh.adapters.container.adapter import ContainerAdapter
    from asmh.adapters.pi.adapter import TOOLS as PI_TOOLS, PiAdapter
    base = declaration()
    assert subagent_declaration_problems(base) == []
    absent = {k: v for k, v in base.items() if k != "subagents"}
    assert subagent_declaration_problems(absent)                                       # ABSENT
    assert subagent_declaration_problems(dict(base, subagents={}))                     # EMPTY
    assert subagent_declaration_problems(dict(base, policy_hooks=["pre_tool", "subagent_spawn"]))     # ALTERED
    assert subagent_declaration_problems(dict(base, capabilities=[*base["capabilities"], SUB]))
    # OLDER COPY: the catalogue keeps the declaration it registered: a runtime registered with subagent support that
    # later answers declare() with an older, clean copy is still refused
    clock = Clock()
    a = _subagent_runtime(clock)
    cat = RuntimeCatalogue([a], ProbeLedger(), clock=lambda: clock.at)
    a._declared = copy.deepcopy(base)
    assert "owner decision 3" in str(cat.qualification_problem(cat.declaration("sha256:" + "22" * 32)))
    # the phase 1 production runtimes declare no subagents, no subagent capability or hook, and no spawning tool
    ws = Path(__import__("tempfile").mkdtemp(prefix="d1-"))
    pi = PiAdapter(workspace_root=ws / "pi", model_profiles=["art_01JF0000000000000000000000"],
                   bundle_resolver=lambda ref: b"", endpoints=None, token_for=lambda rid: "t",
                   manifest_resolver=lambda ref: None, model_gateway_for=lambda r: None)
    box = ContainerAdapter(image="asmh-eval-runner:dev", runtime_argv=["true"], workspace_root=ws / "box",
                           model_profiles=["art_01JF0000000000000000000000"], bundle_resolver=lambda ref: b"")
    for decl in (pi.declare(), box.declare()):
        assert subagent_declaration_problems(decl) == [] and subagent_problems(decl, decl["tools"]) == []
    assert set(pi.declare()["tools"]) == set(PI_TOOLS) and len(PI_TOOLS) <= 6
    # a capability nobody implemented a probe for is recorded FAILED (absent) by the production suite
    lone = ProcessAdapter(clock=lambda: clock.at, decl=declaration(capabilities=[SUB]))
    (rec,) = run_suite(lone, None, ProbeLedger(), workdir=ws, now=clock.at)
    assert rec.capability == SUB and not rec.passed and rec.detail.startswith("NO_PROBE_IMPLEMENTED")


# ====================================================================================== decision 11: FR-AD-03
def test_at_fr_ad_03_v1_supports_one_runtime_provider_host_and_profile_and_no_deployment_target_before_phase_4():
    """Owner decision 11 (2026-12-23): version 1 supports one of each, Pi as the coding agent, Anthropic for models,
    GitHub for code and web apps (Web/SaaS) as the product type; the deployment target is chosen in phase 4.
    Configuration inspection of what phase 1 composes (no single inventory file exists; each class is read where the
    production code fixes it):
    * coding runtime: the only runtime adapters in asmh/ are the Pi adapter and its sandbox base class (the base runs
      whatever argv its caller gives it; no production composition instantiates it alone); Pi declares runtime "pi";
    * model provider: the gateway forwards one pinned provider protocol, Anthropic Messages, to api.anthropic.com;
    * project profile: exactly one executable domain profile (web-saas); any other profile name is not executable;
    * repository host: one host adapter (asmh.sched.integration.githost.GitHost, a Git repository on the controller's
      host); a GitHub API host is phase 4 work by that module's own design, so "GitHub" holds for the corpus sources
      (https://github.com/ only) but not for the product repository: recorded as a limitation, not claimed;
    * deployment target: none; on the composed ControlPlane every deploy/release side effect and the RELEASE project
      state are refused until phase 4 (R31), so no deployment adapter can act in phase 1.
    CR-0052 (owner decision 2026-12-24, "Approve all four"; amends CR-0046 items 3 and 6), clause 3: in phase 1 the
    inspection passes when the configuration names exactly Pi, Anthropic, the local Git product repository and the
    Web/SaaS profile, each with its adapter, and no deployment target (``_phase1_configuration`` read from the
    production code, ``_inspection_problems`` empty; the composed plane takes exactly one MERGE target, a GitHost over
    a local repository path). Report text of the parts not passed here: repository host "GitHub adapter deferred to
    phase 4 (CR-0052)"; deployment target "chosen in phase 4 (CR-0046)". The negatives (a second runtime, provider,
    repository or profile fails) are in the next test."""
    import inspect
    import pkgutil
    import importlib
    import asmh
    from asmh.adapters.sdk import AdapterBase
    from asmh.adapters.pi.adapter import PiAdapter
    from asmh.adapters.container.adapter import ContainerAdapter
    from asmh.core.api import PolicyDenied, RELEASE_INTENTS, submit_intent
    from asmh.security import gateway as G
    from asmh.verify.test_plan import CHECK_ENV, profile_definition_of
    from tests.dev import test_integration_flow as IF
    adapters = set()
    for m in pkgutil.walk_packages(asmh.__path__, "asmh."):
        if not m.name.startswith("asmh.adapters"):
            continue
        mod = importlib.import_module(m.name)
        adapters |= {c for _n, c in inspect.getmembers(mod, inspect.isclass)
                     if issubclass(c, AdapterBase) and c is not AdapterBase and c.__module__.startswith("asmh.")}
    assert adapters == {ContainerAdapter, PiAdapter} and issubclass(PiAdapter, ContainerAdapter)
    from pathlib import Path
    ws = Path(__import__("tempfile").mkdtemp(prefix="d1-ad03-"))
    pi = PiAdapter(workspace_root=ws, model_profiles=["art_01JF0000000000000000000000"], bundle_resolver=lambda r: b"",
                   endpoints=None, token_for=lambda rid: "t", manifest_resolver=lambda ref: None,
                   model_gateway_for=lambda r: None)
    assert pi.declare()["runtime"]["name"] == "pi" and pi.declare()["adapter"]["name"] == "asmh-pi"  # AT-FR-AD-03: POSITIVE one-coding-runtime-adapter-pi
    assert G.PROTOCOL.version.startswith("anthropic-messages/") and G.PROTOCOL.anthropic_version == "2023-06-01"  # AT-FR-AD-03: POSITIVE one-model-provider-protocol-anthropic
    assert set(CHECK_ENV) == {"web-saas"} and profile_definition_of(("web-saas",))["profile_id"] == "web-saas"  # AT-FR-AD-03: POSITIVE one-executable-project-profile-web-saas
    assert profile_definition_of(("cpp-telecom",)) is None          # the second profile is phase 2: not executable
    p = IF.Platform(InMemoryStateStore())
    assert isinstance(p.cp, ControlPlane)
    prj = new_id("prj")
    for kind in RELEASE_INTENTS:
        with pytest.raises(PolicyDenied, match="phase 4"):  # AT-FR-AD-03: NEGATIVE no-deployment-target-before-phase-4
            submit_intent(p.eng, kind, "production", {"release": "r"}, project_id=prj, actor=IF.SVC, origin="d1",
                          idempotency_key=f"d1-{kind}")
    with p.store.read() as u:
        assert u.projections.list("side_effect_intent") == []
    # CR-0052 cl.1/3: exactly one product repository, a local Git repository on the controller's host, is composed
    config = _phase1_configuration()
    assert config["repository"] == ["local-git"]  # AT-FR-AD-03: POSITIVE exactly-one-local-git-product-repository
    assert _inspection_problems(config) == []  # AT-FR-AD-03: POSITIVE phase-1-configuration-names-exactly-pi-anthropic-local-git-web-saas
    p, adapter = _one_composed_repository()
    assert isinstance(adapter.host.repo, Path) and adapter.host.repo.is_dir()      # a local path, no remote host URL
    assert {f for f in GitHost.__dataclass_fields__} == {"repo"}


PHASE1 = {"runtime": ["pi"], "provider": ["anthropic-messages"], "repository": ["local-git"], "profile": ["web-saas"],
          "deployment_target": []}
REPOSITORY_HOST_OPERATIONS = ("head", "merge_tree", "commit_tree", "update_branch", "fetch_commit")


def _phase1_configuration() -> dict[str, list[str]]:
    """What phase 1 composes, read where the production code fixes each class (no single inventory file exists)."""
    import importlib
    import inspect
    import pkgutil
    import asmh
    from asmh.adapters.sdk import AdapterBase
    from asmh.security import gateway as G
    from asmh.verify.test_plan import CHECK_ENV
    runtimes, hosts = set(), set()
    for m in pkgutil.walk_packages(asmh.__path__, "asmh."):
        if m.name == "asmh.evals.separate_grader":       # a program of the grader container: it runs there as a file, nothing imports it
            continue
        mod = importlib.import_module(m.name)
        for _n, c in inspect.getmembers(mod, inspect.isclass):
            if not c.__module__.startswith("asmh."):
                continue
            if m.name.startswith("asmh.adapters") and issubclass(c, AdapterBase) and c is not AdapterBase:
                runtimes.add(c)
            if all(callable(getattr(c, op, None)) for op in REPOSITORY_HOST_OPERATIONS):
                hosts.add(c)
    # a runtime adapter that another one extends is its sandbox base (never composed alone)
    leaves = {c for c in runtimes if not any(o is not c and issubclass(o, c) for o in runtimes)}
    names = sorted(_declared_runtime(c) for c in leaves)
    repos = sorted("local-git" if h is GitHost else h.__qualname__ for h in hosts)
    return {"runtime": names, "provider": [G.PROTOCOL.version.split("/", 1)[0]], "repository": repos,
            "profile": sorted(CHECK_ENV), "deployment_target": []}


def _declared_runtime(cls) -> str:
    import tempfile
    from asmh.adapters.pi.adapter import PiAdapter
    if cls is not PiAdapter:
        return cls.__qualname__                                        # unknown adapter: named by its class
    pi = PiAdapter(workspace_root=Path(tempfile.mkdtemp(prefix="d1-ad03-")),
                   model_profiles=["art_01JF0000000000000000000000"], bundle_resolver=lambda r: b"", endpoints=None,
                   token_for=lambda rid: "t", manifest_resolver=lambda ref: None, model_gateway_for=lambda r: None)
    return pi.declare()["runtime"]["name"]


def _inspection_problems(config) -> list[str]:
    """CR-0052 cl.3: exactly Pi, Anthropic, the local Git product repository and Web/SaaS, and no deployment target."""
    return [f"{k}: {config.get(k)} (phase 1 names exactly {want})" for k, want in PHASE1.items() if config.get(k) != want]


def _one_composed_repository():
    import subprocess
    import tempfile
    from tests.dev import test_integration_flow as IF
    repo = Path(tempfile.mkdtemp(prefix="d1-ad03-repo-"))
    subprocess.run(["git", "init", "-q", "--bare", str(repo)], check=True)
    p = IF.Platform(InMemoryStateStore())
    IF.to_requirements(p)
    adapter = p.cp.merge_adapter(GitHost(repo), project_id=p.prj, repo="asmh-product", protected={"main"})
    p.cp.external_operations({"MERGE": adapter})
    return p, adapter


def test_at_fr_ad_03_a_configuration_naming_a_second_runtime_provider_repository_or_profile_fails(monkeypatch):
    """CR-0052 cl.3: "A configuration that names a second runtime, provider, repository or profile fails." The phase 1
    inspection refuses each (the configuration read from the production code with one more entry of that class), and
    where the production code itself fixes "one", it refuses the second too: a second executable domain profile
    (profile_definition_of), a second product repository on the composed plane (external_operations is composed once,
    one MERGE target) and a second provider host on the model gateway (its egress allow-list is its one upstream).
    No production check refuses a second runtime adapter class: the inspection does (the adapter scan above)."""
    from asmh.core.api import Conflict, ValidationError
    from asmh.security.gateway import GatewayConfig, ModelGateway
    from asmh.verify import test_plan as TP
    base = _phase1_configuration()
    assert _inspection_problems(base) == []
    second = {"runtime": "container-generic", "provider": "openai-chat", "repository": "github", "profile": "cpp-telecom"}
    for k, extra in second.items():
        cfg = copy.deepcopy(base)
        cfg[k] = sorted(cfg[k] + [extra])
        (problem,) = _inspection_problems(cfg)
        assert problem.startswith(f"{k}: ")  # AT-FR-AD-03: NEGATIVE a-second-runtime-provider-repository-or-profile-fails
    cfg = copy.deepcopy(base)
    cfg["deployment_target"] = ["kubernetes"]
    assert _inspection_problems(cfg)
    # profile: a second executable profile is refused by the production profile resolver
    monkeypatch.setitem(TP.CHECK_ENV, "cpp-telecom", dict(TP.WEB_SAAS_CHECK_ENV))
    with pytest.raises(ValidationError, match="more than one executable domain profile"):  # AT-FR-AD-03: NEGATIVE a-second-executable-profile-is-refused
        TP.profile_definition_of(("web-saas", "cpp-telecom"))
    monkeypatch.delitem(TP.CHECK_ENV, "cpp-telecom")
    # repository: the composed plane takes one MERGE target; a second repository cannot be composed beside it
    p, _adapter = _one_composed_repository()
    import subprocess
    import tempfile
    other = Path(tempfile.mkdtemp(prefix="d1-ad03-repo2-"))
    subprocess.run(["git", "init", "-q", "--bare", str(other)], check=True)
    with pytest.raises(Conflict, match="already composed"):  # AT-FR-AD-03: NEGATIVE a-second-product-repository-cannot-be-composed
        p.cp.external_operations({"MERGE": p.cp.merge_adapter(GitHost(other), project_id=p.prj, repo="second",
                                                              protected={"main"})})
    # provider: the gateway forwards to its one upstream; another provider's host is refused by its egress policy
    gw = ModelGateway(GatewayConfig(upstream_host="api.anthropic.com", prices={}, budget_usd=1.0, secret=lambda: ""))
    assert gw.policy.decide("api.anthropic.com", 443).allowed
    assert not gw.policy.decide("api.openai.com", 443).allowed  # AT-FR-AD-03: NEGATIVE a-second-provider-host-is-refused


# ====================================================================================== FR-VR-05, FR-VR-07, FR-VR-11
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402,F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader  # noqa: E402

FAILING_OWN = "from calc import add\n\n\ndef test_add_small():\n    assert add(1, 1) == 3\n"


@pytest.fixture
def lvl(producer, verifier, tmp_path):  # noqa: F811
    """test_verify_build_jobs.Build: a build task VERIFYING on the composed ControlPlane, D's verification controller
    (ControlPlane.verification) over the real VerifierService and isolated Docker executor, B's signed evidence store;
    with the human semantic review port level 4 needs in phase 1 (no calibrated judge before phase 4)."""
    from asmh.verify.api import HumanJudgedReview
    from tests.dev.test_verify_build_jobs import Build
    x = Build(producer, verifier, tmp_path)
    x.semantic = HumanJudgedReview(x.p.eng, x.p.approvals,
                                   human_roles=lambda i: {"rita": {"reviewer"}}.get(i, set()))
    yield x
    x.evidence.close()


def _attempt(b, attempt_id):
    from asmh.verify.api import attempts_of
    (a,) = [a for a in attempts_of(b.p.eng, b.p.prj) if a["id"] == attempt_id]
    return a


@needs_grader
def test_at_fr_vr_05_07_a_low_risk_build_task_shows_levels_1_and_2_and_its_affected_set_run(lvl):
    """AT-FR-VR-05 ("evidence for each task shows levels required by the applicability table in the LLD", C13.4) and
    the task part of AT-FR-VR-07 ("affected-set runs per task") on the composed plane: one worker turn of the
    controller verifies a LOW risk IMPLEMENTATION task with acceptance criteria and T12 succeeds. The controller's own
    obligation set of the run records levels [1, 2] (C13.4: level 1 for every IMPLEMENTATION/REPAIR task, level 2 for
    every task with criteria, nothing else at LOW risk), and its hash-chained verification attempt records the regression
    run: no impact analysis exists in phase 1 (C08.3 is S2.1.2), so the affected set is the candidate's whole suite
    (FR-VR-07 fallback), every selected test ran at level 1 and passed. A consistent copy of that attempt written by
    anyone but the verification controller shows no run (trust anchor: attempts_of over the event log)."""
    import copy as _copy
    from asmh.core.api import thaw as _thaw
    from asmh.verify.api import attempts_of, regression_problems
    from asmh.verify.jobs import CONTROLLER
    b = lvl
    assert isinstance(b.p.cp, ControlPlane)
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and b.p.state("task", b.task) == "SUCCEEDED", act
    obs = _thaw(b.p.proj("task", b.task).data["obligation_set"])
    assert obs["by"] == CONTROLLER["id"] and obs["levels"] == [1, 2], obs.get("levels")  # AT-FR-VR-05: POSITIVE low-risk-build-task-evidence-shows-levels-1-and-2
    att = _attempt(b, obs["attempt_id"])
    assert regression_problems(att, release=False) == [], regression_problems(att, release=False)  # AT-FR-VR-07: POSITIVE task-evidence-shows-its-affected-set-run
    reg = att["data"]["regression"]
    assert reg["scope"] == "FULL_SUITE" and reg["reason"] == "no impact analysis available" and not reg["release"]
    assert reg["tests"] == reg["suite"] == ["tests/test_calc.py"] and reg["outcomes"] == {"tests/test_calc.py": "PASS"}
    # ALTERED TOGETHER WITH ITS METADATA: the same attempt (STARTED + EXECUTED) written by the builder shows nothing
    fid = new_id("art")
    forged = dict(_copy.deepcopy(att["data"]))
    actor = {"id": "builder", "kind": "agent_role"}
    b.p.eng.put_record("verification_attempt", fid, dict(forged, status="STARTED"), project_id=b.p.prj, actor=actor,
                       idempotency_key=f"forge:{fid}:1")
    b.p.eng.put_record("verification_attempt", fid, forged, project_id=b.p.prj, actor=actor,
                       idempotency_key=f"forge:{fid}:2", expected_version=1)
    (f,) = [a for a in attempts_of(b.p.eng, b.p.prj) if a["id"] == fid]
    assert regression_problems(f, release=False), f  # AT-FR-VR-07: NEGATIVE affected-set-run-not-written-by-the-controller-shows-nothing


@needs_grader
def test_at_fr_vr_07_a_failing_affected_set_test_refuses_t12(lvl, tmp_path):
    """AT-FR-VR-07 negative on the composed plane: the candidate serves the criterion (its black-box protected test
    passes) but a test of its affected set fails; the recorded affected-set run shows the FAIL and T12 is refused (the
    run decides, it is not decoration)."""
    from asmh.core.api import thaw as _thaw
    from tests.dev import test_verify_isolation as TVI
    from tests.dev import test_verify_service as TVS
    b = lvl
    b.repo, b.sha = TVS.make_repo(tmp_path / "own", TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 0},
                                                               "tests/test_calc.py": FAILING_OWN})
    b.result = {"commit": b.sha, "claims": [f"{b.crit}: a manager can approve a pending expense"]}
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and act["route"]["own_tests"] == ["tests/test_calc.py"], act  # AT-FR-VR-07: NEGATIVE failing-affected-set-test-refuses-t12
    assert b.p.state("task", b.task) != "SUCCEEDED"
    d = _thaw(b.p.proj("task", b.task).data)
    sets = [d.get("obligation_set")] + list(d.get("superseded_obligation_sets") or [])
    aid = next(s["attempt_id"] for s in sets if isinstance(s, dict) and s.get("attempt_id"))
    assert _attempt(b, aid)["data"]["regression"]["outcomes"] == {"tests/test_calc.py": "FAIL"}


@needs_grader
def test_at_fr_vr_05_a_high_risk_task_selects_levels_3_and_4_and_a_failing_level_3_refuses_t12(lvl):
    """AT-FR-VR-05 on the composed plane for the risk rows of the C13.4 table: a HIGH risk IMPLEMENTATION task selects
    levels 1, 2, 3 (adversarial: mutation testing of the protected suite) and 4 (semantic; its phase 1 fallback is one
    human review). The fixture's server has code the protected test never exercises, so level 3's mutation score is
    below the policy minimum: the run's recorded levels are [1, 2, 3, 4] and T12 is refused on the level 3 gap (a
    required level that does not pass never lets the task succeed)."""
    import dataclasses
    from asmh.core.api import thaw as _thaw
    b = lvl
    b.design()
    b.verifier = dataclasses.replace(b.verifier, semantic_review=b.semantic)
    b.vc.verifier = b.verifier
    base = b.jobs()
    job = lambda r: (lambda j: dict(j, plan=dataclasses.replace(j["plan"], risk_class="HIGH")))(base(r))  # noqa: E731
    (act,) = b.vc.work(b.p.prj, build_job=job)
    assert act["action"] == "T12_REFUSED" and "level 3 mutation FAIL MUTATION_SCORE_LOW" in str(act["failed"]), act  # AT-FR-VR-05: NEGATIVE high-risk-task-with-a-failing-level-3-refused-t12
    assert b.p.state("task", b.task) != "SUCCEEDED"
    d = _thaw(b.p.proj("task", b.task).data)
    sets = [s for s in [d.get("obligation_set")] + list(d.get("superseded_obligation_sets") or []) if isinstance(s, dict)]
    assert sets and sets[-1]["levels"] == [1, 2, 3, 4], [s.get("levels") for s in sets]  # AT-FR-VR-05: POSITIVE high-risk-task-evidence-shows-levels-1-to-4


@pytest.fixture
def composed(producer, verifier, tmp_path):  # noqa: F811
    """test_verify_composed.Composed: a build task VERIFYING on the composed ControlPlane; ControlPlane.verification()
    over the real VerifierService and isolated Docker executor, B's signer, producer and project-scoped evidence
    store; B's evidence_current_signed guard composed into T12."""
    from tests.dev.test_verify_composed import Composed
    x = Composed(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@needs_grader
def test_at_fr_vr_11_canonical_dsse_evidence_satisfies_t12_until_a_signed_revocation_makes_it_stale(composed):
    """AT-FR-VR-11 on the composed plane: "round-trip and cross-implementation canonicalization tests; a revoked
    evidence record no longer satisfies any gate".
    (1) every evidence record the controller published for the verified task is a DSSE envelope whose payload is the
        RFC 8785 serialisation of its statement: the payload equals both the production canonicaliser's and the
        independent RFC-text serialiser's output (tests/dev/jcs_reference.py, no shared code) of the parsed payload,
        and parsing + re-canonicalising round-trips byte for byte; the envelope verifies under the controller identity;
    (2) with that current signed evidence the T12 gate's guards hold (dry run: nothing failed);
    (3) a signed revocation record of one evidence record (the controller's VERIFIER_DEFECT revocation, appended to
        B's store) makes it REVOKED for B's evidence_status and the T12 gate refuses on evidence_current_signed;
    (4) a payload re-serialised non-canonically (same JSON value, other bytes) no longer verifies (the signature is
        over the canonical bytes)."""
    import base64
    import json as _json
    from asmh.core.api import Command, PreconditionFailed, canonical_json
    from asmh.core.api import thaw as _thaw
    from asmh.thread.api import EvidenceRejected, evidence_status
    from tests.dev import jcs_reference
    from tests.dev import test_integration_flow as IF
    c = composed
    assert isinstance(c.p.cp, ControlPlane)
    run = c.verify()
    assert run.outcome == "PASS"
    obs = _thaw(c.p.proj("task", c.task).data["obligation_set"])
    store = c.evidence.store(c.p.prj)
    ids = [o["evidence_id"] for o in obs["observed"]]
    assert ids
    for eid in ids:
        env = store.envelope(eid)
        payload = base64.b64decode(env["payload"])
        value = _json.loads(payload)
        assert payload == canonical_json(value) == jcs_reference.dumps(value)  # AT-FR-VR-11: POSITIVE evidence-payload-is-rfc8785-canonical-in-both-implementations
        assert canonical_json(_json.loads(canonical_json(value))) == payload
        assert c.evidence.verifier.verify_evidence(env).signer_identity == "asmh-verification-controller"
        loose = dict(env, payload=base64.b64encode(_json.dumps(value, indent=1).encode()).decode())
        with pytest.raises(EvidenceRejected):  # AT-FR-VR-11: NEGATIVE non-canonical-payload-bytes-do-not-verify
            c.evidence.verifier.verify_evidence(loose)
    t = c.p.proj("task", c.task)
    t12 = Command("task", c.task, "T12", t.version, IF.VERIFIER, new_id("evt"), c.p.prj)
    assert c.p.eng.check(t12) == []  # AT-FR-VR-11: POSITIVE current-signed-evidence-satisfies-the-t12-gate
    store.append_revocation(c.evidence.producer.revoke(ids[0], "VERIFIER_DEFECT", dict(IF.VERIFIER)))
    rec = store.get(ids[0])
    assert evidence_status(rec, c.evidence.versions(c.p.prj, t.data), c.evidence.revoked()) == "REVOKED"  # AT-FR-VR-11: NEGATIVE revoked-record-status-is-revoked
    failed = c.p.eng.check(t12)
    assert any("evidence_current_signed" in f for f in failed), failed  # AT-FR-VR-11: NEGATIVE revoked-evidence-no-longer-satisfies-the-t12-gate
    with pytest.raises(PreconditionFailed):
        c.p.fire("task", c.task, "T12", IF.VERIFIER)
    assert c.p.state("task", c.task) == "VERIFYING"
