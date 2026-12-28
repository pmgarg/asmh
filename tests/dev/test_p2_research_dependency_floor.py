"""Owner decision 10 (2026-12-24; AUTH-1, C09.14 G03) on the deny floor and the policy engine: `dep.add` of a RESEARCH run only
with scope SCRATCH in the research_experiment profile.

Trusted: `Confinement.run_profile`, which only the dependency controller gives, from the sandbox record of the run. Untrusted: every
parameter. Probed: an agent that sends scope and profile itself, one of them missing or altered, every other task kind and effect,
and the signed bundle that allows the package."""
from __future__ import annotations

from asmh.core.api import InMemoryStateStore
from asmh.policy.api import Confinement, PolicyEngine, deny_floor
from tests.dev.policy_fixtures import RUN, TSK, action_input
from tests.dev.timely import needs_timely_decisions

PKG = {"name": "requests", "version": "2.32.3", "hash": "sha256:" + "a" * 64, "registry": "pypi"}
OPEN = {**PKG, "scope": "SCRATCH", "profile": "research_experiment"}
EXPERIMENT = Confinement(run_profile="research_experiment")


def ask(params, kind="RESEARCH", atype="dep.add"):
    return action_input(atype, "requests", params, subject={"principal": RUN, "kind": "agent_role", "role": "research", "run_id": RUN,
                                                            "task_id": TSK, "task_kind": kind, "fencing_token": 1})


def test_the_floor_opens_only_for_the_scratch_of_a_committed_experiment_run():
    assert deny_floor(ask(OPEN), EXPERIMENT) is None
    refused = "task_kind_forbids:RESEARCH:dep.add"
    for conf in (None, Confinement(), Confinement(run_profile="research"), Confinement("/workspace", "/run-outputs")):
        assert deny_floor(ask(OPEN), conf) == refused                                # the agent's own values open nothing
    for params in (PKG, {**PKG, "scope": "SCRATCH"}, {**PKG, "profile": "research_experiment"}, {**OPEN, "scope": "PRODUCT"},
                   {**OPEN, "scope": "scratch"}, {**OPEN, "scope": ["SCRATCH"]}, {**OPEN, "profile": "builder"}):
        assert deny_floor(ask(params), EXPERIMENT) == refused, params
    for kind in ("DISCOVERY", "ELICITATION", "PLANNING", "VERIFICATION_JOB"):
        assert deny_floor(ask(OPEN, kind), EXPERIMENT) == f"task_kind_forbids:{kind}:dep.add"
    for atype in ("git.merge", "deploy"):
        assert deny_floor(ask(OPEN, atype=atype), EXPERIMENT) == f"task_kind_forbids:RESEARCH:{atype}"


def test_a_context_from_a_runs_own_request_path_never_carries_a_profile():
    assert Confinement.from_mapping({"workspace_root": "/w", "run_profile": "research_experiment"}).run_profile is None


@needs_timely_decisions
def test_the_engine_passes_the_trusted_profile_and_never_the_parameters_alone(base_registry):
    """The shipped bundle would allow this pinned package: only the floor stands before it."""
    engine = PolicyEngine(base_registry, InMemoryStateStore())
    assert engine.recheck(ask(OPEN), confinement=EXPERIMENT)["decision"] == "ALLOW"
    assert engine.recheck(ask(OPEN))["decision"] == "DENY", "defect: NEGATIVE the parameters alone opened the rule"
    d = engine.decide(ask(OPEN))
    assert d["decision"] == "DENY", "defect: NEGATIVE the parameters alone opened the rule"
    assert "task_kind_forbids:RESEARCH:dep.add" in d["reasons"]
