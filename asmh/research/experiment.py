"""The research_experiment execution profile (S2.6.1; FR-RS-08; LLD C09.14 G03; K2 AUTH-1; trust-zones.yaml;
AT-FR-RS-08).

A RESEARCH task whose plan contains SPIKE or REPRODUCTION nodes runs in this profile: a writable per-task scratch
workspace (never merged), the product only as a read-only snapshot, datasets read-only by digest, the context bundle
read-only, network through the registry proxy only, the run identity `run-workload` (never a signing identity), a
separate experiment budget and a fenced lease. Its results enter the project only as spike reports that the
controller replays (SR-16, ResearchController.replay_spike).

This module checks a concrete sandbox plan against the profile as the contract defines it
(asmh/core/contracts/trust-zones.yaml, the packaged copy of the frozen baseline) and re-runs the CHK-12 isolation
rules ISO-1..ISO-4 on the profile itself, so a drifted contract copy fails here too. The sandbox itself is B's
(asmh.security plan_vm / agent VM runtime); B composes `check_experiment_plan` into the plan it launches.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Mapping

import yaml

from asmh.core.api import PolicyDenied

PROFILE = "research_experiment"
SIGNING_IDENTITIES = frozenset({"asmh-verification-controller", "asmh-build-service", "asmh-lifecycle-manager"})
EXPERIMENT_NODE_TYPES = frozenset({"SPIKE", "REPRODUCTION"})


@lru_cache(maxsize=1)
def trust_zones() -> dict:
    return yaml.safe_load(resources.files("asmh.core").joinpath("contracts", "trust-zones.yaml").read_text(encoding="utf-8"))


def profile(profile_id: str = PROFILE) -> dict:
    for p in trust_zones()["profiles"]:
        if p["id"] == profile_id:
            return p
    raise PolicyDenied(f"no execution profile {profile_id}")


def iso_problems(tz: Mapping | None = None, profile_id: str = PROFILE) -> list[str]:
    """CHK-12 (ISO-1..ISO-4) restricted to one profile (reference tools/validate_contracts.py chk12)."""
    tz = tz or trust_zones()
    stores, services = tz["stores"], tz["services"]
    p = next((x for x in tz["profiles"] if x["id"] == profile_id), None)
    if p is None:
        return [f"no profile {profile_id}"]
    E = []
    if p.get("executes_untrusted_code"):
        if p.get("identity") in SIGNING_IDENTITIES:
            E.append(f"ISO-1: {p['id']} runs untrusted code with signing identity {p['identity']}")
        if set(p.get("routes") or ()) & {"signer", "kms"}:
            E.append(f"ISO-1: {p['id']} runs untrusted code with a route to the signer")
        for name, sv in services.items():
            if "signing" in (sv.get("tags") or ()) and name in (p.get("routes") or ()):
                E.append(f"ISO-1: {p['id']} routes to {name}")
        prot = [m["store"] for m in p.get("mounts") or () if "protected" in stores[m["store"]].get("tags", ())]
        if prot:
            E.append(f"ISO-2: {p['id']} runs untrusted code and mounts protected stores {prot}")
        if any(m["mode"] == "rw" for m in p.get("mounts") or () if "untrusted_writable" not in stores[m["store"]].get("tags", ())):
            E.append(f"{p['id']}: untrusted profile writes a non-workspace store")
    if p.get("zone") == "Z3" and p.get("executes_untrusted_code"):
        E.append(f"ISO-4: {p['id']} in Z3 executes untrusted code")
    return E


@dataclass(frozen=True)
class ExperimentPlan:
    """A concrete sandbox plan for one research task's experiments."""
    task_id: str
    mounts: tuple[tuple[str, str], ...]          # (store, mode)
    network: str
    identity: str
    routes: tuple[str, ...]
    lifetime: str
    experiment_budget_usd: float
    product_budget_shared: bool = False           # the experiment spends from the product task budget


def check_experiment_plan(plan: ExperimentPlan) -> list[str]:
    """Problems with a sandbox plan for the research_experiment profile: exactly the profile's mounts and modes,
    its network, identity, routes and lifetime, a separate positive experiment budget, and the profile itself
    passing ISO-1..ISO-4. Empty = the plan may be launched."""
    prof = profile()
    want = {m["store"]: m["mode"] for m in prof["mounts"]}
    stores = trust_zones()["stores"]
    E = list(iso_problems())
    seen = set()
    for store, mode in plan.mounts:
        if store in seen:
            E.append(f"store {store} mounted twice")
        seen.add(store)
        if store not in stores:
            E.append(f"unknown store {store}")
        elif "protected" in stores[store].get("tags", ()):
            E.append(f"research experiment may not mount protected store {store} (ISO-2)")
        elif store not in want:
            E.append(f"profile {PROFILE} does not mount {store} (for example the product workspace is never writable)")
        elif mode != want[store]:
            E.append(f"{store} mounted {mode}, profile allows {want[store]}")
    missing = sorted(set(want) - seen)
    if "scratch_workspace" in missing:
        E.append("the experiment needs its per-task scratch workspace")
    if plan.network != prof["network"]:
        E.append(f"network {plan.network!r}; the profile allows only {prof['network']!r}")
    if plan.identity != prof["identity"] or plan.identity in SIGNING_IDENTITIES:
        E.append(f"identity {plan.identity!r}; the profile runs as {prof['identity']!r}")
    extra = sorted(set(plan.routes) - set(prof["routes"]))
    if extra:
        E.append(f"routes {extra} are not in the profile")
    if plan.lifetime != prof["lifetime"]:
        E.append(f"lifetime {plan.lifetime!r}; the profile is {prof['lifetime']!r}")
    if plan.product_budget_shared or not (isinstance(plan.experiment_budget_usd, (int, float)) and plan.experiment_budget_usd > 0):
        E.append("experiments need a separate positive experiment budget reserved at T03 (G03)")
    return E


def needs_experiment_profile(research_plan: Mapping) -> bool:
    return any(s.get("type") in EXPERIMENT_NODE_TYPES for s in research_plan.get("subtasks") or ())


def required_profile(research_plan: Mapping) -> str:
    """AUTH-1: research_experiment when the plan has SPIKE or REPRODUCTION nodes, otherwise the plain research role
    profile (no workspace; asmh.sched.admission WORKSPACE['research'] = 'none')."""
    return PROFILE if needs_experiment_profile(research_plan) else "research"


def experiment_dependency_scope_ok(scope: str, target: str) -> list[str]:
    """experiment_dependency.add (proposal-kinds.yaml): scope SCRATCH and the lockfile change lands in the scratch
    workspace only, never the product. Admission itself (C19.5, the same registry rules as product dependencies,
    reviewer case RX3-07) is B's dependency controller."""
    E = []
    if scope != "SCRATCH":
        E.append(f"experiment dependency scope {scope!r}; only SCRATCH is allowed")
    if target != "scratch_workspace":
        E.append(f"experiment dependency targets {target!r}; only the scratch workspace may change")
    return E


__all__ = ["EXPERIMENT_NODE_TYPES", "ExperimentPlan", "PROFILE", "check_experiment_plan", "experiment_dependency_scope_ok",
           "iso_problems", "needs_experiment_profile", "profile", "required_profile", "trust_zones"]
