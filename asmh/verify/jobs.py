"""Verification jobs and the TEST_AUTHORING isolation profile (LLD C13.14; K2 AUTH-4; trust-zones ISO-5 profile
`test_author`; FR-VR-22; S1.16.3).

VERIFICATION_JOB is a restricted task kind of the existing scheduler: no new plane, no new agent.

* `order_verification_job` builds the task record. Only the verification controller (service principal
  `asmh-verification-controller`) may order one; the authorisation basis is ASSURANCE_ORDER, the role is verifier, and
  the assurance type selects the execution profile and the only proposal kind the job may submit.
* `refuse_job_proposal` is the rule the proposal pipeline applies to `task_graph.update` and every other proposal: a
  task of kind VERIFICATION_JOB or with basis ASSURANCE_ORDER proposed by any other principal (a planner included) is
  refused.
* `check_mount_plan` checks a sandbox mount plan against the job's profile (trust-zones.yaml). For TEST_AUTHORING the
  only mount is `assurance_inputs` read-only: workspace, scratch workspace, product snapshot, frozen candidate,
  context bundles of builders and every protected store are refused, and network is none_external. The sandbox
  manager (C19, workstream B) must call this before it starts the job; the check is pure so it can also run at
  admission and in tests.
* `assurance_inputs_bundle` refuses any input that is not an approved requirement version, an interface contract or
  a test obligation (AUTH-4 allow-list), so builder output never reaches a test author.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Iterable, Mapping

import yaml

from asmh.core.api import PolicyDenied, ValidationError
from asmh.schemas import k5

CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
# C13.14 table: assurance type -> (execution profile, the proposal kinds the job may submit)
ASSURANCE: Mapping[str, tuple[str, tuple[str, ...]]] = {
    "TEST_AUTHORING": ("test_author", ("protected_test.submit",)),
    "SEMANTIC_JUDGE": ("semantic_judge", ("rubric_score.submit",)),
    "REQUIREMENT_REVIEW": ("semantic_judge", ("rubric_score.submit",)),
    "CLAIM_CHECK": ("semantic_judge", ("claim_verdict.submit",)),
    "TRACE_DISCOVERY": ("trace_discovery", ("trace_link.discover",)),
}
ASSURANCE_INPUT_KINDS = frozenset({"REQUIREMENT_VERSION", "INTERFACE_CONTRACT", "TEST_OBLIGATION"})
TEST_AUTHOR_FORBIDDEN = frozenset({"workspace", "scratch_workspace", "product_snapshot", "frozen_candidate"})


@lru_cache(maxsize=1)
def trust_zones() -> dict:
    text = resources.files("asmh.core").joinpath("contracts", "trust-zones.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)


def profile(profile_id: str) -> dict:
    for p in trust_zones()["profiles"]:
        if p["id"] == profile_id:
            return p
    raise ValidationError(f"no execution profile {profile_id}")


def profile_for(assurance_type: str) -> dict:
    if assurance_type not in ASSURANCE:
        raise ValidationError(f"unknown assurance type {assurance_type!r}")
    return profile(ASSURANCE[assurance_type][0])


def allowed_proposals(assurance_type: str) -> tuple[str, ...]:
    if assurance_type not in ASSURANCE:
        raise ValidationError(f"unknown assurance type {assurance_type!r}")
    return ASSURANCE[assurance_type][1]


def order_verification_job(*, ordered_by: Mapping, task_id: str, project_id: str, assurance_type: str,
                           subject_ref: Mapping, request_ref: Mapping, objective: str, completion_check: str,
                           requirement_refs: list, risk_class: str, budget: Mapping, created_at: str,
                           data_class: str = "SPEC", max_attempts: int = 1, depends_on: Iterable[str] = ()) -> dict:
    if dict(ordered_by) != CONTROLLER:
        raise PolicyDenied("only the verification controller orders a VERIFICATION_JOB (AUTH-4)",
                           issues=[f"ordered by {dict(ordered_by)}"])
    profile_for(assurance_type)
    task = {"id": task_id, "version": 1, "project_id": project_id, "data_class": data_class,
            "created_at": created_at, "created_by": dict(CONTROLLER), "objective": objective,
            "completion_check": completion_check, "kind": "VERIFICATION_JOB", "role": "verifier", "state": "PENDING",
            "assurance_type": assurance_type,
            "authorization_basis": {"kind": "ASSURANCE_ORDER", "ordered_by": dict(CONTROLLER),
                                    "subject_ref": dict(subject_ref), "request_ref": dict(request_ref)},
            "requirement_refs": list(requirement_refs), "depends_on": list(depends_on), "required_policies": [],
            "risk_class": risk_class, "budget": dict(budget), "attempt": 0, "max_attempts": max_attempts}
    k5().validate("entities/task.schema.json", task)
    return task


def refuse_job_proposal(proposer: Mapping, tasks: Iterable[Mapping]) -> list[str]:
    """Problems with a proposal that adds tasks (task_graph.update and any other path). Empty = no job issue."""
    p = []
    for t in tasks:
        basis = (t.get("authorization_basis") or {}).get("kind")
        if t.get("kind") == "VERIFICATION_JOB" or basis == "ASSURANCE_ORDER":
            if dict(proposer) != CONTROLLER:
                p.append(f"task {t.get('id')}: VERIFICATION_JOB / ASSURANCE_ORDER proposed by "
                         f"{proposer.get('kind')}:{proposer.get('id')}; only the verification controller orders jobs")
    return p


@dataclass(frozen=True)
class Mount:
    store: str
    mode: str          # ro | rw


def check_mount_plan(assurance_type: str, mounts: Iterable[Mount], network: str, identity: str | None) -> list[str]:
    """Compare a sandbox plan with the job's profile: exactly the profile's mounts (no extra store, no wider mode),
    the profile's network and identity. For TEST_AUTHORING additionally name the forbidden stores (FR-VR-22)."""
    prof = profile_for(assurance_type)
    allowed = {m["store"]: m["mode"] for m in prof["mounts"]}
    stores = trust_zones()["stores"]
    p = []
    seen = set()
    for m in mounts:
        if m.store in seen:
            p.append(f"store {m.store} mounted twice")
        seen.add(m.store)
        if m.store not in stores:
            p.append(f"unknown store {m.store}")
            continue
        if assurance_type == "TEST_AUTHORING" and m.store in TEST_AUTHOR_FORBIDDEN:
            p.append(f"the test author may not mount {m.store} (ISO-5, FR-VR-22)")
        elif "protected" in stores[m.store].get("tags", []):
            p.append(f"untrusted job may not mount protected store {m.store} (ISO-1)")
        elif m.store not in allowed:
            p.append(f"profile {prof['id']} does not mount {m.store}")
        elif m.mode != allowed[m.store]:
            p.append(f"{m.store} mounted {m.mode}, profile allows {allowed[m.store]}")
    if network != prof["network"]:
        p.append(f"network {network!r}, profile requires {prof['network']!r}")
    if identity != prof.get("identity"):
        p.append(f"identity {identity!r}, profile requires {prof.get('identity')!r}")
    return p


def assurance_inputs_bundle(assurance_type: str, inputs: Iterable[Mapping]) -> list[dict]:
    """AUTH-4 allow-list for TEST_AUTHORING inputs: approved requirement versions, interface contracts, test
    obligations only. Anything else (builder output, candidate code, existing protected tests) is refused."""
    out = []
    for i in inputs:
        if assurance_type == "TEST_AUTHORING":
            if i.get("kind") not in ASSURANCE_INPUT_KINDS:
                raise PolicyDenied(f"assurance input {i.get('ref')!r} of kind {i.get('kind')!r} is not allowed for a "
                                   "test author (AUTH-4)")
            if i.get("kind") == "REQUIREMENT_VERSION" and i.get("state") != "APPROVED":
                raise PolicyDenied(f"requirement {i.get('ref')} is not APPROVED")
        if not i.get("digest"):
            raise ValidationError(f"assurance input {i.get('ref')!r} has no digest")
        out.append(dict(i))
    return sorted(out, key=lambda x: (x["kind"], x["ref"]))
