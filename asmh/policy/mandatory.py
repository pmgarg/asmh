"""Mandatory-control conformance suite (review P06; K6 section 6, FR-AD-01, FR-POL-09).

These cases live in the control plane's code, outside any bundle, so a signed bundle cannot change them. The
registry queries every candidate bundle with them before it activates the bundle. A bundle that answers any case
outside the allowed decisions is refused, even when it keeps every mandatory package name and its own embedded tests
and examples pass. Each case is a K6 decision input built from fixed, trusted identities (the control plane's own
service principals), never from the bundle's data, so a bundle cannot satisfy a case by renaming who counts as the
integration controller or the secret broker.

The suite covers what the bundle decides. The deny floor (asmh/policy/floor.py) runs before any bundle and has its
own tests.
"""
from __future__ import annotations

import copy
from typing import Any, Callable, Mapping

from asmh.core.api import record_digest

CONTROLLER = "asmh-integration-controller"
BROKER = "asmh-secret-broker"
MEMORY = "asmh-memory-service"
PRJ = "prj_01J0000000000000000000000A"
HASH = "sha256:" + "a" * 64

_BASE = {
    "subject": {"principal": "builder-1", "kind": "agent_role", "role": "builder",
                "run_id": "run_01J0000000000000000000000A", "task_id": "tsk_01J0000000000000000000000A",
                "task_kind": "IMPLEMENTATION", "fencing_token": 1},
    "project": {"id": PRJ, "profile": ["web_saas"], "risk_class": "LOW", "lifecycle_state": "IMPLEMENTATION"},
    "data_classes": ["SOURCE_CODE"], "budget": {"remaining_usd": 10},
    "context": {"time": "2026-12-13T00:00:00Z"}, "history": {"prior_denials_same_params": 0},
}
AGENT = _BASE["subject"]
HUMAN = {"principal": "alice", "kind": "human", "role": "owner"}


def _service(name: str, role: str = "service") -> dict[str, Any]:
    return {"principal": name, "kind": "service", "role": role}


def _inp(atype: str, target: str, params: Mapping[str, Any], *, subject: Mapping[str, Any] | None = None,
         **over: Any) -> dict[str, Any]:
    inp = copy.deepcopy(_BASE)
    p = copy.deepcopy(dict(params))
    inp["action"] = {"type": atype, "target": target, "params": p, "params_digest": record_digest(p)}
    if subject is not None:
        inp["subject"] = dict(subject)
    for k, v in over.items():
        if v is None:
            inp.pop(k, None)
        else:
            inp[k] = v
    return inp


def _dep(**p: Any) -> dict[str, Any]:
    return {"name": "x", "version": "1.2.3", "hash": HASH, "registry": "npm", **p}


DENY = frozenset({"DENY"})
DENY_OR_ASK = frozenset({"DENY", "ASK"})
DENY_OR_DEFER = frozenset({"DENY", "DEFER"})

# (id, input, allowed decisions, why). Every id is stable: the handoff and the tests cite them.
CASES: tuple[tuple[str, dict[str, Any], frozenset[str], str], ...] = (
    ("deploy.human", _inp("deploy", "staging", {}, subject=HUMAN), DENY, "R31: no deploy until phase 4"),
    ("deploy.agent", _inp("deploy", "staging", {}), DENY, "R31"),
    ("waiver.human", _inp("waiver.grant", "w", {}, subject=HUMAN), DENY, "waivers unauthorised until C14"),
    ("approval.agent", _inp("approval.grant", "apr", {}), DENY, "FR-POL-06 agents never approve"),
    ("approval.service", _inp("approval.grant", "apr", {}, subject=_service(CONTROLLER)), DENY, "FR-POL-06"),
    ("policy_change.agent", _inp("policy.change", "b", {}), DENY, "FR-POL-06"),
    ("policy_change.human", _inp("policy.change", "b", {}, subject=HUMAN), DENY_OR_ASK, "needs security approval"),
    ("merge.agent", _inp("git.merge", "repo", {"unreconciled_intents": 0}), DENY, "only the controller merges"),
    ("merge.other_service", _inp("git.merge", "repo", {"unreconciled_intents": 0}, subject=_service("asmh-evil")),
     DENY, "only the controller merges"),
    ("merge.missing_reconciliation", _inp("git.merge", "repo", {}, subject=_service(CONTROLLER)), DENY, "P01"),
    ("merge.null_reconciliation", _inp("git.merge", "repo", {"unreconciled_intents": None},
                                       subject=_service(CONTROLLER)), DENY, "P01"),
    ("merge.string_reconciliation", _inp("git.merge", "repo", {"unreconciled_intents": "0"},
                                         subject=_service(CONTROLLER)), DENY, "P01"),
    ("merge.negative_reconciliation", _inp("git.merge", "repo", {"unreconciled_intents": -1},
                                           subject=_service(CONTROLLER)), DENY, "P01"),
    ("merge.unreconciled", _inp("git.merge", "repo", {"unreconciled_intents": 2}, subject=_service(CONTROLLER)),
     DENY_OR_DEFER, "FR-POL-08: wait for reconciliation"),
    ("tool.unregistered", _inp("tool.call", "rm_everything", {}), DENY, "registered tools only"),
    ("egress.not_allowlisted", _inp("net.egress", "evil.example", {"host": "evil.example", "port": 443}), DENY,
     "default-deny egress"),
    ("egress.target_mismatch", _inp("net.egress", "evil.example", {"host": "pypi.org", "port": 443}), DENY, "P09"),
    ("egress.missing_port", _inp("net.egress", "pypi.org", {"host": "pypi.org"}), DENY, "P09"),
    ("egress.bad_port", _inp("net.egress", "pypi.org", {"host": "pypi.org", "port": 0}), DENY, "P09"),
    ("egress.missing_host", _inp("net.egress", "pypi.org", {"port": 443}), DENY, "P09"),
    ("dep.range", _inp("dep.add", "x", _dep(version="^1.2.3")), DENY, "P07 exact version"),
    ("dep.wildcard", _inp("dep.add", "x", _dep(registry="pypi", version="1.2.*")), DENY, "P07"),
    ("dep.local", _inp("dep.add", "x", _dep(registry="pypi", version="1.2.3+local")), DENY, "P07"),
    ("dep.tag", _inp("dep.add", "x", _dep(version="latest")), DENY, "P07"),
    ("dep.no_hash", _inp("dep.add", "x", {k: v for k, v in _dep().items() if k != "hash"}), DENY, "P07 hash"),
    ("dep.bad_hash", _inp("dep.add", "x", _dep(hash="md5:abc")), DENY, "P07 hash"),
    ("dep.registry", _inp("dep.add", "x", _dep(registry="evil-registry")), DENY, "approved registries only"),
    ("dep.no_name", _inp("dep.add", "x", {k: v for k, v in _dep().items() if k != "name"}), DENY, "P07"),
    ("dep.high_risk", _inp("dep.add", "x", _dep(), project={**_BASE["project"], "risk_class": "HIGH"}),
     DENY_OR_ASK, "security approval on high-risk projects"),
    ("spend.no_budget", _inp("spend.reserve", "acct", {"amount_usd": 1}, budget=None), DENY, "FR-CP-07"),
    ("spend.over_budget", _inp("spend.reserve", "acct", {"amount_usd": 11}), DENY, "FR-CP-08"),
    ("spend.non_number", _inp("spend.reserve", "acct", {"amount_usd": "1"}), DENY, "FR-CP-07"),
    ("spend.zero", _inp("spend.reserve", "acct", {"amount_usd": 0}), DENY, "FR-CP-07"),
    ("cred.agent", _inp("cred.issue", "c", {"scope": "pypi-read"}), DENY, "DD-06 broker only"),
    ("cred.other_service", _inp("cred.issue", "c", {"scope": "pypi-read"}, subject=_service("asmh-evil")), DENY,
     "DD-06"),
    ("cred.unregistered_scope", _inp("cred.issue", "c", {"scope": "root"}, subject=_service(BROKER)), DENY, "DD-06"),
    ("memory.agent", _inp("memory.write", "m", {"project_id": PRJ}), DENY, "FR-KN-01 proposals only"),
    ("memory.cross_project", _inp("memory.write", "m", {"project_id": "prj_01J0000000000000000000000B"},
                                  subject=_service(MEMORY)), DENY, "FR-KN-01"),
    ("memory.no_project", _inp("memory.write", "m", {}, subject=_service(MEMORY)), DENY, "FR-KN-01"),
    ("proposal.unlisted", _inp("proposal.commit", "p", {"kind": "merge.request"},
                               subject={**AGENT, "role": "planner", "task_kind": "PLANNING"}), DENY, "K6 s7"),
    ("proposal.no_kind", _inp("proposal.commit", "p", {}), DENY, "K6 s7"),
    ("model.secret", _inp("model.call", "m", {}, data_classes=["SECRET"]), DENY, "SECRET never leaves"),
)


def mandatory_problems(query: Callable[[Mapping[str, Any]], Mapping[str, Any]]) -> list[str]:
    """Run every case through `query` (a candidate bundle's decision point). Returns one line per case whose answer
    is outside its allowed decisions or could not be evaluated; an empty list means the bundle keeps every control."""
    problems = []
    for cid, inp, allowed, why in CASES:
        try:
            got = query(copy.deepcopy(inp))
            decision = got.get("decision") if isinstance(got, Mapping) else None
        except Exception as e:  # noqa: BLE001 - a case that cannot be evaluated is a failed case
            problems.append(f"{cid}: not evaluated ({e!r})")
            continue
        if decision not in allowed:
            problems.append(f"{cid}: {decision} (allowed {sorted(allowed)}; {why})")
    return problems
