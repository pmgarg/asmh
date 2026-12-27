"""Committer for the agent's `dependency.add` proposal (C02.9 proposal pipeline; K5 proposals/dependency-add; FR-RL-01;
CP18 section 10 "agent dependency proposal" on the production mediation path).

The pipeline (WS-A, asmh/sched/proposals.py) has already checked the envelope, the body schema, the role and task kind
(base bundle data: builders on IMPLEMENTATION, REPAIR and OPERATIONS tasks) and the K6 `proposal.commit` decision.
This committer hands the proposal to the project's dependency controller (B's `DependencyController`), which takes no
fact, hash or decision from the proposer:

* A transitive member (`direct: false`) is recorded as a lock entry of the proposing run (`record:dependency_proposal`,
  PROPOSED). It authorises nothing by itself.
* The direct dependency (`direct: true`) is requested with the lock made of the run's recorded transitive members and
  the direct dependency. The controller fetches the facts from the approved registry, checks the closure against the
  wheels' own Requires-Dist, enforces `dep.add` for the proposing run's subject and admits the closure under the
  approved admission policy (an ASK needs a security_approver's review of the exact view). The proposer's
  `integrity_hash` of each member must equal the sha256 the registry publishes for the artifact the controller chose:
  it is checked, never used.
* ADMITTED: the ack's committed reference is the `record:dependency_admission`; the agent declares it in
  `asmh.deps.json` (name, version, sha256, admission_id), from which D's verifier installs and the merge boundary
  re-checks. APPROVAL_REQUIRED: the proposal is REJECTED with the pending approval id (ApprovalRequired); the agent
  may propose again once a security approver has decided. The proposal record keeps the outcome, so a retried proposal
  (same idempotency key) returns the admission it already produced and never requests a second one.

A project without a composed dependency controller refuses every dependency proposal (fail closed).
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, new_id, thaw
from asmh.security.dep_install import ADMISSION_RECORD, _norm

PROPOSAL_RECORD = "dependency_proposal"
ACTOR = {"id": "asmh-dependency-controller", "kind": "service"}
_SHA256 = re.compile(r"^sha256[:-]([0-9a-f]{64})\Z")


def _derived_id(key: str) -> str:
    h = hashlib.sha256(key.encode()).digest()
    return new_id("art", ms=int.from_bytes(h[:6], "big"), rand=h[6:16])


def run_subject(ctx: Any) -> dict[str, Any]:
    """The proposing run's K6 subject: the same shape the pipeline used for its `proposal.commit` decision."""
    role, kind = ctx.task.get("role"), ctx.task.get("kind")
    return {"kind": "agent_role", "principal": f"{role}:{ctx.run.run_id}", "role": role, "run_id": ctx.run.run_id,
            "task_id": ctx.run.task_id, "task_kind": kind, "fencing_token": ctx.proposal.get("fencing_token")}


def _sha(body: Mapping[str, Any]) -> str:
    m = _SHA256.match(str(body.get("integrity_hash") or ""))
    if m is None:
        raise ValidationError(f"{body.get('name')}: integrity_hash must be sha256 (the registry's published sha256)")
    return "sha256:" + m.group(1)


def dependency_committers(controller_of: Callable[[str], Any]) -> dict[str, Callable[[Any], Mapping[str, Any]]]:
    """`controller_of(project_id)` -> the project's composed DependencyController, or None."""

    def add(ctx: Any) -> Mapping[str, Any]:
        body, run = thaw(ctx.body), ctx.run
        key = ctx.idempotency_key
        if not isinstance(key, str) or not key:
            raise ValidationError("a proposal commit needs an idempotency key")
        ctl = controller_of(run.project_id)
        if ctl is None:
            raise PolicyDenied(f"project {run.project_id} has no dependency controller: dependency proposals fail "
                               "closed")
        if body.get("ecosystem") != ctl.registry.ecosystem or body.get("registry") != ctl.registry.registry:
            raise PolicyDenied(f"{body.get('ecosystem')}/{body.get('registry')} is not this project's approved "
                               f"dependency source ({ctl.registry.ecosystem}/{ctl.registry.registry})")
        name, sha = _norm(str(body["name"])), _sha(body)
        pid = _derived_id(f"dependency.add:{run.run_id}:{key}")
        engine = ctl.engine
        with engine.store.read() as u:
            prior = u.projections.get(f"record:{PROPOSAL_RECORD}", pid)
            members = [thaw(p.data) for p in u.projections.list(f"record:{PROPOSAL_RECORD}")]
        if prior is not None:                                   # a retry of a proposal already decided
            d = thaw(prior.data)
            if d.get("admission_id"):
                return {"entity": f"record:{ADMISSION_RECORD}", "id": d["admission_id"], "version": 1}
            return {"entity": f"record:{PROPOSAL_RECORD}", "id": pid, "version": prior.version}
        rec = {"run_id": run.run_id, "task_id": run.task_id, "name": name, "version": str(body["version"]),
               "integrity_hash": sha, "direct": bool(body["direct"]), "reason": str(body.get("reason") or ""),
               "registry": ctl.registry.registry, "status": "PROPOSED"}
        if not body["direct"]:
            p = engine.put_record(PROPOSAL_RECORD, pid, rec, project_id=run.project_id, actor=dict(ACTOR),
                                  idempotency_key="proposed")
            return {"entity": f"record:{PROPOSAL_RECORD}", "id": pid, "version": p.version}
        lock: dict[str, dict[str, str]] = {}
        for m in members:
            if m.get("run_id") == run.run_id and not m.get("direct") and m.get("status") == "PROPOSED":
                if m["name"] in lock and lock[m["name"]]["version"] != m["version"]:
                    raise ValidationError(f"{m['name']} was proposed at two versions by this run")
                lock[m["name"]] = {"name": m["name"], "version": m["version"], "sha256": m["integrity_hash"]}
        lock[name] = {"name": name, "version": rec["version"], "sha256": sha}
        out = ctl.request([{"name": e["name"], "version": e["version"]} for e in lock.values()], root=name,
                          subject=run_subject(ctx), scope="product",
                          expected_sha256={e["name"]: e["sha256"] for e in lock.values()})
        if out.status != "ADMITTED":
            from asmh.policy.api import ApprovalRequired      # asmh.policy imports asmh.security.api: import late
            raise ApprovalRequired(f"dependency {name} {rec['version']} needs a security approver's decision "
                                   f"(approval {out.approval_id}); propose again once it is decided",
                                   approval_id=out.approval_id, view_digest=out.view_digest)
        engine.put_record(PROPOSAL_RECORD, pid, {**rec, "status": "ADMITTED", "admission_id": out.admission_id,
                                                 "lock": sorted(lock)},
                          project_id=run.project_id, actor=dict(ACTOR), idempotency_key="admitted")
        return {"entity": f"record:{ADMISSION_RECORD}", "id": out.admission_id, "version": 1}

    return {"dependency.add": add}


def experiment_dependency_committers(controller_of: Callable[[str], Any], *, profile_of: Callable[[Any], str | None],
                                     place: Callable[..., None]) -> dict[str, Callable[[Any], Mapping[str, Any]]]:
    """`experiment_dependency.add` (S2.6.1, C09.14 G03; proposal-kinds.yaml "C19.5 admission with scope SCRATCH, then a
    lockfile change in the experiment scratch workspace only"). The same admission as `dependency.add` (registry facts,
    closure, `dep.add` for the proposing run, admission policy, the proposed hash only compared), with scope
    scratch_experiment, which the controller never installs into a product. The body has no direct flag: every package is
    admitted with its own closure, whose other members must be scratch dependencies this run was already admitted (leaves
    first), so each hash was proposed and checked. `profile_of(run)`: the profile of the sandbox the run was launched in;
    `place(run, admission_id, entry, install)`: installs into that run's scratch workspace."""

    def add(ctx: Any) -> Mapping[str, Any]:
        body, run, key = thaw(ctx.body), ctx.run, ctx.idempotency_key
        if not isinstance(key, str) or not key:
            raise ValidationError("a proposal commit needs an idempotency key")
        if body.get("scope") != "SCRATCH" or profile_of(run) != "research_experiment":
            raise PolicyDenied("experiment_dependency.add: only for the scratch workspace of a run launched in the "
                               "research_experiment profile")
        ctl = controller_of(run.project_id)
        if ctl is None:
            raise PolicyDenied(f"project {run.project_id} has no dependency controller: experiment dependencies fail closed")
        if body.get("ecosystem") != ctl.registry.ecosystem or body.get("registry") != ctl.registry.registry:
            raise PolicyDenied(f"{body.get('ecosystem')}/{body.get('registry')} is not this project's approved "
                               f"dependency source ({ctl.registry.ecosystem}/{ctl.registry.registry})")
        name, version, sha = _norm(str(body["name"])), str(body["version"]), _sha(body)
        engine, pid = ctl.engine, _derived_id(f"experiment_dependency.add:{run.run_id}:{key}")
        with engine.store.read() as u:
            prior = u.projections.get(f"record:{PROPOSAL_RECORD}", pid)
            members = {m["name"]: m for m in (thaw(p.data) for p in u.projections.list(f"record:{PROPOSAL_RECORD}"))
                       if m.get("run_id") == run.run_id and m.get("scope") == "SCRATCH" and m.get("status") == "ADMITTED"}
        if prior is not None:
            aid, entry = prior.data["admission_id"], thaw(prior.data["entry"])
        else:
            members[name] = {"name": name, "version": version, "integrity_hash": sha}
            lock = ctl.lock_of(name, {n: m["version"] for n, m in members.items()})
            out = ctl.request([{"name": n, "version": members[n]["version"]} for n in lock], root=name,
                              subject=run_subject(ctx), scope="scratch_experiment",
                              expected_sha256={n: members[n]["integrity_hash"] for n in lock})
            if out.status != "ADMITTED":
                from asmh.policy.api import ApprovalRequired
                raise ApprovalRequired(f"experiment dependency {name} {version} needs a security approver's decision "
                                       f"(approval {out.approval_id}); propose again once it is decided",
                                       approval_id=out.approval_id, view_digest=out.view_digest)
            aid = out.admission_id
            entry = {"admission_id": aid, "name": name, "version": version,
                     "members": [{"name": n, "version": members[n]["version"], "sha256": members[n]["integrity_hash"]}
                                 for n in lock]}
            engine.put_record(PROPOSAL_RECORD, pid, {"run_id": run.run_id, "task_id": run.task_id, "name": name,
                                                     "version": version, "integrity_hash": sha, "scope": "SCRATCH",
                                                     "reason": str(body.get("reason") or ""), "registry": ctl.registry.registry,
                                                     "status": "ADMITTED", "admission_id": aid, "entry": entry},
                              project_id=run.project_id, actor=dict(ACTOR), idempotency_key="admitted")
        place(run, aid, entry, lambda target: ctl.install(aid, target, subject=run_subject(ctx), purpose="scratch_experiment"))
        return {"entity": f"record:{ADMISSION_RECORD}", "id": aid, "version": 1}

    return {"experiment_dependency.add": add}


__all__ = ["PROPOSAL_RECORD", "dependency_committers", "experiment_dependency_committers", "run_subject"]
