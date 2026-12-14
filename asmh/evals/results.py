"""The benchmark result boundary (checkpoint 13 re-review N02, N03, N04, N05; CR-0012 C3-C4 and amendment 3).

`analyse` never takes a qualified result from structures a caller put together. `resolve_batch` derives every input
of a qualified analysis from authenticated records, and `analyse` gives ACCEPTANCE only for its sealed output
(`ResolvedBatch`):

* the trial inventory: an `asmh-trial-preregistration/1` record signed by an OWNER_APPROVER before the batch. It
  holds exactly the protocol's arms x tasks x trials of the batch's slices, each arm's budget and configuration
  (isolation class, model provenance, mandatory controls), and the QA preparation minutes per slice. The register
  refuses any trial not in it, and the batch must finish every one (N03);
* the register: it is bound to that preregistration, and every trial is started (hash-chained start line) before
  it runs. An arm F project carries its start-line digest in its fixed evaluation data (`evaluation.registration`),
  so the event log proves the registration came first. The final head is signed by the EVALUATION_SERVICE key
  (`asmh-trial-register-head/1`), so a rebuilt history is refused (N03);
* each trial's result: an `asmh-trial-execution/1` record signed by the EVALUATION_SERVICE key that ran and graded
  it. It covers outcome, graded score, isolation class, model provenance, mandatory controls, usage, human minutes
  and the environment digest. For arm F it is cross-checked against the control plane's committed state
  (`state_of`): completion facts, recorded model provenance of every run, model spend of the project account, and
  the isolation class of the verification evidence (N03, N04);
* qualification provenance for every arm and ablation, not only F: the execution's isolation, model provenance and
  controls must equal the arm configuration the owner preregistered (N04);
* costs: recomputed from the executions, the owner's signed audit minutes and the preregistered QA preparation
  minutes. A caller's ArmRecord that differs is refused (N05);
* the owner audit: the decision population is read from the event log of the batch's F projects; the signed audit
  completion and clearance must name this batch, this protocol, the final register digest and that population
  (N01, N02).
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ReadView, budget_account, evaluation_of, record_digest, thaw
from asmh.evals.trials import HUMAN_COST_PARTS, PER_TRIAL_PARTS

PREREG_FORMAT = "asmh-trial-preregistration/1"
EXECUTION_FORMAT = "asmh-trial-execution/1"
HEAD_FORMAT = "asmh-trial-register-head/1"
ISOLATION_CLASSES = ("MICROVM", "CONTAINER_NOT_MICROVM", "CONTAINER", "UNKNOWN")
MODEL_SOURCES = ("PROVIDER", "TEST_DOUBLE", "UNRECORDED")
OUTCOMES_DONE = "DONE"
_SHA = re.compile(r"^sha256:[0-9a-f]{64}$")
_SEALED = object()


def _signed(record: Any, fmt: str, what: str) -> tuple[dict, dict, Any]:
    r = thaw(record) if isinstance(record, Mapping) else None
    if not isinstance(r, dict) or r.get("format") != fmt:
        raise PolicyDenied(f"{what}: not a {fmt} record")
    body, signer = r.get("body"), r.get("signer")
    if not isinstance(body, dict) or not isinstance(signer, dict) or not r.get("signature"):
        raise PolicyDenied(f"{what}: body, signer and signature are required")
    if body.get("format_body") != fmt:
        raise PolicyDenied(f"{what}: malformed body")
    return body, signer, r["signature"]


def _usd(v: Any) -> bool:
    return not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v) and v >= 0


# ------------------------------------------------------------------ preregistration (N03)
def batch_arms(p: Mapping[str, Any], slice_ids: Sequence[str]) -> dict[str, list[str]]:
    """arm -> the tasks it runs in a batch of `slice_ids`: F and every comparison arm on every task, each ablation on
    its own slice's tasks."""
    a = p["analysis"]
    sl = [s for s in p["slices"] if s["id"] in slice_ids]
    tasks = [t for s in sl for t in s["tasks"]]
    out = {x: list(tasks) for x in [a["candidate"], *a["comparisons"]]}
    for s in sl:
        for ab in s.get("ablations") or ():
            out[ab["id"]] = list(s["tasks"])
    return out


def expected_inventory(p: Mapping[str, Any], batch_id: str, slice_ids: Sequence[str]) -> list[dict]:
    need = int(p["analysis"]["trials_per_arm_task"])
    return [{"trial_id": f"{batch_id}:{arm}:{task}:{i}", "arm": arm, "task": task, "index": i}
            for arm, tasks in batch_arms(p, slice_ids).items() for task in tasks for i in range(need)]


def preregistration_body(p: Mapping[str, Any], *, batch_id: str, slice_ids: Sequence[str],
                         budgets: Mapping[str, float], arm_configurations: Mapping[str, Mapping[str, Any]],
                         qa_preparation_minutes: Mapping[str, float], registrar: str, registered_at: str) -> dict:
    """What the owner signs before the batch: the exact trial inventory and each arm's budget and configuration."""
    from asmh.evals.protocol import protocol_digest
    return {"format_body": PREREG_FORMAT, "batch_id": batch_id, "protocol_digest": protocol_digest(p),
            "slices": sorted(slice_ids), "inventory": expected_inventory(p, batch_id, sorted(slice_ids)),
            "budgets": {k: float(v) for k, v in sorted(budgets.items())},
            "arm_configurations": {k: dict(v) for k, v in sorted(arm_configurations.items())},
            "qa_preparation_minutes": {k: float(v) for k, v in sorted(qa_preparation_minutes.items())},
            "registrar": registrar, "registered_at": registered_at}


@dataclass(frozen=True)
class Preregistration:
    batch_id: str
    protocol_digest: str
    slices: tuple[str, ...]
    inventory: tuple[Mapping[str, Any], ...]
    budgets: Mapping[str, float]
    arm_configurations: Mapping[str, Mapping[str, Any]]
    qa_preparation_minutes: Mapping[str, float]
    digest: str
    _seal: Any = field(default=None, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        return self._seal is _SEALED

    def entry(self, trial_id: str) -> Mapping[str, Any] | None:
        return next((e for e in self.inventory if e["trial_id"] == trial_id), None)


def verify_preregistration(record: Mapping[str, Any], trust: Any, p: Mapping[str, Any]) -> Preregistration:
    """The owner's signed trial inventory for one batch of protocol `p`: OWNER_APPROVER signature, exactly the
    protocol's inventory for the named slices, a budget and a complete configuration for every arm, and a QA
    preparation figure for every slice."""
    from asmh.evals.protocol import protocol_digest
    from asmh.evals.reviewers import OWNER_APPROVER
    body, signer, sig = _signed(record, PREREG_FORMAT, "trial preregistration")
    if body.get("registrar") != signer.get("identity"):
        raise PolicyDenied("trial preregistration: the signer is not the registrar the record names")
    trust.verify(signer.get("identity"), OWNER_APPROVER, signer.get("key_id"), body, sig, "trial preregistration")
    if body.get("protocol_digest") != protocol_digest(p):
        raise PolicyDenied("trial preregistration: made for another protocol digest")
    slices = list(body.get("slices") or [])
    known = {s["id"] for s in p["slices"]}
    if not slices or not set(slices) <= known or len(set(slices)) != len(slices):
        raise PolicyDenied(f"trial preregistration: slices {slices} are not protocol slices")
    if body.get("inventory") != expected_inventory(p, str(body.get("batch_id")), sorted(slices)):
        raise PolicyDenied("trial preregistration: the inventory is not exactly the protocol's arms x tasks x trials")
    arms = batch_arms(p, slices)
    budgets, confs = body.get("budgets") or {}, body.get("arm_configurations") or {}
    bad = [a for a in arms if not _usd(budgets.get(a)) or budgets.get(a) <= 0]
    bad += [a for a in arms if not isinstance(confs.get(a), Mapping)
            or confs[a].get("isolation") not in ISOLATION_CLASSES or confs[a].get("model") not in MODEL_SOURCES
            or not isinstance(confs[a].get("controls"), list) or not _SHA.match(str(confs[a].get("config_digest")))]
    if bad or set(budgets) != set(arms) or set(confs) != set(arms):
        raise PolicyDenied(f"trial preregistration: budget or configuration missing or malformed for arms "
                           f"{sorted(set(bad) | (set(arms) ^ set(budgets)) | (set(arms) ^ set(confs)))}")
    qa = body.get("qa_preparation_minutes") or {}
    if set(qa) != set(slices) or not all(_usd(v) for v in qa.values()):
        raise PolicyDenied("trial preregistration: QA preparation minutes are required for exactly its slices")
    if not body.get("registered_at"):
        raise PolicyDenied("trial preregistration: registration time required")
    return Preregistration(str(body["batch_id"]), body["protocol_digest"], tuple(sorted(slices)),
                           tuple(body["inventory"]), dict(budgets), {k: dict(v) for k, v in confs.items()}, dict(qa),
                           record_digest(body), _seal=_SEALED)


# ------------------------------------------------------------------ per-trial execution (N03, N04)
def execution_body(*, batch_id: str, trial: Mapping[str, Any], registration: str, config_digest: str,
                   environment_digest: str, outcome: str, infrastructure_failure: bool, score: float | None,
                   grading: Mapping[str, Any], isolation: str, model: str, controls: Sequence[str],
                   usage: Mapping[str, float], human_minutes: Mapping[str, float], project_id: str | None,
                   service: str, completed_at: str) -> dict:
    """What the evaluation service that ran and graded one trial signs."""
    return {"format_body": EXECUTION_FORMAT, "batch_id": batch_id, "trial_id": trial["trial_id"],
            "arm": trial["arm"], "task": trial["task"], "index": trial["index"], "registration": registration,
            "config_digest": config_digest, "environment_digest": environment_digest, "outcome": outcome,
            "infrastructure_failure": bool(infrastructure_failure), "score": None if score is None else float(score),
            "grading": dict(grading), "isolation": isolation, "model": model, "controls": sorted(controls),
            "usage": {k: float(usage.get(k, 0.0)) for k in ("model_usd", "infra_usd", "optimisation_usd")},
            "human_minutes": {k: float(human_minutes.get(k, 0.0)) for k in PER_TRIAL_PARTS},
            "project_id": project_id, "service": service, "completed_at": completed_at}


def verify_execution(record: Mapping[str, Any], trust: Any) -> dict:
    """One trial's signed execution record (EVALUATION_SERVICE). Returns its body."""
    from asmh.evals.reviewers import EVALUATION_SERVICE
    body, signer, sig = _signed(record, EXECUTION_FORMAT, "trial execution")
    if body.get("service") != signer.get("identity"):
        raise PolicyDenied("trial execution: the signer is not the service the record names")
    trust.verify(signer.get("identity"), EVALUATION_SERVICE, signer.get("key_id"), body, sig, "trial execution")
    s = body.get("score")
    if body.get("infrastructure_failure"):
        if s is not None:
            raise PolicyDenied("trial execution: an infrastructure failure carries no score")
    elif isinstance(s, bool) or not isinstance(s, (int, float)) or not 0 <= s <= 1:
        raise PolicyDenied("trial execution: a graded trial has a score in [0, 1]")
    g = body.get("grading") or {}
    if not body.get("infrastructure_failure") and (not g.get("grader") or not _SHA.match(str(g.get("suite_digest")))):
        raise PolicyDenied("trial execution: the score names its grader and graded suite digest")
    if not all(_usd(v) for v in (body.get("usage") or {}).values()) or \
            set(body.get("usage") or {}) != {"model_usd", "infra_usd", "optimisation_usd"}:
        raise PolicyDenied("trial execution: usage is model_usd, infra_usd and optimisation_usd >= 0")
    if set(body.get("human_minutes") or {}) != set(PER_TRIAL_PARTS) or \
            not all(_usd(v) for v in body["human_minutes"].values()):
        raise PolicyDenied(f"trial execution: human minutes are exactly {list(PER_TRIAL_PARTS)} >= 0")
    if not _SHA.match(str(body.get("environment_digest"))) or not body.get("outcome"):
        raise PolicyDenied("trial execution: outcome and environment digest required")
    return body


def register_head_body(register: Any, *, service: str, sealed_at: str) -> dict:
    return {"format_body": HEAD_FORMAT, "batch_id": register.batch_id, "head": register.digest,
            "count": len(register), "preregistration": register.preregistration_digest, "service": service,
            "sealed_at": sealed_at}


def verify_register_head(record: Mapping[str, Any], trust: Any, register: Any) -> dict:
    from asmh.evals.reviewers import EVALUATION_SERVICE
    body, signer, sig = _signed(record, HEAD_FORMAT, "register head")
    if body.get("service") != signer.get("identity"):
        raise PolicyDenied("register head: the signer is not the service the record names")
    trust.verify(signer.get("identity"), EVALUATION_SERVICE, signer.get("key_id"), body, sig, "register head")
    if (body.get("batch_id"), body.get("head"), body.get("count"), body.get("preregistration")) != \
            (register.batch_id, register.unsealed_head, len(register), register.preregistration_digest):
        raise PolicyDenied("register head: the signed head is not this register's final head (history replaced?)")
    return body


# ------------------------------------------------------------------ the resolved batch
@dataclass(frozen=True)
class ResolvedBatch:
    batch_id: str
    protocol_digest: str
    slices: tuple[str, ...]
    register_digest: str
    preregistration_digest: str
    scores: Mapping[str, Mapping[str, list]]
    records: Mapping[str, Any]
    outcomes: Mapping[str, Mapping[str, int]]
    problems: tuple[str, ...]            # provenance and cross-check problems: the result stays DESCRIPTIVE
    clearance: Any
    population_digest: str
    count: int
    _seal: Any = field(default=None, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        return self._seal is _SEALED


StateOf = Callable[[str], Mapping[str, Any]]


def resolve_batch(p: Mapping[str, Any], register: Any, *, preregistration: Mapping[str, Any],
                  trust: Any, store: Any, state_of: StateOf | None,
                  audit_completion: Mapping[str, Any] | None, resolutions: Mapping[str, Mapping[str, Any]]
                  ) -> ResolvedBatch:
    """Resolve one batch from authenticated records (module docstring). Authenticity failures raise PolicyDenied
    (nothing is analysed). Provenance and cross-check failures are collected in `problems`, which keep the result
    DESCRIPTIVE. `state_of(project_id)` reads the control plane's committed state of an F project
    (ControlPlane.trial_state)."""
    from asmh.evals.operator import audit_clearance, audit_sample, decision_population
    from asmh.evals.protocol import ArmRecord, protocol_digest
    pre = verify_preregistration(preregistration, trust, p)
    if register.batch_id != pre.batch_id or register.preregistration_digest != pre.digest:
        raise PolicyDenied("the register is not bound to this batch's preregistration")
    if not register.sealed:
        raise PolicyDenied("the register is not sealed with the evaluation service's signed head (N03)")
    verify_register_head(register.head_record, trust, register)
    if register.open_trials():
        raise PolicyDenied(f"trials started but never ended: {register.open_trials()} (no silent discards)")
    started = {e.trial_id for e in register.entries.values()}
    inventory = {e["trial_id"] for e in pre.inventory}
    if started != inventory:
        raise PolicyDenied(f"the register differs from the preregistered inventory: missing "
                           f"{sorted(inventory - started)[:5]}, unregistered {sorted(started - inventory)[:5]}")
    cand = p["analysis"]["candidate"]
    problems: list[str] = []
    executions: dict[str, dict] = {}
    for e in sorted(register.entries.values(), key=lambda e: e.trial_id):
        if e.execution is None:
            raise PolicyDenied(f"trial {e.trial_id} ended without a signed execution record (caller values are "
                               f"never a qualified result: N03)")
        body = verify_execution(e.execution, trust)
        want = pre.entry(e.trial_id)
        if (body["batch_id"], body["trial_id"], body["arm"], body["task"], body["index"]) != \
                (pre.batch_id, want["trial_id"], want["arm"], want["task"], want["index"]):
            raise PolicyDenied(f"trial {e.trial_id}: the execution record is for another trial")
        if body["registration"] != e.registration:
            raise PolicyDenied(f"trial {e.trial_id}: the execution does not name this trial's registration")
        conf = pre.arm_configurations[e.arm]
        if body["config_digest"] != conf["config_digest"]:
            problems.append(f"trial {e.trial_id}: ran configuration {body['config_digest']}, preregistered "
                            f"{conf['config_digest']}")
        if body["isolation"] != conf["isolation"]:
            problems.append(f"trial {e.trial_id}: isolation {body['isolation']}, arm {e.arm} requires "
                            f"{conf['isolation']} (N04, E11)")
        if body["model"] != conf["model"]:
            problems.append(f"trial {e.trial_id}: model provenance {body['model']}, arm {e.arm} requires "
                            f"{conf['model']} (N04, C6)")
        missing = sorted(set(conf["controls"]) - set(body["controls"]))
        if missing:
            problems.append(f"trial {e.trial_id}: mandatory controls {missing} not in force (N04)")
        if e.arm == cand:
            problems += _cross_check(e.trial_id, body, e.registration, state_of, pre.protocol_digest)
        executions[e.trial_id] = body
    envs = {b["environment_digest"] for b in executions.values()}
    # ---- the owner audit of exactly this batch (N01, N02): population from the event log of its F projects
    f_projects = sorted({b["project_id"] for b in executions.values() if b["arm"] == cand and b["project_id"]})
    population = decision_population(store, f_projects)
    batch = audit_sample(population, batch_id=pre.batch_id)
    clearance = audit_clearance(batch, audit_completion, resolutions, trust, protocol_digest=protocol_digest(p),
                                register_digest=register.digest)
    # ---- scores and costs recomputed from the executions (N03, N05)
    scores: dict[str, dict[str, dict[int, Any]]] = {}
    outcomes: dict[str, dict[str, int]] = {}
    cost: dict[str, dict[str, float]] = {}
    for b in executions.values():
        scores.setdefault(b["arm"], {}).setdefault(b["task"], {})[b["index"]] = \
            None if b["infrastructure_failure"] else b["score"]
        k = "INFRASTRUCTURE_FAILURE" if b["infrastructure_failure"] else b["outcome"]
        outcomes.setdefault(b["arm"], {})[k] = outcomes.setdefault(b["arm"], {}).get(k, 0) + 1
        c = cost.setdefault(b["arm"], {"usd": 0.0, "opt": 0.0, **dict.fromkeys(PER_TRIAL_PARTS, 0.0)})
        c["usd"] += b["usage"]["model_usd"] + b["usage"]["infra_usd"]
        c["opt"] += b["usage"]["optimisation_usd"]
        for k2 in PER_TRIAL_PARTS:
            c[k2] += b["human_minutes"][k2]
    records = {}
    env = next(iter(envs)) if len(envs) == 1 else "MIXED:" + ",".join(sorted(envs))
    for arm, c in cost.items():
        mins = {"approval_review": c["approval_review"], "fallback_qa": c["fallback_qa"],
                "owner_audit": clearance.audit_minutes if arm == cand else 0.0,
                "qa_preparation": sum(pre.qa_preparation_minutes.values()) if arm == cand else 0.0}
        records[arm] = ArmRecord(pre.budgets[arm], round(c["usd"], 6), round(sum(mins.values()), 6),
                                 round(c["opt"], 6), env, {k: round(v, 6) for k, v in mins.items()})
    return ResolvedBatch(pre.batch_id, pre.protocol_digest, pre.slices, register.digest, pre.digest,
                         {a: {t: [v for _, v in sorted(by.items())] for t, by in ts.items()}
                          for a, ts in scores.items()},
                         records, outcomes, tuple(problems), clearance, batch.population_digest, len(register),
                         _seal=_SEALED)


def _cross_check(trial_id: str, body: Mapping[str, Any], registration: str, state_of: StateOf | None,
                 protocol: str) -> list[str]:
    """Arm F: the signed execution must agree with the control plane's committed state of its project."""
    pid = body.get("project_id")
    if state_of is None or not pid:
        return [f"trial {trial_id}: no committed-state cross-check of its project (N03)"]
    st = state_of(pid)
    out = []
    ev = st.get("evaluation") or {}
    if ev.get("trial_id") != trial_id or ev.get("registration") != registration or ev.get("arm") != body["arm"] \
            or ev.get("protocol_digest") != protocol:
        out.append(f"trial {trial_id}: project {pid} is not this trial's registered project (registration "
                   f"{ev.get('registration')})")
    failed = {k: v for k, v in (st.get("facts") or {}).items() if v}
    done = bool(st.get("facts")) and not failed
    if (body["outcome"] == OUTCOMES_DONE) != done:
        out.append(f"trial {trial_id}: outcome {body['outcome']} but the committed completion facts say "
                   f"{'DONE' if done else sorted(failed)}")
    runs = st.get("model_provenance") or {}
    if not runs or any(v != body["model"] for v in runs.values()):
        out.append(f"trial {trial_id}: recorded model provenance of its runs {dict(runs)} is not {body['model']}")
    iso = set(st.get("isolation") or ())
    if iso != {body["isolation"]}:
        out.append(f"trial {trial_id}: verification evidence isolation {sorted(iso)} is not {body['isolation']}")
    spent = st.get("model_usd")
    if not _usd(spent) or abs(float(spent) - body["usage"]["model_usd"]) > 1e-6:
        out.append(f"trial {trial_id}: model spend {spent} recorded by the budget ledger, "
                   f"{body['usage']['model_usd']} in the execution record")
    return out


def trial_state(cp: Any, project_id: str) -> dict[str, Any]:
    """The control plane's committed state of one arm F trial project, for the cross-check of its signed execution
    record (`state_of` of resolve_batch): its fixed evaluation data, the completion facts (conductor), the recorded
    model provenance of every run (C's record:run_model), the isolation class of the executor identity behind each
    verification job's environment digest (D's isolation_of, record:verification_environment) and the project's
    model spend in the budget ledger."""
    from asmh.adapters.api import model_provenance_of
    from asmh.evals.conductor import completion_facts
    from asmh.verify.api import isolation_of
    with cp.store.read() as u:
        view = ReadView(u)
        p = u.projections.get("project", project_id)
        if p is None:
            return {}
        runs = [r.entity_id for r in u.projections.list("execution_run") if r.data.get("project_id") == project_id]
        prov = {r: str(model_provenance_of(view, r).get("model_source") or "UNRECORDED") for r in sorted(runs)}
        envs = sorted({str((thaw(t.data.get("verification_job")) or {}).get("environment_digest") or "")
                       for t in u.projections.list("task") if t.data.get("project_id") == project_id
                       and t.data.get("verification_job")})
        acc = budget_account(view, "project", project_id) or {}
        evaluation = thaw(evaluation_of(p.data)) or {}
    # D's reader: the executor identity recorded for the digest the signed evidence binds; UNDECLARED unless it
    # hashes to that digest (re-review N04)
    iso = sorted({isolation_of(cp.engine, project_id, d) if d else "UNDECLARED" for d in envs})
    return {"evaluation": evaluation, "facts": completion_facts(cp, project_id), "model_provenance": prov,
            "isolation": iso, "model_usd": float((acc.get("spent") or {}).get("cost_usd", 0.0))}


def resolved_problems(p: Mapping[str, Any], resolved: Any, slice_ids: Sequence[str]) -> list[str]:
    """Why `resolved` cannot carry a qualified analysis of `p` over `slice_ids` (N02); empty when it can."""
    from asmh.evals.protocol import protocol_digest
    if not isinstance(resolved, ResolvedBatch) or not resolved.verified:
        return ["results not resolved from authenticated evidence (N03)"]
    out = []
    if resolved.protocol_digest != protocol_digest(p):
        out.append("the resolved batch belongs to another protocol digest")
    if tuple(sorted(slice_ids)) != resolved.slices:
        out.append(f"the resolved batch covers slices {list(resolved.slices)}, not {sorted(slice_ids)}")
    c = resolved.clearance
    if not getattr(c, "verified", False) or (c.batch_id, c.register_digest, c.protocol_digest, c.population_digest) \
            != (resolved.batch_id, resolved.register_digest, resolved.protocol_digest, resolved.population_digest):
        out.append("the audit clearance is not this batch's (batch, register, protocol, population: N02)")
    return out + list(resolved.problems)


def check_records_match(resolved: ResolvedBatch, records: Mapping[str, Any] | None) -> None:
    """N05: a caller's arm accounting must equal the recomputed one."""
    if records is None:
        return
    diff = sorted(a for a in set(records) | set(resolved.records) if records.get(a) != resolved.records.get(a))
    if diff:
        raise PolicyDenied(f"arm accounting differs from the costs recomputed from the trial executions: {diff}")


__all__ = ["EXECUTION_FORMAT", "HEAD_FORMAT", "ISOLATION_CLASSES", "MODEL_SOURCES", "PREREG_FORMAT", "Preregistration",
           "ResolvedBatch", "batch_arms", "check_records_match", "execution_body", "expected_inventory",
           "preregistration_body", "register_head_body", "resolve_batch", "trial_state", "resolved_problems", "verify_execution",
           "verify_preregistration", "verify_register_head"]
