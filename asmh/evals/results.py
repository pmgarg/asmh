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

Checkpoint 14 re-review corrections:

* M01: the protocol's mandatory minimum is enforced independently of what the owner's record declares
  (`mandatory_configuration_problems`, and again per execution): every mandatory control, a real provider model,
  one model id, microVM isolation, and an F-minus configuration that is F's with exactly its registered difference;
* M02: every execution keeps its own environment digest; each must be the batch's preregistered environment, an arm
  with more than one is INCOMPATIBLE and arms in different environments are not comparable (analysis refused);
* M03: the primary endpoint complete_product_success is binary, derived from criterion-level grading that binds the
  frozen grader, the task's hidden suite and criterion set, and the exact product candidate (for F and F-minus the
  project's verified product); the share of criteria passed is reported as DESCRIPTIVE coverage only. No score is
  signed;
* M05: `ResolvedBatch` holds deep-immutable snapshots and its digest, re-checked by `analyse`; committed state is
  read here from the composed plane (`trial_state`), never handed in; the completion facts must be the complete
  inventory;
* M06: the audit population is the decision history of the F and F-minus projects (operator.decision_population);
  disagreements are scoped to valid trials of this batch and resolutions bind decision version and evidence;
* M08: provider spend and conservative recovered estimates are recorded and cross-checked apart; F and F-minus
  results need the conductor's durable limits record with a matching outcome;
* QA preparation minutes are amortised over each slice's F and F-minus trials (protocol v3).
"""
from __future__ import annotations

import math
import re
from datetime import datetime
from types import MappingProxyType
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import (TRIAL_RUNNER, FrozenDict, PolicyDenied, ReadView, ValidationError, budget_account,
                           evaluation_of, freeze, record_digest, same_json, thaw)
from asmh.evals.trials import (PER_TRIAL_PARTS, grading_result, human_step_arm,
                               qa_preparation_shares)

PREREG_FORMAT = "asmh-trial-preregistration/1"
EXECUTION_FORMAT = "asmh-trial-execution/1"
HEAD_FORMAT = "asmh-trial-register-head/1"
ISOLATION_CLASSES = ("MICROVM", "CONTAINER_NOT_MICROVM", "CONTAINER", "UNKNOWN")
MODEL_SOURCES = ("PROVIDER", "TEST_DOUBLE", "UNRECORDED")
OUTCOMES_DONE = "DONE"
# re-review M01: the minimum every arm of a qualified batch runs under, from the protocol's governance (same mandatory
# controls in every arm: sandbox, policy floor, secret isolation, protected tests; one real model id per slice) and
# E11 (the qualified isolation class is a microVM). Enforced here, never taken from the preregistration.
MANDATORY_CONTROLS = ("policy_floor", "protected_tests", "sandbox", "secret_isolation")
REQUIRED_ISOLATION = "MICROVM"
REQUIRED_MODEL = "PROVIDER"
USAGE_KEYS = ("model_usd", "recovered_usd", "infra_usd", "optimisation_usd")
_SHA = re.compile(r"^sha256:[0-9a-f]{64}\Z")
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
                         qa_preparation_minutes: Mapping[str, float], environment_digest: str,
                         grading: Mapping[str, Any], harness_candidate: Mapping[str, str], registrar: str,
                         registered_at: str) -> dict:
    """What the owner signs before the batch: the exact trial inventory, each arm's budget and configuration (its
    settings and their digest, isolation class, model provenance and model id, mandatory controls), the one
    benchmark environment digest every trial runs in (M02), and the frozen grading of every task: the grader
    identity and, per task, the hidden suite digest and the digest of its criterion ids (M03; the criteria themselves
    are protected inputs), and the exact harness candidate {commit, tree} every trial runs (CP15-03: the slice
    qualifications must be for it)."""
    from asmh.evals.protocol import protocol_digest
    return {"format_body": PREREG_FORMAT, "batch_id": batch_id, "protocol_digest": protocol_digest(p),
            "slices": sorted(slice_ids), "inventory": expected_inventory(p, batch_id, sorted(slice_ids)),
            "budgets": {k: float(v) for k, v in sorted(budgets.items())},
            "arm_configurations": {k: thaw(v) for k, v in sorted(arm_configurations.items())},
            "qa_preparation_minutes": {k: float(v) for k, v in sorted(qa_preparation_minutes.items())},
            "environment_digest": environment_digest, "grading": thaw(grading),
            "harness_candidate": thaw(harness_candidate), "registrar": registrar, "registered_at": registered_at}


def arm_configuration(settings: Mapping[str, Any], *, model_id: str, isolation: str = REQUIRED_ISOLATION,
                      model: str = REQUIRED_MODEL, controls: Sequence[str] = MANDATORY_CONTROLS) -> dict:
    """One arm's preregistered configuration; `config_digest` is the digest of its settings."""
    return {"settings": thaw(settings), "config_digest": record_digest(thaw(settings)), "isolation": isolation,
            "model": model, "model_id": model_id, "controls": sorted(controls)}


def criteria_digest(criterion_ids: Any) -> str:
    """The public digest of one task's hidden criterion ids (the ids and texts stay protected inputs)."""
    return record_digest(sorted(str(c) for c in criterion_ids))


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
    environment_digest: str = ""
    grading: Mapping[str, Any] = field(default_factory=FrozenDict)
    harness_candidate: Mapping[str, str] = field(default_factory=FrozenDict)
    signer: tuple[str, str] = ("", "")          # (identity, key id) of the OWNER_APPROVER key that signed it
    snapshot_digest: str = ""
    _seal: Any = field(default=None, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        from asmh.evals.protocol import snapshot_intact
        return snapshot_intact(self, _SEALED, "snapshot_digest")

    def entry(self, trial_id: str) -> Mapping[str, Any] | None:
        return next((e for e in self.inventory if e["trial_id"] == trial_id), None)

    def authority_problems(self, trust: Any) -> list[str]:
        from asmh.evals.protocol import _authority_problems
        from asmh.evals.reviewers import OWNER_APPROVER
        return _authority_problems(trust, [(self.signer[0], OWNER_APPROVER, self.signer[1])], "trial preregistration")


def mandatory_configuration_problems(p: Mapping[str, Any], slice_ids: Sequence[str],
                                     confs: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """Re-review M01: why the arm configurations of a batch over `slice_ids` do not meet the protocol's minimum,
    whatever they declare. Every arm runs every mandatory control, a real provider model, one model id for the whole
    batch (governance.same_model), and the microVM isolation class (E11). Each F-minus ablation differs from F only
    by its registered configuration_difference: its settings are exactly F's with those keys replaced (and differ
    from F's), and isolation, model, model id and controls equal F's (preserves_mandatory_controls)."""
    out = []
    cand = p["analysis"]["candidate"]
    for arm, c in sorted(confs.items()):
        missing = sorted(set(MANDATORY_CONTROLS) - set(c.get("controls") or ()))
        if missing:
            out.append(f"arm {arm}: mandatory controls {missing} not configured")
        if c.get("model") != REQUIRED_MODEL:
            out.append(f"arm {arm}: model provenance {c.get('model')}, the protocol requires {REQUIRED_MODEL}")
        if c.get("isolation") != REQUIRED_ISOLATION:
            out.append(f"arm {arm}: isolation {c.get('isolation')}, the protocol requires {REQUIRED_ISOLATION}")
        if not isinstance(c.get("model_id"), str) or not c["model_id"].strip():
            out.append(f"arm {arm}: no model id")
        if not isinstance(c.get("settings"), Mapping) or c.get("config_digest") != record_digest(thaw(c["settings"])):
            out.append(f"arm {arm}: config_digest is not the digest of its settings")
    ids = {c.get("model_id") for c in confs.values()}
    if len(ids) > 1:
        out.append(f"arms use different model ids {sorted(map(str, ids))}: one model per batch (governance.same_model)")
    f = confs.get(cand) or {}
    for s in p["slices"]:
        if s["id"] not in slice_ids:
            continue
        for ab in s.get("ablations") or ():
            c = confs.get(ab["id"]) or {}
            diff = thaw(ab.get("configuration_difference") or {})
            if ab.get("preserves_mandatory_controls") is not True or not diff:
                out.append(f"ablation {ab['id']}: the protocol registers no control-preserving difference")
                continue
            want = {**thaw(f.get("settings") or {}), **diff}
            if not same_json(c.get("settings"), want) or same_json(want, f.get("settings") or {}):
                out.append(f"ablation {ab['id']}: settings are not exactly {cand}'s with the registered difference "
                           f"{sorted(diff)}")
            for k in ("isolation", "model", "model_id", "controls"):
                if not same_json(c.get(k), f.get(k)):
                    out.append(f"ablation {ab['id']}: {k} differs from {cand} (only the registered difference may)")
    return out


def verify_preregistration(record: Mapping[str, Any], trust: Any, p: Mapping[str, Any]) -> Preregistration:
    """The owner's signed trial inventory for one batch of protocol `p`: OWNER_APPROVER signature, exactly the
    protocol's inventory for the named slices, a budget and a complete configuration for every arm meeting the
    protocol's mandatory minimum (M01), one environment digest (M02), the frozen grading of every task (M03), and a
    QA preparation figure for every slice."""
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
    mandatory = mandatory_configuration_problems(p, slices, confs)
    if mandatory:
        raise PolicyDenied("trial preregistration: arm configurations below the protocol's mandatory minimum (M01): "
                           + "; ".join(mandatory))
    if not _SHA.match(str(body.get("environment_digest"))):
        raise PolicyDenied("trial preregistration: one benchmark environment digest is required (M02)")
    g = body.get("grading") or {}
    tasks = sorted({t for ts in arms.values() for t in ts})
    suites = g.get("suites") if isinstance(g.get("suites"), Mapping) else {}
    if not isinstance(g.get("grader"), str) or not g["grader"].strip() or sorted(suites) != tasks or not all(
            isinstance(v, Mapping) and _SHA.match(str(v.get("suite_digest"))) and _SHA.match(str(v.get("criteria_digest")))
            for v in suites.values()):
        raise PolicyDenied("trial preregistration: the frozen grader and every task's hidden suite and criteria digests "
                           "are required (M03)")
    qa = body.get("qa_preparation_minutes") or {}
    if set(qa) != set(slices) or not all(_usd(v) for v in qa.values()):
        raise PolicyDenied("trial preregistration: QA preparation minutes are required for exactly its slices")
    if not body.get("registered_at"):
        raise PolicyDenied("trial preregistration: registration time required")
    from asmh.evals.protocol import _candidate, seal_snapshot
    cand = _candidate(body.get("harness_candidate"))
    return seal_snapshot(Preregistration(str(body["batch_id"]), body["protocol_digest"], tuple(sorted(slices)),
                                         freeze(body["inventory"]), freeze(budgets), freeze(confs), freeze(qa),
                                         record_digest(body), body["environment_digest"], freeze(g), freeze(cand),
                                         (str(signer.get("identity")), str(signer.get("key_id")))),
                         _SEALED, "snapshot_digest")


# ------------------------------------------------------------------ authority before execution (CP16-03)
TRIAL_AUTHORIZATION_RECORD = "trial_authorization"
RUNTIME_ADAPTER = {"id": "asmh-runtime-adapter", "kind": "service"}   # C's writer of record:run_model (runflow)
# C's declaration resolved from authenticated records (CP16-06) and bound to the exact trial authorization (CP17-05)
from asmh.context.api import PROTECTED_INPUTS_FORMAT  # noqa: E402


@dataclass(frozen=True)
class TrialAuthorization:
    """Checkpoint 16 review CP16-03: the authority one registered trial starts under, established BEFORE it starts or
    spends anything (`authorize_qualified_trial`): the exact protocol digest, the owner's protocol approval, the
    slice qualification, the owner's preregistration with this trial in its inventory, the harness candidate and
    benchmark environment they all bind, the arm's budget, the task's frozen grader and hidden suite, and the slice's
    QA-attested manifest. A sealed snapshot (CP15-02); `recheck` re-establishes all of it against the CURRENT protocol
    and key register before every later protected step (a round, DONE)."""
    trial_id: str
    batch_id: str
    arm: str
    task: str
    index: int
    slice_id: str
    protocol_digest: str
    review_digest: str
    qualification_digest: str
    preregistration_digest: str
    candidate: Mapping[str, str]
    environment_digest: str
    budget_usd: float
    grading: Mapping[str, Any]
    qa_manifest: Mapping[str, Any]
    authorized_at: str
    protected_roots_digest: str = ""    # CP18-05: the protected-root inventory the slice qualification probed
    digest: str = ""
    _seal: Any = field(default=None, repr=False, compare=False)
    _authority: Any = field(default=None, repr=False, compare=False)    # (review, qualification, preregistration)

    @property
    def verified(self) -> bool:
        from asmh.evals.protocol import snapshot_intact
        return snapshot_intact(self, _SEALED)

    def content(self) -> dict:
        from asmh.evals.protocol import snapshot_content
        return snapshot_content(self)

    def recheck(self, p: Mapping[str, Any], trust: Any) -> list[str]:
        """Why this trial may not proceed NOW: the authorization or what it rests on changed after verification, the
        protocol is not the authorised digest, or any signing key is no longer ACTIVE. Empty = proceed."""
        if not self.verified or self._authority is None:
            return ["the trial authorization is not a verified, unaltered authorization (CP16-03)"]
        review, q, pre = self._authority
        try:
            return _authorization_problems(p, self.trial_id, review, q, pre, trust, expect=self)
        except (PolicyDenied, ValidationError) as e:
            return [str(e.detail)]


def slice_configuration_digests(p: Mapping[str, Any], slice_ids: Sequence[str], pre: Any) -> dict[str, str]:
    """CP17-03: per slice, the digest of exactly its preregistered arm configurations (what a slice qualification must
    have observed). A slice whose arms are not all completely configured gets no digest (no qualification matches)."""
    from asmh.evals.protocol import slice_configuration_digest
    out = {}
    for sid in slice_ids:
        try:
            out[sid] = slice_configuration_digest(p, sid, getattr(pre, "arm_configurations", None))
        except PolicyDenied:
            continue
    return out


def _authorization_problems(p: Mapping[str, Any], trial_id: str, review: Any, q: Any, pre: Any, trust: Any, *,
                            expect: "TrialAuthorization | None" = None) -> list[str]:
    from asmh.evals.protocol import authority_binding_problems, protocol_digest, run_authorised
    out: list[str] = []
    if pre is None or not getattr(pre, "verified", False):
        return ["no verified, unaltered owner preregistration (CP15-02)"]
    if pre.protocol_digest != protocol_digest(p):
        return [f"the preregistration is for protocol {pre.protocol_digest}, not the current {protocol_digest(p)}"]
    e = pre.entry(trial_id)
    if e is None:
        return [f"trial {trial_id} is not in the preregistered inventory"]
    sid = next((s["id"] for s in p["slices"] if e["task"] in s["tasks"] and s["id"] in pre.slices), None)
    if sid is None:
        return [f"trial {trial_id}: task {e['task']} is in none of the preregistered slices"]
    try:
        run_authorised(p, review, sid, q)
    except (PolicyDenied, ValidationError) as x:
        out += [str(x.detail)] + [str(i) for i in (x.extensions or {}).get("issues", [])][:3]
    out += authority_binding_problems(p, [sid], review, {sid: q} if q is not None else {}, trust=trust,
                                      candidate=pre.harness_candidate, environment_digest=pre.environment_digest,
                                      configuration_digests=slice_configuration_digests(p, [sid], pre))
    if q is None:
        out.append(f"{sid}: no slice qualification")
    out += pre.authority_problems(trust)
    if not _usd(pre.budgets.get(e["arm"])) or pre.budgets[e["arm"]] <= 0:
        out.append(f"trial {trial_id}: no positive preregistered budget for arm {e['arm']}")
    suite = ((pre.grading or {}).get("suites") or {}).get(e["task"])
    if not (pre.grading or {}).get("grader") or not suite:
        out.append(f"trial {trial_id}: no frozen grader and hidden suite for task {e['task']} (M03)")
    s = next(x for x in p["slices"] if x["id"] == sid)
    if (s.get("qa_manifest") or {}).get("status") != "QA_ATTESTED":
        out.append(f"{sid}: no QA-attested manifest registered in the protocol")
    if expect is not None:
        now = (protocol_digest(p), getattr(review, "digest", ""), getattr(q, "digest", ""), pre.digest,
               thaw(pre.harness_candidate), pre.environment_digest, thaw(s.get("qa_manifest")))
        was = (expect.protocol_digest, expect.review_digest, expect.qualification_digest,
               expect.preregistration_digest, thaw(expect.candidate), expect.environment_digest,
               thaw(expect.qa_manifest))
        if now != was:
            out.append("the authority the trial started under was superseded (protocol, review, qualification, "
                       "preregistration, candidate, environment or QA manifest changed) (CP16-03)")
    return out


def authorize_qualified_trial(p: Mapping[str, Any], *, trial_id: str, review: Any,
                              qualifications: Mapping[str, Any], preregistration: Any, trust: Any,
                              authorized_at: str) -> TrialAuthorization:
    """CP16-03: the only way to obtain the authorization a bound trial register requires to start a trial
    (TrialRegister.start) and that the conductor requires before any round of a registered trial. `qualifications`:
    slice id -> verified SliceQualification (the trial's own slice is used). Raises PolicyDenied with every problem;
    nothing is started or spent when it does."""
    from asmh.evals.protocol import protocol_digest, seal_snapshot
    pre = preregistration
    e = pre.entry(trial_id) if pre is not None and getattr(pre, "verified", False) else None
    sid = next((s["id"] for s in p["slices"] if e and e["task"] in s["tasks"] and s["id"] in pre.slices), None)
    qualification = (qualifications or {}).get(sid)
    probs = _authorization_problems(p, trial_id, review, qualification, pre, trust)
    if probs:
        raise PolicyDenied(f"trial {trial_id} is not authorised to start (CP16-03)", issues=probs)
    s = next(x for x in p["slices"] if x["id"] == sid)
    a = TrialAuthorization(trial_id, pre.batch_id, e["arm"], e["task"], int(e["index"]), sid, protocol_digest(p),
                           review.digest, qualification.digest, pre.digest, freeze(pre.harness_candidate),
                           pre.environment_digest, float(pre.budgets[e["arm"]]),
                           freeze({"grader": pre.grading["grader"], "suite": pre.grading["suites"][e["task"]]}),
                           freeze(s.get("qa_manifest") or {}), authorized_at,
                           protected_roots_digest=str(qualification.protected_roots_digest))
    object.__setattr__(a, "_authority", (review, qualification, pre))
    return seal_snapshot(a, _SEALED)


def execution_eligibility_problems(a: TrialAuthorization, observed: Mapping[str, Any] | None) -> list[str]:
    """Checkpoint 17 review CP17-06: what a registered trial is ABOUT to execute on, against its verified
    authorization, before execution and at every protected boundary (each conductor round, DONE). `observed` comes
    from the composed runtime, never from the trial's own records: {harness_candidate {commit, tree} (the running
    checkout), environment_digest (recomputed from the benchmark artefacts), config_digest (the arm configuration the
    runtime was composed from), runtime {isolation, qualified, adapter_digest} (the evaluation adapter and its current
    composed qualification), budget_usd (the project's budget account cap), protected_roots (the digest of the
    deployment's protected-root inventory, CP18-05)}. Empty = eligible."""
    if not getattr(a, "verified", False) or a._authority is None:
        return ["the trial authorization is not a verified, unaltered authorization (CP17-06)"]
    if not isinstance(observed, Mapping):
        return ["no observed execution context for a registered trial (CP17-06)"]
    pre = a._authority[2]
    conf = (pre.arm_configurations or {}).get(a.arm) or {}
    out: list[str] = []
    if thaw(observed.get("harness_candidate")) != thaw(a.candidate):
        out.append(f"the running harness {thaw(observed.get('harness_candidate'))} is not the authorised candidate "
                   f"{thaw(a.candidate)} (CP17-06)")
    if observed.get("environment_digest") != a.environment_digest:
        out.append(f"the execution environment {observed.get('environment_digest')} is not the authorised "
                   f"{a.environment_digest} (CP17-06)")
    if not conf.get("config_digest") or observed.get("config_digest") != conf.get("config_digest"):
        out.append(f"the composed arm configuration {observed.get('config_digest')} is not arm {a.arm}'s "
                   f"preregistered {conf.get('config_digest')} (CP17-06)")
    rt = observed.get("runtime")
    if not isinstance(rt, Mapping) or rt.get("isolation") != "microvm" or rt.get("qualified") is not True \
            or not _SHA.match(str(rt.get("adapter_digest") or "")):
        out.append("the agent runtime is not a currently qualified microVM evaluation runtime (CP17-06, CP15-01)")
    b = observed.get("budget_usd")
    if isinstance(b, bool) or not isinstance(b, (int, float)) or not math.isfinite(b) or b <= 0 \
            or b > a.budget_usd + 1e-9:
        out.append(f"the project's budget cap {b} is not within the authorised budget {a.budget_usd} (CP17-06)")
    mech = observed.get("mechanism")
    if not isinstance(mech, Mapping) or not mech.get("kind") or mech.get("problems") \
            or mech.get("config_digest") != observed.get("config_digest"):
        out.append(f"the composed engineering mechanism is not arm {a.arm}'s: "
                   f"{(mech or {}).get('problems') or 'no mechanism observed'} (CP18-03)")
    roots = observed.get("protected_roots")
    if not _SHA.match(str(a.protected_roots_digest or "")) or roots != a.protected_roots_digest:
        out.append(f"the deployment's protected-root inventory {roots} is not the one the slice qualification probed "
                   f"{a.protected_roots_digest or None} (CP18-05)")
    return out


# ------------------------------------------------------------------ per-trial execution (N03, N04)
def execution_body(*, batch_id: str, trial: Mapping[str, Any], registration: str, config_digest: str,
                   environment_digest: str, outcome: str, infrastructure_failure: bool,
                   grading: Mapping[str, Any] | None, isolation: str, model: str, model_id: str,
                   controls: Sequence[str], usage: Mapping[str, float], human_minutes: Mapping[str, float],
                   project_id: str | None, service: str, completed_at: str,
                   harness_candidate: Mapping[str, str], verification_history: str | None = None) -> dict:
    """What the evaluation service that ran and graded one trial signs. `grading` is the criterion-level result of
    the frozen grader: {grader, suite_digest, task, candidate (the exact product commit graded), criteria: {id: PASS |
    FAIL}}. No score is signed: the binary primary endpoint and the descriptive coverage are derived from the criteria
    (M03). `usage.model_usd` is provider-reported spend and `usage.recovered_usd` the conservative estimate booked for
    calls whose outcome a restart lost (M08); both are charged, and reported apart."""
    return {"format_body": EXECUTION_FORMAT, "batch_id": batch_id, "trial_id": trial["trial_id"],
            "arm": trial["arm"], "task": trial["task"], "index": trial["index"], "registration": registration,
            "config_digest": config_digest, "environment_digest": environment_digest, "outcome": outcome,
            "infrastructure_failure": bool(infrastructure_failure),
            "grading": None if grading is None else thaw(grading), "isolation": isolation, "model": model,
            "model_id": model_id, "controls": sorted(controls),
            "usage": {k: float(usage.get(k, 0.0)) for k in USAGE_KEYS},
            "human_minutes": {k: float(human_minutes.get(k, 0.0)) for k in PER_TRIAL_PARTS},
            "project_id": project_id, "service": service, "completed_at": completed_at,
            "harness_candidate": thaw(harness_candidate),
            # CP16-01: the digest of the project's complete verification attempt history (verification_history), so
            # the signed result names exactly the executions it was produced from (None for arms without a project)
            "verification_history": verification_history}


_PRODUCT_COMMIT = re.compile(r"^[0-9a-f]{40}\Z")


def no_product_problem(body: Mapping[str, Any]) -> str | None:
    """Checkpoint 18 review CP18-06: the graded product of a trial that is not an infrastructure failure. Either the
    exact verified product commit (40 hex), or None: the arm's own engineering ended before any verified product
    existed (a model-driven failure in discovery, requirements, design or implementation). Such a trial is an
    UNSUCCESSFUL trial, never an infrastructure failure and never a fabricated commit: its outcome is not DONE, the
    frozen grader reports every hidden criterion FAIL (complete_product_success 0), and its cost and history stay in
    the record like any other trial's."""
    g = body.get("grading") or {}
    cand = g.get("candidate")
    if cand is None:
        if body.get("outcome") == OUTCOMES_DONE:
            return "a DONE trial names its verified product commit (CP18-06)"
        crit = g.get("criteria") or {}
        if any(v != "FAIL" for v in crit.values()):
            return "a trial without a verified product passes no hidden criterion (CP18-06)"
        return None
    if not isinstance(cand, str) or not _PRODUCT_COMMIT.match(cand):
        return "the graded product is the exact verified product commit (40 hex) or none (CP18-06, M03)"
    return None


def verify_execution(record: Mapping[str, Any], trust: Any) -> dict:
    """One trial's signed execution record (EVALUATION_SERVICE). Returns its body."""
    from asmh.evals.reviewers import EVALUATION_SERVICE
    body, signer, sig = _signed(record, EXECUTION_FORMAT, "trial execution")
    if body.get("service") != signer.get("identity"):
        raise PolicyDenied("trial execution: the signer is not the service the record names")
    trust.verify(signer.get("identity"), EVALUATION_SERVICE, signer.get("key_id"), body, sig, "trial execution")
    if "score" in body:
        raise PolicyDenied("trial execution: a signed score is not a result; the endpoint comes from the criteria (M03)")
    g = body.get("grading")
    if body.get("infrastructure_failure"):
        if g is not None:
            raise PolicyDenied("trial execution: an infrastructure failure carries no grading")
    else:
        try:
            grading_result(g)
        except ValidationError as e:
            raise PolicyDenied(f"trial execution: {e.detail}") from None
        if not g.get("grader") or not _SHA.match(str(g.get("suite_digest"))) or not g.get("task"):
            raise PolicyDenied("trial execution: the grading names its grader, graded suite digest and task (M03)")
        problem = no_product_problem(body)
        if problem:
            raise PolicyDenied(f"trial execution: {problem}")
    if set(body.get("usage") or {}) != set(USAGE_KEYS) or not all(_usd(v) for v in body["usage"].values()):
        raise PolicyDenied(f"trial execution: usage is exactly {list(USAGE_KEYS)} >= 0")
    if set(body.get("human_minutes") or {}) != set(PER_TRIAL_PARTS) or \
            not all(_usd(v) for v in body["human_minutes"].values()):
        raise PolicyDenied(f"trial execution: human minutes are exactly {list(PER_TRIAL_PARTS)} >= 0")
    if not _SHA.match(str(body.get("environment_digest"))) or not body.get("outcome"):
        raise PolicyDenied("trial execution: outcome and environment digest required")
    from asmh.evals.protocol import _candidate
    _candidate(body.get("harness_candidate"))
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


# ------------------------------------------------------------------ the resolved batch (M05)
@dataclass(frozen=True)
class ResolvedBatch:
    """The authenticated result of one batch, built only by `resolve_batch`. Every mapping is a deep-immutable
    snapshot (FrozenDict / tuples); `digest` covers all of it and `verified` re-computes it, so `analyse` checks the
    exact binding it was sealed with (re-review M05)."""
    batch_id: str
    protocol_digest: str
    slices: tuple[str, ...]
    register_digest: str
    preregistration_digest: str
    scores: Mapping[str, Mapping[str, tuple]]          # arm -> task -> binary complete_product_success by index (M03)
    coverage: Mapping[str, Mapping[str, tuple]]        # arm -> task -> share of criteria passed (DESCRIPTIVE only)
    records: Mapping[str, Any]
    outcomes: Mapping[str, Mapping[str, int]]
    executions: Mapping[str, Mapping[str, Any]]        # trial id -> {evidence digest, environment, project, spend}
    problems: tuple[str, ...]            # provenance and cross-check problems: the result stays DESCRIPTIVE
    clearance: Any
    population_digest: str
    count: int
    harness_candidate: Mapping[str, str] = field(default_factory=FrozenDict)   # CP15-03: the preregistered harness
    environment_digest: str = ""                                               # and its one environment (M02)
    slice_configuration_digests: Mapping[str, str] = field(default_factory=FrozenDict)  # CP17-03, per slice
    digest: str = ""
    _seal: Any = field(default=None, repr=False, compare=False)

    def content(self) -> dict:
        return {"batch_id": self.batch_id, "protocol_digest": self.protocol_digest, "slices": list(self.slices),
                "register_digest": self.register_digest, "preregistration_digest": self.preregistration_digest,
                "scores": thaw(self.scores), "coverage": thaw(self.coverage),
                "records": {a: _record_dict(r) for a, r in sorted(self.records.items())},
                "outcomes": thaw(self.outcomes), "executions": thaw(self.executions), "problems": list(self.problems),
                "clearance": getattr(self.clearance, "completion_digest", None),
                "blocked": sorted(getattr(self.clearance, "blocked_trials", ())),
                "population_digest": self.population_digest, "count": self.count,
                "harness_candidate": thaw(self.harness_candidate), "environment_digest": self.environment_digest,
                "slice_configuration_digests": thaw(self.slice_configuration_digests)}

    @property
    def verified(self) -> bool:
        return self._seal is _SEALED and isinstance(self.scores, FrozenDict) and isinstance(self.records, MappingProxyType) \
            and self.digest == record_digest(self.content())


def _record_dict(r: Any) -> dict:
    return {"budget_usd": r.budget_usd, "model_and_infra_usd": r.model_and_infra_usd,
            "human_review_minutes": r.human_review_minutes, "optimisation_usd": r.optimisation_usd,
            "environment_digest": r.environment_digest, "human_minutes_by": thaw(r.human_minutes_by)}


def _tasks_of(p: Mapping[str, Any]) -> dict[str, str]:
    return {t: s["id"] for s in p["slices"] for t in s["tasks"]}


def resolve_batch(p: Mapping[str, Any], register: Any, *, preregistration: Mapping[str, Any], trust: Any,
                  plane: Any, audit_completion: Mapping[str, Any] | None,
                  resolutions: Mapping[str, Mapping[str, Any]]) -> ResolvedBatch:
    """Resolve one batch from authenticated records (module docstring). Authenticity failures raise PolicyDenied
    (nothing is analysed). Provenance and cross-check failures are collected in `problems`, which keep the result
    DESCRIPTIVE. `plane` is the composed control plane the batch's F and F-minus projects ran on: their committed
    state is read from it here (`trial_state`), never handed in by the caller (M05), and so is the operator decision
    history the owner audit samples (M06)."""
    from asmh.evals.conductor import AUTHORITY_WITHDRAWN
    from asmh.evals.operator import audit_clearance, audit_sample, decision_population
    from asmh.evals.protocol import ArmRecord, protocol_digest
    if plane is None or not hasattr(plane, "store"):
        raise PolicyDenied("a batch resolves only against the composed control plane its trials ran on (M05)")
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
    grading = pre.grading
    problems: list[str] = []
    executions: dict[str, dict] = {}
    evidence: dict[str, dict] = {}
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
        t = e.trial_id
        problems += _start_authorization_problems(p, pre, e)
        if body["outcome"] == AUTHORITY_WITHDRAWN:
            problems.append(f"trial {t}: its authority was withdrawn while it ran (CP16-03)")
        problems += execution_compliance_problems(pre, e.arm, t, body)
        if not body["infrastructure_failure"]:
            g, suite = body["grading"], (grading.get("suites") or {}).get(body["task"]) or {}
            if (g.get("grader"), g.get("suite_digest"), g.get("task")) != \
                    (grading.get("grader"), suite.get("suite_digest"), body["task"]) \
                    or criteria_digest(g["criteria"]) != suite.get("criteria_digest"):
                problems.append(f"trial {t}: graded by {g.get('grader')} on suite {g.get('suite_digest')} for task "
                                f"{g.get('task')} with another criterion set, not the frozen grader and hidden suite "
                                f"of task {body['task']} (M03)")
        if human_step_arm(e.arm, cand):
            problems += _cross_check(t, body, e.registration, plane, pre.protocol_digest, e.authorization)
        executions[t] = body
        evidence[t] = {"evidence": record_digest(thaw(e.execution)), "environment": body["environment_digest"],
                       "project_id": body["project_id"], "provider_usd": body["usage"]["model_usd"],
                       "recovered_usd": body["usage"]["recovered_usd"]}
    # ---- the owner audit of exactly this batch (N01, N02, M06): population from the decision history of its F and
    # F-minus projects; a material disagreement must name valid trials of this batch
    projects = sorted({b["project_id"] for b in executions.values() if human_step_arm(b["arm"], cand)
                       and b["project_id"]})
    population = decision_population(plane.store, projects)
    batch = audit_sample(population, batch_id=pre.batch_id)
    clearance = audit_clearance(batch, audit_completion, resolutions, trust, protocol_digest=protocol_digest(p),
                                register_digest=register.digest,
                                trials={t: {"project_id": v["project_id"], "evidence": v["evidence"]}
                                        for t, v in evidence.items()})
    # ---- scores and costs recomputed from the executions (N03, N05, M03)
    scores: dict[str, dict[str, dict[int, Any]]] = {}
    cover: dict[str, dict[str, dict[int, float]]] = {}
    outcomes: dict[str, dict[str, int]] = {}
    cost: dict[str, dict[str, float]] = {}
    envs: dict[str, set] = {}
    task_slice = _tasks_of(p)
    qa_share = qa_preparation_shares([(t, b["arm"], b["task"]) for t, b in executions.items()],
                                     pre.qa_preparation_minutes, task_slice, candidate=cand)
    for t, b in executions.items():
        success, frac = (0.0, 0.0) if b["infrastructure_failure"] else grading_result(b["grading"])
        scores.setdefault(b["arm"], {}).setdefault(b["task"], {})[b["index"]] = \
            None if b["infrastructure_failure"] else success
        cover.setdefault(b["arm"], {}).setdefault(b["task"], {})[b["index"]] = frac
        k = "INFRASTRUCTURE_FAILURE" if b["infrastructure_failure"] else b["outcome"]
        outcomes.setdefault(b["arm"], {})[k] = outcomes.setdefault(b["arm"], {}).get(k, 0) + 1
        c = cost.setdefault(b["arm"], {"usd": 0.0, "est": 0.0, "opt": 0.0, "qa": 0.0,
                                       **dict.fromkeys(PER_TRIAL_PARTS, 0.0)})
        c["usd"] += b["usage"]["model_usd"] + b["usage"]["recovered_usd"] + b["usage"]["infra_usd"]
        c["est"] += b["usage"]["recovered_usd"]
        c["opt"] += b["usage"]["optimisation_usd"]
        c["qa"] += qa_share.get(t, 0.0)
        for k2 in PER_TRIAL_PARTS:
            c[k2] += b["human_minutes"][k2]
        envs.setdefault(b["arm"], set()).add(b["environment_digest"])
    records = {}
    for arm, c in cost.items():
        mins = {"approval_review": c["approval_review"], "fallback_qa": c["fallback_qa"],
                "owner_audit": clearance.audit_minutes if arm == cand else 0.0, "qa_preparation": c["qa"]}
        # M02: an arm is one environment or it is not comparable (protocol._check_records refuses the analysis)
        env = next(iter(envs[arm])) if len(envs[arm]) == 1 else "INCOMPATIBLE:" + ",".join(sorted(envs[arm]))
        records[arm] = ArmRecord(pre.budgets[arm], round(c["usd"], 6), round(sum(mins.values()), 6),
                                 round(c["opt"], 6), env, FrozenDict({k: round(v, 6) for k, v in mins.items()}),
                                 round(c["est"], 6))
    by_index = lambda d: freeze({a: {t: [v for _, v in sorted(by.items())] for t, by in ts.items()}  # noqa: E731
                                 for a, ts in d.items()})
    res = ResolvedBatch(pre.batch_id, pre.protocol_digest, pre.slices, register.digest, pre.digest,
                        by_index(scores), by_index(cover), MappingProxyType(dict(records)), freeze(outcomes), freeze(evidence),
                        tuple(problems), clearance, batch.population_digest, len(register),
                        pre.harness_candidate, pre.environment_digest,
                        freeze(slice_configuration_digests(p, pre.slices, pre)))
    object.__setattr__(res, "digest", record_digest(res.content()))
    object.__setattr__(res, "_seal", _SEALED)
    return res


def observed_class(values: Iterable[str]) -> str:
    """The one value all executions of a trial show, or ``MIXED:`` and every value; :data:`NO_AGENT_RUN` when there is none."""
    seen = sorted(set(values))
    return seen[0] if len(seen) == 1 else "MIXED:" + ",".join(seen) if seen else NO_AGENT_RUN


def _never_ran(body: Mapping[str, Any]) -> frozenset:
    """FR-09-1: which kinds of execution the signed record of a trial may lack. A trial that is not DONE and names no product may have ended before
    its first agent run or its first verification (CP18-06: it counts as unsuccessful, with its cost); any other trial had both."""
    if body.get("outcome", OUTCOMES_DONE) == OUTCOMES_DONE or (body.get("grading") or {}).get("candidate") is not None:
        return frozenset()
    return NOT_RUN & set(str(body["isolation"]).removeprefix("MIXED:").split(","))


def _isolation_holds(body: Mapping[str, Any], seen: set[str] | None = None) -> bool:
    """Whether every execution that took place (``seen``: as the committed state shows it) ran in the required isolation, and none is missing
    that must have taken place."""
    signed = set(str(body["isolation"]).removeprefix("MIXED:").split(","))
    return (seen is None or seen == signed) and signed - _never_ran(body) <= {REQUIRED_ISOLATION}


def execution_compliance_problems(pre: Preregistration, arm: str, trial_id: str, body: Mapping[str, Any]) -> list[str]:
    """CP17-03 item 4/5, POST-execution compliance (distinct from the pre-execution eligibility `authorize_qualified_trial`
    establishes): what one trial's signed execution record says it actually ran on, reconciled with the arm
    configuration, harness candidate and environment the batch preregistered. Eligibility already bound the slice
    qualification to exactly these preregistered configurations, candidate and environment
    (authority_binding_problems), so a compliant execution ran on the qualified configuration."""
    conf = pre.arm_configurations[arm]
    t, e_arm, problems = trial_id, arm, []
    if body["config_digest"] != conf["config_digest"]:
        problems.append(f"trial {t}: ran configuration {body['config_digest']}, preregistered "
                        f"{conf['config_digest']}")
    if conf["isolation"] != REQUIRED_ISOLATION or not _isolation_holds(body):
        problems.append(f"trial {t}: isolation {body['isolation']}, arm {e_arm} requires {REQUIRED_ISOLATION} "
                        f"(M01, N04, E11)")
    no_run = NO_AGENT_RUN in _never_ran(body)             # then no model answered and no control was there to be observed, which the record says
    if conf["model"] != REQUIRED_MODEL or body["model"] != (NO_AGENT_RUN if no_run else REQUIRED_MODEL):
        problems.append(f"trial {t}: model provenance {body['model']}, arm {e_arm} requires {REQUIRED_MODEL} "
                        f"(M01, N04, C6)")
    if body.get("model_id") != (NO_AGENT_RUN if no_run else conf["model_id"]):
        problems.append(f"trial {t}: model id {body.get('model_id')}, the batch's model is {conf['model_id']} "
                        f"(M01, governance.same_model)")
    missing = [] if no_run else sorted((set(conf["controls"]) | set(MANDATORY_CONTROLS)) - set(body["controls"]))
    if missing:
        problems.append(f"trial {t}: mandatory controls {missing} not in force (M01, N04)")
    if thaw(body.get("harness_candidate")) != thaw(pre.harness_candidate):
        problems.append(f"trial {t}: ran harness {body.get('harness_candidate')}, not the batch's preregistered "
                        f"candidate {thaw(pre.harness_candidate)} (CP15-03)")
    if body["environment_digest"] != pre.environment_digest:
        problems.append(f"trial {t}: ran in environment {body['environment_digest']}, the batch's preregistered "
                        f"environment is {pre.environment_digest} (M02)")
    return problems


def _start_authorization_problems(p: Mapping[str, Any], pre: Preregistration, e: Any) -> list[str]:
    """CP16-03: the sealed register's start line of the trial carries the authorization it started under, for this
    exact trial, preregistration, protocol, harness candidate and environment."""
    from asmh.evals.protocol import protocol_digest
    a = e.authorization or {}
    c = a.get("content") or {}
    want = {"trial_id": e.trial_id, "arm": e.arm, "task": e.task, "index": e.index, "batch_id": pre.batch_id,
            "preregistration_digest": pre.digest, "protocol_digest": protocol_digest(p),
            "candidate": thaw(pre.harness_candidate), "environment_digest": pre.environment_digest}
    if not a or a.get("digest") != record_digest(c) or any(not same_json(c.get(k), v) for k, v in want.items()) \
            or not _SHA.match(str(c.get("protected_roots_digest") or "")):
        return [f"trial {e.trial_id}: did not start under its own verified authorization for this preregistration, "
                f"protocol, candidate and environment (CP16-03)"]
    return []


def _authorization_view(a: Mapping[str, Any] | None) -> Any:
    """The fields of a register start line's authorization {digest, content} that C's declaration binding compares
    (digest, preregistration digest, batch, task, trial); None when there is no authorization (unregistered run).
    The content's digest is re-checked by `_start_authorization_problems` before any result counts."""
    if not a:
        return None
    from types import SimpleNamespace
    c = dict(a.get("content") or {})
    return SimpleNamespace(digest=a.get("digest"), preregistration_digest=c.get("preregistration_digest"),
                           batch_id=c.get("batch_id"), task=c.get("task"), trial_id=c.get("trial_id"))


def _cross_check(trial_id: str, body: Mapping[str, Any], registration: str, plane: Any,
                 protocol: str, authorization: Mapping[str, Any] | None = None) -> list[str]:
    """F and F-minus: the signed execution must agree with the control plane's committed state of its project, read
    here from `plane` (M05): registration, the complete completion-fact inventory, every run's recorded model
    provenance and model id, the isolation of the verification evidence, the product candidate the grader graded,
    and provider and recovered spend apart (M08)."""
    from asmh.evals.conductor import COMPLETION_FACTS
    pid = body.get("project_id")
    if not pid:
        return [f"trial {trial_id}: no project, so no committed-state cross-check (N03)"]
    st = trial_state(plane, pid, authorization=authorization)
    out = []
    ar = st.get("authorization") or {}
    if not ar.get("by_writer") or ((ar.get("data") or {}).get("authorization") or {}).get("digest") \
            != (authorization or {}).get("digest") or (ar.get("data") or {}).get("registration") != registration:
        out.append(f"trial {trial_id}: project {pid} has no record:trial_authorization committed by the trial runner "
                   f"for the authorization its register start line names (CP16-03)")
    ev = st.get("evaluation") or {}
    if ev.get("trial_id") != trial_id or ev.get("registration") != registration or ev.get("arm") != body["arm"] \
            or ev.get("protocol_digest") != protocol:
        out.append(f"trial {trial_id}: project {pid} is not this trial's registered project (registration "
                   f"{ev.get('registration')})")
    facts = st.get("facts") or {}
    if set(facts) != set(COMPLETION_FACTS):
        out.append(f"trial {trial_id}: completion facts {sorted(facts)} are not the complete inventory "
                   f"{sorted(COMPLETION_FACTS)} (M05)")
    failed = {k: v for k, v in facts.items() if v}
    done = set(facts) == set(COMPLETION_FACTS) and not failed
    if (body["outcome"] == OUTCOMES_DONE) != done:
        out.append(f"trial {trial_id}: outcome {body['outcome']} but the committed completion facts say "
                   f"{'DONE' if done else sorted(failed) or 'incomplete'}")
    runs, ids = st.get("model_provenance") or {}, st.get("model_ids") or {}
    no_run = NO_AGENT_RUN in _never_ran(body) and not st.get("candidate")
    if (not runs and not no_run) or any(v != body["model"] for v in runs.values()):
        out.append(f"trial {trial_id}: recorded model provenance of its runs {dict(runs)} is not {body['model']}")
    if set(ids) != set(runs) or any(v != body.get("model_id") for v in ids.values()):
        out.append(f"trial {trial_id}: recorded model ids of its runs {dict(ids)} are not {body.get('model_id')}")
    iso = set(st.get("isolation") or ())
    if iso != {body["isolation"]} and (st.get("candidate") or not _isolation_holds(body, iso)):
        bad = {k: v for k, v in (st.get("isolation_detail") or {}).items() if v != body["isolation"]}
        out.append(f"trial {trial_id}: execution isolation {sorted(iso)} is not {body['isolation']} for every agent "
                   f"run and verification job (CP15-01){': ' + str(dict(list(bad.items())[:3])) if bad else ''}")
    g = body.get("grading") or {}
    if not body["infrastructure_failure"] and g.get("candidate") != st.get("candidate"):
        out.append(f"trial {trial_id}: graded candidate {g.get('candidate')} is not the project's verified product "
                   f"{st.get('candidate')} (M03)")
    why = qa_manifest_problem(st, body["outcome"])
    if why:
        out.append(f"trial {trial_id}: {why}")
    lim = st.get("limits") or {}
    if not lim:
        out.append(f"trial {trial_id}: no durable trial limits record for project {pid} (M08)")
    elif lim.get("outcome") != body["outcome"] and not (body["outcome"] != OUTCOMES_DONE and lim.get("outcome") != OUTCOMES_DONE):
        out.append(f"trial {trial_id}: the conductor's committed outcome {lim.get('outcome')} is not {body['outcome']} "
                   f"(completion outside the authorised limits is never DONE: M08)")
    elif body["outcome"] == OUTCOMES_DONE and not lim.get("completed_at"):
        out.append(f"trial {trial_id}: no committed completion time within the trial's limits (M08)")
    elif body["outcome"] == OUTCOMES_DONE and (not lim.get("completion_event")
                                               or st.get("completion_event") != lim.get("completion_event")
                                               or _ts(lim["completion_event"].get("ts")) != _ts(lim.get("completed_at"))):
        out.append(f"trial {trial_id}: the completion time is not the committed completion event of project {pid} "
                   f"(CP15-05)")
    elif body["outcome"] == OUTCOMES_DONE and not _snapshot_consistent(lim):
        out.append(f"trial {trial_id}: DONE without the one completion snapshot it was validated on (its event, all "
                   f"completion facts holding, their digest) for project {pid} (CP15-05)")
    pi = st.get("protected_inputs") or {}
    declared = (ar.get("data") or {}).get("protected_inputs")
    if pi.get("format") != PROTECTED_INPUTS_FORMAT or not pi.get("declaration") or declared != pi.get("declaration"):
        out.append(f"trial {trial_id}: project {pid} has no protected-input declaration resolved from authenticated "
                   f"records that its trial authorization names (CP16-06)")
    out += [f"trial {trial_id}: {x} (CP16-06)" for x in (pi.get("scan_problems") or [])[:5]]
    vh = st.get("verification_history") or {}
    if not vh.get("digest") or body.get("verification_history") != vh.get("digest"):
        out.append(f"trial {trial_id}: the signed execution does not bind project {pid}'s complete verification "
                   f"attempt history {vh.get('digest')} (CP16-01)")
    if lim and (lim.get("round_open") or lim.get("wait_open_at")):
        out.append(f"trial {trial_id}: interrupted work of project {pid} was never reconciled (CP15-05)")
    for k in ("provider_usd", "recovered_usd"):
        mine = body["usage"]["model_usd" if k == "provider_usd" else k]
        if not _usd(st.get(k)) or abs(float(st[k]) - mine) > 1e-6:
            out.append(f"trial {trial_id}: {k} {st.get(k)} in the budget ledger, {mine} in the execution record (M08)")
    return out


def _snapshot_consistent(lim: Mapping[str, Any]) -> bool:
    """The conductor persisted DONE with the exact snapshot it validated (checkpoint 16 review CP15-05)."""
    snap = lim.get("completion_snapshot") or {}
    facts = snap.get("facts")
    return (isinstance(facts, Mapping) and bool(facts) and not any(facts.values())
            and snap.get("facts_digest") == record_digest(thaw(facts))
            and snap.get("event") == lim.get("completion_event"))


RUN_ISOLATION_RECORD = "run_isolation"          # B's sandbox manager: what each agent run actually booted (CP15-01)
SANDBOX_MANAGER = {"id": "asmh-sandbox-manager", "kind": "service"}
_ISO_IDENTITY_KEYS = ("isolation_class", "executor", "firecracker", "kernel", "rootfs", "guest_files", "vm",
                      "config_digest")


def _microvm_pins() -> tuple[str, str] | None:
    """The pinned Firecracker and guest-kernel digests (asmh.security.api). None when the composition does not
    provide them: then no agent run is authenticated as MICROVM (fail closed)."""
    try:
        from asmh.security.api import FIRECRACKER_SHA256, KERNEL_SHA256
    except ImportError:
        return None
    return FIRECRACKER_SHA256, KERNEL_SHA256


def _sandbox_isolation_problems(d: Mapping[str, Any]) -> list[str]:
    """B's own rule for the microVM record of an agent run (asmh.security.api.execution_isolation_problems: EXITED or killed by
    the plane, MICROVM, pinned firecracker and kernel, identity digest recomputes, no network device)."""
    from asmh.security.api import execution_isolation_problems
    return list(execution_isolation_problems(d))


NO_AGENT_RUN, NO_VERIFICATION_JOB = "NO_AGENT_RUN", "NO_VERIFICATION_JOB"        # no execution of that kind took place
NOT_RUN = frozenset({NO_AGENT_RUN, NO_VERIFICATION_JOB})


def _records_by(u: Any, project_id: str, record_type: str, writer: Mapping[str, str]) -> dict[str, dict]:
    """Every latest record:<record_type> of the project, from the event history: {id: {data, by_writer}}.
    `by_writer` is True only when every version of that record was committed by `writer`."""
    out: dict[str, dict] = {}
    for ev in u.events.since(0, project_id=project_id):
        pr = ((ev.payload or {}).get("projection") or {})
        if pr.get("entity_type") != f"record:{record_type}":
            continue
        rid = str(pr.get("entity_id"))
        prev = out.get(rid, {"by_writer": True, "versions": 0})
        actor = thaw(ev.envelope.get("actor")) or {}
        out[rid] = {"data": thaw(pr.get("data") or {}), "versions": prev["versions"] + 1,
                    "by_writer": prev["by_writer"] and {k: actor.get(k) for k in ("id", "kind")} == dict(writer)}
    return out


NO_ISOLATION_RECORD = "UNAUTHENTICATED:no isolation record"


def _run_isolation_records(u: Any, project_id: str) -> dict[str, dict]:
    """Every run's latest record:run_isolation: {run id: {data, by_manager}}. `by_manager` is True only when every
    version of that record was committed by the sandbox manager service."""
    return {k: {"data": v["data"], "by_manager": v["by_writer"]}
            for k, v in _records_by(u, project_id, RUN_ISOLATION_RECORD, SANDBOX_MANAGER).items()}


def _agent_run_isolation(rec: Mapping[str, Any] | None) -> str:
    """MICROVM only for a run whose isolation record was written by the sandbox manager alone, reached EXITED or
    says that the plane killed the VM and found everything read-only unchanged after it, names MICROVM on firecracker
    with the pinned firecracker and kernel digests, whose identity digest recomputes and whose VM had no network device
    (B's execution_isolation_problems, applied to every agent run)."""
    from asmh.security.api import killed_by_the_plane
    if rec is None:
        return NO_ISOLATION_RECORD
    d = rec["data"]
    if not rec["by_manager"]:
        return "UNAUTHENTICATED:isolation record not written by the sandbox manager"
    if d.get("isolation_class") != REQUIRED_ISOLATION:       # e.g. B's CONTAINER record of a container sandbox
        return str(d.get("isolation_class") or "UNDECLARED")
    if d.get("status") != "EXITED" and not killed_by_the_plane(d):
        return f"UNAUTHENTICATED:isolation record status {d.get('status')}"
    pins = _microvm_pins()
    if pins is None or d.get("executor") != "firecracker" or ((d.get("firecracker") or {}).get("sha256"),
                                                              (d.get("kernel") or {}).get("sha256")) != pins:
        return "UNAUTHENTICATED:booted artifacts are not the pinned firecracker and kernel"
    if d.get("identity_digest") != record_digest({k: d.get(k) for k in _ISO_IDENTITY_KEYS}):
        return "UNAUTHENTICATED:identity digest does not recompute"
    problems = _sandbox_isolation_problems(d)
    if problems:
        return "UNAUTHENTICATED:" + "; ".join(problems)
    if _run_exposure(d) is None:
        # CP17-03 item 5: what the run could reach on the host (B's vm.exposed_host_paths, inside the identity digest)
        return "UNAUTHENTICATED:the isolation record does not list the run's exposed host paths"
    return REQUIRED_ISOLATION


def _run_exposure(d: Mapping[str, Any]) -> list[str] | None:
    from asmh.security.api import run_exposure
    try:
        return run_exposure(d)
    except (ValidationError, PolicyDenied):
        return None


def _verification_isolation(cp: Any, project_id: str, store: Any, job: Mapping[str, Any], obs: Mapping[str, Any],
                            isolation_of: Any, product: Mapping[str, tuple[str, str]] | None = None) -> str:
    """A verification job's isolation: its every observed evidence id must verify in B's evidence store and bind the
    job's environment digest; the class is then D's executor identity recorded for that digest. The isolation string
    in the job alone is never evidence.

    CP33-IR01: the observation set also names the CLI-only records of the whole-product session of the same candidate, which ran
    in the product sandbox, not in the job's executor. ``product`` {evidence id: (candidate, class)} holds the records a
    ``product_evidence`` attempt published, with that attempt's own class: each must be of the job's candidate and authenticated,
    and is judged there (its own entry in the detail). Every other record must be the job's own."""
    env = job.get("environment_digest")
    ids = [o.get("evidence_id") for o in obs.get("observed") or [] if isinstance(o, Mapping) and o.get("evidence_id")]
    for e in [e for e in ids if e in (product or {})]:
        cand, cls = product[e]
        if cand != job.get("candidate"):
            return f"UNAUTHENTICATED:product evidence {e} is of candidate {cand}, not the job's {job.get('candidate')}"
        if cls.startswith("UNAUTHENTICATED"):
            return cls
        ids.remove(e)
    if store is None or not ids or not env:
        return "UNAUTHENTICATED:no signed evidence for the verification job"
    try:
        if any((store.get(e) or {}).get("environment_digest") != env for e in ids):
            return "UNAUTHENTICATED:signed evidence binds another environment"
    except Exception:                          # NotFound, rejected signature, revoked ...: fail closed
        return "UNAUTHENTICATED:signed evidence unreadable"
    return isolation_of(cp.engine, project_id, env)


def _product_problem(a: Mapping[str, Any], sessions: Mapping[str, Mapping], attempts: Iterable[Mapping[str, Any]]) -> str | None:
    """CP33-IR01: why an EXECUTED whole-product attempt is not backed by the controller's own session record (None when it is, or
    for another kind of attempt). A ``product_session`` attempt names the one session record of its subject, environment, verdict
    and evidence digest, which names the attempt back; a ``product_evidence`` attempt names the session of such an attempt with the
    same environment, and that session PASSed."""
    d = a["data"]
    sub = d.get("subject") or {}
    if a["status"] != "EXECUTED" or sub.get("kind") not in ("product_session", "product_evidence"):
        return None
    if sub["kind"] == "product_evidence":
        ran = [x for x in attempts if (x["data"].get("subject") or {}).get("kind") == "product_session" and x["status"] == "EXECUTED"
               and (x["data"].get("product_session") or {}).get("id") == sub.get("id")]
        if len(ran) != 1:
            return f"product evidence of session {sub.get('id')}, which {len(ran)} executed session attempts recorded"
        if ran[0]["data"].get("environment_digest") != d.get("environment_digest"):
            return "product evidence names another environment than the session it is of"
        if ran[0]["data"]["product_session"]["verdict"] != "PASS":
            return f"product evidence of a session whose verdict is {ran[0]['data']['product_session']['verdict']}"
        why = ran[0]["problems"][:1] or [_product_problem(ran[0], sessions, attempts)]
        return why[0]
    ps = d.get("product_session") or {}
    s = sessions.get(str(ps.get("id")))
    if s is None or not s["by_writer"]:
        return f"no session record of the verification controller for product session {ps.get('id')}"
    rec = s["data"].get("record") or {}
    got = (s["data"].get("attempt_id"), (rec.get("binding") or {}).get("artifact"), s["data"].get("environment"),
           rec.get("evidence_digest"), rec.get("verdict"))
    if got != (a["id"], sub.get("id"), d.get("environment_digest"), ps.get("evidence_digest"), ps.get("verdict")):
        return f"the record of product session {ps.get('id')} is not of this attempt"
    return None


def _attempt_isolation(cp: Any, project_id: str, store: Any, a: Mapping[str, Any], isolation_of: Any,
                       evidence_attempt_problems: Any, product_problem: str | None = None) -> str | None:
    """The isolation class of one immutable verification attempt (D's record:verification_attempt), from
    authenticated data only. None for an attempt that never executed (NOT_EXECUTED: it failed before the verifier was
    called, so it names no executor and no evidence)."""
    d, st = a["data"], a["status"]
    if a["problems"]:
        return f"UNAUTHENTICATED:attempt record: {a['problems'][0]}"
    if st == "NOT_EXECUTED":
        if d.get("executor") is not None or d.get("evidence_ids"):
            return "UNAUTHENTICATED:an attempt recorded as never executed names an executor or evidence"
        return None
    if st == "STARTED":
        return "UNAUTHENTICATED:attempt never finished (an execution cannot be ruled out)"
    ex, env = d.get("executor"), d.get("environment_digest")
    if not isinstance(ex, Mapping) or not env:
        return f"UNAUTHENTICATED:{st} attempt names no executor identity (it may have run in unknown isolation)"
    ev = dict(d.get("evidence_ids") or {})
    # CP33-IR01: a whole-product session signs nothing itself; the controller's session record authenticates it
    if product_problem is not None:
        return f"UNAUTHENTICATED:{product_problem}"
    if st == "EXECUTED" and not ev and (d.get("subject") or {}).get("kind") != "product_session":
        return "UNAUTHENTICATED:executed attempt without signed evidence"
    # checkpoint 17 review CP17-02: every evidence the attempt names is signed evidence of THIS attempt's project,
    # obligation, candidate and environment (a foreign, substituted or re-labelled record is refused)
    try:
        if ev and store is None:
            return "UNAUTHENTICATED:signed evidence of the attempt missing (no evidence store)"
        for ob, eid in ev.items():
            rec = store.get(eid) or {}
            why = _evidence_binding_problem(rec, project_id=project_id, obligation_id=ob, env=env,
                                            candidate=d.get("candidate")) \
                or next(iter(evidence_attempt_problems(rec, a)), None)    # CP18-07: this attempt's derived id
            if why:
                return f"UNAUTHENTICATED:attempt evidence {eid}: {why}"
    except Exception:                          # NotFound, rejected signature, revoked ...: fail closed
        return "UNAUTHENTICATED:signed evidence of the attempt unreadable"
    # CP17-02: the isolation class is the REGISTERED executor identity's, never the attempt's own declaration. An
    # executed or possibly executed (ABORTED) attempt whose executor has no registered identity is unauthenticated,
    # whatever it declares; only a proven NOT_EXECUTED attempt (above) carries no isolation.
    registered = isolation_of(cp.engine, project_id, env)
    if not registered or registered == "UNDECLARED":
        return (f"UNAUTHENTICATED:{st} attempt's executor has no registered identity for environment {env} "
                f"(declared {d.get('isolation')}): it may have run in unknown isolation")
    if registered != d.get("isolation"):
        return (f"UNAUTHENTICATED:{st} attempt records isolation {d.get('isolation')} but the executor identity "
                f"registered for its environment says {registered}")
    return str(registered)


def _evidence_binding_problem(rec: Mapping[str, Any], *, project_id: str, obligation_id: str, env: Any,
                              candidate: Any) -> str | None:
    """Why a signed verification evidence record is not evidence of this attempt (None when it is)."""
    if rec.get("project_id") != project_id:
        return f"belongs to project {rec.get('project_id')}"
    if rec.get("environment_digest") != env:
        return "binds another environment"
    if rec.get("obligation_id") is None:      # D cp24e signs it into every record: one without it binds nothing
        return "names no obligation (CP17-02)"
    # run 32 (D cp40): an obligation's attempt lists one record per criterion it covers; the record of its test's own
    # criterion has the obligation's key, each other criterion's the key "<obligation>#<criterion>", and that record
    # must be signed evidence of exactly that criterion (D's evidence_attempt_problems re-derives the id from the key)
    ob_key, _, crit_key = str(obligation_id).partition("#")
    if str(rec.get("obligation_id")) != ob_key:
        return f"is evidence of obligation {rec.get('obligation_id')}, not {ob_key}"
    if crit_key and ((rec.get("subject") or {}).get("requirement") or {}).get("criterion_id") != crit_key:
        return f"is not evidence of criterion {crit_key} of obligation {ob_key}"
    commit = (rec.get("subject") or {}).get("source_commit")
    if not candidate or commit != candidate:       # CP18-07: exact candidate, both present (no lenient skip)
        return f"binds candidate {commit}, not the attempt's {candidate}"
    return None


# isolation_detail keys: run:<agent run>, attempt:<verification attempt>, product-session:<whole-product validation>,
# product-evidence:<its signed records>, verification:<task> (the current job), judgement:<signed gate or trace record of phase 2>;
# evidence:/evidence_store only for a problem
ATTEMPT_KEYS = {"product_session": "product-session", "product_evidence": "product-evidence"}
# phase 2: a gate item (architecture, quality) or a trace validation is the controller's own judgement of a tree, not an attempt that ran a
# test, so no attempt claims its record. It binds the pinned verification environment, where a rule's command runs too.
JUDGEMENT_SCOPES = frozenset({"GATE_ITEM", "TRACE_VALIDATION"})


def _judgement(rec: Mapping[str, Any]) -> bool:
    """Is this signed record a judgement of the verification controller itself (and in no way the result of a test)?"""
    who = "asmh-verification-controller"
    return (rec.get("scope") in JUDGEMENT_SCOPES and rec.get("execution_profile") == "static" and rec.get("obligation_id") is None
            and (rec.get("created_by") or {}).get("id") == who and (rec.get("verifier") or {}).get("identity") == who
            and (rec.get("observation") or {}).get("channel") == "CONTROLLER_OBSERVED"
            and not (rec.get("subject") or {}).get("requirement"))


def isolation_problems(detail: Mapping[str, str], *, needs: Iterable[str] = (), not_started: Iterable[str] = ()) -> list[str]:
    """CP33-IR01: why a trial's executions did not all run in microVMs, from ``trial_state(...)["isolation_detail"]``, entry by entry:
    every agent run, verification attempt and whole-product session must be MICROVM (never only one of them). ``needs``: the kinds
    of execution (key prefixes) that must exist. ``not_started``: agent runs the plane never started, which have no isolation
    record because nothing was executed; any other class of theirs still counts."""
    idle = {f"run:{r}" for r in not_started}
    out = [f"{k}: {v}" for k, v in sorted(detail.items())
           if v != REQUIRED_ISOLATION and not (k in idle and v == NO_ISOLATION_RECORD)]
    return out + [f"no {k} execution is recorded" for k in needs if not any(x.startswith(f"{k}:") for x in detail)]


def verification_history(cp: Any, project_id: str, store: Any = None) -> dict[str, Any]:
    """Checkpoint 16 review CP16-01: the project's COMPLETE verification execution history, from immutable committed
    records, never from current projections alone. Every attempt (D's record:verification_attempt, read from the
    event log with every version and writer) is classified: NOT_EXECUTED is listed but carries no execution; STARTED,
    an executed or aborted attempt without an executor identity, missing or foreign evidence, a recorded isolation the
    registered executor identity contradicts, or a record not written as STARTED-then-one-terminal-state by the
    controller is UNAUTHENTICATED. Every signed verification evidence in the project's evidence store must belong to
    exactly one recorded attempt, or be a judgement of the controller itself (phase 2's gate items and trace validations:
    `_judgement`), which carries the class of the environment it binds; every current verification job and observation
    set must name its own task's recorded attempt (a replaced or stale observation is refused). Returns {detail: {key: class}, attempts: [...],
    digest}; the digest is what the signed execution record binds (`execution_body(verification_history=)`)."""
    from asmh.verify.api import attempts_of, evidence_attempt_problems, isolation_of, job_attempt_problems
    attempts = attempts_of(cp.engine, project_id)
    detail: dict[str, str] = {}
    hist: list[dict] = []
    claimed: dict[str, list[str]] = {}
    product: dict[str, tuple[str, str]] = {}
    with cp.store.read() as u:
        sessions = {str((r["data"].get("record") or {}).get("session")): r
                    for r in _records_by(u, project_id, "product_validation_session",
                                         {"id": "asmh-verification-controller", "kind": "service"}).values()}
    for a in attempts:
        d = a["data"]
        for e in (d.get("evidence_ids") or {}).values():
            claimed.setdefault(str(e), []).append(a["id"])
        cls = _attempt_isolation(cp, project_id, store, a, isolation_of, evidence_attempt_problems,
                                 _product_problem(a, sessions, attempts))
        kind = (d.get("subject") or {}).get("kind")
        if kind == "product_evidence" and cls is not None:
            product.update({str(e): (str(d.get("candidate")), cls) for e in (d.get("evidence_ids") or {}).values()})
        hist.append({"id": a["id"], "status": a["status"], "subject": d.get("subject"), "run_id": d.get("run_id"),
                     "candidate": d.get("candidate"), "environment_digest": d.get("environment_digest"),
                     "evidence_ids": d.get("evidence_ids"), "events": [v["event_id"] for v in a["versions"]],
                     "isolation": cls})
        if cls is not None:
            detail[f"{ATTEMPT_KEYS.get(kind, 'attempt')}:{a['id']}"] = cls
    for e, aids in claimed.items():
        if len(aids) > 1:
            detail[f"evidence:{e}"] = f"UNAUTHENTICATED:evidence claimed by attempts {sorted(aids)}"
    if store is not None:
        try:
            recs = [r for r in store.all_evidence() if "environment_digest" in r]
        except Exception:
            recs = None
            detail["evidence_store"] = "UNAUTHENTICATED:the project's evidence store is unreadable"
        for r in recs or ():
            if str(r.get("id")) not in claimed and _judgement(r):          # it counts like any other: the class of where it was made
                detail[f"judgement:{r['id']}"] = isolation_of(cp.engine, project_id, str(r["environment_digest"]))
            elif str(r.get("id")) not in claimed:
                detail[f"evidence:{r.get('id')}"] = ("UNAUTHENTICATED:verification evidence of no recorded attempt "
                                                     f"(environment {r.get('environment_digest')})")
    with cp.store.read() as u:
        jobs = [(t.entity_id, thaw(t.data.get("verification_job")) or {}, thaw(t.data.get("obligation_set")) or {})
                for t in u.projections.list("task") if t.data.get("project_id") == project_id
                and t.data.get("verification_job")]
    for tid, job, obs in jobs:
        probs = job_attempt_problems(cp.engine, project_id, tid)
        if obs and obs.get("attempt_id") != job.get("attempt_id"):
            probs.append("the observation set is not from the job's attempt (replaced or stale)")
        if probs:
            detail[f"verification:{tid}"] = f"UNAUTHENTICATED:{probs[0]}"
        else:
            detail[f"verification:{tid}"] = _verification_isolation(cp, project_id, store, job, obs, isolation_of, product)
    executed = any(h["isolation"] is not None for h in hist)
    return {"detail": detail, "attempts": hist, "jobs": len(jobs), "executed": executed,
            "digest": record_digest({"project_id": project_id, "attempts": hist})}


def trial_state(cp: Any, project_id: str, *, authorization: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The control plane's committed state of one F or F-minus trial project, for the cross-check of its signed
    execution record: its fixed evaluation data, the complete completion facts (conductor), the recorded model
    provenance and model id of every run (C's record:run_model), the isolation class of the executor identity behind
    each verification job's environment digest (D's isolation_of), the verified product commit (D's
    record:verified_baseline of the highest sequence) and the project's model spend in the budget ledger, split into
    provider-settled spend and the conservative estimates booked by restart recovery (settle_orphans)."""
    from asmh.adapters.api import MODEL_RECORD, model_provenance_of
    from asmh.context.api import context_scan_problems, started_runs
    from asmh.evals.conductor import LIMITS_RECORD, completion_facts, event_of
    with cp.store.read() as u:
        view = ReadView(u)
        p = u.projections.get("project", project_id)
        if p is None:
            return {}
        # section 7 sweep (classes 1 and 3): a run's model provenance counts only as the runtime adapter's one
        # record of it; a second version or another writer makes it UNAUTHENTICATED
        model_recs = _records_by(u, project_id, MODEL_RECORD, RUNTIME_ADAPTER)
        run_iso = _run_isolation_records(u, project_id)
        # FR-09-1: a run that never began is no execution (one that left any trace of a sandbox or a model is)
        began = started_runs(u, project_id) | set(model_recs) | set(run_iso)
        runs = [r.entity_id for r in u.projections.list("execution_run") if r.data.get("project_id") == project_id and r.entity_id in began]
        provs = {r: (thaw(model_provenance_of(view, r)) if model_recs.get(r, {}).get("by_writer")
                     and model_recs[r]["versions"] == 1 else
                     ({"model_source": "UNAUTHENTICATED"} if r in model_recs else {"model_source": "UNRECORDED"}))
                 for r in sorted(runs)}
        acc = budget_account(view, "project", project_id) or {}
        evaluation = thaw(evaluation_of(p.data)) or {}
        recovered = sum(float(((r.data.get("actual") or {}).get("cost_usd")) or 0.0)
                        for r in u.projections.list("record:budget_reservation")
                        if r.data.get("project_id") == project_id and r.data.get("state") == "SETTLED"
                        and r.data.get("recovered"))
        open_reservations = sorted(r.entity_id for r in u.projections.list("record:budget_reservation")
                                   if r.data.get("project_id") == project_id and r.data.get("state") == "RESERVED")
        bases = [thaw(b.data) for b in u.projections.list("record:verified_baseline")      # merged increments only:
                 if b.data.get("project_id") == project_id                           # baseline 0 (sequence 0) is
                 and not (type(b.data.get("sequence")) is int and b.data.get("sequence") == 0)]   # the intake (cp29)
        lim = u.projections.get(f"record:{LIMITS_RECORD}", project_id)
        lim_by_runner = _records_by(u, project_id, LIMITS_RECORD,
                                    {k: TRIAL_RUNNER[k] for k in ("id", "kind")}).get(project_id, {}).get("by_writer")
        decl = u.projections.get("record:protected_inputs", project_id)
        auth = _records_by(u, project_id, TRIAL_AUTHORIZATION_RECORD,
                           {k: TRIAL_RUNNER[k] for k in ("id", "kind")}).get(project_id)
    ce = ((thaw(lim.data) if lim else {}) or {}).get("completion_event") or {}
    completion = event_of(cp.store, project_id, str(ce.get("id"))) if ce.get("id") else None
    # CP15-01: the isolation of EVERY execution of the project, each from authenticated evidence: every agent run from
    # B's sandbox manager record of what it booted, every verification job from its signed evidence and D's executor
    # identity for the environment digest that evidence binds. Anything unauthenticated is named as such.
    # CP16-01: verification isolation from the complete attempt history, not only the current jobs
    detail = {f"run:{r}": _agent_run_isolation(run_iso.get(r)) for r in sorted(runs)}
    store = cp.evidence_store_of(project_id) if getattr(cp, "evidence_store_of", None) else None
    history = verification_history(cp, project_id, store)
    detail.update(history["detail"])
    iso = sorted(set(detail.values()) | ({NO_AGENT_RUN} if not runs else set())
                 | ({NO_VERIFICATION_JOB} if not history["jobs"] or not history["executed"] else set()))
    spent = float((acc.get("spent") or {}).get("cost_usd", 0.0))
    base = max(bases, key=lambda b: b.get("sequence", -1), default=None)
    exposure = {r: _run_exposure(run_iso[r]["data"]) for r in sorted(runs) if r in run_iso and run_iso[r]["by_manager"]}
    return {"evaluation": evaluation, "facts": completion_facts(cp, project_id), "exposure": exposure,
            "model_provenance": {r: str(v.get("model_source") or "UNRECORDED") for r, v in provs.items()},
            "model_ids": {r: str(v["model_id"]) for r, v in provs.items() if v.get("model_id")},
            "isolation": iso, "isolation_detail": detail,
            "candidate": (base or {}).get("commit"),
            "limits": thaw(lim.data) if lim and lim_by_runner else None,     # only the trial runner's own record
            "completion_event": completion,
            "authorization": auth,
            # CP16-06: the protected-input declaration resolved from authenticated records, and every worker run's
            # context scan bound to it (C's context_scan_problems)
            "protected_inputs": {"declaration": thaw(decl.data).get("declaration_digest") if decl is not None else None,
                                 "format": thaw(decl.data).get("format") if decl is not None else None,
                                 # CP17-05: with the register's authorization {digest, content} the declaration
                                 # and every scan must be bound to exactly that authorization
                                 "scan_problems": context_scan_problems(cp.store, project_id,
                                                                        authorization=_authorization_view(authorization))},
            "verification_history": {"digest": history["digest"], "attempts": history["attempts"]},
            # owner point 8 (CR-0016 rev 2): how the project's active runtime manifest is QA-attested (D's reader)
            "qa_manifest": _manifest_attestation(cp, project_id),
            "model_usd": spent, "recovered_usd": round(recovered, 6), "provider_usd": round(spent - recovered, 6),
            # Fcore-02: reservations still RESERVED (a call in flight, or one a crash left open that start-up recovery
            # has not settled yet): their spend is in neither figure, so no execution is signed while any is open
            "open_reservations": open_reservations}


def _manifest_attestation(cp: Any, project_id: str) -> dict | None:
    from asmh.verify.api import manifest_attestation
    return manifest_attestation(cp.engine, project_id)


def qa_manifest_problem(st: Mapping[str, Any], outcome: str) -> str | None:
    """Owner point 8: synthetic (DEVELOPMENT) or unsigned QA attestations never yield qualified evidence. A project's
    active runtime manifest, when it has one, must be attested with a QUALIFIED QA key; a DONE trial must have one."""
    m = st.get("qa_manifest")
    if m is None:
        return "a DONE trial has no QA-attested runtime manifest" if outcome == OUTCOMES_DONE else None
    if (m or {}).get("use") != "QUALIFIED":
        return (f"the project's runtime manifest is attested {m.get('use')}, not by a QUALIFIED QA key: synthetic or "
                f"unsigned QA never yields qualified evidence (owner point 8)")
    return None


def _ts(v: Any) -> Any:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def resolved_problems(p: Mapping[str, Any], resolved: Any, slice_ids: Sequence[str]) -> list[str]:
    """Why `resolved` cannot carry a qualified analysis of `p` over `slice_ids` (N02); empty when it can."""
    from asmh.evals.protocol import protocol_digest
    if not isinstance(resolved, ResolvedBatch) or not resolved.verified:
        return ["results not resolved from authenticated evidence, or changed after resolution (N03, M05)"]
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


__all__ = ["verification_history", "isolation_problems", "no_product_problem", "qa_manifest_problem", "execution_eligibility_problems", "execution_compliance_problems", "slice_configuration_digests", "TRIAL_AUTHORIZATION_RECORD", "TrialAuthorization", "authorize_qualified_trial", "MANDATORY_CONTROLS", "REQUIRED_ISOLATION", "REQUIRED_MODEL", "USAGE_KEYS", "arm_configuration",
           "criteria_digest", "mandatory_configuration_problems",
           "EXECUTION_FORMAT", "HEAD_FORMAT", "ISOLATION_CLASSES", "MODEL_SOURCES", "PREREG_FORMAT", "Preregistration",
           "ResolvedBatch", "batch_arms", "check_records_match", "execution_body", "expected_inventory",
           "preregistration_body", "register_head_body", "resolve_batch", "trial_state", "resolved_problems", "verify_execution",
           "verify_preregistration", "verify_register_head"]
