"""Vertical-slice evaluation protocol (S0.5.2, FR-EV-17; LLD C17.3, C17.10, C17.13, C17.14; document 24).

The protocol is a pre-registration: arms, budgets, endpoints, trials, analysis plan, slices with hidden seeded-defect
and false-alarm variants. This module

* loads it deep-frozen and checks it against the rules of document 24 and C17.3 (`check_protocol`);
* gives it a content digest (`protocol_digest`);
* refuses any run unless an owner review is bound to that exact digest, the reviewer is not the author, the review
  APPROVED it, the slice's subject is selected, no open item remains and the slice's runtime qualification passed
  every registered item with recorded evidence (`run_authorised`, `SliceQualification`);
* executes the registered analysis plan on per-trial scores (`analyse`), using the S0.3.9 statistics, so the plan
  is executable before any data exists. Comparisons with fewer paired tasks than `acceptance_min_tasks` are
  DESCRIPTIVE (verdict NOT_QUALIFIED); infrastructure failures (None) score 0.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from statistics import fmean
from typing import Any, Callable, Mapping, Sequence

import yaml

from asmh.core.api import AsmhError, FrozenDict, PolicyDenied, ValidationError, freeze, record_digest, thaw
from asmh.evals.capabilities import CapabilityRegistry
from asmh.evals.trials import HUMAN_COST_PARTS, QA_PREPARATION_METHOD, REQUIRED_LABELS as RUN_LABELS, require_parts
from asmh.evals.stats import (ACCEPTANCE_MIN_TASKS, DEFAULT_MMI, MIN_TRIALS, bootstrap_mean_interval,
                              compare_paired)

REQUIRED_ARMS = {"A": "STANDALONE", "B": "SPEC_DRIVEN", "C": "BEST_OF_N", "D": "REFINEMENT", "E": "MINIMAL_HOH",
                 "F": "ASMH"}
REQUIRED_ENDPOINTS = ("complete_product_success", "mandatory_criteria", "missing_requirements",
                      "architecture_violations", "escaped_defects", "security_findings", "human_interventions",
                      "cost_per_verified_project", "seeded_defect_detection_rate", "false_alarm_rate")
REQUIRED_SLICES = ("SLICE-1", "SLICE-2", "SLICE-3")
REQUIRED_BUDGET_PARTS = {"model_tokens", "infrastructure", "human_review_minutes", "harness_optimisation_spend"}
REQUIRED_LABELS = ["PLANNED", "SIMULATED", "IMPLEMENTED", "RUNTIME_VERIFIED"]
ENDPOINT_ANALYSES = ("PAIRED", "DESCRIPTIVE", "PIPELINE")
REQUIRED_QUALIFICATION_ITEMS = ("benchmark-environment", "hidden-variants-frozen", "ablation-control-equivalence")
RATE_PLACEHOLDER = "OWNER_TO_SET"


def _positive_number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and x > 0


@lru_cache(maxsize=1)
def load_protocol() -> FrozenDict:
    text = resources.files("asmh.evals").joinpath("contracts/vertical-slice-protocol.yaml").read_text("utf-8")
    return freeze(yaml.safe_load(text))


def protocol_digest(protocol: Mapping[str, Any]) -> str:
    return record_digest(thaw(protocol))


def check_protocol(p: Mapping[str, Any], registry: CapabilityRegistry | None = None) -> list[str]:
    """Problems with the pre-registration; empty means it satisfies the rules (it may still have open items)."""
    reg = registry or CapabilityRegistry()
    out: list[str] = []
    gov = p.get("governance") or {}
    for k in ("same_mandatory_controls", "same_model", "frozen_independent_grader"):
        if gov.get(k) is not True:
            out.append(f"governance.{k} must be true (equal governance in every arm)")
    if list(gov.get("labels") or []) != REQUIRED_LABELS:
        out.append(f"governance.labels must be {REQUIRED_LABELS}")

    arms = {a.get("id"): a for a in p.get("arms") or []}
    for aid, kind in REQUIRED_ARMS.items():
        if aid not in arms:
            out.append(f"arm {aid} ({kind}) missing")
        elif arms[aid].get("kind") != kind:
            out.append(f"arm {aid} must be kind {kind}")
    for aid in ("C", "D"):
        if aid in arms and arms[aid].get("matched_to") != "A":
            out.append(f"arm {aid} must be matched to A (matched-budget scaling baseline)")

    b = p.get("budget") or {}
    if b.get("matched_to") != "F":
        out.append("budget.matched_to must be F")
    tol = b.get("tolerance")
    if not isinstance(tol, (int, float)) or not 0 <= tol <= 0.05:
        out.append("budget.tolerance must be a number in [0, 0.05]")
    missing = REQUIRED_BUDGET_PARTS - set(b.get("includes") or [])
    if missing:
        out.append(f"budget.includes lacks {sorted(missing)}")
    rate = b.get("human_review_rate")
    if rate != RATE_PLACEHOLDER and not _positive_number(rate):
        out.append("budget.human_review_rate must be a positive number (or the review placeholder while open)")
    sens = b.get("sensitivity_rates")
    if sens is not None and (not isinstance(sens, (list, tuple)) or not all(_positive_number(x) for x in sens)
                             or rate in sens):
        out.append("budget.sensitivity_rates must be a list of positive numbers other than the primary rate")

    a = p.get("analysis") or {}
    n = a.get("trials_per_arm_task")
    if not isinstance(n, int) or isinstance(n, bool) or n < MIN_TRIALS:
        out.append(f"analysis.trials_per_arm_task must be an integer >= {MIN_TRIALS}")
    if a.get("infrastructure_failure_score") != 0:
        out.append("analysis.infrastructure_failure_score must be 0 (infrastructure failures count as failures)")
    for k, v in (("unit", "task"), ("pairing", "task"), ("correction", "holm"), ("candidate", "F"),
                 ("inside_noise_band", "NO_DIFFERENCE"), ("primary_endpoint", "complete_product_success")):
        if a.get(k) != v:
            out.append(f"analysis.{k} must be {v}")
    mmi = a.get("mmi")
    if not isinstance(mmi, (int, float)) or isinstance(mmi, bool) or not math.isfinite(mmi) or mmi < DEFAULT_MMI:
        out.append(f"analysis.mmi must be a number >= {DEFAULT_MMI}")
    if a.get("acceptance_min_tasks") != ACCEPTANCE_MIN_TASKS:
        out.append(f"analysis.acceptance_min_tasks must be {ACCEPTANCE_MIN_TASKS}")
    if sorted(a.get("comparisons") or []) != ["A", "B", "C", "D", "E"]:
        out.append("analysis.comparisons must be exactly A, B, C, D, E")
    if a.get("report_losses") is not True:
        out.append("analysis.report_losses must be true")

    eps = [e.get("id") for e in p.get("endpoints") or []]
    for e in REQUIRED_ENDPOINTS:
        if e not in eps:
            out.append(f"endpoint {e} missing")
    for e in p.get("endpoints") or []:
        if not e.get("measure") or e.get("direction") not in ("higher", "lower"):
            out.append(f"endpoint {e.get('id')} needs a measure and direction higher|lower")
        if e.get("analysis") not in ENDPOINT_ANALYSES:
            out.append(f"endpoint {e.get('id')} needs analysis in {ENDPOINT_ANALYSES} (none may be left unplanned)")
    paired = [e.get("id") for e in p.get("endpoints") or [] if e.get("analysis") == "PAIRED"]
    if paired != [a.get("primary_endpoint")]:
        out.append("exactly the primary endpoint has PAIRED analysis")
    if a.get("ablation_comparisons") is not True:
        out.append("analysis.ablation_comparisons must be true (F against each F- arm)")
    if not set(a.get("pipeline_arms") or []) <= {"E", "F"} or "F" not in (a.get("pipeline_arms") or []):
        out.append("analysis.pipeline_arms must include F and only arms with a validation pipeline")
    if len(eps) != len(set(eps)):
        out.append("duplicate endpoint ids")

    slices = {s.get("id"): s for s in p.get("slices") or []}
    all_tasks: list[str] = []
    for sid in REQUIRED_SLICES:
        s = slices.get(sid)
        if s is None:
            out.append(f"slice {sid} missing")
            continue
        if not s.get("tasks"):
            out.append(f"{sid}: no tasks")
        all_tasks += list(s.get("tasks") or [])
        if not s.get("seeded_defects"):
            out.append(f"{sid}: no seeded-defect variants")
        if not s.get("false_alarm_controls"):
            out.append(f"{sid}: no false-alarm control (correct variant)")
        if s.get("hidden_from_arms") is not True:
            out.append(f"{sid}: variants must be hidden from all arms")
        if not s.get("exit_evidence"):
            out.append(f"{sid}: no exit evidence")
        sel = s.get("selection") or {}
        if sel.get("status") not in ("FIXED", "OPEN", "SELECTED"):
            out.append(f"{sid}: selection.status must be FIXED, OPEN or SELECTED")
        if sel.get("status") == "SELECTED" and not sel.get("subject"):
            out.append(f"{sid}: a SELECTED slice must name its exact subject")
        items = qualification_items(s)
        if not items:
            out.append(f"{sid}: no qualification_required items (runtime qualification before execution)")
        for q in REQUIRED_QUALIFICATION_ITEMS:
            if items and q not in items:
                out.append(f"{sid}: qualification_required lacks {q}")
        out += qa_manifest_problems(sid, s.get("qa_manifest"))
        if not s.get("ablations"):
            out.append(f"{sid}: no F- ablation")
        for ab in s.get("ablations") or []:
            cap = ab.get("disables")
            if cap not in reg.capabilities:
                out.append(f"{sid}: ablation {ab.get('id')} disables {cap!r}, which is not an optimisable "
                           f"capability (mandatory controls are never ablated)")
            if ab.get("preserves_mandatory_controls") is not True:
                out.append(f"{sid}: ablation {ab.get('id')} must preserve every mandatory control")
            diff = ab.get("configuration_difference")
            if not isinstance(diff, Mapping) or list(diff) != [cap]:
                out.append(f"{sid}: ablation {ab.get('id')} must register its exact configuration difference, "
                           f"which may change only {cap!r}")
            if not ab.get("compares"):
                out.append(f"{sid}: ablation {ab.get('id')} must state what it compares")
    if len(all_tasks) != len(set(all_tasks)):
        out.append("task ids must be unique across slices")
    return out


_SHA = re.compile(r"^sha256:[0-9a-f]{64}$")
QA_MANIFEST_STATES = ("AWAITING_QA_ATTESTATION", "QA_ATTESTED")


def qa_manifest_problems(sid: str, qa: Any) -> list[str]:
    """CR-0012 amendment 3: a slice's QA pre-attested runtime manifest binding. AWAITING_QA_ATTESTATION binds nothing
    (no digests); QA_ATTESTED binds the template digest and at least one obligation digest, all sha256."""
    if not isinstance(qa, Mapping) or qa.get("status") not in QA_MANIFEST_STATES:
        return [f"{sid}: qa_manifest needs status in {QA_MANIFEST_STATES} (CR-0012 amendment 3)"]
    t, obs = qa.get("template_digest"), qa.get("obligation_digests")
    if not isinstance(obs, (list, tuple)):
        return [f"{sid}: qa_manifest.obligation_digests must be a list"]
    if qa["status"] == "AWAITING_QA_ATTESTATION":
        return [] if t is None and not obs else [f"{sid}: an AWAITING qa_manifest binds no digests"]
    if not isinstance(t, str) or not _SHA.match(t) or not obs or not all(isinstance(o, str) and _SHA.match(o)
                                                                       for o in obs) or len(set(obs)) != len(obs):
        return [f"{sid}: a QA_ATTESTED qa_manifest binds a sha256 template digest and distinct sha256 obligation "
                f"digests"]
    return []


def qualification_items(s: Mapping[str, Any]) -> list[str]:
    """Ids of a slice's registered runtime-qualification items (each entry is a one-key mapping id: description)."""
    out = []
    for e in s.get("qualification_required") or []:
        out += list(e) if isinstance(e, Mapping) else [e]
    return out


def total_tasks(p: Mapping[str, Any]) -> int:
    return sum(len(s.get("tasks") or []) for s in p.get("slices") or [])


_VERIFIED = object()          # seal: only the verify_* functions below construct records that authorise anything


@dataclass(frozen=True)
class ProtocolReview:
    """The owner's decision on one protocol digest. It authorises a run only when it came from
    `verify_protocol_review` (checkpoint 12 E07): a record signed by an ACTIVE OWNER_APPROVER key of the reviewer
    register, whose signer is the named reviewer. A ProtocolReview built any other way is data and authorises
    nothing (run_authorised refuses it)."""
    protocol_digest: str
    reviewer: str
    decision: str            # APPROVED | CHANGES_REQUESTED
    reviewed_at: str
    closed_items: tuple[str, ...] = ()
    signer_key_id: str = ""
    _seal: Any = field(default=None, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        return self._seal is _VERIFIED


@dataclass(frozen=True)
class SliceQualification:
    """Runtime qualification of one slice under one protocol digest: for every registered item, its result
    (PASS or FAIL) and a reference to the real evidence (CI run, report digest). It counts only when it came from
    `verify_slice_qualification` (checkpoint 12 E07): a record signed by the EVALUATION_SERVICE key of the reviewer
    register that ran the qualification; a slice without one, or with any item missing, failed or without
    evidence, is not qualified."""
    protocol_digest: str
    slice_id: str
    items: Mapping[str, tuple[str, str]]     # item id -> (result, evidence ref)
    signer_key_id: str = ""
    resolved: frozenset[str] = frozenset()   # items whose evidence ref resolved to authoritative evidence
    _seal: Any = field(default=None, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        return self._seal is _VERIFIED


PROTOCOL_REVIEW_FORMAT = "asmh-protocol-review/2"
SLICE_QUALIFICATION_FORMAT = "asmh-slice-qualification/1"
QUALIFICATION_EVIDENCE_FORMAT = "asmh-qualification-evidence/1"
EVIDENCE_SOURCES = ("CI_RUN", "KVM_RUN", "REPORT")
REVIEW_DECISIONS = ("APPROVED", "CHANGES_REQUESTED")


def _signed_parts(record: Any, fmt: str, what: str) -> tuple[dict, dict, Any]:
    r = thaw(record) if isinstance(record, Mapping) else None
    if not isinstance(r, dict) or r.get("format") != fmt:
        raise PolicyDenied(f"{what}: not a {fmt} record")
    body, signer = r.get("body"), r.get("signer")
    if not isinstance(body, dict) or not isinstance(signer, dict) or not r.get("signature"):
        raise PolicyDenied(f"{what}: body, signer and signature are required")
    return body, signer, r["signature"]


def protocol_review_body(protocol: Mapping[str, Any], *, reviewer: str, decision: str, reviewed_at: str,
                         decision_ref: str, closed_items: Sequence[str] = ()) -> dict:
    """The exact body the owner signs to approve (or reject) one protocol digest."""
    return {"format_body": PROTOCOL_REVIEW_FORMAT, "protocol_digest": protocol_digest(protocol),
            "protocol_version": protocol.get("version"), "reviewer": reviewer, "decision": decision,
            "reviewed_at": reviewed_at, "decision_ref": decision_ref, "closed_items": sorted(closed_items)}


def verify_protocol_review(record: Mapping[str, Any], trust: Any) -> ProtocolReview:
    """E07: resolve the owner's protocol review from a signed governance record. `trust`: asmh.evals.reviewers
    ReviewerTrust over governance/reviewers/register.json. Refused unless the body is complete, the signer holds an
    ACTIVE OWNER_APPROVER key and is the reviewer the body names, and the signature verifies."""
    from asmh.evals.reviewers import OWNER_APPROVER
    body, signer, sig = _signed_parts(record, PROTOCOL_REVIEW_FORMAT, "protocol review")
    if body.get("format_body") != PROTOCOL_REVIEW_FORMAT or body.get("decision") not in REVIEW_DECISIONS:
        raise PolicyDenied("protocol review: malformed body")
    if not _SHA.match(str(body.get("protocol_digest"))) or not body.get("reviewed_at") or not body.get("decision_ref"):
        raise PolicyDenied("protocol review: digest, time and decision reference are required")
    if not body.get("reviewer") or body.get("reviewer") != signer.get("identity"):
        raise PolicyDenied("protocol review: the signer is not the reviewer the record names")
    trust.verify(signer.get("identity"), OWNER_APPROVER, signer.get("key_id"), body, sig, "protocol review")
    closed = body.get("closed_items") or []
    if not isinstance(closed, list) or not all(isinstance(x, str) for x in closed):
        raise PolicyDenied("protocol review: closed_items is a list of item ids")
    return ProtocolReview(body["protocol_digest"], body["reviewer"], body["decision"], body["reviewed_at"],
                          tuple(closed), signer_key_id=str(signer.get("key_id")), _seal=_VERIFIED)


def slice_qualification_body(protocol: Mapping[str, Any], slice_id: str,
                             items: Mapping[str, tuple[str, str]], *, qualified_at: str) -> dict:
    return {"format_body": SLICE_QUALIFICATION_FORMAT, "protocol_digest": protocol_digest(protocol),
            "slice_id": slice_id, "qualified_at": qualified_at,
            "items": {k: dict(zip(("result", "evidence"), (tuple(v) + (None, None))[:2]))
                      for k, v in sorted(items.items())}}


def qualification_evidence_body(protocol: Mapping[str, Any], slice_id: str, item: str, *, result: str,
                                source: Mapping[str, Any], observed_at: str) -> dict:
    """What the service that observed one qualification item signs: the item, slice and protocol digest, the result,
    and where it was observed ({kind: CI_RUN | KVM_RUN | REPORT, ref: run URL or report digest, commit})."""
    return {"format_body": QUALIFICATION_EVIDENCE_FORMAT, "protocol_digest": protocol_digest(protocol),
            "slice_id": slice_id, "item": item, "result": result, "source": dict(source), "observed_at": observed_at}


def _resolves(evidence_of: Callable[[str], Any] | None, ref: Any, trust: Any, *, protocol: str, slice_id: str,
              item: str, result: Any) -> bool:
    """A slice qualification's evidence ref counts only when it is the digest of an authoritative evidence record
    (asmh-qualification-evidence/1 signed by an ACTIVE EVALUATION_SERVICE key) that names this item, slice, protocol
    digest and result, with a complete source. A non-empty string alone is never evidence (re-review 14)."""
    from asmh.evals.reviewers import EVALUATION_SERVICE
    if evidence_of is None or not isinstance(ref, str) or not _SHA.match(ref):
        return False
    try:
        rec = evidence_of(ref)
        body, signer, sig = _signed_parts(rec, QUALIFICATION_EVIDENCE_FORMAT, "qualification evidence")
        trust.verify(signer.get("identity"), EVALUATION_SERVICE, signer.get("key_id"), body, sig,
                     "qualification evidence")
    except (AsmhError, KeyError, TypeError, ValueError):
        return False
    src = body.get("source") or {}
    return (record_digest(body) == ref and body.get("format_body") == QUALIFICATION_EVIDENCE_FORMAT
            and (body.get("protocol_digest"), body.get("slice_id"), body.get("item"), body.get("result"))
            == (protocol, slice_id, item, result) and src.get("kind") in EVIDENCE_SOURCES
            and bool(str(src.get("ref") or "").strip()) and bool(body.get("observed_at")))


def verify_slice_qualification(record: Mapping[str, Any], trust: Any,
                               evidence_of: Callable[[str], Any] | None = None) -> SliceQualification:
    """E07: a slice's runtime qualification from a record signed by the EVALUATION_SERVICE key that ran it. Each
    item's evidence ref is resolved through `evidence_of(ref)` (the evaluation service's evidence store) to a signed
    evidence record bound to that item (re-review 14: "resolve slice qualification evidence references against
    authoritative evidence"); an item whose ref does not resolve is not qualified."""
    from asmh.evals.reviewers import EVALUATION_SERVICE
    body, signer, sig = _signed_parts(record, SLICE_QUALIFICATION_FORMAT, "slice qualification")
    if body.get("format_body") != SLICE_QUALIFICATION_FORMAT or not isinstance(body.get("items"), dict):
        raise PolicyDenied("slice qualification: malformed body")
    trust.verify(signer.get("identity"), EVALUATION_SERVICE, signer.get("key_id"), body, sig, "slice qualification")
    items, resolved = {}, set()
    for k, v in body["items"].items():
        if not isinstance(v, dict):
            raise PolicyDenied(f"slice qualification: item {k} is malformed")
        items[k] = (v.get("result"), v.get("evidence"))
        if _resolves(evidence_of, v.get("evidence"), trust, protocol=str(body.get("protocol_digest")),
                     slice_id=str(body.get("slice_id")), item=k, result=v.get("result")):
            resolved.add(k)
    return SliceQualification(str(body.get("protocol_digest")), str(body.get("slice_id")), items,
                              signer_key_id=str(signer.get("key_id")), resolved=frozenset(resolved), _seal=_VERIFIED)


def qualification_problems(p: Mapping[str, Any], slice_id: str, q: SliceQualification | None) -> list[str]:
    s = next((s for s in p.get("slices") or [] if s.get("id") == slice_id), None)
    if s is None:
        return [f"unknown slice {slice_id}"]
    if q is None:
        return [f"{slice_id}: runtime qualification not done"]
    if not q.verified:
        return [f"{slice_id}: qualification is not a signed evaluation-service record (E07)"]
    if q.protocol_digest != protocol_digest(p) or q.slice_id != slice_id:
        return [f"{slice_id}: qualification is bound to another protocol digest or slice"]
    out = []
    for item in qualification_items(s):
        result, evidence = (tuple(q.items.get(item) or ()) + (None, None))[:2]
        if result != "PASS" or not isinstance(evidence, str) or not evidence.strip():
            out.append(f"{slice_id}: qualification item {item} not passed with recorded evidence")
        elif item not in q.resolved:
            out.append(f"{slice_id}: qualification item {item}: evidence {evidence} does not resolve to an "
                       f"authoritative evidence record for this item, slice and protocol")
    return out


def run_authorised(p: Mapping[str, Any], review: ProtocolReview | None, slice_id: str,
                   qualification: SliceQualification | None = None) -> None:
    """Raise PolicyDenied unless this exact protocol was reviewed and approved and the slice can run."""
    problems = check_protocol(p)
    if problems:
        raise PolicyDenied("protocol fails its own rules", issues=problems)
    if review is None:
        raise PolicyDenied("protocol not reviewed: no run before the pre-registration review (FR-EV-17)")
    if not review.verified:
        raise PolicyDenied("protocol review is not a verified owner-signed record (checkpoint 12 E07)")
    if review.protocol_digest != protocol_digest(p):
        raise PolicyDenied("review is bound to a different protocol digest (protocol changed after review)")
    if review.decision != "APPROVED":
        raise PolicyDenied(f"review decision is {review.decision}")
    if not review.reviewer or review.reviewer == p.get("author"):
        raise PolicyDenied("the author cannot review their own protocol")
    if not _positive_number((p.get("budget") or {}).get("human_review_rate")):
        raise PolicyDenied("budget.human_review_rate must be set to a positive number before any run")
    open_ids = {o.get("id") for o in p.get("open_items") or []} - set(review.closed_items)
    if open_ids:
        raise PolicyDenied(f"open items not closed by the review: {sorted(open_ids)}")
    s = next((s for s in p.get("slices") or [] if s.get("id") == slice_id), None)
    if s is None:
        raise ValidationError(f"unknown slice {slice_id}")
    if (s.get("selection") or {}).get("status") == "OPEN":
        raise PolicyDenied(f"{slice_id}: subject not selected yet")
    if (s.get("qa_manifest") or {}).get("status") != "QA_ATTESTED":
        raise PolicyDenied(f"{slice_id}: no QA pre-attested runtime manifest bound in this protocol (CR-0012 "
                           f"amendment 3: a protocol revision binds its digests, with its own owner approval)")
    problems = qualification_problems(p, slice_id, qualification)
    if problems:
        raise PolicyDenied(f"{slice_id}: runtime qualification incomplete", issues=problems)


def _task_means(p: Mapping[str, Any], arm: str, trials: Mapping[str, Sequence[float | None]],
                tasks: Sequence[str], bounded: bool = True) -> dict[str, float]:
    need = p["analysis"]["trials_per_arm_task"]
    fail = p["analysis"]["infrastructure_failure_score"]
    if set(trials) != set(tasks):
        raise ValidationError(f"arm {arm} must report exactly the registered tasks {sorted(tasks)}")
    out = {}
    for t in tasks:
        xs = list(trials[t])
        if len(xs) != need:                       # IR14: equal registered trial counts in every arm and task
            raise ValidationError(f"arm {arm} task {t}: {len(xs)} trials, protocol requires exactly {need}")
        vals = [fail if x is None else x for x in xs]
        for v in vals:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) \
                    or (bounded and not 0 <= v <= 1) or v < 0:
                raise ValidationError(f"arm {arm} task {t}: values must be finite numbers"
                                      f"{' in [0, 1]' if bounded else ' >= 0'} or None")
        out[t] = fmean(vals)
    return out


@dataclass(frozen=True)
class ArmRecord:
    """What actually happened to one arm: matched budget, actual spend (all components, human review minutes at
    the protocol rate) and the benchmark environment digest every trial ran in. `human_minutes_by` breaks the human
    minutes down by kind (asmh.evals.trials HUMAN_COST_PARTS: approval review, fallback QA, owner audit, amortised QA
    preparation; EXIT 8) and must add up to `human_review_minutes` (TrialRegister.human_minutes builds it)."""
    budget_usd: float
    model_and_infra_usd: float
    human_review_minutes: float
    optimisation_usd: float
    environment_digest: str
    human_minutes_by: Mapping[str, float] | None = None

    def spent(self, rate_per_hour: float) -> float:
        return self.model_and_infra_usd + self.optimisation_usd + self.human_review_minutes / 60.0 * rate_per_hour


def _check_records(p: Mapping[str, Any], arms: Sequence[str], records: Mapping[str, ArmRecord]) -> list[str]:
    b = p["budget"]
    rate = b.get("human_review_rate")
    out = []
    if not _positive_number(rate):
        return ["budget.human_review_rate is not a positive number: actual spend cannot be accounted"]
    missing = [x for x in arms if x not in records]
    if missing:
        return [f"no accounting record for arms {missing}"]
    ref = records[b["matched_to"]].budget_usd if b["matched_to"] in records else None
    envs = {records[x].environment_digest for x in arms}
    if len(envs) != 1:
        out.append(f"arms ran in different environments: {sorted(envs)}")
    for x in arms:
        r = records[x]
        for f in ("budget_usd", "model_and_infra_usd", "human_review_minutes", "optimisation_usd"):
            v = getattr(r, f)
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
                out.append(f"arm {x}: {f} must be a finite number >= 0")
        if out:
            continue
        parts = require_parts(r.human_minutes_by, f"arm {x}")
        if not parts and abs(sum(float(r.human_minutes_by[k]) for k in HUMAN_COST_PARTS) - r.human_review_minutes) > 1e-6:
            parts.append(f"arm {x}: human minutes by kind do not add up to human_review_minutes {r.human_review_minutes}")
        out += parts
        if ref is None or abs(r.budget_usd - ref) > b["tolerance"] * ref:
            out.append(f"arm {x}: budget {r.budget_usd} not matched to {b['matched_to']} ({ref})")
        if r.spent(rate) > r.budget_usd * (1 + b["tolerance"]):
            out.append(f"arm {x}: actual spend {r.spent(rate):.2f} exceeds its matched budget {r.budget_usd}")
    return out


def _qualification(p: Mapping[str, Any], review: ProtocolReview | None, slice_ids: Sequence[str],
                   n_tasks: int, qualifications: Mapping[str, SliceQualification],
                   clearance: Any = None) -> tuple[str, str]:
    if n_tasks < p["analysis"]["acceptance_min_tasks"]:
        return "DESCRIPTIVE", f"{n_tasks} paired tasks < {p['analysis']['acceptance_min_tasks']}"
    # CR-0012 C3 / E04: the authoritative result boundary. No owner-audit clearance of the batch (built only by
    # asmh.evals.operator.audit_clearance from signed resolutions), or any trial it still blocks: not qualified.
    if clearance is None or not getattr(clearance, "verified", False):
        return "DESCRIPTIVE", "no owner audit clearance for this batch (CR-0012 C3)"
    if getattr(clearance, "protocol_digest", None) != protocol_digest(p):
        return "DESCRIPTIVE", "the owner audit clearance is for another protocol digest (re-review N02)"
    if clearance.blocked_trials:
        return "DESCRIPTIVE", (f"owner audit disagreement blocks trials {sorted(clearance.blocked_trials)} until "
                               f"independently resolved (CR-0012 C3)")
    try:
        for sid in slice_ids:
            run_authorised(p, review, sid, qualifications.get(sid))
    except PolicyDenied as e:
        return "DESCRIPTIVE", f"not an approved protocol: {e.detail}"
    return "ACCEPTANCE", "approved protocol digest and enough paired tasks"


def analyse(p: Mapping[str, Any], scores: Mapping[str, Mapping[str, Sequence[float | None]]] | None,
            records: Mapping[str, ArmRecord], slice_ids: Sequence[str] | None = None,
            review: ProtocolReview | None = None,
            qualifications: Mapping[str, SliceQualification] | None = None, clearance: Any = None,
            register: Any = None, resolved: Any = None) -> dict:
    """Registered primary analysis. F against each comparison arm, paired over the registered tasks of `slice_ids`
    (default all); F against each F- ablation of a slice over that slice's tasks. ACCEPTANCE only when `review`
    authorises this exact protocol digest for every slice and enough paired tasks exist (IR14: no caller-supplied
    flag). Every arm's budget, actual spend and environment are checked first; any problem refuses the analysis.

    `register` (asmh.evals.trials.TrialRegister of the batch): the scores are derived from it, so no started trial
    can be left out or rerun (EXIT 9); given scores must equal it. Without a register the result is DESCRIPTIVE.

    `resolved` (asmh.evals.results.resolve_batch, re-review N02-N05): the only way to ACCEPTANCE. Scores, arm
    records, the trial register and the audit clearance all come from it; any given value must equal it. Its
    provenance problems and a clearance not bound to its batch keep the result DESCRIPTIVE."""
    from asmh.evals.results import check_records_match, resolved_problems
    res_problems: list[str] = []
    if resolved is not None:
        if not getattr(resolved, "verified", False):
            raise PolicyDenied("analysis refused: the resolved batch was not built by asmh.evals.results.resolve_batch "
                               "or changed after it was (M05)")
        if scores is not None and thaw(scores) != thaw(resolved.scores):
            raise PolicyDenied("analysis refused: the scores differ from the resolved trial executions (N03)")
        check_records_match(resolved, records)
        if register is not None and register.digest != resolved.register_digest:
            raise PolicyDenied("analysis refused: the register is not the one the batch was resolved from")
        if clearance is not None and clearance is not resolved.clearance:
            raise PolicyDenied("analysis refused: the clearance is not the resolved batch's own (N02)")
        scores, records, clearance = thaw(resolved.scores), dict(resolved.records), resolved.clearance
        register = None
        res_problems = resolved_problems(p, resolved, list(slice_ids or REQUIRED_SLICES))
    if register is not None:
        derived = register.scores()
        if scores is not None and thaw(scores) != derived:
            raise PolicyDenied("analysis refused: the scores differ from the trial register (no silent discards)")
        scores = derived
    if scores is None:
        raise ValidationError("no scores and no trial register")
    ids = list(slice_ids or REQUIRED_SLICES)
    sl = [s for s in p["slices"] if s["id"] in ids]
    if len(sl) != len(ids):
        raise ValidationError(f"unknown slices in {ids}")
    tasks = [t for s in sl for t in s["tasks"]]
    a = p["analysis"]
    abl = {ab["id"]: s for s in sl for ab in s.get("ablations") or []}
    arms = [a["candidate"], *a["comparisons"]]
    missing = [x for x in [*arms, *abl] if x not in scores]
    if missing:
        raise ValidationError(f"no scores for arms {missing}")
    problems = _check_records(p, [*arms, *abl], records)
    if problems:
        raise PolicyDenied("analysis refused: arms not comparable", issues=problems)
    quals = qualifications or {}
    qual, why = _qualification(p, review, ids, len(tasks), quals, clearance)
    if resolved is None and qual == "ACCEPTANCE":
        qual, why = "DESCRIPTIVE", ("results are not resolved from authenticated trial evidence (re-review N03: "
                                    "asmh.evals.results.resolve_batch)")
    labels = res_problems if resolved is not None else \
        ([] if register is None else register.label_problems(a["candidate"], RUN_LABELS))
    if labels and qual == "ACCEPTANCE":
        qual, why = "DESCRIPTIVE", (f"{len(labels)} provenance problems (E11/C6, N02, N04), e.g. {labels[0]}")
    means = {x: _task_means(p, x, scores[x], tasks) for x in arms}
    main = compare_paired(a["candidate"], means[a["candidate"]], {x: means[x] for x in a["comparisons"]},
                          mmi=a["mmi"], qualification=qual)
    ablations = []
    for ab_id, s in abl.items():
        st = list(s["tasks"])
        q, _ = _qualification(p, review, [s["id"]], len(st), quals, clearance)
        q = "DESCRIPTIVE" if resolved is None or labels else q
        cand = {t: means[a["candidate"]][t] for t in st}
        ablations += compare_paired(a["candidate"], cand, {ab_id: _task_means(p, ab_id, scores[ab_id], st)},
                                    mmi=a["mmi"], qualification=q)
    return {"qualification": qual, "qualification_reason": why, "protocol_digest": protocol_digest(p),
            "endpoint": a["primary_endpoint"], "comparisons": main, "ablations": ablations,
            # M03: the primary endpoint is binary per trial; the share of criteria passed is reported apart, DESCRIPTIVE
            "criterion_coverage": ({x: {"analysis": "DESCRIPTIVE",
                                        "mean": fmean(_task_means(p, x, thaw(resolved.coverage[x]), tasks if x in arms
                                                                  else list(abl[x]["tasks"])).values())}
                                    for x in [*arms, *abl]} if resolved is not None else None),
            "review_rate_sensitivity": rate_sensitivity(p, records, [*arms, *abl]),
            "trials": ({"register_digest": resolved.register_digest, "batch_id": resolved.batch_id,
                        "count": resolved.count, "by_outcome": thaw(resolved.outcomes), "label_problems": labels,
                        "preregistration_digest": resolved.preregistration_digest,
                        "population_digest": resolved.population_digest} if resolved is not None else
                       None if register is None else {"register_digest": register.digest,
                                                     "batch_id": register.batch_id, "count": len(register),
                                                     "by_outcome": register.outcomes(),
                                                     "label_problems": labels}),
            "human_cost": {"minutes_by_kind": {x: dict(records[x].human_minutes_by) for x in [*arms, *abl]},
                           "rate_per_hour": p["budget"]["human_review_rate"],
                           "usd_by_kind": {x: {k: float(records[x].human_minutes_by[k]) / 60.0
                                               * p["budget"]["human_review_rate"] for k in HUMAN_COST_PARTS}
                                           for x in [*arms, *abl]},
                           "qa_preparation_method": QA_PREPARATION_METHOD}}


def rate_sensitivity(p: Mapping[str, Any], records: Mapping[str, ArmRecord], arms: Sequence[str]) -> dict:
    """Actual spend per arm at the primary review rate and at each sensitivity rate (owner decision: USD 75/hour
    primary, 50 and 100 sensitivity). Reported only: the budget check uses the primary rate."""
    b = p["budget"]
    rates = [b["human_review_rate"], *(b.get("sensitivity_rates") or [])]
    out = {}
    for rate in rates:
        out[str(rate)] = {x: {"spent": records[x].spent(rate),
                              "within_budget": records[x].spent(rate) <= records[x].budget_usd * (1 + b["tolerance"])}
                          for x in arms}
    return {"currency": b.get("currency", "USD"), "primary_rate": b["human_review_rate"], "by_rate": out}


def endpoint_table(p: Mapping[str, Any], values: Mapping[str, Mapping[str, Mapping[str, Sequence[float | None]]]],
                   slice_ids: Sequence[str] | None = None) -> dict:
    """DESCRIPTIVE endpoints: per arm, the mean over tasks and its bootstrap interval, and the mean paired
    difference against F. No verdicts. Every DESCRIPTIVE endpoint must be reported (none silently dropped)."""
    ids = list(slice_ids or REQUIRED_SLICES)
    tasks = [t for s in p["slices"] if s["id"] in ids for t in s["tasks"]]
    a = p["analysis"]
    arms = [a["candidate"], *a["comparisons"]]
    want = [e["id"] for e in p["endpoints"] if e["analysis"] == "DESCRIPTIVE"]
    missing = [e for e in want if e not in values]
    if missing:
        raise ValidationError(f"descriptive endpoints not reported: {missing}")
    out = {}
    for e in want:
        row = {}
        means = {x: _task_means(p, x, values[e].get(x, {}), tasks, bounded=False) for x in arms}
        for x in arms:
            vals = [means[x][t] for t in tasks]
            ci = bootstrap_mean_interval(vals)
            diff = fmean(means[x][t] - means[a["candidate"]][t] for t in tasks)
            row[x] = {"mean": fmean(vals), "ci95": [ci.low, ci.high], "paired_diff_vs_F": diff}
        out[e] = row
    return out


def pipeline_rates(p: Mapping[str, Any], slice_id: str, arm: str, rejected: Mapping[str, bool]) -> dict:
    """PIPELINE endpoints for one slice and one arm with a validation pipeline: share of seeded-defect variants
    rejected (detection) and share of correct variants rejected (false alarm), over exactly the registered
    variants."""
    if arm not in p["analysis"]["pipeline_arms"] and not arm.startswith("F-"):
        raise ValidationError(f"arm {arm} has no validation pipeline")
    s = next((s for s in p["slices"] if s["id"] == slice_id), None)
    if s is None:
        raise ValidationError(f"unknown slice {slice_id}")
    defects, controls = list(s["seeded_defects"]), list(s["false_alarm_controls"])
    if set(rejected) != set(defects) | set(controls):
        raise ValidationError(f"{slice_id}: results must cover exactly the registered variants")
    if any(not isinstance(v, bool) for v in rejected.values()):
        raise ValidationError("variant results must be booleans")
    return {"seeded_defect_detection_rate": sum(rejected[d] for d in defects) / len(defects),
            "false_alarm_rate": sum(rejected[c] for c in controls) / len(controls),
            "missed": sorted(d for d in defects if not rejected[d]),
            "false_alarms": sorted(c for c in controls if rejected[c])}
