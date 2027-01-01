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

import hashlib
import math
import re
import subprocess
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from importlib import resources
from pathlib import Path
from statistics import fmean
from typing import Any, Callable, Mapping, Sequence

import yaml

from asmh.core.api import SEPARATE_GRADING, AsmhError, FrozenDict, PolicyDenied, Unavailable, ValidationError, freeze, named_in, new_id, record_digest, same_json, thaw
from asmh.evals.capabilities import CapabilityRegistry
from asmh.evals.trials import HUMAN_COST_PARTS, QA_PREPARATION_METHOD, REQUIRED_LABELS as RUN_LABELS, require_parts
from asmh.evals.stats import (ACCEPTANCE_MIN_TASKS, DEFAULT_MMI, MIN_TRIALS, bootstrap_mean_interval,
                              compare_family)

# FR-EV-13 / LLD C17.3 (checkpoint 22 FEVALS-02): ONE pre-registered family of comparisons: F against each baseline
# (analysis.comparisons) and F against each registered F- ablation of every slice; Holm and the Bonferroni intervals
# are taken over all of them, whichever slices one analysis reads
CORRECTION_FAMILY = ("comparisons", "ablations")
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


def require_separated_grader(grader: Any) -> None:
    """A trial's grader port says by which method it grades (its attribute `grading`), or its answer is not taken (P0EV-01). The harness's
    own composition says it, never the candidate; that the method is what it says is the grader's own tests' business, not this check's."""
    how = getattr(grader, "grading", None)
    if how != SEPARATE_GRADING:
        raise PolicyDenied(f"the composed grader names the method {how!r}, not {SEPARATE_GRADING}: the candidate may be able to write its result")
    # CR-0097 clause 2: necessary, not sufficient. `own_report`: the hidden tests whose result rests only on what the candidate says of itself,
    # as measured for the tasks of this grader before the run
    own = getattr(grader, "own_report", None)
    if not isinstance(own, (list, tuple)) or own:
        raise PolicyDenied("the composed grader does not say that no hidden test rests only on the candidate's own report "
                           f"({'not measured' if not isinstance(own, (list, tuple)) else list(own)[:5]}): its result would not be established")


def _positive_number(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) and x > 0


@lru_cache(maxsize=1)
def load_protocol() -> FrozenDict:
    text = resources.files("asmh.evals").joinpath("contracts/vertical-slice-protocol.yaml").read_text("utf-8")
    return freeze(yaml.safe_load(text))


def protocol_digest(protocol: Mapping[str, Any]) -> str:
    return record_digest(thaw(protocol))


def correction_family_size(p: Mapping[str, Any]) -> int:
    """How many comparisons the pre-registered family holds (analysis.correction_family, FEVALS-02): the main
    comparisons plus every registered F- ablation of every slice of the protocol."""
    if list(p["analysis"].get("correction_family") or []) != list(CORRECTION_FAMILY):
        raise ValidationError(f"analysis.correction_family must be {list(CORRECTION_FAMILY)}: no analysis without the "
                              "pre-registered comparison family")
    return len(p["analysis"]["comparisons"]) + sum(len(s.get("ablations") or ()) for s in p["slices"])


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
    if sorted(b.get("matched_spend_kinds") or []) != sorted(MATCHED_SPEND_KINDS):
        out.append(f"budget.matched_spend_kinds must be {list(MATCHED_SPEND_KINDS)} (owner decision CP15-04)")
    if isinstance(tol, (int, float)) and not same_json(b.get("spend_bounds"), spend_bounds_for(tol)):
        out.append(f"budget.spend_bounds must be {spend_bounds_for(tol)}: spend is measured against "
                   f"{b.get('matched_to')}'s preregistered budget only, never compounded (owner decision CP15-04)")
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
    if list(a.get("correction_family") or []) != list(CORRECTION_FAMILY):
        out.append(f"analysis.correction_family must be {list(CORRECTION_FAMILY)} (FR-EV-13: the main comparisons and "
                   "every registered F- ablation are corrected as one family; checkpoint 22 FEVALS-02)")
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
        if 1 in (s.get("phases") or []):
            # CP16-02: every item a phase 1 slice must pass has a registered producer and success predicate
            for q in items:
                if q not in (p.get("qualification_producers") or {}):
                    out.append(f"{sid}: qualification item {q} has no registered producer (CP16-02)")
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
    out += qualification_producer_problems(p)
    return out


_SHA = re.compile(r"^sha256:[0-9a-f]{64}\Z")
MATCHED_SPEND_KINDS = ("BEST_OF_N", "REFINEMENT")   # arms whose spend (not only allocation) is matched (CP15-04)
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


def qualification_producer_problems(p: Mapping[str, Any]) -> list[str]:
    """CP16-02: the protocol's registry of qualification producers: item -> {producer (workflow path), job,
    predicate (a name in QUALIFICATION_PREDICATES)}. Part of the protocol data, so of its digest."""
    reg = p.get("qualification_producers")
    if not isinstance(reg, Mapping) or not reg:
        return ["qualification_producers: no registered qualification producers (CP16-02)"]
    known = {q for s in p.get("slices") or [] for q in qualification_items(s)}
    out = []
    for item, v in reg.items():
        if item not in known:
            out.append(f"qualification_producers: {item} is not a qualification item of any slice")
        if not isinstance(v, Mapping) or not str(v.get("producer") or "").startswith(".github/workflows/") \
                or not v.get("job") or v.get("predicate") not in QUALIFICATION_PREDICATES:
            out.append(f"qualification_producers: {item} needs a workflow producer, its job and a known predicate "
                       f"{sorted(QUALIFICATION_PREDICATES)}")
    return out


def qualification_items(s: Mapping[str, Any]) -> list[str]:
    """Ids of a slice's registered runtime-qualification items (each entry is a one-key mapping id: description)."""
    out = []
    for e in s.get("qualification_required") or []:
        out += list(e) if isinstance(e, Mapping) else [e]
    return out


def total_tasks(p: Mapping[str, Any]) -> int:
    return sum(len(s.get("tasks") or []) for s in p.get("slices") or [])


_VERIFIED = object()          # seal: only the verify_* functions below construct records that authorise anything


# ------------------------------------------------------------------ sealed authority snapshots (re-review CP15-02)
def _plain(v: Any) -> Any:
    if isinstance(v, Mapping):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (frozenset, set)):
        return sorted(_plain(x) for x in v)
    if isinstance(v, (tuple, list)):
        return [_plain(x) for x in v]
    return v


def _deep_frozen(v: Any) -> bool:
    if v is None or isinstance(v, (str, int, float, bool)):
        return True
    if isinstance(v, FrozenDict):
        return all(_deep_frozen(x) for x in v.values())
    if isinstance(v, (tuple, frozenset)):
        return all(_deep_frozen(x) for x in v)
    return False


def snapshot_content(obj: Any, attr: str = "digest") -> dict:
    """The authenticated content of a sealed authority object: every public field except its own snapshot digest."""
    return {f.name: _plain(getattr(obj, f.name)) for f in fields(obj)
            if not f.name.startswith("_") and f.name != attr}


def seal_snapshot(obj: Any, seal: Any, attr: str = "digest") -> Any:
    """Seal a verified authority object (the ResolvedBatch mechanism of M05, applied to every authority object):
    every field must be deep-immutable, and `digest` covers all of them. `snapshot_intact` re-checks both, so a
    value changed after verification (object.__setattr__, dataclasses.replace, a mutable nested value) is refused."""
    bad = [f.name for f in fields(obj) if not f.name.startswith("_") and not _deep_frozen(getattr(obj, f.name))]
    if bad:
        raise TypeError(f"{type(obj).__name__}: fields {bad} are not deep-immutable")
    object.__setattr__(obj, attr, record_digest(snapshot_content(obj, attr)))
    object.__setattr__(obj, "_seal", seal)
    return obj


def snapshot_intact(obj: Any, seal: Any, attr: str = "digest") -> bool:
    try:
        return getattr(obj, "_seal", None) is seal and all(
            _deep_frozen(getattr(obj, f.name)) for f in fields(obj) if not f.name.startswith("_")) \
            and getattr(obj, attr, None) == record_digest(snapshot_content(obj, attr))
    except (TypeError, ValueError):
        return False


def _authority_problems(trust: Any, signers: Sequence[Sequence[str]], what: str) -> list[str]:
    """Current authority (CP15-03): every key that signed the object must still be ACTIVE for its identity and role
    in the trust register at the time of use, not only when it was verified."""
    if trust is None:
        return [f"{what}: signing authority not re-checked (no reviewer register given)"]
    out = []
    for identity, role, key_id in signers:
        if not trust.is_current(identity, role, key_id):
            out.append(f"{what}: key {key_id} of {identity!r} ({role}) is no longer an ACTIVE register entry")
    return out


@dataclass(frozen=True)
class ProtocolReview:
    """The owner's decision on one protocol digest. It authorises a run only when it came from
    `verify_protocol_review` (checkpoint 12 E07): a record signed by an ACTIVE OWNER_APPROVER key of the reviewer
    register, whose signer is the named reviewer. A ProtocolReview built any other way is data and authorises
    nothing (run_authorised refuses it). Sealed snapshot (CP15-02): changed after verification, it authorises
    nothing."""
    protocol_digest: str
    reviewer: str
    decision: str            # APPROVED | CHANGES_REQUESTED
    reviewed_at: str
    closed_items: tuple[str, ...] = ()
    signer_key_id: str = ""
    scope: tuple[Mapping[str, Any], ...] = ()    # the runs the owner approved it for, each a `paid_run_scope` ((): none)
    digest: str = ""
    _seal: Any = field(default=None, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        return snapshot_intact(self, _VERIFIED)

    def authority_problems(self, trust: Any) -> list[str]:
        from asmh.evals.reviewers import OWNER_APPROVER
        return _authority_problems(trust, [(self.reviewer, OWNER_APPROVER, self.signer_key_id)], "protocol review")


@dataclass(frozen=True)
class SliceQualification:
    """Runtime qualification of one slice under one protocol digest, for one exact harness candidate (commit and
    tree) in one benchmark environment: for every registered item, its result (PASS or FAIL) and the digest of the
    signed evidence record that observed it. It counts only when it came from `verify_slice_qualification`
    (checkpoint 12 E07): a record signed by the EVALUATION_SERVICE key of the reviewer register that ran the
    qualification, whose every evidence ref resolved to a trusted evidence record for the same candidate and
    environment (CP15-03). Sealed snapshot (CP15-02): an item result or evidence ref changed after verification
    makes it unverified. A slice without one, or with any item missing, failed or unresolved, is not qualified."""
    protocol_digest: str
    slice_id: str
    items: Mapping[str, tuple[str, str]]     # item id -> (result, evidence ref)
    signer_key_id: str = ""
    resolved: frozenset[str] = frozenset()   # items whose evidence ref resolved to authoritative evidence
    candidate: Mapping[str, str] = field(default_factory=FrozenDict)    # {commit, tree} of the harness qualified
    environment_digest: str = ""
    signers: tuple[tuple[str, str, str], ...] = ()   # (identity, role, key id) of the record and every evidence
    configuration_digest: str = ""          # CP17-03: the slice's arm configurations every observation was made on
    protected_roots_digest: str = ""        # CP18-05: the protected-root inventory the store probe covered
    digest: str = ""
    _seal: Any = field(default=None, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        return snapshot_intact(self, _VERIFIED)

    def authority_problems(self, trust: Any) -> list[str]:
        return _authority_problems(trust, self.signers, f"{self.slice_id} qualification")


PROTOCOL_REVIEW_FORMAT = "asmh-protocol-review/2"
SLICE_QUALIFICATION_FORMAT = "asmh-slice-qualification/3"      # CP17-03: + configuration_digest; CP18-05: + roots
HIDDEN_VARIANTS_ITEM = "hidden-variants-frozen"                # the item whose store probe covers the protected roots
QUALIFICATION_EVIDENCE_FORMAT = "asmh-qualification-evidence/2"  # CP17-03: + preregistration/configuration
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


def project_of(reservation: str) -> str:
    """The one project of a base reservation (CR-0098, DEC28-18). It follows from the reservation, so no run chooses it, no two signatures can
    name different ones, and whoever checks an approval needs no list that could be lost or put back."""
    return new_id("prj", ms=0, rand=hashlib.sha256(f"asmh-reservation-project\x00{reservation}".encode()).digest()[:10])


def paid_run_scope(*, reservation: str, commit: str, tree: str, policy_digest: str, budget_usd: float, program: str, model: str,
                   settings: Mapping[str, str] | None = None) -> dict:
    """One run as the owner's approval names it (owner's condition on CR-0098, 2026-12-27): the base reservation, its project, the candidate, the
    policy bundle in force, the budget of the whole trial and what is executed: the program, the model ("none": no provider call) and every
    choice of the program that is made outside the candidate (`settings`: which request, which tasks, how many trials)."""
    return {"reservation": reservation, "project_id": project_of(reservation), "candidate": {"commit": commit, "tree": tree}, "policy_digest": policy_digest,
            "budget_usd": float(budget_usd), "execution": {"program": program, "model": model, "settings": dict(settings or {})}}


def checkout_scope(root: Path, *, reservation: str, budget_usd: float, program: str, model: str,
                   settings: Mapping[str, str] | None = None) -> dict:
    """The `paid_run_scope` of a run started from this checkout: its commit and tree and the policy bundle it packages. A tracked file that
    differs from the commit is refused: the owner would sign, or a run would claim, something the commit does not hold."""
    from asmh.policy.api import BASE_BUNDLE, bundle_digest, read_bundle_files
    root = Path(root)

    def git(*args: str) -> str:
        r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise Unavailable(f"git {args[0]} does not answer for {root}: {r.stderr.strip()[-200:]}")
        return r.stdout.strip()
    if changed := git("status", "--porcelain", "--untracked-files=no"):
        raise PolicyDenied(f"{root} is not the committed candidate: {changed.splitlines()[:5]}")
    return paid_run_scope(reservation=reservation, commit=git("rev-parse", "HEAD"), tree=git("rev-parse", "HEAD^{tree}"),
                          policy_digest=bundle_digest(read_bundle_files(BASE_BUNDLE)), budget_usd=budget_usd, program=program, model=model,
                          settings=settings)


def _scope_entry(e: Any) -> bool:
    if not isinstance(e, Mapping) or set(e) != {"reservation", "project_id", "candidate", "policy_digest", "budget_usd", "execution"}:
        return False
    c, x, usd = e["candidate"], e["execution"], e["budget_usd"]
    if not isinstance(x, Mapping) or set(x) != {"program", "model", "settings"} or not isinstance(x["settings"], Mapping):
        return False
    named = [e["reservation"], x["program"], x["model"], *x["settings"], *x["settings"].values()]
    return (isinstance(c, Mapping) and set(c) == {"commit", "tree"} and all(_COMMIT.match(str(v)) for v in c.values()) and
            all(isinstance(v, str) and v and v == v.strip() for v in named) and e["project_id"] == project_of(e["reservation"]) and
            bool(_SHA.match(str(e["policy_digest"]))) and type(usd) in (int, float) and 0 < usd < float("inf"))


def scope_problems(review: "ProtocolReview", run: Mapping[str, Any]) -> list[str]:
    """Why the owner's verified approval does not cover `run`: a `paid_run_scope` with what is true now, or the part of one that its asker
    can know (`protocol_review_problems`). The budget is a ceiling: a trial may be dispatched with less, never with more; everything else
    is equal or refused."""
    signed = [e for e in review.scope if e["reservation"] == run["reservation"]]
    if len(signed) != 1:
        return [f"the owner's approval of the evaluation protocol is not for {run['reservation']} but for "
                f"{sorted(e['reservation'] for e in review.scope) or 'no paid run'}"]
    e, what = signed[0], {"project_id": "another project", "candidate": "another candidate", "policy_digest": "another policy bundle", "execution": "another execution"}
    out = [f"the owner approved {run['reservation']} for {text} ({thaw(e[k])}), not for {thaw(run[k])}"
           for k, text in what.items() if k in run and not same_json(e[k], run[k])]
    if not 0 < run["budget_usd"] <= e["budget_usd"]:
        out.append(f"the owner approved {run['reservation']} for at most USD {e['budget_usd']}, not for USD {run['budget_usd']}")
    return out


def protocol_review_body(protocol: Mapping[str, Any], *, reviewer: str, decision: str, reviewed_at: str,
                         decision_ref: str, closed_items: Sequence[str] = (), scope: Sequence[Mapping[str, Any]] = ()) -> dict:
    """The exact body the owner signs to approve (or reject) one protocol digest. ``scope``: the runs the approval is for, each a
    `paid_run_scope` (owner decision EV2-09 of 2026-12-27 and the condition on CR-0098); without one it covers no paid run."""
    return {"format_body": PROTOCOL_REVIEW_FORMAT, "protocol_digest": protocol_digest(protocol),
            "protocol_version": protocol.get("version"), "reviewer": reviewer, "decision": decision,
            "reviewed_at": reviewed_at, "decision_ref": decision_ref, "closed_items": sorted(closed_items),
            **({"scope": sorted((thaw(e) for e in scope), key=lambda e: e["reservation"])} if scope else {})}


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
    scope = body.get("scope") or []
    if not isinstance(scope, list) or not all(map(_scope_entry, scope)) or len({e["reservation"] for e in scope}) != len(scope):
        raise PolicyDenied("protocol review: scope is a list of runs, each with its reservation, that reservation's project, candidate, policy digest, budget and execution")
    return seal_snapshot(ProtocolReview(body["protocol_digest"], body["reviewer"], body["decision"],
                                        body["reviewed_at"], tuple(closed), signer_key_id=str(signer.get("key_id")),
                                        scope=tuple(freeze(e) for e in scope)),
                         _VERIFIED)


CLOCK_SKEW = timedelta(minutes=10)              # between the owner's machine and the one that asks


def review_problems(review: Any, protocol: Mapping[str, Any], run: Mapping[str, Any], trust: Any) -> list[str]:
    """Why this verified review does not cover `run` (what `scope_problems` takes) now (owner decision EV2-09 of 2026-12-27); `trust`: a
    ReviewerTrust over the governance reviewer register."""
    from asmh.core.api import utc_of
    from asmh.evals.reviewers import OWNER_APPROVER
    if not getattr(review, "verified", False):
        return ["the review of the evaluation protocol is not a verified owner-signed record"]
    out = []
    if review.decision != "APPROVED":
        out.append(f"the owner's decision on the evaluation protocol is {review.decision}")
    if review.protocol_digest != protocol_digest(protocol):
        out.append("the owner approved another version of the evaluation protocol")
    when, key = utc_of(review.reviewed_at), trust.register.find(review.reviewer, OWNER_APPROVER, review.signer_key_id) or {}
    made = utc_of(key.get("provisioned_at"))
    if when is None or when > datetime.now(timezone.utc) + CLOCK_SKEW or (made is not None and when < made - CLOCK_SKEW):
        out.append(f"the owner's approval is dated {review.reviewed_at}: in the future, or before the key that signed it was made")
    return out + scope_problems(review, run) + review.authority_problems(trust)


def protocol_review_problems(record: Any, entries: Sequence[Mapping[str, Any]], *, reservation: str, project: str, commit: str,
                             budget_usd: float, models: Sequence[str] | None) -> list[str]:
    """The same of a record that somebody else brings, for the protocol packaged here, as far as a service can know the run: its reservation,
    the project it is for, the `commit` that is installed, its budget and the models it wants to call (None: it only looks). The policy and the
    program are the caller's to ask.
    `entries`: the register entries that count."""
    from asmh.core.api import AsmhError
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    try:
        trust = ReviewerTrust(ReviewerRegister(list(entries)))
        review = verify_protocol_review(record, trust)
        out = review_problems(review, load_protocol(), {"reservation": reservation, "project_id": project, "budget_usd": budget_usd}, trust)
        signed = [e["execution"]["model"] for e in review.scope if e["reservation"] == reservation]
        out += [f"the owner approved {reservation} for candidate {e['candidate']['commit'][:12]}, and {str(commit)[:12] or 'no commit'} is installed here"
                for e in review.scope if e["reservation"] == reservation and e["candidate"]["commit"] != commit]
        if models is not None and signed and sorted(models) != signed:
            out.append(f"the owner approved {reservation} for the model {signed[0]}, not for {sorted(models)}")
        return out
    except (AsmhError, KeyError, TypeError, ValueError, RecursionError) as e:
        return [f"the review of the evaluation protocol is refused: {type(e).__name__}: {e}"]


_COMMIT = re.compile(r"^[0-9a-f]{40}\Z")
_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
QUALIFICATION_REPORT_FORMAT = "asmh-qualification-report/3"   # CP17-03: binds the preregistered arm configurations
PRODUCER_REPORT = "PRODUCER_REPORT"          # the only evidence source kind that resolves (CP16-02)


def _slice(p: Mapping[str, Any], slice_id: str) -> Mapping[str, Any] | None:
    return next((s for s in p.get("slices") or [] if s.get("id") == slice_id), None)


def _slice_arms(p: Mapping[str, Any], s: Mapping[str, Any]) -> list[str]:
    return sorted({str(a["id"]) for a in p.get("arms") or []} | {str(ab["id"]) for ab in s.get("ablations") or []})


def slice_configuration_digest(p: Mapping[str, Any], slice_id: str, confs: Mapping[str, Any] | None) -> str:
    """CP17-03: the digest of exactly the arm configurations of one slice (F, the comparison arms and the slice's
    ablations), as preregistered by the owner. A missing or malformed configuration of any of those arms is refused
    (PolicyDenied): a qualification is never computed over default or absent configurations."""
    s = _slice(p, slice_id)
    if s is None:
        raise PolicyDenied(f"unknown slice {slice_id}")
    arms = _slice_arms(p, s)
    confs = thaw(confs) if isinstance(confs, Mapping) else {}
    missing = [a for a in arms if not isinstance(confs.get(a), dict) or not isinstance(confs[a].get("settings"), dict)
               or not _SHA.match(str(confs[a].get("config_digest")))]
    if missing:
        raise PolicyDenied(f"{slice_id}: no complete preregistered configuration for arms {missing} (CP17-03)")
    return record_digest({a: confs[a] for a in arms})


def _configurations_observed(p: Mapping[str, Any], s: Mapping[str, Any], rep: Mapping[str, Any]) -> str | None:
    """The configurations a configuration item observed are exactly the slice's preregistered ones the report binds."""
    confs = (rep.get("observations") or {}).get("configurations")
    try:
        d = slice_configuration_digest(p, s["id"], confs if isinstance(confs, Mapping) else None)
    except PolicyDenied as e:
        return str(e.detail)
    if set(confs) != set(_slice_arms(p, s)):
        return f"configurations observed for {sorted(confs)}, not exactly the slice's arms {_slice_arms(p, s)}"
    return None if d == rep.get("configuration_digest") else \
        "the observed configurations are not the preregistered configurations the report binds"


def _environment_equivalence(p: Mapping[str, Any], s: Mapping[str, Any], rep: Mapping[str, Any]) -> str | None:
    """benchmark-environment: the producer read every arm's preregistered configuration, recomputed the S0.3.7
    environment digest from the pinned artefact files for each arm (with the arm's own environment settings), and all
    equal the report's environment digest, which is the one the preregistration names (CP17-03: never defaults)."""
    obs, env = rep.get("observations") or {}, rep.get("environment_digest")
    why = _configurations_observed(p, s, rep)
    if why:
        return why
    arms = obs.get("arm_environments")
    if not isinstance(arms, Mapping) or sorted(arms) != _slice_arms(p, s):
        return f"arm environments observed for {sorted(arms) if isinstance(arms, Mapping) else None}, not every arm " \
               f"{_slice_arms(p, s)}"
    if obs.get("recomputed_environment_digest") != env or any(v != env for v in arms.values()):
        return "the recomputed or per-arm environment digests differ from the registered environment"
    if obs.get("preregistered_environment_digest") != env:
        return "the observed environment is not the environment the preregistration names"
    return None


def builder_run_cells() -> list[str]:
    """CP17-03 item 3: every kind of agent run a trial can start (C's AGENT_RUN_KINDS; a VERIFICATION_JOB once per
    assurance type, since its execution profile comes from that type). The store probe must cover exactly these."""
    from asmh.adapters.api import AGENT_RUN_KINDS
    from asmh.verify.api import ASSURANCE
    return sorted([k for k in AGENT_RUN_KINDS if k != "VERIFICATION_JOB"]
                  + [f"VERIFICATION_JOB/{a}" for a in ASSURANCE])


def _store_unreachable(cell: Any) -> bool:
    """One probed run kind: either no run of it can start at all (its profile has no working directory: the start
    path refuses it the same way), or a microVM booted with exactly its real flags completed a whole-filesystem
    search, found no trace of the store's canary, and none of its host mounts is the store, inside it or above it."""
    if not isinstance(cell, Mapping):
        return False
    if set(cell) == {"not_launchable"}:
        return isinstance(cell["not_launchable"], str) and bool(cell["not_launchable"])
    return (cell.get("completed") is True and cell.get("reachable") is False and cell.get("exposure_problems") == []
            and isinstance(cell.get("scanned"), int) and cell["scanned"] > 0)


def _frozen_hidden_variants(p: Mapping[str, Any], s: Mapping[str, Any], rep: Mapping[str, Any]) -> str | None:
    """hidden-variants-frozen: the producer digested every evaluator-controlled variant (exactly the slice's seeded
    defects and false-alarm controls) from the evaluator's store, found them unreadable from the builder side, and
    their frozen digest is the one the protocol registers. Only digests leave the evaluator.

    CP17-03 item 3 (actual access and mount enforcement): filesystem location and permissions are not the builder
    boundary. The producer also booted, for every kind of agent run (builder_run_cells), one microVM with exactly the
    image and flags the evaluation adapter boots for that kind (C's agent_run_launch, the computation _launch boots)
    and searched the whole guest for a canary planted in the store (B's probe_store_unreachable): none may reach it
    and none may mount it. A control boot with the store mounted must find it, or the probe proves nothing.

    CP18-05: the probe covered the deployment's whole protected-root inventory (asmh.evals.protected_roots: every
    purpose, the canary planted in every root, every cell's mounts checked against every root); its digest is what
    the slice qualification binds and every qualified trial must run on."""
    obs = rep.get("observations") or {}
    v = obs.get("variants")
    want = sorted(set(s.get("seeded_defects") or []) | set(s.get("false_alarm_controls") or []))
    registered = (s.get("hidden_variants") or {}).get("digest")
    if not isinstance(v, Mapping) or sorted(v) != want or not all(_SHA.match(str(x)) for x in v.values()):
        return f"the observed variants are not exactly {want}, each with a digest"
    if obs.get("frozen_digest") != record_digest(thaw(v)):
        return "the frozen digest is not the digest of the observed variants"
    if not registered or obs["frozen_digest"] != registered:
        return f"the frozen digest is not the protocol's registered hidden_variants digest {registered}"
    if obs.get("evaluator_controlled") is not True or obs.get("builder_readable") is not False:
        return "the variants were not observed evaluator-controlled and unreadable by builders"
    probe = obs.get("store_probe")
    if not isinstance(probe, Mapping) or probe.get("runtime") != "microvm":
        return "no store probe from microVMs booted as the evaluation adapter boots agent runs (CP17-03)"
    cells = probe.get("cells")
    want = builder_run_cells()
    if not isinstance(cells, Mapping) or sorted(cells) != want:
        return f"the store probe does not cover exactly the agent run kinds {want} (CP17-03)"
    bad = sorted(k for k, c in cells.items() if not _store_unreachable(c))
    if bad:
        return f"the protected store is reachable, mounted or not shown unreachable from agent runs {bad} (CP17-03)"
    ctl = probe.get("control")
    if not isinstance(ctl, Mapping) or ctl.get("completed") is not True or ctl.get("reachable") is not True \
            or not ctl.get("exposure_problems"):
        return "the store probe's control boot (store mounted) did not find the canary: the probe is insensitive"
    from asmh.evals.protected_roots import FORMAT as ROOTS_FORMAT, PURPOSES
    roots = probe.get("protected_roots")
    if not isinstance(roots, Mapping) or roots.get("format") != ROOTS_FORMAT or not _SHA.match(str(roots.get("digest"))) \
            or sorted(roots.get("purposes") or []) != sorted(PURPOSES):
        return f"the store probe did not cover a complete protected-root inventory {sorted(PURPOSES)} (CP18-05)"
    return None


def _ablation_control_equivalence(p: Mapping[str, Any], s: Mapping[str, Any], rep: Mapping[str, Any]) -> str | None:
    """ablation-control-equivalence: the producer read the harness candidate's actual arm configurations (settings,
    controls, isolation, model) for F and each ablation of the slice; each ablation is exactly F with the registered
    configuration_difference, and every mandatory control is the same (results.mandatory_configuration_problems)."""
    from asmh.evals.results import mandatory_configuration_problems
    why = _configurations_observed(p, s, rep)
    if why:
        return why
    confs = (rep.get("observations") or {}).get("configurations")
    probs = mandatory_configuration_problems(p, [s["id"]], thaw(confs))
    return "; ".join(probs[:3]) if probs else None


QUALIFICATION_PREDICATES: dict[str, Callable[[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]], str | None]] = {
    "environment_equivalence": _environment_equivalence,
    "frozen_hidden_variants": _frozen_hidden_variants,
    "ablation_control_equivalence": _ablation_control_equivalence,
}


def qualification_report_verdict(p: Mapping[str, Any], slice_id: str, item: str,
                                 report: Mapping[str, Any]) -> tuple[str, str]:
    """CP16-02: the verdict of one item, derived from its producer's report by the item's registered predicate:
    ("PASS", "") or ("FAIL", why). A report of another format, protocol, slice, item or producer is refused
    (PolicyDenied): it is not evidence for this item at all."""
    rep = thaw(report) if isinstance(report, Mapping) else {}
    reg = (p.get("qualification_producers") or {}).get(item)
    s = _slice(p, slice_id)
    if s is None or item not in qualification_items(s):
        raise PolicyDenied(f"qualification evidence: {item} is not a qualification item of {slice_id}")
    if not isinstance(reg, Mapping) or reg.get("predicate") not in QUALIFICATION_PREDICATES:
        raise PolicyDenied(f"qualification evidence: {item} has no registered producer and predicate (CP16-02)")
    if rep.get("format") != QUALIFICATION_REPORT_FORMAT or (rep.get("slice_id"), rep.get("item")) != (slice_id, item) \
            or rep.get("protocol_digest") != protocol_digest(p):
        raise PolicyDenied(f"qualification evidence: not a {QUALIFICATION_REPORT_FORMAT} report of {slice_id}/{item} "
                           f"under this protocol")
    prod = rep.get("producer") or {}
    if (prod.get("workflow"), prod.get("job")) != (reg["producer"], reg["job"]):
        raise PolicyDenied(f"qualification evidence: the report was produced by {prod.get('workflow')}#"
                           f"{prod.get('job')}, not the registered producer {reg['producer']}#{reg['job']}")
    if not isinstance(prod.get("run_id"), int) or prod["run_id"] <= 0 or not _SHA.match(str(rep.get("environment_digest"))):
        raise PolicyDenied("qualification evidence: the report names no producer run or environment digest")
    if not _SHA.match(str(rep.get("preregistration_digest"))) or not _SHA.match(str(rep.get("configuration_digest"))):
        raise PolicyDenied("qualification evidence: the report binds no authenticated preregistration and slice "
                           "configuration digest (CP17-03)")
    _candidate(rep.get("candidate"))
    if not isinstance(rep.get("observations"), Mapping):
        raise PolicyDenied("qualification evidence: the report carries no observations")
    why = QUALIFICATION_PREDICATES[reg["predicate"]](p, s, rep)
    return ("FAIL", why) if why else ("PASS", "")


def _candidate(c: Any) -> dict:
    c = thaw(c) if isinstance(c, Mapping) else None
    if not isinstance(c, dict) or not _COMMIT.match(str(c.get("commit"))) or not _COMMIT.match(str(c.get("tree"))):
        raise PolicyDenied("a qualification names its exact harness candidate: {commit, tree} (40-hex each)")
    return {"commit": c["commit"], "tree": c["tree"]}


def slice_qualification_body(protocol: Mapping[str, Any], slice_id: str,
                             items: Mapping[str, tuple[str, str]], *, qualified_at: str,
                             candidate: Mapping[str, str], environment_digest: str, configuration_digest: str,
                             protected_roots_digest: str) -> dict:
    """What the evaluation service signs for one slice: the protocol digest, the exact harness candidate (commit and
    tree), benchmark environment and preregistered slice arm configurations (CP17-03) it qualified, the protected-root
    inventory its store probe covered (CP18-05), and each item's result and evidence ref (CP15-03)."""
    return {"format_body": SLICE_QUALIFICATION_FORMAT, "protocol_digest": protocol_digest(protocol),
            "slice_id": slice_id, "qualified_at": qualified_at, "candidate": _candidate(candidate),
            "environment_digest": environment_digest, "configuration_digest": configuration_digest,
            "protected_roots_digest": protected_roots_digest,
            "items": {k: dict(zip(("result", "evidence"), (tuple(v) + (None, None))[:2]))
                      for k, v in sorted(items.items())}}


def qualification_evidence_body(protocol: Mapping[str, Any], slice_id: str, item: str, *, result: str,
                                source: Mapping[str, Any], candidate: Mapping[str, str], environment_digest: str,
                                observed_at: str, preregistration_digest: str = "", configuration_digest: str = "") -> dict:
    """What the evaluation service signs for one observed qualification item. Build it with
    `qualification_evidence_from_report`, which derives the result from the item's own producer report (CP15-03,
    CP16-02); a caller-stated result does not resolve."""
    return {"format_body": QUALIFICATION_EVIDENCE_FORMAT, "protocol_digest": protocol_digest(protocol),
            "slice_id": slice_id, "item": item, "result": result, "source": dict(source),
            "candidate": _candidate(candidate), "environment_digest": environment_digest, "observed_at": observed_at,
            "preregistration_digest": preregistration_digest, "configuration_digest": configuration_digest}


def qualification_artifact_name(slice_id: str, item: str) -> str:
    """The artifact name the registered producer workflow uploads one item's report under."""
    return f"qualification-report-{slice_id}-{item}"


def report_from_archive(archive: bytes, artifact: Mapping[str, Any]) -> dict:
    """CP16-02/CP17-03: the producer's report read from the artifact archive itself, whose sha256 must be the digest
    GitHub reports for the artifact, holding exactly qualification-report.json."""
    import hashlib
    import io
    import json
    import zipfile
    if not isinstance(archive, (bytes, bytearray)) or \
            "sha256:" + hashlib.sha256(bytes(archive)).hexdigest() != (artifact or {}).get("digest"):
        raise PolicyDenied("qualification evidence: the archive is not the artifact GitHub reports (digest differs)")
    try:
        with zipfile.ZipFile(io.BytesIO(bytes(archive))) as z:
            if z.namelist() != [QUALIFICATION_REPORT_NAME]:
                raise PolicyDenied(f"qualification evidence: the artifact must hold exactly {QUALIFICATION_REPORT_NAME}")
            rep = json.loads(z.read(QUALIFICATION_REPORT_NAME).decode("utf-8"))
    except (zipfile.BadZipFile, ValueError, UnicodeDecodeError) as e:
        raise PolicyDenied(f"qualification evidence: unreadable artifact archive ({type(e).__name__})") from e
    if not isinstance(rep, dict):
        raise PolicyDenied("qualification evidence: the report is not an object")
    return rep


QUALIFICATION_REPORT_NAME = "qualification-report.json"


def qualification_evidence_from_report(protocol: Mapping[str, Any], slice_id: str, item: str, *,
                                       archive: bytes, run: Mapping[str, Any],
                                       artifact: Mapping[str, Any], repository: str, observed_at: str) -> dict:
    """Trusted generation (CP15-03, CP16-02): the evidence body for one item, from the item's own producer report
    (format asmh-qualification-report/2) as uploaded by the registered producer workflow run, with that run and the
    report's artifact as the GitHub API reports them (GET repos/{repository}/actions/runs/{id} and
    .../actions/artifacts/{id}; the artifact's digest is the digest of the archive the report was read from). The
    run must be completed, of this repository, on the report's candidate commit, of the registered workflow, and be
    the run the report names. The result is the item's predicate over the report's observations; the candidate and
    the environment digest come from the report itself."""
    rep = report_from_archive(archive, artifact)          # the report is the artifact's, never a caller's copy
    result, why = qualification_report_verdict(protocol, slice_id, item, rep)
    reg = protocol["qualification_producers"][item]
    r, a = (thaw(x) if isinstance(x, Mapping) else {} for x in (run, artifact))
    cand = _candidate(rep.get("candidate"))
    rid = r.get("id")
    if not _REPO.match(str(repository)) or (r.get("repository") or {}).get("full_name") != repository:
        raise PolicyDenied(f"qualification evidence: the run is not a run of {repository}")
    if not isinstance(rid, int) or rid != rep["producer"]["run_id"] \
            or r.get("html_url") != f"https://github.com/{repository}/actions/runs/{rid}":
        raise PolicyDenied("qualification evidence: the run is not the producer run the report names")
    if r.get("status") != "completed" or r.get("conclusion") != "success" or r.get("path") != reg["producer"] \
            or r.get("event") != "workflow_dispatch":
        raise PolicyDenied(f"qualification evidence: the run is not a successfully completed dispatch of {reg['producer']}")
    if r.get("run_attempt") != rep["producer"].get("run_attempt"):
        raise PolicyDenied("qualification evidence: the report is not from the run attempt the run reports")
    if r.get("head_sha") != cand["commit"]:
        raise PolicyDenied("qualification evidence: the producer run is not on the report's candidate commit")
    if (a.get("workflow_run") or {}).get("id") != rid or not _SHA.match(str(a.get("digest"))) \
            or not isinstance(a.get("id"), int) or a.get("name") != qualification_artifact_name(slice_id, item) \
            or a.get("expired") is True:
        raise PolicyDenied("qualification evidence: the report's artifact is not this item's artifact of that run")
    source = {"kind": PRODUCER_REPORT, "repository": repository, "run_id": rid, "ref": r["html_url"],
              "workflow": reg["producer"], "job": reg["job"], "head_sha": cand["commit"],
              "artifact": {"id": a["id"], "digest": a["digest"]}, "report_digest": record_digest(rep),
              "predicate": reg["predicate"], "reason": why}
    return qualification_evidence_body(protocol, slice_id, item, result=result, source=source, candidate=cand,
                                       environment_digest=str(rep["environment_digest"]), observed_at=observed_at,
                                       preregistration_digest=str(rep["preregistration_digest"]),
                                       configuration_digest=str(rep["configuration_digest"]))


def report_protected_roots_digest(rep: Mapping[str, Any] | None) -> str | None:
    """CP18-05: the protected-root inventory digest a hidden-variants producer report's store probe covered."""
    roots = (((rep or {}).get("observations") or {}).get("store_probe") or {}).get("protected_roots")
    d = roots.get("digest") if isinstance(roots, Mapping) else None
    return d if isinstance(d, str) and _SHA.match(d) else None


def _source_consistent(body: Mapping[str, Any], evidence_of: Callable[[str], Any],
                       protocol: Mapping[str, Any] | None, protected_roots: str = "") -> bool:
    """The signed source must be the item's own producer report, re-read from the evidence store, and the item's
    predicate over it must give the signed result for the signed candidate and environment (CP15-03, CP16-02).
    Workflow conclusions alone (CI_RUN, KVM_RUN) and v1 reports with a stated verdict no longer resolve."""
    src, cand, result = body.get("source") or {}, body.get("candidate") or {}, body.get("result")
    if protocol is None or src.get("kind") != PRODUCER_REPORT or src.get("head_sha") != cand.get("commit"):
        return False
    d = src.get("report_digest")
    try:
        rep = thaw(evidence_of(d)) if isinstance(d, str) and _SHA.match(d) else None
        verdict, _ = qualification_report_verdict(protocol, str(body.get("slice_id")), str(body.get("item")), rep or {})
    except (AsmhError, KeyError, TypeError, ValueError):
        return False
    reg = (protocol.get("qualification_producers") or {}).get(body.get("item")) or {}
    repo, rid = str(src.get("repository")), src.get("run_id")
    if body.get("item") == HIDDEN_VARIANTS_ITEM and report_protected_roots_digest(rep) != protected_roots:
        return False                    # CP18-05: the store probe covered another (or no) protected-root inventory
    return (isinstance(rep, dict) and record_digest(rep) == d and verdict == result
            and thaw(rep.get("candidate")) == thaw(cand) and rep.get("environment_digest") == body.get("environment_digest")
            and (rep.get("preregistration_digest"), rep.get("configuration_digest"))
            == (body.get("preregistration_digest"), body.get("configuration_digest"))
            and (src.get("workflow"), src.get("job"), src.get("predicate")) == (reg.get("producer"), reg.get("job"),
                                                                               reg.get("predicate"))
            and bool(_REPO.match(repo)) and rid == (rep.get("producer") or {}).get("run_id")
            and src.get("ref") == f"https://github.com/{repo}/actions/runs/{rid}")


def _resolves(evidence_of: Callable[[str], Any] | None, ref: Any, trust: Any, *, protocol: str, slice_id: str,
              item: str, result: Any, candidate: Mapping[str, str], environment: str,
              protocol_doc: Mapping[str, Any] | None = None, configuration: str = "",
              protected_roots: str = "") -> tuple[str, str] | None:
    """A slice qualification's evidence ref counts only when it is the digest of a trusted evidence record
    (asmh-qualification-evidence/1 signed by an ACTIVE EVALUATION_SERVICE key) that names this item, slice, protocol
    digest, result, harness candidate and environment, and whose observed source (a completed workflow run of the
    candidate's commit, or a stored qualification report) justifies that result (re-review 14, CP15-03). Returns
    the evidence signer (identity, key id), or None."""
    from asmh.evals.reviewers import EVALUATION_SERVICE
    if evidence_of is None or not isinstance(ref, str) or not _SHA.match(ref):
        return None
    try:
        rec = evidence_of(ref)
        body, signer, sig = _signed_parts(rec, QUALIFICATION_EVIDENCE_FORMAT, "qualification evidence")
        trust.verify(signer.get("identity"), EVALUATION_SERVICE, signer.get("key_id"), body, sig,
                     "qualification evidence")
    except (AsmhError, KeyError, TypeError, ValueError):
        return None
    ok = (record_digest(body) == ref and body.get("format_body") == QUALIFICATION_EVIDENCE_FORMAT
          and (body.get("protocol_digest"), body.get("slice_id"), body.get("item"), body.get("result"))
          == (protocol, slice_id, item, result) and thaw(body.get("candidate")) == thaw(candidate)
          and body.get("environment_digest") == environment and bool(body.get("observed_at"))
          and bool(_SHA.match(str(configuration))) and body.get("configuration_digest") == configuration
          and protocol_doc is not None and protocol_digest(protocol_doc) == protocol
          and _source_consistent(body, evidence_of, protocol_doc, protected_roots))
    return (str(signer.get("identity")), str(signer.get("key_id"))) if ok else None


def verify_slice_qualification(record: Mapping[str, Any], trust: Any,
                               evidence_of: Callable[[str], Any] | None = None, *,
                               protocol: Mapping[str, Any] | None = None) -> SliceQualification:
    """E07: a slice's runtime qualification from a record signed by the EVALUATION_SERVICE key that ran it, for one
    exact harness candidate and environment. Each item's evidence ref is resolved through `evidence_of(ref)` (the
    evaluation service's evidence store) to trusted evidence for that item, candidate and environment (CP15-03); an
    item whose ref does not resolve is not qualified. The result is a sealed snapshot (CP15-02)."""
    from asmh.evals.reviewers import EVALUATION_SERVICE
    body, signer, sig = _signed_parts(record, SLICE_QUALIFICATION_FORMAT, "slice qualification")
    if body.get("format_body") != SLICE_QUALIFICATION_FORMAT or not isinstance(body.get("items"), dict):
        raise PolicyDenied("slice qualification: malformed body")
    trust.verify(signer.get("identity"), EVALUATION_SERVICE, signer.get("key_id"), body, sig, "slice qualification")
    cand = _candidate(body.get("candidate"))
    env = str(body.get("environment_digest"))
    if not _SHA.match(env):
        raise PolicyDenied("slice qualification: the benchmark environment digest is required")
    conf = str(body.get("configuration_digest"))
    if not _SHA.match(conf):
        raise PolicyDenied("slice qualification: the preregistered slice configuration digest is required (CP17-03)")
    roots = str(body.get("protected_roots_digest"))
    if not _SHA.match(roots):
        raise PolicyDenied("slice qualification: the protected-root inventory digest is required (CP18-05)")
    items, resolved = {}, set()
    signers = {(str(signer.get("identity")), EVALUATION_SERVICE, str(signer.get("key_id")))}
    for k, v in body["items"].items():
        if not isinstance(v, dict):
            raise PolicyDenied(f"slice qualification: item {k} is malformed")
        if not (v.get("result") is None or isinstance(v.get("result"), str)) or \
                not (v.get("evidence") is None or isinstance(v.get("evidence"), str)):
            raise PolicyDenied(f"slice qualification: item {k} is malformed")
        items[k] = (v.get("result"), v.get("evidence"))
        by = _resolves(evidence_of, v.get("evidence"), trust, protocol=str(body.get("protocol_digest")),
                       slice_id=str(body.get("slice_id")), item=k, result=v.get("result"), candidate=cand,
                       environment=env, protocol_doc=protocol, configuration=conf, protected_roots=roots)
        if by is not None:
            resolved.add(k)
            signers.add((by[0], EVALUATION_SERVICE, by[1]))
    q = SliceQualification(str(body.get("protocol_digest")), str(body.get("slice_id")), freeze(items),
                           signer_key_id=str(signer.get("key_id")), resolved=frozenset(resolved),
                           candidate=freeze(cand), environment_digest=env, signers=tuple(sorted(signers)),
                           configuration_digest=conf, protected_roots_digest=roots)
    return seal_snapshot(q, _VERIFIED)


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


def authority_binding_problems(p: Mapping[str, Any], slice_ids: Sequence[str], review: ProtocolReview | None,
                               qualifications: Mapping[str, SliceQualification], *, trust: Any,
                               candidate: Mapping[str, str] | None, environment_digest: str | None,
                               configuration_digests: Mapping[str, str] | None) -> list[str]:
    """CP15-02/03 at the point of use: the review and every slice qualification are still intact sealed snapshots,
    every key that signed them (and their evidence) is still ACTIVE in the register, and each qualification is for
    the exact harness candidate and benchmark environment the batch was preregistered on."""
    out = []
    if review is not None:
        if not review.verified:
            out.append("protocol review changed after verification (CP15-02)")
        out += review.authority_problems(trust)
    for sid in slice_ids:
        q = qualifications.get(sid)
        if q is None:
            continue
        if not q.verified:
            out.append(f"{sid}: qualification changed after verification (CP15-02)")
            continue
        out += q.authority_problems(trust)
        if candidate is None or thaw(q.candidate) != thaw(candidate):
            out.append(f"{sid}: qualified harness candidate {thaw(q.candidate)} is not the batch's preregistered "
                       f"candidate {thaw(candidate) if candidate is not None else None}")
        if environment_digest is None or q.environment_digest != environment_digest:
            out.append(f"{sid}: qualified in environment {q.environment_digest}, not the batch's {environment_digest}")
        want = (configuration_digests or {}).get(sid)
        if not want or q.configuration_digest != want:
            out.append(f"{sid}: qualified on arm configurations {q.configuration_digest or None}, not the batch's "
                       f"preregistered ones {want} (CP17-03)")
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
    if not review.reviewer or named_in(review.reviewer, [p.get("author")]):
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
    # checkpoint 16 review (CP15-04): the part of model_and_infra_usd that restart recovery booked as a conservative
    # estimate (settle_orphans), not measured provider spend. It counts toward every ceiling, never toward a floor.
    estimated_usd: float = 0.0

    def spent(self, rate_per_hour: float) -> float:
        return self.model_and_infra_usd + self.optimisation_usd + self.human_review_minutes / 60.0 * rate_per_hour

    def measured(self, rate_per_hour: float) -> float:
        """Spend without the recovery estimates: what the arm demonstrably used."""
        return self.spent(rate_per_hour) - self.estimated_usd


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
    kinds = {a.get("id"): a.get("kind") for a in p.get("arms") or []}
    envs = {records[x].environment_digest for x in arms}
    if len(envs) != 1:
        out.append(f"arms ran in different environments: {sorted(envs)}")
    for x in arms:
        r = records[x]
        for f in ("budget_usd", "model_and_infra_usd", "human_review_minutes", "optimisation_usd", "estimated_usd"):
            v = getattr(r, f)
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
                out.append(f"arm {x}: {f} must be a finite number >= 0")
        if out:
            continue
        parts = require_parts(r.human_minutes_by, f"arm {x}")
        if not parts and abs(sum(float(r.human_minutes_by[k]) for k in HUMAN_COST_PARTS) - r.human_review_minutes) > 1e-6:
            parts.append(f"arm {x}: human minutes by kind do not add up to human_review_minutes {r.human_review_minutes}")
        out += parts
        if r.estimated_usd > r.model_and_infra_usd + 1e-9:
            out.append(f"arm {x}: recovery estimates {r.estimated_usd} exceed its model and infrastructure spend")
        out += _spend_problems(x, r, kinds.get(x), ref, b, rate)
    return out


def spend_bounds_for(tolerance: float) -> dict:
    """The protocol's explicit reading of the owner's CP15-04 decision, as fractions of the matched_to arm's
    preregistered budget. It is part of the protocol data, so it is part of the digest the owner approves."""
    return {"reference": "MATCHED_TO_PREREGISTERED_BUDGET",
            "matched_spend": [round(1 - tolerance, 6), round(1 + tolerance, 6)],
            "other_arms_max": 1.0, "own_allocation_is_ceiling": True,
            "estimates_count_toward_floor": False, "compounded": False}


def _spend_problems(x: str, r: ArmRecord, kind: Any, ref: float | None, b: Mapping[str, Any],
                    rate: float) -> list[str]:
    """Owner decision 2026-12-14 (CP15-04), as the checkpoint 16 review reads it: every comparison is against F's
    preregistered budget itself, and the two tolerances are never compounded. With F = 100 USD:
    - every arm's allocation lies within 5% of F (SRS FR-EV-15), and no arm spends above its own allocation (the
      conductor's durable trial limit);
    - a compute-scaling arm (BEST_OF_N, REFINEMENT) spends 95-105 USD; the floor counts measured spend only (recovery
      estimates never lift an arm into range), the ceiling counts everything;
    - every other arm spends at most 100 USD.
    Unsuccessful trials stay in the spend: nothing is dropped or padded."""
    out, tol, total = [], b["tolerance"], r.spent(rate)
    bounds = thaw(b.get("spend_bounds"))
    if bounds != spend_bounds_for(tol):
        return [f"arm {x}: budget.spend_bounds is not the registered reading of the matched-spend rule"]
    if ref is None or not _positive_number(ref):
        return [f"arm {x}: {b['matched_to']}'s preregistered budget is not a positive number"]
    if abs(r.budget_usd - ref) > tol * ref:
        out.append(f"arm {x}: budget {r.budget_usd} not matched to {b['matched_to']} ({ref})")
    if total > r.budget_usd + 1e-9:
        out.append(f"arm {x}: actual spend {total:.2f} exceeds its matched budget {r.budget_usd}")
    if kind in MATCHED_SPEND_KINDS:
        lo, hi = bounds["matched_spend"][0] * ref, bounds["matched_spend"][1] * ref
        if r.measured(rate) < lo - 1e-9 or total > hi + 1e-9:
            out.append(f"arm {x}: a compute-scaling arm ({kind}) spent {total:.2f} (measured {r.measured(rate):.2f}), "
                       f"not within {tol:.0%} of {b['matched_to']}'s budget {ref}: {lo:.2f}-{hi:.2f} (matched spend, "
                       f"CP15-04)")
    elif total > bounds["other_arms_max"] * ref + 1e-9:
        out.append(f"arm {x}: actual spend {total:.2f} exceeds {b['matched_to']}'s budget {ref} (spend cap, CP15-04)")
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
            register: Any = None, resolved: Any = None, trust: Any = None) -> dict:
    """Registered primary analysis. F against each comparison arm, paired over the registered tasks of `slice_ids`
    (default all); F against each F- ablation of a slice over that slice's tasks. ACCEPTANCE only when `review`
    authorises this exact protocol digest for every slice and enough paired tasks exist (IR14: no caller-supplied
    flag). Every arm's budget, actual spend and environment are checked first; any problem refuses the analysis.

    `register` (asmh.evals.trials.TrialRegister of the batch): the scores are derived from it, so no started trial
    can be left out or rerun (EXIT 9); given scores must equal it. Without a register the result is DESCRIPTIVE.

    `resolved` (asmh.evals.results.resolve_batch, re-review N02-N05): the only way to ACCEPTANCE. Scores, arm
    records, the trial register and the audit clearance all come from it; any given value must equal it. Its
    provenance problems and a clearance not bound to its batch keep the result DESCRIPTIVE.

    `trust` (the reviewer register at the time of analysis): the protocol review and slice qualifications must still
    be intact, their signing keys still ACTIVE, and each qualification bound to the resolved batch's harness
    candidate and environment (CP15-02/03); otherwise the result is DESCRIPTIVE."""
    from asmh.evals.results import check_records_match, resolved_problems
    res_problems: list[str] = []
    if resolved is not None:
        if not getattr(resolved, "verified", False):
            raise PolicyDenied("analysis refused: the resolved batch was not built by asmh.evals.results.resolve_batch "
                               "or changed after it was (M05)")
        if scores is not None and not same_json(scores, resolved.scores):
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
        if scores is not None and not same_json(scores, derived):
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
    bind = (authority_binding_problems(p, ids, review, quals, trust=trust,
                                       candidate=getattr(resolved, "harness_candidate", None),
                                       environment_digest=getattr(resolved, "environment_digest", None),
                                       configuration_digests=getattr(resolved, "slice_configuration_digests", None))
            if resolved is not None else [])
    if bind and qual == "ACCEPTANCE":
        qual, why = "DESCRIPTIVE", f"authority or qualification binding: {bind[0]}"
    labels = res_problems if resolved is not None else \
        ([] if register is None else register.label_problems(a["candidate"], RUN_LABELS))
    if labels and qual == "ACCEPTANCE":
        qual, why = "DESCRIPTIVE", (f"{len(labels)} provenance problems (E11/C6, N02, N04), e.g. {labels[0]}")
    means = {x: _task_means(p, x, scores[x], tasks) for x in arms}
    groups = [(a["candidate"], means[a["candidate"]], {x: means[x] for x in a["comparisons"]}, qual)]
    for ab_id, s in abl.items():
        st = list(s["tasks"])
        q, _ = _qualification(p, review, [s["id"]], len(st), quals, clearance)
        q = "DESCRIPTIVE" if resolved is None or labels or bind else q
        cand = {t: means[a["candidate"]][t] for t in st}
        groups.append((a["candidate"], cand, {ab_id: _task_means(p, ab_id, scores[ab_id], st)}, q))
    # FEVALS-02 (FR-EV-13, LLD C17.3): one family, the main comparisons and every REGISTERED ablation of the protocol
    # (an ablation of a slice not analysed here counts as never rejected), never one uncorrected family per ablation
    # V-WAA-02: a claim must not rest on the zeros of trials that the infrastructure lost (None)
    lost = {x: _task_means(p, x, {t: [1.0 if v is None else v for v in vs] for t, vs in scores[x].items()},
                           tasks if x in arms else list(abl[x]["tasks"]))
            for x in [*arms, *abl] if any(v is None for vs in scores[x].values() for v in vs)}
    family = compare_family(groups, mmi=a["mmi"], family_size=correction_family_size(p), if_passed=lost)
    main, ablations = family[0], [c for g in family[1:] for c in g]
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
