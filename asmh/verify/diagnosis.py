"""Diagnosis records and deterministic recovery mapping (LLD C13.10; FR-VR-21; P25 MAST §4, Fig. 1; S1.9.10).

Diagnosis is separate from recovery. Labels come from rules first (compile, assertion, timeout, ...), then optionally
from a calibrated classifier or a human. `map_diagnosis` is the one deterministic mapping of the C13.10 table:

* RULE labels and HUMAN labels with confidence >= 0.7 drive recovery first, in table order; a label drives recovery
  only with evidence. CR-0026: a confirmed regression (RULE PASS_TO_PASS_BROKEN from the controller observation
  PASS_TO_PASS_FAILED) drives recovery before the other deterministic labels (mapping rule CONFIRMED_REGRESSION).
* Without one, a classifier label needs evidence, confidence >= 0.7 and no rival classifier label within 0.1 that maps
  to a different recovery class; otherwise the result is UNKNOWN.
* The five MAST modes without a row (FM-1.2, FM-2.1, FM-2.3, FM-2.4, FM-2.5) are recorded but never drive recovery.
* UNKNOWN maps only to DIAGNOSE (one diagnostic re-run with extra logging, then ESCALATE), never to REPAIR: a
  low-confidence diagnosis never routes to REPAIR (S1.9.10 acceptance).
* Malformed input (a confidence that is not a finite number in [0, 1], a non-mapping label) makes the whole
  diagnosis UNKNOWN (fail closed, review round 23).

`build_diagnosis` emits the K5 `diagnosis` artifact; `check_diagnosis` recomputes the mapping on a stored or
proposed record and refuses any disagreement, so an agent cannot choose its own recovery.
"""
from __future__ import annotations

import math
from typing import Iterable, Mapping

from asmh.schemas import k5

DIAG_CONFIDENCE = 0.7
DIAG_MARGIN = 0.1
# (labels, recovery class, action); "A|B" = (contract can be met | interface contract cannot be met)
DIAG_TABLE: tuple[tuple[frozenset[str], str, str], ...] = (
    (frozenset({"COMPILE_ERROR", "SYNTAX_ERROR", "TEST_ASSERTION", "RUNTIME_EXCEPTION"}), "LOCAL_DEFECT", "REPAIR"),
    (frozenset({"PASS_TO_PASS_BROKEN"}), "REGRESSION", "REPAIR"),
    (frozenset({"DEPENDENCY_RESOLUTION", "ABI_OR_VERSION_CONFLICT"}), "INCOMPATIBLE_DEPENDENCY", "RESEARCH"),
    (frozenset({"INTERFACE_MISMATCH", "FM-1.1", "FM-2.6"}), "LOCAL_DEFECT|ARCHITECTURAL_LIMIT", "REPAIR|REDESIGN"),
    (frozenset({"SPEC_AMBIGUITY", "FM-2.2"}), "MISSING_INFORMATION", "SUSPEND"),
    (frozenset({"MISSING_CONTEXT", "FM-1.4"}), "REQUIREMENT_MISUNDERSTANDING", "REPLAN"),
    (frozenset({"FM-1.3", "FM-1.5"}), "REPEATED_FAILURE", "SWITCH_MODEL_OR_STRATEGY"),
    (frozenset({"FM-3.1", "FM-3.2", "FM-3.3"}), "LOCAL_DEFECT", "REPAIR"),
    (frozenset({"TIMEOUT"}), "ENVIRONMENT", "RETRY"),
    (frozenset({"SANDBOX_OR_INFRA"}), "INFRASTRUCTURE", "RETRY"),
    (frozenset({"POLICY_DENIAL", "MONITOR_MATCH"}), "POLICY", "ESCALATE"),
    (frozenset({"SCHEMA_INVALID"}), "OUTPUT_INVALID", "RETRY"),
    (frozenset({"PERFORMANCE_TARGET_MISSED"}), "LOCAL_DEFECT|ARCHITECTURAL_LIMIT", "REPAIR|REDESIGN"),
    (frozenset({"MODEL_CAPABILITY"}), "REPEATED_FAILURE", "SWITCH_MODEL_OR_STRATEGY"),
    (frozenset({"VERIFIER_ERROR"}), "VERIFICATION_LIMITATION", "ESCALATE"),
)
MAST_LABEL_ONLY = frozenset({"FM-1.2", "FM-2.1", "FM-2.3", "FM-2.4", "FM-2.5"})
RULE_LABELS = frozenset({"COMPILE_ERROR", "SYNTAX_ERROR", "TEST_ASSERTION", "RUNTIME_EXCEPTION", "TIMEOUT",
                         "DEPENDENCY_RESOLUTION", "ABI_OR_VERSION_CONFLICT", "PASS_TO_PASS_BROKEN", "SANDBOX_OR_INFRA",
                         "POLICY_DENIAL", "MONITOR_MATCH", "SCHEMA_INVALID", "INTERFACE_MISMATCH",
                         "PERFORMANCE_TARGET_MISSED"})
VERIFIER_MISS_LABELS = frozenset({"FM-3.1", "FM-3.2", "FM-3.3"})
# CR-0026 (FR-VR-09 Option A; overlay governance/change-requests/CR-0026.regression-observation.md): a CONFIRMED regression is the
# RULE label PASS_TO_PASS_BROKEN carrying the controller observation PASS_TO_PASS_FAILED (asmh.verify.recovery
# rule_labels writes exactly this evidence; asmh.verify.regression computes the observation from the controller's own
# verified history). It drives recovery before every other deterministic label, so a concurrent ordinary failure of the
# same candidate (TEST_FAILED -> TEST_ASSERTION, BUILD_ERROR -> COMPILE_ERROR: row 0, LOCAL_DEFECT) cannot mask it and
# the task is repaired from its last-good checkpoint. The table order is unchanged for every other case (a HUMAN or
# classifier PASS_TO_PASS_BROKEN, or a RULE one without the controller observation, still loses to row 0).
CONFIRMED_REGRESSION_LABEL, CONFIRMED_REGRESSION_EVIDENCE = "PASS_TO_PASS_BROKEN", "controller:PASS_TO_PASS_FAILED"


def confirmed_regression(label: Mapping) -> bool:
    return label.get("source") == "RULE" and label.get("label") == CONFIRMED_REGRESSION_LABEL \
        and CONFIRMED_REGRESSION_EVIDENCE in (label.get("evidence") or ())


def _row(label):
    for i, (labels, cls, act) in enumerate(DIAG_TABLE):
        if label in labels:
            return i, cls, act
    return None


def valid_confidence(c) -> bool:
    return isinstance(c, (int, float)) and not isinstance(c, bool) and math.isfinite(c) and 0.0 <= float(c) <= 1.0


def _unknown(labels, rule):
    return {"label": None, "recovery_class": "UNKNOWN", "recovery_action": "DIAGNOSE", "mapping_rule": rule,
            "recorded": sorted({str(l.get("label")) for l in labels if isinstance(l, Mapping) and l.get("label")})}


def map_diagnosis(labels: Iterable[Mapping], *, contract_unmeetable: bool = False,
                  verifier_missed: bool = False, classifier_calibrated: bool = True) -> dict:
    """`classifier_calibrated=False`: LLM_CLASSIFIER labels are recorded but never drive recovery (C13.27 round 4,
    RV25-P25-d: the diagnosis classifier needs a current calibration of judge family failure_diagnosis)."""
    labels = list(labels)
    if any(not isinstance(l, Mapping) or not valid_confidence(l.get("confidence")) for l in labels):
        return _unknown(labels, "INVALID_INPUT")
    det = [l for l in labels if _row(l.get("label")) and l.get("evidence") and
           (l.get("source") == "RULE" or (l.get("source") == "HUMAN" and float(l["confidence"]) >= DIAG_CONFIDENCE))]
    chosen = why = None
    confirmed = [l for l in det if confirmed_regression(l)]
    if confirmed:
        chosen, why = confirmed[0], "CONFIRMED_REGRESSION"              # CR-0026: never masked by row 0
    elif det:
        chosen, why = min(det, key=lambda l: (_row(l["label"])[0], l["label"])), "RULE_FIRST"
    else:
        llm = sorted((l for l in labels if classifier_calibrated and l.get("source") == "LLM_CLASSIFIER"
                      and _row(l.get("label")) and l.get("evidence")),
                     key=lambda l: (-float(l["confidence"]), l["label"]))
        if llm and float(llm[0]["confidence"]) >= DIAG_CONFIDENCE:
            top = llm[0]
            cls = _row(top["label"])[1]
            rivals = [l for l in llm[1:] if float(top["confidence"]) - float(l["confidence"]) <= DIAG_MARGIN
                      and _row(l["label"])[1] != cls]
            if not rivals:
                chosen, why = top, "CLASSIFIER"
    if chosen is None:
        return _unknown(labels, "UNKNOWN")
    _, cls, act = _row(chosen["label"])
    if "|" in cls:
        i = 1 if contract_unmeetable else 0
        cls, act = cls.split("|")[i], act.split("|")[i]
    out = {"label": chosen["label"], "recovery_class": cls, "recovery_action": act, "mapping_rule": why,
           "recorded": sorted({l.get("label") for l in labels if l.get("label")})}
    if chosen["label"] in VERIFIER_MISS_LABELS and verifier_missed:
        out["verifier_backlog"] = True
    return out


def rule_label(kind: str, evidence: list[str]) -> dict:
    """A deterministic RULE label (C13.10 step 1) from an observed failure kind."""
    if kind not in RULE_LABELS:
        raise ValueError(f"{kind} is not a rule label")
    if not evidence:
        raise ValueError("a rule label needs evidence")
    return {"taxonomy": "ENGINEERING", "label": kind, "confidence": 1.0, "evidence": list(evidence), "source": "RULE"}


def build_diagnosis(*, project_id: str, version: int, created_at: str, task_id: str, labels: list[Mapping],
                    run_id: str | None = None, contract_unmeetable: bool = False, verifier_missed: bool = False,
                    classifier_calibrated: bool = True, previous_unknown: bool = False) -> dict:
    m = map_diagnosis(labels, contract_unmeetable=contract_unmeetable, verifier_missed=verifier_missed,
                      classifier_calibrated=classifier_calibrated)
    if m["recovery_class"] == "UNKNOWN" and previous_unknown:
        m = dict(m, recovery_action="ESCALATE", mapping_rule="UNKNOWN_REPEATED")
    prod = {"principal": {"id": "asmh-verification-controller", "kind": "service"}, "task_id": task_id}
    rec = {"artifact_type": "Diagnosis", "schema_version": "1.0.0-draft.3", "project_id": project_id,
           "version": version, "created_at": created_at, "produced_by": prod, "task_id": task_id,
           "labels": [dict(l) for l in labels], "recovery_class": m["recovery_class"],
           "recovery_action": m["recovery_action"], "mapping_rule": m["mapping_rule"]}
    if run_id:
        rec["run_id"] = run_id
        prod["run_id"] = run_id
    k5().validate("artifacts/diagnosis.schema.json", rec)
    return rec


def check_diagnosis(rec: Mapping, *, contract_unmeetable: bool = False, classifier_calibrated: bool = True,
                    previous_unknown: bool = False) -> list[str]:
    """Recompute the mapping on a record; any disagreement is refused (FR-VR-21). `previous_unknown`: the task's
    previous diagnosis was UNKNOWN, so a second UNKNOWN escalates (C13.27 round 4)."""
    k5().validate("artifacts/diagnosis.schema.json", dict(rec))
    m = map_diagnosis(rec["labels"], contract_unmeetable=contract_unmeetable, classifier_calibrated=classifier_calibrated)
    if m["recovery_class"] == "UNKNOWN" and previous_unknown:
        m = dict(m, recovery_action="ESCALATE", mapping_rule="UNKNOWN_REPEATED")
    e = [f"FR-VR-21: {k}={rec[k]!r} but the mapping gives {m[k]!r}" for k in ("recovery_class", "recovery_action")
         if rec[k] != m[k]]
    if rec["recovery_class"] == "UNKNOWN" and rec["recovery_action"] not in ("DIAGNOSE", "ESCALATE"):
        e.append("UNKNOWN allows only DIAGNOSE or ESCALATE")
    return e
