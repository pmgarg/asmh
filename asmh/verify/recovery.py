"""Failure classifier and recovery routing (LLD C13.10, C13.26-C13.28; FR-VR-08, FR-SM-04; S1.9.5).

Three parts, all deterministic:

1. Classification. RULE labels come only from failure classes the controller itself observed for the task
   (`RULE_FAILURE_LABELS`, same table as the reference kernel). Labels anyone submits get their SOURCE from who
   submitted them, never from the label: an agent or classifier -> LLM_CLASSIFIER; a human holding the QA or
   architect role in the trusted role records -> HUMAN; any other submitter is refused. Classifier labels drive
   recovery only while the diagnosis classifier (judge family `failure_diagnosis`) holds a current calibration.
2. Diagnosis binding. A diagnosis is bound to the failure it diagnoses (`failure_key`: task, attempt, candidate,
   observed failure classes). A later failure needs a new diagnosis. A second consecutive UNKNOWN escalates, and so
   does the MAX_UNKNOWN_DIAGNOSES-th UNKNOWN of a task even when other diagnoses came between (owner direction
   2026-12-12: UNKNOWN re-diagnosis is bounded and escalates when exhausted; it cannot alternate forever).
3. Routing. Every recovery action has exactly one transition out of FAILED_RETRYABLE (A-R4-4): RETRY, REPAIR,
   DIAGNOSE, SWITCH_MODEL_OR_STRATEGY -> T14; REPLAN, RESEARCH, REDESIGN -> T16; ESCALATE, SUSPEND -> T15. With a
   current diagnosis, the diagnosis alone decides; the transition's failure class is used only for an undiagnosed
   failure. `RECOVERY_GUARDS` gives workstream A the guard predicates recovery_allows_retry, replan_class and
   attempts_exhausted over these facts.

`classifier_accuracy` measures a classifier on a labelled failure set (AT-FR-VR-08). The acceptance threshold is
"set in phase 0 (TBC)" and phase 0 did not set one, so the function refuses to report PASS without an explicit,
owner-approved threshold.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, quotas, record_digest, thaw
from asmh.schemas import k5
from asmh.verify.diagnosis import build_diagnosis, map_diagnosis, valid_confidence

RULE_FAILURE_LABELS = {"BUILD_ERROR": "COMPILE_ERROR", "TEST_FAILED": "TEST_ASSERTION", "CRASH": "RUNTIME_EXCEPTION",
                       "TIMEOUT": "TIMEOUT", "INSTALL_FAILED": "DEPENDENCY_RESOLUTION", "POLICY_DENIED": "POLICY_DENIAL",
                       "SANDBOX_ERROR": "SANDBOX_OR_INFRA"}
RETRY_ACTIONS = ("RETRY", "REPAIR", "DIAGNOSE", "SWITCH_MODEL_OR_STRATEGY")
REPLAN_ACTIONS = ("REPLAN", "RESEARCH", "REDESIGN")
ESCALATE_ACTIONS = ("ESCALATE", "SUSPEND")
ACTION_TRANSITION = {**{a: "T14" for a in RETRY_ACTIONS}, **{a: "T16" for a in REPLAN_ACTIONS},
                     **{a: "T15" for a in ESCALATE_ACTIONS}}
# Fallbacks for an undiagnosed failure (reference predicates.py)
# Failure classes that route to replanning (T16) when there is no diagnosis: the reference kernel's fact names AND the K5
# failureClass / LLD C03.5 recovery classes whose next state is INVALIDATED + replan (REQUIREMENT_MISUNDERSTANDING,
# MISSING_INFORMATION, INCOMPATIBLE_DEPENDENCY, ARCHITECTURAL_LIMIT). A K5 run result carries the latter.
REPLAN_FAILURE_CLASSES = frozenset({"SPEC_AMBIGUITY", "MISSING_CONTEXT", "ARCHITECTURAL_LIMIT", "INCOMPATIBLE_DEPENDENCY",
                                    "REQUIREMENT_MISUNDERSTANDING", "MISSING_INFORMATION"})
DIAGNOSIS_LABELS = frozenset(k5().schema("artifacts/diagnosis.schema.json")["properties"]["labels"]["items"]
                             ["properties"]["label"]["enum"])
HUMAN_DIAGNOSIS_ROLES = frozenset({"qa", "architect"})
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}


# ------------------------------------------------------------------ 1. classification
# Verifier-only failure classes the reference kernel does not produce (its table above stays identical): a black-box
# run whose candidate service never accepted a connection on the declared test interface (run 24) is an interface the
# candidate does not serve. V-RD-04: a candidate whose own tree is refused cannot be built, for a reason its builder can remove.
# A native product's own test that skips itself (P2C-09) is the builder's to change: a local defect of its suite, never a pass.
VERIFIER_RULE_LABELS = {"SERVICE_NOT_READY": "INTERFACE_MISMATCH", "CANDIDATE_TREE": "COMPILE_ERROR", "OWN_TEST_SKIPPED": "TEST_ASSERTION"}
# A FAILED agent run (A's CP19-01 drill; asmh.verify.run_failures): the K5 failureClass (C03.5) or reference
# trigger-fact class its failure reported, observed as "run:<class>" -> RULE label whose diagnosis-table row gives the
# recovery class C03.5 names. A class without a row here stays UNKNOWN (DIAGNOSE once, then escalate).
RUN_FAILURE_LABELS = {
    "OUTPUT_INVALID": "SCHEMA_INVALID",          # OUTPUT_INVALID / RETRY
    "ENVIRONMENT": "TIMEOUT",                    # ENVIRONMENT / RETRY
    "INFRASTRUCTURE": "SANDBOX_OR_INFRA",        # INFRASTRUCTURE / RETRY
    "POLICY": "POLICY_DENIAL",                   # POLICY / ESCALATE
    "TIMEOUT": "TIMEOUT",
    "SANDBOX_OR_INFRA": "SANDBOX_OR_INFRA",
    "RUNTIME_EXCEPTION": "RUNTIME_EXCEPTION",    # LOCAL_DEFECT / REPAIR
    "TEST_ASSERTION": "TEST_ASSERTION",
    "COMPILE_ERROR": "COMPILE_ERROR",
}


# CR-0026 (FR-VR-09 Option A; overlay governance/change-requests/CR-0026.regression-observation.md): the controller observation
# PASS_TO_PASS_FAILED (asmh.verify.regression: a protected test that passed on the task's last-good verified candidate
# fails on this one, from the controller's own verified evidence history) maps to the rule label PASS_TO_PASS_BROKEN
# (C13.10: REGRESSION / REPAIR). This is the runtime copy of the class table: the frozen reference kernel
# (design/baseline/tools/asmh_ref/kernel.py RULE_FAILURE_LABELS) stays untouched and RULE_FAILURE_LABELS above stays
# identical to it (tests/dev/test_verify_recovery.py pins that parity for the kernel's own classes); rule_labels reads
# both tables, as it does for VERIFIER_RULE_LABELS.
CR0026_RULE_LABELS = {"PASS_TO_PASS_FAILED": "PASS_TO_PASS_BROKEN"}


def rule_labels(observed_failures: Iterable[str]) -> list[dict]:
    """RULE labels from controller-observed failure classes; unknown classes add no label (they leave UNKNOWN)."""
    table = {**RULE_FAILURE_LABELS, **CR0026_RULE_LABELS, **VERIFIER_RULE_LABELS,
             **{f"run:{k}": v for k, v in RUN_FAILURE_LABELS.items()}}
    return [{"taxonomy": "ENGINEERING", "label": table[fc], "confidence": 1.0,
             "evidence": [f"controller:{fc}"], "source": "RULE"}
            for fc in sorted(set(observed_failures)) if fc in table]


def canonical_labels(submitted: Iterable, submitter: Mapping | None, human_roles: Callable[[str], Iterable[str]]
                     ) -> list[dict]:
    """Set each submitted label's source from the submitter (A-R2-6). Non-mapping entries are dropped; malformed
    confidences are kept so that map_diagnosis makes the whole diagnosis UNKNOWN."""
    if submitter is None:
        if list(submitted or []):
            raise PolicyDenied("labels need a submitter")
        return []
    kind = submitter.get("kind")
    if kind == "human":
        if not HUMAN_DIAGNOSIS_ROLES & set(human_roles(str(submitter.get("id")))):
            raise PolicyDenied("P25: a HUMAN diagnosis needs the QA or architect role")
        source = "HUMAN"
    elif kind == "agent_role" or dict(submitter) == CONTROLLER:
        source = "LLM_CLASSIFIER"
    else:
        raise PolicyDenied(f"{kind}:{submitter.get('id')} may not submit diagnosis labels")
    out = []
    for l in submitted or []:
        if not isinstance(l, Mapping):
            continue
        name = str(l.get("label"))
        out.append({"taxonomy": "MAST" if name.startswith("FM-") else "ENGINEERING", "label": name,
                    "confidence": l.get("confidence"), "evidence": [str(x) for x in l.get("evidence") or []],
                    "source": source})
    return out


# ------------------------------------------------------------------ 2. diagnosis bound to a failure
def failure_key(task_id: str, attempt: int, candidate: str | None, observed_failures: Iterable[str]) -> str:
    return record_digest({"task": task_id, "attempt": attempt, "candidate": candidate,
                          "failures": sorted(set(observed_failures))})


@dataclass(frozen=True)
class FailureFacts:
    task_id: str
    attempt: int
    candidate: str | None
    observed_failures: tuple[str, ...]
    run_id: str | None = None

    @property
    def key(self) -> str:
        return failure_key(self.task_id, self.attempt, self.candidate, self.observed_failures)


MAX_UNKNOWN_DIAGNOSES = 2       # per task, consecutive or not (controller record)


@dataclass(frozen=True)
class RecordedDiagnosis:
    result: dict              # recovery_class, recovery_action, mapping_rule (+ label, recorded)
    record: dict | None       # K5 diagnosis artifact; None when no submitted label is well formed (UNKNOWN)
    failure_key: str
    labels: tuple             # canonical labels as submitted, malformed ones included
    classifier_calibrated: bool

    @property
    def action(self) -> str:
        return self.result["recovery_action"]

    @property
    def recovery_class(self) -> str:
        return self.result["recovery_class"]


@dataclass
class DiagnosisBook:
    """The controller's current diagnosis per task (one writer: the verification controller). With `engine` (an
    asmh.core TransitionEngine) the current diagnosis is stored on the task entity (`data.current_diagnosis`, an
    event through `record_data`), so a control-plane restart keeps it and T14 still finds it."""
    project_id: str
    clock: Callable[[], str]
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    engine: object = None
    _current: dict[str, RecordedDiagnosis] = field(default_factory=dict)
    _history: list[RecordedDiagnosis] = field(default_factory=list)
    _unknowns: dict[str, int] = field(default_factory=dict)

    @quotas.one_act
    def record(self, facts: FailureFacts, *, submitted: Iterable = (), submitter: Mapping | None = None,
               classifier_calibrated: bool = False, contract_unmeetable: bool = False,
               verifier_missed: bool = False) -> RecordedDiagnosis:
        """Diagnose the CURRENT failure. A missing or malformed label set gives UNKNOWN (DIAGNOSE; a second
        consecutive UNKNOWN escalates). The K5 record is written only for a well-formed label set, and then
        check_diagnosis on it recomputes exactly this result."""
        labels = canonical_labels(submitted, submitter, self.human_roles) + rule_labels(facts.observed_failures)
        prev = self._load(facts.task_id)
        prev_unknown = prev is not None and prev.recovery_class == "UNKNOWN"
        n_unknown = self.unknown_count(facts.task_id)
        exhausted = prev_unknown or n_unknown + 1 >= MAX_UNKNOWN_DIAGNOSES
        m = map_diagnosis(labels, contract_unmeetable=contract_unmeetable, verifier_missed=verifier_missed,
                          classifier_calibrated=classifier_calibrated)
        if m["recovery_class"] == "UNKNOWN" and exhausted:
            m = dict(m, recovery_action="ESCALATE", mapping_rule="UNKNOWN_REPEATED")
        well_formed = bool(labels) and all(valid_confidence(l["confidence"]) and l["evidence"]
                                           and l["label"] in DIAGNOSIS_LABELS for l in labels)
        rec = None
        if well_formed:
            rec = build_diagnosis(project_id=self.project_id, version=len(self._history) + 1,
                                  created_at=self.clock(), task_id=facts.task_id, labels=labels,
                                  run_id=facts.run_id, contract_unmeetable=contract_unmeetable,
                                  verifier_missed=verifier_missed, classifier_calibrated=classifier_calibrated,
                                  previous_unknown=exhausted if m["recovery_class"] == "UNKNOWN" else prev_unknown)
            if (rec["recovery_class"], rec["recovery_action"]) != (m["recovery_class"], m["recovery_action"]):
                raise ValidationError("diagnosis record disagrees with the recovery mapping")
        d = RecordedDiagnosis(m, rec, facts.key, tuple(labels), classifier_calibrated)
        if m["recovery_class"] == "UNKNOWN":
            n_unknown += 1
        self._unknowns[facts.task_id] = n_unknown
        self._save(facts.task_id, d, n_unknown)
        self._current[facts.task_id] = d
        self._history.append(d)
        return d

    def unknown_count(self, task_id: str) -> int:
        """UNKNOWN diagnoses recorded for the task so far (persisted on the task with `engine`)."""
        if self.engine is None:
            return self._unknowns.get(task_id, 0)
        with self.engine.store.read() as u:
            t = u.projections.get("task", task_id)
        return int(thaw(t.data).get("unknown_diagnoses", 0)) if t is not None else 0

    def _save(self, task_id: str, d: RecordedDiagnosis, n_unknown: int = 0) -> None:
        if self.engine is None:
            return
        with self.engine.store.read() as u:
            t = u.projections.get("task", task_id)
        if t is None:
            raise ValidationError(f"no task {task_id} to diagnose")
        self.engine.record_data("task", task_id, {"current_diagnosis": {
            "result": d.result, "record": d.record, "failure_key": d.failure_key, "labels": list(d.labels),
            "classifier_calibrated": d.classifier_calibrated}, "unknown_diagnoses": n_unknown}, expected_version=t.version,
            project_id=self.project_id, actor=CONTROLLER, note="diagnosis.recorded")

    def _load(self, task_id: str) -> RecordedDiagnosis | None:
        if self.engine is None:
            return self._current.get(task_id)
        with self.engine.store.read() as u:
            t = u.projections.get("task", task_id)
        cd = thaw(t.data).get("current_diagnosis") if t is not None else None
        if not cd:
            return None
        return RecordedDiagnosis(cd["result"], cd["record"], cd["failure_key"], tuple(cd["labels"]),
                                 cd["classifier_calibrated"])

    def current_for(self, facts: FailureFacts) -> RecordedDiagnosis | None:
        """The task's latest diagnosis if it is about the CURRENT failure, else None (RV24-P25-a)."""
        d = self._load(facts.task_id)
        return d if d is not None and d.failure_key == facts.key else None

    def history(self) -> tuple[RecordedDiagnosis, ...]:
        return tuple(self._history)


# ------------------------------------------------------------------ 3. routing out of FAILED_RETRYABLE
@dataclass(frozen=True)
class Route:
    transition: str
    action: str | None
    reason: str


def route(diagnosis: RecordedDiagnosis | None, *, attempts: int, max_attempts: int,
          failure_class: str | None = None) -> Route:
    """The single transition out of FAILED_RETRYABLE (T14, T15 or T16)."""
    act = diagnosis.action if diagnosis is not None else None
    if act is not None:
        t = ACTION_TRANSITION[act]
        if t == "T14" and attempts >= max_attempts:
            return Route("T15", act, f"diagnosis allows a retry but attempts are exhausted ({attempts}/{max_attempts})")
        return Route(t, act, f"current diagnosis {act}")
    if failure_class in REPLAN_FAILURE_CLASSES:
        return Route("T16", None, f"undiagnosed failure of class {failure_class} needs replanning")
    if attempts >= max_attempts:
        return Route("T15", None, "attempts exhausted")
    return Route("NONE", None, "no current diagnosis: the failure must be diagnosed before a retry")


def recovery_allows_retry(diagnosis: RecordedDiagnosis | None) -> tuple[bool, str]:
    act = diagnosis.action if diagnosis else None
    return act in RETRY_ACTIONS, f"P25: recovery {act or 'not diagnosed'}"


def replan_class(diagnosis: RecordedDiagnosis | None, failure_class: str | None) -> tuple[bool, str]:
    if diagnosis is not None:
        return diagnosis.action in REPLAN_ACTIONS, f"the current diagnosis chose {diagnosis.action}"
    return failure_class in REPLAN_FAILURE_CLASSES, f"failure class {failure_class}"


def attempts_exhausted(diagnosis: RecordedDiagnosis | None, attempts: int, max_attempts: int) -> tuple[bool, str]:
    ok = attempts >= max_attempts or (diagnosis is not None and diagnosis.action in ESCALATE_ACTIONS)
    return ok, "attempts remain and the current diagnosis does not escalate" if not ok else "exhausted or escalated"


RECOVERY_GUARDS = {"recovery_allows_retry": recovery_allows_retry, "replan_class": replan_class,
                   "attempts_exhausted": attempts_exhausted}


def repair_allowed(book: DiagnosisBook, facts: FailureFacts) -> None:
    """A repair ticket needs a current diagnosis of the current failure whose action is REPAIR (A-R2-6)."""
    d = book.current_for(facts)
    if d is None or d.action != "REPAIR":
        raise PolicyDenied(f"repair needs a current diagnosis of task {facts.task_id} whose recovery is REPAIR "
                           f"(got {d.action if d else 'no diagnosis'})")


# ------------------------------------------------------------------ classifier accuracy (AT-FR-VR-08)
@dataclass(frozen=True)
class AccuracyReport:
    n: int
    correct: int
    accuracy: float
    unknown: int
    confusion: dict
    threshold: float | None
    verdict: str              # PASS | FAIL | DESCRIPTIVE_ONLY (no approved threshold)


def classifier_accuracy(cases: Iterable[Mapping], classify: Callable[[Mapping], str], *,
                        threshold: float | None = None) -> AccuracyReport:
    """Each case: {'input': ..., 'expected_class': <recovery class>}. `classify` returns a recovery class."""
    cases = list(cases)
    if not cases:
        raise ValidationError("an empty labelled failure set measures nothing")
    if threshold is not None and not (valid_confidence(threshold) and threshold > 0):
        raise ValidationError("threshold must be a number in (0, 1]")
    conf: dict = {}
    correct = unknown = 0
    for c in cases:
        got = classify(c["input"])
        conf.setdefault(c["expected_class"], {}).setdefault(got, 0)
        conf[c["expected_class"]][got] += 1
        correct += got == c["expected_class"]
        unknown += got == "UNKNOWN"
    acc = correct / len(cases)
    verdict = "DESCRIPTIVE_ONLY" if threshold is None else ("PASS" if acc >= threshold else "FAIL")
    return AccuracyReport(len(cases), correct, acc, unknown, conf, threshold, verdict)
