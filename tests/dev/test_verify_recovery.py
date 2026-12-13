"""S1.9.5 failure classifier and recovery routing: rule labels from controller observations only, label source set
by the control plane, calibration gating, failure binding, second UNKNOWN escalates, one transition per recovery
action (AT-FR-SM-04), classifier accuracy report (AT-FR-VR-08). Differential against the reference kernel."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from hypothesis import given, settings, strategies as st

from asmh.core.api import PolicyDenied, ValidationError
from asmh.verify.diagnosis import DIAG_TABLE, check_diagnosis
from asmh.verify.recovery import (ACTION_TRANSITION, CONTROLLER, DIAGNOSIS_LABELS, ESCALATE_ACTIONS, RECOVERY_GUARDS,
                                  REPLAN_ACTIONS, RETRY_ACTIONS, RULE_FAILURE_LABELS, DiagnosisBook, FailureFacts,
                                  canonical_labels, classifier_accuracy, repair_allowed, route, rule_labels)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import predicates as P  # noqa: E402
from asmh_ref import semantic as S  # noqa: E402
from asmh_ref.kernel import Kernel  # noqa: E402

PROJECT = "prj_01J00000000000000000000001"
TASK = "tsk_01J00000000000000000000001"
QA = {"id": "usr_qa", "kind": "human"}
DEV = {"id": "usr_dev", "kind": "human"}
AGENT = {"id": "diagnoser", "kind": "agent_role"}


def roles(uid):
    return {"usr_qa": ("qa",), "usr_arch": ("architect",), "usr_dev": ("builder_owner",)}.get(uid, ())


def book():
    return DiagnosisBook(PROJECT, lambda: "2026-12-12T11:00:00Z", human_roles=roles)


def facts(failures=("TEST_FAILED",), attempt=1, candidate="sha256:" + "a" * 64):
    return FailureFacts(TASK, attempt, candidate, tuple(failures))


def lbl(label, conf=0.9, ev=("log:12",)):
    return {"label": label, "confidence": conf, "evidence": list(ev)}


# ------------------------------------------------------------------ classification
def test_rule_table_equals_reference():
    assert RULE_FAILURE_LABELS == Kernel.RULE_FAILURE_LABELS


def test_rule_labels_only_from_observations():
    got = rule_labels(["TIMEOUT", "BUILD_ERROR", "UNHEARD_OF", "TIMEOUT"])
    assert [l["label"] for l in got] == ["COMPILE_ERROR", "TIMEOUT"]
    assert all(l["source"] == "RULE" and l["confidence"] == 1.0 and l["evidence"][0].startswith("controller:")
               for l in got)


def test_source_comes_from_submitter_never_from_label():
    forged = [dict(lbl("TEST_ASSERTION"), source="RULE"), dict(lbl("FM-1.3"), source="HUMAN")]
    a = canonical_labels(forged, AGENT, roles)
    assert {l["source"] for l in a} == {"LLM_CLASSIFIER"}
    assert [l["taxonomy"] for l in a] == ["ENGINEERING", "MAST"]
    h = canonical_labels(forged, QA, roles)
    assert {l["source"] for l in h} == {"HUMAN"}
    with pytest.raises(PolicyDenied):
        canonical_labels(forged, DEV, roles)                 # human without QA/architect role
    with pytest.raises(PolicyDenied):
        canonical_labels(forged, {"id": "x", "kind": "service"}, roles)
    with pytest.raises(PolicyDenied):
        canonical_labels(forged, None, roles)
    assert canonical_labels([], None, roles) == []


def test_forged_rule_label_from_agent_cannot_force_repair():
    b = book()
    d = b.record(facts(failures=()), submitted=[dict(lbl("TEST_ASSERTION", 1.0), source="RULE")], submitter=AGENT)
    assert d.recovery_class == "UNKNOWN" and d.action == "DIAGNOSE"          # classifier uncalibrated by default


def test_calibrated_classifier_label_drives_recovery():
    d = book().record(facts(failures=()), submitted=[lbl("MISSING_CONTEXT", 0.9)], submitter=AGENT,
                      classifier_calibrated=True)
    assert (d.recovery_class, d.action) == ("REQUIREMENT_MISUNDERSTANDING", "REPLAN")
    assert check_diagnosis(d.record, classifier_calibrated=True) == []
    assert check_diagnosis(d.record, classifier_calibrated=False)           # recomputation without calibration differs


def test_rule_label_beats_classifier():
    d = book().record(facts(failures=("TIMEOUT",)), submitted=[lbl("MODEL_CAPABILITY", 0.99)], submitter=AGENT,
                      classifier_calibrated=True)
    assert (d.recovery_class, d.action) == ("ENVIRONMENT", "RETRY")


def test_human_label_drives_recovery():
    d = book().record(facts(failures=()), submitted=[lbl("SPEC_AMBIGUITY", 0.8)], submitter=QA)
    assert (d.recovery_class, d.action) == ("MISSING_INFORMATION", "SUSPEND")


@pytest.mark.parametrize("bad", [float("nan"), 1.5, -0.1, "0.9", True, None])
def test_malformed_confidence_makes_whole_diagnosis_unknown(bad):
    d = book().record(facts(), submitted=[lbl("TEST_ASSERTION", bad)], submitter=QA)
    assert d.recovery_class == "UNKNOWN" and d.record is None


def test_unknown_label_name_gives_no_k5_record():
    d = book().record(facts(failures=()), submitted=[lbl("NOT_A_LABEL")], submitter=QA)
    assert d.recovery_class == "UNKNOWN" and d.record is None


def test_low_confidence_never_routes_to_repair():
    d = book().record(facts(failures=()), submitted=[lbl("TEST_ASSERTION", 0.6)], submitter=QA)
    assert d.action == "DIAGNOSE"


# ------------------------------------------------------------------ binding and repeated UNKNOWN
def test_second_consecutive_unknown_escalates():
    b = book()
    assert b.record(facts(failures=())).action == "DIAGNOSE"
    d2 = b.record(facts(failures=(), attempt=2))
    assert d2.action == "ESCALATE" and d2.result["mapping_rule"] == "UNKNOWN_REPEATED"
    assert b.record(facts(attempt=3)).action == "REPAIR"


def test_unknown_rediagnosis_is_bounded_even_when_alternating():
    """Owner direction 2026-12-12: UNKNOWN re-diagnosis is bounded per task and escalates when exhausted; a known
    diagnosis in between does not reset the budget (UNKNOWN, REPAIR, UNKNOWN escalates)."""
    from asmh.verify.recovery import MAX_UNKNOWN_DIAGNOSES
    assert MAX_UNKNOWN_DIAGNOSES == 2
    b = book()
    assert b.record(facts(failures=())).action == "DIAGNOSE" and b.unknown_count(TASK) == 1
    assert b.record(facts(attempt=2)).action == "REPAIR" and b.unknown_count(TASK) == 1
    d = b.record(facts(failures=(), attempt=3), submitted=[lbl("MODEL_CAPABILITY", 0.9)], submitter=AGENT)
    assert d.action == "ESCALATE" and d.result["mapping_rule"] == "UNKNOWN_REPEATED" and b.unknown_count(TASK) == 2
    assert d.record["recovery_action"] == "ESCALATE"
    assert book().record(facts(failures=())).action == "DIAGNOSE"          # the budget is per task


def test_unknown_escalation_record_is_consistent():
    b = book()
    b.record(facts(failures=()), submitted=[lbl("MODEL_CAPABILITY", 0.9)], submitter=AGENT)
    d = b.record(facts(failures=()), submitted=[lbl("MODEL_CAPABILITY", 0.9)], submitter=AGENT)
    assert d.record["recovery_action"] == "ESCALATE"
    assert check_diagnosis(d.record, classifier_calibrated=False, previous_unknown=True) == []


def test_diagnosis_bound_to_the_failure():
    b = book()
    f1 = facts()
    b.record(f1)
    assert b.current_for(f1) is not None
    for later in (facts(attempt=2), facts(candidate="sha256:" + "b" * 64), facts(failures=("TEST_FAILED", "CRASH"))):
        assert b.current_for(later) is None
        with pytest.raises(PolicyDenied):
            repair_allowed(b, later)
    repair_allowed(b, f1)


def test_repair_needs_repair_action():
    b = book()
    f = facts(failures=("TIMEOUT",))
    b.record(f)
    with pytest.raises(PolicyDenied):
        repair_allowed(b, f)


# ------------------------------------------------------------------ routing (AT-FR-SM-04)
def test_every_action_has_exactly_one_transition():
    actions = {a for _, _, act in DIAG_TABLE for a in act.split("|")} | {"DIAGNOSE", "ESCALATE"}
    assert actions <= set(ACTION_TRANSITION)
    assert set(ACTION_TRANSITION) == set(RETRY_ACTIONS) | set(REPLAN_ACTIONS) | set(ESCALATE_ACTIONS)
    assert (P.RETRY_ACTIONS, P.REPLAN_ACTIONS, P.ESCALATE_ACTIONS) == (RETRY_ACTIONS, REPLAN_ACTIONS, ESCALATE_ACTIONS)


INJECT = [  # observed failure -> expected (recovery class, action, transition)
    ("BUILD_ERROR", "LOCAL_DEFECT", "REPAIR", "T14"), ("TEST_FAILED", "LOCAL_DEFECT", "REPAIR", "T14"),
    ("CRASH", "LOCAL_DEFECT", "REPAIR", "T14"), ("TIMEOUT", "ENVIRONMENT", "RETRY", "T14"),
    ("INSTALL_FAILED", "INCOMPATIBLE_DEPENDENCY", "RESEARCH", "T16"), ("POLICY_DENIED", "POLICY", "ESCALATE", "T15"),
    ("SANDBOX_ERROR", "INFRASTRUCTURE", "RETRY", "T14")]


@pytest.mark.parametrize("fc,cls,act,tr", INJECT)
def test_failure_injection_routes_per_lld_table(fc, cls, act, tr):
    b = book()
    f = facts(failures=(fc,))
    d = b.record(f)
    assert (d.recovery_class, d.action) == (cls, act)
    assert route(b.current_for(f), attempts=1, max_attempts=3).transition == tr


def test_attempt_limit_enforced():
    b = book()
    f = facts(failures=("TEST_FAILED",), attempt=3)
    d = b.record(f)
    r = route(d, attempts=3, max_attempts=3)
    assert r.transition == "T15"
    assert RECOVERY_GUARDS["attempts_exhausted"](d, 3, 3)[0]
    assert not RECOVERY_GUARDS["attempts_exhausted"](d, 1, 3)[0]


def test_undiagnosed_failure_falls_back_to_class_or_blocks():
    assert route(None, attempts=1, max_attempts=3, failure_class="SPEC_AMBIGUITY").transition == "T16"
    assert route(None, attempts=3, max_attempts=3).transition == "T15"
    assert route(None, attempts=1, max_attempts=3).transition == "NONE"
    assert not RECOVERY_GUARDS["recovery_allows_retry"](None)[0]


def test_diagnosis_alone_decides_over_failure_class():
    d = book().record(facts(failures=("TEST_FAILED",)))
    assert not RECOVERY_GUARDS["replan_class"](d, "SPEC_AMBIGUITY")[0]
    assert RECOVERY_GUARDS["replan_class"](None, "SPEC_AMBIGUITY")[0]


class _K:   # minimal stand-in for the reference kernel's view used by its guard predicates
    def __init__(self, d):
        self._d = d
        self.db = {"task": {TASK: {}}}

    def current_failure_diagnosis(self, _):
        return None if self._d is None else {"record": {"result": {"recovery_action": self._d}}}


class _D:
    def __init__(self, action):
        self.action = action


@settings(max_examples=300, derandomize=True, deadline=None)
@given(action=st.sampled_from([None, *ACTION_TRANSITION]), attempts=st.integers(0, 5),
       fc=st.sampled_from([None, "SPEC_AMBIGUITY", "MISSING_CONTEXT", "TIMEOUT", "ARCHITECTURAL_LIMIT"]))
def test_guards_equal_reference_predicates(action, attempts, fc):
    k, e, d = _K(action), {"id": TASK, "attempts": attempts}, (None if action is None else _D(action))
    assert RECOVERY_GUARDS["recovery_allows_retry"](d)[0] == P.recovery_allows_retry(k, "task", e, None, {})[0]
    assert RECOVERY_GUARDS["replan_class"](d, fc)[0] == P.replan_class(k, "task", e, None, {"failure_class": fc})[0]
    assert RECOVERY_GUARDS["attempts_exhausted"](d, attempts, P.MAX_ATTEMPTS)[0] == \
        P.attempts_exhausted(k, "task", e, None, {})[0]


_LABELS = sorted(DIAGNOSIS_LABELS)


@settings(max_examples=800, derandomize=True, deadline=None)
@given(fails=st.lists(st.sampled_from(sorted(RULE_FAILURE_LABELS) + ["OTHER"]), max_size=3),
       subs=st.lists(st.tuples(st.sampled_from(_LABELS), st.sampled_from([0.5, 0.69, 0.7, 0.75, 0.85, 0.95, 1.0])),
                     max_size=3),
       who=st.sampled_from(["agent", "qa"]), calibrated=st.booleans(), unmeetable=st.booleans())
def test_book_equals_reference_record_diagnosis(fails, subs, who, calibrated, unmeetable):
    submitter = AGENT if who == "agent" else QA
    labels = [lbl(n, c) for n, c in subs]
    d = book().record(facts(failures=tuple(fails)), submitted=labels, submitter=submitter,
                      classifier_calibrated=calibrated, contract_unmeetable=unmeetable)
    # reference: same canonicalisation (kernel.record_diagnosis) then semantic.map_diagnosis
    src = "HUMAN" if who == "qa" else ("LLM_CLASSIFIER" if calibrated else "LLM_UNCALIBRATED")
    canon = [{"label": n, "confidence": c, "evidence": ["log:12"], "source": src,
              "taxonomy": "MAST" if n.startswith("FM-") else "ENGINEERING"} for n, c in subs]
    canon += [{"label": RULE_FAILURE_LABELS[f], "confidence": 1.0, "evidence": [f"controller:{f}"], "source": "RULE",
               "taxonomy": "ENGINEERING"} for f in sorted(set(fails)) if f in RULE_FAILURE_LABELS]
    ref = S.map_diagnosis(canon, contract_unmeetable=unmeetable)
    assert (d.recovery_class, d.action) == (ref["recovery_class"], ref["recovery_action"])
    if d.record is not None:
        assert check_diagnosis(d.record, contract_unmeetable=unmeetable, classifier_calibrated=calibrated) == []


# ------------------------------------------------------------------ classifier accuracy
def _rule_classifier(inp):
    b = DiagnosisBook(PROJECT, lambda: "2026-12-12T11:00:00Z")
    return b.record(FailureFacts(TASK, 1, None, tuple(inp))).recovery_class


LABELLED = [{"input": [fc], "expected_class": cls} for fc, cls, _, _ in INJECT] + \
           [{"input": [], "expected_class": "UNKNOWN"}, {"input": ["SEGV_UNMAPPED"], "expected_class": "UNKNOWN"}]


def test_accuracy_without_threshold_is_descriptive_only():
    r = classifier_accuracy(LABELLED, _rule_classifier)
    assert (r.n, r.correct, r.accuracy, r.unknown, r.verdict) == (9, 9, 1.0, 2, "DESCRIPTIVE_ONLY")


def test_accuracy_with_threshold():
    wrong = lambda inp: "LOCAL_DEFECT"  # noqa: E731
    assert classifier_accuracy(LABELLED, _rule_classifier, threshold=0.9).verdict == "PASS"
    r = classifier_accuracy(LABELLED, wrong, threshold=0.9)
    assert r.verdict == "FAIL" and r.confusion["UNKNOWN"] == {"LOCAL_DEFECT": 2}
    with pytest.raises(ValidationError):
        classifier_accuracy([], _rule_classifier)
    with pytest.raises(ValidationError):
        classifier_accuracy(LABELLED, _rule_classifier, threshold=1.5)


def test_controller_principal_constant():
    assert CONTROLLER == {"id": "asmh-verification-controller", "kind": "service"}


@pytest.mark.parametrize("fc", ["REQUIREMENT_MISUNDERSTANDING", "MISSING_INFORMATION", "INCOMPATIBLE_DEPENDENCY",
                                "ARCHITECTURAL_LIMIT", "SPEC_AMBIGUITY", "MISSING_CONTEXT"])
def test_k5_failure_classes_of_c03_5_replan_rows_route_to_t16_without_a_diagnosis(fc):
    """LLD C03.5: these recovery classes end INVALIDATED + replan; a K5 run result names them in K5 vocabulary."""
    from asmh.schemas import k5
    k5_classes = set(k5().schema("common.schema.json")["$defs"]["failureClass"]["enum"])
    assert fc in k5_classes or fc in ("SPEC_AMBIGUITY", "MISSING_CONTEXT")       # reference-kernel fact names
    assert route(None, attempts=1, max_attempts=3, failure_class=fc).transition == "T16"
    assert RECOVERY_GUARDS["replan_class"](None, fc)[0]
    for other in ("LOCAL_DEFECT", "REGRESSION", "ENVIRONMENT", "POLICY", "TIMEOUT"):
        assert not RECOVERY_GUARDS["replan_class"](None, other)[0]
