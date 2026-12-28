"""S5.1.2 (LLD C05.1; FR-MR-02): two failures of the same recovery class move the task's next run to the next model of the fallback list that
its data classes and needs allow; the diagnoses come from the verification controller's own events.

Probed: failures of different classes, one failure, no diagnosis, a diagnosis another writer recorded, the same failure recorded twice, a
provider the data class does not allow, a model without the feature the task needs, an exhausted list, and a plane that does not escalate."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import new_id
from asmh.core.interfaces import PolicyDenied
from asmh.router.api import ModelProfiles, RoutedModels, diagnosed, escalate, route
from asmh.verify.recovery import DiagnosisBook, FailureFacts
from tests.dev.test_model_routing import entry, table
from tests.dev.test_p2_ancestor_adaptation import build
from tests.dev.test_p5_parallel_builders import world


def F(cls="REPAIRABLE", action="REPAIR"):
    return {"recovery_class": cls, "recovery_action": action}


def T(**lists):
    """Three models of the task type: `one`, then the fallback list `other` (provider beta) and `third`."""
    t = table(data_class_providers={"SOURCE_CODE": ["anthropic", "beta"], "SECRET_CODE": ["anthropic"], **lists})
    t["entries"]["REPAIR"] = {**entry(model_id="one"), "alternatives": [entry("beta", "other"), entry(model_id="third")]}
    return t


def model(failures, classes=("SOURCE_CODE",), t=None, **kw):
    d = route(t or T(), task_type="REPAIR", data_classes=list(classes), failures=failures, **kw)
    return d.model_id, d.escalation


def test_two_failures_of_the_same_class_take_the_next_model():                                        # AT-FR-MR-02 (honest case)
    assert model([]) == ("one", "") == model([F()])
    assert model([F(), F()]) == ("other", "ESCALATED_1")
    assert model([F()] * 3) == ("other", "ESCALATED_1")                 # counted anew for the new model
    assert model([F()] * 4) == ("third", "ESCALATED_2")


def test_only_consecutive_failures_of_one_class_count():                                              # AT-FR-MR-02
    a, b = F("REPAIRABLE"), F("UNKNOWN", "DIAGNOSE")
    assert model([a, b, a, b])[0] == "one" and model([a, b, b])[0] == "other"
    assert model([F(None), F(None)])[0] == "one"


def test_a_diagnosis_that_asks_for_another_model_gets_it_at_once():                                   # LLD C13.10 MODEL_CAPABILITY
    assert model([F("REPEATED_FAILURE", "SWITCH_MODEL_OR_STRATEGY")]) == ("other", "ESCALATED_1")


def test_a_provider_the_data_class_does_not_allow_is_never_used():                                    # AT-FR-MR-02 (NEGATIVE)
    assert model([F(), F()], ["SOURCE_CODE", "SECRET_CODE"]) == ("third", "ESCALATED_1")
    assert model([F()] * 8, ["SECRET_CODE"]) == ("third", "EXHAUSTED")
    only = T(SOURCE_CODE=["anthropic"])
    only["entries"]["REPAIR"]["alternatives"].pop()
    for n in range(9):
        d = route(only, task_type="REPAIR", data_classes=["SOURCE_CODE"], failures=[F()] * n)
        assert (d.provider, d.model_id, d.escalation) == ("anthropic", "one", "EXHAUSTED" if n > 1 else "")
    with pytest.raises(PolicyDenied):
        route(T(SOURCE_CODE=[]), task_type="REPAIR", data_classes=["SOURCE_CODE"], failures=[F(), F()])
    with pytest.raises(PolicyDenied, match="no further model"):
        escalate(only["entries"]["REPAIR"]["alternatives"], failures=[F(), F()], allowed=lambda e: False)


def test_the_diversity_choice_of_a_judge_stays_first():                                               # A-P26-3 with FR-MR-02
    kw = dict(role="verifier", builder_family="one", family_of=lambda e: "one" if e["model_id"] in ("one", "third") else "other")
    assert model([], **kw)[0] == "other" and model([F(), F()], **kw) == ("one", "ESCALATED_1")


# ------------------------------------------------------------------------------------------------ on the run path's model port
def profiles(t):
    import json
    from pathlib import Path
    base = json.loads((Path(__file__).resolve().parents[2] / "asmh/schemas/examples/artifacts/model-profile/valid-full.json").read_text())
    store = ModelProfiles()
    for e in [t["entries"]["REPAIR"], *t["entries"]["REPAIR"]["alternatives"]]:
        doc = {**copy.deepcopy(base), **{k: e[k] for k in ("provider", "model_id", "model_version")}, "structured_output": e["model_id"] != "other"}
        ref = new_id("art")
        e["model_profile"] = {"ref": ref, "digest": store.add(ref, doc)}
    for k in [k for k in t["entries"] if k != "REPAIR"]:
        del t["entries"][k]
    return store


def test_a_model_without_what_the_task_needs_is_passed_over():                                        # LLD C05.1 "and the task's model needs"
    t = T()
    store = profiles(t)
    port = lambda needs: RoutedModels(t, data_classes_of=lambda x: ["SOURCE_CODE"], profiles=store,  # noqa: E731
                                      failures_of=lambda tid: [F(), F()], needs_of=lambda x: needs)
    task = {"id": "tsk_1", "kind": "REPAIR"}
    assert port([]).decision(task).model_id == "other" and port(["STRUCTURED_OUTPUT"]).decision(task).model_id == "third"
    assert port([])(task)[0]["model_id"] == "other"                      # what the run is started with
    assert RoutedModels(t, data_classes_of=lambda x: ["SOURCE_CODE"], profiles=store).decision(task).model_id == "one"


def test_the_failures_are_the_controllers_own_diagnoses():                                            # AT-FR-MR-02 on the event log
    p = world()
    tid = build(p, p.c[1])
    of = diagnosed(p.eng.store)
    book = DiagnosisBook(project_id=p.prj, clock=lambda: "2026-12-12T10:00:00.000Z", engine=p.eng)
    runs = {n: new_id("run") for n in (1, 2)}
    fail = lambda n: FailureFacts(tid, n, f"{n}" * 40, ("TEST_FAILED",), runs[n])                     # noqa: E731
    assert of(tid) == []
    book.record(fail(1))
    book.record(fail(1))                                                 # the same failure, looked at again
    assert len(of(tid)) == 1
    book.record(fail(2))
    seen = of(tid)
    assert len(seen) == 2 and len({f["recovery_class"] for f in seen}) == 1 and seen[0]["recovery_class"]
    assert route(T(), task_type="REPAIR", data_classes=["SOURCE_CODE"], failures=seen).model_id == "other"
    t = p.proj("task", tid)
    p.eng.record_data("task", tid, {"current_diagnosis": {"result": {"recovery_class": "REPAIRABLE"}, "failure_key": "forged"}},
                      expected_version=t.version, project_id=p.prj, actor={"id": "agent-1", "kind": "agent_role"}, note="diagnosis.recorded")
    assert len(of(tid)) == 2                                             # another writer's word is no diagnosis
