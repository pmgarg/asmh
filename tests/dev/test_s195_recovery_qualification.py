"""S1.9.5 qualification preparation (FR-VR-08, AT-FR-VR-08): the failure classifier's accuracy measured on REAL
recorded failures labelled blind by a human, without the owner threshold that phase 0 never set.

The cases come from the controller's own event log (every diagnosis, not only each task's current one) on A's composed
control plane with C's real run path (RunPlatform, as in A's CP19-01 recovery drill). The labelling packet hides what
the classifier decided; only a human may label; the report re-classifies with the production rule, names the corpus
digest and the classifier version, stays DESCRIPTIVE_ONLY without an owner threshold decision and never qualifies a
synthetic corpus."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import ValidationError
from asmh.verify.recovery_qualification import (CORPUS_FORMAT, RECOVERY_CLASSES, _main, accuracy_report, classify,
                                                collect_failure_cases, corpus_digest, labelled_corpus,
                                                labelling_packet, load_corpus)
from tests.dev.test_cp19_run_failure_diagnosis import diagnose, fail, plat  # noqa: F401
from tests.dev.test_cp19_run_failure_diagnosis import SCHED
from tests.dev import test_runflow as R

QA = {"id": "quinn", "kind": "human"}
OWNER_T = {"threshold": 0.8, "approved_by": {"id": "prateek", "kind": "human"}, "decision_ref": "card:test"}


def _two_failures(p):
    """Two real failed runs of one task: OUTPUT_INVALID (RETRY), then an unlabelled class (UNKNOWN)."""
    impl, run, _ = R.started(p)
    fail(p, impl, run, "OUTPUT_INVALID")
    diagnose(p)
    p.fire("task", impl, "T14", SCHED)
    for _ in range(3):
        p.clock.advance(days=1)
        p.tick()
        if p.state("task", impl) == "LEASED":
            break
    run2 = p.proj("task", impl).data["current_run_id"]
    p.launcher.launch(run2)
    p.cp.dispatcher.drain()
    p.tokens["wl-" + run2] = run2
    fail(p, impl, run2, "LOCAL_DEFECT")
    diagnose(p)
    return impl, run, run2


def test_cases_are_every_recorded_diagnosis_from_the_event_log_and_classify_reproduces_production(plat):
    impl, run, run2 = _two_failures(plat)
    cases = collect_failure_cases(plat.eng, plat.prj)
    assert [(c["task_id"], c["run_id"], c["input"]["observed_failures"], c["recorded"]["recovery_class"])
            for c in cases] == [(impl, run, ["run:OUTPUT_INVALID"], "OUTPUT_INVALID"),
                                (impl, run2, ["run:LOCAL_DEFECT"], "UNKNOWN")]     # history, not only the current one
    assert all(c["bound_to_failure"] and c["source"] == "REAL_RUN" and c["failure_source"] == "run" for c in cases)
    assert [classify(c["input"]) for c in cases] == [c["recorded"]["recovery_class"] for c in cases]
    assert collect_failure_cases(plat.eng, "prj_01J00000000000000000000000") == []       # other project: nothing


def test_the_packet_is_blind_and_only_a_human_labels_with_a_known_class(plat):
    _two_failures(plat)
    cases = collect_failure_cases(plat.eng, plat.prj)
    pk = labelling_packet(cases)
    text = json.dumps(pk)
    assert "recovery_class" not in text and "recorded" not in text and "labels" not in text
    assert pk["allowed_classes"] == list(RECOVERY_CLASSES) and len(pk["cases"]) == 2
    ids = [c["case_id"] for c in cases]
    for who in ({"id": "builder", "kind": "agent_role"}, {"id": "asmh-verification-controller", "kind": "service"},
                {"id": "asmh-eval-operator", "kind": "human"}, {"id": "", "kind": "human"}, None):
        with pytest.raises(ValidationError):
            labelled_corpus("c1", cases, {ids[0]: "OUTPUT_INVALID"}, who)
    with pytest.raises(ValidationError, match="not a recovery class"):
        labelled_corpus("c1", cases, {ids[0]: "RETRY"}, QA)
    with pytest.raises(ValidationError, match="unknown cases"):
        labelled_corpus("c1", cases, {ids[0]: "OUTPUT_INVALID", "case_x": "LOCAL_DEFECT"}, QA)
    c = labelled_corpus("c1", cases, {ids[0]: "OUTPUT_INVALID"}, QA)
    assert c["format"] == CORPUS_FORMAT and c["unlabelled"] == 1 and len(c["cases"]) == 1


def test_the_report_is_descriptive_without_an_owner_threshold_and_never_qualifies_synthetic_cases(plat, tmp_path,
                                                                                                    capsys):
    _two_failures(plat)
    cases = collect_failure_cases(plat.eng, plat.prj)
    ids = [c["case_id"] for c in cases]
    # the human says the second failure (a local defect the run reported) needed a repair: the classifier said UNKNOWN
    corpus = labelled_corpus("c1", cases, {ids[0]: "OUTPUT_INVALID", ids[1]: "LOCAL_DEFECT"}, QA)
    r = accuracy_report(corpus)
    assert (r["n"], r["correct"], r["unknown"], r["verdict"], r["qualifying"]) == (2, 1, 1, "DESCRIPTIVE_ONLY", False)
    assert r["confusion"] == {"OUTPUT_INVALID": {"OUTPUT_INVALID": 1}, "LOCAL_DEFECT": {"UNKNOWN": 1}}
    assert r["corpus"]["digest"] == corpus_digest(corpus) and r["classifier_version"].startswith("asmh-failure-")
    assert "owner decision" in r["problems"][0]
    t = accuracy_report(corpus, threshold_decision=OWNER_T)
    # owner decision 9 (cp30 D6): 0.5 < 0.8 is a FAIL, but 2 real cases are below the 20 the decision needs: never
    # qualifying (before: ("FAIL", True, []))
    assert (t["verdict"], t["qualifying"]) == ("FAIL", False) and "at least 20" in t["problems"][0], t["problems"]
    assert accuracy_report(corpus, threshold_decision=dict(OWNER_T, threshold=0.5))["verdict"] == "PASS"
    for bad in ({**OWNER_T, "approved_by": {"id": "builder", "kind": "agent_role"}}, {**OWNER_T, "decision_ref": ""},
                {**OWNER_T, "threshold": 1.5}):
        b = accuracy_report(corpus, threshold_decision=bad)
        assert b["verdict"] == "DESCRIPTIVE_ONLY" and not b["qualifying"]
    syn = dict(corpus, cases=[dict(corpus["cases"][0], source="SYNTHETIC"), corpus["cases"][1]])
    s = accuracy_report(syn, threshold_decision=dict(OWNER_T, threshold=0.5))
    assert s["verdict"] == "PASS" and s["qualifying"] is False and "SYNTHETIC" in s["problems"][0]
    # the CLI reads the same files (exit 0 descriptive, 1 FAIL)
    f = tmp_path / "corpus.json"
    f.write_text(json.dumps(corpus))
    d = tmp_path / "t.json"
    d.write_text(json.dumps(OWNER_T))
    assert _main(["report", "--corpus", str(f)]) == 0
    assert _main(["report", "--corpus", str(f), "--threshold-decision", str(d)]) == 1
    capsys.readouterr()


def test_a_tampered_or_empty_corpus_is_refused():
    base = {"format": CORPUS_FORMAT, "id": "c", "cases": [
        {"case_id": "a", "source": "REAL_RUN", "input": {"observed_failures": []}, "expected_class": "UNKNOWN",
         "labelled_by": QA}]}
    assert load_corpus(base)
    for bad in (dict(base, cases=[]), dict(base, format="x"),
                dict(base, cases=[dict(base["cases"][0], expected_class="RETRY")]),
                dict(base, cases=[dict(base["cases"][0], source="DEV")]),
                dict(base, cases=[dict(base["cases"][0], labelled_by={"id": "x", "kind": "agent_role"})]),
                dict(base, cases=[base["cases"][0], base["cases"][0]]),
                dict(base, cases=[dict(base["cases"][0], input={})])):
        with pytest.raises(ValidationError):
            accuracy_report(bad)
