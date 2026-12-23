"""Failure-classifier qualification preparation (S1.9.5; FR-VR-08, AT-FR-VR-08; LLD C13.10, C13.26-C13.28).

AT-FR-VR-08 measures the failure classifier on a labelled failure set against an accuracy threshold that was to be
"set in phase 0". Phase 0 set none, so the threshold is an OWNER decision; everything that does not need it is here:

* ``collect_failure_cases(engine, project_id)`` reads the controller's own event log: every diagnosis the verification
  controller recorded (``diagnosis.recorded``) with the failure it was bound to (``last_failure``: observed classes,
  attempt, candidate, run, source). One case per failure key; nothing comes from the caller, the builder or an agent.
* ``labelling_packet(cases)`` is the BLIND packet a human labeller works from: the observed facts and where to look
  (task, run, candidate), never the classifier's class, action or the labels anyone submitted, so the human label is
  independent of what is being measured. The labeller returns ``{case_id: recovery class}``.
* ``labelled_corpus(packet, labels, labeller, ...)`` makes the corpus (format ``asmh-failure-corpus/1``); a label is
  accepted only from a human (never an agent role, a service or the evaluation operator) and only with a K5 recovery
  class. ``load_corpus`` re-checks a corpus file and ``corpus_digest`` names it.
* ``accuracy_report(corpus, threshold_decision=None)`` re-classifies every case with the PRODUCTION rule (the same
  rule_labels + map_diagnosis the DiagnosisBook uses, so a label set the controller recorded is classified exactly as
  it was in production) and reports accuracy, confusion and the UNKNOWN rate. Without an owner threshold decision the
  verdict is DESCRIPTIVE_ONLY. With one, PASS/FAIL is still reported as ``qualifying: false`` unless every case is a
  REAL_RUN case labelled by a human: a synthetic or development corpus never qualifies (no synthetic development
  evidence as qualified evidence). The report names the corpus digest and the classifier version (digest of the
  classification code), so a later code change needs a new report.

Owner decision 9 (approved 2026-12-23, fixed BEFORE any result): the acceptance needs at least
``DECISION_9_MIN_CASES`` (20) REAL failures labelled blind by the owner and an accuracy of at least
``DECISION_9_MIN_ACCURACY`` (0.80). ``accuracy_report`` never calls a smaller corpus qualifying. The acceptance itself
(blind packet, the owner's SIGNED labels, the system answers committed before labelling, the verdict) is
``tools/classifier_accuracy.py``.

``python -m asmh.verify.recovery_qualification report --corpus FILE [--threshold-decision FILE]`` prints the report;
``packet --cases FILE`` writes the blind packet.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import ValidationError, record_digest, thaw
from asmh.schemas import k5
from asmh.verify.diagnosis import map_diagnosis, valid_confidence
from asmh.verify.recovery import classifier_accuracy, rule_labels

CORPUS_FORMAT = "asmh-failure-corpus/1"
PACKET_FORMAT = "asmh-failure-labelling-packet/1"
REPORT_FORMAT = "asmh-failure-classifier-report/1"
CASE_SOURCES = ("REAL_RUN", "SYNTHETIC")
RECOVERY_CLASSES = tuple(k5().schema("common.schema.json")["$defs"]["failureClass"]["enum"])   # = diagnosis recovery_class
DIAGNOSIS_NOTE = "diagnosis.recorded"
EVAL_OPERATOR_IDS = frozenset({"asmh-eval-operator"})
# owner decision 9 (2026-12-23, "Approve all ten"): fixed before any result was seen; never lowered by a caller
DECISION_9_MIN_CASES = 20
DECISION_9_MIN_ACCURACY = 0.80
DECISION_9_REF = "owner decision 9 (approved 2026-12-23): >= 80% correct on >= 20 real failures labelled blind"
_CODE = Path(__file__).resolve().parent
CLASSIFIER_SOURCES = ("recovery.py", "diagnosis.py", "run_failures.py", "recovery_qualification.py")


def classifier_version() -> str:
    """Digest of the code that classifies a failure (rule table, diagnosis mapping, run-failure labels, this rule)."""
    h = hashlib.sha256()
    for name in CLASSIFIER_SOURCES:
        h.update(name.encode() + b"\0" + (_CODE / name).read_bytes() + b"\0")
    return "asmh-failure-classifier@sha256:" + h.hexdigest()


# ------------------------------------------------------------------ 1. cases from the controller's own record
def collect_failure_cases(engine: Any, project_id: str) -> list[dict]:
    """Every failure the verification controller diagnosed in the project, from the event log (history included, not
    only each task's current diagnosis). Ordered by first occurrence; one case per failure key."""
    seen: dict[str, dict] = {}
    for ev in engine.store.iter_events():
        e = ev.as_dict()
        if e.get("project_id") != project_id:
            continue
        pl = thaw(ev.payload) or {}                                 # cp23 B1: the opened payload
        proj = pl.get("projection") or {}
        if pl.get("note") != DIAGNOSIS_NOTE or proj.get("entity_type") != "task":
            continue
        data = proj.get("data") or {}
        cd = data.get("current_diagnosis") or {}
        key = cd.get("failure_key")
        if not key or key in seen:
            continue
        lf = data.get("last_failure") if isinstance(data.get("last_failure"), Mapping) else {}
        bound = lf.get("key") == key
        seen[key] = {
            "case_id": "case_" + str(key).split(":")[-1][:24],
            "failure_key": key, "source": "REAL_RUN", "project_id": project_id, "task_id": proj.get("entity_id"),
            "task_kind": data.get("kind"), "event_id": e.get("id"),
            "attempt": lf.get("attempt") if bound else None, "run_id": lf.get("run_id") if bound else None,
            "candidate": lf.get("candidate") if bound else None,
            "failure_source": lf.get("source") if bound else None,
            # the classifier's INPUT (what production classified) ...
            "input": {"observed_failures": sorted(str(x) for x in (lf.get("observed") or [])) if bound else [],
                      "labels": [dict(l) for l in cd.get("labels") or [] if isinstance(l, Mapping)
                                 and l.get("source") != "RULE"],
                      "classifier_calibrated": bool(cd.get("classifier_calibrated"))},
            # ... and what production decided (kept out of the labelling packet)
            "recorded": {"recovery_class": (cd.get("result") or {}).get("recovery_class"),
                         "recovery_action": (cd.get("result") or {}).get("recovery_action")},
            "bound_to_failure": bound}
    return list(seen.values())


def classify(case_input: Mapping) -> str:
    """The production classification of a recorded failure: RULE labels from the controller-observed classes plus the
    submitted labels as recorded (their source was fixed at submission), mapped by the diagnosis table."""
    labels = [dict(l) for l in case_input.get("labels") or [] if isinstance(l, Mapping)]
    labels += rule_labels(case_input.get("observed_failures") or [])
    return map_diagnosis(labels, classifier_calibrated=bool(case_input.get("classifier_calibrated")))["recovery_class"]


# ------------------------------------------------------------------ 2. blind labelling packet
def labelling_packet(cases: Iterable[Mapping]) -> dict:
    """What a human labeller sees: observed facts and references only. The classifier's class and action and every
    submitted label are left out (blind), so the label does not echo the system under measurement."""
    rows = []
    for c in cases:
        rows.append({"case_id": c["case_id"], "source": c.get("source", "REAL_RUN"), "project_id": c.get("project_id"),
                     "task_id": c.get("task_id"), "task_kind": c.get("task_kind"), "run_id": c.get("run_id"),
                     "candidate": c.get("candidate"), "attempt": c.get("attempt"),
                     "failure_source": c.get("failure_source"),
                     "observed_failures": list((c.get("input") or {}).get("observed_failures") or [])})
    if len({r["case_id"] for r in rows}) != len(rows):
        raise ValidationError("labelling packet: duplicate case ids")
    return {"format": PACKET_FORMAT, "allowed_classes": list(RECOVERY_CLASSES), "cases": rows,
            "instructions": "Inspect each failed run (task, run, candidate) and give the recovery class the failure "
                            "really needed. Do not consult the system's diagnosis. Answer {case_id: class}."}


# ------------------------------------------------------------------ 3. the labelled corpus
def _labeller_problem(labeller: Any) -> str | None:
    if not isinstance(labeller, Mapping) or not labeller.get("id"):
        return "a label needs its labeller"
    if labeller.get("kind") != "human" or str(labeller.get("id")) in EVAL_OPERATOR_IDS:
        return f"{labeller.get('kind')}:{labeller.get('id')} may not label failures (a human labels; never an agent, " \
               "a service or the evaluation operator)"
    return None


def labelled_corpus(corpus_id: str, cases: Iterable[Mapping], labels: Mapping[str, str], labeller: Mapping) -> dict:
    """The corpus from the collected cases (classifier inputs kept) and one human's labels. A case without a label is
    left out (and counted), an unknown class or a non-human labeller is refused."""
    why = _labeller_problem(labeller)
    if why:
        raise ValidationError(why)
    out, unlabelled = [], 0
    for c in cases:
        lab = labels.get(c["case_id"])
        if lab is None:
            unlabelled += 1
            continue
        if lab not in RECOVERY_CLASSES:
            raise ValidationError(f"case {c['case_id']}: {lab!r} is not a recovery class")
        out.append({"case_id": c["case_id"], "source": c.get("source", "REAL_RUN"),
                    "refs": {k: c.get(k) for k in ("project_id", "task_id", "run_id", "candidate", "failure_key")},
                    "input": thaw(c["input"]), "expected_class": lab, "labelled_by": dict(labeller)})
    stray = set(labels) - {c["case_id"] for c in out}
    if stray:
        raise ValidationError(f"labels for unknown cases: {sorted(stray)[:5]}")
    corpus = {"format": CORPUS_FORMAT, "id": corpus_id, "cases": out, "unlabelled": unlabelled}
    load_corpus(corpus)
    return corpus


def load_corpus(corpus: Mapping) -> dict:
    """Re-check a corpus (e.g. read back from a file): format, unique cases, known sources and classes, human labellers,
    classifier input present. Raises ValidationError on the first problem."""
    if corpus.get("format") != CORPUS_FORMAT or not corpus.get("id"):
        raise ValidationError(f"not a failure corpus ({CORPUS_FORMAT}) with an id")
    cases = corpus.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValidationError("an empty failure corpus measures nothing")
    ids = set()
    for c in cases:
        if not isinstance(c, Mapping) or not c.get("case_id") or c["case_id"] in ids:
            raise ValidationError(f"corpus case without an id or duplicated: {c!r:.80}")
        ids.add(c["case_id"])
        if c.get("source") not in CASE_SOURCES:
            raise ValidationError(f"case {c['case_id']}: source must be one of {CASE_SOURCES}")
        if c.get("expected_class") not in RECOVERY_CLASSES:
            raise ValidationError(f"case {c['case_id']}: expected_class {c.get('expected_class')!r} unknown")
        why = _labeller_problem(c.get("labelled_by"))
        if why:
            raise ValidationError(f"case {c['case_id']}: {why}")
        inp = c.get("input")
        if not isinstance(inp, Mapping) or not isinstance(inp.get("observed_failures"), list):
            raise ValidationError(f"case {c['case_id']}: no classifier input")
    return dict(corpus)


def corpus_digest(corpus: Mapping) -> str:
    return record_digest(dict(corpus))


# ------------------------------------------------------------------ 4. the report
def _threshold_of(decision: Mapping | None) -> tuple[float | None, list[str]]:
    if decision is None:
        return None, ["no owner-approved accuracy threshold (AT-FR-VR-08 was not set in phase 0): owner decision"]
    t = decision.get("threshold")
    who = decision.get("approved_by") or {}
    problems = []
    if not (valid_confidence(t) and t > 0):
        problems.append("threshold decision: threshold must be a number in (0, 1]")
    if not isinstance(who, Mapping) or who.get("kind") != "human" or not who.get("id"):
        problems.append("threshold decision: approved_by must be a human (the owner)")
    if not decision.get("decision_ref"):
        problems.append("threshold decision: decision_ref (the owner's recorded decision) is missing")
    return (float(t) if not problems else None), problems


def accuracy_report(corpus: Mapping, *, threshold_decision: Mapping | None = None,
                    classify_fn: Callable[[Mapping], str] = classify) -> dict:
    corpus = load_corpus(corpus)
    threshold, problems = _threshold_of(threshold_decision)
    cases = [{"input": c["input"], "expected_class": c["expected_class"]} for c in corpus["cases"]]
    r = classifier_accuracy(cases, classify_fn, threshold=threshold)
    synthetic = sum(1 for c in corpus["cases"] if c["source"] != "REAL_RUN")
    if synthetic:
        problems.append(f"{synthetic} case(s) are SYNTHETIC: a synthetic or development corpus never qualifies")
    real = r.n - synthetic
    if threshold is not None and real < DECISION_9_MIN_CASES:
        problems.append(f"{real} REAL labelled case(s): {DECISION_9_REF} needs at least {DECISION_9_MIN_CASES} "
                        "(never qualifying below it)")
    per_class = {k: {"n": sum(v.values()), "correct": v.get(k, 0)} for k, v in sorted(r.confusion.items())}
    return {"format": REPORT_FORMAT, "corpus": {"id": corpus["id"], "digest": corpus_digest(corpus),
                                                "cases": r.n, "unlabelled": corpus.get("unlabelled", 0),
                                                "synthetic": synthetic},
            "classifier_version": classifier_version(), "n": r.n, "correct": r.correct,
            "accuracy": round(r.accuracy, 6), "unknown": r.unknown, "unknown_rate": round(r.unknown / r.n, 6),
            "confusion": r.confusion, "per_class": per_class, "threshold": r.threshold,
            "threshold_decision": dict(threshold_decision) if threshold_decision else None,
            "verdict": r.verdict, "qualifying": r.verdict in ("PASS", "FAIL") and not problems,
            "problems": problems}


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m asmh.verify.recovery_qualification")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("report")
    r.add_argument("--corpus", required=True)
    r.add_argument("--threshold-decision")
    p = sub.add_parser("packet")
    p.add_argument("--cases", required=True, help="JSON list from collect_failure_cases")
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "packet":
        cases = json.loads(Path(a.cases).read_text(encoding="utf-8"))
        Path(a.out).write_text(json.dumps(labelling_packet(cases), indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return 0
    corpus = json.loads(Path(a.corpus).read_text(encoding="utf-8"))
    dec = json.loads(Path(a.threshold_decision).read_text(encoding="utf-8")) if a.threshold_decision else None
    rep = accuracy_report(corpus, threshold_decision=dec)
    print(json.dumps(rep, indent=1, sort_keys=True))
    return 0 if rep["verdict"] in ("DESCRIPTIVE_ONLY", "PASS") else 1


if __name__ == "__main__":
    sys.exit(_main())
