"""Diagnosis over several trajectories and over tasks (LLD C17.8; FR-EV-16; P22 AHE, P23, P25 MAST; story S8.2.1).

* `diagnose_task`: one task, all its trials. Every signal is counted in failed and in passed trials and cites the spans that show it. A signal of
  one failed trial is STOCHASTIC, never a cause.
* `cluster_failures`: the benchmark's overview. A cause is established when it RECURS within a task and is more frequent among failed than
  among passed trials of the tasks; otherwise its root cause is UNKNOWN, and a person looks at it (never a repair of a guessed cause).
* `label_accuracy`: against independent people's labels. Agents' labels are reported apart and by that name; they establish no accuracy.

A signal is a label of the controller's diagnosis (C13.10) or an occasion that the controller's record of the calls shows (observe.behaviours).
A classifier's label counts only while the classifier is calibrated, as in C13.10."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.evals.optimiser.control_map import Harness
from asmh.evals.optimiser.observe import Seen, behaviours
from asmh.evals.reviewers import LABELLER, ReviewerTrust
from asmh.verify.api import wilson_upper

RECUR = 2                                       # failed trials of ONE task that show the same signal
OUTCOMES = ("PASS", "FAIL", "ABORTED")
ROOT_CAUSE = {
    "MISSING_CONTEXT": "CONTEXT_FAILURE", "FM-1.4": "CONTEXT_FAILURE", "SPEC_AMBIGUITY": "MISSING_INFORMATION", "FM-2.2": "MISSING_INFORMATION",
    "MODEL_CAPABILITY": "MODEL_CAPABILITY", "VERIFIER_ERROR": "VERIFICATION_LIMITATION", "SCHEMA_INVALID": "TOOL_LIMITATION",
    "FM-1.3": "HARNESS_DEFECT", "FM-1.5": "HARNESS_DEFECT", "FM-3.1": "HARNESS_DEFECT", "FM-3.2": "HARNESS_DEFECT", "FM-3.3": "HARNESS_DEFECT"}
# What the harness could have said and did not: each is an occasion of the reminder rules (FR-CX-04)
HARNESS_OCCASIONS = ("EDIT_WITHOUT_TEST", "SHALLOW_VALIDATION", "PROXY_VALIDATOR", "BENCHMARK_WITHOUT_GOLDEN")
CAUSES = tuple(sorted({*ROOT_CAUSE.values(), "UNKNOWN"}))


@dataclass(frozen=True)
class Trajectory:
    """One trial of one task, graded and observed by the evaluation service."""
    task_id: str
    trial: int
    set: str
    outcome: str
    seen: Seen

    def __post_init__(self):
        if self.outcome not in OUTCOMES:
            raise ValidationError(f"outcome is one of {OUTCOMES}")

    @property
    def key(self) -> str:
        return f"{self.task_id}#{self.trial}"


def _signals(t: Trajectory, harness: Harness) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for x in t.seen.labels:
        if x["source"] == "LLM_CLASSIFIER" and not x.get("classifier_calibrated") or x["source"] == "HUMAN" and x["confidence"] < 0.7 or not x["evidence"]:
            continue
        out.setdefault(f"label:{x['label']}", []).append({"evidence": list(x["evidence"]), "span_digest": record_digest(list(x["evidence"]))})
    for name, spans in behaviours(t.seen, harness).items():
        out[f"behaviour:{name}"] = spans
    return out


def root_cause_of(signal: str) -> str:
    kind, _, name = signal.partition(":")
    return ROOT_CAUSE.get(name, "UNKNOWN") if kind == "label" else "HARNESS_DEFECT" if name in HARNESS_OCCASIONS else "UNKNOWN"


def diagnose_task(trajectories: Sequence[Trajectory], harness: Harness) -> dict[str, Any]:
    """The report of one task. Trials that the infrastructure ended are counted and left out: they say nothing about the harness."""
    if not trajectories or len({t.task_id for t in trajectories}) != 1:
        raise ValidationError("a report is about the trials of one task")
    if len({t.trial for t in trajectories}) != len(trajectories):
        raise ValidationError("a trial is given twice")
    counted = [t for t in trajectories if t.outcome != "ABORTED"]
    found = {t.key: _signals(t, harness) for t in counted}
    causes = []
    for signal in sorted({s for f in found.values() for s in f}):
        failed = [t for t in counted if t.outcome == "FAIL" and signal in found[t.key]]
        passed = [t for t in counted if t.outcome == "PASS" and signal in found[t.key]]
        if not failed:
            continue
        causes.append({"signal": signal, "candidate_cause": root_cause_of(signal), "status": "RECURRING" if len(failed) >= RECUR else "STOCHASTIC",
                       "failed": len(failed), "passed": len(passed),
                       "spans": [{"trial": t.trial, "trace_ref": t.seen.trace_ref, "trace_digest": t.seen.digest(), **s} for t in failed for s in found[t.key][signal][:1]]})
    return {"task_id": trajectories[0].task_id, "set": trajectories[0].set, "trials": {o: sum(t.outcome == o for t in trajectories) for o in OUTCOMES}, "causes": causes,
            "shown": {s: sum(s in f for k, f in found.items() if next(t for t in counted if t.key == k).outcome == "PASS") for s in sorted({s for f in found.values() for s in f})}}


def cluster_failures(reports: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Recurring failures across tasks, the most widespread first. `status`: ESTABLISHED, or why the root cause stays UNKNOWN."""
    if len({r["task_id"] for r in reports}) != len(reports):
        raise ValidationError("one report per task")
    n_failed, n_passed = (sum(r["trials"][k] for r in reports) for k in ("FAIL", "PASS"))
    out = []
    for signal in sorted({c["signal"] for r in reports for c in r["causes"]}):
        rows = [(r, c) for r in reports for c in r["causes"] if c["signal"] == signal]
        failed, passed = sum(c["failed"] for _, c in rows), sum(r["shown"].get(signal, 0) for r in reports)
        recurring = [r["task_id"] for r, c in rows if c["status"] == "RECURRING"]
        rates = (failed / n_failed, passed / n_passed if n_passed else None)
        if not recurring:
            status = "STOCHASTIC"
        elif rates[1] is None:
            status = "NO_PASSING_TRIAL_TO_COMPARE"
        elif rates[0] <= rates[1]:
            status = "NOT_MORE_FREQUENT_IN_FAILURES"
        else:
            status = "ESTABLISHED" if root_cause_of(signal) != "UNKNOWN" else "SYMPTOM"
        out.append({"signal": signal, "status": status, "root_cause": root_cause_of(signal) if status == "ESTABLISHED" else "UNKNOWN",
                    "tasks": sorted(r["task_id"] for r, _ in rows), "recurring_tasks": sorted(recurring), "failed_trials": failed, "passed_trials": passed,
                    "rate_failed": round(rates[0], 4), "rate_passed": None if rates[1] is None else round(rates[1], 4),
                    "spans": [{"task_id": r["task_id"], **s} for r, c in rows for s in c["spans"]]})
    return sorted(out, key=lambda c: (c["status"] != "ESTABLISHED", -len(c["recurring_tasks"]), -c["failed_trials"], c["signal"]))


def family_facts(reports: Sequence[Mapping[str, Any]]) -> dict[str, bool]:
    """A-P08-1: headroom (the current harness fails some of it) and granular feedback (most failed trials say more than that they failed)."""
    failed = sum(r["trials"]["FAIL"] for r in reports)
    telling = sum(min(r["trials"]["FAIL"], max((c["failed"] for c in r["causes"]), default=0)) for r in reports)
    return {"headroom": failed > 0, "granular_feedback": failed > 0 and telling * 2 > failed}


def failure_reduction(before: Sequence[Mapping[str, Any]], after: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, float]]:
    """C17.8: how often each recurring failure came up per counted trial, before and after a change."""
    def rates(reports: Sequence[Mapping[str, Any]]) -> dict[str, float]:
        n = sum(r["trials"]["FAIL"] + r["trials"]["PASS"] for r in reports)
        return {c["signal"]: c["failed_trials"] / n for c in cluster_failures(reports)} if n else {}
    was, now = rates(before), rates(after)
    return {s: {"before": round(was.get(s, 0.0), 4), "after": round(now.get(s, 0.0), 4), "reduction": round(was.get(s, 0.0) - now.get(s, 0.0), 4)} for s in sorted({*was, *now})}


# ------------------------------------------------------------------------------------------------ accuracy
def diagnosed_causes(clusters: Iterable[Mapping[str, Any]]) -> tuple[dict[str, str], dict[str, str]]:
    """({trace digest: root cause}, {trace digest: task}) of the failed trials of some diagnoses, as a labeller is asked about them. A trial with
    several recurring failures has the cause of the first one, which is the one that the optimiser acts on."""
    causes: dict[str, str] = {}
    tasks: dict[str, str] = {}
    for c in clusters:
        for s in c["spans"]:
            causes.setdefault(s["trace_digest"], c["root_cause"])
            tasks[s["trace_digest"]] = s["task_id"]
    return causes, tasks


def label_body(task_id: str, trace_digest: str, root_cause: str) -> dict[str, str]:
    """What a person signs about one failed trial: the trace they read and the cause they give."""
    return {"statement": "asmh-failure-cause-label/1", "task_id": task_id, "trace_digest": trace_digest, "root_cause": root_cause}


def label_accuracy(diagnosed: Mapping[str, str], labels: Sequence[Mapping[str, Any]], *, trust: ReviewerTrust | None, tasks: Mapping[str, str],
                   authors: Iterable[str] = ()) -> dict[str, Any]:
    """`diagnosed`: trace digest -> root cause of our diagnosis; `tasks`: trace digest -> task id. A label: {trace_digest, root_cause, by, kind}
    with kind AGENT, or kind HUMAN with {key_id, signature} of a registered LABELLER who is none of `authors` (who wrote or chose the examples)."""
    rows: dict[str, dict[str, str]] = {"HUMAN": {}, "AGENT": {}}
    refused = []
    for x in labels:
        digest, cause = x.get("trace_digest"), x.get("root_cause")
        if digest not in diagnosed or cause not in CAUSES or x.get("kind") not in rows:
            refused.append(f"{x.get('by')}: not a label of a diagnosed failure")
            continue
        if x["kind"] == "HUMAN":
            try:
                if trust is None or x["by"] in set(authors):
                    raise PolicyDenied("not independent, or nobody can check the signature")
                trust.verify(x["by"], LABELLER, x.get("key_id") or "", label_body(tasks[digest], digest, cause), x.get("signature"), "failure label")
            except PolicyDenied as e:
                refused.append(f"{x.get('by')}: {e}")
                continue
        if rows[x["kind"]].setdefault(digest, cause) != cause:
            rows[x["kind"]][digest] = "DISPUTED"

    def compare(given: Mapping[str, str]) -> dict[str, Any]:
        agreed = {d: c for d, c in given.items() if c != "DISPUTED"}
        right = sum(diagnosed[d] == c for d, c in agreed.items())
        out: dict[str, Any] = {"n": len(agreed), "right": right, "disputed": len(given) - len(agreed), "of": len(diagnosed)}
        if agreed:
            low, high = 1 - wilson_upper(len(agreed) - right, len(agreed)), wilson_upper(right, len(agreed))
            out |= {"accuracy": round(right / len(agreed), 4), "ci95": [round(low, 4), round(high, 4)],
                    "wrong": sorted({f"{diagnosed[d]} for {c}" for d, c in agreed.items() if diagnosed[d] != c})}
        return out
    human = compare(rows["HUMAN"])
    return {"against_people": {"status": "MEASURED" if human["n"] else "NOT_ESTABLISHED", **human},
            "against_agents": {"status": "ADVISORY", "note": "answers of agents, not independent human labels; they establish no accuracy", **compare(rows["AGENT"])},
            "refused": refused}
