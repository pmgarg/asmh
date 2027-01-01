"""Diagnosis over several trajectories and over tasks (LLD C17.8; FR-EV-16; P22 AHE, P23, P25 MAST; story S8.2.1).

* `diagnose_task`: one task, all its trials. Every signal is counted in failed and in passed trials and cites the spans that show it. A signal of
  one failed trial is STOCHASTIC, never a cause.
* `cluster_failures`: the benchmark's overview. A cause is established when it RECURS within a task and is more frequent among failed than
  among passed trials of the tasks; otherwise its root cause is UNKNOWN, and a person looks at it (never a repair of a guessed cause).
* `label_accuracy`: against the labels of two independent people for each failure. Agents' labels are reported apart and by that name; they establish no accuracy.

A signal is a label of the controller's diagnosis (C13.10) or an occasion that the controller's record of the calls shows (observe.behaviours).
A classifier's label counts only while the classifier is calibrated, as in C13.10."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, one_person, record_digest
from asmh.evals.optimiser.control_map import Harness
from asmh.evals.optimiser.observe import Seen, behaviours
from asmh.evals.reviewers import LABELLER, ReviewerTrust
from asmh.verify.api import person_of, wilson_upper

RECUR = 2                                       # failed trials of ONE task that show the same signal
LABELLERS = 2                                   # independent people who label a failure before it counts (CR-0180 point 6)
ROLES = {"written_by": "wrote this task", "tests_reviewed_by": "reviewed its tests", "review_signed_by": "signed that review"}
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


def _names_of(entries: Iterable[Mapping[str, Any]], names: Iterable[Any]) -> set[str]:
    """Every name under which the register knows whoever goes by one of `names`, those names included: the identities of all keys they ever had and the
    person behind them, followed until nothing new is found. Each as `one_person` writes it."""
    out = {one_person(n) for n in names} - {""}
    pairs = [{one_person(e["identity"]), person_of(e)} for e in entries if person_of(e)]
    while more := set().union(*(p for p in pairs if p & out)) - out:
        out |= more
    return out


def _people(labels: Sequence[Mapping[str, Any]], diagnosed: Mapping[str, str], tasks: Mapping[str, str], trust: ReviewerTrust | None,
            authors: Mapping[str, Sequence[Mapping[str, Any]]]) -> tuple[dict[str, dict[str, str]], list[str]]:
    """({trace digest: {person: cause}}, refusals). A label counts with the signature of a registered LABELLER, and the register has to say which
    person holds that key: two keys of one person are one labeller."""
    entries = trust.register.entries if trust is not None else []
    registered = {person_of(e) for e in entries} - {""}

    def contributed(digest: str) -> set[str]:
        """The stated names of everybody who wrote the task of this failure, reviewed its tests or signed that review. An agent or a service counts only with the people
        behind it. Each of these people is looked up in the register, by whatever name they were stated; one it does not know, and nobody is shown to be another."""
        rows = authors.get(digest) or ()
        out: set[str] = set()
        for r in rows:
            for role, what in ROLES.items():
                who = r.get(role) or ()
                if not who and role != "review_signed_by":
                    raise PolicyDenied(f"the records do not say who {what}, so nobody is shown to be independent of them")
                for x in who:
                    people = x.get("people") or ([x["id"]] if x["kind"] == "human" else [])
                    unknown = [n for n in people if not _names_of(entries, [n]) & registered]
                    if unknown or not people:
                        raise PolicyDenied(f"the records and the register do not say which person {what} ({', '.join(unknown) or x['id']}), so nobody is shown to be independent of them")
                    out |= {one_person(n) for n in (x["id"], *people)}
        if not rows:
            raise PolicyDenied("the records do not say who contributed to this task, so nobody is shown to be independent of them")
        return out
    out: dict[str, dict[str, str]] = {}
    refused, twice = [], set()
    for x in labels:
        digest, cause, by = x["trace_digest"], x["root_cause"], x.get("by")
        try:
            if trust is None:
                raise PolicyDenied("nobody can check the signature")
            trust.verify(by, LABELLER, x.get("key_id") or "", label_body(tasks[digest], digest, cause), x.get("signature"), "failure label")
            person = person_of(trust.register.find(by, LABELLER, x["key_id"]))
            if not person:
                raise PolicyDenied("the register does not say which person holds this key (the owner adds 'person' to the entry)")
            mine = _names_of(entries, [by, person])            # every name of the labeller, so it does not matter by which one a contributor was stated
            person = min(mine & registered)                    # two names of one person are one labeller
            if mine & contributed(digest):
                raise PolicyDenied("whoever wrote a task, reviewed its tests or signed that review does not label its failures")
        except PolicyDenied as e:
            refused.append(f"{by}: {e}")
            continue
        if out.setdefault(digest, {}).setdefault(person, cause) != cause:
            twice.add((digest, person))
    for digest, person in twice:
        del out[digest][person]
        refused.append(f"{person}: two different causes for the same failure")
    return out, refused


def _compared(diagnosed: Mapping[str, str], agreed: Mapping[str, str]) -> dict[str, Any]:
    n, right = len(agreed), sum(diagnosed[d] == c for d, c in agreed.items())
    if not n:
        return {"n": 0, "right": 0}
    low, high = 1 - wilson_upper(n - right, n), wilson_upper(right, n)
    return {"n": n, "right": right, "accuracy": round(right / n, 4), "ci95": [round(low, 4), round(high, 4)],
            "wrong": sorted({f"{diagnosed[d]} for {c}" for d, c in agreed.items() if diagnosed[d] != c})}


def label_accuracy(diagnosed: Mapping[str, str], labels: Sequence[Mapping[str, Any]], *, trust: ReviewerTrust | None, tasks: Mapping[str, str],
                   authors: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, Any]:
    """`diagnosed`: trace digest -> root cause of our diagnosis; `tasks`: trace digest -> task id; `authors`: trace digest -> [{"written_by", "tests_reviewed_by",
    "review_signed_by"}] of that task, each a list of {"id", "kind", "people"}, as the evaluation service signed them and as the owner registered them. A label: {trace_digest, root_cause, by, kind}
    with kind AGENT, or kind HUMAN with {key_id, signature}. Against people a failure counts only when LABELLERS different independent people labelled
    it and gave the same cause. Coverage and disagreement stand beside the number; until such a failure exists the accuracy is NOT_ESTABLISHED."""
    known = [x for x in labels if x.get("trace_digest") in diagnosed and x.get("root_cause") in CAUSES and x.get("kind") in ("HUMAN", "AGENT")]
    refused = [f"{x.get('by')}: not a label of a diagnosed failure" for x in labels if x not in known]
    people, more = _people([x for x in known if x["kind"] == "HUMAN"], diagnosed, tasks, trust, authors)
    enough = {d: set(given.values()) for d, given in people.items() if len(given) >= LABELLERS}
    agreed = {d: next(iter(c)) for d, c in enough.items() if len(c) == 1}
    got = _compared(diagnosed, agreed)
    human = {**(got if agreed else {"n": 0}), "status": "MEASURED" if agreed else "NOT_ESTABLISHED",
             "labellers": sorted({p for given in people.values() for p in given}), "labellers_needed": LABELLERS,
             "coverage": {"diagnosed": len(diagnosed), "labelled": sum(bool(g) for g in people.values()), "labelled_by_enough": len(enough),
                          "share": round(len(enough) / len(diagnosed), 4) if diagnosed else 0.0},
             "disagreement": {"n": len(enough) - len(agreed), "share": round(1 - len(agreed) / len(enough), 4) if enough else None}}
    said: dict[str, set[str]] = {}
    for x in known:
        if x["kind"] == "AGENT":
            said.setdefault(x["trace_digest"], set()).add(x["root_cause"])
    agents = {"status": "ADVISORY", "note": "answers of agents, not independent human labels; they establish no accuracy",
              **_compared(diagnosed, {d: next(iter(c)) for d, c in said.items() if len(c) == 1}), "disputed": sum(len(c) > 1 for c in said.values()), "of": len(diagnosed)}
    return {"against_people": human, "against_agents": agents, "refused": refused + more}
