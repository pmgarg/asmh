"""The manifest of a harness candidate and the rules over it (FR-EV-14, FR-EV-08 A-P23-1; LLD C17.6; P08, P22, P23; story S8.1.2).

* `decide_root_cause` and `admission_problems`: when the optimiser proposes, and when it abstains and whom the failure goes to instead.
* `attribute_manifest`, `promotion_attribution`, `stage3_gate`: the rules of the reference kernel (semantic.py), on rollouts and observations
  that the evaluation service made. Nothing here reads what the optimiser says it observed.
* `manifest_record`: the K5 harness-optimization-candidate."""
from __future__ import annotations

from itertools import combinations
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import ValidationError
from asmh.schemas import k5

SCHEMA = "artifacts/harness-optimization-candidate.schema.json"
K_MIN = 2                                                 # rollouts of a task in each round (P22)
ABSTAIN_ROUTE = {"MODEL_CAPABILITY": "MODEL_ROUTER", "MISSING_INFORMATION": "REQUIREMENTS", "VERIFICATION_LIMITATION": "VERIFIER_BACKLOG"}
CHANGEABLE_CAUSES = ("HARNESS_DEFECT", "CONTEXT_FAILURE", "TOOL_LIMITATION")
ENTRY_FIELDS = frozenset({"id", "file", "predicted_fixes", "predicted_regressions"})
OBSERVER = "asmh-evaluation-service"


def abstain_route(root_cause: str, admission: Sequence[str] = ()) -> str | None:
    """Where a failure goes that the optimiser does not work on; None: it may propose. A cause that is not established goes to a person."""
    if root_cause in ABSTAIN_ROUTE:
        return ABSTAIN_ROUTE[root_cause]
    return "HUMAN" if root_cause not in CHANGEABLE_CAUSES or admission else None


def admission_problems(evidence: Sequence[Mapping[str, Any]], *, headroom: bool, granular_feedback: bool) -> list[str]:
    """A-P08-1: why this failure evidence starts no optimisation. Each row: task_id, trace_ref, observed_by, set."""
    out = [] if evidence else ["there is no failure evidence"]
    if any(e.get("observed_by") != OBSERVER for e in evidence):
        out.append("the failure evidence was not observed by the evaluation service; an agent's judgement of itself starts no optimisation")
    if any(e.get("set") != "TRAINING" for e in evidence):
        out.append("failure evidence comes from TRAINING tasks only")
    if not headroom:
        out.append("the task family has no headroom: the current harness solves it already")
    if not granular_feedback:
        out.append("the task family gives no granular feedback: a failed run says only that it failed")
    return out


def entry_problems(entries: Any, files: Iterable[str]) -> list[str]:
    """One entry per changed file, with what it is predicted to fix."""
    if not isinstance(entries, (list, tuple)) or not entries or not all(isinstance(e, Mapping) and set(e) == ENTRY_FIELDS for e in entries):
        return [f"P22: the candidate has no change manifest; each entry holds {sorted(ENTRY_FIELDS)}"]
    out = []
    if not all(isinstance(e[k], (list, tuple)) and all(isinstance(t, str) and t for t in e[k]) for e in entries
               for k in ("predicted_fixes", "predicted_regressions")):
        return ["P22: predictions are lists of task ids"]
    ids = [e["id"] for e in entries]
    if len(set(map(str, ids))) != len(ids) or not all(isinstance(i, str) and i for i in ids):
        out.append("P22: change-manifest entry ids must be present and unique")
    if missing := sorted(set(files) - {e["file"] for e in entries}):
        out.append(f"P22: changed files with no change-manifest entry: {missing}")
    if extra := sorted({str(e["file"]) for e in entries} - set(files)):
        out.append(f"P22: change-manifest entries for files that did not change: {extra}")
    if any(not e["predicted_fixes"] for e in entries):
        out.append("P22: each entry must predict at least one task it fixes")
    return out


def _rate(v: Sequence[str]) -> float:
    return sum(o == "PASS" for o in v) / len(v)


def attribute_manifest(entries: Sequence[Mapping[str, Any]], before: Mapping[str, Sequence[str]], after: Mapping[str, Sequence[str]],
                       k_min: int = K_MIN) -> dict[str, Any]:
    """P22 Alg. 1. before and after: task -> outcomes (PASS, FAIL, ABORTED) of its rollouts. Everything that is not PASS is a failure, and so
    is a rollout that is missing: a round with too few rollouts can show a regression, never a fix."""
    k = max([k_min, *(len(v) for v in [*before.values(), *after.values()])])
    tasks = sorted({*before, *after})

    def padded(raw: Mapping[str, Sequence[str]], t: str) -> list[str]:
        got = list(raw.get(t) or ())
        return got + ["ABORTED"] * (k - len(got))
    was, now = ({t: _rate(padded(raw, t)) for t in tasks} for raw in (before, after))
    attributable = {t for t in tasks if min(len(before.get(t) or ()), len(after.get(t) or ())) >= k_min}
    fixed = {t for t in attributable if now[t] > was[t]}
    regressed = {t for t in tasks if now[t] < was[t]}
    out: dict[str, Any] = {}
    predicted: set[str] = set()
    for e in entries:
        pf, pr = set(e.get("predicted_fixes", ())), set(e.get("predicted_regressions", ()))
        predicted |= pr
        hit, realised = pf & fixed, pr & regressed
        if not (pf | pr) & attributable:
            verdict = "UNKNOWN"
        else:
            verdict = "ROLLBACK" if not hit or len(realised) > len(hit) else "KEEP"
        out[e["id"]] = {"verdict": verdict, "fix_tp": sorted(hit), "fix_fp": sorted((pf & attributable) - fixed),
                        "regressions_realised": sorted(realised), "fix_precision": round(len(hit) / len(pf), 4) if pf else None,
                        "unattributable": sorted((pf | pr) - attributable)}
    return {"entries": out, "observed_fixes": sorted(fixed), "observed_regressions": sorted(regressed),
            "unpredicted_regressions": sorted(regressed - predicted),
            "promotable": not regressed and any(x["verdict"] == "KEEP" for x in out.values())}


def promotion_attribution(rollouts: Any, files: Iterable[str], entries: Any) -> tuple[list[str], dict[str, Any] | None]:
    """P22 on the promotion path: (reasons to refuse, the attribution)."""
    sides = [rollouts.get(k) for k in ("before", "after")] if isinstance(rollouts, Mapping) else []
    if len(sides) != 2 or not all(isinstance(s, Mapping) for s in sides) or not sides[0]:
        return ["P22: no per-task rollouts of the current and the candidate harness observed by the evaluation service"], None
    errors = entry_problems(entries, files)
    if not entries or any("predictions" in e or "no change manifest" in e for e in errors):
        return errors, None
    att = attribute_manifest(entries, *sides)
    errors += [f"P22: change {i} is {r['verdict']} (predicted fixes not observed or unattributable); roll it back or test again"
               for i, r in att["entries"].items() if r["verdict"] != "KEEP"]
    if att["observed_regressions"]:
        errors.append(f"P22: tasks regressed against the current harness: {att['observed_regressions']} (unpredicted: {att['unpredicted_regressions']})")
    return errors, att


def _number(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and x == x


def _acted(rows: Any, obs: Mapping[str, Any]) -> bool:
    """`rows`: {"<task>#<trial>": {"runs", "trace_digest"}}. Every row must be about a validation task and a trace of this round."""
    val, traces = set((obs.get("pools") or {}).get("val") or ()), obs.get("traces") or {}
    return isinstance(rows, Mapping) and bool(rows) and all(
        trial.rpartition("#")[0] in val and type(r.get("runs")) is int and r["runs"] > 0 and r.get("trace_digest") and traces.get(trial) == r["trace_digest"]
        for trial, r in rows.items())


def stage3_gate(obs: Any, units: Sequence[str], scored_tasks: Iterable[str] | None) -> list[str]:
    """P23 Eq. 1, from observations of the evaluation service only: every changed unit was in force and acted in a
    run of a VALIDATION task, and the trace of that run is one of the candidate's round; the mean runtime tokens of a validation task are within the cap
    registered before the round, the pools are disjoint, the final score is on held-out tasks. `scored_tasks` None: the sealed comparison is still to come, so its pool
    is not looked at yet."""
    if not isinstance(obs, Mapping) or not obs:
        return ["Stage 3 (P23): no evaluation-service observations for the candidate"]
    out = [] if units else ["Stage 3 (P23): the candidate names no changed harness file"]
    seen = obs.get("executed") or {}
    out += [f"Stage 3 (P23): the changed {u} did not act in any validation run" for u in units
            if not _acted(seen.get(u), obs)]
    cap, used = obs.get("token_cap"), obs.get("tokens_per_task")
    if not _number(cap) or cap <= 0:
        out.append("Stage 3 (P23): no pre-registered runtime token cap")
    elif not _number(used) or used < 0:
        out.append("Stage 3 (P23): runtime tokens per task not observed")
    elif used > cap:
        out.append(f"Stage 3 (P23): {used} tokens per task exceeds the cap {cap}")
    names = ("dev", "val") if scored_tasks is None else ("dev", "val", "test")
    pools = {k: set((obs.get("pools") or {}).get(k) or ()) for k in names}
    if not all(pools.values()):
        return out + ["Stage 3 (P23): development, validation and held-out test pools must all be declared"]
    scored = set(scored_tasks or ())
    out += [f"Stage 3 (P23): {a} and {b} pools overlap {sorted(pools[a] & pools[b])[:3]}"
            for a, b in combinations(names, 2) if pools[a] & pools[b]]
    if scored_tasks is not None and (not scored or not scored <= pools["test"]):
        out.append("Stage 3 (P23): promotion must be scored on held-out test tasks only")
    return out


def transfer_verdict(primary: float, transfer: Sequence[Mapping[str, Any]], model: str) -> tuple[list[str], bool]:
    """(reasons to refuse, model_specific). A change is tried on a second pinned model; if it helps only one, it is scoped to that one."""
    others = [t for t in transfer if isinstance(t, Mapping) and isinstance(t.get("model"), str) and t["model"] != model and _number(t.get("delta"))]
    if not others:
        return ["FR-EV-14: no transfer result on a second pinned model"], True
    return [], not (primary > 0 and all(t["delta"] > 0 for t in others))


def manifest_record(*, project_id: str, created_at: str, candidate_id: str, capability: str, evidence: Sequence[Mapping[str, Any]],
                    root_cause: str, route: str | None = None, diff_digest: str | None = None, files: Sequence[str] = (),
                    entries: Sequence[Mapping[str, Any]] = (), version: int = 1, **more: Any) -> dict[str, Any]:
    """The K5 record. `route`: the optimiser abstains; then the record holds no change. K5 has no root cause UNKNOWN, so a failure without
    an established cause has no candidate record at all: it stays in the diagnosis (`asmh.evals.optimiser.diagnosis`)."""
    rec = {"artifact_type": "HarnessOptimizationCandidate", "schema_version": "1.0.0-draft.3", "project_id": project_id, "version": version,
           "created_at": created_at, "produced_by": {"principal": {"id": "asmh-optimiser", "kind": "service"}}, "candidate_id": candidate_id,
           "capability": capability, "failure_evidence": [{"task_id": e["task_id"], "trace_ref": e["trace_ref"]} for e in evidence],
           "root_cause": root_cause, "decision": "ABSTAIN" if route else "PROCEED", "promotion": "REJECT" if route else "PENDING"}
    if route:
        rec["abstain_route"] = route
    else:
        rec["change"] = {"diff_digest": diff_digest, "files": list(files), "touches_mc": False}
        for k in ("predicted_fixes", "predicted_regressions"):
            rec[k] = sorted({t for e in entries for t in e[k]})
    rec.update(more)
    if issues := k5().issues(SCHEMA, rec):
        raise ValidationError(f"the candidate manifest does not validate: {issues[:3]}")
    return rec
