"""What the controller itself recorded of one evaluated trial, and what that shows about the harness (C17.6, C17.8; FR-EV-08 A-P23-1).

`seen_on_plane` reads the plane's own records of a finished trial: the requested tool calls (seen on the permission path), the context strategy
written before each run, the controller's diagnoses, and the model gateway's usage records. No text in which an agent tells what it did is read.

`behaviours` replays the reminder rules of a harness over those calls: which of its occasions came up, with the calls as evidence. The same
replay answers two questions: what goes wrong again and again (diagnosis), and whether a changed setting was in force where it matters
(`units_seen`, stage 3). LIMIT: a run's tool RESULTS are not among the controller's records, so an occasion that rests on them is not seen."""
from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
from typing import Any, Mapping

from asmh.adapters.api import TRAJECTORY_RECORD, context_strategy_of
from asmh.api.api import usage_records_of
from asmh.context.api import optional_settings, recovery_hint, reminder_numbers, reminders
from asmh.core.api import ReadView, record_digest, thaw
from asmh.evals.optimiser.control_map import Harness, seen_as

CONTROLLER = "asmh-verification-controller"
DIAGNOSED = "diagnosis.recorded"


@dataclass(frozen=True)
class RunSeen:
    run_id: str
    events: tuple[Mapping[str, Any], ...] = ()           # asmh.verify TrajectoryEvent as the controller stored it
    strategy: Mapping[str, Any] | None = None            # asmh.adapters record_context_strategy
    budget_used: float = 0.0                             # settled model spend, as a share of the run's budget
    hinted: bool = False                                 # the run began after a diagnosis that has a hint


@dataclass(frozen=True)
class Seen:
    """One trial. `trace_ref` names the project on the plane; `digest` covers everything that is concluded from it."""
    trace_ref: str
    runs: tuple[RunSeen, ...] = ()
    labels: tuple[Mapping[str, Any], ...] = ()           # labels of the controller's diagnoses, each with `classifier_calibrated`
    tokens: int = 0

    def digest(self) -> str:
        return record_digest({"trace_ref": self.trace_ref, "tokens": self.tokens, "labels": [thaw(x) for x in self.labels], "runs": [
            {"run_id": r.run_id, "events": [thaw(e) for e in r.events], "strategy": thaw(r.strategy) if r.strategy else None,
             "budget_used": r.budget_used, "hinted": r.hinted} for r in self.runs]})


def seen_on_plane(store: Any, project_id: str) -> Seen:
    with store.read() as u:
        view = ReadView(u)
        labels, diagnosed = [], {}
        for t in view.projections("task"):
            if t.data.get("project_id") != project_id:
                continue
            for ev in u.events.of_subject("task", t.entity_id):
                pl = thaw(ev.payload) or {}
                if pl.get("note") != DIAGNOSED or (ev.as_dict().get("actor") or {}).get("id") != CONTROLLER:
                    continue
                d = ((pl.get("projection") or {}).get("data") or {}).get("current_diagnosis") or {}
                labels += [{**x, "classifier_calibrated": d.get("classifier_calibrated") is True} for x in d.get("labels") or ()]
                if recovery_hint(d.get("record")) is not None:
                    diagnosed.setdefault(t.entity_id, ev.seq)
        runs, tokens = [], 0
        found = [(next(iter(u.events.of_subject("execution_run", r.entity_id))).seq, r) for r in view.projections("execution_run")
                 if r.data.get("project_id") == project_id]
        for seq, r in sorted(found, key=lambda x: x[0]):
            p = view.projection(f"record:{TRAJECTORY_RECORD}", r.entity_id)
            usage = usage_records_of(view, r.entity_id)
            tokens += sum(sum(x["tokens"][k] for k in ("input_uncached", "input_cache_read", "input_cache_write", "output")) for x in usage)
            limit = float((thaw(r.data).get("budget") or {}).get("cost_usd") or 0)
            runs.append(RunSeen(r.entity_id, tuple(thaw(p.data).get("events") or ()) if p is not None else (), context_strategy_of(view, r.entity_id),
                                sum(float(x["cost_usd"]) for x in usage) / limit if limit else 0.0,
                                diagnosed.get(r.data.get("task_id"), seq) < seq))
    return Seen(f"project:{project_id}", tuple(runs), tuple(labels), tokens)


MAX_COMMAND, MAX_CONTENT = 20_000, 100_000              # what is read of one call (an agent wrote it, at any length)


def _calls(run: RunSeen) -> list[dict[str, Any]]:
    out = []
    for e in sorted(run.events, key=lambda x: x["seq"]):
        if e["kind"] == "COMMAND":
            out.append({"kind": "call", "tool": "shell", "args": {"command": e["value"][:MAX_COMMAND]}, "seq": e["seq"]})
        elif e["kind"] == "FILE_WRITE":
            out.append({"kind": "call", "tool": "write_file", "args": {"path": e["value"], "content": e.get("content", "")[:MAX_CONTENT]}, "seq": e["seq"]})
        elif e["kind"] == "FILE_READ":
            out.append({"kind": "call", "tool": "read_file", "args": {"path": e["value"]}, "seq": e["seq"]})
    return out


def behaviours(seen: Seen, harness: Harness) -> dict[str, list[dict[str, Any]]]:
    """Occasion -> the spans that show it, one per run: {"run_id", "seq", "span_digest"} with the call at which it first stood."""
    numbers = reminder_numbers(harness.config().get("context.reminders") or True)        # switched off, the usual ones tell what it would have said
    out: dict[str, list[dict[str, Any]]] = {}
    for run in seen.runs:
        calls = _calls(run)
        if not calls:
            continue

        def due(n: int) -> set[str]:
            return {r["key"].partition("/")[0] for r in reminders(calls[:n], numbers=numbers)}
        for key in sorted(due(len(calls))):                          # an occasion that stood once stays: find the first call by halving
            n = bisect_left(range(1, len(calls) + 1), True, key=lambda k: key in due(k)) + 1
            e = next(x for x in run.events if x["seq"] == calls[n - 1]["seq"])
            out.setdefault(key, []).append({"run_id": run.run_id, "seq": e["seq"], "span_digest": record_digest(thaw(e))})
        if run.budget_used >= numbers["budget"]:
            out.setdefault("BUDGET_80", []).append({"run_id": run.run_id, "seq": calls[-1]["seq"], "span_digest": record_digest(run.budget_used)})
    return out


def _optional(harness: Harness) -> dict[str, Any]:
    """The optional strategies of this harness, as the strategy record of a run names them."""
    cfg = harness.config()
    return optional_settings(cfg, guard=cfg.get("context.guard") is True, phase=8)


def units_seen(unit: str, harness: Harness, seen: Seen) -> int:
    """In how many runs of the trial this unit of the harness was in force AND its occasion came up (0: it showed nothing)."""
    how, _, occasion = seen_as(unit).partition("/")
    value = harness.setting(unit)
    strategies = {r.run_id: r.strategy or {} for r in seen.runs}
    if how == "STRATEGY":
        names = {value} if isinstance(value, str) else {value.get("default"), *(value.get("per_model") or {}).values(), *(value.get("per_task_kind") or {}).values()}
        return sum(s.get("strategy") in names for s in strategies.values())
    key = "error_recovery_hints" if how == "HINT" else "reminders"
    wanted = _optional(harness).get(key)
    in_force = {r for r, s in strategies.items() if s and (s.get("optional") or {}).get(key) == wanted}
    if how == "HINT":
        return sum(r.hinted and r.run_id in in_force for r in seen.runs)
    came = behaviours(seen, harness)
    rows = came.get(occasion, []) if occasion else [x for v in came.values() for x in v]
    return len({x["run_id"] for x in rows} & in_force)


def strategy_problems(harness: Harness, seen: Seen) -> list[str]:
    """Runs of a trial that did not run with this harness's settings: what they show says nothing about it."""
    cfg = harness.config()
    want = _optional(harness)
    spec = cfg.get("context.strategy", "compact")
    names = {spec} if isinstance(spec, str) else {spec.get("default"), *(spec.get("per_model") or {}).values(), *(spec.get("per_task_kind") or {}).values()}
    out = [] if seen.runs else [f"{seen.trace_ref}: no run is recorded"]
    for r in seen.runs:
        s = r.strategy or {}
        if not s or s.get("strategy") not in names or any((s.get("optional") or {}).get(k) != want.get(k) for k in ("reminders", "error_recovery_hints")):
            out.append(f"{r.run_id}: its recorded context strategy is not the one of the evaluated harness")
    return out
