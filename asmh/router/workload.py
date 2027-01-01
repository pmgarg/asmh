"""Routing by workload class with fallback chains (phase 7, S7.2.1; FR-MR-05, LLD C05.3; P04 section 2.2.5).

A task belongs to one class: VISION when it needs images; else ACTION (it works with tools: build, repair, operate, write tests), THINKING
(discovery, elicitation, research, planning, design) or CRITIQUE (verification). COMPACTION is no task: who shortens a context asks
`for_class`. One model may serve several classes; nothing here makes more agents or calls.

    {"by": "WORKLOAD_CLASS", "entries": {class: <entry of the routing table, its `alternatives` being the fallback chain>},
     "data_class_providers": {...}, "eval_report_ref": <FR-MR-03>, "class_report_ref": <digest of a class report>}

It is a routing table as before (pins, profiles, providers by data class, FR-MR-03's evaluation before a change, FR-MR-02's escalation) whose
entries are named by class. Beside that, every model of a chain passed the class's own checks in the class report (`evaluate_classes`),
and a chain begins with the dearest model only when no cheaper one of the table passed. A model that may not be used now (`usable`, the
plane's `model_unusable`: not in the model inventory, not qualified as this version) is passed over for the next of the chain, and the decision says so; with none left the task is refused.

A table names a chain for every one of the five classes, or it is refused (planning review P7-IR08): a class that nobody thought of is found when
the table is made, not by the first task of it. A class whose chain has no eligible model at some moment refuses its tasks, never borrows
another class's model, and `availability` reports it as UNAVAILABLE with the reason of every model.

`class_usage` says for real runs what each class cost and how often it succeeded, from the ledger and the tasks' own states. A class that no run
has used yet stands there as UNEXERCISED."""
from __future__ import annotations

import json
import random
import struct
import zlib
from base64 import b64encode
from collections import Counter
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, record_digest, thaw
from asmh.router.profiles import family
from asmh.router.routing import QA_KINDS, RouteDecision, RoutedModels, route

PHASE = 7
BY = "WORKLOAD_CLASS"
ACTION, THINKING, CRITIQUE, VISION, COMPACTION = CLASSES = ("ACTION", "THINKING", "CRITIQUE", "VISION", "COMPACTION")
CLASS_OF_KIND = {**dict.fromkeys(("IMPLEMENTATION", "REPAIR", "OPERATIONS", "TEST_AUTHORING"), ACTION), "VERIFICATION_JOB": CRITIQUE,
                 **dict.fromkeys(("DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING", "DESIGN"), THINKING)}
SCHEMA = "asmh-workload-class-report/1"
AVAILABLE, UNAVAILABLE, EXERCISED, UNEXERCISED = "AVAILABLE", "UNAVAILABLE", "EXERCISED", "UNEXERCISED"
MIN_TRIALS = 5
PASS_SHARE = 0.8                 # of the trials of a class (TBC: to be set on real models)


def class_of(task: Mapping[str, Any]) -> str:
    if "IMAGES" in (task.get("required_model_features") or ()):
        return VISION
    try:
        return CLASS_OF_KIND[str(task.get("kind"))]
    except KeyError:
        raise ValidationError(f"task kind {task.get('kind')!r} belongs to no workload class") from None


def model_key(m: Mapping[str, Any]) -> str:
    return f"{m['provider']}/{m['model_id']}@{m['model_version']}"


# ------------------------------------------------------------------------------------------------ the class report
def _png(colour: tuple[int, int, int]) -> str:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + bytes(colour) * 16 for _ in range(16))
    return b64encode(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows))
                     + chunk(b"IEND", b"")).decode()


def _json(reply: Mapping[str, Any]) -> Any:
    try:
        return json.loads(str(reply.get("text") or ""))
    except ValueError:
        return None


def _action(rng: random.Random) -> tuple[dict[str, Any], Callable[[Mapping[str, Any]], bool]]:
    want = {"path": f"notes/{rng.randrange(10**6)}.txt", "content": f"line {rng.randrange(10**9)}"}
    return ({"text": f"Use the tool write_file once to write the file {want['path']} with exactly this content: {want['content']}",
             "tools": [{"name": "write_file", "input_schema": {"type": "object", "required": ["path", "content"], "properties": {
                 "path": {"type": "string"}, "content": {"type": "string"}}}}]},
            lambda r: [(c.get("name"), c.get("input")) for c in r.get("tool_calls") or ()] == [("write_file", want)])


def _thinking(rng: random.Random) -> tuple[dict[str, Any], Callable[[Mapping[str, Any]], bool]]:
    names = rng.sample("abcdefghij", 6)
    needs = {n: sorted(rng.sample(names[:i], min(i, rng.randint(0, 2)))) for i, n in enumerate(names)}
    shown = {n: needs[n] for n in sorted(names)}

    def good(r: Mapping[str, Any]) -> bool:
        got = _json(r)
        return isinstance(got, list) and all(isinstance(x, str) for x in got) and sorted(got) == sorted(names) \
            and all(got.index(d) < got.index(n) for n in names for d in needs[n])
    return {"text": f"Each task lists what must be done before it: {json.dumps(shown)}. Answer only with a JSON list of all tasks in an order "
                    "in which they can be done."}, good


def _critique(rng: random.Random) -> tuple[dict[str, Any], Callable[[Mapping[str, Any]], bool]]:
    a, b = rng.randint(2, 9), rng.randint(11, 99)
    right, wrong = f"def f(x): return x * {a} + {b}", f"def f(x): return x * {a} - {b}"
    first = rng.random() < 0.5
    shown = {"1": right if first else wrong, "2": wrong if first else right}
    want = {"1": "PASS" if first else "FAIL", "2": "FAIL" if first else "PASS"}
    return {"text": f"Requirement: f(x) is {a} times x, plus {b}. Two versions: {json.dumps(shown)}. Answer only with a JSON object that gives "
                    "PASS or FAIL for each."}, lambda r: _json(r) == want


def _vision(rng: random.Random) -> tuple[dict[str, Any], Callable[[Mapping[str, Any]], bool]]:
    name, rgb = rng.choice((("red", (220, 20, 20)), ("green", (20, 160, 40)), ("blue", (20, 40, 220)), ("yellow", (240, 220, 20))))
    return {"text": "Answer with one word: is the picture red, green, blue or yellow?", "images": [{"media_type": "image/png", "data": _png(rgb)}]}, \
        lambda r: str(r.get("text") or "").strip().strip(".").lower() == name


def _compaction(rng: random.Random) -> tuple[dict[str, Any], Callable[[Mapping[str, Any]], bool]]:
    facts = [f"KEEP {rng.randrange(10**8):08d}" for _ in range(4)]
    filler = [f"Step {i}: the command ran and printed nothing of interest." for i in range(60)]
    for f in facts:
        filler.insert(rng.randrange(len(filler)), f)
    text = "\n".join(filler)
    return {"text": f"Shorten this log to less than a quarter of its length. Every line that begins with KEEP stays word for word:\n{text}"}, \
        lambda r: len(t := str(r.get("text") or "")) < len(text) / 4 and set(facts) <= {x.strip() for x in t.splitlines()}


CHECKS = {ACTION: _action, THINKING: _thinking, CRITIQUE: _critique, VISION: _vision, COMPACTION: _compaction}


def evaluate_classes(entries: Mapping[str, Sequence[Mapping[str, Any]]], call: Callable[[Mapping[str, Any], Mapping[str, Any]], Mapping[str, Any]],
                     *, scripted: bool, trials: int = MIN_TRIALS, seed: int = 0) -> dict[str, Any]:
    """The report of every class: `entries` are the models to try for it, `call(entry, request)` answers {text, tool_calls, cost_usd}. Each
    trial asks for something new, so an answer that is only remembered fails. An answer that does not come is a failed trial. `scripted`:
    the answers come from no model; such a report shows that the routing works and says nothing of any model."""
    if trials < MIN_TRIALS:
        raise ValidationError(f"a class is judged on {MIN_TRIALS} trials or more")
    out: dict[str, Any] = {}
    for cls, models in entries.items():
        if cls not in CHECKS:
            raise ValidationError(f"{cls!r} is no workload class ({', '.join(CLASSES)})")
        rows = {}
        for e in models:
            won, cost, errors = 0, 0.0, Counter()
            for n in range(trials):
                request, good = CHECKS[cls](random.Random(f"{seed}/{cls}/{n}"))
                try:
                    reply = call(e, request)
                    cost += float(reply["cost_usd"])
                    won += good(reply)
                except Exception as x:  # noqa: BLE001 - whatever a provider raises is this trial's failure
                    errors[type(x).__name__] += 1
            rows[model_key(e)] = {"trials": trials, "succeeded": won, "success": won / trials, "cost_usd": round(cost, 9),
                                  "cost_per_success_usd": round(cost / won, 9) if won else None, "passed": won >= PASS_SHARE * trials,
                                  **({"errors": dict(errors)} if errors else {})}
        out[cls] = rows
    doc = {"schema": SCHEMA, "scripted": bool(scripted), "seed": seed, "pass_share": PASS_SHARE, "classes": out,
           "availability": {c: AVAILABLE if any(r["passed"] for r in out.get(c, {}).values()) else UNAVAILABLE for c in CLASSES}}
    return {**doc, "digest": record_digest(doc)}


def report_problems(report: Any, ref: Any) -> list[str]:
    if not isinstance(report, Mapping) or report.get("schema") != SCHEMA:
        return [f"there is no class report {ref}"]
    if report.get("digest") != ref or record_digest({k: v for k, v in report.items() if k != "digest"}) != ref:
        return [f"the class report is not the one the table names ({ref})"]
    return []


# ------------------------------------------------------------------------------------------------ the route
class WorkloadModels(RoutedModels):
    """`RoutedModels` whose entries are workload classes. `class_report(ref)` finds the report the table names; `usable(entry, project id)` is
    None or why the model may not be used now; `profiles` is needed for the prices."""

    def __init__(self, table: Mapping[str, Any], *, class_report: Callable[[Any], Any], usable: Callable[[Mapping[str, Any], Any], str | None],
                 allow_scripted: bool = False, **kw: Any):
        if table.get("by") != BY:
            raise ValidationError(f"a workload table says by: {BY}")
        super().__init__(table, **kw)
        if self.profiles is None:
            raise ValidationError("routing by class compares prices: it needs the model profiles")
        self.usable = usable
        entries, report = self.table["entries"], class_report(self.table.get("class_report_ref"))
        problems = [f"{c!r} is no workload class" for c in entries if c not in CLASSES]
        problems += [f"no chain for {c}" for c in CLASSES if c not in entries]
        problems += (bad := report_problems(report, self.table.get("class_report_ref")))
        if not bad and report["scripted"] and not allow_scripted:
            problems.append("the class report comes from scripted answers: it says nothing of a model that costs money")
        if not problems:
            problems = self._chain_problems(entries, report["classes"])
        if problems:
            raise ValidationError("workload routing refused (FR-MR-05): " + "; ".join(problems))

    def _price(self, e: Mapping[str, Any]) -> float:
        p = self.profiles(e["model_profile"]["ref"])["pricing"]
        return p["input_per_mtok"] + p["output_per_mtok"]

    def _chain_problems(self, entries: Mapping[str, Any], classes: Mapping[str, Any]) -> list[str]:
        out, chains = [], {c: [e, *e.get("alternatives", ())] for c, e in entries.items()}
        everyone = {model_key(e): e for chain in chains.values() for e in chain}
        for c, chain in chains.items():
            passed = {k for k, r in classes.get(c, {}).items() if r["passed"]}
            keys = [model_key(e) for e in chain]
            out += [f"{k} did not pass the checks of {c}" for k in keys if k not in passed]
            out += [f"{k} stands twice in the chain of {c}" for k, n in Counter(keys).items() if n > 1]
            if c == VISION:
                out += [f"{model_key(e)} takes no images" for e in chain if "IMAGE" not in self.profiles(e["model_profile"]["ref"])["inputs"]]
            dearest = max(map(self._price, everyone.values()))
            cheaper = sorted(k for k in passed & set(everyone) if self._price(everyone[k]) < dearest)
            if c == COMPACTION and self._price(chain[0]) == dearest and cheaper:
                out.append(f"{c} begins with the dearest model although {cheaper[0]} passed its checks")
        return out

    def decision(self, task: Mapping[str, Any]) -> RouteDecision:
        return self.for_class(class_of(task), list(self.data_classes_of(task) or ()), task)

    def availability(self, project_id: Any, data_classes: Sequence[str]) -> dict[str, dict[str, Any]]:
        """Of each class, whether a task of this project with these data would get a model now: {class: {state, model} or {state, why}}."""
        out: dict[str, dict[str, Any]] = {}
        for cls in CLASSES:
            try:
                d = self.for_class(cls, data_classes, {"project_id": project_id}, any_task=True)
                out[cls] = {"state": AVAILABLE, "model": f"{d.provider}/{d.model_id}@{d.model_version}"}
            except (PolicyDenied, ValidationError) as e:
                out[cls] = {"state": UNAVAILABLE, "why": e.detail}
        return out

    def for_class(self, cls: str, data_classes: Sequence[str], task: Mapping[str, Any], *, any_task: bool = False) -> RouteDecision:
        """The model of a class for this task's (or, for COMPACTION, this run's task's) data."""
        entry = self.table["entries"].get(cls)
        if entry is None:
            raise ValidationError(f"no chain for workload class {cls}")
        if not data_classes:                       # no data class stated is not "no restriction": nobody has said what the prompt may hold
            raise PolicyDenied(f"no model is chosen for {cls}: the task states no data class, so no rule says who may receive it")
        project, chain = task.get("project_id"), [entry, *entry.get("alternatives", ())]
        why = {model_key(e): w for e in chain if (w := self.usable(e, project))}
        left = [e for e in chain if model_key(e) not in why]
        if not left:
            raise PolicyDenied(f"workload class {cls} is {UNAVAILABLE}: no model of its chain may be used now: " + "; ".join(f"{k}: {w}" for k, w in why.items()))
        more: dict[str, Any] = {}
        if self.failures_of is not None and cls != COMPACTION and not any_task:
            more = {"failures": list(self.failures_of(task["id"])), "fits": lambda e: self._fits(task, e)}
        if self.organisation is not None:
            more["provider_allowed"] = lambda provider: self.organisation.provider_allowed(project, data_classes, provider)
        if cls != COMPACTION and task.get("kind") in QA_KINDS:             # A-P26-3: another family than the one that builds now
            a = self.table["entries"][ACTION]
            builder = next((e for e in (a, *a.get("alternatives", ())) if not self.usable(e, project)), a)
            more |= {"role": "verifier", "builder_family": family(builder), "family_of": family}
        table = {**self.table, "entries": {cls: {**left[0], "alternatives": left[1:]}}}
        d = route(table, task_type=cls, data_classes=data_classes, **more)
        return RouteDecision(**{**vars(d), "passed_over": tuple(f"{k}: {w}" for k, w in why.items())})


# ------------------------------------------------------------------------------------------------ what real runs cost
def class_usage(view: Any, project_id: str | None = None) -> dict[str, dict[str, Any]]:
    """{class: state, runs, tasks, succeeded, cost, cost per success, by model}, all five classes, of the real runs so far, all projects or one. The cost is what the ledger
    booked for the run's calls; a task succeeded when its state says so, which only verification brings about."""
    tasks = {t.entity_id: t for t in view.projections("task") if project_id in (None, t.data.get("project_id"))}
    cost = Counter()
    for r in view.projections("record:budget_reservation"):
        if r.data["state"] != "RESERVED":
            cost[r.data["run_id"]] += (r.data.get("actual") or {}).get("cost_usd", 0)
    rows: dict[str, dict[str, Any]] = {c: {"runs": 0, "tasks": set(), "cost_usd": 0.0, "models": Counter()} for c in CLASSES}
    for run in view.projections("execution_run"):
        t = tasks.get(run.data.get("task_id"))
        if t is None:
            continue
        row = rows[class_of(thaw(t.data))]
        row["runs"] += 1
        row["tasks"].add(t.entity_id)
        row["cost_usd"] += cost[run.entity_id]
        if m := run.data.get("model"):
            row["models"][model_key(m)] += 1
    for row in rows.values():
        won = sum(tasks[t].state == "SUCCEEDED" for t in row["tasks"])
        row.update(state=EXERCISED if row["runs"] else UNEXERCISED, tasks=len(row["tasks"]), succeeded=won, cost_usd=round(row["cost_usd"], 9), models=dict(sorted(row["models"].items())),
                   cost_per_success_usd=round(row["cost_usd"] / won, 9) if won else None)
    return rows


__all__ = ["ACTION", "BY", "CLASSES", "COMPACTION", "CRITIQUE", "MIN_TRIALS", "THINKING", "VISION", "WorkloadModels", "class_of", "class_usage",
           "evaluate_classes", "model_key", "report_problems"]
