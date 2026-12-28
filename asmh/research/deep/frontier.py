"""The reflection gate and the progress of a plan (S5.3.2; LLD C09.3, C09.4, C09.14 G14; FR-RS-09; P19 Alg. 2).

SR-09 itself (which dependency counts, which action may run) is `asmh.research.semantics`. This module adds what needs the version
before: an update is judged against the plan the controller committed last, never against what the agent says it was.

* A subtask goes PENDING -> RUNNING -> SUCCEEDED or FAILED. RUNNING is committed BEFORE its tools are used (`fetch_refusal` lets no page be
  read without it), so the reflection stands on record before the action and not beside its result.
* The logs `reflections` and `executions` only grow.
* An ACCEPTED outcome counts for the action it was given for: a subtask that is changed afterwards needs a new one.
* The deterministic pre-checks of C09.4 decide only what is certain (a query whose own date operator lies outside the window, a repetition of
  work that was done); whether an action is worth its cost is the reflection's judgement.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from asmh.research.semantics import ACCEPTED_REFLECTIONS, digest

REFLECTION_ROUNDS, T_MAX, INNER_ROUNDS, MAX_RUNNING = 2, 15, 10, 3          # TBC in the baseline (C09.3, C09.4, C09.6)
READS_PER_ROUND = 9                                                          # C09.6: up to 3 queries, up to 3 results of each
READING = ("SEARCH", "READ", "VERIFY_CLAIM")                                  # reads pages through the broker
DONE = ("SUCCEEDED", "FAILED")
STEPS = {"PENDING": ("RUNNING", "PRUNED", "WAIVED"), "RUNNING": (*DONE, "WAIVED"), "FAILED": ("WAIVED",)}
OUTCOMES_OF = {"ACCEPT": ("ACCEPTED",), "REVISE": ("REVISED_ACCEPTED", "DROPPED"), "REJECT": ("REJECTED", "DROPPED")}
# the source classes a catalogue entry of this quality can be; a host without an entry has none and is not refused for it
CLASSES = {"PRIMARY_PEER_REVIEWED": ("ACADEMIC",), "PRIMARY_PREPRINT": ("ACADEMIC",), "PRIMARY_SOURCE_CODE": ("SOURCE_CODE",),
           "PRIMARY_OFFICIAL": ("ENGINEERING_DOCS", "STANDARDS", "INTERNAL"), "SECONDARY": ("INDUSTRY", "ACADEMIC", "ENGINEERING_DOCS")}
_YEAR = re.compile(r"(?<!\d)(?:19|20)\d\d(?!\d)")
_DATE_OP = re.compile(r"\b(after|before):((?:19|20)\d\d)(?!\d)|(?<!\d)((?:19|20)\d\d)\.\.((?:19|20)\d\d)(?!\d)", re.I)


def limit(plan: Mapping, name: str, most: int) -> int:
    """A limit of the plan; the agent may only tighten the policy's."""
    v = (plan.get("limits") or {}).get(name)
    return min(v, most) if type(v) is int and v >= 1 else most


def window(plan: Mapping) -> tuple[int, int] | None:
    """The years of the explicit range in `scope.time_window`; None: it names no two years."""
    ys = [int(y) for y in _YEAR.findall(str((plan.get("scope") or {}).get("time_window") or "")[:200])]
    return (min(ys), max(ys)) if len(ys) >= 2 else None


def action_key(node: Mapping) -> str:
    """What a reflection outcome was given for."""
    return digest({k: node.get(k) for k in ("question", "type", "addresses", "queries")})


def _same_work(node: Mapping) -> tuple:
    return (node.get("type"), " ".join(str(node.get("question")).casefold().split()), tuple(sorted(node.get("addresses") or ())),
            tuple(sorted(node.get("evidence_ids") or ())) if node.get("type") == "VERIFY_CLAIM" else ())


def precheck(node: Mapping, plan: Mapping) -> str | None:
    """Why this action is REJECTED before any reflection (C09.4); None: nothing is certain against it. That it names an unknown or a rubric item
    is rule 4 of `plan_check`. Work that FAILED may be tried again by another subtask."""
    twin = next((s["id"] for s in plan.get("subtasks") or () if s["id"] != node["id"] and s.get("status") in ("RUNNING", "SUCCEEDED")
                 and _same_work(s) == _same_work(node)), None)
    if twin:
        return f"it repeats {twin}, which has run"
    if (w := window(plan)) is not None:
        for q in node.get("queries") or ():
            for m in _DATE_OP.finditer(str(q)[:2000]):
                lo, hi = (int(m[3]), int(m[4])) if m[3] else (int(m[2]), 9999) if m[1].lower() == "after" else (0, int(m[2]))
                if hi < w[0] or lo > w[1]:
                    return f"its query asks for {m[0]}, outside the time window {w[0]}..{w[1]}"
    return None


def _log_problems(prior: Mapping, plan: Mapping, name: str) -> list[str]:
    old = list(prior.get(name) or ())
    return [] if list(plan.get(name) or ())[:len(old)] == old else [f"C09.3: `{name}` is a log: the {len(old)} entries committed before must stay as "
                                                                    "they are, in front of the new ones"]


def reflection_problems(prior: Mapping, plan: Mapping) -> list[str]:
    E, nodes = _log_problems(prior, plan, "reflections"), {s["id"]: s for s in plan["subtasks"]}
    most, seen = limit(plan, "reflection_rounds", REFLECTION_ROUNDS), {}
    old = len(prior.get("reflections") or ())
    for n, r in enumerate(plan.get("reflections") or ()):
        for a in r["action_ids"]:
            seen[(a, r["iteration"])] = seen.get((a, r["iteration"]), 0) + 1
        if n < old:
            continue
        for a in dict.fromkeys(r["action_ids"]):
            if a not in nodes:
                E.append(f"C09.4: a reflection is about {a}, which is no subtask of the plan")
            if seen[(a, r["iteration"])] > most:
                E.append(f"C09.4: {a} was reflected on more than {most} times in iteration {r['iteration']}: drop it")
        for o in r.get("outcomes") or ():
            a = o["action_id"]
            if a not in r["action_ids"]:
                E.append(f"C09.4: the reflection gives an outcome for {a}, which is not among its action_ids")
            if o["result"] not in OUTCOMES_OF[r["verdict"]]:
                E.append(f"C09.4: verdict {r['verdict']} cannot end {o['result']} for {a}; it ends {' or '.join(OUTCOMES_OF[r['verdict']])}")
    return E


def accepted_now(prior: Mapping, plan: Mapping, accepted: Mapping[str, str]) -> dict[str, str]:
    """subtask -> the key of the action its last outcome accepted. `accepted` is the controller's record after the version before."""
    out, nodes = dict(accepted), {s["id"]: s for s in plan["subtasks"]}
    for r in (plan.get("reflections") or ())[len(prior.get("reflections") or ()):]:
        for o in r.get("outcomes") or ():
            a = o["action_id"]
            out.pop(a, None)
            if o["result"] in ACCEPTED_REFLECTIONS and a in nodes:
                out[a] = action_key(nodes[a])
    return out


def started(prior: Mapping, plan: Mapping) -> list[Mapping]:
    """The subtasks that this version starts."""
    was = {s["id"]: s["status"] for s in prior.get("subtasks") or ()}
    return [s for s in plan["subtasks"] if s["status"] in ("RUNNING", *DONE) and was.get(s["id"], "PENDING") == "PENDING"]


def progress_problems(prior: Mapping, plan: Mapping, accepted: Mapping[str, str]) -> list[str]:
    """What an update may do with the status of a subtask (C09.3). `accepted`: `accepted_now` of this version."""
    E = _log_problems(prior, plan, "executions")
    was = {s["id"]: s for s in prior.get("subtasks") or ()}
    nodes = {s["id"]: s for s in plan["subtasks"]}
    E += [f"C09.2: subtask {i} is gone; a subtask that is not wanted any more stays, as PRUNED" for i in was if i not in nodes]
    ran = {a for x in (plan.get("executions") or ())[len(prior.get("executions") or ()):] for a in x["action_ids"]}
    begun = {s["id"] for s in started(prior, plan)}
    E += [f"C09.14: an execution of {a} is recorded, but this version does not start it" for a in sorted(ran - begun)]
    for i, s in nodes.items():
        old, new = was[i]["status"] if i in was else "PENDING", s["status"]
        # nothing comes before the end of a subtask that uses no tool; an experiment starts as the controller's own task, for an ACCEPTED action only
        direct = s["type"] not in READING and old == "PENDING" and new in DONE
        if new != old and new not in STEPS.get(old, ()) and not direct:
            E.append(f"C09.3: {i} goes from {old} to {new}; " + (
                "commit it as RUNNING first, then use its tools, then commit how it ended" if old == "PENDING" and new in DONE else
                "what has run is not run again: add another subtask" if old in DONE else f"from {old} it can only become {', '.join(STEPS.get(old, ())) or old}"))
        if i in begun:
            if i not in ran:
                E.append(f"C09.14: {i} has started and `executions` has no entry for it")
            if s["type"] != "SYNTHESIS" and accepted.get(i) != action_key(s):
                E.append(f"C09.4: {i} starts without an ACCEPTED reflection outcome for what it asks now")
            if why := precheck(s, plan):
                E.append(f"C09.4: {i} is REJECTED: {why}")
    running = [i for i, s in nodes.items() if s["status"] == "RUNNING"]
    if begun and len(running) > MAX_RUNNING:
        E.append(f"C09.3: {len(running)} subtasks run at once, at most {MAX_RUNNING}: {', '.join(running)}")
    return E


def fetch_refusal(plan: Mapping | None, *, quality: str | None, host: str, attempts: int) -> str | None:
    """Why this page is not read now (C09.4 "before any tool is invoked"; C09.6): None: it is. `quality`: the catalogue's word for the host;
    `attempts`: what the broker's log already holds for this research."""
    if plan is None:
        return "commit the research plan first (research_plan.update): a page is read for a subtask of it"
    nodes = [s for s in plan["subtasks"] if s["type"] in READING]
    if not any(s["status"] == "RUNNING" for s in nodes):
        return ("no SEARCH, READ or VERIFY_CLAIM subtask is RUNNING: commit the one you start as RUNNING, with its reflection outcome and its "
                "execution, then read")
    scope = plan.get("scope") or {}
    if any(host == x or host.endswith("." + x) for x in (str(e).strip().lower() for e in scope.get("exclusions") or ())):
        return f"{host} is excluded by the plan's scope"
    classes = CLASSES.get(quality or "")
    if classes and not set(classes) & set(scope.get("source_classes") or ()):
        return f"{host} is {' or '.join(classes)}, and the plan's scope has only {', '.join(scope.get('source_classes') or ()) or 'nothing'}"
    most = limit(plan, "inner_rounds", INNER_ROUNDS) * READS_PER_ROUND * sum(s["status"] in ("RUNNING", *DONE) for s in nodes)
    if attempts >= most:
        return f"the subtasks that have started may read {most} pages together, and they have: end them with what they found, or as FAILED"
    return None


def comparable_problems(report: Mapping) -> list[str]:
    """C09.15 "comparable experiments for competing options": each option is measured by the same metrics, in the same unit."""
    options = list(dict.fromkeys(report.get("options") or ()))
    if len(options) < 2:
        return []
    by: dict[Any, dict[str, str]] = {o: {} for o in options}
    for m in report.get("metrics") or ():
        by.setdefault(m["option"], {})[m["name"]] = m.get("unit")
    first = by[options[0]]
    return [f"C09.15: the options are not comparable: {o} was measured by {_said(by[o])}, {options[0]} by {_said(first)}"
            for o in by if by[o] != first]


def _said(metrics: Mapping[str, Any]) -> str:
    return ", ".join(f"{k} ({u})" for k, u in sorted(metrics.items())) or "nothing"


def open_reading(plan: Mapping, ready: Iterable[str]) -> list[str]:
    """Of the ready subtasks, those an agent works on itself (an experiment has its own task, the synthesis comes last)."""
    types = {s["id"]: s["type"] for s in plan["subtasks"]}
    return [i for i in ready if types[i] not in ("SPIKE", "REPRODUCTION", "SYNTHESIS")]


__all__ = ["CLASSES", "INNER_ROUNDS", "MAX_RUNNING", "READING", "REFLECTION_ROUNDS", "T_MAX", "accepted_now", "action_key", "comparable_problems",
           "fetch_refusal", "limit", "open_reading", "precheck", "progress_problems", "reflection_problems", "started", "window"]
