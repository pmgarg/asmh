"""Ancestor adaptation on the running control plane (FR-AC-08 second clause; LLD C10.13 Alg. 2, C10.15 RV8, C03.4; K2 T20, P09).

The graph part is asmh.arch.adaptation; this module reads and writes the records around it.

* :func:`feedback`: when a trace gap (record:trace_gap) or a product defect (record:defect_route) opens DESIGN work, its record and
  the task's reason carry the decision to adapt, computed here from the design in force, in the same transaction;
* :func:`next_step`: a target climbs one step when the decision its last feedback named really changed since (both designs are read
  from the event log), and stays where it was when it did not;
* :func:`scope`: what a DESIGN task may change. Read from the feedback records its reasons name, never from the reasons' own text or
  from a submission, and computed again on the current design, so a decision named on an older one is never stale. A second
  submission of the task, and the rework of an adapted design a reviewer denied, answer to the design the adaptation started from;
* :func:`carry`: what an adaptation leaves out is kept as it is;
* :func:`fan_out`: a design that replaces the one the implementation works from invalidates (T20) the build tasks of every interface
  whose contract changed or that is gone, of its callers and consumers unless the change is proven COMPATIBLE, and the unfinished
  tasks that wait for one of them. SUCCEEDED tasks on other interfaces stay, with their evidence;
* :func:`root_grant`: an architecture an SR-25 comparison selected is never given up without the owner.

Trusted: the event log. A feedback record counts as the verification controller's last committed write for this project, a design and
the design in force as the design controller's (a manual design as what the design stage accepted); altered, foreign, absent or
older: refused, never read as "nothing named". The mapping from a product operation's name to its route comes from the project's
runtime manifest, which an agent writes: at worst another interface of the same design is named, never one outside it."""
from __future__ import annotations

import copy
import json
from typing import Any, Iterable, Mapping

from asmh.arch.api import (adaptation_decisions, affected_criteria, canon_route, contract_digest, current_design_record, criterion_realisers,
                           design_record_digest, interface_change, target_changed)
from asmh.core.api import AsmhError, ValidationError, record_digest, thaw
from asmh.sched import design_stage as DS
from asmh.sched.phase2_constraints import VERIFIER
from asmh.sched.phase2_repo import _stable, provenance_problem
from asmh.sched.project import is_control_plane_task, open_planning_task
from asmh.sched.replanner import REPLANNER, TASK_LIVE

DESIGN = "design_compilation"
IN_FORCE = "design_in_force"
SETTLED = ("IMPLEMENTATION", "VERIFICATION", "RELEASE", "OPERATIONS")           # the design stage was left with a design
FEEDBACK = {"TRACE_GAP": "trace_gap", "DEFECT_TICKET": "defect_route"}          # reason type -> its record
ROOT_KEY = "design-root"
BUILDS = ("IMPLEMENTATION", "REPAIR")


# ------------------------------------------------------------------------------------------------ designs from the event log
def design_data(view: Any, pid: str, rid: str, version: int) -> dict[str, Any] | None:
    """The design record as it was committed in `version` (None: no such version of a design of this project)."""
    try:
        for e in view.record_provenance(f"record:{DESIGN}", rid):
            p = thaw(e.payload).get("projection") or {}
            if p.get("version") == version and (p.get("data") or {}).get("project_id") == pid:
                return p["data"]
    except AsmhError:
        pass
    return None


def content_key(data: Mapping[str, Any]) -> str:
    """One design whatever record holds it: without the project address and the retained marker."""
    return record_digest({k: v for k, v in thaw(data).items() if k not in ("project_id", "superseded")})


def _ref(rec: Any) -> dict[str, Any]:
    return {"id": rec.entity_id, "version": rec.version, "digest": design_record_digest(rec.data)}


# ------------------------------------------------------------------------------------------------ from feedback to the decision
def _governed(view: Any, pid: str, decisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The decisions with the accepted ADRs that govern them: those whose evidence names a contract of a named interface."""
    contract_of = {p.entity_id: ((p.data.get("contract") or {}).get("interface") or {}).get("id") for p in DS._records(view, DS.INTERFACE_CONTRACT, pid)}
    accepted = {p.data.get("adr") for p in DS._records(view, DS.ADR_ACCEPTANCE, pid)}
    about = {p.entity_id: {contract_of.get(str(r.get("id"))) for r in p.data.get("evidence_refs") or ()}
             for p in DS._records(view, DS.ADR, pid) if p.entity_id in accepted and DS.adr_refusal(view, p) is None}
    return [{**d, "adrs": sorted(a for a, i in about.items() if i & set(d["interfaces"]))} for d in decisions]


def feedback(view: Any, pid: str, targets: Iterable[Mapping[str, Any]]) -> dict[str, Any] | None:
    """{design, decisions} for a feedback record (None: the project has no readable design)."""
    rec = current_design_record(view, pid)
    comp, _ = DS.compilation_of(rec)
    return None if comp is None else {"design": _ref(rec), "decisions": _governed(view, pid, adaptation_decisions(comp, targets))}


def targets_of(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The targets a feedback record names; one written before it carried a decision names its criteria (none: the root)."""
    ad = record.get("adaptation")
    if isinstance(ad, Mapping):
        return [{k: t[k] for k in ("criterion", "interface", "step") if k in t} for d in ad["decisions"] for t in d["targets"]] or [{}]
    crit = record.get("criteria") or (record.get("report") or {}).get("criteria") or ()
    return [{"criterion": c, "step": 0} for c in crit] or [{}]


def adapted(view: Any, pid: str, record: Mapping[str, Any], target: Mapping[str, Any]) -> bool:
    """Whether the decision `record` named for this target changed between the design of the record and the current one."""
    ad = record.get("adaptation")
    if not isinstance(ad, Mapping) or not ad.get("design"):
        return False
    row = next((t for d in ad["decisions"] for t in d["targets"]
                if all(t.get(k) == target.get(k) for k in ("criterion", "interface"))), None)
    old = design_data(view, pid, ad["design"]["id"], ad["design"]["version"])
    new, _ = DS.compilation_of(current_design_record(view, pid))
    return row is not None and old is not None and new is not None and target_changed(old.get("content") or {}, new, row)


def next_step(view: Any, pid: str, record: Mapping[str, Any] | None, target: Mapping[str, Any]) -> int:
    """The step of a target whose last feedback was `record`: one further up when that decision was adapted since."""
    if record is None:
        return 0
    was = next((int(t.get("step", 0)) for t in targets_of(record)
                if all(t.get(k) == target.get(k) for k in ("criterion", "interface"))), 0)
    return was + int(adapted(view, pid, record, target))


def _names(interface: Mapping[str, Any]) -> set[str]:
    s = interface.get("signature") or {}
    return {canon_route(x) for x in (interface["id"], interface.get("name"), (interface.get("semantics") or {}).get("operation"),
                                     *(s.get(k) for k in ("operation", "command", "symbol", "name", "entity", "message")))
            if isinstance(x, str) and x.strip()}


def localise(view: Any, pid: str, report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The targets of a product defect from its public report: its criteria the design realises, else the first interface its place or
    its reproduction steps name (an operation by its route in the runtime manifest, a control by the operation it calls, then the
    page). Nothing in the design is named: [{}], the root."""
    comp, _ = DS.compilation_of(current_design_record(view, pid))
    if comp is None:
        return [{}]
    if crit := sorted(set(report.get("criteria") or ()) & set(criterion_realisers(comp))):
        return [{"criterion": c} for c in crit]
    rows = [p.data for p in view.projections("record:runtime_manifest") if (p.data.get("record") or {}).get("project_id") == pid]
    itf = (thaw(max(rows, key=lambda r: r["record"]["manifest_version"]))["record"]["manifest"].get("interfaces") or {}) if rows else {}
    routes = {o["name"]: [f"{h['method']} {h['path']}"] if (h := o.get("http") or {}).get("method") and h.get("path") else []
              for o in itf.get("api") or () if isinstance(o, Mapping) and o.get("name")}
    controls, pages = {}, {}
    for page, items in (itf.get("pages") or {}).items() if isinstance(itf.get("pages"), Mapping) else ():
        for c in items or ():
            if isinstance(c, Mapping) and c.get("id"):
                controls[c["id"]], pages[c["id"]] = c.get("api"), page
    where = str(report.get("where") or "").replace(" (invalid input)", "")
    said = [where] + [s[k] for s in report.get("steps") or () for k in ("name", "control", "command", "fn", "page") if isinstance(s.get(k), str)]
    for name in (n for n in said if n.strip()):
        for x in (*routes.get(str(controls.get(name)), ()), controls.get(name), *routes.get(name, ()), name, pages.get(name)):
            hit = sorted(i["id"] for i in comp["interfaces"] if isinstance(x, str) and x.strip() and canon_route(x) in _names(i))
            if hit:
                return [{"interface": hit[0]}]
    return [{}]


# ------------------------------------------------------------------------------------------------ what a DESIGN task may change
def _feedback_record(view: Any, pid: str, reason: Mapping[str, Any]) -> dict[str, Any]:
    from asmh.verify.api import committed_writes
    rtype, named = FEEDBACK[reason["type"]], str(reason.get("id"))
    rid = named if rtype == "trace_gap" else next((p.entity_id for p in view.projections(f"record:{rtype}")
                                                   if p.data.get("project_id") == pid and p.data.get("ticket") == named), None)
    p = view.projection(f"record:{rtype}", rid) if rid is not None else None
    if p is None or p.data.get("project_id") != pid:
        raise ValidationError(f"the feedback {named} this task answers is not on record in this project")
    try:
        return {**committed_writes(view, rtype, rid, pid)[-1], "record": rid}
    except AsmhError as e:
        raise ValidationError(f"the feedback this task answers cannot be trusted: {e}") from e


def _design_reasons(task: Any) -> list[Mapping[str, Any]]:
    if task is None or task.data.get("kind") != "DESIGN" or not is_control_plane_task(task.data):
        return []
    return [r for r in thaw(task.data).get("reason") or () if isinstance(r, Mapping)]


def scope(view: Any, pid: str, task_id: str | None, cur: Any) -> dict[str, Any] | None:
    """{task, feedback, base, old, proposal, decisions} of the adaptation a DESIGN task was opened for, None for any other task.
    ValidationError: its feedback or the design it started from is altered, foreign or missing."""
    task = view.projection("task", str(task_id)) if task_id else None
    if cur is None or task is None or task.data.get("project_id") != pid:
        return None
    reasons = _design_reasons(task)
    records = [_feedback_record(view, pid, r) for r in reasons if r.get("type") in FEEDBACK]
    was = (thaw(cur.data).get("compiled") or {}).get("adaptation")
    denied = any(r.get("type") == "REVIEW_DENIED" and r.get("record") == cur.entity_id
                 and r.get("digest") == design_record_digest(cur.data) for r in reasons)
    if isinstance(was, Mapping) and (was["task"] == task_id or denied and not records):
        if why := provenance_problem(view, DESIGN, cur.entity_id, DS.DESIGN_CONTROLLER, last_only=True):
            raise ValidationError(why)
        base, targets, named = was["base"], was["targets"], was["feedback"]
        old = design_data(view, pid, base["id"], base["version"])
        if old is None or content_key(old) != base["key"]:
            raise ValidationError("the design this adaptation started from is not on record")
    elif records:
        targets, named = [t for r in records for t in targets_of(r)], [r["record"] for r in records]
        old, base = thaw(cur.data), {**_ref(cur), "key": content_key(cur.data)}
    else:
        return None
    return {"task": task_id, "feedback": named, "base": base, "targets": targets, "old": old.get("content") or {},
            "proposal": (old.get("compiled") or {}).get("proposal") or {},
            "decisions": _governed(view, pid, adaptation_decisions(old.get("content") or {}, targets))}


def kept_criteria(view: Any, pid: str, task_id: str | None, submitted: Mapping[str, Any]) -> set[str]:
    """The criteria an adaptation's submission says nothing about and :func:`carry` therefore keeps as designed (other tasks: none)."""
    try:
        ad = scope(view, pid, task_id, current_design_record(view, pid))
    except ValidationError:
        return set()                                          # the committer refuses it with the reason
    if ad is None or any(d["root"] for d in ad["decisions"]):
        return set()
    return {c for i in ad["proposal"].get("interfaces") or () for c in i["realises"]} - {
        c for i in submitted.get("interfaces") or () for c in i.get("realises") or ()}


def shown(view: Any, pid: str, task_id: str) -> str | None:
    """What the agent of an adaptation reads (FR-VR-39: designs and requirements only; what a defect or a gap may say is in its own
    record's public part). Exactly what the committer judges the submission by; feedback that is not trusted is not shown."""
    try:
        ad = scope(view, pid, task_id, current_design_record(view, pid))
    except ValidationError:
        return None
    if ad is None:
        return None
    ifs = {i["id"]: i for i in ad["old"].get("interfaces") or ()}
    lines = [f"Implementation feedback asks you to ADAPT the design {ad['base']['id']} (version {ad['base']['version']}), at the nearest "
             "decision it affects. Submit one `design_compilation.submit`; the controller refuses a submission that leaves that decision "
             "unchanged (another name, id, version or wording is no change) and one that changes anything else."]
    for r in ad["feedback"]:
        p = view.projection("record:trace_gap", r)
        lines += [f"- criterion {c} ({g['behaviour']}): {g['reason']}" for c, g in sorted(thaw(p.data["gaps"]).items())] if p is not None else []
    for d in ad["decisions"]:
        if d["root"]:
            lines.append("The nearer decisions were adapted before and the defect came back, or none can be named: the whole design is open. "
                         "Submit the complete design, changed where it causes the defect" + (f" ({', '.join(d['criteria'])})." if d["criteria"] else "."))
            continue
        lines += [f"Decision to adapt: {', '.join(d['interfaces'])}" + (f", for {', '.join(d['criteria'])}" if d["criteria"] else "")
                  + (f" (one step up: {', '.join(d['open'])} was adapted before and the defect came back)" if any(t["step"] for t in d["targets"]) else ""),
                  json.dumps([ifs[i] for i in d["interfaces"]], ensure_ascii=False, sort_keys=True)]
        if d["criteria"] and not any(t["step"] for t in d["targets"]):
            lines.append("Who realises these criteria and the behaviour their tier 2 obligations state belong to the decision.")
        if d["open"]:
            lines.append(f"May change too: {', '.join(d['open'])}.")
        if d["dependants"]:
            lines.append(f"May follow a changed contract of the decision: {', '.join(d['dependants'])}.")
        if d["adrs"]:
            lines.append(f"Accepted decision records about it: {', '.join(d['adrs'])}. Send a new `adr.draft` when your change departs from one.")
    if not any(d["root"] for d in ad["decisions"]):
        may = {i for d in ad["decisions"] for i in (*d["interfaces"], *d["open"], *d["dependants"])}
        lines.append(f"Fixed: {', '.join(sorted(set(ifs) - may)) or 'nothing else'}, the domain profile, and what the design states for other "
                     "criteria. Leave them out: the controller keeps them. Give a contract you change incompatibly a higher semantics.version; "
                     "a breaking_change_policy of FORBIDDEN allows no such change.")
    return "\n".join(lines)


def carry(ad: Mapping[str, Any], proposal: dict[str, Any], submitted: Mapping[str, Any], approved: Iterable[str]) -> dict[str, Any]:
    """The proposal of an adaptation with what it says nothing about, as the design it started from has it. A named or nearer
    interface it leaves out is dropped only when the submission gives all its criteria to others."""
    old, ds, approved = ad["proposal"], ad["decisions"], set(approved)
    if any(d["root"] for d in ds):
        return proposal
    affected = affected_criteria(ad["old"], ds)
    near = {i for d in ds for i in (*d["interfaces"], *d["open"])}
    sent = {i["id"] for i in submitted.get("interfaces") or ()}
    given = {c for i in submitted.get("interfaces") or () for c in i.get("realises") or ()}
    told = {c for o in submitted.get("test_obligations") or () if o.get("tier") == 2 for c in o.get("criteria") or ()}
    keep = []
    for i in old.get("interfaces") or ():
        mine = [c for c in i["realises"] if c in approved]
        if i["id"] not in sent and mine and not (i["id"] in near and set(mine) <= given):
            keep.append(dict(copy.deepcopy(i), realises=mine))
    ids = {i["id"] for i in keep}
    out = {**proposal, "interfaces": [i for i in proposal["interfaces"] if i["id"] not in ids] + keep}
    silent = lambda c: c in approved and (c not in affected or c not in told)                                      # noqa: E731
    for part in ("side_effects", "behaviour"):
        got = {**{c: v for c, v in (old.get(part) or {}).items() if silent(c)}, **(proposal.get(part) or {})}
        if got or part in proposal:
            out[part] = {c: got[c] for c in sorted(got)}
    names = {e.get("name") for e in proposal.get("configuration") or ()}
    out["configuration"] = [*(proposal.get("configuration") or ()), *(
        copy.deepcopy(e) for e in old.get("configuration") or () if e.get("name") not in names
        and any(silent(c) for c in e.get("criteria") or ()))]
    modes = {m.get("criterion") for m in proposal.get("realisation_modes") or ()}
    if more := [dict(m) for m in old.get("realisation_modes") or () if m.get("criterion") not in modes and silent(m.get("criterion"))]:
        out["realisation_modes"] = [*(proposal.get("realisation_modes") or ()), *more]
    out["sources"] = {**{r: v for r, v in (old.get("sources") or {}).items() if any(c.startswith(f"{r}.") for c in approved)},
                      **(proposal.get("sources") or {})}
    return out


def stored(ad: Mapping[str, Any]) -> dict[str, Any]:
    """What the adapted design keeps of its scope."""
    return {k: ad[k] for k in ("task", "feedback", "base", "targets", "decisions")}


def adapted_away(view: Any, rec: Any) -> set[str]:
    """The content keys of the designs that feedback adapted away on the way to the current record: no comparison (SR-25) may bring
    one of them back."""
    out = set()
    for e in view.record_provenance(f"record:{DESIGN}", rec.entity_id):
        ad = (((thaw(e.payload).get("projection") or {}).get("data") or {}).get("compiled") or {}).get("adaptation")
        if isinstance(ad, Mapping):
            out.add(ad["base"]["key"])
    return out


# ------------------------------------------------------------------------------------------------ SR-25 and the root
def selection_in_force(view: Any, pid: str) -> bool:
    """Whether the current design rests on an architecture selection: the controller's comparison selected one in this project, or
    the design realises a criterion by a selection."""
    rec = current_design_record(view, pid)
    return any(m.get("mode") == "ALTERNATIVE" for m in ((thaw(rec.data).get("content") or {}) if rec else {}).get("realisation_modes") or ()) \
        or any((p.data.get("comparison") or {}).get("outcome") == "SELECTED"
               and provenance_problem(view, DS.COMPARISON, p.entity_id, DS.DESIGN_CONTROLLER) is None
               for p in DS._records(view, DS.COMPARISON, pid))


def root_grant(cp: Any, pid: str, ad: Mapping[str, Any] | None, about: str) -> tuple[int | None, bool]:
    """(owner grant to use, may go on) before feedback opens the whole design: free without a selected architecture; with one, one
    owner decision per use, asked here."""
    from asmh.core.api import ReadView
    if ad is None or not any(d["root"] for d in ad["decisions"]):
        return None, True
    with cp.store.read() as u:
        view = ReadView(u)
        if not selection_in_force(view, pid):
            return None, True
        used = max((int((p.data.get("adaptation") or {}).get("root_grant") or 0) for t in FEEDBACK.values()
                    for p in view.projections(f"record:{t}") if p.data.get("project_id") == pid), default=0)
    w = cp.waits.record(pid, ROOT_KEY) or {}
    if w.get("status") == "ESCALATED":
        if cp.waits.owner_granted(pid, ROOT_KEY):
            if (gen := int(w.get("generation", 0)) + 1) > used:
                return gen, True
        elif cp.waits.held(pid, ROOT_KEY):
            return None, False
    cp.waits.escalate(pid, ROOT_KEY, f"{about}: no nearer design decision is left to adapt, so the whole design would be open, with the "
                      "architecture that was selected for the product (SR-25). The owner decides: GRANT + release opens it once, and a "
                      "changed architecture is compared and reviewed again; DENY: the architecture stays and the project is held",
                      details={"design": ad["design"]["id"], "digest": ad["design"]["digest"]})
    return None, False


def design_gap_problem(view: Any, pid: str, rid: Any) -> str | None:
    """Why ``rid`` does not take the project back to design (None: it does): only the verification controller's own latest record of a gap
    routed to the DESIGN role counts, found on the design now current, and only once: the DESIGN task it opened cites it for good."""
    mine = [p for p in view.projections("record:trace_gap") if p.data.get("project_id") == pid and p.data.get("role") == "DESIGN"]
    p = next((p for p in mine if p.entity_id == rid), None)
    if p is None:
        return "no recorded trace gap of this project is routed to the DESIGN role"
    if why := provenance_problem(view, "trace_gap", rid, VERIFIER):
        return why
    now = current_design_record(view, pid)
    if p.data["attempt"] != max(x.data["attempt"] for x in mine) or now is None or design_record_digest(now.data) != p.data["design"]:
        return "the trace gap was found on an older design, or a later one was recorded"
    if any(r.get("type") == "TRACE_GAP" and r.get("id") == rid for t in view.projections("task") if t.data.get("project_id") == pid
           for r in t.data.get("reason") or () if isinstance(r, Mapping)):
        return "the trace gap already opened its design work"
    if any(x.last_seq > p.last_seq for x in view.projections("record:trace_validation_report") if x.data.get("project_id") == pid):
        return "a later trace validation was recorded: a gap it still has is recorded again"
    return None


def open_design(pid: str, reason: list[dict], ctx: Any) -> None:
    """The DESIGN task of a feedback record, in the record's transaction. Where a DESIGN task cannot run (the project is in VERIFICATION)
    or the design rests on a selected architecture, which has to be selected again (SR-25), the project returns to the design stage
    by its own edge, K2 P09, and P07 judges the result. Only on a fact P09's guard names: an ARCHITECTURE_REDESIGN route (LLD C13.23)
    is the failure class ARCHITECTURAL_LIMIT (LLD C03.5, C13.10); trace validation has found an unimplementable interface when no
    nearer decision is left to adapt. A trace gap at a nearer decision is the third reason (CR-0066): the guard reads its record itself."""
    p = ctx.view.projection("project", pid)
    root = any(d["root"] for r in reason for d in (r.get("adaptation") or {}).get("decisions") or ())
    fact = {"failure_class": "ARCHITECTURAL_LIMIT"} if any(r.get("route") == "ARCHITECTURE_REDESIGN" for r in reason) else \
        {"unimplementable_interface": True} if root else \
        next(({"design_gap": r["id"]} for r in reason if r.get("type") == "TRACE_GAP" and r.get("role") == "DESIGN"), None)
    if fact and p is not None and (p.state == "VERIFICATION" or p.state == "IMPLEMENTATION" and selection_in_force(ctx.view, pid)):
        ctx.transition("project", pid, "P09", guard_inputs={**fact, "feedback": reason})
        return
    open_planning_task(ctx, pid, "DESIGN", reason=reason)


# ------------------------------------------------------------------------------------------------ the design in force
def in_force(view: Any, pid: str) -> dict[str, Any] | None:
    """The compiled design the implementation works from, with its record reference (None: none yet), and `base`: the last accepted
    design, whose contracts a later one is compared with (itself when accepted or when none is known). ValidationError: altered."""
    rid = _stable(IN_FORCE, pid)
    p = view.projection(f"record:{IN_FORCE}", rid)
    if p is None:
        return None
    if why := provenance_problem(view, IN_FORCE, rid, DS.DESIGN_CONTROLLER):
        raise ValidationError(why)
    old = design_data(view, pid, p.data["id"], p.data["version"])
    if p.data.get("project_id") != pid or old is None or design_record_digest(old) != p.data["digest"]:
        raise ValidationError("the design in force is not on record")
    out = {**{k: p.data[k] for k in ("id", "version", "digest")}, "content": old["content"], "record_version": p.version,
           "accepted": p.data.get("accepted") is True, "base": None}
    if not out["accepted"] and (ref := p.data.get("base")):
        was = design_data(view, pid, ref["id"], ref["version"])
        if was is None or design_record_digest(was) != ref["digest"]:
            raise ValidationError("the design accepted last is not on record")
        out["base"] = {**{k: ref[k] for k in ("id", "version", "digest")}, "content": was["content"]}
    return out


def accepted_base(force: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """{id, version, digest, content} of the last accepted design (None: none is known)."""
    return None if force is None else {k: force[k] for k in ("id", "version", "digest", "content")} if force["accepted"] else force["base"]


def changed_contracts(old: Mapping[str, Any], new: Mapping[str, Any]) -> dict[str, bool]:
    """{interface of the old design whose contract the new one changed or dropped: whether the change is proven COMPATIBLE}."""
    now, out = {i["id"]: i for i in new.get("interfaces") or ()}, {}
    for i in old.get("interfaces") or ():
        n = now.get(i["id"])
        if n is None:
            out[i["id"]] = False
        elif contract_digest(i) != contract_digest(n):
            verdicts, error = interface_change(i, n)
            out[i["id"]] = error is None and bool(verdicts) and all(v == "COMPATIBLE" for v in verdicts)
    return out


def _builds(comp: Mapping[str, Any], data: Mapping[str, Any]) -> set[str]:
    real = criterion_realisers(comp)
    return {i for c in data.get("acceptance_criteria_refs") or () for i in real.get(c, ())} | {
        r["id"] if isinstance(r, Mapping) else str(r) for r in data.get("interface_refs") or ()}


def fan_out(ctx: Any, pid: str, old: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    """T20 on what was built or is being built against a contract that is no longer in force, in the caller's transaction; without
    such a task a design with other contracts still gets its PLANNING task."""
    changed = changed_contracts(old, new)
    added = {i["id"] for i in new.get("interfaces") or ()} - {i["id"] for i in old.get("interfaces") or ()}
    if not changed and not added:
        return []
    broken = {i for i, ok in changed.items() if not ok}
    hit = set(changed) | {a for a, b in old.get("call_edges") or () if b in broken} | {
        f["consumer"] for f in old.get("data_flows") or () if f["producer"] in broken}
    rc = ctx.acting_as(REPLANNER)
    tasks = {t.entity_id: t for t in rc.view.projections("task") if t.data.get("project_id") == pid and t.state in TASK_LIVE}
    out = sorted(t for t, p in tasks.items() if p.data.get("kind") in BUILDS and _builds(old, thaw(p.data)) & hit)
    while more := sorted(t for t, p in tasks.items() if t not in out and p.state not in ("SUCCEEDED", "FAILED_TERMINAL")
                         and set(p.data.get("depends_on") or ()) & set(out)):
        out += more
    for t in out:
        rc.transition("task", t, "T20", guard_inputs={"changed": sorted({*hit, *out})}, if_enabled=True)
    if not out:
        open_planning_task(rc, pid, "PLANNING", dedupe=True, reason=[
            {"type": "INTERFACE", "id": i} for i in sorted({*changed, *added})])
    return out


def settle(ctx: Any, pid: str, rec: Any, before: Mapping[str, Any] | None, *, accepted: bool = False) -> None:
    """The design record `rec` becomes the one the implementation works from, in the caller's transaction, with the fan-out of what
    changed since the last one. `before`: the content it replaced when none was recorded yet. `accepted`: P07 let it pass, or nothing
    P07 would wait for is open (DesignCompiler.review_pending); until then nothing is planned on it."""
    prior = in_force(ctx.view, pid)
    same = prior is not None and (prior["id"], prior["version"]) == (rec.entity_id, rec.version)
    if same and (prior["accepted"] or not accepted):
        return
    old = prior["content"] if prior is not None else before
    ctx.acting_as(DS.DESIGN_CONTROLLER).put_entity(f"record:{IN_FORCE}", _stable(IN_FORCE, pid), "RECORDED", {
        **_ref(rec), "project_id": pid, "accepted": accepted, **({"base": {k: base[k] for k in ("id", "version", "digest")}}
                                                                 if not accepted and (base := accepted_base(prior)) else {})}, prior["record_version"] if prior is not None else 0)
    if old is not None and not same:
        fan_out(ctx, pid, old, thaw(rec.data)["content"])


__all__ = ["FEEDBACK", "IN_FORCE", "SETTLED", "accepted_base", "adapted", "adapted_away", "carry", "changed_contracts", "content_key", "design_data",
           "fan_out", "feedback", "in_force", "kept_criteria", "localise", "next_step", "open_design", "root_grant", "scope", "selection_in_force",
           "settle", "shown", "stored", "targets_of"]
