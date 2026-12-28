"""Versioned worker coordination (S5.4.3; LLD C03.12, C03.4; FR-TG-14; P18 CAID §2.4). RESTS ON CR-0150 (not approved yet): the record
`coordination-notice` and the proposal kind `coordination_notice.submit` are no part of the frozen contracts.

Workers do not chat. A builder's run sends a notice; the control plane decides what it is allowed to mean:

* INTERFACE_CHANGE_REQUEST changes nothing. It opens a DESIGN task for the design owner, which cites it. When a changed design is in force,
  the design controller's fan-out (T20, phase2_adaptation.fan_out) ends every task built on the old contract and planning starts again.
* HANDOFF and CANCELLATION give up the sender's own run and nobody else's: the scheduler takes the lease back (T08) and leases the task
  again from its last checkpoint, within the same limit as a lost lease.
* DEPENDENCY_READY is refused unless the merge of the named task is in a verified baseline: the control plane's fact, not a worker's.
* BLOCKER and CLARIFICATION are information for the tasks they name.

What it trusts: the lease of the sending run, checked again in the committing transaction; the design in force; merge records. The version of
the interface, the sender, the status, the acknowledgements and the routing are written here, never taken from the message."""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import RUNTIME_PHASE, Conflict, EffectContext, NotFound, PolicyDenied, ReadView, Unavailable, ValidationError, thaw
from asmh.schemas import k5, validator_for
from asmh.sched.leases import lease_of
from asmh.sched.parallel.integration import BUILDS
from asmh.sched.parallel.workers import stable_design
from asmh.sched.phase2_repo import _stable
from asmh.sched.project import FINISHED, open_planning_task
from asmh.sched.scheduler import unreconciled_merge
from asmh.sched.trace_nodes import interface_version
from asmh.verify.api import design_compilation

PHASE = 5
STORIES = ("S5.4.3",)
RECORD = "coordination_notice"
KINDS = ("BLOCKER", "INTERFACE_CHANGE_REQUEST", "DEPENDENCY_READY", "CLARIFICATION", "CANCELLATION", "HANDOFF")
OWN_TASK = ("CANCELLATION", "HANDOFF")
CONTROLLER = {"id": "asmh-coordination", "kind": "service"}
MAX_BODY, MAX_NOTICES = 4_000, 10            # characters of one notice; notices of one task
ENDED = (*FINISHED, "FAILED_TERMINAL")
REASON = "COORDINATION_NOTICE"


@lru_cache(maxsize=1)
def _form() -> Any:
    return validator_for(json.loads(resources.files("asmh.schemas").joinpath("overlays", "CR-0150.coordination-notice.schema.json").read_text(
        encoding="utf-8")), registry=k5().registry)


def document(notice_id: str, project_id: str, version: int, data: Mapping[str, Any]) -> dict[str, Any]:
    """The notice as the typed record of CR-0150 (`coordination-notice`), checked by its schema: what does not fit is never written."""
    out = {"artifact_type": "CoordinationNotice", "schema_version": "1.0.0-draft.6", "project_id": project_id, "version": version,
           "produced_by": {"principal": dict(CONTROLLER), "run_id": data["run_id"], "task_id": data["from_task"]}, "notice_id": notice_id,
           **{k: thaw(v) for k, v in data.items() if k not in ("run_id", "request", "project_id")}}
    if bad := sorted(_form().iter_errors(out), key=lambda e: list(map(str, e.path))):
        raise ValidationError(f"no coordination notice: {bad[0].message[:300]}")
    return out


def body_problems(body: Any) -> list[str]:
    """What is wrong with a proposal body, by the schema CR-0150 proposes: exactly {kind, subject, body, needs_ack_from}."""
    if not isinstance(body, Mapping) or set(body) != {"kind", "subject", "body", "needs_ack_from"}:
        return ["a notice has exactly kind, subject, body and needs_ack_from"]
    out, kind, subject, text, acks = [], body["kind"], body["subject"], body["body"], body["needs_ack_from"]
    if kind not in KINDS:
        return [f"kind {kind!r} is none of {list(KINDS)}"]
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_BODY:
        out.append(f"body is a text of 1 to {MAX_BODY} characters")
    if not isinstance(acks, (list, tuple)) or not all(isinstance(a, str) and a for a in acks) or len(set(acks)) != len(acks):
        out.append("needs_ack_from is a list of different task ids")
    want = {"INTERFACE_CHANGE_REQUEST": ("INTERFACE",), "DEPENDENCY_READY": ("TASK",), "CANCELLATION": ("TASK",),
            "HANDOFF": ("TASK",)}.get(kind, ("INTERFACE", "TASK"))
    key = {"INTERFACE": "interface_id", "TASK": "task_id"}
    if not isinstance(subject, Mapping) or subject.get("type") not in want:
        out.append(f"the subject of {kind} is of type {' or '.join(want)}")
    elif set(subject) != {"type", key[subject["type"]]} or not isinstance(subject[key[subject["type"]]], str):
        out.append(f"a subject of type {subject['type']} has exactly type and {key[subject['type']]}")
    return out


class Coordination:
    """C03's coordination controller of one plane."""

    def __init__(self, engine: Any, *, clock: Callable[[], str], now: Callable[[], float], enabled_phase: int = RUNTIME_PHASE):
        self.engine, self.clock, self.now, self.enabled_phase = engine, clock, now, enabled_phase

    # -------------------------------------------------------------------------------------------- the worker's side
    def submit(self, project_id: str, task_id: str, run_id: str, token: Any, body: Any, *, key: str) -> Any:
        """Records the notice of the live run `run_id` and does what its kind allows, in one transaction. Returns its projection."""
        if self.enabled_phase < PHASE:
            raise Unavailable(f"coordination notices are phase {PHASE} work (runtime phase {self.enabled_phase})", story="S5.4.3", phase=PHASE)
        if errs := body_problems(body):
            raise ValidationError("; ".join(errs))
        nid, body = _stable(RECORD, project_id, run_id, key), thaw(body)
        with self.engine.store.read() as u:
            view = ReadView(u)
            if (old := view.projection(f"record:{RECORD}", nid)) is not None:
                if thaw(old.data["request"]) != body:
                    raise Conflict(f"notice {nid} was sent with other words")
                return old                                                     # the same message again
            data = self._data(view, project_id, task_id, run_id, token, body)
        document(nid, project_id, 1, data)
        return self.engine.put_record(RECORD, nid, data, project_id=project_id, actor=CONTROLLER, idempotency_key=key,
                                      then=lambda ctx: self._apply(ctx, nid, data, token))

    def _data(self, view: Any, pid: str, tid: str, run_id: str, token: Any, body: dict) -> dict[str, Any]:
        self._sender(view, pid, tid, run_id, token)
        mine = [p for p in view.projections(f"record:{RECORD}") if p.data.get("project_id") == pid and p.data["from_task"] == tid]
        if len(mine) >= MAX_NOTICES:
            raise PolicyDenied(f"task {tid} sent {len(mine)} notices already: finish with what the design and the plan say")
        subject, kind = dict(body["subject"]), body["kind"]
        if kind in OWN_TASK and subject["task_id"] != tid:
            raise PolicyDenied(f"a {kind} is about the sender's own task {tid}; another worker's task is not yours to end")
        if subject["type"] == "INTERFACE":
            comp, why = stable_design(view, pid)
            if comp is None and kind == "INTERFACE_CHANGE_REQUEST":
                raise Conflict(f"the design is not settled, ask again when it is: {why}")
            if comp is None:                                # a question may name the design as it stands, settled or not
                comp, _ = design_compilation(current_design_record(view, pid))
            iface = next((i for i in (comp or {}).get("interfaces") or () if i["id"] == subject["interface_id"]), None)
            if iface is None:
                raise ValidationError(f"interface {subject['interface_id']} is not in the design in force")
            subject["interface_version"] = interface_version(iface)
        for t in {*body["needs_ack_from"], *([subject["task_id"]] if subject["type"] == "TASK" else ())}:
            p = view.projection("task", t)
            if p is None or p.data.get("project_id") != pid:
                raise ValidationError(f"task {t} is no task of this project")
            if t in body["needs_ack_from"] and (t == tid or p.state in ENDED or p.data.get("kind") not in BUILDS):
                raise ValidationError(f"task {t} cannot acknowledge a notice: only another build task that has not ended can")
        if kind == "DEPENDENCY_READY":
            t = view.projection("task", subject["task_id"])
            asked = any(m.data.get("task") == t.entity_id and m.data.get("project_id") == pid for m in view.projections("record:merge_request"))
            why = f"it is {t.state}" if t.state != "SUCCEEDED" else unreconciled_merge(view, t.entity_id) if asked else "nobody asked for its merge"
            if why:
                raise PolicyDenied(f"task {t.entity_id} is not merged into a verified baseline: {why}")
        return {"kind": kind, "from_task": tid, "run_id": run_id, "subject": subject, "body": body["body"], "needs_ack_from": body["needs_ack_from"],
                "acks": [], "status": "OPEN", "created_at": self.clock(), "request": body}

    def _sender(self, view: Any, pid: str, tid: str, run_id: str, token: Any) -> Any:
        t = view.projection("task", tid)
        if t is None or t.data.get("project_id") != pid or t.data.get("kind") not in BUILDS:
            raise PolicyDenied("only the run of a build task of this project sends coordination notices")
        lease = lease_of(t.data)
        if t.state != "RUNNING" or t.data.get("current_run_id") != run_id or type(token) is not int or token != lease.token \
                or not lease.live(self.now()):
            raise Conflict("the sender's lease is over: a notice needs the current lease and fencing token")
        return t

    def _apply(self, ctx: EffectContext, nid: str, data: Mapping[str, Any], token: Any) -> None:
        pid, tid = data_project(ctx, nid), data["from_task"]
        self._sender(ctx.view, pid, tid, data["run_id"], token)                # again, in the transaction that commits
        if data["kind"] == "INTERFACE_CHANGE_REQUEST":
            comp, _why = stable_design(ctx.view, pid)
            now = next((interface_version(i) for i in (comp or {}).get("interfaces") or () if i["id"] == data["subject"]["interface_id"]), None)
            if now != data["subject"]["interface_version"]:
                raise Conflict("the interface changed while the request was sent: read the design again")
            open_planning_task(ctx, pid, "DESIGN", reason=[{"type": REASON, "id": nid, "interface": data["subject"]["interface_id"]}])
        elif data["kind"] in OWN_TASK:
            ctx.transition("task", tid, "T08")

    # -------------------------------------------------------------------------------------------- the control plane's side
    def for_task(self, view: Any, task: Any) -> list[dict[str, Any]]:
        """The notices a run of `task` is to be told: those it must acknowledge or that are about it, and for a DESIGN task the requests it cites."""
        cited = {r.get("id") for r in task.data.get("reason") or () if isinstance(r, Mapping) and r.get("type") == REASON}
        return sorted(({"id": p.entity_id, **{k: thaw(p.data[k]) for k in ("kind", "from_task", "subject", "body", "created_at")}}
                       for p in view.projections(f"record:{RECORD}") if p.data.get("project_id") == task.data.get("project_id")
                       and (p.entity_id in cited or p.data["status"] != "CLOSED" and p.data["from_task"] != task.entity_id and (
                           task.entity_id in p.data["needs_ack_from"] or p.data["subject"].get("task_id") == task.entity_id))),
                      key=lambda n: (n["created_at"], n["id"]))

    def told(self, notice_id: str, task_id: str, run_id: str) -> None:
        """The control plane put the notice into the context of this run: that is the acknowledgement on record (no word of the worker)."""
        for left in reversed(range(4)):                                        # another builder may be told at the same moment
            try:
                return self._told(notice_id, task_id, run_id)
            except Conflict:
                if not left:
                    raise

    def _told(self, notice_id: str, task_id: str, run_id: str) -> None:
        with self.engine.store.read() as u:
            p, t = u.projections.get(f"record:{RECORD}", notice_id), u.projections.get("task", task_id)
        if p is None or t is None or t.data.get("project_id") != p.data.get("project_id"):
            raise NotFound(f"no notice {notice_id} for task {task_id}")
        d = thaw(p.data)
        if task_id not in d["needs_ack_from"] or any(a["task_id"] == task_id for a in d["acks"]):
            return
        if t.data.get("current_run_id") != run_id:
            raise Conflict(f"run {run_id} is not the current run of {task_id}")
        d["acks"].append({"task_id": task_id, "run_id": run_id, "at": self.clock()})
        if d["status"] == "OPEN" and {a["task_id"] for a in d["acks"]} == set(d["needs_ack_from"]):
            d["status"] = "ACKNOWLEDGED"
        self._put(p, d)

    def step(self, project_id: str) -> list[str]:
        """Settles what is over: a change request when its design work ended (`resolution` ACCEPTED: the contract in force is another one),
        any other notice when nobody is left who would read it. Repeating a round changes nothing."""
        if self.enabled_phase < PHASE:
            return []
        with self.engine.store.read() as u:
            view = ReadView(u)
            notices = [p for p in view.projections(f"record:{RECORD}") if p.data.get("project_id") == project_id and p.data["status"] != "CLOSED"]
            tasks = {t.entity_id: t for t in view.projections("task") if t.data.get("project_id") == project_id} if notices else {}
            comp, why = stable_design(view, project_id) if notices else (None, "")
        versions, done = {i["id"]: interface_version(i) for i in (comp or {}).get("interfaces") or ()}, []
        ended = lambda t: t not in tasks or tasks[t].state in ENDED                                             # noqa: E731
        for p in notices:
            d = thaw(p.data)
            if d["kind"] == "INTERFACE_CHANGE_REQUEST":
                routed = sorted(t.entity_id for t in tasks.values() if any(r.get("type") == REASON and r.get("id") == p.entity_id
                                                                           for r in t.data.get("reason") or () if isinstance(r, Mapping)))
                if d["status"] != "ROUTED" and routed:
                    d.update(status="ROUTED", routed_to=routed[0])
                elif comp is None or not routed or not all(ended(t) for t in routed):
                    continue
                else:
                    s = d["subject"]
                    d.update(status="CLOSED", resolution="REFUSED" if versions.get(s["interface_id"]) == s["interface_version"] else "ACCEPTED")
            elif d["kind"] in OWN_TASK or all(ended(t) for t in (*d["needs_ack_from"], d["from_task"])):
                d["status"] = "CLOSED"
            else:
                continue
            self._put(p, d)
            done.append(f"{d['kind']} {p.entity_id} {d['status']}" + (f" {d['resolution']}" if d.get("resolution") else ""))
        return done

    def _put(self, p: Any, data: Mapping[str, Any]) -> None:
        document(p.entity_id, p.data["project_id"], p.version + 1, data)
        self.engine.put_record(RECORD, p.entity_id, {k: v for k, v in data.items() if k != "project_id"}, project_id=p.data["project_id"],
                               actor=CONTROLLER, idempotency_key=f"v{p.version + 1}", expected_version=p.version)


def data_project(ctx: EffectContext, nid: str) -> str:
    return ctx.view.projection(f"record:{RECORD}", nid).data["project_id"]


__all__ = ["CONTROLLER", "Coordination", "RECORD", "body_problems", "document"]
