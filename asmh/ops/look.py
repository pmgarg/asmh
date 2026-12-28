"""One round of the operations loop (FR-OP-01, R31 CAN-a and OPS-a): what production is exposed to is asked one real question
and put through the release decision again, on every tick, and what is wrong gets an incident, a rollback and an owner.

A round trusts the target's answer and the release machine's own state. It never waits: a step that fails is named in the
report and the other steps go on; the next tick makes it again.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import thaw
from asmh.ops.incidents import IncidentBook
from asmh.ops.interface import (ESCALATE, FAILED, HEALTH_FAILURE, HEALTH_UNOBSERVED, HEALTHY, RELEASE_REFUSED, ROLLBACK, ROLLBACK_FAILED,
                                SUSPEND, UNKNOWN, WATCH, HealthLook, OpsPolicy, ReleaseFacts, TickReport)
from asmh.ops.records import CLASS, Records, bounded, derived, iso, when

HEALTH = "production_health"
SAMPLE_S = 300.0                              # an unchanged healthy answer is written down this often
FRESH_S = 900.0                               # an answer older than this says nothing about now, nor about the time between
KEPT_DAYS = 400


def health_id(project_id: str, release_id: str) -> str:
    return derived("art", project_id, HEALTH, release_id)


class HealthLog:
    """`record:production_health`, one per release: the last answer, and per UTC day the seconds observed and the seconds
    failed. A gap longer than FRESH_S counts as neither, so nobody can read silence as health."""

    def __init__(self, records: Records, clock: Any):
        self.r, self.clock = records, clock

    def note(self, project_id: str, look: HealthLook) -> dict[str, Any]:
        now = self.clock.dt()

        def add(view: Any, cur: dict[str, Any] | None) -> Mapping[str, Any] | None:
            cur = cur or {"data_class": CLASS, "release": look.release_id, "days": {}, "unknown_run": 0, "first_at": iso(now)}
            last = when(cur.get("at"))
            gap = (now - last).total_seconds() if last is not None else 0.0
            if last is not None and (gap < 0 or (look.status == HEALTHY == cur["status"] and gap < SAMPLE_S)):
                return None
            days = thaw(cur["days"])
            if last is not None and 0 < gap <= FRESH_S and cur["status"] != UNKNOWN:
                day = days.setdefault(iso(last)[:10], {"observed_s": 0.0, "failed_s": 0.0})
                day["observed_s"] = round(day["observed_s"] + gap, 3)
                if cur["status"] == FAILED:
                    day["failed_s"] = round(day["failed_s"] + gap, 3)
            return {**cur, "days": dict(sorted(days.items())[-KEPT_DAYS:]), "status": look.status, "at": iso(now),
                    "question": bounded(look.question), "answer": bounded(look.answer),
                    "unknown_run": int(cur["unknown_run"]) + 1 if look.status == UNKNOWN else 0}
        return self.r.revise_record(HEALTH, health_id(project_id, look.release_id), project_id, "look", add) or {}

    def last(self, view: Any, project_id: str, release_id: str) -> tuple[str | None, str]:
        """(the status of the last answer, or None when there is none about now, what was seen)."""
        p = view.projection(f"record:{HEALTH}", health_id(project_id, release_id))
        if p is None:
            return None, "it was never asked a question in production"
        at = when(p.data.get("at"))
        if at is None or not 0 <= (self.clock.dt() - at).total_seconds() <= FRESH_S:
            return None, f"its last answer is of {p.data.get('at')}"
        return p.data["status"], f"{p.data['status']}: {p.data.get('answer')}"

    def healthy_now(self, view: Any, project_id: str, release_id: str) -> tuple[bool, str]:
        status, why = self.last(view, project_id, release_id)
        return status == HEALTHY, why


class Round:
    def __init__(self, records: Records, book: IncidentBook, log: HealthLog, facts: ReleaseFacts, policy: OpsPolicy,
                 chores: Mapping[str, Callable[[str], Any]]):
        """`chores`: the steps of the other operations components, by name; each returns the approvals it asked for, or nothing."""
        self.r, self.book, self.log, self.facts, self.policy, self.chores = records, book, log, facts, policy, chores

    def run(self, project_id: str) -> TickReport:
        self.r.require_phase()
        out: dict[str, list[Any]] = {k: [] for k in ("looked", "opened", "rollbacks", "asked", "resolved", "problems")}

        def step(what: str, fn: Callable[[], Any]) -> Any:
            try:
                return fn()
            except Exception as e:  # noqa: BLE001 - one failed step never stops the others (avoid-list: silent stop)
                out["problems"].append(f"{what}: {type(e).__name__}: {bounded(e, 300)}")
                return None

        exposed = step("exposed releases", lambda: list(self.r.read(lambda v: self.facts.exposed(v, project_id))))
        serving = step("serving release", lambda: self.r.read(lambda v: self.facts.serving(v, project_id)))
        for rid in dict.fromkeys([*(exposed or ()), *([serving] if serving else ())]):
            step(f"release decision of {rid}", lambda: self._decide(project_id, rid, rid == serving, out))
            step(f"health of {rid}", lambda: self._health(project_id, rid, rid == serving, out))
        for inc in step("open incidents", lambda: self.r.read(lambda v: self.book.open(v, project_id))) or ():
            iid = inc.incident_id
            if exposed is not None:
                step(f"mitigation of {iid}", lambda: self._mitigate(project_id, iid, exposed, out))
            step(f"cause of {iid}", lambda: self.book.attach_cause(iid))
            step(f"work on {iid}", lambda: self._asked(out, self.book.keep_working(iid)))
            step(f"end of {iid}", lambda: self._end(project_id, iid, out))
        for iid in step("resolved incidents", lambda: list(self.r.read(lambda v: self.book.resolved(v, project_id)))) or ():
            if step(f"tasks of {iid}", lambda: self.r.read(lambda v: self.book.at_work(v, iid))) == []:
                step(f"closing {iid}", lambda: self.book.close(iid))
        for name, chore in self.chores.items():
            for approval in step(name, lambda: chore(project_id)) or ():
                self._asked(out, approval)
        return TickReport(**{k: tuple(v) for k, v in out.items()})

    @staticmethod
    def _asked(out: dict[str, list[Any]], approval: str | None) -> None:
        if approval:
            out["asked"].append(approval)

    def _open(self, project_id: str, kind: str, rid: str, out: dict[str, list[Any]], **fault: Any) -> None:
        ref = self.book.release_fault(project_id, kind, rid, **fault)
        if ref.created:
            out["opened"].append(ref.incident_id)

    def _decide(self, project_id: str, rid: str, serves: bool, out: dict[str, list[Any]]) -> None:
        bad = list(self.r.read(lambda v: self.facts.decision(v, rid)))
        if bad:
            self._open(project_id, RELEASE_REFUSED, rid, out, action=SUSPEND if serves else ROLLBACK, severity="SEV2",
                       title=f"release {rid} is in production and the release decision refuses it now", reasons=bad)

    def _ask(self, rid: str, out: dict[str, list[Any]]) -> HealthLook:
        try:
            got = self.facts.look(rid)
            if not isinstance(got, HealthLook) or got.release_id != rid or got.status not in (HEALTHY, FAILED, UNKNOWN):
                raise ValueError("the answer is not a look at this release")
        except Exception as e:  # noqa: BLE001 - no answer is an answer that nobody could look
            out["problems"].append(f"health of {rid}: {type(e).__name__}: {bounded(e, 300)}")
            got = HealthLook(rid, UNKNOWN, "", f"the look could not be made: {type(e).__name__}", "")
        out["looked"].append(got)
        return got

    def _health(self, project_id: str, rid: str, serves: bool, out: dict[str, list[Any]]) -> None:
        look = self._ask(rid, out)
        if look.status == FAILED:                       # one lost answer is not a fault: the same question once more
            look = self._ask(rid, out)
        seen = self.log.note(project_id, look)
        said = [f"asked {look.question!r}, answered {look.answer!r}"]
        if look.status == FAILED:
            def facts(view: Any) -> tuple[str, bool]:
                return view.projection("project", project_id).data["risk_class"], self.facts.rollback_target(view, rid) is not None
            risk, target = self.r.read(facts)
            action = ROLLBACK if not serves else SUSPEND if risk in ("LOW", "MEDIUM") else ROLLBACK if target else ESCALATE
            self._open(project_id, HEALTH_FAILURE, rid, out, action=action, severity="SEV1" if serves else "SEV2", reasons=said,
                       title=f"release {rid} answers wrongly in production")
        elif look.status == UNKNOWN and int(seen.get("unknown_run") or 0) >= self.policy.unknown_looks:
            self._open(project_id, HEALTH_UNOBSERVED, rid, out, action=WATCH, severity="SEV2", reasons=said,
                       title=f"nobody can see whether release {rid} works in production")

    def _mitigate(self, project_id: str, iid: str, exposed: list[str], out: dict[str, list[Any]]) -> None:
        d = self.r.read(lambda v: self.book.get(v, iid)).data
        rid = d.get("release")
        if d["required_action"] == ROLLBACK and rid in exposed:
            serves = self.r.read(lambda v: self.facts.serving(v, project_id)) == rid
            if serves and self.r.read(lambda v: self.facts.rollback_target(v, rid)) is None:
                self.book.set_action(iid, project_id, required_action=ESCALATE)     # what could be restored is gone meanwhile
                d = {**d, "required_action": ESCALATE}
            else:
                self.facts.rollback(rid, incident_id=iid, reason=d["title"])
                out["rollbacks"].append(rid)
        elif d["state"] == "OPEN" and rid and rid not in exposed and d["required_action"] in (ROLLBACK, SUSPEND):
            self.book.set_action(iid, project_id, state="MITIGATED")
        if d["required_action"] == ESCALATE or d["kind"] == HEALTH_UNOBSERVED:
            if d["kind"] != ROLLBACK_FAILED:              # K2 L15 asked the owner about that one itself
                self._asked(out, self.book.ask(project_id, f"incident-told:{iid}", f"incident {iid}: {d['title']}. Nothing can be done "
                                               f"about it automatically: {'; '.join(d.get('reasons') or ())}"))

    def _end(self, project_id: str, iid: str, out: dict[str, list[Any]]) -> None:
        ok, _, serving = self.r.read(lambda v: self.book.over(v, iid))
        if not ok:
            return
        self._asked(out, self.book.ask_over(iid))
        if self.book.said_yes(project_id, self.book.over_key(iid, serving)):
            self.book.resolve(iid)
            out["resolved"].append(iid)


__all__ = ["FRESH_S", "HEALTH", "HealthLog", "Round", "health_id"]
