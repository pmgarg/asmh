"""Maintenance items: known vulnerabilities, ends of life, certificates, silent health failures, and the way each one is dealt
with in time (LLD C16.4, C16.7; FR-OP-02, FR-OP-04, FR-OP-07; stories S6.1.2, S6.1.4, S6.2.3).

An item is one record: the K5 maintenance item in `record`, and beside it what the controller needs. Its id follows from what
it is about, so the same vulnerability found again tomorrow, or in the next release, is the same item, and its due date counts
from the day it was FIRST seen. Nothing resets that day.

Whether a release is affected is read from the release: from its latest scan, or, for a reported vulnerability no scanner
knows, from whether a repair of this item was merged into it. An item says DONE only by what serves then: a new scan
without the finding, regression evidence of that release, and an answered notice for every release that had users.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import NotFound, PolicyDenied, PreconditionFailed, ValidationError, quotas, record_digest, thaw
from asmh.ops.interface import HEALTH_FAILURE, OpsPolicy, ReleaseFacts, Scan
from asmh.ops.records import (ACTOR, CLASS, TURN, Records, bounded, bounded_repair, derived, grant_in_force, iso, live, operations_task,
                              repair_lost, repairs_by, told, when)
from asmh.ops.reported import ROLE, WAIT, ShownByTest
from asmh.ops.resilience import WAITING_FOR_PRODUCTION, Resilience
from asmh.schemas import k5

ITEM, SCAN, NOTICE, EXPIRY = "maintenance_item", "vulnerability_scan", "vulnerability_notice", "expiry_date"
VULNERABILITY, EOL, CERTIFICATE, SILENT = "VULNERABILITY_ALERT", "DEPENDENCY_EOL", "CERTIFICATE_EXPIRY", "HEALTH_CHECK"
SEVERITY = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SERVED = ("CANARY", "PROMOTING", "DEPLOYED", "ROLLING_BACK", "ROLLED_BACK")      # states of a release that had, or may have had, users
MAX_FINDINGS = 5000
AT_ONCE = ("CRITICAL", "HIGH")                # work on the others starts START_DAYS before it is due
START_DAYS = 30


def severity_of(text: Any) -> str:
    """A severity nobody names is taken as the worst until somebody does."""
    t = str(text).strip().upper()
    return {"MODERATE": "MEDIUM"}.get(t, t) if t in (*SEVERITY, "MODERATE") else "CRITICAL"


class Maintenance:
    def __init__(self, records: Records, facts: ReleaseFacts, clock: Any, policy: OpsPolicy, resilience: Resilience, approvals: Any,
                 ask: Callable[..., str | None], answer: Callable[[str, str], bool | None], waits: Any,
                 open_incidents: Callable[[Any, str], list[Any]], shown: ShownByTest):
        """`ask`, `answer`: one durable question to the owner, and their yes, no or None. `waits`: the plane's
        WaitBounds, for a question that is about nothing any more and for what a person has to state."""
        self.r, self.facts, self.clock, self.policy, self.resilience, self.approvals = records, facts, clock, policy, resilience, approvals
        self.ask, self.answer, self.waits, self.open_incidents, self.shown = ask, answer, waits, open_incidents, shown

    # ------------------------------------------------------------------------------------------------------------ the records
    def _write(self, project_id: str, item_id: str, what: str, change: Callable[[Any, dict[str, Any] | None], dict[str, Any] | None],
               then: Any = None) -> dict[str, Any] | None:
        def edit(view: Any, cur: dict[str, Any] | None) -> dict[str, Any] | None:
            new = change(view, cur)
            if new is not None:
                rec = {k: v for k, v in new["record"].items() if k != "version"}
                if cur is not None and {**new, "record": rec} == {**cur, "record": {k: v for k, v in cur["record"].items() if k != "version"}}:
                    return None
                new = {**new, "record": {**rec, "version": (cur["record"]["version"] if cur else 0) + 1}}
                k5().validate("artifacts/maintenance-item.schema.json", new["record"])
            return new
        return self.r.revise_record(ITEM, item_id, project_id, what, edit, then)

    @staticmethod
    def get(view: Any, item_id: str) -> Any:
        p = view.projection(f"record:{ITEM}", item_id)
        if p is None:
            raise NotFound(f"no maintenance item {item_id}")
        return p

    def items(self, view: Any, project_id: str, *, done: bool = False) -> list[Any]:
        ps = [p for p in Records.of(view, ITEM, project_id) if done or p.data["record"]["state"] != "DONE"]
        return sorted(ps, key=lambda p: (p.data["record"]["due_by"], SEVERITY.index(p.data["record"]["severity"]), p.entity_id))

    def _due(self, first: str, severity: str) -> str:
        return iso(when(first) + timedelta(days=self.policy.vulnerability_days[severity]))

    def _found(self, project_id: str, kind: str, about: Sequence[str], *, source: str, severity: str, components: Sequence[str],
               releases: Sequence[str], due: str | None, **own: Any) -> str:
        """The item about this, opened, or brought up to date. Seen again after it was DONE, it is open again, and as old as it
        was."""
        iid = derived("art", project_id, kind, *about)

        def change(view: Any, cur: dict[str, Any] | None) -> dict[str, Any]:
            now = iso(self.clock.dt())
            first = cur["first_seen_at"] if cur else now
            old = cur["record"] if cur else {
                "artifact_type": "MaintenanceItem", "schema_version": "1.0.0-draft.3", "project_id": project_id, "created_at": now,
                "produced_by": {"principal": dict(ACTOR)}, "item_id": iid, "kind": kind, "state": "OPEN", "task_ids": [], "affected_releases": []}
            rec = {**old, "source": source, "severity": severity, "affected_components": sorted(components),
                   "affected_releases": sorted({*old["affected_releases"], *releases}), "due_by": due or self._due(first, severity),
                   "state": "OPEN" if old["state"] == "DONE" else old["state"]}
            if rec["state"] == "ACCEPTED_RISK" and SEVERITY.index(severity) < SEVERITY.index(old["severity"]):
                rec["state"] = "OPEN"                      # accepted at a lower severity than it has now
            return {"tasks": [], "about": list(about), "first_seen_at": first, **(cur or {}), "data_class": CLASS, **own, "record": rec}
        self._write(project_id, iid, "found", change)
        return iid

    # ------------------------------------------------------------------------------------------------------------ the scans
    @staticmethod
    def scan_of(view: Any, project_id: str, release_id: str) -> Any:
        return view.projection(f"record:{SCAN}", derived("art", project_id, SCAN, release_id))

    def _fresh(self, p: Any, hours: float, now: datetime) -> bool:
        ts = [when(p.data.get(k)) for k in ("finished_at", "database_at")] if p is not None else [None]
        return all(t is not None and -300 <= (now - t).total_seconds() <= hours * 3600 for t in ts)

    def _in_scope(self, view: Any, project_id: str) -> list[str]:
        """What takes production traffic, what a rollback would restore, and what is on its way to production."""
        exposed = list(self.facts.exposed(view, project_id))
        back = [self.facts.rollback_target(view, r) for r in exposed]
        coming = [p.entity_id for p in view.projections("release") if p.data.get("project_id") == project_id and p.state in WAITING_FOR_PRODUCTION]
        return list(dict.fromkeys(r for r in (*exposed, *back, *coming) if r))

    def scan(self, project_id: str, release_id: str) -> None:
        got = self.facts.scan(release_id)
        if not isinstance(got, Scan) or got.release_id != release_id or not got.reference:
            raise ValidationError(f"the scan is not a signed report about release {release_id}")
        if len(got.findings) > MAX_FINDINGS:
            raise ValidationError(f"the scan of {release_id} names {len(got.findings)} findings, more than {MAX_FINDINGS}: nobody reads them")
        found = sorted({(bounded(f.vulnerability, 100), bounded(f.package, 200), bounded(f.version, 100), severity_of(f.severity),
                         bounded(f.fixed_in, 200)) for f in got.findings})
        self.r.revise_record(SCAN, derived("art", project_id, SCAN, release_id), project_id, "scan", lambda v, cur: {
            "data_class": CLASS, "release": release_id, "reference": got.reference, "finished_at": got.finished_at, "database_at": got.database_at,
            "findings": [dict(zip(("vulnerability", "package", "version", "severity", "fixed_in"), f)) for f in found]})
        if not self._fresh(self.r.read(lambda v: self.scan_of(v, project_id, release_id)), self.policy.scan_hours, self.clock.dt()):
            raise PreconditionFailed(f"the scan of {release_id} is of {got.finished_at} with a database of {got.database_at}: too old to say anything")

    @staticmethod
    def _names(scan: Any, item: Mapping[str, Any]) -> bool:
        return any([f["vulnerability"], f["package"]] == list(item["about"]) for f in scan.data["findings"])

    def affected(self, view: Any, project_id: str, item_id: str, release_id: str) -> bool:
        """True also while it is not known."""
        d = self.get(view, item_id).data
        if d.get("report"):
            merged = set(self.facts.merged_tasks(view, release_id))
            return not any(t.entity_id in merged for t in repairs_by(view, project_id, d["tasks"]))
        scan = self.scan_of(view, project_id, release_id)
        return scan is None or self._names(scan, d)

    # ------------------------------------------------------------------------------------------------------ what opens an item
    def report(self, project_id: str, *, reporter: str, summary: str, severity: str, components: Sequence[str] = ()) -> str:
        """A vulnerability reported through the product's disclosure intake: an item with its deadline. The summary is kept as text and decides
        nothing; the severity is the one the person who took the report gave it. Who reported it stays with that person: a stranger's name or
        address is never recorded here, and an agent repairs the item (CR-0135)."""
        self.r.require_phase()
        if severity not in SEVERITY or not bounded(summary) or not bounded(reporter, 200):
            raise ValidationError(f"a report names its reporter, a summary and a severity of {list(SEVERITY)}")
        serving = self.r.read(lambda v: list(self.facts.exposed(v, project_id)))
        text = {"summary": told(summary, 2000)}
        return self._found(project_id, VULNERABILITY, ["report", record_digest(text)], source="disclosure intake", severity=severity,
                           components=[told(c, 200) for c in components] or [project_id], releases=serving, due=None, report=text)

    def note_expiry(self, project_id: str, kind: str, name: str, at: str, source: str) -> None:
        """The date at which a certificate or a dependency (a package URL without its version, or with the start of one) ends."""
        if kind not in (EOL, CERTIFICATE) or not bounded(name) or not bounded(source) or when(at) is None:
            raise ValidationError(f"an end date has a kind of {[EOL, CERTIFICATE]}, a name, a time with its zone and a source")
        self.r.revise_record(EXPIRY, derived("art", project_id, kind, name), project_id, "expiry", lambda v, cur: {
            "data_class": CLASS, "kind": kind, "name": bounded(name), "at": at, "source": bounded(source)})

    def _parts(self, release_id: str) -> list[str]:
        """The package URLs in the release's own SBOM, whose bytes have the digest the release names."""
        import json
        from asmh.core.api import bytes_digest
        digest, raw = self.facts.sbom(release_id)
        if bytes_digest(raw) != digest:
            raise ValidationError(f"the SBOM of {release_id} is not the one the release names")
        return [str(c.get("purl") or c.get("name")) for c in json.loads(raw).get("components") or ()]

    @staticmethod
    def _is(purl: str, name: str) -> bool:
        """`name` without a version is every version; with one (`@4.2`) it is that version and those below it (4.2.1, not 4.20)."""
        return purl == name or any(purl.startswith(name + sep) for sep in (("." , "+", "-", "?") if "@" in name else ("@", "?")))

    def _expiring(self, project_id: str) -> list[tuple[Any, list[str]]]:
        """(date record, the exposed releases it is about) for each date that matters now."""
        exposed, dates = self.r.read(lambda v: (list(self.facts.exposed(v, project_id)), Records.of(v, EXPIRY, project_id)))
        soon = self.clock.dt() + timedelta(days=self.policy.expiry_known_days)
        dates = [p for p in dates if when(p.data["at"]) <= soon]
        parts = {r: self._parts(r) for r in exposed} if any(p.data["kind"] == EOL for p in dates) else {}
        return [(p, exposed if p.data["kind"] == CERTIFICATE else [r for r, ps in parts.items() if any(self._is(x, p.data["name"]) for x in ps)])
                for p in dates]

    # ------------------------------------------------------------------------------------------------------------ one round
    def round(self, project_id: str) -> list[str]:
        """Scan what is due, open and update the items, move each one on. A failed step does not stop the others; all of them
        are named together at the end. Returns the approvals asked for."""
        asked: list[str] = []
        failed: list[str] = []

        def step(what: str, fn: Callable[[], Any]) -> Any:
            try:
                return fn()
            except Exception as e:  # noqa: BLE001 - named below; the round reports them
                failed.append(f"{what}: {type(e).__name__}: {bounded(e, 200)}")
                return None
        now = self.clock.dt()
        for rid in self.r.read(lambda v: self._in_scope(v, project_id)):
            if not self._fresh(self.r.read(lambda v: self.scan_of(v, project_id, rid)), self.policy.rescan_hours, now):
                step(f"scan of {rid}", lambda: self.scan(project_id, rid))
        step("findings", lambda: self._from_scans(project_id))
        step("reported vulnerabilities", lambda: self._from_reports(project_id))
        step("end dates", lambda: self._from_dates(project_id))
        step("health without an alert", lambda: self._from_health(project_id))
        for iid in self.r.read(lambda v: [p.entity_id for p in self.items(v, project_id)]):
            for name, fn in (("risk", self._risk_over), ("notices", self._notices), ("end", self._end), ("work", self._work)):
                got = step(f"{name} of item {iid}", lambda: fn(project_id, iid))
                asked += [got] if got else []
        step("tests of reported vulnerabilities", lambda: self._ask_for_tests(project_id))
        if failed:
            raise PreconditionFailed("; ".join(failed)[:2000])
        return asked

    def _from_scans(self, project_id: str) -> None:
        def seen(view: Any) -> dict[tuple[str, str], tuple[str, set[str], set[str]]]:
            out: dict[tuple[str, str], tuple[str, set[str], set[str]]] = {}
            for rid in self._in_scope(view, project_id):
                p = self.scan_of(view, project_id, rid)
                for f in p.data["findings"] if p is not None else ():
                    sev, rels, comps = out.get((f["vulnerability"], f["package"]), ("LOW", set(), set()))
                    out[(f["vulnerability"], f["package"])] = (min(sev, f["severity"], key=SEVERITY.index), rels | {rid},
                                                               comps | {f"{f['package']}@{f['version']}"})
            return out
        for (vid, package), (sev, rels, comps) in self.r.read(seen).items():
            self._found(project_id, VULNERABILITY, [vid, package], source=vid, severity=sev, components=sorted(comps), releases=sorted(rels), due=None)

    def _from_reports(self, project_id: str) -> None:
        """A release that went out since without the repair is affected too, and its users are told."""
        def facts(view: Any) -> list[tuple[Any, list[str]]]:
            return [(p, [r for r in self.facts.exposed(view, project_id) if self.affected(view, project_id, p.entity_id, r)])
                    for p in self.items(view, project_id) if p.data.get("report")]
        for p, releases in self.r.read(facts):
            rec = p.data["record"]
            self._found(project_id, VULNERABILITY, p.data["about"], source=rec["source"], severity=rec["severity"],
                        components=rec["affected_components"], releases=releases, due=None)

    def _from_dates(self, project_id: str) -> None:
        for p, releases in self._expiring(project_id):
            if releases:
                at = when(p.data["at"])
                self._found(project_id, p.data["kind"], [p.data["name"], p.data["at"]], source=p.data["source"], components=[p.data["name"]],
                            severity="HIGH" if at - self.clock.dt() <= timedelta(days=self.policy.expiry_notice_days) else "MEDIUM", releases=releases,
                            due=iso(at - timedelta(days=self.policy.expiry_notice_days)))

    def _below_objective(self, view: Any, project_id: str) -> bool:
        d = self.resilience.in_force(view, project_id)
        return d is not None and self.resilience.budget_used(view, project_id, d["text"]["services"][0], self.clock.dt()) >= 1

    def _from_health(self, project_id: str) -> None:
        """The checks fail below the objective and no incident is open about it."""
        def facts(view: Any) -> tuple[bool, list[str]]:
            told = any(i.kind == HEALTH_FAILURE for i in self.open_incidents(view, project_id))
            known = [p for p in self.items(view, project_id) if p.data["record"]["kind"] == SILENT]
            return self._below_objective(view, project_id) and not told and not known, list(self.facts.exposed(view, project_id))
        bad, releases = self.r.read(facts)
        if bad:
            now = self.clock.dt()
            self._found(project_id, SILENT, [iso(now)[:10]], source="scheduled health checks", severity="HIGH", components=[project_id],
                        releases=releases, due=iso(now + timedelta(days=self.policy.health_check_days)))

    # ------------------------------------------------------------------------------------------------------------ the work
    def _work(self, project_id: str, iid: str) -> str | None:
        """Its own OPERATIONS task, whose planner adds the REPAIR tasks; after TURN tasks without a repair the owner is asked."""
        def facts(view: Any) -> tuple[dict[str, Any], list[Any], list[Any]]:
            d = thaw(self.get(view, iid).data)
            return d, [t for t in (view.projection("task", x) for x in d["tasks"]) if t is not None], repairs_by(view, project_id, d["tasks"])

        def lost_repair(view: Any) -> str | None:
            return repair_lost(view, self.facts, project_id, repairs, [i.release_id for i in self.open_incidents(view, project_id) if i.release_id])
        d, own, repairs = self.r.read(facts)
        rec = d["record"]
        if rec["state"] in ("DONE", "ACCEPTED_RISK"):
            return None
        busy, fixed = live(own) or live(repairs), (lost := self.r.read(lost_repair)) is None
        state = "IN_PROGRESS" if fixed or any(t.state not in ("PENDING", "READY") for t in live(own) + live(repairs)) else "SCHEDULED" if busy else "OPEN"
        ids = sorted({*d["tasks"], *(t.entity_id for t in repairs)})
        self._write(project_id, iid, "work", lambda v, cur: {**cur, "record": {**cur["record"], "state": state, "task_ids": ids}}
                    if cur["record"]["state"] not in ("DONE", "ACCEPTED_RISK") else None)
        if busy or fixed or (rec["severity"] not in AT_ONCE and when(rec["due_by"]) - self.clock.dt() > timedelta(days=START_DAYS)):
            return None
        title = f"{rec['kind']} {rec['source']} in {', '.join(rec['affected_components'][:5])}, due by {rec['due_by']}" + (f". {lost}: another repair is needed" if lost else "")
        key = f"maintenance-stuck:{iid}:{len(own) // TURN}"
        if own and len(own) % TURN == 0 and self.answer(project_id, key) is not True:
            return self.ask(project_id, key, f"maintenance item {iid} ({title}): {len(own)} operations tasks ended without a repair. Yes starts "
                                             f"{TURN} more; no leaves it to you")
        tid = derived("tsk", iid, len(own) + 1)
        self._write(project_id, iid, "task", lambda v, cur: None if tid in cur["tasks"] else {
            **cur, "tasks": [*cur["tasks"], tid], "record": {**cur["record"], "state": "SCHEDULED", "task_ids": sorted({*cur["record"]["task_ids"], tid})}},
            lambda ctx, new: ctx.put_entity("task", tid, "PENDING", operations_task(
                ctx.view, project_id, {"kind": "MAINTENANCE", "maintenance_item": iid}, f"plan the work on maintenance item {iid}: {title}",
                "the plan holds the REPAIR tasks that end the item, or the diagnosis says why none is needed"), 0))
        return None

    def repair_refusal(self, view: Any, planner: Any, add: Mapping[str, Any]) -> str | None:
        iid = str((planner.data.get("authorization_basis") or {}).get("maintenance_item"))
        p = view.projection(f"record:{ITEM}", iid)
        if p is None or p.data["project_id"] != planner.data.get("project_id") or (p.data["tasks"] or [None])[-1] != planner.entity_id \
                or p.data["record"]["state"] in ("DONE", "ACCEPTED_RISK"):
            return f"K10: task {planner.entity_id} is not the present OPERATIONS task of an open maintenance item"
        return bounded_repair(add, self.policy.repair_budget, len(live(repairs_by(view, p.data["project_id"], p.data["tasks"]))), iid)

    # ------------------------------------------------------------------------------------------------------------ the notices
    def _notices(self, project_id: str, iid: str) -> str | None:
        """One notice record per affected release that had users. The owner tells them; the answer is the record's."""
        def facts(view: Any) -> tuple[dict[str, Any], list[str]]:
            d = thaw(self.get(view, iid).data)
            exposed = set(self.facts.exposed(view, project_id))
            rels = [r for r in d["record"]["affected_releases"] if (p := view.projection("release", r)) is not None
                    and (p.state in SERVED or r in exposed)]
            return d, rels
        d, served = self.r.read(facts)
        if d["record"]["kind"] != VULNERABILITY or not served:
            return None
        rec, key = d["record"], f"vulnerability-notice:{iid}:{record_digest(served)}"
        fix = f"it is repaired in the release after {served[-1]}" if rec["state"] == "DONE" else f"a repair is due by {rec['due_by']}"
        answer = {True: "SENT", False: "NOT_SENT"}.get(self.answer(project_id, key), "TO_SEND")
        for rid in served:
            self.r.revise_record(NOTICE, derived("art", iid, NOTICE, rid), project_id, "notice", lambda v, cur: {
                "data_class": CLASS, "at": iso(self.clock.dt()), "text": f"Release {rid} is affected by {rec['source']} ({rec['severity']}) in "
                f"{', '.join(rec['affected_components'][:5])}; {fix}.", **(cur or {}), "item": iid, "release": rid,
                "state": cur["state"] if cur and cur["state"] != "TO_SEND" else answer})
        waiting = self.r.read(lambda v: any(n.data["state"] == "TO_SEND" for n in self.notices(v, project_id, iid)))
        if waiting and d.get("notice_key") != key:              # more releases than the last question named: that one is over
            if d.get("notice_key"):
                self.waits.withdraw(project_id, d["notice_key"])
            self._write(project_id, iid, "notice", lambda v, cur: {**cur, "notice_key": key})
        return self.ask(project_id, key, f"Have you told the users of {', '.join(served)} about {rec['source']} ({rec['severity']}) in "
                                         f"{', '.join(rec['affected_components'][:3])}? No records that they were not told") if waiting else None

    @staticmethod
    def notices(view: Any, project_id: str, item_id: str) -> list[Any]:
        return [p for p in Records.of(view, NOTICE, project_id) if p.data["item"] == item_id]

    # ------------------------------------------------------------------------------------------------------------ the accepted risk
    def accept_risk(self, project_id: str, item_id: str, *, reason: str, until: str) -> str:
        """Ask the owner to live with the item until a day. Never for a CRITICAL vulnerability: that control is not waivable."""
        if self.approvals is None:
            raise PreconditionFailed("no approval service is composed: a risk cannot be accepted")
        d = self.r.read(lambda v: thaw(self.get(v, item_id).data))
        rec, end, now = d["record"], when(until), self.clock.dt()
        if d["project_id"] != project_id or rec["state"] == "DONE":
            raise PreconditionFailed(f"item {item_id} is not an open item of project {project_id}")
        if rec["kind"] == VULNERABILITY and rec["severity"] == "CRITICAL":
            raise PolicyDenied("FR-OP-07 cannot be waived: a critical vulnerability is repaired")
        if not bounded(reason) or end is None or not now < end <= now + timedelta(days=self.policy.accepted_risk_days):
            raise ValidationError(f"an accepted risk has a reason and ends within {self.policy.accepted_risk_days} days")
        text = {"item": item_id, "source": rec["source"], "severity": rec["severity"], "reason": told(reason), "until": until}
        self._write(project_id, item_id, "risk", lambda v, cur: {**cur, "risk": {"text": text}})
        apr = self.approvals.request(project_id=project_id, kind="RISK_ACCEPTANCE", subject=(ITEM, item_id),
                                     binds={"artifact_digests": [record_digest(text)]}, requested_by=dict(ACTOR), expires_in_s=int((end - now).total_seconds()),
                                     scope={"action": "approve.RISK_ACCEPTANCE", "target": f"live with {rec['source']} ({rec['severity']}) until {until}: "
                                                                                          f"{text['reason']}"[:900]})
        digest = self.r.read(lambda v: v.projection("approval", apr).data["binds_digest"])
        self._write(project_id, item_id, "risk-asked", lambda v, cur: {**cur, "risk": {"text": text, "approval": apr, "binds_digest": digest}})
        return apr

    @staticmethod
    def risk_binds(view: Any, item_id: str) -> dict[str, Any] | None:
        """Binds provider of the approval subject ITEM."""
        p = view.projection(f"record:{ITEM}", item_id)
        text = (p.data.get("risk") or {}).get("text") if p is not None else None
        return None if text is None else {"artifact_digests": [record_digest(thaw(text))]}

    def _risk_over(self, project_id: str, iid: str) -> None:
        """ACCEPTED_RISK as long as the owner's acceptance of exactly this holds, and not a minute longer."""
        def change(view: Any, cur: dict[str, Any] | None) -> dict[str, Any] | None:
            risk, rec, now = cur.get("risk") or {}, cur["record"], self.clock.dt()
            holds = bool(risk.get("approval")) and risk["text"]["severity"] == rec["severity"] and when(risk["text"]["until"]) > now \
                and not (rec["kind"] == VULNERABILITY and rec["severity"] == "CRITICAL") and grant_in_force(
                    view, risk["approval"], project_id, risk["binds_digest"], kind="RISK_ACCEPTANCE", subject={"type": ITEM, "id": iid}, now=now)
            if holds == (rec["state"] == "ACCEPTED_RISK"):
                return None
            return {**cur, "record": {**rec, "state": "ACCEPTED_RISK" if holds else "OPEN"}}
        self._write(project_id, iid, "risk", change)

    # ------------------------------------------------------------------------------------------------------------ the test of a reported one
    @quotas.one_act
    def state_test(self, project_id: str, item_id: str, said: Any, by: Mapping[str, Any]) -> None:
        """A person in the role qa states which test shows that a reported vulnerability is gone. The last statement counts."""
        def change(view: Any, cur: dict[str, Any] | None) -> dict[str, Any] | None:
            if cur is None or cur["project_id"] != project_id:
                raise NotFound(f"no maintenance item {item_id} in this project")
            new, old = self.shown.statement(view, project_id, cur, said, by), cur.get("shown_by") or {}
            return None if {**old, "at": ""} == {**new, "at": ""} else {**cur, "shown_by": new}
        self._write(project_id, item_id, "shown-by", change)

    def unstated(self, view: Any, project_id: str) -> list[dict[str, Any]]:
        """The reported vulnerabilities whose repair is planned and whose test nobody has stated, or not as it is now."""
        out = []
        for p in self.items(view, project_id):
            if p.data.get("report") and repairs_by(view, project_id, p.data["tasks"]) and (why := self.shown.problem(view, project_id, p.data)):
                rec = p.data["record"]
                out.append({"item": p.entity_id, "summary": p.data["report"]["summary"], "severity": rec["severity"], "due_by": rec["due_by"],
                            "affected_releases": list(rec["affected_releases"]), "why": why})
        return out

    def _ask_for_tests(self, project_id: str) -> None:
        rows = self.r.read(lambda v: self.unstated(v, project_id))
        ids = sorted(r["item"] for r in rows)
        asked = ((self.waits.record(project_id, WAIT) or {}).get("escalation") or {}).get("details") or {}
        if asked and asked.get("items") != ids:
            self.waits.settle(project_id, WAIT)                # nobody is asked any more, or about other items
        if rows:
            self.waits.escalate(project_id, WAIT, f"{len(rows)} reported vulnerabilities wait for a person in the role {ROLE} to state which test obligation of the "
                                f"approved design shows that the fault is gone: {', '.join(ids[:8])}. Until then the items cannot be closed",
                                details={"items": ids}, hold=False)

    # ------------------------------------------------------------------------------------------------------------ the end
    def over(self, view: Any, project_id: str, iid: str) -> tuple[bool, str]:
        """Whether what serves now shows that the item is dealt with, and why not."""
        d = self.get(view, iid).data
        rec, sv, now = d["record"], self.facts.serving(view, project_id), self.clock.dt()
        if rec["kind"] == SILENT:
            return (False, "the health checks are still below the objective") if self._below_objective(view, project_id) else (True, "")
        if rec["kind"] in (EOL, CERTIFICATE):
            return False, "decided by its date and the parts that serve"
        if sv is None:
            return False, "no release serves"
        for rid in self.facts.exposed(view, project_id):
            if self.affected(view, project_id, iid, rid):
                return False, f"release {rid} takes production traffic and is affected"
        scan = self.scan_of(view, project_id, sv)
        if not self._fresh(scan, self.policy.scan_hours, now) or when(scan.data["finished_at"]) < when(d["first_seen_at"]):
            return False, f"release {sv} was not scanned again since"
        if self._names(scan, d):
            return False, f"the scan of release {sv} still finds it"
        if d.get("report"):
            try:
                self.shown.shown(view, project_id, d, sv)
            except PreconditionFailed as e:
                return False, f"no regression evidence: {e.detail}"
        else:                                                  # the scan names it, and does not any more: the release's whole suite is the test
            gate = next((g for g in view.projection("release", sv).data.get("gates") or () if g["gate"] == "REGRESSION"), {})
            if gate.get("state") != "PASS" or not gate.get("evidence_ids"):
                return False, f"no regression evidence: the regression gate of release {sv} is {gate.get('state')}"
        open_ = [n.data["release"] for n in self.notices(view, project_id, iid) if n.data["state"] == "TO_SEND"]
        if open_:
            return False, f"it is not known whether the users of {', '.join(open_)} were told"
        return True, ""

    def close(self, project_id: str, iid: str) -> None:
        """DONE, by what is true in the transaction that writes it; PreconditionFailed says what is missing."""
        def check(view: Any) -> None:
            ok, why = self.over(view, project_id, iid)
            if not ok:
                raise PreconditionFailed(f"item {iid} is not dealt with: {why}")
        self.r.read(check)

        def end(view: Any, cur: Mapping[str, Any]) -> dict[str, Any]:
            sv = str(self.facts.serving(view, project_id))
            return {"at": iso(self.clock.dt()), "serving": sv, **({"shown": self.shown.shown(view, project_id, cur, sv)} if cur.get("report") else {})}
        self._write(project_id, iid, "done", lambda v, cur: {**cur, "closed": end(v, cur),
                                                             "record": {**cur["record"], "state": "DONE"}}, lambda ctx, new: self._stop(ctx, check, new))

    @staticmethod
    def _stop(ctx: Any, check: Callable[[Any], None], new: Mapping[str, Any]) -> None:
        check(ctx.view)
        for t in live(t for t in (ctx.view.projection("task", x) for x in new["tasks"]) if t is not None):
            ctx.put_entity("task", t.entity_id, t.state, {**thaw(t.data), "cancel_requested": True, "cancel_reason": "its maintenance item is done"}, t.version)

    def _end(self, project_id: str, iid: str) -> None:
        d = self.r.read(lambda v: thaw(self.get(v, iid).data))
        if d["record"]["kind"] in (EOL, CERTIFICATE):
            if not self.r.read(lambda v: list(self.facts.exposed(v, project_id))):
                return                                     # nothing serves: that a part is gone is not shown
            if not any(p.data["name"] == d["about"][0] and p.data["at"] == d["about"][1] and rels for p, rels in self._expiring(project_id)):
                self._write(project_id, iid, "done", lambda v, cur: {**cur, "closed": {"at": iso(self.clock.dt())}, "record": {**cur["record"], "state": "DONE"}},
                            lambda ctx, new: self._stop(ctx, lambda view: None, new))
        elif self.r.read(lambda v: self.over(v, project_id, iid))[0]:
            self.close(project_id, iid)

    # ------------------------------------------------------------------------------------------------------- the release decision
    def refusals(self, view: Any, project_id: str, release_id: str, now: datetime) -> list[str]:
        out = []
        if not self._fresh(self.scan_of(view, project_id, release_id), self.policy.scan_hours, now):
            out.append(f"C16.7: release {release_id} was not compared with the known vulnerabilities in the last {self.policy.scan_hours:g} hours")
        for p in self.items(view, project_id):
            rec = p.data["record"]
            if rec["kind"] == VULNERABILITY and rec["severity"] == "CRITICAL" and when(rec["due_by"]) < now \
                    and self.affected(view, project_id, p.entity_id, release_id):
                out.append(f"C16.7: {rec['source']} ({p.entity_id}) is critical, was due by {rec['due_by']}, and this release is affected")
        return out


__all__ = ["CERTIFICATE", "EOL", "ITEM", "SILENT", "VULNERABILITY", "Maintenance", "severity_of"]
