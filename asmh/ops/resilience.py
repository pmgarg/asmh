"""What a product must be able to survive before a release of it goes to production (LLD C16.6; FR-OP-06; story S6.2.2).

* the DECLARATION: the service level objective, the dependencies and what the product does without each critical one, the
  drill interval and recovery targets, the disclosure intake, and the RUNBOOK: for the service and for each critical dependency, how
  its failure is seen and what a person then does. It counts only as the exact text the owner said yes to;
* the ERROR BUDGET: the seconds the objective allows to fail in its window, less the seconds production was seen failing.
  Used up, a release goes out only under the owner's RISK_ACCEPTANCE of this release at this level of use;
* the DRILLS: a restore and a disaster recovery within the interval, and for every critical dependency a failure injected
  into THIS release. Each is signed evidence of the verification controller. The latest one decides: an older pass does not
  outweigh a later failure.

Trusted: the owner's approvals, the signed evidence as its store verified it, the plane's own health records and clock.
"""
from __future__ import annotations

import json
import math
from datetime import datetime, timedelta
from typing import Any, Callable, Collection, Mapping, Sequence

from asmh.core.api import NotFound, ValidationError, record_digest, thaw
from asmh.ops.incidents import INCIDENT, MONITORING_ALERT
from asmh.ops.interface import UNKNOWN, EvidenceReader, ReleaseFacts
from asmh.ops.look import HEALTH, HealthLog
from asmh.ops.records import CLASS, Records, bounded, derived, grant_in_force, iso, when

DECLARATION = "operations_declaration"
BUDGET_RISK = "error_budget_risk"             # record and approval subject: this release at this level of use
RESTORE, RECOVERY = "OPS-DRILL-RESTORE", "OPS-DRILL-DISASTER-RECOVERY"
INTAKE = "OPS-DISCLOSURE-INTAKE"              # what the release publishes names the declared contact (C16.7)
WITHOUT = ("SERVES", "REFUSES")               # what the product does without a dependency: goes on, or says no and recovers
MAX_STEPS = 20
NOT_APPLICABLE = "NOT_APPLICABLE"             # the recovery point of a product that was independently shown to keep nothing, and of no other
NOTHING = "NOTHING"                           # what a drill saw a product store (CR-0133): then only its place can be lost
WAITING_FOR_PRODUCTION = ("STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED", "CANARY", "PROMOTING")


def fault_obligation(dependency: str) -> str:
    return f"OPS-FAULT:{dependency}"


def _number(v: Any, low: float, high: float) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and low <= v <= high


def _entry(e: Any) -> dict[str, Any] | None:
    """One entry of the runbook in its one shape; None: nobody wrote it."""
    if not isinstance(e, Mapping) or not isinstance(e.get("seen_by"), str) or not isinstance(e.get("steps"), (list, tuple)):
        return None
    steps = [bounded(x, 300) if isinstance(x, str) else "" for x in e["steps"]]
    return {"seen_by": bounded(e["seen_by"], 300), "steps": steps} if bounded(e["seen_by"]) and 0 < len(steps) <= MAX_STEPS and all(steps) else None


def critical_dependencies(runtime: Mapping[str, Any], text: Mapping[str, Any]) -> list[str]:
    """The dependencies of this runtime manifest that the declaration calls critical, by name."""
    return [n for n in sorted({str(x["name"]) for x in runtime.get("dependencies") or ()}) if text["dependencies"].get(n, {}).get("critical")]


def watch_answer(runtime: Mapping[str, Any], text: Mapping[str, Any], without: Mapping[str, tuple[str | None, str | None]],
                 alerted: Collection[str]) -> tuple[str | None, str, dict[str, Any]]:
    """The decision of the gate item OPS-3 (`Resilience.watched` says what it asks), from what its caller read and trusts: (PASS, FAIL or None
    when nobody can say yet, why, facts). ``runtime``: the runtime manifest of the release; ``text``: the declaration as `checked_declaration`
    returned it; ``without``: per critical dependency what a passing drill saw the product do without it (REFUSES, DEAD, WORKS), or None and why
    there is no such drill; ``alerted``: the names about which an alert arrived once."""
    service, deps = text["services"][0]["name"], sorted({str(x["name"]) for x in runtime.get("dependencies") or ()})
    lacks, unknown = [], []
    if not runtime.get("readiness") and not runtime.get("monitoring"):
        lacks.append("the runtime manifest names nothing that production could be asked (readiness, monitoring)")
    lacks += [f"the declaration says nothing about {n}" for n in deps if n not in text["dependencies"]]
    critical = critical_dependencies(runtime, text)
    lacks += [f"the runbook has no entry for {n}" for n in (service, *critical) if _entry((text.get("runbook") or {}).get(n)) is None]
    shown = {service: "health question"}
    for n in critical:
        did, why = without.get(n, (None, "no drill of it was given"))
        if why or did is None:
            unknown.append(f"failure of {n} injected: {why or 'the drill does not say what the product did'}")
        elif did in ("REFUSES", "DEAD"):
            shown[n] = "health question"
        elif n in alerted:
            shown[n] = "alert"
        else:
            lacks.append(f"the product goes on without {n}, so the health question does not show its failure, and no alert about it ever arrived")
    facts = {"components": [service, *critical], "seen_by": shown}
    if lacks or unknown:
        return "FAIL" if lacks else None, "; ".join([*lacks, *unknown]), facts
    return "PASS", f"{', '.join(facts['components'])}: watched, and in the runbook of the declaration", facts


def checked_declaration(d: Mapping[str, Any]) -> dict[str, Any]:
    """The declaration in its one shape; ValidationError names everything that is missing or out of range."""
    bad: list[str] = []
    services, deps, drills, intake = d.get("services"), d.get("dependencies"), d.get("drills"), d.get("disclosure")
    if not isinstance(services, Sequence) or len(services) != 1 or not isinstance(services[0], Mapping):
        bad.append("services: exactly one, because production is asked one question for the whole product")
        s: Mapping[str, Any] = {}
    else:
        s = services[0]
        if not bounded(s.get("name", ""), 100):
            bad.append("services[0].name")
        if not _number(s.get("objective"), 0.5, 0.9999):
            bad.append("services[0].objective: the share of time that must be good, 0.5 to 0.9999")
        if not _number(s.get("window_days"), 1, 90):
            bad.append("services[0].window_days: 1 to 90")
    kept: dict[str, dict[str, Any]] = {}
    for x in deps if isinstance(deps, Sequence) and not isinstance(deps, str) else [None]:
        name = bounded(x.get("name", ""), 100) if isinstance(x, Mapping) else ""
        if not name or name in kept or not isinstance(x.get("critical"), bool):
            bad.append(f"dependencies: each has its own name and says whether it is critical ({name or x!r})")
            continue
        if x["critical"] and (x.get("without") not in WITHOUT or not _number(x.get("recovery_s"), 1, 86400)):
            bad.append(f"dependencies.{name}: a critical one says what the product does without it ({' or '.join(WITHOUT)}) and "
                       f"within how many seconds it recovers (recovery_s)")
        if not x["critical"] and not bounded(x.get("reason", "")):
            bad.append(f"dependencies.{name}: the reason why the product does not depend on it")
        kept[name] = {k: (bounded(x[k]) if k == "reason" else x[k]) for k in ("critical", "without", "recovery_s", "reason") if k in x}
    if not isinstance(drills, Mapping) or not all(_number(drills.get(k), 1, high) for k, high in
                                                  (("interval_days", 366), ("rto_s", 30 * 86400), ("rpo_s", 30 * 86400))):
        bad.append("drills: interval_days (1 to 366), rto_s and rpo_s (1 second to 30 days)")
    if not isinstance(intake, Mapping) or not bounded(intake.get("contact", ""), 200) or not bounded(intake.get("policy", ""), 500):
        bad.append("disclosure: contact (where a vulnerability is reported) and policy (what the reporter can expect)")
    book, need = d.get("runbook"), [bounded(s.get("name", ""), 100), *(k for k, x in kept.items() if x.get("critical"))]
    runbook = {k: _entry(book.get(k)) for k in need} if isinstance(book, Mapping) else {}
    if missing := [k for k in need if not runbook.get(k)]:
        bad.append(f"runbook: how the failure of {', '.join(missing)} is seen (seen_by) and what a person then does (steps, 1 to {MAX_STEPS})")
    if isinstance(book, Mapping) and (stray := sorted(bounded(k, 100) for k in book if k not in need)):
        bad.append(f"runbook: {', '.join(stray)} is neither the service nor a critical dependency")
    if bad:
        raise ValidationError("operations declaration: " + "; ".join(bad))
    return {"services": [{"name": bounded(s["name"], 100), "objective": s["objective"], "window_days": s["window_days"]}],
            "dependencies": {k: kept[k] for k in sorted(kept)}, "drills": {k: drills[k] for k in ("interval_days", "rto_s", "rpo_s")},
            "disclosure": {"contact": bounded(intake["contact"], 200), "policy": bounded(intake["policy"], 500)}, "runbook": runbook}


class Resilience:
    def __init__(self, records: Records, facts: ReleaseFacts, evidence: EvidenceReader, clock: Any, log: HealthLog, approvals: Any,
                 ask: Callable[..., str | None], said_yes: Callable[[str, str], str | None],
                 design: Callable[[Any, str], str | None] = lambda view, project_id: None):
        """`approvals`: the plane's ApprovalService (for the RISK_ACCEPTANCE); None = a used-up budget cannot be accepted."""
        self.r, self.facts, self.evidence, self.clock, self.log = records, facts, evidence, clock, log
        self.approvals, self.ask, self.said_yes, self.design = approvals, ask, said_yes, design

    # ------------------------------------------------------------------------------------------------------- the declaration
    @staticmethod
    def _key(digest: str) -> str:
        return f"operations-declaration:{digest}"

    def declare(self, project_id: str, declaration: Mapping[str, Any]) -> str | None:
        """Propose the declaration; the approval the owner is asked for, None when this text was asked about before. The one
        in force stays in force until the owner said yes to the new one."""
        self.r.require_phase()
        if self.r.read(lambda v: v.projection("project", project_id)) is None:
            raise NotFound(f"no project {project_id}")
        text = checked_declaration(declaration)
        digest = record_digest(text)
        self.r.revise_record(DECLARATION, derived("art", project_id, DECLARATION), project_id, "declare",
                             lambda v, cur: {**(cur or {"data_class": "SPEC"}), "proposed": {"text": text, "digest": digest}})
        s, crit = text["services"][0], [k for k, d in text["dependencies"].items() if d["critical"]]
        return self.ask(project_id, self._key(digest), f"Are these the operating targets of the product? {s['name']} works "
                        f"{100 * s['objective']:g} % of the time over {s['window_days']} days; critical dependencies: {', '.join(crit) or 'none'}; "
                        f"a restore drill every {text['drills']['interval_days']} days, back within {text['drills']['rto_s']} s with at most "
                        f"{text['drills']['rpo_s']} s of data lost; vulnerabilities are reported to {text['disclosure']['contact']}. "
                        f"When something fails, a person does this: " + "; ".join(
                            f"{k} (seen by {bounded(e['seen_by'], 80)}): {bounded(', then '.join(e['steps']), 200)}" for k, e in text["runbook"].items()),
                        declaration=digest, runbook=text["runbook"])

    def settle(self, project_id: str) -> None:
        """Take the proposed declaration into force once the owner said yes to exactly it."""
        rid = derived("art", project_id, DECLARATION)
        p = self.r.read(lambda v: v.projection(f"record:{DECLARATION}", rid))
        new = thaw(p.data).get("proposed") if p is not None else None
        yes = self.said_yes(project_id, self._key(new["digest"])) if new else None
        if yes is None or (p.data.get("active") or {}).get("digest") == new["digest"]:
            return
        binds = self.r.read(lambda v: v.projection("approval", yes).data["binds_digest"])
        self.r.revise_record(DECLARATION, rid, project_id, "in-force", lambda v, cur: None if cur["proposed"] != new else
                             {**cur, "active": {**new, "approval": yes, "binds_digest": binds, "at": iso(self.clock.dt())}})

    def in_force(self, view: Any, project_id: str) -> dict[str, Any] | None:
        p = view.projection(f"record:{DECLARATION}", derived("art", project_id, DECLARATION))
        a = thaw(p.data).get("active") if p is not None else None
        ok = a is not None and record_digest(a["text"]) == a["digest"] and grant_in_force(view, a["approval"], project_id, a["binds_digest"])
        return a if ok else None

    # ------------------------------------------------------------------------------------------------------- the error budget
    def budget_used(self, view: Any, project_id: str, service: Mapping[str, Any], now: datetime) -> float:
        """The share of the window's error budget that production was seen failing (1.0 = used up)."""
        first = iso(now - timedelta(days=service["window_days"]))[:10]
        failed = sum(float(day["failed_s"]) for p in Records.of(view, HEALTH, project_id) for d, day in p.data["days"].items() if d >= first)
        return failed / ((1 - service["objective"]) * service["window_days"] * 86400)

    @staticmethod
    def _digests(view: Any, release_id: str) -> list[str]:
        p = view.projection("release", release_id)
        return sorted(a["digest"] for a in p.data.get("artifacts") or ()) if p is not None else []

    def _risk(self, view: Any, project_id: str, release_id: str, declared: Mapping[str, Any], used: float) -> tuple[str, dict[str, Any]]:
        """The risk the owner accepts: this release with these artifacts under this declaration, until the use reaches the
        next whole budget."""
        level = math.floor(used) + 1
        text = {"release": release_id, "artifacts": self._digests(view, release_id), "declaration": declared["digest"], "up_to_budgets": level}
        return derived("art", project_id, BUDGET_RISK, record_digest(text)), text

    @staticmethod
    def risk_binds(view: Any, record_id: str) -> dict[str, Any] | None:
        """Binds provider of the approval subject BUDGET_RISK."""
        p = view.projection(f"record:{BUDGET_RISK}", record_id)
        return None if p is None else {"artifact_digests": [record_digest(thaw(p.data["risk"]))]}

    def _accepted(self, view: Any, project_id: str, risk_id: str, now: datetime) -> bool:
        p = view.projection(f"record:{BUDGET_RISK}", risk_id)
        return p is not None and any(grant_in_force(view, a, project_id, p.data["binds_digest"], kind="RISK_ACCEPTANCE",
                                                    subject={"type": BUDGET_RISK, "id": risk_id}, now=now) for a in p.data.get("approvals") or ())

    def ask_for_risk(self, project_id: str) -> list[str]:
        """For each release on its way to production while the budget is used up: the owner's RISK_ACCEPTANCE, asked once and
        again after it lapsed unanswered. Returns the approvals asked for now."""
        now = self.clock.dt()

        def wanted(view: Any) -> list[tuple[str, dict[str, Any], float]]:
            d = self.in_force(view, project_id)
            used = self.budget_used(view, project_id, d["text"]["services"][0], now) if d else 0.0
            if used < 1:
                return []
            out = [(*self._risk(view, project_id, p.entity_id, d, used), used) for p in view.projections("release")
                   if p.data.get("project_id") == project_id and p.state in WAITING_FOR_PRODUCTION]
            return [x for x in out if not self._answered(view, x[0])]
        asked = []
        for risk_id, text, used in self.r.read(wanted) if self.approvals is not None else ():
            binds = {"artifact_digests": [record_digest(text)]}
            self.r.revise_record(BUDGET_RISK, risk_id, project_id, "risk", lambda v, cur: None if cur else {
                "data_class": CLASS, "risk": text, "at": iso(now), "approvals": []})
            apr = self.approvals.request(project_id=project_id, kind="RISK_ACCEPTANCE", subject=(BUDGET_RISK, risk_id), binds=binds,
                                         scope={"action": "approve.RISK_ACCEPTANCE", "target": (
                                             f"release {text['release']} goes to production although {used:.0%} of the error budget is used "
                                             f"(accepted up to {text['up_to_budgets']} budgets)")},
                                         requested_by={"id": "asmh-operations", "kind": "service"}, expires_in_s=7 * 86400)
            digest = self.r.read(lambda v: v.projection("approval", apr).data["binds_digest"])
            self.r.revise_record(BUDGET_RISK, risk_id, project_id, "asked", lambda v, cur: {
                **cur, "binds_digest": digest, "approvals": [*cur["approvals"], apr]})
            asked.append(apr)
        return asked

    @staticmethod
    def _answered(view: Any, risk_id: str) -> bool:
        """An approval of this risk is open or decided: nobody is asked again (a no stays a no at this level of use)."""
        p = view.projection(f"record:{BUDGET_RISK}", risk_id)
        got = [view.projection("approval", a) for a in (p.data.get("approvals") or ())] if p is not None else []
        return any(a is not None and a.state not in ("EXPIRED", "STALE") for a in got)

    # ------------------------------------------------------------------------------------------------------------ the drills
    def _records(self, view: Any, project_id: str, obligation: str, artifacts: Sequence[str] | None) -> list[Mapping[str, Any]]:
        got = [r for r in self.evidence.verified(project_id, obligation) if r.get("project_id") == project_id
               and r.get("obligation_id") == obligation and (r.get("observation") or {}).get("channel") == "CONTROLLER_OBSERVED"
               and when(r.get("created_at")) is not None]
        if artifacts is not None:
            got = [r for r in got if sorted(r["subject"]["artifact_digests"]) == list(artifacts)]
        else:
            known = {tuple(self._digests(view, p.entity_id)) for p in view.projections("release") if p.data.get("project_id") == project_id}
            got = [r for r in got if tuple(sorted(r["subject"]["artifact_digests"])) in known]
        return sorted(got, key=lambda r: (when(r["created_at"]), str(r["id"])))

    def drill_problem(self, view: Any, project_id: str, obligation: str, now: datetime, limits: Mapping[str, float], *,
                      artifacts: Sequence[str] | None = None, interval_days: float | None = None,
                      release: Sequence[str] | None = None) -> str | None:
        """Why the obligation has no passing record, by its latest one. `limits`: the measured values it must state, each at
        most this. `artifacts`: it must be about exactly these; without them it must be about some release of the project,
        made within `interval_days`. `release`: the artifacts of the release that is decided about; a drill of a product that stored
        nothing measures no loss of data (CR-0133), so it is about exactly the release it was made with."""
        got = self._records(view, project_id, obligation, artifacts)
        if not got:
            return "it was never done" + (" on this release" if artifacts is not None else "")
        last = got[-1]
        age = (now - when(last["created_at"])).total_seconds()
        if age < -60 or (interval_days is not None and age > interval_days * 86400):
            return f"the last one is of {last['created_at']}, the declared interval is {interval_days} days"
        if last["result"]["outcome"] != "PASS":
            return f"the last one ({last['id']}) ended {last['result']['outcome']}: {bounded(last['result'].get('details'), 200)}"
        try:
            m = json.loads(last["result"]["details"])
            if isinstance(m, Mapping) and m.get("stored") == NOTHING and release is not None:
                if sorted(last["subject"]["artifact_digests"]) != list(release):
                    return f"the last one ({last['id']}) is of a release that stored nothing, and says nothing about the data of this one"
                if not isinstance(m.get("design"), str):
                    return f"the last one ({last['id']}) names no approved design that says the product stores nothing"
                if m["design"] != (now_approved := self.design(view, project_id)):
                    return f"the last one ({last['id']}) rests on the design {m['design']}, and the approved design in force is {now_approved or 'not there'}"
                if m.get("rpo_s") != NOT_APPLICABLE:
                    return f"the last one ({last['id']}) does not say that a recovery point is {NOT_APPLICABLE}"
                limits = {k: v for k, v in limits.items() if k == "rto_s" and obligation == RECOVERY}
            over = [f"{k} {m[k]} is over the declared {v}" for k, v in limits.items() if not _number(m[k], 0, v)]
        except (ValueError, TypeError, KeyError):
            return f"the last one ({last['id']}) names no measured recovery"
        return "; ".join(over) or None

    # ------------------------------------------------------------------------------------------------ the gate item OPS-3 (gates.yaml)
    def watched(self, view: Any, project_id: str, release_id: str, now: datetime) -> tuple[str | None, str, dict[str, Any]]:
        """Monitoring, alerts and runbook are present for every component of this release: (PASS, FAIL or None when nobody can say yet, why,
        facts). The components are those of the runtime manifest the release was built with, never of the declaration alone.

        * the SERVICE: the runtime manifest says what production can be asked, which the operations loop does on every tick;
        * a critical DEPENDENCY: its failure, injected into this release, stopped the product's answers, so the same question shows it. If the
          product goes on without it, that question shows nothing: then an alert about it must have arrived once;
        * for each of them the entry of the runbook in the declaration that the owner approved."""
        def record(kind: str, fits: Callable[[Mapping[str, Any]], bool]) -> Any:
            return next((p.data for p in view.projections(f"record:{kind}") if fits(p.data)), None)
        rel, made = view.projection("release", release_id), view.projection("record:release_manifest", release_id)
        if rel is None or made is None or {rel.data.get("project_id"), made.data.get("project_id")} != {project_id}:
            return None, f"there is no release {release_id} with a manifest in this project", {}
        used = thaw(made.data)["runtime_manifest"]
        found = record("runtime_manifest", lambda d: d["record"]["project_id"] == project_id and d["record"]["manifest_version"] == used["version"]
                       and record_digest(thaw(d["record"]["manifest"])) == used["digest"])
        if found is None:
            return None, f"the runtime manifest this release was built with (version {used['version']}) is not on record", {}
        runtime, d = thaw(found["record"]["manifest"]), self.in_force(view, project_id)
        if d is None:
            return None, "the owner has approved no operations declaration, so there is no runbook", {}
        arts, without = self._digests(view, release_id), {}
        for n in critical_dependencies(runtime, d["text"]):
            why = self.drill_problem(view, project_id, fault_obligation(n), now, {}, artifacts=arts)
            without[n] = (None, why) if why else (json.loads(self._records(view, project_id, fault_obligation(n), arts)[-1]["result"]["details"]).get("without"), None)
        alerted = {n for n in without if record(INCIDENT, lambda i, n=n: i["project_id"] == project_id and i["kind"] == MONITORING_ALERT and i.get("service") == n)}
        outcome, why, facts = watch_answer(runtime, d["text"], without, alerted)
        return outcome, f"{why} {d['digest']}" if outcome == "PASS" else why, {"runtime_manifest": used, **facts}

    # ----------------------------------------------------------------------------------------------------- the release decision
    def refusals(self, view: Any, project_id: str, release_id: str, now: datetime) -> list[str]:
        d = self.in_force(view, project_id)
        if d is None:
            return ["C16.6: no operations declaration (objective, dependencies, drills, disclosure intake) is approved by the owner"]
        t, out = d["text"], []
        service, drills, arts = t["services"][0], t["drills"], self._digests(view, release_id)
        manifests = [p.data["record"] for p in view.projections("record:runtime_manifest")
                     if (p.data.get("record") or {}).get("project_id") == project_id]
        if not manifests:
            out.append("C16.6: no runtime manifest says what the product depends on")
        else:
            uses = {x["name"] for x in max(manifests, key=lambda m: m["manifest_version"])["manifest"].get("dependencies") or ()}
            if missing := sorted(uses - set(t["dependencies"])):
                out.append(f"C16.6: the product depends on {', '.join(missing)}, about which the operations declaration says nothing")
        serving = self.facts.serving(view, project_id)
        if serving is not None and serving != release_id and serving in self.facts.exposed(view, project_id):   # replaced: nobody can look any more
            status, why = self.log.last(view, project_id, serving)
            if status in (None, UNKNOWN):
                out.append(f"C16.6: how much of the error budget is used is not known: of the serving release {serving}, {why}")
        used = self.budget_used(view, project_id, service, now)
        if used >= 1 and not self._accepted(view, project_id, self._risk(view, project_id, release_id, d, used)[0], now):
            out.append(f"C16.6: the error budget is used up ({used:.0%} of {service['window_days']} days at {100 * service['objective']:g} %) "
                       f"and no RISK_ACCEPTANCE of the owner is bound to this release")
        for name, ob in (("restore drill", RESTORE), ("disaster recovery drill", RECOVERY)):
            if why := self.drill_problem(view, project_id, ob, now, {k: drills[k] for k in ("rto_s", "rpo_s")},
                                         interval_days=drills["interval_days"], release=arts):
                out.append(f"C16.6: {name}: {why}")
        for name, dep in t["dependencies"].items():
            if dep["critical"] and (why := self.drill_problem(view, project_id, fault_obligation(name), now,
                                                              {"rto_s": dep["recovery_s"]}, artifacts=arts)):
                out.append(f"C16.6: failure of {name} injected: {why}")
        if why := self.drill_problem(view, project_id, INTAKE, now, {}, artifacts=arts):
            out.append(f"C16.7: the published way to report a vulnerability: {why}")
        return out


__all__ = ["BUDGET_RISK", "DECLARATION", "INTAKE", "RECOVERY", "RESTORE", "WITHOUT", "Resilience", "checked_declaration", "fault_obligation"]
