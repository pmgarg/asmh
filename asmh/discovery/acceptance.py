"""Stakeholder acceptance of an increment and the readings after release (S3.3.2; FR-RQ-14, mandatory control; LLD C06.8, CR-0121).

* `review` refuses a discovery report without a complete plan at intake: the `contact_ref` of each accepting role must be a person of
  the trusted directory who may decide a REVIEW approval.
* `ask` puts each release that passed staging before those people. An increment is the release's exact bytes, so another build is
  another increment. A person's no stands for that increment; the way on is a new one. A lapsed question is asked again; one that
  somebody else answered is asked again MAX_FOREIGN times and then stays an open item.
* `check` is the controller check of gate item PVP-1. It reads committed state only and never trusts the plan's author: the report
  must be the one a DISCOVERY approval put in force.
* After a later request, or after an approved requirement was replaced or withdrawn, the report does not simply go on: `report_question` puts it
  before the owner, and until the owner's verified file says that its assumptions, people and scope still hold for exactly these changes, nothing
  is asked and PVP-1 is FAIL. An acceptance binds these changes too, so one from before them does not count after them.
* `outcome_items` lists, from the release on, every declared business measure without a reading; `decide` records a reading from the
  owner's verified file.

The accessibility check is the Web/SaaS profile's own mandatory one (WEB-QLT-1, planned by C10 for the whole product). A declared
journey counts as passed when the QUALITY gate of this release is PASS; a waived gate does not satisfy this control.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ReadView, ValidationError, record_digest, thaw
from asmh.discovery.intake import review_report
from asmh.discovery.report import PLAN_FIELD, effective
from asmh.discovery.validation_plan import (ACCEPTANCE_APPROVAL_KIND, WEB_SAAS_PROFILE, Acceptance, ProductValidationPlan, _utc,
                                            acceptance_binds, obligations, open_items, parse_plan, promotion_refusal)
from asmh.policy.api import APPROVER_ROLES, binds_digest

CONTROLLER = {"id": "asmh-product-validation", "kind": "service"}
SUBJECT = "stakeholder_acceptance"                   # record type and approval subject type
READING = "outcome_reading"
CHECK = "product_validation.accepted"                # gate item PVP-1 names it
STANDS = "discovery_report_standing"                 # the owner's word on a report after later changes
CAPABILITY, OPERATIONS = "VALIDATION", ("reading", "report_stands")
AFTER_STAGING = frozenset({"STAGING_VERIFIED", "READY_FOR_PRODUCTION_APPROVAL", "PRODUCTION_APPROVED", "CANARY", "PROMOTING"})
WINDOW_S = 7 * 86400
MAX_FOREIGN = 2


def increment_digest(release: Mapping[str, Any]) -> str:
    """The increment a person accepts: the source commit and the exact bytes of every artifact of the release."""
    return record_digest({"source_commit": release["source_commit"],
                          "artifacts": sorted([a["name"], a["digest"]] for a in release["artifacts"])})


def _id(*parts: str) -> str:
    return "art_" + record_digest(list(parts)).split(":", 1)[1][:26].upper()


def _of(view: Any, kind: str, project_id: str) -> list[Any]:
    return [p for p in view.projections(kind) if p.data.get("project_id") == project_id]


def _approvals(view: Any, project_id: str) -> list[dict[str, Any]]:
    return [{**thaw(a.data), "id": a.entity_id, "state": a.state} for a in _of(view, "approval", project_id)]


def _same_ask(a: Mapping[str, Any], record_id: str, bound: str) -> bool:
    return (a.get("subject") or {}).get("id") == record_id and a.get("binds_digest") == bound


class ProductValidation:
    """`human_roles(person)`: roles of a human of the trusted directory; `profiles_of(view, project)`: its active profiles."""

    def __init__(self, engine: Any, approvals: Any, *, clock: Callable[[], str], human_roles: Callable[[str], Iterable[str]],
                 profiles_of: Callable[[Any, str], Iterable[str]]):
        self.engine, self.approvals, self.now = engine, approvals, clock
        self.human_roles, self.profiles_of = human_roles, profiles_of

    # ------------------------------------------------------------------------------------------------ the plan
    def _role_of(self, person: str) -> str | None:
        may = set(self.human_roles(person)) & APPROVER_ROLES[ACCEPTANCE_APPROVAL_KIND]
        return "owner" if "owner" in may else min(may, default=None)

    def _parse(self, view: Any, project_id: str, report: Mapping[str, Any]) -> ProductValidationPlan:
        if PLAN_FIELD not in report:
            raise ValidationError(f"the discovery report declares no {PLAN_FIELD} (who accepts an increment, accessibility per journey, "
                                  "business-outcome measures)")
        active = list(self.profiles_of(view, project_id))
        profile = WEB_SAAS_PROFILE if WEB_SAAS_PROFILE in active else ",".join(active)
        return parse_plan(report, report[PLAN_FIELD], profile=profile)

    def review(self, view: Any, project_id: str, report: Mapping[str, Any]) -> dict[str, Any]:
        """The discovery review of a plane with this control: `review_report`, a complete plan and people who can accept."""
        out = review_report(view, project_id, report)
        plan = self._parse(view, project_id, report)
        unable = [f"{a.person!r} ({a.role})" for a in plan.acceptance if self._role_of(a.person) is None]
        if unable:
            owner = (view.projection("project", project_id).data or {}).get("owner")
            raise ValidationError(f"nobody can accept as {', '.join(unable)}: contact_ref names a person of the trusted directory who may "
                                  f"decide reviews, for example the project's owner {owner!r}; the owner adds others there")
        out["summary"]["accepts_each_increment"] = [{"role": a.role, "person": a.person} for a in plan.acceptance]
        return out

    def plan(self, view: Any, project_id: str) -> ProductValidationPlan:
        """The plan in force. ValidationError when the project has none a person put in force."""
        project = view.projection("project", project_id)
        report = None if project is None else thaw(project.data).get("discovery_report")
        if not isinstance(report, dict):
            raise ValidationError("the project has no discovery report")
        # P02 used the approval when it was granted; its later expiry does not undo the decision
        if not any(effective(report, [a], project_id=project_id, now=a["decided_at"]) for a in _approvals(view, project_id)
                   if a.get("decided_at")):
            raise ValidationError("no person approved this discovery report: its validation plan is not in force")
        return self._parse(view, project_id, report)

    # ------------------------------------------------------------------------------------------------ the report after later changes
    @staticmethod
    def _changes(view: Any, project_id: str) -> list[str]:
        """What came after the report: another accepted request than the one it cites, and every approved requirement replaced or withdrawn."""
        project = thaw(view.projection("project", project_id).data)
        now, cited = dict(project.get("request_ref") or {}), dict((project.get("discovery_report") or {}).get("request_ref") or {})
        out = [f"request {now.get('artifact_id')} {now.get('digest')}"] if now != cited else []
        if project.get("change_request"):
            out.append(f"change request {project['change_request']}")
        return out + sorted(f"requirement {r.entity_id} {r.state} at version {r.version}" for r in _of(view, "requirement", project_id)
                            if r.state == "SUPERSEDED" or (r.state == "WITHDRAWN" and r.data.get("approver")))

    def _standing(self, view: Any, project_id: str) -> tuple[ProductValidationPlan, list[str], str | None, Mapping[str, Any] | None]:
        """(the plan, what changed since, the digest of these changes, the owner's word on them)."""
        plan, changes = self.plan(view, project_id), self._changes(view, project_id)
        if not changes:
            return plan, [], None, None
        since = record_digest({"report": plan.report_digest, "changes": changes})
        said = [r.data for r in _of(view, f"record:{STANDS}", project_id) if r.data["plan"] == plan.report_digest and r.data["since"] == since]
        return plan, changes, since, thaw(next((r for r in said if r["answer"] == "no"), said[0])) if said else None

    def current(self, view: Any, project_id: str) -> tuple[ProductValidationPlan, str | None]:
        """The plan that may judge an increment now, and the digest of the changes it was confirmed for. ValidationError: it may not."""
        plan, changes, since, said = self._standing(view, project_id)
        if since is not None and (said is None or said["answer"] != "yes"):
            raise ValidationError(f"the discovery report is older than {len(changes)} change(s) ({'; '.join(changes[:3])}), and " + (
                "the owner has not said that it still holds" if said is None else f"{said['recorded_by']} said that it no longer holds: {said['reason']}"))
        return plan, since

    def report_question(self, project_id: str) -> dict[str, Any] | None:
        """For the owner's signing round: what to look at before saying that the report still holds, and the target to sign."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            project = view.projection("project", project_id)
            if project is None or not project.data.get("discovery_report") or not self._changes(view, project_id):
                return None
            plan, changes, since, said = self._standing(view, project_id)
            report = thaw(project.data)["discovery_report"]
        if said is not None:
            return None
        return {"changes": changes, "accepts": [{"role": a.role, "person": a.person} for a in plan.acceptance], "scope": report["scope"],
                "stakeholders": [s["role"] for s in report["stakeholders"]],
                "assumptions": [{k: a[k] for k in ("id", "statement", "validation_status")} for a in report["assumptions"]],
                "action": f"{CAPABILITY} / report_stands",
                "target": {"plan": plan.report_digest, "since": since, "answer": "yes | no", "reason": "in your own words"}}

    # ------------------------------------------------------------------------------------------------ acceptance
    def _releases(self, view: Any, project_id: str) -> list[tuple[str, dict[str, Any]]]:
        return sorted((r.entity_id, thaw(r.data)) for r in _of(view, "release", project_id) if r.state in AFTER_STAGING)

    def binds(self, view: Any, record_id: str) -> dict[str, Any] | None:
        """Binds provider of subject type `stakeholder_acceptance`: what the release and the plan are NOW."""
        rec = view.projection(f"record:{SUBJECT}", record_id)
        release = None if rec is None else view.projection("release", rec.data["release"])
        if release is None or release.data.get("project_id") != rec.data["project_id"]:
            return None
        try:
            plan, since = self.current(view, rec.data["project_id"])
            return acceptance_binds(plan, increment_digest(thaw(release.data)), since)
        except ValidationError:
            return None

    def _refusal(self, view: Any, plan: ProductValidationPlan, since: str | None, release_id: str, release: Mapping[str, Any], now: str) -> str | None:
        if gone := [a.person for a in plan.acceptance if self._role_of(a.person) is None]:
            return f"{', '.join(gone)} may no longer decide a review: the earlier answer has no authority"
        gates = view.projection("record:gate_status", release_id)
        state = "NOT_RUN" if gates is None else ((gates.data.get("gates") or {}).get("QUALITY") or {}).get("state", "NOT_RUN")
        results = {f"{o['standard']}:{o['journey_id']}": state for o in obligations(plan)}
        return promotion_refusal(plan, increment_digest(release), _approvals(view, plan.project_id), results, now=now, since=since)

    def check(self, view: Any, project_id: str, now: Any, release_id: str | None = None) -> tuple[str, str]:
        """Gate check of PVP-1: PASS only when the release is accepted as the plan demands; without a named release, every release
        past staging (a refused one then blocks until it is abandoned)."""
        at = now if isinstance(now, str) else now.strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            plan, since = self.current(view, project_id)
        except ValidationError as e:
            return "FAIL", str(e)
        releases = [r for r in self._releases(view, project_id) if release_id in (None, r[0])]
        if not releases:
            return "FAIL", "no release of this project has passed staging: there is no increment to accept"
        for rid, release in releases:
            if why := self._refusal(view, plan, since, rid, release, at):
                return "FAIL", f"release {rid}: {why}"
        return "PASS", f"{len(releases)} increment(s) accepted by {', '.join(a.person for a in plan.acceptance)}"

    def ask(self, project_id: str) -> list[dict[str, Any]]:
        """Ask for every acceptance still missing (safe to repeat). Returns what is open, each with the way on."""
        now = self.now()
        with self.engine.store.read() as u:
            view = ReadView(u)
            releases = self._releases(view, project_id)
            if not releases:
                return []
            try:
                plan, since = self.current(view, project_id)
            except ValidationError as e:
                return [{"release": rid, "why": str(e)} for rid, _ in releases]
            approvals = _approvals(view, project_id)
            targets = {rid: sorted(d.data["target"] for d in _of(view, "record:deployment", project_id)
                                   if d.data["environment"] == "STAGING" and d.data["release_ref"]["id"] == rid) for rid, _ in releases}
        out = []
        for rid, release in releases:
            for who in plan.acceptance:
                one = replace(plan, acceptance=(who,), accessibility=())
                if promotion_refusal(one, increment_digest(release), approvals, {}, now=now, since=since):
                    out.append(self._ask_one(plan, since, who, rid, release, approvals, targets[rid], now))
        return out

    def _ask_one(self, plan: ProductValidationPlan, since: str | None, who: Acceptance, release_id: str, release: Mapping[str, Any],
                 approvals: list[dict[str, Any]], targets: list[str], now: str) -> dict[str, Any]:
        increment = increment_digest(release)
        bound = binds_digest(acceptance_binds(plan, increment, since))
        item = {"release": release_id, "increment": increment, "person": who.person, "role": who.role}
        role = self._role_of(who.person)
        if role is None:
            return {**item, "why": f"{who.person} is no longer a person of the directory who may decide a review"}
        record_id = _id(SUBJECT, plan.project_id, release_id, who.role, who.person, bound)
        mine = [a for a in approvals if _same_ask(a, record_id, bound)]
        live = [a["id"] for a in mine if a["state"] == "REQUESTED" and _utc(a["expires_at"]) > _utc(now)]
        if live:
            return {**item, "approval": live[0]}
        decided_by = [(a["state"], (a.get("approver") or {}).get("id")) for a in mine if a.get("approver")]
        if ("DENIED", who.person) in decided_by:
            return {**item, "why": f"{who.person} refused this increment: only another build can be accepted"}
        if len([p for _, p in decided_by if p != who.person]) >= MAX_FOREIGN:
            return {**item, "why": f"the question was answered by somebody else {MAX_FOREIGN} times: only {who.person} can accept"}
        self._show(plan.project_id, record_id, {
            "project_id": plan.project_id, "release": release_id, "increment": increment, "discovery_report": plan.report_digest,
            "person": who.person, "role": who.role, "staging": targets,
            "question": f"Does this increment do what {who.role} needs? A yes counts only from {who.person}, for exactly these bytes."})
        return {**item, "approval": self.approvals.request(
            project_id=plan.project_id, kind=ACCEPTANCE_APPROVAL_KIND, scope={"action": "accept.increment", "target": f"release/{release_id}"},
            binds=acceptance_binds(plan, increment, since), subject=(SUBJECT, record_id), requested_by=CONTROLLER, required_role=role,
            expires_in_s=WINDOW_S, idempotency_key=f"{record_id}:{len(mine)}")}

    def _show(self, project_id: str, record_id: str, data: dict[str, Any]) -> None:
        with self.engine.store.read() as u:
            old = u.projections.get(f"record:{SUBJECT}", record_id)
        if old is None or thaw(old.data) != data:
            self.engine.put_record(SUBJECT, record_id, data, project_id=project_id, actor=CONTROLLER,
                                   idempotency_key=record_digest(data), expected_version=0 if old is None else old.version)

    # ------------------------------------------------------------------------------------------------ after the release
    def released_at(self, view: Any, project_id: str) -> str | None:
        """When the product first served all its users: its first healthy full production deployment."""
        return min((d.data["created_at"] for d in _of(view, "record:deployment", project_id) if d.data["environment"] == "PRODUCTION"
                    and d.data["rollout"]["state"] == "HEALTHY" and d.data["rollout"]["stage_percent"] == 100), key=_utc, default=None)

    def outcome_items(self, project_id: str) -> list[dict[str, Any]]:
        """For the discovery owner (C16): each declared measure that has no reading since the release."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            released = self.released_at(view, project_id)
            if released is None:
                return []
            plan = self.plan(view, project_id)
            read = {r.data["measure"]: r.data["value"] for r in _of(view, f"record:{READING}", project_id)
                    if r.data["plan"] == plan.report_digest}
        return open_items(plan, released_at=released, now=self.now(), readings=read)

    def decide(self, project_id: str, operation: str, target: Mapping[str, Any], signed: Mapping[str, Any]) -> dict[str, Any]:
        """The owner's operations VALIDATION / reading {plan, measure, value, taken_at} and VALIDATION / report_stands {plan, since, answer,
        reason}. `signed` comes from the channel that verified the owner's file: {decided_by, authorization}. The same file applied twice records
        one thing."""
        fields = ("plan", "since", "answer", "reason") if operation == "report_stands" else ("plan", "measure", "value", "taken_at")
        if operation not in OPERATIONS or set(target) != set(fields) or not all(isinstance(v, str) and v.strip() for v in target.values()):
            raise ValidationError(f"{CAPABILITY} / {operation}: the target is {{{', '.join(fields)}}}, each a text")
        if not signed.get("decided_by") or not signed.get("authorization"):
            raise PolicyDenied("a reading or a word on the report needs the owner's verified file")
        if operation == "report_stands":
            return self._stands(project_id, target, signed)
        with self.engine.store.read() as u:
            view = ReadView(u)
            plan, released = self.plan(view, project_id), self.released_at(view, project_id)
        if target["plan"] != plan.report_digest:
            raise ValidationError("the reading names another discovery report than the one in force")
        if target["measure"] not in {m.measure_id for m in plan.outcomes}:
            raise ValidationError(f"the plan declares no outcome measure {target['measure']!r}")
        if released is None or not _utc(released) <= _utc(target["taken_at"]) <= _utc(self.now()):
            raise ValidationError("a reading is taken after the release and not in the future")
        rec = {**target, "project_id": project_id, "recorded_by": str(signed["decided_by"]), "authorization": str(signed["authorization"])}
        rid = _id(READING, project_id, rec["plan"], rec["measure"], rec["authorization"])
        self.engine.put_record(READING, rid, rec, project_id=project_id, actor=CONTROLLER, idempotency_key="reading")
        return rec

    def _stands(self, project_id: str, target: Mapping[str, Any], signed: Mapping[str, Any]) -> dict[str, Any]:
        with self.engine.store.read() as u:
            plan, _changes, since, said = self._standing(ReadView(u), project_id)
        if (target["plan"], target["since"]) != (plan.report_digest, since):
            raise ValidationError("this answer is about another report or other changes than there are now")
        if target["answer"] not in ("yes", "no"):
            raise ValidationError("the answer is yes or no")
        rec = {**target, "project_id": project_id, "recorded_by": str(signed["decided_by"]), "authorization": str(signed["authorization"])}
        if said is not None and said != rec:
            raise ValidationError(f"{said['recorded_by']} answered this already: {said['answer']}")
        self.engine.put_record(STANDS, _id(STANDS, project_id, plan.report_digest, str(since)), rec, project_id=project_id, actor=CONTROLLER,
                               idempotency_key="stands")
        return rec
