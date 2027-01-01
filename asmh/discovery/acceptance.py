"""Stakeholder acceptance of an increment and the readings after release (S3.3.2; FR-RQ-14, mandatory control; LLD C06.8, CR-0121).

* `review` refuses a discovery report without a complete plan at intake: the `contact_ref` of each accepting role must be a person of
  the trusted directory who may decide a REVIEW approval.
* `ask` puts each release that passed staging before those people. An increment is the release's exact bytes, so another build is
  another increment. A person's no stands for that increment; the way on is a new one. A lapsed question is asked again; one that
  somebody else answered is asked again MAX_FOREIGN times and then stays an open item.
* `check` is the controller check of gate item PVP-1. It reads committed state only and never trusts the plan's author: the report
  must be the one a DISCOVERY approval put in force.
* Every usability and accessibility check of the plan is an obligation of the test plan (`compile`) and gets a question of its own for each
  increment: a reviewer who accepts nothing evaluates it on staging. PVP-1 asks for each of them that the verification of exactly this commit held
  it and that such a person passed it for exactly these bytes. For accessibility the profile's own mandatory check must have passed too, so the
  QUALITY gate has to be PASS and not waived; its PASS alone shows none of the obligations.
* After a later request, or after an approved requirement was replaced or withdrawn, the report does not simply go on: `report_question` puts it
  before the owner. Until the owner's verified file says for exactly these changes that its scope, its stakeholders, its assumptions and its
  validation plan are each still valid, nothing is asked and PVP-1 is FAIL. If one is not, only another version of the report helps: the owner
  hands it in (`report_update`), it is reviewed like the first one and is in force after its own DISCOVERY approval. An acceptance binds the
  report and these changes, so one from before them does not count after them.
* After the release every declared business measure has a reading from the owner's verified file, or an open item. `round` returns both to
  discovery: they stand on the project beside the report, in the owner's question about it and in the context of the discovery's agents.
"""
from __future__ import annotations

import json
from dataclasses import replace
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ReadView, ValidationError, project_owners, quotas, record_digest, thaw
from asmh.discovery.intake import review_report
from asmh.discovery.report import APPROVAL_KIND, PLAN_FIELD, effective, revision
from asmh.discovery.validation_plan import (ACCEPTANCE_APPROVAL_KIND, WEB_SAAS_PROFILE, Acceptance, ProductValidationPlan, _utc, acceptance_binds,
                                            acceptance_refusal, evaluation_refusal, name_of, obligations, open_items, parse_plan, promotion_refusal)
from asmh.policy.api import APPROVER_ROLES, binds_digest

CONTROLLER = {"id": "asmh-product-validation", "kind": "service"}
SUBJECT = "stakeholder_acceptance"                   # record type and approval subject type
EVALUATION = "obligation_evaluation"                 # record type and approval subject type
UPDATE = "discovery_report_update"                   # record type and approval subject type
READING = "outcome_reading"
CHECK = "product_validation.accepted"                # gate item PVP-1 names it
STANDS = "discovery_report_standing"                 # the owner's word on a report after later changes
MUST_HOLD = ("scope", "stakeholders", "assumptions", "validation_plan")
VALID, CHANGED = "valid", "changed"
EVALUATOR = "reviewer"
FIELDS = {"reading": ("plan", "measure", "value", "taken_at"), "report_stands": ("plan", "since", *MUST_HOLD, "reason"),
          "report_update": ("plan", "since", "report")}
CAPABILITY, OPERATIONS = "VALIDATION", tuple(FIELDS)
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


def _no_longer(said: Mapping[str, Any]) -> list[str]:
    """What the owner found no longer valid; the report stands only when nothing is."""
    return [k.replace("_", " ") for k in MUST_HOLD if said.get(k) != VALID]


def _same_ask(a: Mapping[str, Any], record_id: str, bound: str) -> bool:
    return (a.get("subject") or {}).get("id") == record_id and a.get("binds_digest") == bound


class ProductValidation:
    """`human_roles(person)`: roles of a human of the trusted directory; `profiles_of(view, project)`: its active profiles;
    `compiled(view, project, commit)`: the ids of the validation obligations that the verification of the whole product at this commit held."""

    def __init__(self, engine: Any, approvals: Any, *, clock: Callable[[], str], human_roles: Callable[[str], Iterable[str]],
                 profiles_of: Callable[[Any, str], Iterable[str]], compiled: Callable[[Any, str, str], Iterable[str]]):
        self.engine, self.approvals, self.now = engine, approvals, clock
        self.human_roles, self.profiles_of, self.compiled = human_roles, profiles_of, compiled

    # ------------------------------------------------------------------------------------------------ the plan
    def _role_of(self, project_id: str, person: str, view: Any = None) -> str | None:
        may = set(quotas.roles_for(self.human_roles, project_id, view)(person)) & APPROVER_ROLES[ACCEPTANCE_APPROVAL_KIND]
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
        unable = [f"{a.person!r} ({a.role})" for a in plan.acceptance if self._role_of(project_id, a.person, view) is None]
        if unable:
            owner = " or ".join(repr(o) for o in sorted(project_owners(view, project_id))) or "(nobody is recorded)"
            raise ValidationError(f"nobody can accept as {', '.join(unable)}: contact_ref names a person of the trusted directory who may "
                                  f"decide reviews, for example the project's owner {owner}; the owner adds others there")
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

    def compile(self, view: Any, project_id: str) -> list[dict[str, Any]]:
        """For the test plan (C10, C13.19): the usability and accessibility obligations of the project's report; none for a report without a plan."""
        project = view.projection("project", project_id)
        if project is None or PLAN_FIELD not in (project.data.get("discovery_report") or {}):
            return []
        return obligations(self.plan(view, project_id))

    # ------------------------------------------------------------------------------------------------ the report after later changes
    @staticmethod
    def _changes(view: Any, project_id: str) -> list[str]:
        """What came after the report: another accepted request than the one it cites (P01 and P15 both set it), and every approved requirement
        replaced or withdrawn that the report was not written for."""
        project = thaw(view.projection("project", project_id).data)
        now, cited = dict(project.get("request_ref") or {}), dict((project.get("discovery_report") or {}).get("request_ref") or {})
        out = [f"request {now.get('artifact_id')} {now.get('digest')}"] if now != cited else []
        gone = sorted(f"requirement {r.entity_id} {r.state} at version {r.version}" for r in _of(view, "requirement", project_id)
                      if r.state == "SUPERSEDED" or (r.state == "WITHDRAWN" and r.data.get("approver")))
        return out + [g for g in gone if g not in (project.get("discovery_report_covers") or ())]

    def _standing(self, view: Any, project_id: str) -> tuple[ProductValidationPlan, list[str], str | None, Mapping[str, Any] | None]:
        """(the plan, what changed since, the digest of these changes, the owner's word on them)."""
        plan, changes = self.plan(view, project_id), self._changes(view, project_id)
        if not changes:
            return plan, [], None, None
        since = record_digest({"report": plan.report_digest, "changes": changes})
        said = view.projection(f"record:{STANDS}", _id(STANDS, project_id, plan.report_digest, since))
        return plan, changes, since, None if said is None else thaw(said.data)

    def current(self, view: Any, project_id: str) -> tuple[ProductValidationPlan, str | None]:
        """The plan that may judge an increment now, and the digest of the changes it was confirmed for. ValidationError: it may not."""
        plan, changes, since, said = self._standing(view, project_id)
        if since is not None and (said is None or _no_longer(said)):
            raise ValidationError(f"the discovery report is older than {len(changes)} change(s) ({'; '.join(changes[:3])}), and " + (
                "the owner has not said that it still holds" if said is None else
                f"{said['recorded_by']} said that its {', '.join(_no_longer(said))} no longer hold: {said['reason']}. It needs an updated report"))
        return plan, since

    def report_question(self, project_id: str) -> dict[str, Any] | None:
        """For the owner's signing round: what to look at before saying that the report still holds, the target to sign, and the next version of the
        report to start from. After a "changed" only the updated report is left to hand in."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            project = view.projection("project", project_id)
            if project is None or not project.data.get("discovery_report") or not self._changes(view, project_id):
                return None
            plan, changes, since, said = self._standing(view, project_id)
            data, asked = thaw(project.data), view.projection("record:project_request", str((project.data.get("request_ref") or {}).get("artifact_id")))
            report, outcomes = data["discovery_report"], self._outcomes(view, project_id)
        if said is not None and not _no_longer(said):
            return None
        about = {"plan": plan.report_digest, "since": since}
        out = {"changes": changes, "request": None if asked is None else asked.data.get("text"),
               "accepts": [{"role": a.role, "person": a.person} for a in plan.acceptance], "scope": report["scope"],
               "stakeholders": [s["role"] for s in report["stakeholders"]], "validation_plan": report[PLAN_FIELD], "outcomes": outcomes,
               "assumptions": [{k: a[k] for k in ("id", "statement", "validation_status")} for a in report["assumptions"]],
               "update": {"action": f"{CAPABILITY} / report_update", "target": {**about, "report": "the next version as JSON"},
                          "start_from": self._next(data, report)}}
        if said is None:
            out |= {"action": f"{CAPABILITY} / report_stands",
                    "target": {**about, **dict.fromkeys(MUST_HOLD, f"{VALID} | {CHANGED}"), "reason": "in your own words"}}
        return out

    def _next(self, project: Mapping[str, Any], report: Mapping[str, Any]) -> dict[str, Any]:
        """The report in force as the next version for the present request: what the owner corrects and hands in."""
        ref = dict(project.get("request_ref") or {})
        if ref == dict(report["request_ref"]):
            return {**report, "version": report["version"] + 1}
        return dict(revision(report, request_ref=ref, created_at=self.now(), produced_by=report["produced_by"], requirements_approved=True).report)

    def _update(self, project_id: str, target: Mapping[str, Any], signed: Mapping[str, Any]) -> dict[str, Any]:
        """Put another version of the report before the owner (C07.3). It is a proposal: the project keeps its report until the DISCOVERY approval of
        exactly this version is granted, and `round` then puts it in force. The frozen project machine has no way back to DISCOVERY for it."""
        from asmh.req.api import discovery_problems                       # asmh.req reads this component when it loads
        try:
            report = json.loads(target["report"])
        except ValueError as e:
            raise ValidationError(f"the report is no JSON: {e}") from e
        if not isinstance(report, dict):
            raise ValidationError("the report is a JSON object")
        with self.engine.store.read() as u:
            view = ReadView(u)
            project = view.projection("project", project_id)
            plan, changes, since, _said = self._standing(view, project_id)
            if since is None or (target["plan"], target["since"]) != (plan.report_digest, since):
                raise ValidationError("this update is about another report or other changes than there are now")
            old, ref = project.data["discovery_report"], dict(project.data.get("request_ref") or {})
            full = self.review(view, project_id, report)
            if (report["project_id"], dict(report["request_ref"])) != (project_id, ref):
                raise ValidationError(f"the updated report cites {report['request_ref']}, not the accepted request {ref} of this project")
            if problems := discovery_problems(report, brownfield=bool(old.get("brownfield_baseline"))):
                raise ValidationError("; ".join(problems))
            open_ = [dict(i, plan=i.get("plan", plan.report_digest)) for i in self._items(view, project_id)]
            digest = record_digest(report)
            rid = _id(UPDATE, project_id, digest, since)
            known = view.projection(f"record:{UPDATE}", rid)
            asked = [a for a in _approvals(view, project_id) if (a.get("subject") or {}).get("id") == rid]
            live = [a["id"] for a in asked if a["state"] == "GRANTED" or (a["state"] == "REQUESTED" and _utc(a["expires_at"]) > _utc(self.now()))]
        rec = {"project_id": project_id, "report": report, "report_digest": digest, "replaces": plan.report_digest, "covers": changes, "since": since,
               "summary": full["summary"], "open_outcomes": open_, "recorded_by": str(signed["decided_by"]), "authorization": str(signed["authorization"])}
        if known is None:
            self.engine.put_record(UPDATE, rid, rec, project_id=project_id, actor=CONTROLLER, idempotency_key="update")
        approval = live[0] if live else self.approvals.request(
            project_id=project_id, kind=APPROVAL_KIND, scope={"action": f"approve.{APPROVAL_KIND}", "target": f"{UPDATE}/{rid}"},
            binds={"artifact_digests": [digest]}, subject=(UPDATE, rid), requested_by=CONTROLLER, required_role="owner", expires_in_s=WINDOW_S,
            required_acknowledgements=full["must_acknowledge"], idempotency_key=f"{rid}:{len(asked)}")
        return {"record": rid, "report_digest": digest, "approval": approval}

    def _apply(self, project_id: str) -> list[str]:
        """Put in force the update whose own approval a person granted, if the project still has the report it replaces and the same changes."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            project, approvals = view.projection("project", project_id), _approvals(view, project_id)
            updates = [(p.entity_id, thaw(p.data)) for p in _of(view, f"record:{UPDATE}", project_id)]
            ready = [(i, r) for i, r in updates if project.data.get("discovery_report_digest") == r["replaces"] and self._standing(view, project_id)[2] == r["since"]
                     and effective(r["report"], [a for a in approvals if a["subject"] == {"type": UPDATE, "id": i}], project_id=project_id, now=self.now())]
        for rid, rec in ready[:1]:
            self.engine.record_data("project", project_id, {
                "discovery_report": rec["report"], "discovery_report_digest": rec["report_digest"], "discovery_summary": rec["summary"],
                "discovery_report_covers": [*(project.data.get("discovery_report_covers") or ()), *rec["covers"]], "discovery_report_update": rid,
                "discovery_report_in_force_from": self.now()}, expected_version=project.version, project_id=project_id, actor=CONTROLLER,
                note="an updated discovery report was approved")
        return [rid for rid, _ in ready[:1]]

    def round(self, project_id: str) -> int:
        """The plane's turn: an approved update, the open questions, and what the release showed back to discovery."""
        n = len(self._apply(project_id)) + len(self.ask(project_id))
        with self.engine.store.read() as u:
            view = ReadView(u)
            project = view.projection("project", project_id)
            if project is None or PLAN_FIELD not in (project.data.get("discovery_report") or {}):
                return n
            now, had = self._outcomes(view, project_id), thaw(project.data.get("discovery_outcomes"))
        if now != (had or {"readings": [], "open": []}):
            self.engine.record_data("project", project_id, {"discovery_outcomes": now}, expected_version=project.version, project_id=project_id,
                                    actor=CONTROLLER, note="outcomes returned to discovery (FR-RQ-14)")
            n += 1
        return n

    # ------------------------------------------------------------------------------------------------ acceptance
    def _releases(self, view: Any, project_id: str) -> list[tuple[str, dict[str, Any]]]:
        return sorted((r.entity_id, thaw(r.data)) for r in _of(view, "release", project_id) if r.state in AFTER_STAGING)

    def binds(self, view: Any, record_id: str, kind: str = SUBJECT) -> dict[str, Any] | None:
        """Binds provider of the subject types of this module: what the release, the plan and the obligation (or the updated report) are NOW."""
        rec = view.projection(f"record:{kind}", record_id)
        if rec is None:
            return None
        if kind == UPDATE:
            project = view.projection("project", rec.data["project_id"])
            now = {} if project is None else project.data
            waits = (now.get("discovery_report_digest"), dict(now.get("request_ref") or {})) == (rec.data["replaces"], dict(rec.data["report"]["request_ref"]))
            in_force = (now.get("discovery_report_update"), now.get("discovery_report_digest")) == (record_id, rec.data["report_digest"])
            return {"artifact_digests": [rec.data["report_digest"]]} if waits or in_force else None
        release = view.projection("release", rec.data["release"])
        if release is None or release.data.get("project_id") != rec.data["project_id"]:
            return None
        try:
            plan, since = self.current(view, rec.data["project_id"])
        except ValidationError:
            return None
        about = None
        if kind == EVALUATION and (about := next((o for o in obligations(plan) if o["id"] == rec.data["obligation"]["id"]), None)) is None:
            return None
        return acceptance_binds(plan, increment_digest(thaw(release.data)), since, about)

    def _evaluates(self, plan: ProductValidationPlan, view: Any = None) -> Callable[[str], bool]:
        """Who evaluates independently: a reviewer of the directory who accepts nothing of this product."""
        accept = {a.person for a in plan.acceptance}
        roles = quotas.roles_for(self.human_roles, plan.project_id, view)
        return lambda person: person not in accept and EVALUATOR in roles(person)

    def _refusal(self, view: Any, plan: ProductValidationPlan, since: str | None, release_id: str, release: Mapping[str, Any], now: str) -> str | None:
        if gone := [a.person for a in plan.acceptance if self._role_of(plan.project_id, a.person, view) is None]:
            return f"{', '.join(gone)} may no longer decide a review: the earlier answer has no authority"
        if why := promotion_refusal(plan, increment_digest(release), _approvals(view, plan.project_id), evaluates=self._evaluates(plan, view), now=now, since=since,
                                    compiled=self.compiled(view, plan.project_id, release["source_commit"])):
            return why
        gates = view.projection("record:gate_status", release_id)
        state = "NOT_RUN" if gates is None else ((gates.data.get("gates") or {}).get("QUALITY") or {}).get("state", "NOT_RUN")
        if plan.accessibility and state != "PASS":
            return f"the QUALITY gate, which holds the profile's own accessibility check, is {state}"
        return None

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
        out, evaluates = [], self._evaluates(plan)
        for rid, release in releases:
            digest = increment_digest(release)
            about = {"release": rid, "increment": digest, "staging": targets[rid]}
            for who in plan.acceptance:
                if acceptance_refusal(replace(plan, acceptance=(who,)), digest, approvals, now=now, since=since):
                    out.append(self._ask_one(plan, since, about, approvals, now, person=who.person, role=who.role))
            for ob in obligations(plan):
                if evaluation_refusal(plan, ob, digest, approvals, evaluates, now=now, since=since):
                    out.append(self._ask_one(plan, since, about, approvals, now, obligation=ob, evaluates=evaluates))
        return out

    def _ask_one(self, plan: ProductValidationPlan, since: str | None, about: Mapping[str, Any], approvals: list[dict[str, Any]], now: str, *,
                 person: str = "", role: str = "", obligation: Mapping[str, Any] | None = None,
                 evaluates: Callable[[str], bool] | None = None) -> dict[str, Any]:
        """One question about one increment: to the person who accepts it, or about one obligation to whoever `evaluates`."""
        release_id, increment = about["release"], about["increment"]
        binds = acceptance_binds(plan, increment, since, obligation)
        bound = binds_digest(binds)
        if obligation is None:
            kind, counts, whom, action = SUBJECT, lambda p: p == person, person, "accept.increment"
            item, needs = {"release": release_id, "increment": increment, "person": person, "role": role}, self._role_of(plan.project_id, person)
            shown = {"person": person, "role": role, "question": f"Does this increment do what {role} needs? A yes counts only from {person}, for exactly "
                                                                 "these bytes."}
            if needs is None:
                return {**item, "why": f"{person} is no longer a person of the directory who may decide a review"}
        else:
            kind, counts, whom, action, needs = EVALUATION, evaluates, "a reviewer who accepts nothing of this product", "evaluate.obligation", EVALUATOR
            item = {"release": release_id, "increment": increment, "obligation": obligation["id"], "about": name_of(obligation)}
            shown = {"obligation": dict(obligation), "question": f"Try journey {obligation['journey_id']} on staging: does it meet \"{obligation['what']}\"? "
                     f"Yes only for this one point and exactly these bytes. It counts from {whom}."}
        record_id = _id(kind, plan.project_id, release_id, role, person, bound)
        mine = [a for a in approvals if _same_ask(a, record_id, bound)]
        live = [a["id"] for a in mine if a["state"] == "REQUESTED" and _utc(a["expires_at"]) > _utc(now)]
        if live:
            return {**item, "approval": live[0]}
        decided_by = [(a["state"], (a.get("approver") or {}).get("id")) for a in mine if a.get("approver")]
        if no := [p for s, p in decided_by if s == "DENIED" and counts(p)]:
            return {**item, "why": f"{no[0]} refused this increment: only another build can be accepted"}
        if len([p for _, p in decided_by if not counts(p)]) >= MAX_FOREIGN:
            return {**item, "why": f"the question was answered by somebody else {MAX_FOREIGN} times: only {whom} can answer it"}
        content = {"project_id": plan.project_id, **about, "discovery_report": plan.report_digest, **shown}
        if obligation is None:
            self._show(plan.project_id, SUBJECT, record_id, content)
        else:
            self._show(plan.project_id, EVALUATION, record_id, content)
        return {**item, "approval": self.approvals.request(
            project_id=plan.project_id, kind=ACCEPTANCE_APPROVAL_KIND, scope={"action": action, "target": f"release/{release_id}"},
            binds=binds, subject=(kind, record_id), requested_by=CONTROLLER, required_role=needs,
            expires_in_s=WINDOW_S, idempotency_key=f"{record_id}:{len(mine)}")}

    def _show(self, project_id: str, kind: str, record_id: str, data: dict[str, Any]) -> None:
        with self.engine.store.read() as u:
            old = u.projections.get(f"record:{kind}", record_id)
        if old is None or thaw(old.data) != data:
            self.engine.put_record(kind, record_id, data, project_id=project_id, actor=CONTROLLER,
                                   idempotency_key=record_digest(data), expected_version=0 if old is None else old.version)

    # ------------------------------------------------------------------------------------------------ after the release
    def released_at(self, view: Any, project_id: str) -> str | None:
        """When the product the report in force describes first served all its users: the first healthy full production deployment since then."""
        since = _utc(view.projection("project", project_id).data.get("discovery_report_in_force_from") or "2000-01-01T00:00:00Z")
        return min((d.data["created_at"] for d in _of(view, "record:deployment", project_id) if d.data["environment"] == "PRODUCTION"
                    and d.data["rollout"]["state"] == "HEALTHY" and d.data["rollout"]["stage_percent"] == 100 and _utc(d.data["created_at"]) >= since),
                   key=_utc, default=None)

    def _carried(self, view: Any, project_id: str) -> list[dict[str, Any]]:
        """Measures of an earlier report that were still open when an updated one replaced it: a new report settles none of them."""
        rid = view.projection("project", project_id).data.get("discovery_report_update")
        return [] if rid is None else thaw(view.projection(f"record:{UPDATE}", rid).data["open_outcomes"])

    def _items(self, view: Any, project_id: str) -> list[dict[str, Any]]:
        read, now = {(r.data["plan"], r.data["measure"]) for r in _of(view, f"record:{READING}", project_id)}, self.now()
        out = [{**i, "overdue": _utc(i["read_by"]) <= _utc(now)} for i in self._carried(view, project_id) if (i["plan"], i["measure_id"]) not in read]
        plan, released = self.plan(view, project_id), self.released_at(view, project_id)
        if released is not None:
            out += [{**i, "plan": plan.report_digest} for i in open_items(
                plan, released_at=released, now=now, readings={m: True for p, m in read if p == plan.report_digest})]
        return out

    def _outcomes(self, view: Any, project_id: str) -> dict[str, Any]:
        """What the release showed, for discovery: every reading and every open item (FR-RQ-14)."""
        return {"readings": sorted(({k: r.data[k] for k in ("plan", "measure", "value", "taken_at", "recorded_by")}
                                    for r in _of(view, f"record:{READING}", project_id)), key=lambda x: (_utc(x["taken_at"]), x["measure"], x["value"])),
                "open": self._items(view, project_id)}

    def outcome_items(self, project_id: str) -> list[dict[str, Any]]:
        """For the discovery owner (C16): each declared measure that has no reading since the release."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            p = view.projection("project", project_id)
            return self._items(view, project_id) if p is not None and PLAN_FIELD in (p.data.get("discovery_report") or {}) else []

    def decide(self, project_id: str, operation: str, target: Mapping[str, Any], signed: Mapping[str, Any]) -> dict[str, Any]:
        """The owner's operations (FIELDS) VALIDATION / reading, / report_stands and / report_update. `signed` comes from the channel that verified the
        owner's file: {decided_by, authorization}. The same file applied twice records one thing."""
        fields = FIELDS.get(operation, ())
        if not fields or set(target) != set(fields) or not all(isinstance(v, str) and v.strip() for v in target.values()):
            raise ValidationError(f"{CAPABILITY} / {operation}: the target is {{{', '.join(fields)}}}, each a text")
        if not signed.get("decided_by") or not signed.get("authorization"):
            raise PolicyDenied("a reading or a word on the report needs the owner's verified file")
        if operation != "reading":
            return (self._stands if operation == "report_stands" else self._update)(project_id, target, signed)
        with self.engine.store.read() as u:
            view = ReadView(u)
            plan, released = self.plan(view, project_id), self.released_at(view, project_id)
            earlier = {(i["plan"], i["measure_id"]) for i in self._carried(view, project_id)}
        if (target["plan"], target["measure"]) not in earlier:
            if target["plan"] != plan.report_digest:
                raise ValidationError("the reading names another discovery report than the one in force")
            if target["measure"] not in {m.measure_id for m in plan.outcomes}:
                raise ValidationError(f"the plan declares no outcome measure {target['measure']!r}")
            if released is None or _utc(target["taken_at"]) < _utc(released):
                raise ValidationError("a reading is taken after the release")
        if _utc(target["taken_at"]) > _utc(self.now()):
            raise ValidationError("a reading is not taken in the future")
        rec = {**target, "project_id": project_id, "recorded_by": str(signed["decided_by"]), "authorization": str(signed["authorization"])}
        rid = _id(READING, project_id, rec["plan"], rec["measure"], rec["authorization"])
        self.engine.put_record(READING, rid, rec, project_id=project_id, actor=CONTROLLER, idempotency_key="reading")
        return rec

    def _stands(self, project_id: str, target: Mapping[str, Any], signed: Mapping[str, Any]) -> dict[str, Any]:
        with self.engine.store.read() as u:
            plan, _changes, since, said = self._standing(ReadView(u), project_id)
        if since is None or (target["plan"], target["since"]) != (plan.report_digest, since):
            raise ValidationError("this answer is about another report or other changes than there are now")
        if wrong := [k for k in MUST_HOLD if target[k] not in (VALID, CHANGED)]:
            raise ValidationError(f"say of each of {', '.join(MUST_HOLD)} that it is {VALID} or {CHANGED}: {wrong}")
        if target["stakeholders"] == VALID and (gone := [a.person for a in plan.acceptance if self._role_of(project_id, a.person) is None]):
            raise ValidationError(f"the stakeholders are not valid any more: {', '.join(gone)} may no longer decide a review. Hand in an updated report")
        rec = {**target, "project_id": project_id, "recorded_by": str(signed["decided_by"]), "authorization": str(signed["authorization"])}
        if said is not None and said != rec:
            raise ValidationError(f"{said['recorded_by']} answered this already: " + ("the report stands" if not _no_longer(said) else
                                  f"{', '.join(_no_longer(said))} changed, so it needs an updated report"))
        self.engine.put_record(STANDS, _id(STANDS, project_id, plan.report_digest, since), rec, project_id=project_id, actor=CONTROLLER,
                               idempotency_key="stands")
        return rec
