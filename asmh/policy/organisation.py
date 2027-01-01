"""Organisations over projects (phase 7, S7.2.2; NFR-MT-03, LLD C04.9).

An organisation is known by its administration project (`prj_...`): its records lie in that project's event chain. It has one policy
(K5 `organization-policy`), people, members (each project with the person who owns it), quotas (asmh.core.quotas) and approved exceptions.

Every change goes one way: `propose` records the exact change and asks for a POLICY_CHANGE approval, which a security approver who did not
propose it gives; `apply` carries out exactly that change, once, in one transaction that finds the approval current. A change proposed on a
state that has moved on since binds nothing any more and is proposed again.

Who may act comes only from a record that is there now, never from one that is missing (planning review P7-IR06, P7-IR07):
    who begins an organisation                  a holder of the platform grant (the directory's role platform_admin); so does who approves its
                                                first changes, until the organisation has people of its own
    who brings a project in                     its recorded owner, or a holder of the platform grant
    who works on a member project               the people recorded for the organisation; the platform grant does not open it
    who does the owner's work there             the one owner of the membership record (`quotas.withheld_roles`)
    who lets a project go, who takes it in      a transfer needs two approvals: a security approver among the people of the organisation that
                                                gives it, and another among the people of the one that receives it, who sees the project, the
                                                owner, the version of the transfer, and the policy and quotas the project comes under
    which rules hold for it                     the organisation's policy; without one no project comes in
A first change also records that the project administers an organisation.

Its people are recorded first. On its projects nobody else acts or reads (`quotas.stranger`, asked by the engine and the API), and a project
is owned by one of them. A project is transferred with a new owner of the receiving organisation, while none of its runs lives and no release
of it is under way: from then on the former people have no part in it. What they decided before stays the decision about exactly what it
names, until it ends; every later one is the new people's.

Members inherit the policy: nothing is copied into a project, every use reads the present record. A project departs from one rule only by an
approved exception, which ends at a date and falls with the rule it departs from: once the organisation changes that rule, the new one holds.

Every key of the policy is enforced, and where:
    model_rules             the model gateway chooses only among routes the rules allow, and asks again before every call
    approved_registries     dependency admission ("<ecosystem>:<registry>")
    licence_allowlist       dependency admission: beside the licence profile, never in place of it
    approved_tools          the tools a run is offered
    security_rules_bundle   the bundle a run is decided under is the organisation's (its digest)
A rule only ever narrows. A project of no organisation is not touched. Nothing can be proposed before phase 7 is enabled.

Trusts: the composed directory for who is a person, the approval service for who approved, the committed records for everything else."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import (Conflict, NotFound, PolicyDenied, ReadView, ValidationError, budget_amounts, new_id, one_person, project_owners, quotas, record_digest,
                           thaw)
from asmh.policy.approvals import canonical_binds

PHASE = 7
CHANGE, POLICY, OVERRIDE, TRANSFER = "organisation_change", "organisation_policy", "organisation_override", "organisation_transfer"
SUBJECT = CHANGE
KINDS = ("POLICY", "QUOTA", "PERSON", "MEMBER", "OVERRIDE")
RELEASE_AT_REST = ("DRAFT", "DEPLOYED", "ROLLED_BACK", "FAILED")
RULES = ("approved_tools", "approved_registries", "licence_allowlist", "model_rules", "security_rules_bundle")
REQUIRED = ("approved_registries", "model_rules", "security_rules_bundle")
ANYWHERE = "ANY"                                     # a model rule's residency that names no place
CONTROL_PLANE = {"id": "asmh-control-plane", "kind": "service"}


def _utc(text: Any) -> datetime:
    try:
        t = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(f"{text!r} is not a time") from None
    if t.tzinfo is None:
        raise ValidationError(f"{text!r} names no time zone")
    return t.astimezone(timezone.utc)


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _target(organisation: str, what: str, body: Mapping[str, Any]) -> tuple[str, str]:
    """(record type, id) of what the change writes."""
    if what == "POLICY":
        return POLICY, organisation
    if what == "QUOTA":
        return quotas.QUOTA, quotas.quota_id(organisation, str(body.get("scope")), str(body.get("owner_id")))
    if what == "PERSON":
        return quotas.PERSON, quotas.person_id(organisation, str(body.get("person")))
    if what == "MEMBER":
        return quotas.MEMBER, quotas.member_id(str(body.get("project")))
    return OVERRIDE, quotas.record_id("organisation", "override", organisation, str(body.get("project")), str(body.get("rule")))


def _version(view: Any, target: tuple[str, str]) -> int:
    p = view.projection(f"record:{target[0]}", target[1])
    return 0 if p is None else p.version


def change_binds(view: Any, change_id: str) -> dict[str, Any] | None:
    """What the approval of a change binds: the change, word for word, and the version of what it replaces. None: applied already, or what
    it replaces is another by now."""
    p = view.projection(f"record:{CHANGE}", change_id)
    if p is None or p.data.get("state") != "PROPOSED":
        return None
    d = thaw(p.data)
    if _version(view, _target(d["organisation"], d["what"], d["body"])) != d["base"]:
        return None
    return canonical_binds({"artifact_digests": [record_digest(d)]})


def _terms(view: Any, change: str, d: Mapping[str, Any]) -> dict[str, Any] | None:
    """What a transfer between organisations is about, as both approvals bind it: the project, both organisations, the proposed owner, the
    version of the membership it makes, and what the receiving organisation answers for from then on. None: the change is no transfer."""
    b = d["body"]
    if d["what"] != "MEMBER" or b["to"] == d["organisation"]:
        return None
    policy = view.projection(f"record:{POLICY}", b["to"])
    quota = view.projection(f"record:{quotas.QUOTA}", quotas.quota_id(b["to"], "organisation", b["to"]))
    return {"change": change, "change_digest": record_digest({k: v for k, v in d.items() if k != "project_id"}), "project": b["project"], "from": d["organisation"], "to": b["to"], "owner": b["owner"],
            "version": d["base"] + 1, **{f"receiving_{k}": None if p is None else {"version": p.version, "digest": record_digest(thaw(p.data))}
                                         for k, p in (("policy", policy), ("quota", quota))}}


def transfer_binds(view: Any, change_id: str) -> dict[str, Any] | None:
    """What the approval of the receiving organisation binds: the terms it was shown (`record:organisation_transfer` in its own chain), while
    they are the present ones. None: the transfer was applied, its base has moved on, or the receiving policy or quota is another by now."""
    shown, p = view.projection(f"record:{TRANSFER}", change_id), view.projection(f"record:{CHANGE}", change_id)
    if shown is None or p is None or change_binds(view, change_id) is None:
        return None
    terms = {k: v for k, v in thaw(shown.data).items() if k != "project_id"}
    return canonical_binds({"artifact_digests": [record_digest(terms)]}) if terms == _terms(view, change_id, thaw(p.data)) else None


def effective(view: Any, project_id: Any) -> dict[str, Any] | None:
    """The rules in force for the project: {organisation, version, rules, overrides}. None: it belongs to no organisation. An organisation
    without a policy allows nothing (none has members before it has one)."""
    org = quotas.organisation_of(view, project_id)
    if org is None:
        return None
    p = view.projection(f"record:{POLICY}", org)
    if p is None:
        raise PolicyDenied(f"[ORGANISATION] {org} has no policy, so nothing is allowed in its projects; a security approver decides one "
                           "(organisation change POLICY)")
    rules = {k: thaw(v) for k, v in p.data.items() if k in RULES}
    used = []
    for rule in RULES:
        o = view.projection(f"record:{OVERRIDE}", _target(org, "OVERRIDE", {"project": project_id, "rule": rule})[1])
        if o is None or o.data.get("withdrawn") or o.data.get("organisation") != org \
                or _utc(o.data["expires_at"]) <= view.now() or o.data.get("replaces") != record_digest({"rule": rules.get(rule)}):
            continue
        rules[rule] = thaw(o.data["value"])
        used.append(rule)
    return {"organisation": org, "version": p.version, "rules": rules, "overrides": used}


def _names(key: str, value: Any) -> None:
    if not isinstance(value, list) or not all(isinstance(x, str) and x and x == x.strip() for x in value) or len(set(value)) != len(value):
        raise ValidationError(f"{key} is a list of distinct names")


def check_rule(key: str, value: Any) -> None:
    """A rule's value as the K5 schema and its enforcement read it."""
    if key not in RULES:
        raise ValidationError(f"{key!r} is no rule of an organisation ({', '.join(RULES)}): nothing would read it")
    from asmh.schemas import k5, validator_for
    doc = k5().schema("entities/organization-policy.schema.json")
    rule = {"$schema": doc["$schema"], "$id": f"{doc['$id']}-{key}", **doc["properties"][key]}
    errors = sorted(e.message for e in validator_for(rule, registry=k5().registry).iter_errors(value))
    if errors:
        raise ValidationError(f"{key}: {errors[:3]}")
    if key in ("approved_tools", "approved_registries", "licence_allowlist"):
        _names(key, value)
    if key == "approved_registries" and (bad := [x for x in value if ":" not in x]):
        raise ValidationError(f"a registry is written <ecosystem>:<registry>, not {bad}")
    if key == "model_rules":
        classes = [r["data_class"] for r in value]
        if len(set(classes)) != len(classes):
            raise ValidationError("one model rule for each data class")
        for r in value:
            _names("allowed_providers", r["allowed_providers"])
            if not r["residency"].strip():
                raise ValidationError(f"a model rule names a residency ({ANYWHERE} for none in particular)")


class Organisations:
    """The one path of every organisation change, and the questions the enforcing parts ask."""

    def __init__(self, engine: Any, approvals: Any, guards: Any, directory: Any, *, approval_days: int = 7):
        """`guards`: the plane's approval guards (asmh.policy.approvals.ApprovalGuards), which find the grant in force."""
        self.engine, self.approvals, self.directory, self.approval_days, self.guards = engine, approvals, directory, approval_days, guards

    # -------------------------------------------------------------------------------------------- the changes
    def _ready(self) -> None:
        if self.engine.enabled_phase < PHASE:
            raise PolicyDenied(f"organisations are disabled until phase {PHASE} (runtime phase {self.engine.enabled_phase})")

    @quotas.one_act
    def propose(self, organisation: str, what: str, body: Mapping[str, Any], *, by: Mapping[str, str], reason: str) -> dict[str, str]:
        """Record the change and ask for its approval: {"change", "approval"}. A transfer to another organisation asks that one too
        ("acceptance"): the releasing organisation lets the project go, the receiving one takes it, and neither decides for the other."""
        self._ready()
        if (by or {}).get("kind") != "human" or not self.directory.is_human(by.get("id")):
            raise PolicyDenied("a person proposes a change of the organisation")
        if what not in KINDS:
            raise ValidationError(f"a change is one of {', '.join(KINDS)}, not {what!r}")
        if not str(reason or "").strip():
            raise ValidationError("a change says why")
        with self.engine.store.read() as u:
            view = ReadView(u)
            if view.projection("project", organisation) is None:
                raise NotFound(f"no administration project {organisation}")
            self._may_propose(view, organisation, what, body, by["id"])
            known = quotas.is_administration(view, organisation)
            body = getattr(self, f"_check_{what.lower()}")(view, organisation, thaw(dict(body)))
            base = _version(view, _target(organisation, what, body))
        change = new_id("art")
        data = {"organisation": organisation, "what": what, "body": body, "base": base, "reason": str(reason).strip(), "state": "PROPOSED",
                "proposed_by": dict(by)}

        def begin(ctx: Any) -> None:                                     # from now on it administers an organisation (quotas.stranger)
            if (terms := _terms(ctx.view, change, data)) is not None:    # what the receiving organisation reads and approves, in its own chain
                ctx.acting_as(CONTROL_PLANE).put_entity(f"record:{TRANSFER}", change, "RECORDED", {**terms, "project_id": terms["to"]}, 0, project_id=terms["to"])
            if not quotas.is_administration(ctx.view, organisation):
                ctx.put_entity("record:organisation_administration", quotas.administration_id(organisation), "RECORDED",
                               {"organisation": organisation, "begun_by": dict(by), "change": change, "project_id": organisation}, 0, project_id=organisation)
        p = self.engine.put_record(CHANGE, change, data, project_id=organisation, actor=dict(by), idempotency_key="propose",
                                   then=None if known and not (what == "MEMBER" and body["to"] != organisation) else begin)
        binds = canonical_binds({"artifact_digests": [record_digest(thaw(p.data))]})
        rid = self.approvals.request(project_id=organisation, kind="POLICY_CHANGE", subject=(SUBJECT, change), binds=binds,
                                     scope={"action": "organisation.change", "target": change, "params_digest": record_digest(data)},
                                     requested_by=dict(by), authors=[by["id"]], expires_in_s=self.approval_days * 86400,
                                     idempotency_key=f"organisation:{change}")
        if what != "MEMBER" or body["to"] == organisation:
            return {"change": change, "approval": rid}
        with self.engine.store.read() as u:
            binds = transfer_binds(ReadView(u), change)
        if binds is None:
            raise Conflict(f"the rules of {body['to']} changed while the transfer was proposed: propose it again")
        return {"change": change, "approval": rid, "acceptance": self.approvals.request(
            project_id=body["to"], kind="POLICY_CHANGE", subject=(TRANSFER, change), binds=binds,
            scope={"action": "organisation.transfer", "target": change, "params_digest": binds["artifact_digests"][0]},
            requested_by=CONTROL_PLANE, authors=[by["id"]], expires_in_s=self.approval_days * 86400, idempotency_key=f"organisation-transfer:{change}")}

    def _may_propose(self, view: Any, org: str, what: str, body: Mapping[str, Any], who: str) -> None:
        """Besides what the engine asks of everybody who writes in the administration project (`quotas.stranger`)."""
        platform = self.directory.is_platform_person(who)
        if (of := quotas.organisation_of(view, org)) is not None:
            raise ValidationError(f"{org} is a project of organisation {of}: it administers none")
        if why := quotas.stranger(view, org, who, platform=platform):
            raise PolicyDenied(why)
        if not quotas.is_administration(view, org) and not platform:
            why = getattr(self.directory.platform, "problem", lambda: None)()
            raise PolicyDenied(f"{who} has no platform grant: a person whom the directory names {quotas.PLATFORM_ADMIN} begins an organisation"
                               + (f". {why}" if why else ""))
        project = body.get("project")
        quotas.rely(view, org, who)
        quotas.rely(view, project, who)
        if what == "MEMBER" and quotas.organisation_of(view, project) is None and not platform:
            if who not in project_owners(view, project):
                raise PolicyDenied(f"{who} does not own {project}, which is of no organisation yet: one of its owners, or a person whom the "
                                   f"directory names {quotas.PLATFORM_ADMIN}, brings it in")

    def apply(self, change: str, *, by: Mapping[str, str] = CONTROL_PLANE) -> dict[str, Any]:
        """Carry out the approved change; a change that was applied before answers with what it did."""
        self._ready()
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{CHANGE}", change)
        if p is None:
            raise NotFound(f"no organisation change {change}")
        d = thaw(p.data)
        if d["state"] == "APPLIED":
            return d["applied"]
        org, what, body = d["organisation"], d["what"], d["body"]
        kind, rid = _target(org, what, body)
        transfer = what == "MEMBER" and body["to"] != org
        with self.engine.store.read() as u:
            view = ReadView(u)
            self._no_order(view, what, body)
            grant = self._grant(view, change)
            taken = self._accepted(view, change, org, body["to"], grant) if transfer else None
        applied = {"record": kind, "id": rid, "version": d["base"] + 1, "approval": grant.entity_id,
                   "approver": thaw(grant.data.get("approver")),
                   **({} if taken is None else {"acceptance": taken.entity_id, "accepted_by": thaw(taken.data.get("approver"))})}

        def write(ctx: Any) -> None:
            self._no_order(ctx.view, what, body)
            # the change itself was just marked applied in this transaction: what the approval binds is its version before
            if _version(ctx.view, (kind, rid)) != d["base"]:
                raise Conflict(f"what the change replaces has changed since it was approved: propose it again ({change})")
            for held in (grant, taken) if transfer else (grant,):
                g = ctx.view.projection("approval", held.entity_id)
                if g is None or g.state != "GRANTED" or g.version != held.version or _utc(g.data["expires_at"]) <= self.approvals.clock():
                    raise Conflict(f"the approval of change {change} is no longer in force" + (" on both sides" if transfer else ""))
            if transfer:                                                 # all of it in the transaction that carries the transfer out
                shown = ctx.view.projection(f"record:{TRANSFER}", change)
                if shown is None or {k: v for k, v in thaw(shown.data).items() if k != "project_id"} != _terms(ctx.view, change, d):
                    raise Conflict(f"the policy or quota of {body['to']} is another than the one it accepted the project under: propose the transfer again")
                self._two_sides(ctx.view, org, body["to"], grant, taken)
            self._may_propose(ctx.view, org, what, body, d["proposed_by"]["id"])          # they still may, when it is carried out
            getattr(self, f"_check_{what.lower()}")(ctx.view, org, body)
            if what == "MEMBER" and body["to"] != org:
                self._at_rest(ctx.view, body["project"])
            ctx = ctx.acting_as(CONTROL_PLANE)                           # the approved change is carried out, not somebody's own act
            holder = body["to"] if what == "MEMBER" else org             # a transferred project is the new organisation's record
            row = {**body, "organisation": holder, "change": change, "project_id": holder}
            if kind == POLICY:
                ctx.put_entity(f"record:{POLICY}", rid, "RECORDED", row, d["base"], project_id=holder)
            elif kind == OVERRIDE:
                ctx.put_entity(f"record:{OVERRIDE}", rid, "RECORDED", row, d["base"], project_id=holder)
            elif kind == quotas.QUOTA:
                ctx.put_entity("record:organisation_quota", rid, "RECORDED", row, d["base"], project_id=holder)
            elif kind == quotas.PERSON:
                ctx.put_entity("record:organisation_person", rid, "RECORDED", row, d["base"], project_id=holder)
            else:
                was = ctx.view.projection(f"record:{quotas.MEMBER}", rid)
                row["former_owners"] = [] if was is None else sorted({*(was.data.get("former_owners") or ()), was.data["owner"]} - {row["owner"]})
                ctx.put_entity("record:organisation_member", rid, "RECORDED", row, d["base"], project_id=holder)

        self.engine.put_record(CHANGE, change, {**d, "state": "APPLIED", "applied": applied}, project_id=org, actor=dict(by),
                               idempotency_key="apply", expected_version=p.version, then=write)
        return applied

    def _no_order(self, view: Any, what: str, body: Mapping[str, Any]) -> None:
        """P7-IR07, fifth review: whoever joins, takes over or transfers a project waits for the orders of its owner that another service carries out."""
        if what == "MEMBER" and (sent := quotas.open_orders(view, body["project"], self.approvals.clock().timestamp())):
            raise Conflict(f"{', '.join(sorted({o['kind'] for o in sent}))} of {body['project']}, which its owner signed, is being carried out by another service: "
                           "the plane's data_lifecycle job ends it or says what it waits for; then apply this change")

    def _grant(self, view: Any, change: str) -> Any:
        """The approval in force of exactly this change, by someone who neither proposed it nor wrote it."""
        if change_binds(view, change) is None:
            raise Conflict(f"what the change replaces has changed since it was proposed: propose it again ({change})")
        g = self.guards.grant_of(view, "POLICY_CHANGE", (SUBJECT, change))
        if g is None:
            raise PolicyDenied(f"change {change} has no approval in force: a security approver who did not propose it approves it first")
        return g

    def _accepted(self, view: Any, change: str, org: str, to: str, grant: Any) -> Any:
        """The receiving organisation's approval in force, of exactly the terms it was shown."""
        if transfer_binds(view, change) is None:
            raise Conflict(f"the policy or quota of {to} is another than the one it was asked to take the project under: propose the transfer again")
        g = self.guards.grant_of(view, "POLICY_CHANGE", (TRANSFER, change))
        if g is None:
            raise PolicyDenied(f"transfer {change} has no approval in force of the receiving organisation {to}: a security approver among its "
                               "people approves it first")
        self._two_sides(view, org, to, grant, g)
        return g

    @staticmethod
    def _two_sides(view: Any, org: str, to: str, grant: Any, taken: Any) -> None:
        """Each side is decided by one of its own people, and by another person each: who is of both speaks for one only, and the platform
        grant for none."""
        gives, takes = (str((g.data.get("approver") or {}).get("id")) for g in (grant, taken))
        for side, who in ((org, gives), (to, takes)):
            if not quotas.is_person(view, side, who):
                raise PolicyDenied(f"{who} approved the transfer for {side} and is not its person: propose it again, and a security approver among "
                                   "its people approves it")
        if one_person(gives) == one_person(takes):
            raise PolicyDenied(f"{gives} approved the transfer for both organisations: propose it again, and another person approves it for one of them")

    # -------------------------------------------------------------------------------------------- what may be proposed
    def _check_policy(self, view: Any, org: str, body: dict[str, Any]) -> dict[str, Any]:
        missing = [k for k in REQUIRED if k not in body]
        if missing:
            raise ValidationError(f"the policy of an organisation states {missing}")
        for k, v in body.items():
            check_rule(k, v)
        return body

    def _check_quota(self, view: Any, org: str, body: dict[str, Any]) -> dict[str, Any]:
        if set(body) - {"scope", "owner_id", "limits", "period", "max_live_runs"} or body.get("scope") not in quotas.SCOPES:
            raise ValidationError("a quota states scope (organisation or project), owner_id, limits, period and max_live_runs")
        if body.get("period") not in (quotas.MONTH, quotas.ALWAYS):
            raise ValidationError(f"the period of a quota is {quotas.MONTH} or {quotas.ALWAYS}")
        limits = body.get("limits")
        if not isinstance(limits, Mapping):
            raise ValidationError("the limits of a quota name amounts of the budget's dimensions")
        budget_amounts(limits)
        cap = body.get("max_live_runs")
        if cap is not None and (type(cap) is not int or cap < 0):
            raise ValidationError("max_live_runs is a whole number of runs, or none")
        owner = body.get("owner_id")
        if owner != org if body["scope"] == "organisation" else quotas.organisation_of(view, owner) != org:
            raise ValidationError(f"{owner} is not of organisation {org}")
        return {**body, "max_live_runs": cap}

    def _check_person(self, view: Any, org: str, body: dict[str, Any]) -> dict[str, Any]:
        """{person, member}: who works on the organisation's projects (`member` true), or no longer does."""
        person = body.get("person")
        if set(body) != {"person", "member"} or type(body["member"]) is not bool or not self.directory.is_human(person):
            raise ValidationError("a change of the organisation's people names a person of the directory and member, true or false")
        if not body["member"]:
            if not quotas.is_person(view, org, person):
                raise ValidationError(f"{person} is not of organisation {org}")
            if owned := sorted(m.data["project"] for m in view.projections(f"record:{quotas.MEMBER}")
                               if m.data.get("organisation") == org and m.data.get("owner") == person):
                raise ValidationError(f"{person} owns {', '.join(owned)}: another person becomes the owner first (organisation change MEMBER)")
        return body

    @staticmethod
    def _at_rest(view: Any, project: str) -> None:
        """A transfer changes who may decide, so nothing that the former people started is under way."""
        if (p := view.projection("project", project)) is not None and p.state in ("RETIRING", "RETIRED"):
            raise Conflict(f"{project} is {p.state}: its owner decided its end, and its content is deleted for that; it goes to nobody else")
        if n := quotas.live_runs(view, {project}):
            raise Conflict(f"{n} agent runs of {project} live: put the project on hold, and apply the transfer when they have ended")
        if moving := sorted(r.entity_id for r in view.projections("release") if r.data.get("project_id") == project and r.state not in RELEASE_AT_REST):
            raise Conflict(f"release {', '.join(moving)} of {project} is under way: finish or abandon it, then apply the transfer")

    def _check_member(self, view: Any, org: str, body: dict[str, Any]) -> dict[str, Any]:
        """A project joins, changes its owner, or (`to`) goes to another organisation, which both organisations decide (`transfer_binds`)."""
        if set(body) - {"project", "owner", "to"} or view.projection("project", str(body.get("project"))) is None:
            raise ValidationError("a membership names a project of this plane, its owner and, for a transfer, the organisation it goes to")
        owner = body.get("owner")
        if not self.directory.is_human(owner):
            raise ValidationError(f"{owner!r} is no person of the directory: a project is owned by one")
        now, to = quotas.organisation_of(view, body["project"]), body.get("to", org)
        if now not in (None, org):
            raise PolicyDenied(f"{body['project']} belongs to another organisation, which alone transfers it")
        if to != org and now != org:
            raise ValidationError("a project is transferred from its own organisation")
        if quotas.is_administration(view, body["project"]):
            raise ValidationError(f"{body['project']} administers an organisation itself: it joins none")
        if view.projection(f"record:{POLICY}", to) is None:
            raise ValidationError(f"organisation {to} has no policy, so no rule would hold for the project: it decides one first (organisation change POLICY)")
        if not quotas.is_person(view, to, owner):
            raise ValidationError(f"{owner} is not of organisation {to}, and a project is owned by one of its people; {quotas.JOIN}")
        return {**body, "to": to}

    def _check_override(self, view: Any, org: str, body: dict[str, Any]) -> dict[str, Any]:
        """{project, rule, value, expires_at} or, to end one early, {project, rule, withdrawn: true}."""
        project, rule = body.get("project"), body.get("rule")
        if quotas.organisation_of(view, project) != org:
            raise ValidationError(f"{project} is not of organisation {org}")
        if body.get("withdrawn") is True and set(body) == {"project", "rule", "withdrawn"}:
            return body
        if set(body) - {"project", "rule", "value", "expires_at", "replaces"}:
            raise ValidationError("an exception states project, rule, value and expires_at")
        check_rule(str(rule), body.get("value"))
        if _utc(body.get("expires_at")) <= view.now():
            raise ValidationError("an exception ends at a time to come")
        policy = view.projection(f"record:{POLICY}", org)
        if policy is None:
            raise ValidationError("the organisation has no policy to depart from")
        replaces = record_digest({"rule": thaw(policy.data).get(rule)})
        if body.get("replaces", replaces) != replaces:
            raise Conflict("the rule has changed since the exception was proposed: propose it again")
        return {**body, "expires_at": _iso(_utc(body["expires_at"])), "replaces": replaces}

    # -------------------------------------------------------------------------------------------- what the enforcing parts ask
    def rules(self, project_id: Any) -> dict[str, Any] | None:
        with self.engine.store.read() as u:
            return effective(ReadView(u), project_id)

    def model_refusal(self, project_id: Any, data_classes: Iterable[str], *, provider: Any, route: Any) -> str | None:
        """Why the organisation lets no call of these data classes go to this provider by this route; None: it does. A provider stands in the
        rule by the name the routing table uses and by the host its calls go to, and both are looked at: the name is what the run was
        routed to, the host is who receives the prompt."""
        e = self.rules(project_id)
        if e is None:
            return None
        rules, data_classes = {r["data_class"]: r for r in e["rules"]["model_rules"]}, tuple(data_classes)
        if not data_classes:
            return f"[ORGANISATION] {e['organisation']} allows a call by its data class, and this one states none"
        for c in sorted(data_classes):
            r = rules.get(c)
            why = (f"has no model rule for {c}" if r is None else
                   f"allows {c} only to {sorted(r['allowed_providers'])}, not to {', '.join(map(str, other))}" if (
                       other := [x for x in (provider, route.gateway.upstream_host) if x not in r["allowed_providers"]]) else
                   f"allows {c} only on a private route" if r["private_only"] and not route.private else
                   f"keeps {c} in {r['residency']}, not {route.residency}" if r["residency"] not in (ANYWHERE, route.residency) else None)
            if why:
                return f"[ORGANISATION] the policy of {e['organisation']} (version {e['version']}) {why}; {HOW}"
        return None

    def provider_allowed(self, project_id: Any, data_classes: Iterable[str], provider: Any) -> bool:
        """What the routing table asks when it chooses a model (the gateway checks the kind of route as well)."""
        e, data_classes = self.rules(project_id), tuple(data_classes)
        rules = None if e is None else {r["data_class"]: r["allowed_providers"] for r in e["rules"]["model_rules"]}
        return rules is None or bool(data_classes) and all(provider in rules.get(c, ()) for c in data_classes)

    def narrow_routes(self, project_id: Any, routes: Iterable[Any], data_classes: Iterable[str], provider: Any) -> tuple[Any, ...]:
        """The routes the organisation allows; none: PolicyDenied with the reason of the first."""
        routes, classes = tuple(routes), tuple(data_classes)
        why = [self.model_refusal(project_id, classes, provider=provider, route=r) for r in routes]
        left = tuple(r for r, w in zip(routes, why) if w is None)
        if routes and not left:
            raise PolicyDenied(str(why[0]))
        return left

    def dependency_rules(self, project_id: Any) -> dict[str, Any] | None:
        """What dependency admission reads: {"registries": {...} , "licences": [...] or None}."""
        e = self.rules(project_id)
        return None if e is None else {"registries": frozenset(e["rules"]["approved_registries"]), "licences": e["rules"].get("licence_allowlist"),
                                       "organisation": e["organisation"]}

    def run_terms(self, project_id: Any, tools: Iterable[str], bundle: Mapping[str, Any], registered: Callable[[str], Iterable[str]]) -> list[str]:
        """The tools the run may be offered; a run without any, or under another rule bundle than the organisation's, does not start."""
        tools, e = list(tools), self.rules(project_id)
        if e is None:
            return tools
        want = e["rules"]["security_rules_bundle"]
        if want["digest"] != bundle.get("digest"):
            raise PolicyDenied(f"[ORGANISATION] {e['organisation']} requires security rules {want['version']} ({want['digest']}), this plane "
                               f"decides under {bundle.get('version')} ({bundle.get('digest')}): activate that bundle, or {HOW}")
        allowed = e["rules"].get("approved_tools")
        left = tools if allowed is None else [t for t in tools if (names := list(registered(t))) and set(names) <= set(allowed)]
        if not left:
            raise PolicyDenied(f"[ORGANISATION] {e['organisation']} approves none of the run's tools {tools}; {HOW}")
        return left


HOW = "a security approver decides a change of the rule or an exception for the project (organisation change)"

__all__ = ["ANYWHERE", "CHANGE", "HOW", "KINDS", "Organisations", "POLICY", "OVERRIDE", "RULES", "SUBJECT", "change_binds", "check_rule", "effective"]
