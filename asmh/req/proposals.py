"""C06 committers for agent proposals (C02.9 owner commits; workstream A's ProposalPipeline composes them).

`proposal_committers(requirements_service)` returns {kind: committer}. A committer is `callable(ctx) -> {"entity",
"id", "version"}`; ctx carries `.proposal`, `.run` (RunView), `.task` (the proposing task's data plus "id" and
"state"), `.body` and `.idempotency_key`. A's pipeline has already checked the K5 envelope and body, the run, lease
and fencing token, proposal-kinds.yaml (role and task kind) and the K6 `proposal.commit` decision; any AsmhError
raised here becomes the REJECTED ack. The committers re-check what is theirs (the proposer pair, body schema,
project scoping) and never trust agent-supplied identifiers for what they write:

* requirement.draft    -> Requirement in DRAFT (sourcing against the project's submitted elicitation reports); with
  the title of an agent-made DRAFT of the project, or its id in source_refs, it revises that DRAFT in place (rework); a
  draft the automated specification review would fail (criterion lint, vague statement, NON_FUNCTIONAL without
  quality_characteristic and target, a conflict with the drafts already there) is refused with the findings; with
  {source_id "withdraw", value <requirement id>} in source_refs it proposes that requirement's withdrawal to the owner
* requirement.derive   -> child Requirement in DRAFT (SR-14; derivation_scope review ordered when within scope)
* requirement.clarify  -> the requirement updated from an answered, unused consultation of this task
* discovery_report.submit -> discovery report on the project + DISCOVERY approval request; brownfield is decided
  from committed project data (kind BROWNFIELD or a repository), never from the report
* consultation.request -> consultation on the task + ASK approval; a blocking one suspends the run (T07)
* elicitation_report.submit -> record:elicitation_report (TYPED_RECORD elicitation-report) for the task
* constraint.add       -> record:constraint (K5 entities/constraint), no K2 lifecycle

Identifiers of what a committer creates are derived from (kind, run, idempotency key), so a redelivered proposal
commits nothing twice.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from asmh.core.api import (
    NotFound,
    PolicyDenied,
    ValidationError,
    new_id,
    record_digest,
    thaw,
)
from asmh.req import constraints as RC
from asmh.req import records
from asmh.req.withdrawal import named_withdrawal
from asmh.schemas import k5

ACTOR = {"id": "asmh-requirements-service", "kind": "service"}
ELICITATION_RECORD = "elicitation_report"
CONSTRAINT_RECORD = "constraint"
KINDS = ("requirement.draft", "requirement.derive", "requirement.clarify", "discovery_report.submit",
         "consultation.request", "elicitation_report.submit", "constraint.add")


def stable_id(prefix: str, *parts: str) -> str:
    """A K5 id that is a function of `parts` (same proposal, same id)."""
    h = hashlib.sha256("\0".join(parts).encode()).digest()
    return new_id(prefix, ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def _task(ctx) -> dict[str, Any]:
    t = dict(thaw(ctx.task))
    if not t.get("id") or not t.get("project_id"):
        raise ValidationError("proposal context has no proposing task")
    return t


def _key(ctx, kind: str) -> tuple[str, str]:
    run_id = getattr(ctx.run, "run_id", None) or ""
    return f"{kind}:{ctx.idempotency_key}", f"{kind}\0{run_id}\0{ctx.idempotency_key}"


def _version(svc, machine: str, entity_id: str) -> int:
    with svc.engine.store.read() as u:
        p = u.projections.get(machine, entity_id)
    if p is None:
        raise NotFound(f"no {machine} {entity_id}")
    return p.version


def _records(svc, record_type: str, project_id: str) -> list[tuple[str, dict[str, Any]]]:
    with svc.engine.store.read() as u:
        ps = u.projections.list(f"record:{record_type}")
    return sorted(((p.entity_id, thaw(p.data)) for p in ps if p.data.get("project_id") == project_id),
                  key=lambda x: (x[1].get("submitted_seq", 0), x[0]))


def is_brownfield(project: Mapping[str, Any]) -> bool:
    """From committed project data only. Anything but an explicit GREENFIELD project with no repository is treated as
    brownfield (the stricter discovery rule: the report must reference the repository baseline index)."""
    return not (project.get("kind") == "GREENFIELD" and not project.get("repository"))


DRAFT_SOURCE_ID = "draft"        # source_refs {source_id "draft", kind "SECTION", value <id>}: the DRAFT this proposal revises


def named_draft(body: Any) -> tuple[str | None, dict[str, Any]]:
    """(the DRAFT id a `requirement.draft` names as the one it revises, the body without that reference). The reference is
    an address, not a source, so it is never recorded and never makes a draft sourced (C06.5)."""
    b = dict(thaw(body))
    refs = [r for r in b.get("source_refs") or () if isinstance(r, Mapping) and r.get("source_id") == DRAFT_SOURCE_ID]
    if not refs:
        return None, b
    ids = sorted({str(r.get("value")) for r in refs})
    if len(ids) > 1:
        raise ValidationError(f"a requirement.draft revises one draft; source_refs names {ids}")
    b["source_refs"] = [r for r in b["source_refs"] if r not in refs]
    return ids[0], b


def revisable_draft(drafts: Iterable[Any], title: Any, named: str | None = None) -> str | None:
    """The DRAFT requirement a `requirement.draft` with this title revises (CR-0016 revision 2 rework): an agent-made,
    non-derived DRAFT of the project with the same (normalised) title, or the one the proposal names by id (`named`,
    :func:`named_draft`), which may then get another title: paid run 51946599942's review failed a title that the rework
    could not correct, since a new title drafted a second requirement. None: the proposal drafts a new requirement.
    PROPOSED and APPROVED requirements are never revised this way (clarify, or a new version through Q01/Q04)."""
    want = " ".join(str(title or "").lower().split())
    for p in drafts:
        d = p.data
        if (p.state == "DRAFT" and not d.get("derived_from") and (d.get("created_by") or {}).get("kind") == "agent_role"
                and (p.entity_id == named if named else " ".join(str(d.get("title") or "").lower().split()) == want)):
            return p.entity_id
    if named:
        raise ValidationError(f"source_refs names draft {named!r}, which is not a DRAFT requirement of this project you can "
                              "revise. Nothing was recorded.")
    return None


SUBMITTED_STATES = ("PROPOSED", "APPROVED")


def review_sets(requirements: Iterable[Any], project_id: str, *, exclude: Iterable[str] = ()
                ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(drafts, submitted) of the project for the automated specification review: its non-derived DRAFT requirements,
    and those that left DRAFT through Q01 (PROPOSED/APPROVED). Each carries its entity id as `id`, so findings name
    it stably. Run 10: the SPEC can be submitted while an ELICITATION run is still running, so a review of what the run
    adds must see the submitted requirements as context (a new draft may conflict with, or duplicate, one of them)."""
    skip = set(exclude)
    drafts, submitted = [], []
    for p in sorted(requirements, key=lambda p: p.entity_id):
        if p.data.get("project_id") != project_id or p.data.get("derived_from") or p.entity_id in skip:
            continue
        if p.state == "DRAFT":
            drafts.append({**thaw(p.data), "id": p.entity_id})
        elif p.state in SUBMITTED_STATES:
            submitted.append({**thaw(p.data), "id": p.entity_id})
    return drafts, submitted


def added_findings(context: list[dict[str, Any]], added: list[dict[str, Any]], report: Any = None) -> list[str]:
    """What check_set finds over context + added that it does not find over context alone (so findings already
    standing on a submitted or other requirement are not blamed on what is added)."""
    from asmh.req.review import check_set
    before = set(check_set(context)["findings"]) if context else set()
    return [f for f in check_set(context + added, report)["findings"] if f not in before]


def draft_review_problems(svc: Any, project_id: str, body: Mapping[str, Any], *, exclude: Iterable[str] = ()) -> list[str]:
    """What the deterministic specification review (asmh.req.review.check_set, run over the project's DRAFT set by
    attach_review) newly finds once this draft joins the set (or replaces the draft it revises, in `exclude`): its
    own criterion lint, vague statement and NON_FUNCTIONAL completeness findings, and conflicts with the other drafts
    and with the requirements already submitted (same title, same Given/When with another Then). Findings about the
    elicitation report are left to the report."""
    with svc.engine.store.read() as u:
        drafts, submitted = review_sets(u.projections.list("requirement"), project_id, exclude=exclude)
    return added_findings(submitted + drafts, [{**thaw(body), "id": "this draft"}])


WORDS_ASKED_RECORD = "requirement_words_asked"


def ask_about_words(svc: Any, project_id: str, refusal_id: str, body: Mapping[str, Any]) -> None:
    """E07 (31 Dec 2026): words of a criterion that routing reads as a need no verifier of this phase has are told to their author while it still
    works, not after the design. Asked once for the same words: sent again as they are, the request means them, and the owner decides at
    the design (the capability gap is as before)."""
    from asmh.verify.api import requirement_needs
    needs = {" ".join(w.said).lower(): str(w) for w in requirement_needs(body, phase=svc.engine.deployed_phase,
                                                                          timing=svc.timing_of(project_id) if svc.timing_of else None)}
    if not needs:
        return
    with svc.engine.store.read() as u:
        rows = {p.entity_id: thaw(p.data) for p in u.projections.list(f"record:{WORDS_ASKED_RECORD}") if p.data.get("project_id") == project_id}
    asked = {w for i, r in rows.items() if i != refusal_id for w in r["words"]}
    new = {w: why for w, why in needs.items() if w not in asked}
    if not new:
        return
    if refusal_id not in rows:
        svc.engine.put_record(WORDS_ASKED_RECORD, refusal_id, {"project_id": project_id, "title": body.get("title"), "words": sorted(new)},
                              project_id=project_id, actor=ACTOR, idempotency_key=f"words-asked:{refusal_id}")
    raise ValidationError("no phase 1 verifier can check what these words say, as they are read: " + "; ".join(list(new.values())[:8])
                          + ". If the request asks for less than that, say only what the product answers or writes, in other words, and send the "
                          "draft again. A time that the product only computes with is read as an amount in these forms: `the price per hour is 2.00`, "
                          "`each started hour costs 2.00`, `the first 30 minutes are free`, `the price for 2 hours is 4.00`, `90 minutes = 2 hours`, "
                          "`the due date is 30 days after the invoice date`, `the total for each month`, `the booking is from 09:00 to 10:00`, "
                          "or as the value of a field (`minutes=1441 answers HTTP 400`). A name that is the product's own, not another program's, is "
                          "written with what it is: `the setting RATES`, `the state WIP`, `the constant HASWELL`, `the user Alice`. If the request really asks for it, send the same draft again unchanged: it is taken, and the owner is asked "
                          "at the design. Never leave out what the request asks for (nothing was recorded).")


def _put_refused(svc: Any, project_id: str, updates: Iterable[tuple[str, dict[str, Any]]]) -> None:
    """Write refused-constraint record updates (CR-0024), each on the version it was read at."""
    for cid, data in updates:
        with svc.engine.store.read() as u:
            cur = u.projections.get(f"record:{RC.REFUSED_RECORD}", cid)
        if cur is None:
            continue
        svc.engine.put_record(RC.REFUSED_RECORD, cid, data, project_id=project_id, actor=ACTOR,
                              idempotency_key=f"refused-constraint:{cid}:{cur.version}:{data['status']}",
                              expected_version=cur.version)


def proposal_committers(svc: Any) -> dict[str, Callable[[Any], dict[str, Any]]]:
    """`svc` is asmh.req.service.RequirementsService (engine, approvals, jobs, clock)."""

    def draft(ctx):
        t = _task(ctx)
        records.check_proposer("requirement.draft", t["role"], t["kind"])     # who may draft, before any review
        key, seed = _key(ctx, "requirement.draft")
        if gone := named_withdrawal(ctx.body):         # RUN-09: a proposal to the owner, not a draft
            svc.propose_withdrawal(t, gone, dict(thaw(ctx.body)).get("statement"), run_id=getattr(ctx.run, "run_id", None))
            return {"entity": "requirement", "id": gone, "version": _version(svc, "requirement", gone)}
        named, body = named_draft(ctx.body)
        with svc.engine.store.read() as u:
            target = revisable_draft([p for p in u.projections.list("requirement")
                                      if p.data.get("project_id") == t["project_id"]], body.get("title"), named)
        becomes = target or stable_id("req", seed)
        with svc.engine.store.read() as u:         # CR-0024: the one rewrite of a refused constraint, and every revision of it
            refusals, updates = RC.rewrite_check(u, t["project_id"], body, requirement_id=becomes)
        _put_refused(svc, t["project_id"], updates)
        if refusals:
            raise ValidationError("; ".join(refusals) + ". Nothing was recorded for this draft.")
        review_problems = draft_review_problems(svc, t["project_id"], body,
                                                exclude={stable_id("req", seed), target or ""})
        if review_problems:                     # real-model run 7: the run sees what the spec review would find
            raise ValidationError("the automated specification review (FR-RQ-07) fails on this draft: "
                                  + "; ".join(review_problems[:8])
                                  + ". Fix the draft and resend it (nothing was recorded).")
        if not RC.cited_constraints(body):          # a rewritten constraint keeps its exact words (CR-0024), and has its own way to the owner
            ask_about_words(svc, t["project_id"], stable_id("art", "words " + seed), body)
        mine = [(i, r) for i, r in _records(svc, ELICITATION_RECORD, t["project_id"]) if r.get("task_id") == t["id"]]
        others = tuple(r["report"] for i, r in _records(svc, ELICITATION_RECORD, t["project_id"])
                       if r.get("task_id") != t["id"])
        latest = mine[-1] if mine else None
        kw = {"reports": others + tuple(r["report"] for _, r in mine[:-1]),
              "elicitation_report": latest[1]["report"] if latest else None,
              "elicitation_ref": {"artifact_id": latest[0], "digest": latest[1]["digest"]} if latest else None}
        if target is not None:                   # revises the agent's DRAFT of the same title in place
            rid = svc.revise_draft(target, t, body, **kw)
        else:
            rid = svc.draft(t, body, idempotency_key=key, req_id=stable_id("req", seed), **kw)
        if RC.cited_constraints(body):
            with svc.engine.store.read() as u:
                done = RC.rewritten(u, body, requirement_id=rid)
            _put_refused(svc, t["project_id"], done)
        svc.attach_review(t["project_id"], report=latest[1]["report"] if latest else None)   # FR-RQ-07, no submit
        return {"entity": "requirement", "id": rid, "version": _version(svc, "requirement", rid)}

    def derive(ctx):
        t = _task(ctx)
        key, seed = _key(ctx, "requirement.derive")
        rid = svc.derive(t, ctx.body, idempotency_key=key, req_id=stable_id("req", seed))
        return {"entity": "requirement", "id": rid, "version": _version(svc, "requirement", rid)}

    def clarify(ctx):
        t = _task(ctx)
        records.check_proposer("requirement.clarify", t.get("role"), t.get("kind"))
        body = records._body("requirement.clarify", ctx.body)
        req = svc.get("requirement", body["requirement_ref"]["id"])
        if req.data.get("project_id") != t["project_id"]:
            raise PolicyDenied("requirement.clarify names a requirement of another project")
        con = (thaw(svc.get("task", t["id"]).data).get("consultations") or {}).get(body["consultation_id"])
        if con is not None and con.get("used"):
            if con.get("clarified") == ctx.idempotency_key:          # redelivered: already applied
                return {"entity": "requirement", "id": req.entity_id, "version": req.version}
            raise ValidationError(f"consultation {body['consultation_id']} was already used")
        rid = svc.clarify(t, body)
        tp = svc.get("task", t["id"])
        cons = thaw(tp.data).get("consultations") or {}
        cons[body["consultation_id"]] = {**cons[body["consultation_id"]], "clarified": ctx.idempotency_key}
        svc._put("task", t["id"], {"consultations": cons}, "clarification proposal recorded")
        return {"entity": "requirement", "id": rid, "version": _version(svc, "requirement", rid)}

    def discovery(ctx):
        t = _task(ctx)
        project = svc.get("project", t["project_id"])
        svc.submit_discovery(t, ctx.body, brownfield=is_brownfield(thaw(project.data)))
        return {"entity": "project", "id": t["project_id"], "version": _version(svc, "project", t["project_id"])}

    def consultation(ctx):
        t = _task(ctx)
        records.check_proposer("consultation.request", t.get("role"), t.get("kind"))
        body = records._body("consultation.request", ctx.body)
        key, seed = _key(ctx, "consultation.request")
        svc.consult(t, getattr(ctx.run, "run_id", None), body, idempotency_key=key,
                    consultation_id=stable_id("evd", seed))
        return {"entity": "task", "id": t["id"], "version": _version(svc, "task", t["id"])}

    def elicitation(ctx):
        t = _task(ctx)
        records.check_proposer("elicitation_report.submit", t.get("role"), t.get("kind"))
        body = records._body("elicitation_report.submit", ctx.body)
        rep = body["report"]
        if rep.get("project_id") != t["project_id"]:
            raise PolicyDenied("elicitation report of another project")
        key, seed = _key(ctx, "elicitation_report.submit")
        aid = stable_id("art", seed)
        with svc.engine.store.read() as u:
            seq = u.events.last_seq()
            prior = u.projections.get(f"record:{ELICITATION_RECORD}", aid)
        if prior is not None:                                          # redelivered proposal: already committed
            return {"entity": f"record:{ELICITATION_RECORD}", "id": aid, "version": prior.version}
        p = svc.engine.put_record(ELICITATION_RECORD, aid, {
            "artifact_type": "elicitation-report", "data_class": "SPEC", "report": rep, "digest": record_digest(rep),
            "task_id": t["id"], "run_id": getattr(ctx.run, "run_id", None), "submitted_seq": seq},
            project_id=t["project_id"], actor=ACTOR, idempotency_key=key)
        svc.attach_review(t["project_id"], report=rep)        # FR-RQ-07: the set with its report, no submit
        return {"entity": f"record:{ELICITATION_RECORD}", "id": aid, "version": p.version}

    def constraint(ctx):
        t = _task(ctx)
        records.check_proposer("constraint.add", t.get("role"), t.get("kind"))
        key, seed = _key(ctx, "constraint.add")
        intake = getattr(svc, "constraint_intake", None)          # phase 2: the plane's constraint register
        why = records.constraint_refusal(ctx.body, phase=records.CONSTRAINT_PHASE if intake else 1)  # CR-0023: only what this plane evaluates
        if why:                                          # kept (never dropped) for its one rewrite (CR-0024)
            rid = stable_id("con", seed)
            with svc.engine.store.read() as u:
                kept = u.projections.get(f"record:{RC.REFUSED_RECORD}", rid)
            if kept is None:
                svc.engine.put_record(RC.REFUSED_RECORD, rid, RC.refused_record(
                    project_id=t["project_id"], proposal_id=(getattr(ctx, "proposal", None) or {}).get("proposal_id"),
                    task=t, run_id=getattr(ctx.run, "run_id", None), body=ctx.body, at=svc.now()),
                    project_id=t["project_id"], actor=ACTOR, idempotency_key=f"refused-constraint:{rid}")
            raise ValidationError(
                f"{why} This constraint is kept as refused constraint {rid}: rewrite it ONCE as a requirement.draft "
                "whose acceptance criteria or `prohibitions` keep its exact values, units, conditions and polarity, "
                f"and cite it in that draft's source_refs as {{\"source_id\": \"{RC.SOURCE_ID}\", \"kind\": "
                f"\"{RC.LOCATOR_KIND}\", \"value\": \"{rid}\"}} (CR-0024). A rewrite that changes its meaning is not "
                "accepted: the constraint then goes to the owner as a verifier capability gap.")
        body = records._body("constraint.add", ctx.body)
        cid = stable_id("con", seed)
        with svc.engine.store.read() as u:
            prior = u.projections.get(f"record:{CONSTRAINT_RECORD}", cid)
        if prior is not None:                                          # redelivered proposal: already committed
            return {"entity": f"record:{CONSTRAINT_RECORD}", "id": cid, "version": prior.version}
        data = {"id": cid, "version": 1, "project_id": t["project_id"], "data_class": "SPEC",
                "created_at": svc.now(), "created_by": {"id": t["id"], "kind": "agent_role"}, **body}
        if t.get("requirement_refs") and "applies_to" not in data:
            data["applies_to"] = [dict(r) for r in t["requirement_refs"]]
        data["digest"] = record_digest({k: v for k, v in data.items() if k != "digest"})
        issues = k5().issues("entities/constraint.schema.json", data)
        if issues:
            raise ValidationError(f"constraint invalid: {issues[:3]}")
        if intake is not None:                     # PROPOSED in the register: it binds nothing until accepted
            return {"entity": f"record:{CONSTRAINT_RECORD}", "id": cid, "version": intake(data)}
        p = svc.engine.put_record(CONSTRAINT_RECORD, cid, data, project_id=t["project_id"], actor=ACTOR,
                                  idempotency_key=key)
        return {"entity": f"record:{CONSTRAINT_RECORD}", "id": cid, "version": p.version}

    return {"requirement.draft": draft, "requirement.derive": derive, "requirement.clarify": clarify,
            "discovery_report.submit": discovery, "consultation.request": consultation,
            "elicitation_report.submit": elicitation, "constraint.add": constraint}


__all__ = ["ACTOR", "CONSTRAINT_RECORD", "ELICITATION_RECORD", "KINDS", "is_brownfield", "proposal_committers",
           "stable_id"]
