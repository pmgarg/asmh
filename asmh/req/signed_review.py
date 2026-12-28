"""The human channel of the REQUIREMENT_REVIEW and the stakeholder map (C06.7, FR-RQ-13, FR-IN-03; checkpoint 23 fix
wave Fruntime-01, Fcold-04).

A real person decides the requirement review, and the owner confirms the stakeholder map, the way the source review
and the qualification test review are decided: a packet is shown to the person (``tools/reviewer_cli.py
requirement-review`` / ``stakeholder-map``), who types a confirmation phrase, and the decision is signed with their OWN
owner-registered reviewer key (governance/reviewers/register.json, ``ReviewerTrust``). The controller verifies the
signature against that register (``RequirementsService.record_signed_quality_review`` /
``record_signed_stakeholder_map``) and only then:

* the reviewer identity is the SIGNER of the verified signature, never a principal the caller passes;
* the label ``use: HUMAN`` is set by this authentication path; every in-process caller-asserted path
  (``record_quality_review`` / ``record_stakeholder_map`` with a principal dict) is labelled ``DEVELOPMENT`` and can
  never say HUMAN;
* the signed decision itself is kept in the record (``authentication``), so a qualified reader re-verifies it against
  the register and the record's own verdicts (:func:`qualified_problems`) instead of trusting the ``use`` field.

This module holds no key and imports nothing from other modules: ``trust`` is any object with B/the evaluation
service's ``verify(identity, role, key_id, body, signature, what)`` (asmh.evals.reviewers.ReviewerTrust) and
``credential`` any object with ``identity``, ``role``, ``key_id`` and ``sign(body)``.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest, same_json, screen, thaw

PACKET_FORMAT = "asmh-requirement-review-packet/1"
DECISION_FORMAT = "asmh-requirement-review/1"
MAP_PACKET_FORMAT = "asmh-stakeholder-map-packet/1"
MAP_FORMAT = "asmh-stakeholder-map/1"
INDEPENDENT_VERIFIER, OWNER_APPROVER = "INDEPENDENT_VERIFIER", "OWNER_APPROVER"
REVIEW_SIGNER_ROLES = (INDEPENDENT_VERIFIER, OWNER_APPROVER)     # the owner's own registered keys (as source review)
MAP_SIGNER_ROLES = (OWNER_APPROVER,)                              # the owner confirms the stakeholders (C07.2 step 1)
SIGNED = "SIGNED_REVIEWER_KEY"            # authentication path -> use HUMAN
STAND_IN = "DEVELOPMENT_STAND_IN"         # in-process caller-asserted principal -> use DEVELOPMENT
HUMAN, DEVELOPMENT = "HUMAN", "DEVELOPMENT"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------ requirement review
def build_packet(review_id: str, review: Mapping[str, Any], requirements: Mapping[str, Mapping[str, Any]],
                 binding: str, ask: str | None = None, questions: Any = (),
                 parents: Mapping[str, Mapping[str, Any]] | None = None) -> dict:
    """What the reviewer is shown and signs for: the OPEN review of the project's current set (record
    ``record:requirement_review``), its binding (``review_binding``), its checklist and each member's content, and
    the ASK it answers (checkpoint 23 pass 2 P2-RV-03: the REVIEW approval id now requested; a signed decision answers
    exactly that ask, once: a re-ask after an expiry or an owner's revocation needs a NEW signed decision). ``questions``: what
    the request coverage check left to this person (V-XB-04); shown, and no part of what the signature binds. ``security`` (CR-0084): the
    rule's answer for each requirement whether it is security-relevant; the decision carries each answer, as proposed or corrected.
    ``parents``: requirement id -> data of the requirement it derives from."""
    from asmh.req import security
    from asmh.req.records import spec_content
    r = thaw(dict(review))
    # everything the set digest binds, so the reviewer signs only what the packet shows (CP33-IR03; packet_problems)
    shown = [{**spec_content(requirements.get(e["id"]) or {}), **thaw(dict(e))} for e in r.get("set") or ()]
    return {"format": PACKET_FORMAT, "project_id": r["project_id"], "review_id": str(review_id),
            "set_digest": r["set_digest"], "binding": binding, "items": list(r["items"]),
            "stakeholder_map_digest": r.get("stakeholder_map_digest"), "requirements": shown,
            "checklist": [{"item": i} for i in r["items"]], "ask": ask,
            # decision 14: what an agent proposes to withdraw, and what the owner refused before for the same content
            "security": [security.proposal(e["id"], thaw(dict(requirements.get(e["id"]) or {})), (parents or {}).get(e["id"])) for e in r.get("set") or ()],
            **({"questions": [dict(q) for q in questions]} if questions else {}),
            **({"withdrawal_proposals": r["withdrawal_proposals"]} if r.get("withdrawal_proposals") else {})}


def packet_problems(packet: Mapping[str, Any]) -> list[str]:
    """Why the packet does not show what its decision would bind: a requirement whose shown content has another digest than the
    one in the set, or a set digest that is not the digest of the entries shown."""
    from asmh.req.records import spec_binding
    from asmh.req.review import set_digest
    p = thaw(dict(packet))
    reqs = [q for q in p.get("requirements") or () if isinstance(q, Mapping)]
    bad = [f"requirement {q.get('id')}: the content shown is not the content bound" for q in reqs
           if spec_binding(q) != q.get("spec_binding")]
    entries = [{k: q.get(k) for k in ("id", "version", "spec_binding", "authors", "assumptions")} for q in reqs]
    if set_digest(entries, p.get("stakeholder_map_digest"), p.get("withdrawal_proposals") or ()) != p.get("set_digest"):
        bad.append("the set digest is not the digest of the requirements shown")
    return bad


def decision_body(packet: Mapping[str, Any], verdicts: Mapping[str, Mapping[str, str]], *, identity: str, role: str,
                  key_id: str, notes: str = "", reviewed_at: str | None = None, withdraw: Any = (),
                  security: Mapping[str, Mapping[str, Any]] | None = None) -> dict:
    """The unsigned decision: a verdict and evidence for every item of exactly this packet's review. ``withdraw`` (RUN-09): the
    requirements the owner takes out of the set for good (K2 Q05) instead of asking for a revision; see withdrawal_problem. ``security`` (CR-0084):
    {requirement: {relevant, why}}, the person's own answers. A proposed "yes" without one is signed as shown; a proposed "no" without one is
    left out, which counts as yes (security.corrected). A packet that shows none gives a decision without them, which counts as yes for every requirement."""
    if packet.get("format") != PACKET_FORMAT:
        raise ValidationError("not a requirement review packet")
    if bad := packet_problems(packet):
        raise ValidationError(f"the packet does not show what a decision would sign: {'; '.join(bad[:3])}")
    if role not in REVIEW_SIGNER_ROLES:
        raise PolicyDenied(f"a requirement review is signed with an owner key in one of {list(REVIEW_SIGNER_ROLES)}")
    v = {str(k): {"verdict": str((x or {}).get("verdict", "")), "evidence": str((x or {}).get("evidence", ""))}
         for k, x in thaw(dict(verdicts)).items()}
    extra = sorted(set(v) - set(packet["items"]))
    if extra:
        raise ValidationError(f"verdicts for items not in the review: {extra}")
    body = {"format": DECISION_FORMAT, "project_id": packet["project_id"], "review_id": packet["review_id"],
            "set_digest": packet["set_digest"], "binding": packet["binding"], "items": list(packet["items"]),
            "ask": packet.get("ask"),
            "verdicts": v, "notes": str(notes)[:2000],
            "reviewer": {"identity": identity, "role": role, "key_id": key_id}, "reviewed_at": reviewed_at or _now()}
    if packet.get("security") or security:
        from asmh.req.security import corrected
        try:
            body["security"] = corrected(packet.get("security") or (), security)
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise ValidationError(f"security answers refused: {e}") from None
    if withdraw:
        body["withdraw"] = sorted({str(r) for r in withdraw})
    from asmh.req.withdrawal import answers
    if given := answers(packet.get("withdrawal_proposals") or (), body.get("withdraw") or ()):
        body["withdrawal_answers"] = given             # decision 14: every proposal shown is accepted or refused, by content
    if why := withdrawal_problem(body):
        raise ValidationError(why)
    return body


def withdrawal_problem(body: Mapping[str, Any]) -> str | None:
    """RUN-09: why the ``withdraw`` list of a decision may not stand (None when absent or sound). Q05 is the owner's act, so only
    the OWNER_APPROVER key signs it; each withdrawn requirement is one of the set and carries a verdict that is not PASS (the
    reason, with its evidence), so the review's outcome is DEFECTS and the smaller set gets its own review; one stays."""
    if "withdrawal_answers" in body:
        from asmh.req.withdrawal import answers
        given = body["withdrawal_answers"]
        if (body.get("reviewer") or {}).get("role") != OWNER_APPROVER:
            return (f"an agent proposes to withdraw {[a.get('requirement') for a in given]}: only the owner answers that, so sign this "
                    f"review with an {OWNER_APPROVER} key")
        if given != answers([{**a, "status": "OPEN"} for a in given], body.get("withdraw") or ()):
            return "the answers to the proposed withdrawals are not what the decision withdraws"
    if "withdraw" not in body:
        return None
    w, items, verdicts = body["withdraw"], [str(i) for i in body.get("items") or ()], body.get("verdicts") or {}
    members = {i.partition(":")[0] for i in items} - {"SET"}
    if not isinstance(w, list) or not w or not all(isinstance(r, str) for r in w) or len(set(w)) != len(w):
        return "withdraw is a list of the requirement ids to withdraw"
    if (body.get("reviewer") or {}).get("role") != OWNER_APPROVER:
        return f"a requirement is withdrawn by the owner: sign with an {OWNER_APPROVER} key (K2 Q05)"
    if extra := sorted(set(w) - members):
        return f"cannot withdraw {extra}: not a requirement of this review"
    if members <= set(w):
        return "cannot withdraw every requirement of the set: keep one, or fail it and have it revised"
    bare = [r for r in w if all((verdicts.get(i) or {}).get("verdict") == "PASS" for i in items if i.startswith(f"{r}:"))]
    return f"withdrawn without a reason: give a FAIL verdict with evidence on an item of {bare}" if bare else None


def confirmation_phrase(body: Mapping[str, Any]) -> str:
    tag = "REVIEWED REQUIREMENTS " if body.get("format") == DECISION_FORMAT else "CONFIRMED STAKEHOLDERS "
    return tag + record_digest(dict(body)).split(":", 1)[1][:16]


def _sign(body: Mapping[str, Any], credential: Any, confirm: Callable[[str], str], lines: list[str],
          roles: tuple[str, ...]) -> dict:
    r = body.get("reviewer") or body.get("confirmed_by") or {}
    if (r.get("identity"), r.get("role"), r.get("key_id")) != (credential.identity, credential.role,
                                                                credential.key_id):
        raise PolicyDenied("the decision names another signer, role or key: not authorised for this credential")
    if credential.role not in roles:
        raise PolicyDenied(f"a {credential.role} credential cannot sign this (needs one of {list(roles)})")
    phrase = confirmation_phrase(body)
    typed = confirm("\n".join(lines + [f"Signer {credential.identity} ({credential.role}, {credential.key_id})", "",
                                       f"Type exactly: {phrase}"]) + "\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("the person did not confirm this exact decision; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(dict(body))}


def sign_decision(body: Mapping[str, Any], credential: Any, confirm: Callable[[str], str]) -> dict:
    if body.get("format") != DECISION_FORMAT:
        raise ValidationError("not a requirement review decision")
    shown = screen.marked(body)                                              # what is signed stays as it is
    lines = [f"Requirement review {shown['review_id']} (project {shown['project_id']}, set {shown['set_digest']})",
             "Verdicts:"] + [f"  {x['verdict']:13} {k}: {x['evidence'][:100]}" for k, x in sorted(shown["verdicts"].items())]
    lines += ["Security-relevant (yes: its tasks get the hardest tests):"] * bool(shown.get("security"))
    lines += [f"  {'YES' if x['relevant'] else 'NO ':3} {r}: {x['why'][:200]}" for r, x in sorted((shown.get("security") or {}).items())]
    lines += [f"  YES {r}: you gave no answer, which counts as yes" for r in
              sorted({str(i).partition(":")[0] for i in shown.get("items") or ()} - {"SET", *(shown.get("security") or {})})]
    lines += [f"Proposed withdrawal of {a['requirement']} version {a['version']}: {a['answer']}" for a in shown.get("withdrawal_answers") or ()]
    lines += [f"WITHDRAWN FOR GOOD (never revised or built): {r}" for r in shown.get("withdraw") or ()]
    return _sign(body, credential, confirm, lines, REVIEW_SIGNER_ROLES)


def _verified(signed: Any, fmt: str, who_key: str, roles: tuple[str, ...], trust: Any, what: str) -> dict:
    if trust is None or not callable(getattr(trust, "verify", None)):
        raise PolicyDenied(f"no reviewer register composed: a signed {what} cannot be verified (fail closed)")
    if not isinstance(signed, Mapping) or not isinstance(signed.get("body"), Mapping):
        raise ValidationError(f"not a signed {what}")
    body = thaw(dict(signed["body"]))
    if body.get("format") != fmt:
        raise ValidationError(f"not a {what}")
    if (signed.get("confirmation") or {}).get("phrase") != confirmation_phrase(body):
        raise PolicyDenied(f"the {what} has no confirmation for its exact content")
    r = body.get(who_key) or {}
    if r.get("role") not in roles:
        raise PolicyDenied(f"a {what} is signed with an owner key in one of {list(roles)}")
    trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), body, signed.get("signature"), what)
    return body


def verify_decision(signed: Any, trust: Any, *, project_id: str, review_id: str, set_digest: str, binding: str,
                    items: list[str], ask: str | None, proposals: Any = ()) -> dict:
    """The decision's body when it is a valid signature, by an ACTIVE owner-registered key in a signer role, over a
    decision of exactly this review (project, review id, set digest, binding and checklist) answering exactly the ask
    ``ask`` (the REVIEW approval it was signed for; P2-RV-03: an older signature never answers a later ask). Raises
    otherwise; no ask (None) refuses every decision. ``proposals``: the withdrawals proposed in the review's record; the
    decision answers each of them for exactly the content it names (decision 14)."""
    body = _verified(signed, DECISION_FORMAT, "reviewer", REVIEW_SIGNER_ROLES, trust, "requirement review")
    want = {"project_id": project_id, "review_id": review_id, "set_digest": set_digest, "binding": binding}
    if any(body.get(k) != v for k, v in want.items()) or sorted(body.get("items") or ()) != sorted(items):
        raise PolicyDenied("the signed requirement review answers another review, set or checklist (stale or foreign)")
    if not ask or body.get("ask") != ask:
        raise PolicyDenied(f"the signed requirement review answers ask {body.get('ask')!r}, not the open ask {ask!r} "
                           "of this review: a signed decision answers one ask once (an expired or revoked ask's "
                           "decision is never replayed; P2-RV-03)")
    from asmh.req.withdrawal import answers
    if (body.get("withdrawal_answers") or []) != answers(proposals or (), body.get("withdraw") or ()):
        raise PolicyDenied("the signed requirement review does not answer the withdrawals proposed in this review: sign its current packet")
    if why := withdrawal_problem(body):
        raise PolicyDenied(f"the signed requirement review is refused: {why}")
    if "security" in body:
        from asmh.req.security import answers_problem
        if why := answers_problem(body["security"], {i.partition(":")[0] for i in items} - {"SET"}):
            raise PolicyDenied(f"the signed requirement review is refused: {why}")
    return body


# ------------------------------------------------------------------------------------------ stakeholder map
def map_packet(project_id: str, smap: list) -> dict:
    m = thaw(list(smap))
    return {"format": MAP_PACKET_FORMAT, "project_id": str(project_id), "map": m,
            "digest": record_digest({"map": m})}


def map_body(packet: Mapping[str, Any], *, identity: str, role: str, key_id: str,
             confirmed_at: str | None = None) -> dict:
    if packet.get("format") != MAP_PACKET_FORMAT:
        raise ValidationError("not a stakeholder map packet")
    if role not in MAP_SIGNER_ROLES:
        raise PolicyDenied(f"the stakeholder map is confirmed with the owner's key ({list(MAP_SIGNER_ROLES)})")
    return {"format": MAP_FORMAT, "project_id": packet["project_id"], "map": thaw(packet["map"]),
            "confirmed_by": {"identity": identity, "role": role, "key_id": key_id},
            "confirmed_at": confirmed_at or _now()}


def sign_map(body: Mapping[str, Any], credential: Any, confirm: Callable[[str], str]) -> dict:
    if body.get("format") != MAP_FORMAT:
        raise ValidationError("not a stakeholder map confirmation")
    shown = screen.marked(body)
    lines = [f"Stakeholder map of project {shown['project_id']}"] + [
        f"  {e.get('class')}: {e.get('status')} {e.get('stakeholder_ids') or ''} {e.get('reason') or ''}"
        for e in shown["map"]]
    return _sign(body, credential, confirm, lines, MAP_SIGNER_ROLES)


def verify_map(signed: Any, trust: Any, *, project_id: str) -> dict:
    body = _verified(signed, MAP_FORMAT, "confirmed_by", MAP_SIGNER_ROLES, trust, "stakeholder map confirmation")
    if body.get("project_id") != project_id:
        raise PolicyDenied("the signed stakeholder map is for another project")
    return body


# ------------------------------------------------------------------------------------------ signed again (FR-04-8)
AGAIN = "; if the key was revoked, the same person signs the unchanged decision again with an ACTIVE key (tools/reviewer_cli.py sign-again)"


def sign_again(signed: Mapping[str, Any], credential: Any, confirm: Callable[[str], str]) -> dict:
    """The decision ``signed`` holds, word for word, signed by the same person with another key: only the key, its role and the time change."""
    body = thaw(dict((signed or {}).get("body") or {}))
    key, at, sign = {DECISION_FORMAT: ("reviewer", "reviewed_at", sign_decision), MAP_FORMAT: ("confirmed_by", "confirmed_at", sign_map)
                     }.get(body.get("format"), (None, None, None))
    if key is None:
        raise ValidationError("not a signed requirement review or stakeholder map")
    if (body.get(key) or {}).get("identity") != credential.identity:
        raise PolicyDenied(f"only {(body.get(key) or {}).get('identity')} signs this decision again")
    return sign({**body, key: {"identity": credential.identity, "role": credential.role, "key_id": credential.key_id}, at: _now()}, credential, confirm)


def verify_map_of(record: Mapping[str, Any], signed: Any, trust: Any, *, project_id: str) -> dict:
    """The confirmation's body when it verifies now and is exactly what the map record holds, by the person the record names."""
    body = verify_map(signed, trust, project_id=project_id)
    if not same_json(body["map"], record.get("map")) or (record.get("recorded_by") or {}).get("id") != body["confirmed_by"]["identity"]:
        raise PolicyDenied("the stakeholder map record is not what its owner signed")
    return body


def verify_decision_of(record: Mapping[str, Any], signed: Any, trust: Any, *, project_id: str, review_id: str, ask: Any) -> dict:
    """The decision's body when it verifies now for ``ask`` and is exactly what the review record holds, by the reviewer it names."""
    from asmh.req import review as RV
    body = verify_decision(signed, trust, project_id=project_id, review_id=review_id, set_digest=record["set_digest"],
                           binding=RV.review_binding(record), items=list(record["items"]), ask=ask, proposals=record.get("withdrawal_proposals"))
    got = {i: {"verdict": body["verdicts"][i]["verdict"], "evidence": str(body["verdicts"][i]["evidence"])[:2000]} for i in record["items"]}
    if body.get("security") != record.get("security"):
        raise PolicyDenied("the record does not hold the security answers its reviewer signed")
    if got != record.get("verdicts") or (record.get("reviewer") or {}).get("id") != body["reviewer"]["identity"]:
        raise PolicyDenied("the record is not what its reviewer signed")
    return body


def asks_of(view: Any, review_id: str, record: Mapping[str, Any]) -> list[str]:
    """The asks a decision of this review answered: the record's own first, then each the plane settled with it."""
    return list(dict.fromkeys([record.get("approval"), *(d.data.get("ask") for d in _settled(view, review_id))]))


def _settled(view: Any, review_id: str) -> list[Any]:
    return [s for s in view.projections("record:requirement_review_settlement")
            if s.data.get("review_id") == review_id and s.data.get("status") == "SETTLED"]


def _again(view: Any, project_id: str, kind: str, subject: str) -> list[Any]:
    """What was signed again for the record: kept with its acknowledgement (service.record_signed_again)."""
    return [thaw(a.data["signed"]) for a in view.projections("record:owner_decision_ack") if a.data.get("signed") is not None
            and a.data.get("project_id") == project_id and a.data.get("kind") == kind and (a.data.get("applied_to") or {}).get("id") == subject]


def _one_verifies(checks: list[Callable[[], Any]]) -> None:
    """One signature is enough; when none verifies, the problem of the record's own is raised."""
    first: Exception | None = None
    for check in checks:
        try:
            check()
            return
        except (PolicyDenied, ValidationError, KeyError, TypeError) as exc:
            first = first or exc
    raise first or PolicyDenied("not signed")


def kept_signatures(view: Any, project_id: str, rid: str, rec: Mapping[str, Any]) -> list[tuple[Any, Any]]:
    """(ask, signed decision) of the review `rid`: the record's own, those of later asks, and those signed again (FR-04-8)."""
    return [(rec.get("approval"), (rec.get("authentication") or {}).get("signed"))] + \
        [(s.data.get("ask"), thaw((s.data.get("authentication") or {}).get("signed"))) for s in _settled(view, rid)] + \
        [(ask, s) for s in _again(view, project_id, "requirement-review", rid) for ask in asks_of(view, rid, rec)]


# ------------------------------------------------------------------------------------------ qualified reading
def qualified_problems(view: Any, project_id: str, trust: Any) -> list[str]:
    """Fcold-04: why the project's requirement review evidence is NOT qualified (empty when it is). A qualified path
    (the qualified trial's completion gate) accepts a stakeholder map and every requirement review that gates a
    requirement of the project only when it came through the signed path AND its kept signed decision re-verifies now
    against the register (ACTIVE key) and matches the record (signer = reviewer, same verdicts / same map). The ``use``
    field alone is never trusted: a record labelled HUMAN without a signature that verifies is a problem, and so is
    every DEVELOPMENT record. FR-04-8: a signature given again for exactly the same content (kept with the settled ask, or with its
    acknowledgement) counts like the first one; each is verified in full here, wherever it is stored."""
    from asmh.req import review as RV
    out: list[str] = []
    m = view.projection(f"record:{RV.MAP_RECORD}", project_id)
    if m is None:
        out.append("no stakeholder map recorded (C06.7)")
    else:
        md = thaw(m.data)
        try:
            if md.get("use") != HUMAN or (md.get("authentication") or {}).get("path") != SIGNED:
                raise PolicyDenied(f"the stakeholder map is labelled {md.get('use')}: not owner-signed")
            _one_verifies([lambda s=s: verify_map_of(md, s, trust, project_id=project_id) for s in
                           [(md.get("authentication") or {}).get("signed"), *_again(view, project_id, "stakeholder-map", project_id)]])
        except (PolicyDenied, ValidationError, KeyError, TypeError) as exc:
            out.append(f"stakeholder map not qualified: {exc}{AGAIN}")
    seen: set[str] = set()
    for q in view.projections("requirement"):
        d = thaw(q.data)
        if d.get("project_id") != project_id or q.state not in ("PROPOSED", "APPROVED"):
            continue
        ptr = d.get("quality_review")
        if not isinstance(ptr, Mapping) or not ptr.get("review_id"):
            if q.state == "APPROVED" and not d.get("derived_from"):
                out.append(f"requirement {q.entity_id} was approved with no requirement review")
            continue
        rid = str(ptr["review_id"])
        if rid in seen:
            continue
        seen.add(rid)
        r = view.projection(f"record:{RV.QUALITY_RECORD}", rid)
        rec = thaw(r.data) if r is not None else {}
        try:
            if rec.get("status") != "DECIDED" or rec.get("use") != HUMAN \
                    or (rec.get("authentication") or {}).get("path") != SIGNED:
                raise PolicyDenied(f"labelled {rec.get('use')} ({(rec.get('authentication') or {}).get('path')}): "
                                   "not decided through the signed reviewer-key path")
            kept = kept_signatures(view, project_id, rid, rec)
            _one_verifies([lambda a=a, s=s: verify_decision_of(rec, s, trust, project_id=project_id, review_id=rid, ask=a) for a, s in kept])
        except (PolicyDenied, ValidationError, KeyError, TypeError) as exc:
            out.append(f"requirement review {rid} not qualified: {exc}{AGAIN}")
    return out


__all__ = ["DECISION_FORMAT", "DEVELOPMENT", "HUMAN", "MAP_FORMAT", "MAP_PACKET_FORMAT", "MAP_SIGNER_ROLES",
           "PACKET_FORMAT", "REVIEW_SIGNER_ROLES", "SIGNED", "STAND_IN", "build_packet", "confirmation_phrase", "sign_again",
           "decision_body", "kept_signatures", "map_body", "map_packet", "qualified_problems", "sign_decision", "sign_map",
           "verify_decision", "verify_map", "withdrawal_problem"]
