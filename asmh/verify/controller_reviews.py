"""Whose decision counts in the verification controller's service (asmh/verify/controller_service.py), and how it knows (external review of
2026-12-28, DEC28-01; FR-VR-06, CR-0012, CR-0024, CR-0093). The control plane brings decisions of persons and says who made them; its word
is never enough. The service reads its own copy of the owner's register (`controller.reviewers` of the deployment file, root's) and its own store:

* **The scope of the evaluation** (:func:`scope_of`): the owner's signed review of the evaluation protocol for one reservation. It must name
  the commit that is installed here. Only under it may the evaluation operator decide a test review by its rule, and only for the policy
  bundle it names is evidence signed (:func:`scope_problems`).
* **The review of a protected test** (:func:`require_review`). A person's: only with their own signature over exactly this test. The
  operator's: the service makes the checks of the rule that rest on its store itself, and a question that the rule leaves open needs the owner's
  own signature. The signed forms are those of :data:`SIGNED_REVIEWS`; each gives who said yes to which :func:`review_digest`.
* **A person's verdict on the source** (:func:`person_verdict`; level 4, and a judged check of a product run): PASS only with the signed
  source review of exactly this candidate and checklist. Without it the check stays undecided; an unsigned FAIL stands, for it lets nothing pass.

What it trusts: root's deployment file (written at the owner's setup from the governance branch) and the kernel's word on who connects. Not
proved here: that a person has not taken a yes back since other than by revoking (tools/setup_zones.py revoke, read anew at each use); the
control plane's log knows that."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ValidationError, record_digest, thaw
from asmh.policy.api import PROTECTED_TEST, operation_claims, owner_operation_authorizer
from asmh.verify.controller_contexts import closed
from asmh.verify.journeys import UNIQUENESS
from asmh.verify.judged_review import checklist_digest, uniqueness_question
from asmh.verify.oracles import judged_verdict
from asmh.verify.protected_store import CONTROLLER, EVAL_OPERATOR

SCOPE = "SCOPE"
PERSON, REVIEWED = "PERSON", "REVIEWED"         # a person's signed PASS on the source; a signed review that said anything else
_PURPOSE = "TEST_REVIEW authentication (FR-VR-06)"


def time_of(text: Any) -> datetime:
    return datetime.fromisoformat(str(text).replace("Z", "+00:00"))


def trust(service: Any) -> Any:
    from asmh.evals.api import ReviewerRegister, ReviewerTrust
    if not service.reviewers:
        raise PolicyDenied("OWNER: the deployment names no controller.reviewers, so no person's decision counts here (tools/setup_zones.md)")
    return ReviewerTrust(ReviewerRegister([dict(e) for e in service.reviewers]))


# ------------------------------------------------------------------------------------------------------ the scope of the evaluation
def scope_of(service: Any, protocol: Any, project: str) -> dict[str, Any] | None:
    """The owner's signed scope that a session of `project` names by its reservation; None: it brings none. The reservation has one project
    (asmh.evals.protocol.project_of), which the signature names too: a signed scope opens no other project (DEC28-18)."""
    from asmh.evals.api import signed_scope
    if protocol is None:
        return None
    if not isinstance(protocol, Mapping) or set(protocol) != {"reservation", "review"} or not isinstance(protocol["reservation"], str):
        raise ValidationError("a session's protocol is the reservation and the owner's signed review of the evaluation protocol")
    if not service.commit:
        raise PolicyDenied("OWNER: the deployment does not say which commit is installed: run the setup again (tools/setup_zones.md)")
    if service.revoked_reservation(protocol["reservation"]):
        raise PolicyDenied(f"OWNER: {protocol['reservation']} was revoked: begin a new trial under a new reservation")
    return {**signed_scope(protocol["review"], service.owners, reservation=protocol["reservation"], project=project, commit=service.commit),
            "review": record_digest(protocol["review"])}


def scope_now(session: Any) -> dict[str, Any] | None:
    """The scope of the session as it counts now; `session.ended` says why it does not any more."""
    try:
        scope, session.ended = scope_of(session.service, session.protocol, session.project), ""
    except PolicyDenied as e:
        scope, session.ended = None, e.detail
    return scope


def enter(session: Any) -> None:
    """The scope is the project's first line after its beginning: one that was worked on without a scope never gets one. The ledger keeps which signature
    a project was begun under; an older one, or one for another reservation, is refused however good it is (DEC28-18: replay, conflicting scopes)."""
    service, project, scope = session.service, session.project, session.scope
    if scope is None:
        return
    lines = service.entries(project)
    if any(e["kind"] in ("APPROVED", "STORE", "RUN", "PRODUCT") for e in lines) and not any(e["kind"] == SCOPE for e in lines):
        raise PolicyDenied(f"{project} was begun without an evaluation protocol, so it is no evaluation project: begin a new one")
    last = next((e for e in reversed(lines) if e["kind"] == SCOPE), None)
    if last is not None and last["reservation"] != scope["reservation"]:
        raise PolicyDenied(f"{project} is the project of {last['reservation']}, not of {scope['reservation']}")
    if last is not None and last["review"] != scope["review"] and time_of(scope["reviewed_at"]) <= time_of(last["reviewed_at"]):
        raise PolicyDenied(f"the owner's protocol review of {scope['reviewed_at']} was superseded by the one of {last['reviewed_at']}, under which {project} went on")
    service.ledger(project, {"kind": SCOPE, "session": session.id, **{k: scope[k] for k in (
        "reservation", "candidate", "policy_digest", "protocol_digest", "approved_by", "review", "reviewed_at")}})


def scope_problems(session: Any, policy_bundle: Any) -> list[str]:
    """Why no evidence is signed in this session under this policy bundle."""
    scope = session.scope
    if scope is None:
        return [session.ended or "this session has no execution scope that an owner signed (the evaluation protocol for its reservation)"]
    if closed(session):
        return closed(session)
    said = policy_bundle.get("digest") if isinstance(policy_bundle, Mapping) else None
    return [] if said == scope["policy_digest"] else [
        f"the owner approved {scope['reservation']} under the policy bundle {scope['policy_digest']}, not {str(said)[:80]}"]


# ------------------------------------------------------------------------------------------------------ the review of a protected test
def open_questions(facts: Mapping[str, Any]) -> list[str]:
    """What the controller's own checks of the test leave to a person."""
    from asmh.evals.api import open_test_questions
    return sorted(q for qs in open_test_questions(facts).values() for q in qs)


def review_of(facts: Mapping[str, Any]) -> dict[str, Any]:
    """What a person signs of a protected test (`facts`: the store's review_facts): its body, launch and disk expectation, its requirement
    at the version in force, and the questions that are open about it."""
    return {"test": facts["handle"], "binds": thaw(facts["binds"]), "questions": open_questions(facts)}


def review_digest(facts: Mapping[str, Any]) -> str:
    return record_digest(review_of(facts))


def _owner_operation(service: Any, project: str, signed: Mapping[str, Any], handle: str, operation: str = "accept") -> dict[str, str]:
    """The owner operation PROTECTED_TEST accept (or `retire`). It is for one test and one digest, so it does not end with the hours in which the control
    plane may take it from its inbox; a key that counts no more ends it."""
    body = signed["body"]
    begins = time_of(operation_claims(signed)["granted_at"])
    target = dict(body["target"])
    if set(target) != {"test", "digest", "reason"} or target["test"] != handle:
        raise PolicyDenied("the owner's operation is about another protected test")
    grant = owner_operation_authorizer(trust(service), clock=lambda: begins)(
        signed, {"capability": PROTECTED_TEST, "operation": operation, "project": project, "target": target})
    return {"person": grant["decided_by"], "digest": target["digest"], "signature": grant["authorization"]}


# format of the signed record's body -> fn(service, project, signed, handle) -> {person, digest: a review_digest, signature: digest of the record}
SIGNED_REVIEWS: dict[str, Callable[[Any, str, Mapping[str, Any], str], dict[str, str]]] = {"asmh-owner-operation/1": _owner_operation}


def _signed_yes(service: Any, project: str, facts: Mapping[str, Any], signed: Any) -> dict[str, str]:
    handle, digest = facts["handle"], review_digest(facts)
    way = (f"sign it with tools/reviewer_cli.py owner-operation --capability {PROTECTED_TEST} --operation accept --project {project} --target "
           f"test={handle} --target digest={digest} --target reason=TEXT")
    if signed is None:
        raise PolicyDenied(f"OWNER: a person's yes to protected test {handle} counts here with their own signature only: {way}")
    try:
        fn = SIGNED_REVIEWS.get(str(signed["body"]["format"]))
        if fn is None:
            raise PolicyDenied("it is no signed review of a protected test")
        yes = fn(service, project, signed, handle)
    except (AsmhError, KeyError, TypeError, ValueError, AttributeError, RecursionError) as e:
        raise PolicyDenied(f"OWNER: the signature under the review of protected test {handle} does not count: {e}; {way}") from None
    if yes["digest"] != digest:
        raise PolicyDenied(f"OWNER: the signature is for protected test {handle} as it was, or with other questions: {way}")
    return yes


def retirement(session: Any, signed: Any) -> dict[str, str]:
    """The owner's signed word that a protected test leaves the suite: {test, person, digest, signature}. It is for the test as it is now."""
    try:
        handle = str(signed["body"]["target"]["test"])
        yes = _owner_operation(session.service, session.project, signed, handle, "retire")
    except (AsmhError, KeyError, TypeError, ValueError, AttributeError, RecursionError) as e:
        raise PolicyDenied(f"OWNER: the signature that takes a protected test out of the suite does not count: {e}") from None
    if yes["digest"] != (now := review_digest(session.store.review_facts(CONTROLLER, handle, purpose="PROTECTED_TEST retire"))):
        raise PolicyDenied(f"OWNER: the signature is for protected test {handle} as it was: sign the digest {now}")
    return {"test": handle, **yes}


def require_review(session: Any, handle: str, approval: Mapping[str, Any], signed: Any) -> dict[str, Any]:
    """Refuses a TEST_REVIEW that the service cannot establish itself; what it established, for the ledger."""
    from asmh.evals.api import open_test_questions, store_rule_checks
    from asmh.verify.controller_approved import approved
    facts = session.store.review_facts(CONTROLLER, handle, purpose=_PURPOSE)
    approver = dict(approval.get("approver") or {})
    if approver.get("kind") == "human":
        yes = _signed_yes(session.service, session.project, facts, signed)
        if yes["person"] != approver.get("id"):
            raise PolicyDenied(f"the review of {handle} was signed by {yes['person']}, not by {str(approver.get('id'))[:80]}")
        return yes
    if approver != EVAL_OPERATOR or session.scope is None:
        raise PolicyDenied("a protected test is reviewed by a person who signs, or by the evaluation operator under an owner's signed protocol")
    tier = approved(session, design=True).obligation(facts["obligation_id"]).get("tier")
    if tier not in session.scope["tiers"]:                           # phase 2: the owner decides the tests of the compiler's tier 1 obligations
        raise PolicyDenied(f"OWNER: by the operator's rule the review of protected test {handle}, of a tier {tier} obligation, is a person's, who signs")
    asked = open_test_questions(facts)
    failed = {k: v for k, v in store_rule_checks({**facts, "saw_candidate": (facts.get("authored_by") or {}).get("saw_candidate")}).items()
              if v and k not in asked}
    if failed:
        raise PolicyDenied(f"the operator's rule does not accept protected test {handle}: " + "; ".join(f"{k}: {v}" for k, v in failed.items()))
    out = {"rule": session.scope["protocol_digest"]}
    return out if not asked else {**out, **_signed_yes(session.service, session.project, facts, signed)}


# ------------------------------------------------------------------------------------------------------ a person's verdict on the source
def person_verdict(session: Any, check: Mapping[str, Any], candidate: Any, answer: Any) -> Any:
    """`answer` as the judge of `check` gave it by the control plane's word; one that would pass only with the person's signature.
    DEC28-19: whether an approved mandatory criterion is about uniqueness, and what the person was to be asked, the service reads from the approved
    requirements that it authenticated itself; of the control plane's word only the person's signed answer to that very question is used."""
    if (check.get("oracle") or {}).get("family") != UNIQUENESS:
        return _signed_verdict(session, check, candidate, answer)
    from asmh.verify.controller_approved import approved
    try:
        known = approved(session)
    except AsmhError as e:                                             # not known is never "no such criterion"
        return {"reason": f"the verification service was not shown the approved requirements, so it cannot say which are about uniqueness: {e}"[:600]}
    asked = uniqueness_question(check, known.mandatory_criteria, known.texts)
    if not asked["criteria"]:
        return asked
    return {**asked, "answer": _signed_verdict(session, asked["check"], candidate, answer.get("answer") if isinstance(answer, Mapping) else None)}


def _reviewed(session: Any, candidate: Any, answer: Any) -> None:
    """FR-POL-06: who reviewed a change does not approve its release, also when the review let nothing pass (CR-0137). It decides nothing here."""
    from asmh.evals.api import verify_source_review
    try:
        body = verify_source_review(answer["signed"]["decision"], answer["signed"]["packet"], trust(session.service))
        mine = body["project_id"] == session.project
    except (AsmhError, KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return                                                   # no person's signature on it
    if mine:
        session.service.ledger(session.project, {"kind": REVIEWED, "session": session.id, "candidate": candidate.commit, "person": body["reviewer"]["identity"]})


def _signed_verdict(session: Any, check: Mapping[str, Any], candidate: Any, answer: Any) -> Any:
    from asmh.evals.api import verify_source_review
    if judged_verdict(check.get("oracle") or {}, answer)[0] != "PASS":
        _reviewed(session, candidate, answer)
        return answer
    try:
        shown = answer["signed"]["packet"]                             # what the person was shown is checked as well as its digests
        body, asked = verify_source_review(answer["signed"]["decision"], shown, trust(session.service)), checklist_digest(check.get("oracle") or {})
        wrong = [what for what, ok in (
            ("project", body["project_id"] == session.project),
            ("candidate", (shown["snapshot_digest"], shown["tree"]) == (candidate.digest, candidate.tree)),
            ("checklist", asked == shown["checklist_digest"] == checklist_digest(shown)),
            ("verdict", dict(body["items"]) == dict(answer["items"]))) if not ok]
        why = f"it is for another {', '.join(wrong)}" if wrong else ""
    except (AsmhError, KeyError, TypeError, ValueError, AttributeError, RecursionError) as e:
        why = f"{type(e).__name__}: {e}"
    if why:
        return {"qualified": False, "reason": f"the person's signed source review is not there or does not count: {why}"[:600]}
    session.service.ledger(session.project, {"kind": PERSON, "session": session.id, "check": str(check.get("id")), "candidate": candidate.commit,
                                             "person": body["reviewer"]["identity"], "decision": record_digest(thaw(answer["signed"]["decision"]))})
    return answer


__all__ = ["SCOPE", "SIGNED_REVIEWS", "enter", "open_questions", "person_verdict", "require_review", "review_digest", "review_of", "scope_of", "scope_problems", "trust"]
