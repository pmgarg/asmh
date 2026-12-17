"""The human-review packet for protected tests at qualification (CR-0024 condition 7, owner card 2026-12-17 02:37 UTC).

In development runs the CR-0012 evaluation operator decides TEST_REVIEW by rule (``semantic_review: AUTOMATED_RULE``)
and those approvals never satisfy qualification or acceptance (condition 2). When a candidate is ready for formal
qualification, a person reviews every protected test it relies on that no human has reviewed. This module carries that
review in one consolidated packet, the way :mod:`asmh.evals.source_review` carries the source review:

* :func:`build_packet` reads the project's protected store as the verification controller. For every current test
  without a HUMAN semantic review it gives the body, the criterion it is filed under (Given/When/Then), the
  requirement at the version in force, the controller's deterministic analysis and null-candidate results, the binds a
  review of the test must carry now, and the candidate evidence ids the qualification would use for it.
* The person reads the packet and signs a verdict (APPROVE or DENY) for exactly every test with their OWN registered
  key (``tools/reviewer_cli.py test-review``), after typing the confirmation phrase. Nothing here holds or makes a key.
* :func:`verify_decision` checks the signature against the reviewer register (ACTIVE key in a signer role) and that
  the decision answers exactly this packet. Recording the resulting human TEST_REVIEW approvals is bound to the test
  digest, the requirement version and the evidence ids shown (condition 8); that step is composed with B's
  qualifying reader, not here.

The packet holds the project's own protected tests, which a TEST_REVIEW reviewer may read (FR-VR-06). It never holds
held-out grading material.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.evals.reviewers import LoadedCredential, ReviewerTrust
from asmh.evals.source_review import SIGNER_ROLES

PACKET_FORMAT = "asmh-test-review-packet/1"
DECISION_FORMAT = "asmh-test-review/1"
VERDICTS = ("APPROVE", "DENY")
HUMAN = "HUMAN"
PURPOSE = "CR-0024 qualification test-review packet"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_packet(store: Any, controller: Mapping, *, project_id: str, candidate: str,
                 criterion_of: Callable[[str], Mapping | None],
                 evidence_ids_of: Callable[[str], Iterable[str]]) -> dict:
    """One packet for every current critical protected test of the project that has no HUMAN semantic review.

    ``criterion_of(criterion_id)`` -> the APPROVED criterion (given/when/then) or None; ``evidence_ids_of(handle)`` ->
    the candidate evidence ids the qualification uses for that test. A test the qualification uses with no evidence id
    is refused: a review must be bound to the evidence it was shown (condition 8)."""
    if not candidate:
        raise ValidationError("a qualification packet names the candidate it is for")
    tests, unreviewable = [], []
    for row in store.inventory(controller, purpose=PURPOSE):
        if row["stale"] or row.get("semantic_review") == HUMAN:
            continue
        h = row["handle"]
        facts = store.review_facts(controller, h, purpose=PURPOSE)
        if not facts.get("critical"):
            unreviewable.append(h)          # FR-VR-06: TEST_REVIEW exists for tests of critical requirements only
            continue
        crit = criterion_of(row["criterion"])
        if crit is None:
            raise ValidationError(f"protected test {h}: criterion {row['criterion']} is not APPROVED now")
        evidence = sorted({str(e) for e in evidence_ids_of(h) or ()})
        if not evidence:
            raise ValidationError(f"protected test {h}: no candidate evidence named for it (condition 8)")
        tests.append({
            "handle": h, "obligation_id": row["obligation_id"], "mode": row["mode"], "interface": row["interface"],
            "criterion": {"id": row["criterion"], **{k: str(crit.get(k, "")) for k in ("given", "when", "then")}},
            "requirement": dict(facts["requirement"]), "body_digest": facts["body_digest"],
            "body": store.read_body(controller, h, purpose=PURPOSE).decode("utf-8", errors="replace"),
            "binds": facts["binds"], "semantic_review": row.get("semantic_review") or "NOT_REVIEWED",
            "analysis": facts.get("analysis"), "vacuity": facts.get("vacuity"),
            **{k: facts[k] for k in ("launch", "disk") if k in facts}, "evidence_ids": evidence})
    if not tests:
        raise ValidationError("no current critical protected test lacks a HUMAN semantic review: nothing to review")
    # condition 8: the store records the evidence each test is shown with, so the human TEST_REVIEW of the
    # ("protected_test_qualification", handle) subject binds exactly it (D's qualification_test_binds); a later packet
    # replaces it, so only the latest packet's decision can be current
    for t in tests:
        store.record_qualification_evidence(controller, t["handle"], t["evidence_ids"], candidate=str(candidate),
                                            purpose=PURPOSE)
    return {"format": PACKET_FORMAT, "project_id": str(project_id), "candidate": str(candidate),
            "suite_digest": store.suite_digest(), "tests": tests,
            "checklist": [{"item": t["handle"], "critical": True} for t in tests],
            # non-critical tests have no TEST_REVIEW path (FR-VR-06); they stay listed as not human-reviewed
            "not_reviewable": sorted(unreviewable)}


def packet_digest(packet: Mapping[str, Any]) -> str:
    return record_digest(dict(packet))


def _items_problem(packet: Mapping[str, Any], items: Mapping[str, Any]) -> str | None:
    names = [t["handle"] for t in packet.get("tests") or ()]
    got = {str(k): v for k, v in dict(items or {}).items()}
    if not names:
        return "the packet has no tests"
    if set(got) != set(names) or any(v not in VERDICTS for v in got.values()):
        return f"a verdict ({'/'.join(VERDICTS)}) for exactly every test {names} is needed"
    return None


def decision_body(packet: Mapping[str, Any], items: Mapping[str, str], *, identity: str, role: str, key_id: str,
                  notes: str = "", reviewed_at: str | None = None) -> dict:
    """The unsigned decision: one verdict per test, bound to the packet digest, candidate and suite."""
    if packet.get("format") != PACKET_FORMAT:
        raise ValidationError("not a test review packet")
    why = _items_problem(packet, items)
    if why:
        raise ValidationError(why)
    if role not in SIGNER_ROLES:
        raise PolicyDenied(f"a qualification test review is signed with an owner key in one of {list(SIGNER_ROLES)}, "
                           f"not {role}")
    return {"format": DECISION_FORMAT, "packet_digest": packet_digest(packet), "project_id": packet["project_id"],
            "candidate": packet["candidate"], "suite_digest": packet["suite_digest"],
            "items": {str(k): str(v) for k, v in items.items()}, "notes": str(notes)[:2000],
            "reviewer": {"identity": identity, "role": role, "key_id": key_id}, "reviewed_at": reviewed_at or _now()}


def confirmation_phrase(body: Mapping[str, Any]) -> str:
    return "REVIEWED TESTS " + record_digest(dict(body)).split(":", 1)[1][:16]


def sign_decision(body: Mapping[str, Any], credential: LoadedCredential, confirm: Callable[[str], str]) -> dict:
    """Sign after the person types the exact confirmation phrase shown with the verdicts."""
    if body.get("format") != DECISION_FORMAT:
        raise ValidationError("not a test review decision")
    r = body.get("reviewer") or {}
    if (r.get("identity"), r.get("role"), r.get("key_id")) != (credential.identity, credential.role, credential.key_id):
        raise PolicyDenied("the decision names another signer, role or key: not authorised for this credential")
    if credential.role not in SIGNER_ROLES:
        raise PolicyDenied(f"a {credential.role} credential cannot sign a qualification test review")
    phrase = confirmation_phrase(body)
    lines = [f"Qualification test review (project {body['project_id']}, candidate {body['candidate']})",
             f"Suite {body['suite_digest']}", "Verdicts:"]
    lines += [f"  {v:8} {k}" for k, v in sorted(body["items"].items())]
    lines += [f"Signer {credential.identity} ({credential.role}, {credential.key_id})", "", f"Type exactly: {phrase}"]
    typed = confirm("\n".join(lines) + "\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("the reviewer did not confirm this exact decision; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(dict(body))}


def verify_decision(decision: Mapping[str, Any], packet: Mapping[str, Any], trust: ReviewerTrust) -> dict:
    """The decision's body when it is a valid signature, by an ACTIVE owner key in a signer role, over a verdict for
    exactly every test of this packet. Raises PolicyDenied/ValidationError otherwise."""
    if not isinstance(decision, Mapping) or not isinstance(decision.get("body"), Mapping):
        raise ValidationError("not a signed test review decision")
    body = dict(decision["body"])
    if body.get("format") != DECISION_FORMAT:
        raise ValidationError("not a test review decision")
    if body.get("packet_digest") != packet_digest(packet) or any(
            body.get(k) != packet.get(k) for k in ("project_id", "candidate", "suite_digest")):
        raise PolicyDenied("the decision answers another packet, candidate or suite")
    if (decision.get("confirmation") or {}).get("phrase") != confirmation_phrase(body):
        raise PolicyDenied("the decision has no confirmation for its exact content")
    why = _items_problem(packet, body.get("items") or {})
    if why:
        raise ValidationError(why)
    r = body.get("reviewer") or {}
    if r.get("role") not in SIGNER_ROLES:
        raise PolicyDenied(f"a qualification test review is signed with an owner key in one of {list(SIGNER_ROLES)}")
    trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), body, decision.get("signature"),
                 "qualification test review")
    return body


def approval_binds(packet: Mapping[str, Any], handle: str) -> dict:
    """What the human TEST_REVIEW of one approved test binds (condition 8): the test's current binds (body digest,
    requirement version, launch/disk where present) plus the candidate evidence ids the person was shown."""
    t = next((x for x in packet.get("tests") or () if x["handle"] == handle), None)
    if t is None:
        raise ValidationError(f"test {handle} is not in the packet")
    return {**dict(t["binds"]), "evidence_ids": list(t["evidence_ids"])}


__all__ = ["DECISION_FORMAT", "PACKET_FORMAT", "VERDICTS", "approval_binds", "build_packet", "confirmation_phrase",
           "decision_body", "packet_digest", "sign_decision", "verify_decision"]
