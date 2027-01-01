"""The human-review packet for protected tests at qualification (CR-0024 condition 7, owner card 2026-12-17 02:37 UTC).

In development runs the CR-0012 evaluation operator decides TEST_REVIEW by rule (``semantic_review: AUTOMATED_RULE``)
and those approvals never satisfy qualification or acceptance (condition 2). When a candidate is ready for formal
qualification, a person reviews every protected test it relies on that no human has reviewed. This module carries that
review in one consolidated packet, the way :mod:`asmh.evals.source_review` carries the source review:

* :func:`build_packet` reads the project's protected store as the verification controller. For every current test
  without a HUMAN semantic review it gives the body, the criterion it is filed under (Given/When/Then), the
  requirement at the version in force, the controller's deterministic analysis and null-candidate results, the binds a
  review of the test must carry now, and the candidate evidence ids the qualification would use for it.
* Checkpoint 20 review CP20-02: the candidate is the complete PRODUCT, never one build task's slice. D's
  ``product_qualification`` (asmh.verify.api) gives the exact product candidate (the latest verified baseline's merge
  commit and tree), the complete applicable obligation inventory of the current design and the current authenticated
  PASS evidence of every obligation from the system verification of that candidate, with a digest of all of it. The
  packet carries that product (``product`` / ``product_digest``) and each test the evidence of its obligation; no
  packet is built while D's result is not qualifying.
* The person reads the packet and signs a verdict (APPROVE or DENY) for exactly every test with their OWN registered
  key (``tools/reviewer_cli.py test-review``), after typing the confirmation phrase. Nothing here holds or makes a key.
* :func:`verify_decision` checks the signature against the reviewer register (ACTIVE key in a signer role) and that
  the decision answers exactly this packet. Recording the resulting human TEST_REVIEW approvals is bound to the test
  digest, the requirement version and the evidence ids shown (condition 8); that step is composed with B's
  qualifying reader, not here.

The packet holds the project's own protected tests, which a TEST_REVIEW reviewer may read (FR-VR-06). It never holds
held-out grading material. Where the tests lie with the verification controller's service (owner decision I of
2026-12-27), the packet here has no body: that service writes the one the person reads into a folder of its own
(asmh/verify/controller_bodies.py). Both have one digest, which covers each body by ``body_digest``, and the person's tool
compares the two before it shows a body (:func:`check_bodies`).
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, record_digest, screen, thaw
from asmh.evals.review_files import DECISION_SETTLE_S, settling, move_aside, placed, refuse_aside, write_json_atomic, write_text_atomic
from asmh.evals.reviewers import LoadedCredential, ReviewerTrust
from asmh.evals.source_review import SIGNER_ROLES
from asmh.sched.api import vacuity_run

PACKET_FORMAT = "asmh-test-review-packet/2"        # /2: signed over each body's digest, not the body
DECISION_FORMAT = "asmh-test-review/1"
VERDICTS = ("APPROVE", "DENY")
HUMAN = "HUMAN"
PURPOSE = "CR-0024 qualification test-review packet"


class NothingToReview(ValidationError):
    """Every current critical protected test already has a qualifying review (or there is none): no packet."""


class PartialBatch(Exception):
    """CP21-01 partial-batch semantics: a signed decision whose later test could not be decided after earlier tests
    of it were committed (a guard that fails now, an expiry, a concurrent writer). ``done`` is what THIS call committed
    (test -> GRANTED/DENIED), ``reason`` why the rest was not. The batch is NOT accepted: the decision file stays, it
    is not recorded as applied, and the next ask with the same signed decision decides only the rest (each test exactly
    once, through the request its answer is bound to) or refuses it if the rest can no longer be decided."""

    def __init__(self, done: Mapping[str, str], reason: str):
        super().__init__(reason)
        self.done, self.reason = dict(done), str(reason)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def evidence_check(evidence_store: Any, current: Any, evidence_status: Callable[[Mapping, Any, Iterable[str]], str],
                   obligation_id: str) -> Callable[[list[str], str], list[str]]:
    """The ``evidence_problems`` check D's ``record_qualification_evidence`` requires (CP19-05), for the tests of one
    obligation: every id must resolve in B's signed evidence store of the project (verified on read), be CURRENT now
    (``evidence_status`` with the project's current versions and the store's revocations: never REVOKED or STALE), be
    evidence of exactly this candidate (subject source commit) and of exactly this obligation (a sibling criterion's
    record ``<obligation>#<criterion>`` counts as the obligation's). No readable store: every id is a problem."""
    def problems(ids: list[str], candidate: str) -> list[str]:
        if evidence_store is None:
            return ["no evidence store composed for the project (fail closed)"]
        try:
            revoked = set(evidence_store.revoked_ids())
        except Exception as e:                       # noqa: BLE001 - any unreadable store fails closed
            return [f"the evidence store's revocations are unreadable ({type(e).__name__}; fail closed)"]
        out = []
        for i in ids:
            try:
                rec = evidence_store.get(i)
            except Exception as e:                   # noqa: BLE001 - unknown or unverifiable id
                out.append(f"{i}: not signed evidence in the store ({type(e).__name__})")
                continue
            if not isinstance(rec, Mapping):
                out.append(f"{i}: not signed evidence in the store")
                continue
            status = evidence_status(rec, current, revoked)
            if status != "CURRENT":
                out.append(f"{i}: {status}")
            elif (rec.get("subject") or {}).get("source_commit") != candidate:
                out.append(f"{i}: evidence of another candidate")
            elif str(rec.get("obligation_id") or "").split("#", 1)[0] != obligation_id:
                out.append(f"{i}: evidence of another obligation ({rec.get('obligation_id')}, not {obligation_id})")
        return out
    return problems


def build_packet(store: Any, controller: Mapping, *, project_id: str, candidate: str,
                 criterion_of: Callable[[str], Mapping | None],
                 evidence_ids_of: Callable[[str], Iterable[str]],
                 evidence_problems_of: Callable[[str], Callable[[list[str], str], list[str]]],
                 vacuity_executor: Any = None, vacuity_port: int = 8080,
                 already_qualifying: Callable[[str, list[str]], bool] | None = None,
                 product: Mapping[str, Any] | None = None,
                 unlocked: Callable[[], Any] | None = None,
                 record_evidence: Callable[..., list[str]] | None = None) -> dict:
    """One packet for every current critical protected test of the project that has no HUMAN semantic review.

    Checkpoint 20 review CP20-01: with ``already_qualifying(handle, evidence_ids)`` the packet holds instead every
    current critical test whose qualification is NOT already satisfied for the evidence it would use (B's qualifying
    reader), so a decision committed for an earlier packet generation is kept and a test with only a development or
    ordinary review is still asked.

    ``criterion_of(criterion_id)`` -> the APPROVED criterion (given/when/then) or None; ``evidence_ids_of(handle)`` ->
    the candidate evidence ids the qualification uses for that test; ``evidence_problems_of(obligation_id)`` -> the
    check of those ids against B's evidence store (:func:`evidence_check`). A test the qualification uses with no
    evidence id is refused: a review must be bound to the evidence it was shown (condition 8).

    Checkpoint 19 review CP19-02/CP19-05: no packet is built while any of its tests lacks VERIFIED vacuity (D's
    vacuity_verdict). With ``vacuity_executor`` the controller first runs the null candidates for a test with no
    current result; whatever is still not verified (NOT_RUN, UNAVAILABLE, VACUOUS, an invalid INAPPLICABLE) refuses
    the whole packet with every test's reason, before any evidence is recorded.

    Checkpoint 20 review CP20-02: with ``product`` (D's product_qualification result) the packet is for exactly that
    product: it must be qualifying and name ``candidate``; the packet then carries its digest, tree, inventory and
    per-obligation evidence (with the tests of each obligation), so the signed decision binds the whole product.

    Checkpoint 24 round 3 (FR-GT-05): ``record_evidence(handle, ids, candidate=, evidence_problems=, purpose=)`` is the
    control plane's route for D's write (ControlPlane.record_qualification_evidence: the approvals bound to the test's
    earlier evidence go STALE in the same transaction); without it the store's own call is made (a bare store)."""
    from asmh.verify.api import body_text, packet_test, vacuity_verdict
    if not candidate:
        raise ValidationError("a qualification packet names the candidate it is for")
    if product is not None:
        if not product.get("qualifying") or product.get("problems"):
            raise PolicyDenied("no qualification packet for a product that is not qualifying (CP20-02): "
                               + "; ".join(str(x) for x in product.get("problems") or ["not qualifying"]))
        if product.get("candidate") != candidate or not product.get("digest"):
            raise ValidationError("the packet's candidate is not the product candidate (CP20-02)")
    if not callable(evidence_problems_of):
        raise PolicyDenied("no evidence check composed: the packet's evidence cannot be verified (fail closed)")
    # cold review CP21 P2-9: the product is checked against the suite BEFORE anything is written to D's store
    # (null-candidate runs, recorded qualification evidence): a refused packet leaves the store as it was
    _suite_problem(store, product)
    tests, unreviewable, unverified = [], [], []
    rows = list(store.inventory(controller, purpose=PURPOSE))
    for row in rows:
        if row["stale"] or (already_qualifying is None and row.get("semantic_review") == HUMAN):
            continue
        h = row["handle"]
        facts = store.review_facts(controller, h, purpose=PURPOSE)
        if not facts.get("critical"):
            unreviewable.append(h)          # FR-VR-06: TEST_REVIEW exists for tests of critical requirements only
            continue
        evidence = sorted({str(e) for e in evidence_ids_of(h) or ()})
        if already_qualifying is not None and evidence and already_qualifying(h, evidence):
            continue                        # CP20-01: a committed qualifying decision is preserved, not re-asked
        crit = criterion_of(row["criterion"])
        if crit is None:
            raise ValidationError(f"protected test {h}: criterion {row['criterion']} is not APPROVED now")
        if not evidence:
            raise ValidationError(f"protected test {h}: no candidate evidence named for it (condition 8)")
        ok, why = vacuity_verdict({"mode": row["mode"]}, facts.get("vacuity"), analysis=facts.get("analysis"))
        if not ok and vacuity_executor is not None:
            # cold review 4 N4-01: the plane's ONE vacuity helper (asmh.sched turns.vacuity_run, the composition's
            # too): D's access, then the null candidates in sandboxes with NO store call open and, in `unlocked()`
            # (the plane's PlaneLock.released), without the plane lock, then D's record. Before, the unsplit
            # vacuity_check held the protected store for the whole run, so a run's protected_test.submit waited on
            # it while holding the plane lock, and every other live run's heartbeat waited behind that
            vacuity_run(store, controller, h, vacuity_executor, port=vacuity_port, released=unlocked)
            facts = store.review_facts(controller, h, purpose=PURPOSE)
            ok, why = vacuity_verdict({"mode": row["mode"]}, facts.get("vacuity"), analysis=facts.get("analysis"))
        if not ok:
            unverified.append(f"{h}: {why}")
            continue
        tests.append({**packet_test(row, facts, crit, evidence),
                      **({} if hasattr(store, "review_packet") else {"body": body_text(store, h)})})
    if unverified:
        raise PolicyDenied("no qualification packet while a test's vacuity is not verified (CP19-02): "
                           + "; ".join(unverified))
    if not tests:
        raise NothingToReview("no current critical protected test lacks a qualifying HUMAN review: nothing to review")
    # condition 8: the store records the evidence each test is shown with, so the human TEST_REVIEW of the
    # ("protected_test_qualification", handle) subject binds exactly it (D's qualification_test_binds); a later packet
    # replaces it, so only the latest packet's decision can be current. D refuses evidence the check finds foreign,
    # stale or revoked (CP19-05). The suite is checked again first (a vacuity run above may not change it; P2-9).
    _suite_problem(store, product)
    for t in tests:
        # checkpoint 22 full review Fe2e-02 (N4-06 lock order: plane lock -> state store -> protected store): the
        # evidence check reads committed state (D's product qualification) and B's evidence store, so it is decided
        # BEFORE the protected store call; the store is handed a pure answer over that verdict, never a callback
        # that takes the state store's lock inside its own
        ids, cand = sorted({str(i) for i in t["evidence_ids"]}), str(candidate)
        check = evidence_problems_of(t["obligation_id"])
        verdict = list(check(list(ids), cand) or []) if callable(check) else None
        if record_evidence is not None:
            record_evidence(t["handle"], t["evidence_ids"], candidate=cand,
                            evidence_problems=_decided(ids, cand, verdict), purpose=PURPOSE)
        else:
            store.record_qualification_evidence(controller, t["handle"], t["evidence_ids"], candidate=cand,
                                                evidence_problems=_decided(ids, cand, verdict), purpose=PURPOSE)
    out = {"format": PACKET_FORMAT, "project_id": str(project_id), "candidate": str(candidate),
           "suite_digest": store.suite_digest(), "tests": tests,
           "checklist": [{"item": t["handle"], "critical": True} for t in tests],
           # non-critical tests have no TEST_REVIEW path (FR-VR-06); they stay listed as not human-reviewed
           "not_reviewable": sorted(unreviewable)}
    if product is not None:
        out["product_digest"] = str(product["digest"])
        out["product"] = _product_summary(product, rows)
    return out


def _decided(ids: list[str], candidate: str, verdict: list[str] | None) -> Callable[[list[str], str], list[str]] | None:
    """Fe2e-02: the evidence check's verdict, decided before the protected store call, as the pure ``evidence_problems``
    the store calls: the same answer for exactly the ids and candidate it was decided for, a problem otherwise (fail
    closed). None (no check composed) stays None, which the store refuses."""
    if verdict is None:
        return None

    def problems(asked: list[str], asked_candidate: str) -> list[str]:
        if sorted({str(i) for i in asked}) != ids or asked_candidate != candidate:
            return [f"the evidence check was decided for {ids} of candidate {candidate}, not for what the store asked "
                    f"(fail closed)"]
        return list(verdict)
    return problems


def _suite_problem(store: Any, product: Mapping[str, Any] | None) -> None:
    """CP20-02: a product packet is for the protected suite the product was qualified with (refused otherwise)."""
    if product is not None and product.get("protected_suite") != store.suite_digest():
        raise PolicyDenied("the protected suite changed since the product was qualified (CP20-02)")


def _product_summary(product: Mapping[str, Any], rows: Iterable[Mapping[str, Any]]) -> dict:
    """What the person is shown of the product (CP20-02): the exact candidate and tree, the system verification, the
    requirement versions, design, suite and policy in force, and the complete obligation inventory, each obligation with
    its current evidence and the current protected tests filed under it; the CLI-only criteria with theirs."""
    ev = dict(product.get("evidence") or {})
    tests: dict[str, list[str]] = {}
    for r in rows:
        if not r["stale"]:
            tests.setdefault(str(r["obligation_id"]), []).append(str(r["handle"]))
    return {"digest": product["digest"], "candidate": product["candidate"], "tree": product.get("tree"),
            "system_verification": product.get("system_verification"),
            "requirements": dict(product.get("requirements") or {}), "criteria": list(product.get("criteria") or ()),
            "design": product.get("design"), "protected_suite": product.get("protected_suite"),
            "policy_bundle_digest": product.get("policy_bundle_digest"),
            "obligations": [{**dict(o), "evidence_ids": list(ev.get(o["id"]) or ()),
                             "tests": sorted(tests.get(str(o["id"]), []))} for o in product.get("obligations") or ()],
            "cli_criteria": {str(c): list(ev.get(f"cli:{c}") or ()) for c in product.get("cli_criteria") or ()}}


def packet_digest(packet: Mapping[str, Any]) -> str:
    """The same with and without the bodies: each is covered by its ``body_digest``."""
    if "tests" not in packet:
        return record_digest(dict(packet))
    return record_digest({**packet, "tests": [{k: v for k, v in dict(t).items() if k != "body"} for t in packet["tests"]]})


def check_bodies(packet: Mapping[str, Any]) -> None:
    """The person reads, and signs, the very bodies the packet's digest covers; refused otherwise."""
    for t in packet.get("tests") or ():
        if not isinstance(t.get("body"), str):
            raise ValidationError(f"the packet has no body for test {t.get('handle')}: this is the control plane's copy. Fetch the one that "
                                  "the verification controller's service wrote (the runner's log names the file)")
        if bytes_digest(t["body"].encode()) != t.get("body_digest"):
            raise PolicyDenied(f"the body of test {t.get('handle')} is not the one its digest names: the packet was changed")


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
    check_bodies(packet)
    why = _items_problem(packet, items)
    if why:
        raise ValidationError(why)
    if role not in SIGNER_ROLES:
        raise PolicyDenied(f"a qualification test review is signed with an owner key in one of {list(SIGNER_ROLES)}, "
                           f"not {role}")
    return {"format": DECISION_FORMAT, "packet_digest": packet_digest(packet), "project_id": packet["project_id"],
            "candidate": packet["candidate"], "suite_digest": packet["suite_digest"],
            **({"product_digest": packet["product_digest"]} if packet.get("product_digest") else {}),
            # cold review 3 N3-02: the packet generation it answers (number, basis, nonce), shown when signing
            **({"generation": dict(packet["generation"] or {})} if "generation" in packet else {}),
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
    shown = screen.marked(body)                                              # what is signed stays as it is
    lines = [f"Qualification test review (project {shown['project_id']}, candidate {shown['candidate']})",
             f"Suite {shown['suite_digest']}"]
    lines += [f"Product {shown['product_digest']}"] if shown.get("product_digest") else []
    g = shown.get("generation") or {}
    lines += [f"Packet generation {g.get('number')} (basis {g.get('basis')}, nonce {g.get('nonce')}): this decision "
              "answers this generation only"] if g else []
    lines += ["Verdicts:"]
    lines += [f"  {v:8} {k}" for k, v in sorted(shown["items"].items())]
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
            body.get(k) != packet.get(k)
            for k in ("project_id", "candidate", "suite_digest", "product_digest", "generation")):
        raise PolicyDenied("the decision answers another packet, generation, candidate, product or suite")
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


QUALIFICATION_SUBJECT = "protected_test_qualification"      # B's TEST_REVIEW_QUALIFICATION_SUBJECT
REVIEW_EXPIRES_S = 30 * 86400                                # the person may answer days later (CP19-01 durable wait)
PACKET_FILE, DECISION_FILE, REFUSAL_FILE = "test-review-packet.json", "test-review-decision.json", "refused.txt"
GENERATION_RECORD = "qualification_review"     # record:qualification_review <project>: the generation in force (CP20-01)


def _held_name(digest: str) -> str:
    """The packet held under its digest until its generation is recorded (cold review CP21 P2-9)."""
    return f"packet-{digest.split(':', 1)[-1][:32]}.json"


# cold review CP21 P2-9: the durable writer and the moved-aside names are shared with the source review port
# (asmh.evals.review_files; the equivalent-defect search found the same defect there)
_write_text_atomic = write_text_atomic
_write_atomic = write_json_atomic


CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}


def product_evidence_check(evidence_store: Any, product_of: Callable[[], Mapping[str, Any] | None],
                           obligation_id: str) -> Callable[[list[str], str], list[str]]:
    """The ``evidence_problems`` check D's ``record_qualification_evidence`` requires (CP19-05), for the tests of one
    obligation of the PRODUCT (checkpoint 20 review CP20-02). ``product_of()`` re-reads D's product_qualification now.
    Every id must be, at the moment it is recorded: current authenticated PASS evidence of this obligation in D's
    qualifying product result for exactly this candidate (D re-reads it from B's store and keeps it only while it
    verifies, is CURRENT and PASSED), and, re-read here from B's signed store (verified on read), unrevoked, evidence
    of exactly this candidate (subject source commit) and of this obligation (a sibling criterion's record
    ``<obligation>#<criterion>`` counts as the obligation's) with a PASS outcome. No readable store, no product
    result, or a product that is not qualifying (or of another candidate): every id is a problem (fail closed)."""
    def problems(ids: list[str], candidate: str) -> list[str]:
        if evidence_store is None:
            return ["no evidence store composed for the project (fail closed)"]
        try:
            product = product_of()
        except Exception as e:                       # noqa: BLE001 - an unreadable product fails closed
            return [f"the product qualification is unreadable ({type(e).__name__}; fail closed)"]
        if not isinstance(product, Mapping) or not product.get("qualifying"):
            why = "; ".join(str(x) for x in (product or {}).get("problems") or ()) if isinstance(product, Mapping) \
                else "none composed"
            return [f"the product is not qualifying now ({why or 'not qualifying'})"]
        if product.get("candidate") != candidate:
            return [f"the product candidate is {product.get('candidate')}, not {candidate}"]
        current = set((product.get("evidence") or {}).get(obligation_id) or ())
        try:
            revoked = set(evidence_store.revoked_ids())
        except Exception as e:                       # noqa: BLE001 - any unreadable store fails closed
            return [f"the evidence store's revocations are unreadable ({type(e).__name__}; fail closed)"]
        out = []
        for i in ids:
            try:
                rec = evidence_store.get(i)
            except Exception as e:                   # noqa: BLE001 - unknown or unverifiable id
                out.append(f"{i}: not signed evidence in the store ({type(e).__name__})")
                continue
            if not isinstance(rec, Mapping):
                out.append(f"{i}: not signed evidence in the store")
            elif i in revoked:
                out.append(f"{i}: REVOKED")
            elif (rec.get("subject") or {}).get("source_commit") != candidate:
                out.append(f"{i}: evidence of another candidate")
            elif str(rec.get("obligation_id") or "").split("#", 1)[0] != obligation_id:
                out.append(f"{i}: evidence of another obligation ({rec.get('obligation_id')}, not {obligation_id})")
            elif (rec.get("result") or {}).get("outcome") != "PASS":
                out.append(f"{i}: {(rec.get('result') or {}).get('outcome')}")
            elif i not in current:
                out.append(f"{i}: not current evidence of obligation {obligation_id} of the product "
                           f"{product.get('digest')}")
        return out
    return problems


class QualificationTestReview:
    """CP19-05: the human TEST_REVIEW qualification path, composed on the runner (the source review's pattern).

    * ``step(project_id)`` (a conductor worker): once the PRODUCT qualifies (checkpoint 20 review CP20-02: D's
      ``product_qualification`` composed as ``product_qualification(view, project_id)``: the latest verified baseline,
      the complete obligation inventory of the current design, current authenticated PASS evidence for every obligation
      from the system verification of that baseline), the controller builds ONE packet for it (:func:`build_packet`:
      vacuity verified first, each test's obligation evidence checked against D's product result and B's store and
      recorded with the test), writes it to ``review_dir/<project>/gen-<n>/`` and requests one TEST_REVIEW per test on
      the subject
      ("protected_test_qualification", handle), bound to exactly what the packet shows. The open approvals keep the
      trial from DONE (no_open_approvals), so the conductor waits for the person (AWAITING_HUMAN), across processes.
    * Checkpoint 20 review CP20-01: the packet is a durable GENERATION (``record:qualification_review <project>``:
      packet digest, basis = D's product digest (candidate, tree, requirements, design, suite, policy, inventory and
      evidence; CP20-02), the complete approval inventory and, per test, the request that answers it in THIS
      generation). Every step reconciles the inventory (a process lost between requests leaves no gap; a test whose
      approval was revoked, went STALE or expired, or whose grant stopped qualifying, is asked again; a test denied
      in an earlier generation is asked again in a new one) under optimistic concurrency on the record, so concurrent
      processes leave one open request per test; a changed basis makes a new generation (tests whose committed review
      still qualifies are kept, superseded or duplicate REQUESTED approvals go STALE). Any process that finds an open
      generation logs QUALIFICATION TEST REVIEW NEEDED once. Cold review 2 N2-04: every step also checks every
      current critical test of the product OUTSIDE the generation's inventory (kept because its review qualified, or
      a generation with nothing to review): one whose review stopped qualifying (revoked, expired, stale) makes a new
      generation of the same product whose packet lists it, so the person is asked and can answer it.
    * Cold review 3 N3-02: every packet names its generation (number, basis and a random nonce recorded in the
      generation record as ``packet_binding``), so no two generations have the same packet digest and a decision
      signed for one never verifies against another's packet. The record also carries, from generation to generation,
      the project-wide ``spent_decisions`` (the digest of every signed decision body that answered a test, with its
      generation); a decision found there for another generation is refused, whatever packet it is placed beside.
    * ``decide(approval)`` (the conductor's human port; everything else goes to ``inner``): reads the person's signed
      decision from the generation's folder, verifies it against that generation's ORIGINAL packet (its file must
      have the recorded digest; never a rebuild) and the reviewer register, refuses it if the basis changed since,
      and applies it idempotently: every test is checked first; a contradiction refuses the whole decision with
      nothing decided; approvals already decided the same way are kept, the rest are decided as that person. Each
      applied answer is bound per test in the generation record (cold review 2 N2-03: decision digest, test, request)
      before it is committed, and a decision never answers a second request of a test it answered (a partly applied
      decision whose answered request was revoked, expired or went stale is refused and moved aside). A
      missing file leaves the review open; a refused one (also a file that stays malformed) is moved aside under a
      durable unique name with the reason (the review stays open); one applied in full is recorded and moved aside.
    * ``problems(project_id)`` (the qualification gate): D's problems while the product is not qualifying; the
      generation in force must be for the CURRENT product digest; then per current critical test, B's
      ``qualifying_test_review`` with the CURRENT product evidence of its obligation; anything but a current HUMAN
      review of exactly that evidence is a problem (missing, stale, revoked, AUTOMATED_RULE, other evidence), so a
      review granted for an earlier product stops qualifying as soon as the evidence changes."""

    reask_open = True       # the conductor asks again every round: a decision signed mid-run is taken

    def __init__(self, cp: Any, review_dir: Any, trust: ReviewerTrust, *,
                 criterion_of: Callable[[str, str], Mapping | None],
                 product_qualification: Callable[[Any, str], Mapping[str, Any]] | None = None, inner: Any = None,
                 log: Callable[[str], None] = print):
        """``cp``: the control plane (its protected stores, B's evidence stores, approvals and approval guards are the
        ones every other reader uses); ``review_dir``: where packets are written and the person's signed decisions are
        read; ``trust``: the owner's reviewer register; ``criterion_of(project, id)``: the APPROVED criterion;
        ``product_qualification``: D's ``asmh.verify.api.product_qualification(...)`` composed with the ports of the
        project's verification plane (``VerificationPlane.product_qualification``) for a review of one project; the
        production runner instead binds each trial project's own plane reader with :meth:`bind_product_qualification`
        when it composes that plane (cold review P2-10). Not composed: no packet and the gate refuses (fail closed).

        Cold review 3 N3-05: there is no executor or port of the review's own. A packet's null-candidate runs use the
        project's OWN vacuity executor and test port, read from the control plane when the packet is built
        (``cp.vacuity_of(project_id)``, registered by that project's verification plane); None (no plane registered
        the project) runs nothing, so a test whose vacuity is not verified refuses the packet (fail closed)."""
        from pathlib import Path
        from asmh.evals.source_review import reviewer_principals
        self.cp, self.dir, self.trust = cp, Path(review_dir), trust
        # what the deployment's identity directory must hold for B's approver checks (the same as the source review's)
        self.principals = reviewer_principals(trust)
        self.store_of = cp.protected_store_of
        self.criterion_of, self.product_qualification = criterion_of, product_qualification
        # cold review P2-10: one review serves every trial project of a runner, each on its OWN plane's reader
        self._product_of: dict[str, Callable[[Any, str], Mapping[str, Any]]] = {}
        self.inner, self.log = inner, log
        self.decided: list[dict] = []
        self.refused: list[dict] = []
        self.packet_refusals: dict[str, str] = {}
        self._announced: set[tuple] = set()

    def roles(self, identity: str) -> tuple[str, ...]:
        return ("reviewer",) if any(self.trust.active(identity, r) for r in SIGNER_ROLES) else ()

    # ---------------------------------------------------------------------------------------- CP20-01 generations
    def _approvals(self, project_id: str,
                   states: Iterable[str] = ("REQUESTED", "GRANTED", "DENIED", "STALE", "EXPIRED", "REVOKED")) -> list:
        """The project's qualification approvals in ``states`` (default: every K2 approval state)."""
        with self.cp.store.read() as u:
            return [a for a in u.projections.list("approval")
                    if a.data.get("project_id") == project_id and a.state in set(states)
                    and (a.data.get("subject") or {}).get("type") == QUALIFICATION_SUBJECT]

    def generation(self, project_id: str) -> dict | None:
        """The project's packet generation in force: the durable ``record:qualification_review`` (its latest
        version), or None before the first packet."""
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{GENERATION_RECORD}", project_id)
        return None if p is None else {**thaw(p.data), "version": p.version}

    def _gen_dir(self, project_id: str, gen: Mapping[str, Any]):
        return self.dir / project_id / f"gen-{int(gen['generation'])}"

    def bind_product_qualification(self, project_id: str, product_qualification: Callable[[Any, str], Any]) -> None:
        """Bind D's product reader of ``project_id``'s own verification plane (cold review P2-10: the production runner
        composes one plane per trial project and one review for all of them; each project is read on its own plane,
        never on the plane composed last). A resumed trial's newly composed plane of the same project replaces it."""
        if not callable(product_qualification):
            raise PolicyDenied(f"no product qualification to bind for {project_id} (CP20-02)")
        self._product_of[str(project_id)] = product_qualification

    def product_reader(self, project_id: str) -> Callable[[Any, str], Any] | None:
        """The product reader of ``project_id``: the one bound for it (its own plane's), else the one this review was
        composed with (a review composed for one project's plane, as the trial harness composes it), else None."""
        return self._product_of.get(project_id, self.product_qualification)

    def product(self, project_id: str) -> dict | None:
        """D's product qualification of the project now (CP20-02), or None when none is composed (fail closed)."""
        reader = self.product_reader(project_id)
        if not callable(reader):
            return None
        from asmh.core.api import ReadView
        with self.cp.store.read() as u:
            return thaw(reader(ReadView(u), project_id))

    def _basis(self, project_id: str) -> tuple[dict | None, str | None]:
        """What a packet generation is for, from committed state and the stores, without side effects (CP20-02):
        (D's product result, basis) where the basis is the product digest while the product is qualifying and None
        otherwise (no packet for a product that does not qualify)."""
        scope = self.product(project_id)
        if scope is None or not scope.get("qualifying") or not scope.get("digest") or not scope.get("candidate"):
            return scope, None
        return scope, str(scope["digest"])

    def _expired(self, a: Any) -> bool:
        exp = str(a.data.get("expires_at") or "")
        try:
            at = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
        except ValueError:
            return True                                     # unreadable expiry: never treated as open (fail closed)
        return at <= self.cp.approvals.clock()

    @staticmethod
    def _answers(a: Any, handle: str, t: Mapping[str, Any]) -> bool:
        return a is not None and (a.data.get("subject") or {}).get("id") == handle \
            and a.data.get("binds_digest") == t["binds_digest"]

    @staticmethod
    def _unattributed(a: Any) -> bool:
        """CP21-01: a decided qualification approval without its reviewer (only a store written before decisions and
        their attribution were one write can hold one)."""
        return a is not None and a.state in ("GRANTED", "DENIED") and not (a.data.get("approver") or {}).get("id")

    def _awaiting_recovery(self, project_id: str, gen: Mapping[str, Any] | None, handle: str, a: Any) -> bool:
        """An unattributed decision the generation bound to a signed decision BEFORE it was committed (``answered``:
        decision, test, this approval, this verdict) while that signed decision can still recover it: the person's
        answer, whose attribution is recovered from that signed decision (:meth:`_apply`), never replaced by a new
        request. Checkpoint 22 cold review C1-11: only while the generation's decision file still holds that signed
        decision (the digest of its signed body). Once it is gone (refused, moved aside or replaced by a fresh
        decision) nothing can recover it: the decision stays unattributed (no reviewer is ever inferred) and the test
        is asked again through the normal reconciliation (:meth:`_reconcile`, reason recorded)."""
        if not self._unattributed(a):
            return False
        bound = {str(e.get("decision")) for e in (gen or {}).get("answered") or ()
                 if str(e.get("approval")) == a.entity_id and str(e.get("handle")) == handle
                 and e.get("verdict") == a.state}
        return bool(bound) and self._decision_held(project_id, gen) in bound

    def _decision_held(self, project_id: str, gen: Mapping[str, Any] | None) -> str | None:
        """C1-11: the digest of the signed body the generation's decision file holds now (None: no readable file)."""
        import json
        if not gen:
            return None
        try:
            signed = json.loads((self._gen_dir(project_id, gen) / DECISION_FILE).read_bytes().decode("utf-8"))
            return record_digest(dict(signed["body"]))
        except (OSError, ValueError, UnicodeDecodeError, KeyError, TypeError, AttributeError):
            return None

    def _still_answers(self, view: Any, project_id: str, handle: str, t: Mapping[str, Any], a: Any,
                       gen: Mapping[str, Any] | None = None) -> bool:
        """Cold review CP21 P1-4/P2-9: whether the approval the generation records for one of its tests still answers
        it, so nothing is requested: REQUESTED and unexpired (the person may answer it), DENIED (the person's answer
        in THIS generation; a denial of an earlier generation is never recorded here, so a new generation asks again),
        or GRANTED while B's qualifying reader still accepts a review of the test for the evidence the generation
        bound. STALE, EXPIRED or REVOKED, a grant that stopped qualifying (e.g. expired) or none: asked again."""
        if not self._answers(a, handle, t):
            return False
        if self._unattributed(a):
            # CP21-01: recovered from its bound signed decision, never asked again; C1-11: while that decision can
            # still recover it (otherwise asked again: an unattributed decision never answers the test by itself)
            return self._awaiting_recovery(project_id, gen, handle, a)
        if a.state == "REQUESTED":
            return not self._expired(a)
        if a.state == "DENIED":
            return True
        if a.state != "GRANTED":
            return False
        return bool(self.cp.approval_guards.qualifying_test_review(
            view, project_id, handle, evidence_ids=list(t["binds"].get("evidence_ids") or ()))[0])

    def _spares(self, approvals: Iterable[Any], handle: str, t: Mapping[str, Any], taken: set) -> list:
        """Open requests for exactly this test and binds that no test of the generation records: an earlier
        generation's question with the same binds, or one requested by a process lost before it recorded it."""
        return sorted((a for a in approvals if a.state == "REQUESTED" and a.entity_id not in taken
                       and self._answers(a, handle, t) and not self._expired(a)),
                      key=lambda a: (str(a.data.get("created_at")), a.entity_id))

    def vacuity_of(self, project_id: str) -> tuple[Any, int] | None:
        """Cold review 3 N3-05: (executor, port) of ``project_id``'s own null-candidate runs, from the control plane
        (its verification plane registered them); None when the control plane has none for it (nothing is run: fail
        closed). Never another project's, never a default port."""
        reader = getattr(self.cp, "vacuity_of", None)
        if not callable(reader):
            return None
        vac = reader(project_id)
        if vac is None:
            return None
        executor, port = vac
        if executor is None or port is None:
            return None
        return executor, int(port)

    def _build(self, project_id: str, scope: Mapping[str, Any]) -> dict:
        from asmh.core.api import ReadView
        store = self.store_of(project_id)
        vac = self.vacuity_of(project_id)                   # N3-05: this project's own executor and port
        ev_store = self.cp.evidence_store_of(project_id) if self.cp.evidence_store_of else None
        ev = dict(scope.get("evidence") or {})
        obligation = {r["handle"]: r["obligation_id"] for r in store.inventory(CONTROLLER, purpose=PURPOSE)}
        # FR-GT-05: the plane's own store is written only through the plane's route (its transaction marks the
        # approvals bound to the earlier evidence STALE); a store the plane does not hold is written directly
        route = getattr(self.cp, "record_qualification_evidence", None)
        plane_store_of = getattr(self.cp, "protected_store_of", None)
        if route is not None and (not callable(plane_store_of) or plane_store_of(project_id) is not store):
            route = None

        def qualifying(h: str, ids: list[str]) -> bool:
            with self.cp.store.read() as u:
                return bool(self.cp.approval_guards.qualifying_test_review(ReadView(u), project_id, h,
                                                                           evidence_ids=ids)[0])
        return build_packet(store, CONTROLLER, project_id=project_id, candidate=str(scope["candidate"]),
                            criterion_of=lambda c: self.criterion_of(project_id, c),
                            evidence_ids_of=lambda h: ev.get(obligation.get(h, ""), []),
                            evidence_problems_of=lambda ob: product_evidence_check(
                                ev_store, lambda: self.product(project_id), ob),
                            **({"vacuity_executor": vac[0], "vacuity_port": vac[1]} if vac is not None else {}),
                            already_qualifying=qualifying, product=scope,
                            unlocked=getattr(getattr(self.cp, "mutations", None), "released", None),
                            # FR-GT-05: the plane's route, so a new packet's evidence and the STALE of the approvals
                            # bound to the earlier evidence commit together
                            record_evidence=(None if route is None else
                                             lambda h, ids, **kw: route(project_id, h, ids, **kw)))

    def _critical(self, project_id: str) -> dict[str, str]:
        """Every current (not stale) critical protected test of the project: handle -> obligation id."""
        store = self.store_of(project_id)
        out: dict[str, str] = {}
        for r in store.inventory(CONTROLLER, purpose=PURPOSE):
            if not r["stale"] and store.review_facts(CONTROLLER, r["handle"], purpose=PURPOSE).get("critical"):
                out[str(r["handle"])] = str(r["obligation_id"])
        return out

    def _lapsed(self, project_id: str, gen: Mapping[str, Any], scope: Mapping[str, Any]) -> list[str]:
        """Cold review 2 N2-04: the current critical tests of the product OUTSIDE the generation's inventory (kept
        because their review qualified when its packet was built, or a generation with nothing to review) whose review
        no longer qualifies now (B's qualifying_test_review with the product's current evidence of the obligation:
        revoked, expired, stale, ...). No step of this generation can ask them (its packet does not list them), so a
        non-empty answer makes :meth:`step` build a new generation whose packet does."""
        from asmh.core.api import ReadView
        ev = dict(scope.get("evidence") or {})
        inside = set(gen.get("tests") or {})
        outside = {h: ob for h, ob in self._critical(project_id).items() if h not in inside}
        out = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            for h, ob in sorted(outside.items()):
                if not self.cp.approval_guards.qualifying_test_review(view, project_id, h,
                                                                      evidence_ids=sorted(ev.get(ob) or ()))[0]:
                    out.append(h)
        return out

    def _new_generation(self, project_id: str, prior: Mapping[str, Any] | None, scope: Mapping[str, Any],
                        basis: str, lapsed: Iterable[str] = ()) -> dict | None:
        """Build the packet for a new basis, write it (atomically, fsynced) under its digest in the generation folder,
        commit the generation record (packet digest, basis, the complete approval inventory: per test the canonical
        binds and their digest, and the request that answers it where an open one with exactly those binds exists),
        then give the person the packet (``test-review-packet.json``). A crash before the record leaves no generation
        and no packet the person is given (the next step builds it again); after it, :meth:`step` gives the packet
        and :meth:`_reconcile` requests whatever is missing. The record also names the current critical tests kept
        outside the packet (``kept``: their review qualified now) and the tests whose kept review stopped qualifying
        and made this generation (``reasked``, cold review 2 N2-04)."""
        n = int(prior["generation"]) + 1 if prior else 1
        binding = self._generation_binding(n, basis)
        try:
            # cold review 3 N3-02: the packet names its generation (number, basis and a random nonce recorded with the
            # generation), so every generation's packet digest is its own, even for byte-identical tests and product:
            # a decision signed for one generation never verifies against another's packet
            packet = {**self._build(project_id, scope), "generation": binding}
            tests = {t["handle"]: approval_binds(packet, t["handle"]) for t in packet["tests"]}
        except NothingToReview:
            packet, tests = None, {}
        from asmh.policy.api import binds_digest as _bd, canonical_binds
        inventory = {h: {"binds": canonical_binds(b), "binds_digest": _bd(b)} for h, b in sorted(tests.items())}
        approvals, requests = self._approvals(project_id, ("REQUESTED",)), {}
        for h, t in inventory.items():
            spare = self._spares(approvals, h, t, set(requests.values()))
            if spare:
                requests[h] = spare[0].entity_id
        gen = {"generation": n, "basis": basis, "product_digest": str(scope["digest"]),
               "candidate": str(scope["candidate"]), "tree": scope.get("tree"),
               "system_verification": scope.get("system_verification"),
               "evidence": {k: list(v) for k, v in (scope.get("evidence") or {}).items()},
               "packet_digest": packet_digest(packet) if packet else None,
               "suite_digest": packet["suite_digest"] if packet else self.store_of(project_id).suite_digest(),
               "packet_binding": binding, "spent_decisions": self._spent(prior),
               "tests": inventory, "requests": requests, "applied": [], "answered": [],
               "kept": sorted(set(self._critical(project_id)) - set(inventory)), "reasked": sorted(set(lapsed)),
               "created_at": _now()}
        if packet is not None:
            _write_atomic(self._gen_dir(project_id, gen) / _held_name(gen["packet_digest"]), packet)
        self.cp.engine.put_record(GENERATION_RECORD, project_id, gen, project_id=project_id, actor=dict(CONTROLLER),
                                  idempotency_key=f"qualification-review:{n}:{basis}",
                                  expected_version=int(prior["version"]) if prior else 0)
        return self.generation(project_id)

    @staticmethod
    def _generation_binding(n: int, basis: str) -> dict:
        """Cold review 3 N3-02: what makes a generation's packet its own: its number, its basis and a random nonce
        (recorded in the generation record as ``packet_binding``)."""
        import secrets
        return {"number": int(n), "basis": str(basis), "nonce": secrets.token_hex(16)}

    @staticmethod
    def _spent(gen: Mapping[str, Any] | None) -> dict:
        """Cold review 3 N3-02: the project-wide set of signed decisions (digest of the signed body) that answered any
        test in any generation so far, each with the generation it was applied in. Carried into every new generation
        of the project's ``record:qualification_review`` (written under optimistic concurrency), so a decision applied
        in one generation is refused in every other one."""
        if not gen:
            return {}
        out = {str(k): int(v) for k, v in dict(gen.get("spent_decisions") or {}).items()}
        n = int(gen["generation"])
        for d in [*(gen.get("applied") or ()), *(str(e.get("decision")) for e in gen.get("answered") or ())]:
            out.setdefault(str(d), n)
        return out

    def _give_packet(self, project_id: str, gen: Mapping[str, Any]) -> None:
        """The packet the person signs is given (``test-review-packet.json``) only once its generation is recorded,
        from the copy held under its digest; a whole one already there is left as it is (:meth:`packet` checks it against
        the record before any decision is read), one that was cut off is given again."""
        import json
        d = self._gen_dir(project_id, gen)
        try:
            json.loads((d / PACKET_FILE).read_bytes().decode("utf-8"))
            return
        except (OSError, ValueError):
            pass
        held = d / _held_name(str(gen["packet_digest"]))
        try:
            packet = json.loads(held.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise PolicyDenied(f"the packet of generation {gen['generation']} is not held ({type(e).__name__})")
        if packet_digest(packet) != gen["packet_digest"]:
            raise PolicyDenied(f"the held packet of generation {gen['generation']} is not the recorded packet")
        _write_atomic(d / PACKET_FILE, packet)

    def _put_generation(self, project_id: str, gen: Mapping[str, Any], what: str, **changes: Any) -> bool:
        """A new version of the generation record with ``changes``; False when another process wrote it first
        (optimistic concurrency on the version read: the caller reads it again)."""
        from asmh.core.api import Conflict
        body = {k: v for k, v in dict(gen).items() if k != "version"}
        body.update(changes)
        try:
            self.cp.engine.put_record(GENERATION_RECORD, project_id, body, project_id=project_id,
                                      actor=dict(CONTROLLER), expected_version=int(gen["version"]),
                                      idempotency_key=f"qualification-review:{gen['generation']}:{what}:"
                                                      f"{gen['version']}")
        except Conflict:
            return False
        return True

    def _request(self, project_id: str, gen: Mapping[str, Any], h: str, t: Mapping[str, Any]) -> str:
        return self.cp.approvals.request(
            project_id=project_id, kind="TEST_REVIEW",
            scope={"action": "approve.TEST_REVIEW", "target": f"{QUALIFICATION_SUBJECT}/{h}"},
            binds=t["binds"], subject=(QUALIFICATION_SUBJECT, h), requested_by=dict(CONTROLLER),
            required_role="reviewer", expires_in_s=REVIEW_EXPIRES_S,
            idempotency_key=f"qualification-test-review:{h}:{gen['generation']}:{gen['packet_digest']}")

    def _reconcile(self, project_id: str, gen: Mapping[str, Any]) -> list[str]:
        """Every test of the generation has a request that answers it (:meth:`_still_answers`): an open one with
        exactly its binds that nobody records is taken (a process lost between request and record leaves no gap),
        otherwise one is requested now (also for a test whose approval was revoked, went STALE or expired, or whose
        grant stopped qualifying while the basis stayed the same). The requests are recorded in the generation record
        at the version read (cold review CP21 P2-9: ApprovalService.request makes a new approval each call, so its
        idempotency key cannot make one request per test: :meth:`step` holds the project's lock, and where a
        concurrent reconciler is not excluded by it the one that recorded first wins; the other's extra request is
        the same question and is answered with the recorded one). Then superseded requests go STALE (:meth:`_sweep`)."""
        from asmh.core.api import ReadView
        n, made = gen["generation"], []
        tests = dict(gen.get("tests") or {})
        for _ in range(8):
            reqs = dict(gen.get("requests") or {})
            approvals = self._approvals(project_id)
            by_id = {a.entity_id: a for a in approvals}
            with self.cp.store.read() as u:
                view = ReadView(u)
                need = [h for h, t in sorted(tests.items())
                        if not self._still_answers(view, project_id, h, t, by_id.get(reqs.get(h)), gen)]
            if not need:
                break
            # C1-11: a test whose recorded decision is unattributed and unrecoverable is asked again; why is recorded
            gone = [self._unrecoverable(h, by_id[reqs[h]], gen) for h in need
                    if reqs.get(h) in by_id and self._unattributed(by_id[reqs[h]])]
            taken = set(reqs.values())
            for h in need:
                spare = self._spares(approvals, h, tests[h], taken)
                if spare:
                    rid = spare[0].entity_id
                else:
                    rid = self._request(project_id, gen, h, tests[h])
                    made.append(rid)
                reqs[h] = rid
                taken.add(rid)
            extra = {"unattributed": [*(gen.get("unattributed") or ()),
                                      *(g for g in gone if g not in (gen.get("unattributed") or ()))]} if gone else {}
            if self._put_generation(project_id, gen, "requests", requests=reqs, **extra):
                for g in gone:
                    self.log(f"qualification test review of {project_id}: {g['handle']} asked again: {g['reason']}")
            gen = self.generation(project_id)
            if gen is None or gen["generation"] != n:
                return made                                 # a newer generation reconciles itself
        self._sweep(project_id, gen)
        return made

    def _unrecoverable(self, handle: str, a: Any, gen: Mapping[str, Any]) -> dict:
        """C1-11: the record of an unattributed decision that is asked again (it stays as it is: never attributed)."""
        bound = sorted({str(e.get("decision")) for e in gen.get("answered") or ()
                        if str(e.get("approval")) == a.entity_id and str(e.get("handle")) == handle})
        return {"handle": handle, "approval": a.entity_id, "state": a.state,
                "decision": bound[0] if len(bound) == 1 else (bound or None),
                "reason": f"{a.entity_id} was decided {a.state} with no reviewer (a pre-correction store) and "
                          + ("the signed decision bound to it is no longer in the decision file" if bound
                             else "no signed decision is bound to it")
                          + ": nothing can attribute it, so the test is asked again (no reviewer is inferred; C1-11)"}

    def _sweep(self, project_id: str, gen: Mapping[str, Any]) -> None:
        """A REQUESTED qualification approval with binds no test of the generation holds is superseded: STALE (B's
        A04 guard: only while its binds are no longer the test's current binds). One with exactly a test's binds that
        the generation does not record (a duplicate made by a concurrent process the lock did not exclude) is the
        same question: it is answered with the recorded one (:meth:`_apply`)."""
        from asmh.core.api import Conflict, NotFound, PreconditionFailed
        tests, recorded = dict(gen.get("tests") or {}), set((gen.get("requests") or {}).values())
        for a in self._approvals(project_id, ("REQUESTED",)):
            h = str((a.data.get("subject") or {}).get("id"))
            if a.entity_id in recorded or (h in tests and a.data.get("binds_digest") == tests[h]["binds_digest"]):
                continue
            try:
                self.cp.approvals.mark_stale(a.entity_id)
            except (Conflict, NotFound, PreconditionFailed, PolicyDenied):
                continue                                    # decided, marked by another process, or still current
            self.log(f"qualification test review of {project_id}: {a.entity_id} superseded by generation "
                     f"{gen['generation']} (STALE)")

    @contextmanager
    def _exclusive(self, project_id: str):
        """Cold review CP21 P2-9: one process at a time builds or reconciles a project's generation (an advisory lock
        on ``review_dir/<project>/.reconcile.lock``; the review folder is shared by every process serving the
        project's review, as the person's decisions are read from it). A process that finds it held does nothing this
        round (the holder is doing it). The generation record's optimistic concurrency still keeps one recorded
        request per test where the lock cannot reach (another host)."""
        import fcntl
        import os
        path = self.dir / project_id / ".reconcile.lock"
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
                return
            try:
                yield True
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _refuse_packet(self, project_id: str, msg: str) -> list[str]:
        if self.packet_refusals.get(project_id) != msg:
            self.packet_refusals[project_id] = msg
            self.log(f"qualification test review of {project_id}: no packet ({msg[:300]})")
        return []

    def step(self, project_id: str) -> list[str]:
        from asmh.core.api import Conflict
        scope, basis = self._basis(project_id)
        if scope is None:
            return self._refuse_packet(project_id, "no product qualification composed (fail closed)")
        if basis is None:          # CP20-02: no packet while the product does not qualify (D's problems named)
            return self._refuse_packet(project_id, "the product is not qualifying: "
                                       + "; ".join(str(x) for x in scope.get("problems") or ["not qualifying"]))
        with self._exclusive(project_id) as mine:
            if not mine:                                    # another process is building or reconciling it now
                held = self.generation(project_id)
                if held is not None and held.get("basis") == basis:
                    self._announce(project_id, held)
                return []
            gen = self.generation(project_id)
            # cold review 2 N2-04: reconciled against EVERY current critical test of the product, not only the
            # generation's inventory: a kept test whose review stopped qualifying (revoked, expired, stale) is asked
            # in a new generation of the same product, whose packet lists it so the person can answer it
            lapsed = self._lapsed(project_id, gen, scope) if gen is not None and gen.get("basis") == basis else []
            # cold review 3 N3-02: a generation recorded before packets named their generation is replaced (its packet
            # could be answered by a decision signed for another generation)
            unbound = gen is not None and bool(gen.get("packet_digest")) and "packet_binding" not in gen
            if gen is None or gen.get("basis") != basis or lapsed or unbound:
                if lapsed and (key := ("lapsed", project_id, int(gen["generation"]), tuple(lapsed))) \
                        not in self._announced:
                    self._announced.add(key)
                    self.log(f"qualification test review of {project_id}: the review of {lapsed} (kept outside "
                             f"generation {gen['generation']}) no longer qualifies; a new generation asks it")
                try:
                    gen = self._new_generation(project_id, gen, scope, basis, lapsed)
                except Conflict:                            # another process committed this generation first
                    gen = self.generation(project_id)
                    if gen is None or gen.get("basis") != basis:
                        return []
                except (PolicyDenied, ValidationError) as e:
                    return self._refuse_packet(project_id, f"{type(e).__name__}: {e}")
            if gen.get("packet_digest"):
                self._give_packet(project_id, gen)
            made = self._reconcile(project_id, gen)
        gen = self.generation(project_id) or gen
        if any(self._awaiting_recovery(project_id, gen, h, a) for h, a in self._recorded(project_id, gen).items()):
            # CP21-01: a decision committed without its reviewer (pre-correction store) is recovered from the person's
            # signed decision, read and verified as any decision is, even when no request of the project is open
            self.decide({"kind": "TEST_REVIEW", "subject": {"type": QUALIFICATION_SUBJECT}, "project_id": project_id})
        self._announce(project_id, gen)
        return [f"requested {a}" for a in made]

    def _announce(self, project_id: str, gen: Mapping[str, Any]) -> None:
        """Cold review CP21 P2-9: every process that finds a generation with an open request says so, once per
        process and generation (the process that made it may be gone)."""
        key = (project_id, int(gen["generation"]), gen.get("packet_digest"))
        if not gen.get("packet_digest"):
            return
        open_ = {a.entity_id for a in self._approvals(project_id, ("REQUESTED",))}
        if not open_ & set((gen.get("requests") or {}).values()):
            self._answered(project_id, key)
            return
        d = self._gen_dir(project_id, gen)
        write, packet_at = getattr(self.store_of(project_id), "review_packet", None), PACKET_FILE
        if write is not None:                               # owner decision I: the bodies are the service's to write
            try:
                packet_at = f"{write(packet=self.packet(project_id, gen))} (the verification controller's; tools/setup_zones.md says how to read it)"
            except (PolicyDenied, ValidationError) as e:
                self._refuse_packet(project_id, f"{type(e).__name__}: {e}")
                return
        self._announced.discard(("answered", *key))
        if key in self._announced:                          # written again only where it is gone
            return
        self._announced.add(key)
        self.log(f"QUALIFICATION TEST REVIEW NEEDED: {d} (generation {gen['generation']}, packet "
                 f"{gen['packet_digest']}, {len(gen['tests'])} tests); copy {packet_at} to your own signing "
                 f"machine (never put your key on this runner; checkpoint 24 CP23-05), sign there with "
                 f"tools/reviewer_cli.py test-review --packet {PACKET_FILE} --credential-file <your key> --out "
                 f"{DECISION_FILE}, then copy only {DECISION_FILE} back to {d}")

    def _answered(self, project_id: str, key: tuple) -> None:
        """V-P1A-01: nothing of the packet is asked any more, so the service's file with the tests in plain text goes."""
        write = getattr(self.store_of(project_id), "review_packet", None)
        if write is not None and ("answered", *key) not in self._announced:
            write(packet=None)
            self._announced.add(("answered", *key))

    def _recorded(self, project_id: str, gen: Mapping[str, Any]) -> dict:
        """test -> the approval the generation records as its request (when it exists)."""
        by_id = {a.entity_id: a for a in self._approvals(project_id)}
        return {h: by_id[r] for h, r in dict(gen.get("requests") or {}).items() if r in by_id}

    def waiting(self, project_id: str) -> list[str]:
        return sorted(a.entity_id for a in self._approvals(project_id, ("REQUESTED",)))

    def packet(self, project_id: str, gen: Mapping[str, Any]) -> dict:
        """The generation's packet as the person was given it: read from its folder and refused unless its digest is
        the one the generation record committed (never rebuilt from the store's state now)."""
        import json
        pf = self._gen_dir(project_id, gen) / PACKET_FILE
        try:
            packet = json.loads(pf.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise PolicyDenied(f"the packet of generation {gen['generation']} is unreadable ({type(e).__name__})")
        if packet_digest(packet) != gen.get("packet_digest") or packet.get("project_id") != project_id:
            raise PolicyDenied(f"the packet file of generation {gen['generation']} is not the recorded packet")
        # cold review 3 N3-02: the packet names exactly this generation (number, basis, the recorded nonce)
        if "packet_binding" not in gen or packet.get("generation") != gen.get("packet_binding") or (
                gen["packet_binding"] and (gen["packet_binding"].get("number") != gen["generation"]
                                           or gen["packet_binding"].get("basis") != gen.get("basis"))):
            raise PolicyDenied(f"the packet of generation {gen['generation']} does not name that generation (N3-02)")
        return packet

    def decide(self, a: Mapping[str, Any]):
        subj = a.get("subject") or {}
        if a.get("kind") != "TEST_REVIEW" or subj.get("type") != QUALIFICATION_SUBJECT:
            return self.inner.decide(a) if self.inner is not None else None
        pid = str(a.get("project_id"))
        gen = self.generation(pid)
        if gen is None or not gen.get("packet_digest"):
            return None
        f = self._gen_dir(pid, gen) / DECISION_FILE
        import json
        import time
        got = placed(f, self.log)
        if got is None:
            return None                                     # open: the conductor waits for the person
        raw, mtime = got
        try:
            signed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            # tools/reviewer_cli.py renames a complete file into place; a file written in place by another tool may
            # be read half-written, so it is refused as malformed only once it has stayed unchanged for a while
            if settling(f, raw, mtime):
                return None
            self._refuse(pid, gen, f, raw, "ValidationError: the decision file is not a complete JSON decision "
                                           f"(malformed, unchanged for {DECISION_SETTLE_S:g}s)")
            return None
        try:
            if self._basis(pid)[1] != gen.get("basis"):
                raise PolicyDenied(f"generation {gen['generation']} is stale: the product (candidate, requirements, "
                                   "design, suite, obligations or evidence) changed since its packet or no longer "
                                   "qualifies (a new generation is requested)")
            packet = self.packet(pid, gen)                  # the ORIGINAL authenticated packet, never a rebuild
            body = verify_decision(signed, packet, self.trust)
            who = {"kind": "human", "id": str(body["reviewer"]["identity"])}
            if not self.roles(who["id"]):
                raise PolicyDenied(f"{who['id']} holds no ACTIVE reviewer key")
            # cold review 3 N3-02: a decision is identified by the digest of its SIGNED body (never of the file, which
            # can carry unsigned extra keys), so a copy wrapped differently is the same decision
            mine = record_digest(dict(body))
            applied, complete = self._apply(pid, gen, body, who, mine)
        except PartialBatch as part:
            # CP21-01: some tests of the batch were committed, the rest could not be decided now. Never reported as
            # accepted: the file stays, the decision is not recorded as applied, the next ask finishes it exactly once
            # (or refuses it, when the rest can no longer be decided with it)
            if part.done:
                self.decided.append({"project": pid, "generation": gen["generation"], "reviewer": who["id"],
                                     "items": dict(body["items"]), "applied": part.done, "complete": False,
                                     "pending": part.reason})
            key = ("partial", pid, int(gen["generation"]), mine, part.reason)
            if key not in self._announced:
                self._announced.add(key)
                self.log(f"qualification test review of {pid}: generation {gen['generation']} decision by {who['id']} "
                         f"PARTLY applied {part.done}; not accepted yet: {part.reason}")
            return None
        except (PolicyDenied, ValidationError, KeyError, TypeError) as exc:
            self._refuse(pid, gen, f, raw, f"{type(exc).__name__}: {exc}")
            return None
        if applied:
            self.decided.append({"project": pid, "generation": gen["generation"], "reviewer": who["id"],
                                 "items": dict(body["items"]), "applied": applied, "complete": bool(complete)})
            self.log(f"qualification test review of {pid}: generation {gen['generation']} decided by {who['id']} "
                     f"{applied}" + ("" if complete else " (the rest stays open)"))
            self._announce(pid, self.generation(pid) or gen)        # the trial may end before the next step
        if complete:
            self._settle(pid, gen, f, raw, mine)
        return None

    def _aside(self, f: Any, raw: bytes, kind: str) -> Any:
        """Move the decision file aside under a durable unique name (UTC time and the digest of its bytes, never a
        per-process counter: a restarted process never overwrites an earlier one). Returns the new path, or None when
        the file was replaced or removed meanwhile (the new one is read at the next ask). :func:`review_files.move_aside`."""
        return move_aside(f, raw, kind)

    def _refuse(self, pid: str, gen: Mapping[str, Any], f: Any, raw: bytes, msg: str) -> None:
        self.refused.append({"project": pid, "generation": gen["generation"], "reason": msg})
        # cold review 2 P2-9 residual: the refusal the person reads is written atomically and durably, like every
        # other file of the review (a crash never leaves a half-written or empty refusal in place of the last one)
        dest = refuse_aside(f, raw, msg, f.parent / REFUSAL_FILE)
        self.log(f"qualification test review of {pid}: decision REFUSED ({msg}); the review stays open"
                 + (f" (moved to {dest.name})" if dest is not None else ""))

    def _settle(self, pid: str, gen: Mapping[str, Any], f: Any, raw: bytes, mine: str) -> None:
        """A decision applied to every test of its generation is recorded in the generation record (so the same
        signed decision is never applied again to a test requested anew later) and moved aside as applied."""
        n = gen["generation"]
        for _ in range(8):
            if mine in (gen.get("applied") or ()) or self._put_generation(
                    pid, gen, "applied", applied=sorted({*(gen.get("applied") or ()), mine}),
                    spent_decisions={**self._spent(gen), mine: int(n)}):
                break
            gen = self.generation(pid)
            if gen is None or gen["generation"] != n:
                break                                       # a newer generation: this one's decisions are over
        self._aside(f, raw, "applied")

    def _apply(self, pid: str, gen: Mapping[str, Any], body: Mapping[str, Any], who: Mapping[str, str],
               mine: str) -> tuple[dict, bool]:
        """Idempotent and all-or-nothing on refusal (cold review CP21 P1-4): EVERY test is checked before anything is
        decided. Per test the request the generation records for it: decided the same way by this person earlier (a
        resumed batch) is kept; decided otherwise is a contradiction and refuses the whole decision with nothing
        decided; REQUESTED (unexpired) is decided as the verdict says. A test with no open request recorded (lost
        before it was requested) is left to the next step's reconciliation and the decision file stays, so the next ask
        decides it; a decision applied in full before is never applied to such a new request (the person decides it
        anew). An open duplicate of a test's request (same test and binds, made by a concurrent process) is decided
        with it.

        Cold review 2 N2-03: applied decisions are bound PER TEST. Before a grant or deny is committed (and for a
        request kept as already decided), (decision digest, test, approval id, verdict) is recorded in the generation
        record (``answered``; optimistic concurrency on the version read, retried on a concurrent write), so the
        binding exists whenever the decision does. A decision is applied to a test only through the request it is
        bound to there: once it answered a test's request, it never answers another request of that test (asked again
        after a revocation, expiry or STALE), even when the decision as a whole was only partly applied. Such a
        decision can no longer be completed: it is refused with nothing more decided and moved aside (durable unique
        name, :meth:`_refuse`), so the person signs a fresh decision. Returns (what this call did, whether every test
        is decided by it)."""
        from asmh.core.api import Conflict, NotFound, PreconditionFailed
        n = gen["generation"]
        tests = dict(gen.get("tests") or {})
        for _ in range(8):
            applied_in = self._spent(gen)                       # N3-02: project-wide, every generation so far
            if applied_in.get(mine, n) != n:
                raise PolicyDenied(f"this signed decision was applied in generation {applied_in[mine]}; a decision "
                                   "answers the generation it was signed for only and is never applied again in "
                                   f"another (generation {n} needs the person's new decision; N3-02)")
            reqs = dict(gen.get("requests") or {})
            approvals = self._approvals(pid)
            by_id = {a.entity_id: a for a in approvals}
            answered = [dict(e) for e in gen.get("answered") or ()]
            bound: dict[str, set] = {}
            for e in answered:
                if e.get("decision") == mine:
                    bound.setdefault(str(e.get("handle")), set()).add(str(e.get("approval")))
            plan, keep, conflict, left, spent = [], [], [], [], []
            for h, t in sorted(tests.items()):
                verdict = body["items"].get(h)
                want = {"APPROVE": "GRANTED", "DENY": "DENIED"}.get(verdict)
                if want is None:
                    raise ValidationError(f"no verdict for {h} in the decision")
                x = by_id.get(reqs.get(h))
                mine_h = bound.get(h) or set()
                if mine_h and (x is None or x.entity_id not in mine_h):
                    spent.append(f"{h}: it answered {sorted(mine_h)}, the test is now asked by "
                                 f"{x.entity_id if x is not None else 'no request'}")
                    continue
                if not self._answers(x, h, t):
                    left.append(h)
                    continue
                if self._unattributed(x) and x.state == want and x.entity_id in mine_h:
                    # CP21-01: committed by a pre-correction process lost before it recorded the attribution. This
                    # signed decision was bound to exactly this request before it was decided; the attribution is
                    # recovered from the committed transition, for this verified signer only (B refuses any other)
                    self.cp.approvals.recover_attribution(x.entity_id, who, self._binding(gen, mine, h, want, who))
                    x = next(a for a in self._approvals(pid) if a.entity_id == x.entity_id)
                if self._unattributed(x) and x.entity_id not in mine_h:
                    # C1-11: decided without its reviewer and bound to another signed decision (or none): this
                    # decision never recovers nor contradicts it; the test is asked again by the next reconciliation
                    # and this decision then answers that request (the file stays until it is complete)
                    left.append(h)
                    continue
                if x.state == want and (x.data.get("approver") or {}).get("id") == who["id"]:
                    keep.append((h, x, want))                   # committed earlier (a resumed batch): kept as it is
                elif x.state in ("GRANTED", "DENIED"):
                    conflict.append(f"{h}: already {x.state}, the decision says {verdict}")
                    continue
                elif x.state == "REQUESTED" and not self._expired(x):
                    plan.append((h, x, want))
                elif mine_h:
                    spent.append(f"{h}: it answered {x.entity_id}, which is {x.state} now"
                                 + (" (expired)" if x.state == "REQUESTED" else ""))
                    continue
                else:
                    left.append(h)
                    continue
                # an open duplicate of the same question (same test and binds; a concurrent process's) gets the answer
                plan += [(h, y, want) for y in self._spares(approvals, h, t, {x.entity_id})]
            if conflict:
                raise PolicyDenied("the decision contradicts decisions already committed (nothing applied): "
                                   + "; ".join(conflict))
            if (plan or spent) and mine in (gen.get("applied") or ()):
                raise PolicyDenied("this signed decision was applied in full before; a test requested again since (its "
                                   "approval was revoked, went stale or expired) needs the person's new decision")
            if spent:
                raise PolicyDenied("this signed decision already answered a request of a test that has been asked "
                                   "again since (revoked, expired or STALE): it is never applied to the new request "
                                   "(nothing applied; a fresh signed decision is needed): " + "; ".join(spent))
            new = [{"decision": mine, "handle": h, "approval": x.entity_id, "verdict": want}
                   for h, x, want in keep + plan if x.entity_id not in (bound.get(h) or ())]
            if new and not self._put_generation(
                    pid, gen, "answered", answered=sorted(answered + new, key=lambda e: (
                        str(e.get("decision")), str(e.get("handle")), str(e.get("approval")))),
                    spent_decisions={**applied_in, mine: int(n)}):
                gen = self.generation(pid)
                if gen is None or gen["generation"] != n:
                    raise PolicyDenied(f"generation {n} was superseded while its decision was applied (nothing "
                                       "applied; the decision answers an earlier packet)")
                continue                                        # another process wrote the record: check again
            done: dict[str, str] = {}
            for h, x, want in plan:
                # CP21-01: each decision commits WITH its attribution and the exact signed item it answers (one write)
                item = self._binding(gen, mine, h, want, who)
                try:
                    if want == "GRANTED":
                        res = self.cp.approvals.grant(x.entity_id, who, str(x.data.get("binds_digest")), decision=item)
                    else:
                        res = self.cp.approvals.deny(x.entity_id, who, decision=item, notes=str(body.get("notes") or ""))
                except (Conflict, NotFound, PreconditionFailed, PolicyDenied) as exc:
                    now = next((a for a in self._approvals(pid) if a.entity_id == x.entity_id), None)
                    if now is not None and now.state == want and \
                            thaw((now.data.get("decision_binding") or {})).get("decision") == mine:
                        continue                            # a concurrent process committed this very answer
                    raise PartialBatch(done, f"{h} ({x.entity_id}) not decided: {type(exc).__name__}: {exc}") \
                        from None
                if getattr(res, "replayed", False):
                    continue                                # the identical command committed by a concurrent process
                done[h] = want
            return done, not left
        return {}, False                                        # contended: the next ask applies it

    @staticmethod
    def _binding(gen: Mapping[str, Any], mine: str, handle: str, want: str, who: Mapping[str, str]) -> dict:
        """CP21-01: the exact signed decision item a qualification approval's decision answers (recorded with it)."""
        return {"format": DECISION_FORMAT, "decision": mine, "item": handle,
                "verdict": "APPROVE" if want == "GRANTED" else "DENY", "signer": str(who["id"]),
                "generation": int(gen["generation"]), "packet_digest": gen.get("packet_digest")}

    def problems(self, project_id: str) -> list[str]:
        """The qualification gate: empty only when the product qualifies (D), the generation in force is for exactly
        the current product, and every current critical test has a qualifying HUMAN review of the product's current
        evidence for its obligation (B)."""
        store = self.store_of(project_id)
        if store is None:
            return ["no protected test store (fail closed)"]
        scope, basis = self._basis(project_id)
        if scope is None:
            return ["no product qualification composed (fail closed)"]
        if basis is None:
            return [f"product: {x}" for x in scope.get("problems") or ["not qualifying"]]
        gen = self.generation(project_id)
        if gen is None or gen.get("basis") != basis:
            return [f"no qualification review generation for the current product {basis}"
                    + (f" (generation {gen['generation']} is for {gen.get('basis')})" if gen else "")]
        from asmh.core.api import ReadView
        ev = dict(scope.get("evidence") or {})
        out = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            for r in store.inventory(CONTROLLER, purpose=PURPOSE):
                if r["stale"]:
                    continue
                f = store.review_facts(CONTROLLER, r["handle"], purpose=PURPOSE)
                if not f.get("critical"):
                    continue
                ids = sorted(ev.get(str(r["obligation_id"])) or ())
                ok, why = self.cp.approval_guards.qualifying_test_review(view, project_id, r["handle"],
                                                                         evidence_ids=ids)
                if not ok:
                    out.append(f"{r['handle']}: {why}")
        return out


__all__ = ["DECISION_FORMAT", "GENERATION_RECORD", "NothingToReview", "PACKET_FORMAT", "PartialBatch",
           "QUALIFICATION_SUBJECT",
           "QualificationTestReview", "VERDICTS",
           "approval_binds", "build_packet", "check_bodies", "confirmation_phrase", "decision_body", "evidence_check", "packet_digest",
           "product_evidence_check", "sign_decision", "verify_decision"]
