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

from asmh.core.api import PolicyDenied, ValidationError, record_digest, thaw
from asmh.evals.reviewers import LoadedCredential, ReviewerTrust
from asmh.evals.source_review import SIGNER_ROLES

PACKET_FORMAT = "asmh-test-review-packet/1"
DECISION_FORMAT = "asmh-test-review/1"
VERDICTS = ("APPROVE", "DENY")
HUMAN = "HUMAN"
PURPOSE = "CR-0024 qualification test-review packet"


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
                 vacuity_executor: Any = None, vacuity_port: int = 8080) -> dict:
    """One packet for every current critical protected test of the project that has no HUMAN semantic review.

    ``criterion_of(criterion_id)`` -> the APPROVED criterion (given/when/then) or None; ``evidence_ids_of(handle)`` ->
    the candidate evidence ids the qualification uses for that test; ``evidence_problems_of(obligation_id)`` -> the
    check of those ids against B's evidence store (:func:`evidence_check`). A test the qualification uses with no
    evidence id is refused: a review must be bound to the evidence it was shown (condition 8).

    Checkpoint 19 review CP19-02/CP19-05: no packet is built while any of its tests lacks VERIFIED vacuity (D's
    vacuity_verdict). With ``vacuity_executor`` the controller first runs the null candidates for a test with no
    current result; whatever is still not verified (NOT_RUN, UNAVAILABLE, VACUOUS, an invalid INAPPLICABLE) refuses
    the whole packet with every test's reason, before any evidence is recorded."""
    from asmh.verify.api import vacuity_verdict
    if not candidate:
        raise ValidationError("a qualification packet names the candidate it is for")
    if not callable(evidence_problems_of):
        raise PolicyDenied("no evidence check composed: the packet's evidence cannot be verified (fail closed)")
    tests, unreviewable, unverified = [], [], []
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
        ok, why = vacuity_verdict({"mode": row["mode"]}, facts.get("vacuity"))
        if not ok and vacuity_executor is not None:
            store.vacuity_check(controller, h, vacuity_executor, port=vacuity_port)
            facts = store.review_facts(controller, h, purpose=PURPOSE)
            ok, why = vacuity_verdict({"mode": row["mode"]}, facts.get("vacuity"))
        if not ok:
            unverified.append(f"{h}: {why}")
            continue
        tests.append({
            "handle": h, "obligation_id": row["obligation_id"], "mode": row["mode"], "interface": row["interface"],
            "criterion": {"id": row["criterion"], **{k: str(crit.get(k, "")) for k in ("given", "when", "then")}},
            "requirement": dict(facts["requirement"]), "body_digest": facts["body_digest"],
            "body": store.read_body(controller, h, purpose=PURPOSE).decode("utf-8", errors="replace"),
            "binds": facts["binds"], "semantic_review": row.get("semantic_review") or "NOT_REVIEWED",
            "analysis": facts.get("analysis"), "vacuity": facts.get("vacuity"),
            **{k: facts[k] for k in ("launch", "disk") if k in facts}, "evidence_ids": evidence})
    if unverified:
        raise PolicyDenied("no qualification packet while a test's vacuity is not verified (CP19-02): "
                           + "; ".join(unverified))
    if not tests:
        raise ValidationError("no current critical protected test lacks a HUMAN semantic review: nothing to review")
    # condition 8: the store records the evidence each test is shown with, so the human TEST_REVIEW of the
    # ("protected_test_qualification", handle) subject binds exactly it (D's qualification_test_binds); a later packet
    # replaces it, so only the latest packet's decision can be current. D refuses evidence the check finds foreign,
    # stale or revoked (CP19-05).
    for t in tests:
        store.record_qualification_evidence(controller, t["handle"], t["evidence_ids"], candidate=str(candidate),
                                            evidence_problems=evidence_problems_of(t["obligation_id"]),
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


QUALIFICATION_SUBJECT = "protected_test_qualification"      # B's TEST_REVIEW_QUALIFICATION_SUBJECT
REVIEW_EXPIRES_S = 30 * 86400                                # the person may answer days later (CP19-01 durable wait)
PACKET_FILE, DECISION_FILE, REFUSAL_FILE = "test-review-packet.json", "test-review-decision.json", "refused.txt"
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}


def qualification_candidate(view: Any, project_id: str) -> tuple[str | None, dict[str, list[str]], dict]:
    """The candidate a qualification reviews and the evidence it uses, from committed state only: the latest
    SUCCEEDED build task's obligation set (the controller's record of that candidate's verification) -> (candidate
    commit, {obligation id: [signed evidence ids observed for it]}, the task's data). (None, {}, {}) before any build
    task succeeded."""
    best = None
    for t in view.projections("task"):
        d = t.data
        if t.state != "SUCCEEDED" or d.get("project_id") != project_id or d.get("kind") not in ("IMPLEMENTATION",
                                                                                               "REPAIR"):
            continue
        obs = d.get("obligation_set")
        if not isinstance(obs, Mapping) or not isinstance(obs.get("candidate"), str):
            continue
        key = (int(getattr(t, "last_seq", 0) or 0), t.entity_id)       # the latest committed success
        if best is None or key > best[0]:
            best = (key, obs, thaw(d))
    if best is None:
        return None, {}, {}
    obs = best[1]
    ev: dict[str, list[str]] = {}
    for o in obs.get("observed") or ():
        if isinstance(o, Mapping) and o.get("evidence_id") and o.get("outcome") == "PASS":
            ev.setdefault(str(o.get("obligation_id") or "").split("#", 1)[0], []).append(str(o["evidence_id"]))
    return str(obs["candidate"]), {k: sorted(set(v)) for k, v in ev.items()}, best[2]


class QualificationTestReview:
    """CP19-05: the human TEST_REVIEW qualification path, composed on the runner (the source review's pattern).

    * ``step(project_id)`` (a conductor worker): once a build candidate is verified, the controller builds ONE packet
      for it (:func:`build_packet`: vacuity verified first, the evidence checked against B's store and recorded with
      each test), writes it to ``review_dir/<project>/`` and requests one TEST_REVIEW per test on the subject
      ("protected_test_qualification", handle), bound to exactly what the packet shows. The open approvals keep the
      trial from DONE (no_open_approvals), so the conductor waits for the person (AWAITING_HUMAN), across processes.
    * ``decide(approval)`` (the conductor's human port; everything else goes to ``inner``): reads the person's signed
      decision file, verifies it against the packet as rebuilt from the store NOW and the reviewer register, and
      grants or denies each approval as that person. A missing file leaves the review open; a refused one is moved
      aside with the reason (the review stays open).
    * ``problems(project_id)`` (the qualification gate): per current critical test, B's ``qualifying_test_review``
      with the evidence recorded for its packet; anything but a current HUMAN review of exactly that evidence is a
      problem (missing, stale, revoked, AUTOMATED_RULE, other evidence)."""

    reask_open = True       # the conductor asks again every round: a decision signed mid-run is taken

    def __init__(self, cp: Any, review_dir: Any, trust: ReviewerTrust, *,
                 criterion_of: Callable[[str, str], Mapping | None],
                 evidence_status: Callable[[Mapping, Any, Iterable[str]], str], vacuity_executor: Any = None,
                 vacuity_port: int = 8080, inner: Any = None, log: Callable[[str], None] = print):
        """``cp``: the control plane (its protected stores, B's evidence stores and current versions, approvals and
        approval guards are the ones every other reader uses); ``review_dir``: where packets are written and the
        person's signed decisions are read; ``trust``: the owner's reviewer register; ``criterion_of(project, id)``:
        the APPROVED criterion; ``evidence_status``: B's evidence status function."""
        from pathlib import Path
        from asmh.evals.source_review import reviewer_principals
        self.cp, self.dir, self.trust = cp, Path(review_dir), trust
        # what the deployment's identity directory must hold for B's approver checks (the same as the source review's)
        self.principals = reviewer_principals(trust)
        self.store_of = cp.protected_store_of
        self.evidence_status, self.criterion_of = evidence_status, criterion_of
        self.vacuity_executor, self.vacuity_port, self.inner, self.log = vacuity_executor, vacuity_port, inner, log
        self.decided: list[dict] = []
        self.refused: list[dict] = []
        self.packet_refusals: dict[str, str] = {}

    def roles(self, identity: str) -> tuple[str, ...]:
        return ("reviewer",) if any(self.trust.active(identity, r) for r in SIGNER_ROLES) else ()

    def _approvals(self, project_id: str, states: Iterable[str] = ("REQUESTED", "GRANTED", "DENIED")) -> list:
        with self.cp.store.read() as u:
            return [a for a in u.projections.list("approval")
                    if a.data.get("project_id") == project_id and a.state in set(states)
                    and (a.data.get("subject") or {}).get("type") == QUALIFICATION_SUBJECT]

    def _build(self, project_id: str) -> dict | None:
        with self.cp.store.read() as u:
            from asmh.core.api import ReadView
            candidate, ev, task = qualification_candidate(ReadView(u), project_id)
        if candidate is None:
            return None
        store = self.store_of(project_id)
        ev_store = self.cp.evidence_store_of(project_id) if self.cp.evidence_store_of else None
        current = self.cp.current_versions_of(project_id, task) if self.cp.current_versions_of else None
        obligation = {r["handle"]: r["obligation_id"] for r in store.inventory(CONTROLLER, purpose=PURPOSE)}
        return build_packet(store, CONTROLLER, project_id=project_id, candidate=candidate,
                            criterion_of=lambda c: self.criterion_of(project_id, c),
                            evidence_ids_of=lambda h: ev.get(obligation.get(h, ""), []),
                            evidence_problems_of=lambda ob: evidence_check(ev_store, current, self.evidence_status, ob),
                            vacuity_executor=self.vacuity_executor, vacuity_port=self.vacuity_port)

    def step(self, project_id: str) -> list[str]:
        if self._approvals(project_id):
            return []                                       # requested once per trial (a new packet needs a new trial)
        try:
            packet = self._build(project_id)
        except (PolicyDenied, ValidationError) as e:
            msg = f"{type(e).__name__}: {e}"
            if self.packet_refusals.get(project_id) != msg:
                self.packet_refusals[project_id] = msg
                self.log(f"qualification test review of {project_id}: no packet ({msg[:300]})")
            return []
        if packet is None:
            return []
        d = self.dir / project_id
        d.mkdir(parents=True, exist_ok=True)
        import json
        (d / PACKET_FILE).write_text(json.dumps(packet, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        out = []
        for t in packet["tests"]:
            h = t["handle"]
            out.append(self.cp.approvals.request(
                project_id=project_id, kind="TEST_REVIEW",
                scope={"action": "approve.TEST_REVIEW", "target": f"{QUALIFICATION_SUBJECT}/{h}"},
                binds=approval_binds(packet, h), subject=(QUALIFICATION_SUBJECT, h), requested_by=dict(CONTROLLER),
                required_role="reviewer", expires_in_s=REVIEW_EXPIRES_S,
                idempotency_key=f"qualification-test-review:{h}:{packet_digest(packet)}"))
        self.log(f"QUALIFICATION TEST REVIEW NEEDED: {d} (packet {packet_digest(packet)}, {len(out)} tests); sign "
                 f"with tools/reviewer_cli.py test-review --packet {d / PACKET_FILE} --credential-file <your key> "
                 f"--out {d / DECISION_FILE}")
        return [f"requested {a}" for a in out]

    def waiting(self, project_id: str) -> list[str]:
        return sorted(a.entity_id for a in self._approvals(project_id, ("REQUESTED",)))

    def decide(self, a: Mapping[str, Any]):
        subj = a.get("subject") or {}
        if a.get("kind") != "TEST_REVIEW" or subj.get("type") != QUALIFICATION_SUBJECT:
            return self.inner.decide(a) if self.inner is not None else None
        pid = str(a.get("project_id"))
        d = self.dir / pid
        f = d / DECISION_FILE
        if not f.is_file():
            return None                                     # open: the conductor waits for the person
        import json
        try:
            signed = json.loads(f.read_text(encoding="utf-8"))
        except ValueError:
            return None                                     # still being written
        try:
            packet = self._build(pid)                       # the store's state NOW, never the file on disk
            if packet is None:
                raise PolicyDenied("no verified candidate to review")
            body = verify_decision(signed, packet, self.trust)
            who = {"kind": "human", "id": str(body["reviewer"]["identity"])}
            if not self.roles(who["id"]):
                raise PolicyDenied(f"{who['id']} holds no ACTIVE reviewer key")
            for x in self._approvals(pid, ("REQUESTED",)):
                h = str((x.data.get("subject") or {}).get("id"))
                verdict = body["items"].get(h)
                if verdict == "APPROVE":
                    self.cp.approvals.grant(x.entity_id, who, str(x.data.get("binds_digest")))
                elif verdict == "DENY":
                    self.cp.approvals.deny(x.entity_id, who)
        except (PolicyDenied, ValidationError, KeyError, TypeError) as exc:
            msg = f"{type(exc).__name__}: {exc}"
            self.refused.append({"project": pid, "reason": msg})
            (d / REFUSAL_FILE).write_text(msg + "\n", encoding="utf-8")
            f.rename(d / f"{DECISION_FILE}.refused-{len(self.refused)}")
            self.log(f"qualification test review of {pid}: decision REFUSED ({msg}); the review stays open")
            return None
        self.decided.append({"project": pid, "reviewer": who["id"], "items": dict(body["items"])})
        self.log(f"qualification test review of {pid}: decided by {who['id']} {dict(body['items'])}")
        return None

    def problems(self, project_id: str) -> list[str]:
        """The qualification gate: empty only when every current critical test has a qualifying HUMAN review."""
        store = self.store_of(project_id)
        if store is None:
            return ["no protected test store (fail closed)"]
        from asmh.core.api import ReadView
        out = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            for r in store.inventory(CONTROLLER, purpose=PURPOSE):
                if r["stale"]:
                    continue
                f = store.review_facts(CONTROLLER, r["handle"], purpose=PURPOSE)
                if not f.get("critical"):
                    continue
                ids = store.qualification_evidence(r["handle"]) or []
                ok, why = self.cp.approval_guards.qualifying_test_review(view, project_id, r["handle"],
                                                                         evidence_ids=ids)
                if not ok:
                    out.append(f"{r['handle']}: {why}")
        return out


__all__ = ["DECISION_FORMAT", "PACKET_FORMAT", "QUALIFICATION_SUBJECT", "QualificationTestReview", "VERDICTS",
           "approval_binds", "build_packet", "confirmation_phrase", "decision_body", "evidence_check", "packet_digest",
           "qualification_candidate", "sign_decision", "verify_decision"]
