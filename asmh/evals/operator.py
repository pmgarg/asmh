"""The evaluation operator of CR-0012 (APPROVED 2026-12-13; owner conditions C1-C6): the owner-delegated principal
that decides the phase 1 human steps of BENCHMARK trials only, by the frozen rule
asmh/evals/contracts/eval-operator-rule.yaml. S1.15.1 / S1.15.2.

What it is and is not:

* deterministic code, no model call; it is never a human principal (recorded as {asmh-eval-operator, service});
* it acts only on evaluation projects (A's engine: `evaluation` data only from the trial runner at creation, never
  changed after) whose protocol digest is owner-approved and carries the CURRENT rule digest (`RuleCheck`, which is
  also the port B's approval guards call before accepting the operator);
* it decides only DISCOVERY (owner), SPEC (owner), REVIEW (reviewer) of a research plan or design record and
  TEST_REVIEW (reviewer) of an admitted protected test (amendment 2), and does one non-approval act, SPEC_SUBMIT
  (amendment 1: `submit_specs`) and REGISTER_MANIFEST (amendment 3: `register_manifests`, it registers the runtime
  manifest a human QA pre-attested for the trial's slice; it never attests); every other approval is left open, so it expires (expiry counts as deny) and the trial records that a human was needed;
* it grants only when every check of its kind passes and denies otherwise, giving the failed checks; it never
  decides as requester or author (B's separation_of_duties re-checks this in the committing transaction, and B's
  binds_digest_current refuses a grant on content that changed since it was read);
* every decision is logged (rule digest, checks, outcome) for the trial record and the owner's sample audit (C3, C4).

It decides nothing a guard decides: the K2 guards of A01/A02 (B), P02/P03/P05/P07 (A, C) still run in the
committing transactions."""
from __future__ import annotations

import logging
import math
import random
from dataclasses import dataclass, field
from importlib import resources
from typing import Any, Callable, Mapping, Sequence

import yaml

from asmh.core.api import TRIAL_RUNNER, AsmhError, PolicyDenied, ReadView, evaluation_of, named_in, record_digest, thaw
from asmh.evals.conductor import HumanDecision, unforeseen
from asmh.evals.protocol import ProtocolReview, load_protocol, protocol_digest, review_problems, verify_protocol_review
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.schemas.registry import k5
from asmh.sched.api import RESEARCH_PLAN, TASK_ENDED, approved_criteria, compilation_of, current_design_record, derive_coverage

OPERATOR = {"id": "asmh-eval-operator", "kind": "service"}
DESIGN_RECORD = "design_compilation"
DECISION_RECORD = "operator_decision"        # record:operator_decision, one per approval id or act subject
OUTCOMES = ("GRANT", "DENY", "LEFT_OPEN", "SUBMIT", "REGISTER", "PENDING")
AUDITED_OUTCOMES = ("GRANT", "DENY", "SUBMIT", "REGISTER", "PENDING")   # E03: every act the operator took
# N06: an act with an external effect (SPEC_SUBMIT, REGISTER_MANIFEST) is recorded PENDING (with its intended outcome)
# before the effect and finalised after it, or by reconciliation against committed state after a crash. A PENDING act
# is in the audit population; a batch with an unreconciled PENDING act cannot be sampled (fail closed).
PENDING = "PENDING"
TIER_CHECK = "obligation_tier2_of_reviewed_current_design"


PHASE2_TIER_CHECK = "obligation_tier_of_reviewed_current_design"
RULE_FILES = {1: "eval-operator-rule.yaml", 2: "eval-operator-rule-phase2.yaml"}


def load_rule(phase: int = 1) -> dict:
    """The frozen rule of a phase: version 6, or from phase 2 version 7 (owner decision 1 of 2026-12-24)."""
    return yaml.safe_load(resources.files("asmh.evals").joinpath("contracts", RULE_FILES[phase]).read_text(encoding="utf-8"))


def protocol_rule(protocol: Mapping[str, Any]) -> dict:
    """The shipped rule a protocol carries by digest. Version 7 applies only when the protocol names exactly its digest, and
    RuleCheck then needs the owner's signed approval of that protocol; any other digest gets version 6, which RuleCheck
    refuses as stale unless the protocol carries it."""
    want = (protocol.get("human_steps") or {}).get("operator_rule_digest")
    phase2 = load_rule(2)
    return phase2 if want == rule_digest(phase2) else load_rule()


def obligation_tiers(rule: Mapping[str, Any], compiled: bool) -> tuple[int, ...]:
    """The obligation tiers whose tests the rule admits; tier 2 alone unless the rule says otherwise for this design."""
    entry = next((d for d in rule["decides"] if d["kind"] == "TEST_REVIEW"), {})
    return tuple((entry.get("obligation_tiers") or {}).get("compiled_design" if compiled else "other_design") or (2,))


def rule_digest(rule: Mapping[str, Any] | None = None) -> str:
    return record_digest(thaw(rule if rule is not None else load_rule()))


def allowed_pairs(rule: Mapping[str, Any] | None = None) -> dict[str, str]:
    """{approval kind: required role} the operator may decide."""
    return {d["kind"]: d["role"] for d in (rule or load_rule())["decides"]}


# --------------------------------------------------------------------------------------------- the rule port
@dataclass(frozen=True)
class RuleCheck:
    """Is the operator's rule in force for this project? (CR-0012 item 6, owner conditions C1, C2.) True only when the
    project carries evaluation data, the protocol it names is exactly the owner-APPROVED protocol (review bound to
    its digest, reviewer not the author) and that protocol carries the current rule digest. B's approval guards take
    this as their `operator_rule_current` port; the operator checks it again before each decision."""
    protocol: Mapping[str, Any]
    review: ProtocolReview | None
    rule: Mapping[str, Any] | None = None          # None: the shipped rule the protocol names (protocol_rule)

    def __post_init__(self) -> None:
        if self.rule is None:
            object.__setattr__(self, "rule", protocol_rule(self.protocol))

    @property
    def rule_digest(self) -> str:
        """The digest of the frozen rule this check enforces: B's operator_rule_digest port (CR-0012 E01)."""
        return rule_digest(self.rule)

    def __call__(self, project_data: Mapping[str, Any] | None) -> tuple[bool, str]:
        ev = evaluation_of(project_data)
        if ev is None:
            return False, "not an evaluation project (CR-0012 C1)"
        if ev.get("protocol_digest") != protocol_digest(self.protocol):
            return False, "the project names another protocol digest than the approved protocol"
        why = approved_rule_problem(self.protocol, self.review, self.rule)
        return not why, why


def approved_rule_problem(protocol: Mapping[str, Any], review: ProtocolReview | None, rule: Mapping[str, Any]) -> str:
    """Why the owner's approval of this protocol does not put this operator rule in force ("": it does)."""
    if review is None or not review.verified:
        return "the protocol review is not a verified owner-signed record (E07)"
    if review.decision != "APPROVED" or review.protocol_digest != protocol_digest(protocol):
        return "the protocol digest is not owner-approved (CR-0012 C2)"
    if not review.reviewer or named_in(review.reviewer, [protocol.get("author")]):
        return "the protocol review is not independent of its author"
    if (protocol.get("human_steps") or {}).get("operator_rule_digest") != rule_digest(rule):
        return "the approved protocol carries another operator rule digest (stale rule)"
    return ""


def signed_scope(record: Any, entries: Sequence[Mapping[str, Any]], *, reservation: str, project: str,
                 commit: str) -> dict[str, Any]:
    """What an owner signed for the runs of `reservation`, for a service that somebody else brings the signed `record`: the scope entry
    (candidate, policy digest, budget, execution) with the digest of the protocol and who signed. Refused unless a key of `entries` signed
    the protocol packaged here, with the operator rule that it names, for this reservation, for its `project` and for the candidate `commit`.
    `tiers`: the obligations whose tests that rule lets the operator decide."""
    try:
        trust, protocol = ReviewerTrust(ReviewerRegister(list(entries))), load_protocol()
        review = verify_protocol_review(record, trust)
        mine = next((thaw(e) for e in review.scope if e["reservation"] == reservation), None)
        problems = review_problems(review, protocol, {"reservation": reservation, "project_id": project, "budget_usd": mine["budget_usd"] if mine else 1.0},
                                   trust)
        if why := approved_rule_problem(protocol, review, protocol_rule(protocol)):
            problems.append(why)
        if mine is not None and mine["candidate"]["commit"] != commit:
            problems.append(f"the owner approved {reservation} for candidate {mine['candidate']['commit'][:12]}, and this is {str(commit)[:12] or 'unknown'}")
    except (AsmhError, KeyError, TypeError, ValueError, RecursionError) as e:
        problems = [f"the review of the evaluation protocol is refused: {type(e).__name__}: {e}"]
    if problems:
        raise PolicyDenied("the owner's signature does not cover this evaluation: " + "; ".join(problems), issues=problems)
    return {**mine, "protocol_digest": review.protocol_digest, "approved_by": review.reviewer, "reviewed_at": review.reviewed_at,
            "tiers": obligation_tiers(protocol_rule(protocol), True)}


# --------------------------------------------------------------------------------------------- the operator
@dataclass
class OperatorDecision:
    approval_id: str
    kind: str
    outcome: str                 # OUTCOMES: GRANT | DENY | LEFT_OPEN; SUBMIT (SPEC_SUBMIT act, approval_id = requirement);
    #                              REGISTER (REGISTER_MANIFEST act, approval_id = project)
    checks: dict[str, str]       # check -> "" (passed) or the reason it failed
    rule_digest: str
    reason: str = ""
    intended: str | None = None  # N06: the outcome a PENDING act is about to take effect as

    def as_dict(self) -> dict:
        out = {"approval_id": self.approval_id, "kind": self.kind, "outcome": self.outcome,
               "checks": dict(self.checks), "rule_digest": self.rule_digest, "reason": self.reason}
        if self.intended is not None:
            out["intended"] = self.intended
        return out

    def pending(self) -> "OperatorDecision":
        """N06: the durable intent recorded before an act's external effect."""
        return OperatorDecision(self.approval_id, self.kind, PENDING, dict(self.checks), self.rule_digest,
                                "recorded before the effect", intended=self.outcome)


class EvaluationOperator:
    """The conductor's HumanPort for evaluation trials. `store`: the control plane's state store (read only);
    `rule_check`: the RuleCheck of the trial's approved protocol."""

    def __init__(self, store: Any, rule_check: RuleCheck,
                 test_facts: Callable[[str, str, Mapping[str, Any]], Mapping[str, Any] | None] | None = None,
                 qa_manifests: Mapping[str, tuple[Mapping[str, Any], Mapping[str, Any]]] | None = None,
                 operator_allowed: Callable[[str], bool] | None = None,
                 record: Callable[..., Any] | None = None):
        self.store, self.rule_check = store, rule_check
        # E01/E03: the plane's TransitionEngine.put_record. Every decision and act is written as a durable
        # record:operator_decision before it takes effect; B's approval guard accepts an operator GRANT only with
        # the GRANT record bound to the approval's current binds digest and the current rule digest. None: the
        # operator decides nothing (fail closed).
        self.record = record
        self.test_facts = test_facts     # (project, test handle, approval) -> D's read-only facts of the admitted test
        # amendment 3: slice id -> (manifest template, the human QA's pre-attestation), read from the protected inputs
        # by the trial runner (the protocol carries only their digests); operator_allowed: the composition's port
        self.qa_manifests, self.operator_allowed = dict(qa_manifests or {}), operator_allowed
        self.rule = rule_check.rule
        self.digest = rule_digest(self.rule)
        self.pairs = allowed_pairs(self.rule)
        self.reviews = tuple(next((d["subjects"] for d in self.rule["decides"] if d["kind"] == "REVIEW"), ()))
        named = next((d["grant_when"] for d in self.rule["decides"] if d["kind"] == "TEST_REVIEW"), ())
        self.tier_check = PHASE2_TIER_CHECK if PHASE2_TIER_CHECK in named else TIER_CHECK
        self.phase = 2 if PHASE2_TIER_CHECK in named else 1          # the phase the approved rule was written for
        self.log: list[OperatorDecision] = []
        self._acted: set[tuple[str, str]] = set()
        self.left_to_sign: set[str] = set()          # the reviews of tests that its rule leaves to a person, who signs (CR-0093)

    def decide(self, approval: Mapping[str, Any]) -> HumanDecision | None:
        try:
            return self._decide(approval)
        except Exception as exc:  # noqa: BLE001
            if not unforeseen(exc):
                raise
            # FR-08-1: a check that broke on this approval says nothing about it: never a yes or a no of the rule, a person decides
            logging.getLogger("asmh.evals.operator").exception("the checks of approval %s raised", approval.get("id"))
            return self._leave(approval, f"its checks could not be made ({type(exc).__name__}: {exc}): a person has to decide it"[:2000])

    def _decide(self, approval: Mapping[str, Any]) -> HumanDecision | None:
        a = thaw(approval)
        kind, pid = a.get("kind"), a.get("project_id")
        with self.store.read() as u:
            why = self._not_mine(u, a, u.projections.get("project", pid))
        if why:
            return self._leave(a, why)
        facts = None
        if kind == "TEST_REVIEW" and (a.get("subject") or {}).get("type") == "protected_test" \
                and self.test_facts is not None:
            # checkpoint 21 (CP19-01 pi-runtime drill): D's facts of the test are read BEFORE the state store is
            # opened. Reading them may run the controller's null-candidate vacuity run (sandboxes, seconds each);
            # inside the store's read every other thread of the plane (the live runs' channels: lease renewals,
            # proposals, results, budget reservations) waited for the whole run, their deliveries timed out and were
            # sent again, and a run ended without its result
            facts = self.test_facts(pid, str(a["subject"].get("id")), a)
        with self.store.read() as u:
            project = u.projections.get("project", pid)
            why = self._not_mine(u, a, project)
            if why:
                return self._leave(a, why)
            checks = (self._test_review(u, a, thaw(project.data), facts=facts) if kind == "TEST_REVIEW"
                      else getattr(self, f"_{kind.lower()}")(u, a, thaw(project.data)))
            asked = open_test_questions(facts) if kind == "TEST_REVIEW" else {}
            yes = self._owner_accepted(u, pid, facts, asked) if asked else None
            if yes is not None:                                    # CR-0024 amendment 1: answered by the owner, not by this rule
                checks.update({k: "" for k in asked})
            ev = evaluation_of(project.data) or {}
            prior = u.projections.get(f"record:{DECISION_RECORD}", a["id"])
            compiled = kind == "TEST_REVIEW" and _compiled_tier1(ReadView(u), pid, facts)
        failed = {k: v for k, v in checks.items() if v}
        if compiled and set(failed) == {TIER_CHECK}:
            # rule version 6 grants tier 2 only and nothing is wrong with this test: a person decides it. A DENY here
            # orders a paid rework of a good test, again and again, until its bound escalates to the owner
            self.left_to_sign.add(a["id"])
            return self._leave(a, f"{failed[TIER_CHECK]}: the test of a design compiler's tier 1 obligation is a person's")
        d = OperatorDecision(a["id"], kind, "DENY" if failed else "GRANT", checks, self.digest,
                             "; ".join(f"{k}: {v}" for k, v in failed.items()))
        acks = tuple(sorted(set(a.get("required_acknowledgements") or ()))) if kind == "SPEC" and not failed else ()
        self._write(a["id"], pid, d, {"required_role": a.get("required_role"), "binds_digest": a.get("binds_digest"),
                                      "protocol_digest": ev.get("protocol_digest"), "trial_id": ev.get("trial_id"),
                                      **({"acknowledged_assumptions": list(acks)} if acks else {}),
                                      # CR-0024 C1/C2: a rule-based test review is never a human semantic review
                                      **({"semantic_review": "AUTOMATED_RULE"} if kind == "TEST_REVIEW" else {}),
                                      # CR-0024 amendment 1: nothing but these questions speaks against the test, or the owner accepted them
                                      **({"questions": [q for k in sorted(asked) for q in asked[k]]} if failed and set(failed) <= set(asked) else {}),
                                      **({"accepted_questions": yes} if yes is not None and not failed else {})},
                    key=f"{a['id']}:{a.get('binds_digest')}", prior=prior)
        self.log.append(d)
        return HumanDecision(grant=not failed, principal=dict(OPERATOR), reason=d.reason, acknowledged_assumptions=acks)

    def _not_mine(self, u: Any, a: Mapping[str, Any], project: Any) -> str:
        """Why the operator leaves this approval open without deciding it ("" when it decides it)."""
        kind = a.get("kind")
        ok, why = self.rule_check(None if project is None else project.data)
        if not ok:
            return why
        if a.get("record_type", "APPROVAL") != "APPROVAL" or self.pairs.get(kind) != a.get("required_role"):
            return f"{kind}/{a.get('required_role')} is not an operator decision (CR-0012 item 3)"
        if kind == "REVIEW" and self._reviewed_record(u, a) is None:
            # CR-0012 item 3: the operator reviews only the record types its rule names (research plans and design records of
            # this project). Any other REVIEW is a person's: a CR-0017 judged source review, an architecture selection (SR-25),
            # contested research evidence or a lower research depth (C09.1, FR-RS-11), a constraint review. It is left open,
            # never denied, because the operator may not decide it either way (B's operator_allowed refuses its grant AND its
            # deny): a DENY here was refused, and the person was never asked
            return (f"this REVIEW of {(a.get('subject') or {}).get('type')} {(a.get('subject') or {}).get('id')} is not about a "
                    f"{' or '.join(self.reviews)} of this project: a person's, not an operator decision (CR-0012 item 3)")
        if kind == "TEST_REVIEW" and self._scenario(u, a):
            return "the review of a regression scenario is a person's: the rule judges a test that an author wrote (S2.8.3)"
        if OPERATOR["id"] == (a.get("created_by") or {}).get("id") or OPERATOR["id"] in (a.get("authors") or []):
            return "the operator is the requester or an author (separation of duties)"
        if self.record is None:
            return "no durable decision record composed (fail closed, E01)"
        return ""

    @staticmethod
    def _scenario(u: Any, a: Mapping[str, Any]) -> bool:
        from asmh.verify.api import scenario_reviews
        return a.get("id") in scenario_reviews(ReadView(u), str(a.get("project_id")))

    def _reviewed_record(self, u: Any, a: Mapping[str, Any]) -> Any:
        """The record a REVIEW is about, when it is of a type the rule lets the operator review and of the approval's project."""
        subj = a.get("subject") or {}
        for t in self.reviews if subj.get("type") == "artifact" else ():
            p = u.projections.get(f"record:{t}", str(subj.get("id")))
            if p is not None and p.data.get("project_id") == a.get("project_id"):
                return p
        return None

    def _write(self, record_id: str, project_id: str, d: "OperatorDecision", extra: Mapping[str, Any], *, key: str,
               prior: Any = None) -> None:
        """The durable decision record (E01, E03): written before the decision takes effect, so an approval guard
        can bind a GRANT to it and the owner's audit population is the event log, not this process's memory."""
        data = {**d.as_dict(), **{k: v for k, v in extra.items() if v is not None}, "decided_by": OPERATOR["id"],
                "content_digest": record_digest({"checks": d.checks, **extra})}
        if prior is not None and all(prior.data.get(k) == data[k] for k in ("outcome", "content_digest", "rule_digest")):
            return                                   # the same decision over the same inputs is already durable
        version = 0 if prior is None else prior.version
        self.record(DECISION_RECORD, record_id, data, project_id=project_id, actor=dict(OPERATOR),
                    idempotency_key=f"operator-decision:{key}:{version}", expected_version=version)

    def _current_draft(self, requirement_id: str) -> Any:
        with self.store.read() as u:
            cur = u.projections.get("requirement", requirement_id)
        return cur if cur is not None and cur.state == "DRAFT" and not cur.data.get("derived_from") else None

    @staticmethod
    def _whole_set(u: Any, project_id: str, drafts: list) -> bool:
        """May the project's requirements be submitted now? Paid run 51895543022: a SPEC approval binds the coverage report
        of the whole set, so a member submitted while the requirements agent still writes (its ELICITATION task has not
        handed over), or while another member still has the defects of its human review, can never be granted once that
        other one changes. The set is submitted together; until then every submission waits."""
        writing = any(t.data.get("project_id") == project_id and t.data.get("kind") == "ELICITATION"
                      and t.state not in (*TASK_ENDED, "VERIFYING") for t in u.projections.list("task"))
        return not writing and not any(p.data.get("quality_defects") for p in drafts)

    def submit_specs(self, project_id: str, requirements: Any) -> list[str]:
        """CR-0012 amendment 1, act SPEC_SUBMIT: on an evaluation project under the rule, submit (Q01) each DRAFT
        requirement whose automated review is attached to its CURRENT version and passes the SPEC checks, through C's
        `requirements.submit_attached_spec` (which accepts a service actor only where the composition's
        operator_allowed port says so). A requirement whose checks fail is left for a human; each (requirement,
        reviewed version) is decided and logged once."""
        self.reconcile(project_id, requirements=requirements)
        if requirements.spec_held(project_id):           # SW3-05: nothing is decided (and logged) while it waits
            return []
        with self.store.read() as u:
            project = u.projections.get("project", project_id)
            ok, _ = self.rule_check(None if project is None else project.data)
            drafts = [] if not ok else sorted(
                (p for p in u.projections.list("requirement") if p.data.get("project_id") == project_id
                 and p.state == "DRAFT" and not p.data.get("derived_from")), key=lambda p: p.entity_id)
            whole = self._whole_set(u, project_id, drafts)
        out = []
        for p in drafts:
            # checkpoint 20 (CP19-01 Pi drill): the checks and the decision key are read from ONE state of the draft.
            # Submitting an earlier draft re-attaches the set review to the others, so the snapshot above can be stale
            # by now: deciding on it once logged a LEFT_OPEN on an old FAIL review under the key of the new PASS one,
            # and the draft was never decided again. Re-read it; if it changes while its review is read, wait a round.
            p = self._current_draft(p.entity_id)
            if p is None:
                continue
            attached = requirements.attached_review(p.entity_id)
            if attached is None:
                continue                                 # no review on the current version yet: wait, decide nothing
            again = self._current_draft(p.entity_id)
            if again is None or again.version != p.version:
                continue                                 # changed while its review was read: decide next round
            d = thaw(p.data)
            # run 41 (49893759862): the set review is re-attached to unchanged drafts once the draft set changes, so a
            # draft left open on an early FAIL review is decided again on every new attached review (key = content
            # binding AND review), never only when its own content changes
            key = (p.entity_id, record_digest(d.get("review_binding")), record_digest(attached))
            if key in self._acted:
                continue
            by = d.get("created_by") or {}
            checks = {"automated_review_attached_to_current_version": "", **self._spec_checks(d),
                      "operator_not_author": ("the operator authored the requirement"
                                              if OPERATOR["id"] in ((by.get("id") if isinstance(by, Mapping) else by),
                                                                    *(d.get("authors") or ())) else "")}
            failed = {k: v for k, v in checks.items() if v}
            d = OperatorDecision(p.entity_id, "SPEC_SUBMIT", "LEFT_OPEN" if failed else "SUBMIT", checks,
                                 self.digest, "; ".join(f"{k}: {v}" for k, v in failed.items()))
            if self.record is None:
                self._acted.add(key)
                out.append(f"left {p.entity_id} for a human: no durable decision record composed (fail closed)")
                continue
            extra = {"requirement_version": d_version(p), "review_binding_digest": key[1], "review_digest": key[2]}
            act = f"{key[0]}:{key[1]}:{key[2].split(':', 1)[-1][:16]}"
            if failed:
                self._write_act(p.entity_id, project_id, d, extra, key=act)
                self._acted.add(key)
                self.log.append(d)
                out.append(f"left {p.entity_id} for a human: {sorted(failed)}")
                continue
            if not whole:
                continue                                 # its set is not whole yet: wait, decide nothing
            self._write_act(p.entity_id, project_id, d.pending(), extra, key=act)      # N06
            # Fruntime-02 (pass 2): the submit is keyed by the content AND the attached set review, so an unchanged
            # member returned with its set is submitted again once the revised set has a new review (keyed by the
            # content only, its second Q01 replayed the first and never happened)
            requirements.submit_attached_spec(p.entity_id, actor=dict(OPERATOR),
                                              idempotency_key=f"operator-spec:{p.entity_id}:{key[1]}:{key[2]}")
            self._write_act(p.entity_id, project_id, d, extra, key=act)
            # checkpoint 21 (CP19-01 pi-runtime drill): the act counts as done only once it took effect and its final
            # record is written. Marked before, an act that raised (the submit refused) stayed PENDING for good: the
            # draft was never decided again in this process, against N06 ("the act runs again ... then finalises it")
            self._acted.add(key)
            self.log.append(d)
            out.append(f"submitted SPEC of {p.entity_id}")
        return out

    def register_manifests(self, project_id: str, product_validation: Any) -> list[str]:
        """CR-0012 amendment 3, act REGISTER_MANIFEST: on an evaluation project under the rule whose evaluation data
        names a protocol slice, once the project's mandatory criteria are APPROVED and no ACTIVE runtime manifest is
        bound to them, register the slice's manifest template that a human QA pre-attested (D's
        ProductValidation.register_preattested: the operator is the registrar, the human QA stays the attester; the
        template and every obligation digest must be the ones the owner-approved protocol lists for the slice;
        criterion coverage must match exactly in both directions). Anything that does not hold is left for a human QA
        and logged with the reason, once per (project, requirements digest); nothing is registered on a partial or
        inexact match, and nothing is ever attested here. The operator registers once per project: after a change of
        the requirements (the registered manifest is then STALE) a human QA reviews afresh (amendment 3 item 4)."""
        with self.store.read() as u:
            project = u.projections.get("project", project_id)
            ok, why = self.rule_check(None if project is None else project.data)
            ev = evaluation_of(None if project is None else project.data) or {}
        self.reconcile(project_id, product_validation=product_validation)
        req = product_validation.requirements(project_id)
        if not ok or not req.mandatory_criteria or product_validation.manifest_ready(project_id)[0]:
            return []                    # not the operator's project, nothing approved yet, or already registered
        key = ("REGISTER_MANIFEST", f"{project_id}:{req.digest}")
        if key in self._acted:
            return []
        slice_id = ev.get("slice")
        sl = next((x for x in self.rule_check.protocol.get("slices") or () if x.get("id") == slice_id), None)
        qa = dict((sl or {}).get("qa_manifest") or {})
        approved = {qa.get("template_digest"), *(qa.get("obligation_digests") or ())} - {None}
        given = self.qa_manifests.get(slice_id) if isinstance(slice_id, str) else None
        checks = {
            "trial_names_a_protocol_slice": "" if sl is not None else f"the trial names no protocol slice ({slice_id})",
            "slice_qa_manifest_bound_in_protocol": "" if qa.get("template_digest") and qa.get("obligation_digests")
            else f"the approved protocol binds no QA pre-attested manifest for {slice_id}",
            "preattested_template_available": "" if given is not None
            else f"no QA pre-attested template of {slice_id} among the protected inputs",
            "first_registration_for_this_project": "" if not product_validation.registry(project_id).versions()
            else "the requirements changed since this project's manifest was registered: a fresh human QA review",
            "registered_by_d": "",
            "decision_recorded": "" if self.record is not None else "no durable decision record composed (fail closed)"}
        extra = {"requirements_digest": req.digest, "slice": slice_id, "protocol_digest": ev.get("protocol_digest"),
                 "template_digest": qa.get("template_digest")}             # CP15-06: the manifest identity intended
        if not any(checks.values()):
            template, pre = given
            self._write_act(project_id, project_id, OperatorDecision(project_id, "REGISTER_MANIFEST", "REGISTER",
                                                                     checks, self.digest).pending(),
                            extra, key=f"register:{req.digest}")                                       # N06
            try:
                product_validation.register_preattested(
                    project_id, template, pre, registrar=dict(OPERATOR), approved_digests=approved,
                    protocol_digest=protocol_digest(self.rule_check.protocol),
                    operator_allowed=self.operator_allowed or (lambda pid: False), requirements_digest=req.digest)
            except AsmhError as exc:     # D refused: forged/modified attestation, inexact coverage, stale, other project
                checks["registered_by_d"] = str(exc)
        failed = {k: v for k, v in checks.items() if v}
        d = OperatorDecision(project_id, "REGISTER_MANIFEST", "LEFT_OPEN" if failed else "REGISTER",
                             checks, self.digest, "; ".join(f"{k}: {v}" for k, v in failed.items()))
        if self.record is not None:
            self._write_act(project_id, project_id, d, extra, key=f"register:{req.digest}")
        # P0A-08, as in submit_specs: done only once it took effect and its final record is written. Marked before, an act that a full
        # disk interrupted stayed PENDING for good in this process
        self._acted.add(key)
        self.log.append(d)
        if failed:
            return [f"left the runtime manifest of {project_id} for a human QA: {sorted(failed)}"]
        return [f"registered the QA pre-attested {slice_id} manifest"]

    def reconcile(self, project_id: str, *, requirements: Any = None, product_validation: Any = None) -> list[str]:
        """N06 / CP15-06: finalise this project's PENDING acts from committed state after a crash between the PENDING
        record and the final one, by matching the EXACT effect the pending act intended, never merely a later success:
        * SPEC_SUBMIT: the committed transition of this requirement out of DRAFT whose resulting data is the recorded
          requirement version, carries the recorded review binding (its digest) and names the operator as
          `spec_submitted_by`;
        * REGISTER_MANIFEST: a runtime manifest registered by the operator for this project whose record binds the
          recorded requirements digest and whose attestation is of the recorded protocol-approved template.
        The final record names the matched effect (the requirement event, or the manifest id and digest). An act whose
        exact effect is not observed stays PENDING: the act runs again (idempotent on the owner's side) and then
        finalises it, and until then it blocks the batch's audit sample."""
        if self.record is None:
            return []
        with self.store.read() as u:
            pend = [r for r in u.projections.list(f"record:{DECISION_RECORD}")
                    if r.data.get("project_id") == project_id and r.data.get("outcome") == PENDING]
            if not pend:
                return []
            spec_effects = _spec_submit_effects(u, project_id)
            manifests = [thaw(m.data) for m in u.projections.list("record:runtime_manifest")
                         if (m.data.get("project_id") or ((m.data.get("record") or {}).get("project_id"))) == project_id
                         and dict(m.data.get("registrar") or {}) == OPERATOR]
        done = []
        for r in pend:
            data = thaw(r.data)
            effect = None
            if data["kind"] == "SPEC_SUBMIT" and requirements is not None:
                effect = next((e for e in spec_effects if e["requirement"] == r.entity_id
                               and e["version"] == data.get("requirement_version")
                               and e["review_binding_digest"] == data.get("review_binding_digest")), None)
            elif data["kind"] == "REGISTER_MANIFEST" and product_validation is not None:
                m = next((m for m in manifests if (m.get("record") or {}).get("requirements_digest")
                          == data.get("requirements_digest") and data.get("template_digest")
                          and (m.get("attestation") or {}).get("template_digest") == data.get("template_digest")), None)
                effect = None if m is None else {"manifest_id": m.get("id"), "manifest_digest": m.get("digest")}
            if effect is None:
                continue
            final = {**data, "outcome": data["intended"], "reconciled": True, "reconciled_effect": effect}
            final.pop("intended", None)
            self.record(DECISION_RECORD, r.entity_id, final, project_id=project_id, actor=dict(OPERATOR),
                        idempotency_key=f"operator-reconcile:{r.entity_id}:{r.version}", expected_version=r.version)
            self.log.append(OperatorDecision(r.entity_id, data["kind"], data["intended"], dict(data.get("checks") or {}),
                                             data.get("rule_digest", self.digest), "reconciled after a restart"))
            done.append(f"reconciled {data['kind']} of {r.entity_id}: {data['intended']}")
        return done

    def _write_act(self, record_id: str, project_id: str, d: "OperatorDecision", extra: Mapping[str, Any], *,
                   key: str) -> None:
        with self.store.read() as u:
            prior = u.projections.get(f"record:{DECISION_RECORD}", record_id)
        self._write(record_id, project_id, d, extra, key=key, prior=prior)

    def _leave(self, a: Mapping[str, Any], why: str) -> None:
        self.log.append(OperatorDecision(a.get("id", ""), str(a.get("kind")), "LEFT_OPEN", {}, self.digest, why))
        return None

    # ---------------------------------------------------------------------------------------- checks per kind
    def _discovery(self, u, a, project: Mapping[str, Any]) -> dict[str, str]:
        rep = project.get("discovery_report")
        errs = [] if isinstance(rep, Mapping) else ["no discovery report on the project"]
        if not errs:
            errs = sorted(e.message for e in k5().validator("artifacts/discovery-report.schema.json")
                          .iter_errors(thaw(rep)))[:3]
        shape = ""
        if isinstance(rep, Mapping) and not (rep.get("journeys") and rep.get("requirement_seeds")):
            shape = "the report names no journey or no requirement seed"
        return {"discovery_report_k5_valid": "; ".join(errs), "discovery_report_has_journeys_and_seeds": shape}

    def _spec(self, u, a, project: Mapping[str, Any]) -> dict[str, str]:
        subj = a.get("subject") or {}
        req = u.projections.get("requirement", subj.get("id", "")) if subj.get("type") == "requirement" else None
        if req is None or req.data.get("project_id") != project.get("project_id"):
            return {"requirement_review_all_pass": "the SPEC approval is not about a requirement of this project"}
        return {**self._spec_checks(thaw(req.data)),
                "assumptions_recorded": self._unrecorded_assumptions(u, a, project.get("project_id"))}

    @staticmethod
    def recorded_assumptions(u, project_id: str) -> set[str]:
        """UNVALIDATED assumption ids written in this project's committed elicitation reports (record:elicitation_report,
        K5 elicitation-report `assumptions`)."""
        out = set()
        for r in u.projections.list("record:elicitation_report"):
            d = thaw(r.data)
            if d.get("project_id") != project_id:
                continue
            for x in (d.get("report") or {}).get("assumptions") or ():
                if isinstance(x, Mapping) and x.get("validation_status") == "UNVALIDATED" and x.get("id"):
                    out.add(x["id"])
        return out

    def _unrecorded_assumptions(self, u, a: Mapping[str, Any], project_id: str) -> str:
        """Owner decision 2026-12-15 (CR-0012 amendment 4): the operator acknowledges, with a SPEC grant, only the
        UNVALIDATED assumptions recorded in the project's elicitation report; every acknowledged id is listed in its
        decision record (and so in the owner's audit population). Any other required acknowledgement: no grant."""
        need = set(a.get("required_acknowledgements") or ())
        missing = sorted(need - self.recorded_assumptions(u, project_id))
        return f"assumptions not recorded in an elicitation report of this project: {missing}" if missing else ""

    @staticmethod
    def _spec_checks(d: Mapping[str, Any]) -> dict[str, str]:
        rev = d.get("review") or {}
        not_pass = [k for k in ("unambiguity", "completeness", "consistency", "testability") if rev.get(k) != "PASS"]
        crits = d.get("acceptance_criteria") or []
        bad = [n for n, c in enumerate(crits, 1)
               if not all(isinstance(c.get(k), str) and c.get(k).strip() for k in ("given", "when", "then"))]
        return {"requirement_review_all_pass": f"review not PASS: {not_pass}" if not_pass else "",
                "no_quality_defects": f"quality defects: {d['quality_defects']}" if d.get("quality_defects") else "",
                "every_criterion_given_when_then": ("no acceptance criteria" if not crits else
                                                    f"criteria without given/when/then: {bad}" if bad else "")}

    def _test_review(self, u, a, project: Mapping[str, Any], *, facts: Mapping[str, Any] | None = None
                     ) -> dict[str, str]:
        """Amendment 2: a protected test of a critical requirement, as D's store admitted it. `facts`: D's facts of
        the approval's subject test, read by `decide` before the state store was opened (they may run sandboxes)."""
        from asmh.arch.api import manual_design_reviewed
        pid = project.get("project_id")
        if not facts:
            return {"test_admitted": "no admitted protected test of this project for the approval's subject"}
        view = ReadView(u)
        comp, why = compilation_of(current_design_record(view, pid))
        ob = next((o for o in (comp or {}).get("test_obligations") or () if o.get("id") == facts.get("obligation_id")),
                  None)
        reviewed = manual_design_reviewed(view, pid)
        rec = current_design_record(view, pid)
        tiers = obligation_tiers(self.rule, bool(rec is not None and rec.data.get("compiled")))
        return {
            **store_rule_checks(facts),
            "test_binds_exact_body_and_current_requirement": "; ".join(facts.get("binding_problems") or ()),
            self.tier_check: (
                why or "" if comp is None else "the current design record has no GRANTED REVIEW" if not reviewed else
                f"obligation {facts.get('obligation_id')} is not in the current design record" if ob is None else
                "" if ob.get("tier") in tiers else f"obligation {ob.get('id')} is tier {ob.get('tier')}, not "
                f"{' or '.join(map(str, tiers))}"),
            "criterion_within_obligation": "" if ob is not None and facts.get("criterion") in (ob.get("criteria") or ())
            else f"criterion {facts.get('criterion')} is not one of the obligation's criteria (SR-15)"}

    @staticmethod
    def _owner_accepted(u: Any, project_id: str, facts: Mapping[str, Any], asked: Mapping[str, list[str]]) -> dict | None:
        """The owner's yes to every question that is open now about exactly this test (asmh.verify: accepted_test); None: ask."""
        from asmh.core.api import ReadView
        from asmh.verify.api import accepted_test
        yes = accepted_test(ReadView(u), project_id, str(facts.get("handle")), str(facts.get("body_digest")), facts.get("requirement") or {})
        return None if yes is None or {q for qs in asked.values() for q in qs} - set(yes["questions"]) else yes

    def _review(self, u, a, project: Mapping[str, Any]) -> dict[str, str]:
        rec, pid = self._reviewed_record(u, a), project.get("project_id")       # not None: `_not_mine` left any other open
        sid = rec.entity_id
        if rec.entity_type == f"record:{RESEARCH_PLAN}":
            errs = sorted(e.message for e in k5().validator("artifacts/research-plan.schema.json")
                          .iter_errors(thaw(rec.data.get("plan"))))[:3]
            return {"subject_record_current": "", "research_plan_k5_valid": "; ".join(errs)}
        view = ReadView(u)
        cur = current_design_record(view, pid)
        if cur is None or cur.entity_id != sid:
            return {"subject_record_current": "the design record under review is not the project's current one"}
        # C10.19: whether an ALTERNATIVE selection is approved is the architecture review's decision; P07 checks both
        return {"subject_record_current": "", **design_checks(cur, approved_criteria(view, pid), alternatives_approved=True, phase=self.phase)}


def design_checks(record: Any, criteria: Sequence[str], *, alternatives_approved: bool, phase: int) -> dict[str, str]:
    """The checks of the rule on a design record (`record.data["content"]`: its compilation) against the approved criteria: the operator makes
    them, and the verification controller's service again, against the criteria that a person signed, before it takes a design (DEC28-02)."""
    comp, why = compilation_of(record)
    out = {"design_compilation_k5_valid": why}
    if comp is None:
        return out
    cov = derive_coverage(comp, criteria, alternatives_approved=alternatives_approved, phase=phase) if criteria else {"verdict": "NO_CRITERIA"}
    out["design_coverage_complete"] = "" if cov.get("verdict") == "COMPLETE" else (
        "no APPROVED criteria" if not criteria else
        "coverage INCOMPLETE: " + ", ".join(k for k, v in cov.items() if v and k != "verdict"))
    return out


def _compiled_tier1(view: Any, project_id: str, facts: Mapping[str, Any] | None) -> bool:
    """The test is of a tier 1 obligation of the current design and the phase 2 design compiler wrote that design (its
    record says so: the compiler is the only writer of `compiled`). A phase 1 design orders no tier 1 test."""
    rec = current_design_record(view, project_id)
    comp, _ = compilation_of(rec) if rec is not None and rec.data.get("compiled") else (None, "")
    return any(o.get("id") == (facts or {}).get("obligation_id") and o.get("tier") == 1
               for o in (comp or {}).get("test_obligations") or ())


def store_rule_checks(facts: Mapping[str, Any]) -> dict[str, str]:
    """The checks of the rule on a TEST_REVIEW that rest on the protected test store alone: the operator makes them, and the verification
    controller's service again from its own store before it takes the operator's word (DEC28-01)."""
    return {"test_admitted": "" if facts.get("status") in ("PROPOSED", "ACCEPTED") else f"test is {facts.get('status')}",
            "authored_without_candidate": "" if facts.get("saw_candidate") is False
            else "the test's author saw the candidate (or did not say)",
            # version 5, CR-0024 C3-C5: the controller's deterministic results for exactly this body (D only returns
            # results recorded for the current body digest); missing results never pass
            "test_analysis_passes": _analysis_problem(facts.get("analysis")),
            # version 6, CP19-02: vacuity verified for this body (NOT_RUN / UNAVAILABLE / VACUOUS refuse; no disk
            # exemption)
            "vacuity_verified": _vacuity_problem(facts)}


def open_test_questions(facts: Mapping[str, Any] | None) -> dict[str, list[str]]:
    """Check -> the questions it leaves for a person, for a check that found nothing else (CR-0024 amendment 1). A check that failed, did not
    run or does not say whether it left a question is not in it: no yes covers that."""
    from asmh.verify.api import vacuity_verdict
    out: dict[str, list[str]] = {}
    analysis, ran = (facts or {}).get("analysis"), (facts or {}).get("vacuity")
    if isinstance(analysis, Mapping) and analysis.get("ok") is True and isinstance(analysis.get("review"), (list, tuple)) and analysis["review"]:
        out["test_analysis_passes"] = [str(q) for q in analysis["review"]]
    if isinstance(ran, Mapping) and isinstance(ran.get("review"), (list, tuple)) and ran["review"] \
            and vacuity_verdict({"mode": (facts or {}).get("mode") or "BLACK_BOX"}, ran, analysis=analysis)[0]:
        out["vacuity_verified"] = [str(q) for q in ran["review"]]
    return out


def _analysis_problem(analysis: Any) -> str:
    """CR-0024: why the controller's analysis of the test refuses a rule-based grant ("" when it passed)."""
    if not isinstance(analysis, Mapping):
        return "no controller analysis of this test body (CR-0024)"
    if analysis.get("ok") is True:
        # V-WA-01: a question is for a person. The rule answers none, so the author gets the test back
        asked = analysis.get("review")
        if not isinstance(asked, (list, tuple)):
            return "the analysis does not say whether it left a question for the review of the test"
        if not asked:
            return ""
        # V-YA-01, V-ZD-02: each question says how a test is written that leaves none
        return f"{'; '.join(map(str, asked))} Nobody but a person can answer that, and this review is a rule: assert each value directly in the " \
               "test function, `assert answer == value`, not through an object that collects results"
    failed = [f"{k}: {(c or {}).get('detail') or 'failed'}" for k, c in (analysis.get("checks") or {}).items()
              if isinstance(c, Mapping) and c.get("ok") is False]
    return "; ".join(failed) or "the controller analysis did not pass"


def _vacuity_problem(facts: Mapping[str, Any]) -> str:
    """Rule version 6 (checkpoint 19 review CP19-02): the test's vacuity must be VERIFIED for exactly this body by the
    controller's null-candidate runs (D's vacuity_verdict, the one rule the qualification packet uses too). Nothing
    recorded, a result for another body or an older analysis (NOT_RUN), UNAVAILABLE and VACUOUS all refuse; a disk
    expectation exempts nothing (a candidate that writes nothing must still fail the test). INAPPLICABLE passes only
    for an IN_PROCESS test that imports no candidate module; a test whose mode the facts do not state is judged as
    BLACK_BOX (fail closed)."""
    from asmh.verify.api import vacuity_verdict
    ran = facts.get("vacuity")
    ok, why = vacuity_verdict({"mode": facts.get("mode") or "BLACK_BOX"}, ran, analysis=facts.get("analysis"))
    if not ok:
        return why or "the test's vacuity is not verified"
    # CR-0024 amendment 1: whether the test sees the bound of its criterion. A question is for a person; the author gets the test back
    asked = ran.get("review", None if ran.get("capacities") else ())
    if not isinstance(asked, (list, tuple)):
        return "the vacuity result does not say whether the test sees the bound of its criterion"
    return f"{'; '.join(map(str, asked))}. Nobody but a person can answer that, and this review is a rule" if asked else ""


def _spec_submit_effects(u: Any, project_id: str) -> list[dict]:
    """Every committed transition of a requirement of the project out of DRAFT submitted by the operator, from the
    event history: {requirement, version (requirement data version), review_binding_digest, event}."""
    out, last = [], {}
    for ev in u.events.since(0, project_id=project_id):
        pr = ((ev.payload or {}).get("projection") or {})
        if pr.get("entity_type") != "requirement":
            continue
        rid, state, data = pr.get("entity_id"), pr.get("state"), thaw(pr.get("data") or {})
        if last.get(rid) == "DRAFT" and state != "DRAFT" and dict(data.get("spec_submitted_by") or {}) == OPERATOR:
            out.append({"requirement": rid, "version": data.get("version"),
                        "review_binding_digest": record_digest(data.get("review_binding")),
                        "event": ev.envelope.get("id")})
        last[rid] = state
    return out


def d_version(p: Any) -> Any:
    return (thaw(p.data).get("version") if p is not None else None)


# --------------------------------------------------------------------------------------------- audit and report
def decision_population(store: Any, project_ids: Any) -> list[dict]:
    """E03 / re-review M06: the owner's audit population, from the EVENT HISTORY of the record:operator_decision
    records of the batch's trial projects (F and F-minus): every committed version that records an effective act
    (approvals, SPEC_SUBMIT, REGISTER_MANIFEST), not only each record's latest projection, so an act later
    superseded or re-recorded is still audited. A record whose latest version is still PENDING is returned as that
    PENDING entry, so the sample refuses an unreconciled batch (N06). Never a process's in-memory log."""
    pids = sorted(set(project_ids))
    etype = f"record:{DECISION_RECORD}"
    versions: dict[str, list[dict]] = {}
    with store.read() as u:
        for pid in pids:
            for ev in u.events.since(0, project_id=pid):
                proj = (ev.payload or {}).get("projection") if isinstance(ev.payload, Mapping) else None
                if not isinstance(proj, Mapping) or proj.get("entity_type") != etype:
                    continue
                d = thaw(proj.get("data") or {})
                if d.get("project_id") != pid:
                    continue
                versions.setdefault(str(proj["entity_id"]), []).append(
                    dict(d, record_id=str(proj["entity_id"]), record_version=int(proj["version"])))
    out = []
    for rid, vs in versions.items():
        vs.sort(key=lambda x: x["record_version"])
        out += [v for v in vs if v.get("outcome") != PENDING]
        if vs[-1].get("outcome") == PENDING:
            out.append(vs[-1])
    return sorted(out, key=lambda x: (x["record_id"], x["record_version"], str(x.get("kind"))))


def _as_entry(d: Any) -> dict:
    return d.as_dict() if isinstance(d, OperatorDecision) else dict(thaw(d))


@dataclass(frozen=True)
class AuditBatch:
    """The frozen audit sample of one run batch (CR-0012 C3, E03): the population digest, the seed derived from the
    batch id and that digest (no caller-chosen seed) and the sampled decisions."""
    batch_id: str
    population_digest: str
    seed: str
    population: int
    sample: tuple[dict, ...]


def audit_sample(population: Any, *, batch_id: str, fraction: float | None = None,
                 minimum: int | None = None) -> AuditBatch:
    """C3: 10 % of every act the operator took in the batch, at least 3, or all when fewer. LEFT_OPEN entries are
    not operator acts (a human decided). The sample is reproducible from the batch id and the population alone."""
    if not isinstance(batch_id, str) or not batch_id.strip():
        raise ValueError("audit_sample: a batch id is required")
    audit = load_rule()["audit"]
    fraction = audit["sample_fraction"] if fraction is None else fraction
    minimum = audit["sample_minimum"] if minimum is None else minimum
    open_acts = sorted(str(_as_entry(d).get("record_id") or _as_entry(d).get("approval_id")) for d in population
                       if _as_entry(d).get("outcome") == PENDING)
    if open_acts:
        raise ValueError(f"audit_sample: unreconciled PENDING operator acts {open_acts}: reconcile the batch first (N06)")
    decided = sorted((_as_entry(d) for d in population if _as_entry(d).get("outcome") in AUDITED_OUTCOMES),
                     key=lambda x: (str(x.get("record_id") or x.get("approval_id")), x.get("kind"),
                                    str(x.get("record_version") or "")))
    pop_digest = record_digest(decided)
    seed = record_digest({"batch_id": batch_id, "population": pop_digest})
    n = min(len(decided), max(minimum, -(-len(decided) * fraction // 1)))
    return AuditBatch(batch_id, pop_digest, seed, len(decided), tuple(random.Random(seed).sample(decided, int(n))))


# ---- material disagreements (C3, E04)
RESOLUTION_FORMAT = "asmh-audit-resolution/1"
RESOLUTION_OUTCOMES = ("OPERATOR_UPHELD", "OPERATOR_OVERRULED")
# ---- owner audit completion (checkpoint 13 re-review N01, N02)
COMPLETION_FORMAT = "asmh-audit-completion/1"
AUDIT_VERDICTS = ("AGREE", "DISAGREE")


def _decision_id(x: Mapping[str, Any]) -> str:
    return str(x.get("record_id") or x.get("approval_id"))


def audit_sheet(batch: "AuditBatch", *, protocol_digest: str, register_digest: str) -> dict:
    """The unsigned audit sheet the evaluation service hands the owner: the batch's identity and digests and every
    sampled decision (id, record version, kind, outcome) with an empty verdict. The owner fills each verdict and
    signs it (tools/reviewer_cli.py audit-completion)."""
    return {"format_body": COMPLETION_FORMAT, "batch_id": batch.batch_id, "protocol_digest": protocol_digest,
            "register_digest": register_digest, "population_digest": batch.population_digest, "seed": batch.seed,
            "population": batch.population,
            "sampled": sorted(({"decision": _decision_id(x), "record_version": x.get("record_version"),
                                "kind": x.get("kind"), "outcome": x.get("outcome"), "verdict": None,
                                "material": False, "trials": [], "note": ""} for x in batch.sample),
                              key=lambda e: (e["decision"], str(e["record_version"]))),
            "auditor": None, "audited_at": None, "audit_minutes": None}


def completion_problems(body: Mapping[str, Any], batch: "AuditBatch", *, protocol_digest: str,
                        register_digest: str) -> list[str]:
    """Why a (signed) audit completion body does not cover exactly this batch (N01, N02); empty when it does."""
    out = []
    want = audit_sheet(batch, protocol_digest=protocol_digest, register_digest=register_digest)
    for k in ("format_body", "batch_id", "protocol_digest", "register_digest", "population_digest", "seed",
              "population"):
        if body.get(k) != want[k]:
            out.append(f"the audit completion's {k} is {body.get(k)!r}, not this batch's {want[k]!r}")
    got = body.get("sampled") if isinstance(body.get("sampled"), list) else []
    ids = lambda xs: [(e.get("decision"), e.get("record_version"), e.get("kind"), e.get("outcome")) for e in xs]  # noqa: E731
    if ids(got) != ids(want["sampled"]):
        out.append("the audit completion does not cover exactly the sampled decisions (id, version, kind, outcome)")
    for e in got:
        if e.get("verdict") not in AUDIT_VERDICTS:
            out.append(f"decision {e.get('decision')}: no audit verdict (AGREE or DISAGREE)")
        if not isinstance(e.get("material"), bool) or (e.get("verdict") == "AGREE" and e.get("material")):
            out.append(f"decision {e.get('decision')}: material is a boolean and only a disagreement is material")
        if not isinstance(e.get("trials"), list) or not all(isinstance(t, str) for t in e.get("trials")):
            out.append(f"decision {e.get('decision')}: trials is a list of trial ids")
    m = body.get("audit_minutes")
    if isinstance(m, bool) or not isinstance(m, (int, float)) or not math.isfinite(m) or m < 0:
        out.append("audit_minutes is a finite number >= 0 (the owner's own measured audit time)")
    if not body.get("audited_at") or not body.get("auditor"):
        out.append("the audit completion names its auditor and time")
    return out


@dataclass(frozen=True)
class AuditDisagreement:
    """The owner's audit disagrees with one operator decision, at one exact record version (M06). `trials`: the
    trials of the batch whose validity it affects."""
    batch_id: str
    decision: str                # record id of the operator decision
    trials: tuple[str, ...]
    material: bool
    note: str = ""
    decision_version: int | None = None

    @property
    def digest(self) -> str:
        return record_digest({"batch_id": self.batch_id, "decision": self.decision,
                              "decision_version": self.decision_version, "trials": sorted(self.trials),
                              "material": self.material, "note": self.note})


def resolution_body(dis: AuditDisagreement, *, outcome: str, revalidated_trials: Any, resolver: str,
                    resolved_at: str, affected_evidence: Mapping[str, str]) -> dict:
    """What the resolver signs: the exact disagreement (by digest) and decision version, the outcome, the evidence
    digest of every affected trial as the resolver judged it (M06), and, when the operator was overruled, the trials
    whose evidence was corrected or re-validated since."""
    return {"format_body": RESOLUTION_FORMAT, "disagreement": dis.digest, "batch_id": dis.batch_id,
            "decision": dis.decision, "decision_version": dis.decision_version, "outcome": outcome,
            "affected_evidence": {str(k): str(v) for k, v in sorted(affected_evidence.items())},
            "revalidated_trials": sorted(revalidated_trials), "resolver": resolver, "resolved_at": resolved_at}


_CLEARED = object()


@dataclass(frozen=True)
class AuditClearance:
    """Which trials of a batch may qualify after the owner's audit (E04). Built only by `audit_clearance`."""
    batch_id: str
    blocked_trials: frozenset[str]
    reasons: tuple[str, ...]
    protocol_digest: str = ""
    register_digest: str = ""
    population_digest: str = ""
    audit_minutes: float = 0.0
    completion_digest: str = ""
    digest: str = ""
    _seal: Any = field(default=None, repr=False, compare=False)

    @property
    def verified(self) -> bool:
        from asmh.evals.protocol import snapshot_intact
        return snapshot_intact(self, _CLEARED)      # CP15-02: sealed snapshot, re-checked where used


def audit_disagreements(completion_body: Mapping[str, Any]) -> list[AuditDisagreement]:
    """The disagreements the owner's signed audit completion records (never a caller's list)."""
    return [AuditDisagreement(str(completion_body["batch_id"]), str(e["decision"]), tuple(sorted(e.get("trials") or ())),
                              bool(e.get("material")), str(e.get("note") or ""), e.get("record_version"))
            for e in completion_body.get("sampled") or () if e.get("verdict") == "DISAGREE"]


def audit_clearance(batch: AuditBatch, completion: Mapping[str, Any] | None,
                    resolutions: Mapping[str, Mapping[str, Any]], trust: Any, *, protocol_digest: str,
                    register_digest: str, trials: Mapping[str, Mapping[str, Any]]) -> AuditClearance:
    """C3 / E04 / re-review N01-N02. A clearance exists only when the owner has audited the batch: an
    `asmh-audit-completion/1` record signed by an ACTIVE OWNER_APPROVER key whose body covers exactly this batch
    (batch id, protocol digest, final trial-register digest, population digest, seed, the sampled decision
    identities and a verdict for each, audit time and minutes). No audit is never an audit without disagreement:
    without a valid completion this raises. The disagreements come from that signed record only. Every MATERIAL
    disagreement blocks its trials until a resolution record signed by an OWNER_APPROVER names that exact
    disagreement (by digest): OPERATOR_UPHELD clears them; OPERATOR_OVERRULED clears only the trials it names as
    re-validated. The clearance carries the digests it was made for; the result resolver re-checks them.

    Scope (re-review M06): `trials` maps every trial id of the batch to {project_id, evidence (digest of its signed
    execution record)}. A material disagreement must name trials of this batch, including the trial of the project
    the decision was made in; an empty, unknown or incomplete scope fails closed and blocks EVERY trial of the
    batch. A resolution binds the disagreement's decision version and the evidence digest of each affected trial;
    evidence changed since the resolution keeps its trials blocked."""
    from asmh.evals.reviewers import OWNER_APPROVER
    c = thaw(completion) if isinstance(completion, Mapping) else None
    if c is None or c.get("format") != COMPLETION_FORMAT:
        raise PolicyDenied("no owner audit completion record for this batch (N01: no audit is not a clean audit)")
    cbody, signer, sig = c.get("body") or {}, c.get("signer") or {}, c.get("signature")
    bad = completion_problems(cbody, batch, protocol_digest=protocol_digest, register_digest=register_digest)
    if bad:
        raise PolicyDenied("audit completion refused: " + "; ".join(bad))
    if cbody.get("auditor") != signer.get("identity"):
        raise PolicyDenied("audit completion: the signer is not the auditor the record names")
    trust.verify(signer.get("identity"), OWNER_APPROVER, signer.get("key_id"), cbody, sig, "audit completion")
    blocked: set[str] = set()
    reasons = []
    by_decision = {(_decision_id(x), x.get("record_version")): x.get("project_id") for x in batch.sample}
    for dis in audit_disagreements(cbody):
        if dis.batch_id != batch.batch_id:
            raise ValueError(f"disagreement {dis.decision} belongs to batch {dis.batch_id}, not {batch.batch_id}")
        if not dis.material:
            continue
        owner = {t for t, v in trials.items() if v.get("project_id") and v.get("project_id") == by_decision.get(
            (dis.decision, dis.decision_version))}
        if not dis.trials or not set(dis.trials) <= set(trials) or not owner & set(dis.trials):
            reasons.append(f"{dis.decision}: the disagreement's trial scope {list(dis.trials)} is missing, unknown or "
                           f"leaves out the trial of the decision's own project {sorted(owner)}: every trial blocked")
            blocked |= set(trials)
            continue
        rec = resolutions.get(dis.digest)
        why = None
        try:
            r = thaw(rec) if isinstance(rec, Mapping) else None
            if r is None:
                raise PermissionError("no resolution record")
            body, signer = r.get("body") or {}, r.get("signer") or {}
            if r.get("format") != RESOLUTION_FORMAT or body.get("format_body") != RESOLUTION_FORMAT:
                raise PermissionError("not an audit resolution record")
            if body.get("disagreement") != dis.digest or body.get("batch_id") != dis.batch_id \
                    or body.get("decision") != dis.decision or body.get("decision_version") != dis.decision_version:
                raise PermissionError("the resolution names another disagreement or decision version")
            affected = body.get("affected_evidence") if isinstance(body.get("affected_evidence"), Mapping) else {}
            if sorted(affected) != sorted(dis.trials):
                raise PermissionError("the resolution does not bind the evidence of exactly the affected trials")
            changed = sorted(t for t in dis.trials if affected.get(t) != (trials.get(t) or {}).get("evidence"))
            if changed:
                raise PermissionError(f"the evidence of trials {changed} changed after the resolution")
            if body.get("outcome") not in RESOLUTION_OUTCOMES or not body.get("resolved_at"):
                raise PermissionError("malformed resolution")
            if body.get("resolver") != signer.get("identity"):
                raise PermissionError("the signer is not the resolver the record names")
            trust.verify(signer.get("identity"), OWNER_APPROVER, signer.get("key_id"), body, r.get("signature"),
                         "audit resolution")
            if body["outcome"] == "OPERATOR_OVERRULED":
                still = set(dis.trials) - set(body.get("revalidated_trials") or ())
                if still:
                    why = f"overruled; trials not re-validated: {sorted(still)}"
                    blocked |= still
            continue
        except (PermissionError, AsmhError, ValueError) as e:
            why = str(e)
        finally:
            if why:
                reasons.append(f"{dis.decision}: {why}")
        blocked |= set(dis.trials)
    from asmh.evals.protocol import seal_snapshot
    return seal_snapshot(AuditClearance(batch.batch_id, frozenset(blocked), tuple(reasons),
                                        protocol_digest=protocol_digest, register_digest=register_digest,
                                        population_digest=batch.population_digest,
                                        audit_minutes=float(cbody["audit_minutes"]),
                                        completion_digest=record_digest(cbody)), _CLEARED)


def operator_report(population: Any, *, audit: AuditBatch, clearance: AuditClearance,
                    human_review_rate: float) -> dict:
    """C4: every operator act by kind and outcome (E02: all OUTCOMES, never a KeyError on SUBMIT or REGISTER), the
    owner's audit sample and its cost, and the trials the audit blocks (C3)."""
    if not clearance.verified or clearance.batch_id != audit.batch_id \
            or clearance.population_digest != audit.population_digest:
        raise ValueError("operator_report needs the audit clearance of the same batch and population")
    audit_minutes = clearance.audit_minutes                 # N05: the owner's signed audit minutes, not a caller's
    by: dict[str, dict[str, int]] = {}
    for e in map(_as_entry, population):
        if e.get("outcome") not in OUTCOMES:
            raise ValueError(f"unknown operator outcome {e.get('outcome')!r}")
        by.setdefault(str(e.get("kind")), dict.fromkeys(OUTCOMES, 0))[e["outcome"]] += 1
    return {"operator": dict(OPERATOR), "rule_digest": rule_digest(), "decisions": by,
            "denied_checks": [e for e in map(_as_entry, population) if e.get("outcome") == "DENY"],
            "audit": {"batch_id": audit.batch_id, "population": audit.population,
                      "population_digest": audit.population_digest, "seed": audit.seed,
                      "sampled": [x.get("record_id") or x.get("approval_id") for x in audit.sample]},
            "audit_minutes": audit_minutes, "audit_cost_usd": round(audit_minutes / 60.0 * human_review_rate, 2),
            "qualification_blocked_for": sorted(clearance.blocked_trials),
            "blocking_reasons": list(clearance.reasons),
            "statement": "Arm F's human steps in these trials were decided by the frozen CR-0012 rule, not by human "
                         "judgment: the results do not measure the value of human review."}


__all__ = ["approved_rule_problem", "open_test_questions", "signed_scope", "store_rule_checks", "AUDIT_VERDICTS", "COMPLETION_FORMAT", "audit_disagreements", "audit_sheet", "completion_problems",
           "AUDITED_OUTCOMES", "AuditBatch", "AuditClearance", "AuditDisagreement", "DECISION_RECORD", "DESIGN_RECORD",
           "EvaluationOperator", "OPERATOR", "OUTCOMES", "OperatorDecision", "RESOLUTION_FORMAT", "RuleCheck",
           "TRIAL_RUNNER", "allowed_pairs", "audit_clearance", "audit_sample", "decision_population", "load_rule",
           "operator_report", "resolution_body", "rule_digest"]
