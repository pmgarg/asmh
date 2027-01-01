"""Control-plane guard predicates (S1.16.1; FR-SM-12; LLD C02.13; K2 guard-predicates.yaml).

Each predicate is evaluated by the TransitionEngine inside the committing transaction (TOCTOU rule, INV-16): it reads
only the ReadView of that transaction and never caches anything across transactions. A port that is not composed
fails closed (the predicate answers False with the reason), never True.

Predicates here (semantics ported from the reference kernel `asmh_ref.predicates`, the implementation the registry
names):

* owner_action (P17, Q05, AUTHORISATION): the actor is the authenticated human of this command (`session` set by
  the API after verifying the human token), registered in the directory and holding the owner role.
* suspension_resolved (T11, T22): by the recorded suspension reason. BUDGET_EXHAUSTED: the project and the
  suspended run's own account (under the task's current budget) can take a first call again (budget raised), and
  at least the reservation that was refused (`suspension_need`, real-model run 13).
  CONSULTATION / ASK: a GRANTED, current ASK approval bound to the task. Any other reason (loop detected, verification limitation, ...): the K2 trigger is `human.resume`, so an
  authenticated human holding owner or operator (K4 tasks:resume), or the owner's current GRANT of the ESCALATION that
  this suspension raised (trigger approval.granted, SW3-02). Unknown / unrecorded reason: refused.
* new_version_approved (Q04): an APPROVED requirement whose `supersedes` names this one.
* research_required / no_research_required (P03, P04, P08): the C09.1 depth selector, derived from controller-held
  records only (`research_depth`).
* redesign_needed (P09), system_verification_failed (P11): TRIGGER_FACTs. Only a service identity (the control plane
  or a controller) may state them; an agent or a human never does. P11 (CP20-02 residual) also re-reads the stated
  system record through the `system_failure` port: the latest FAIL of the current system request, diagnosed with the
  stated repairable class, and not already routed (fail closed without the port).
* change_request_accepted (P15): the project's change request is recorded and was accepted by an owner.
* system_evidence_current (P12): CURRENT system-level verification evidence exists and all of it PASS (port).
* runtime_manifest_current (P12): an ACTIVE application runtime manifest bound to the current requirements (port,
  D's RuntimeManifestRegistry at the composition root).
* retirement_complete (P18): every retirement step has CURRENT, signed PASS evidence of the project's retirement
  OPERATIONS task (port).
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import (AsmhError, GuardContext, ReadView, budget_amounts, quotas, budget_resume_headroom as resume_headroom,
                           thaw)
from asmh.sched.budget import first_call

ApprovalOk = Callable[[GuardContext, str], Any]        # (ctx on the subject, approval kind) -> bool | (bool, why)

REPAIRABLE = frozenset({"TEST_ASSERTION", "COMPILE_ERROR", "INTERFACE_MISMATCH", "PASS_TO_PASS_BROKEN",
                        "PERFORMANCE_TARGET_MISSED"})
RETIREMENT_STEPS = ("deletion_proof", "credentials_revoked")      # reference kernel Kernel.RETIREMENT_STEPS
RESUME_ROLES = frozenset({"owner", "operator"})                   # K4 POST .../tasks/{id}:resume
APPROVAL_REASONS = frozenset({"CONSULTATION", "ASK", "APPROVAL_REQUIRED", "approval.ask", "consultation"})
BUDGET_REASONS = frozenset({"BUDGET_EXHAUSTED", "budget.exhausted"})


def _r(ok: Any, why: str) -> tuple[bool, str]:
    return (ok is True, "" if ok is True else why)


def _verdict(res: Any) -> tuple[bool, str]:
    if isinstance(res, tuple):
        return res[0] is True, str(res[1]) if len(res) > 1 else ""
    return res is True, ""


def _of_project(view: ReadView, entity_type: str, project_id: str) -> list:
    return [p for p in view.projections(entity_type) if p.data.get("project_id") == project_id]


def _project_id(ctx: GuardContext) -> str:
    if ctx.machine == "project":
        return ctx.entity.entity_id
    pid = ctx.entity.data.get("project_id")
    return pid if isinstance(pid, str) else ctx.command.project_id


def _human_session(ctx: GuardContext, directory: Any) -> tuple[str | None, str]:
    """The authenticated human of this command, or (None, why)."""
    actor = ctx.command.actor or {}
    who = actor.get("id")
    if actor.get("kind") != "human" or not (ctx.command.guard_inputs or {}).get("session"):
        return None, "no authenticated human session for this command"
    if directory is None:
        return None, "no principal directory composed (fail closed)"
    if not directory.is_human(who):
        return None, f"{who} is not a registered human principal"
    return who, ""


# ------------------------------------------------------------------------------------------------ depth selector
def research_depth(view: ReadView, project_id: str, *, discovery_approved: Callable[[], bool],
                   brownfield_verified: Callable[[Mapping[str, Any]], bool] | None = None,
                   owner_tags: frozenset[str] = frozenset()) -> tuple[int, str]:
    """C09.1, first matching rule wins, from controller-held records only (never an agent field):
    3: an APPROVED requirement is paper-based (a source locator of kind EQUATION or ALGORITHM) or
       the owner tagged one NOVEL_ALGORITHM (`owner_tags`: the tags of the owner's signed research decision);
    2: new product (no verified brownfield baseline in the DISCOVERY-approved report), technical feasibility RISKY or
       UNKNOWN, research_needed non-empty, or the owner tagged one MAJOR;
    1: an APPROVED requirement depends on an approved-stack gap (not modelled by the reference kernel either);
    0: otherwise.
    The discovery report counts only while the owner's DISCOVERY approval of it is current; without one, the
    project is treated as a new product (level 2: more research, never less). A brownfield baseline counts only if
    `brownfield_verified` (the repository index at that commit) confirms it; no port = not verified."""
    reqs = [r for r in _of_project(view, "requirement", project_id) if r.state == "APPROVED"]
    for r in reqs:
        for sr in r.data.get("source_refs") or ():
            if isinstance(sr, Mapping) and sr.get("kind") in ("EQUATION", "ALGORITHM"):
                return 3, "paper_based_requirement"
    if "NOVEL_ALGORITHM" in owner_tags:
        return 3, "novel_algorithm"
    pj = view.projection("project", project_id)
    report = thaw(pj.data.get("discovery_report")) if pj is not None else None
    if not isinstance(report, Mapping) or not discovery_approved():
        return 2, "new_product"
    bb = report.get("brownfield_baseline") or {}
    verified = bool(bb) and brownfield_verified is not None and brownfield_verified(bb) is True
    if not verified:
        return 2, "new_product"
    feas = report.get("feasibility") or {}
    if feas.get("technical") in ("RISKY", "UNKNOWN") or feas.get("research_needed"):
        return 2, "feasibility"
    if "MAJOR" in owner_tags:
        return 2, "major_decision"
    return 0, "otherwise"


class ControlPredicates:
    """Ports (all optional; absent = fail closed):
    directory            B's principal Directory (is_human, human_roles)
    approval_ok          (ctx, kind) -> verdict of B's approval_current for that kind on ctx's subject
    brownfield_verified  (brownfield_baseline) -> bool: the repository index confirms the baseline commit
    system_evidence      (view, project_id) -> list of outcomes of CURRENT system-level evidence
    runtime_manifest     (view, project_id) -> bool | (bool, why): an ACTIVE manifest bound to current requirements
    retirement_evidence  (view, project_id, task_ids) -> set of steps with CURRENT signed PASS evidence
    research_tags        (view, project_id) -> the owner's tags {requirement id: tags} on the project's APPROVED requirements
    system_failure       (view, project_id) -> D's system_failure: the latest FAIL of the current system request with
                         its diagnosed repairable class, or None (P11, CP20-02 residual)"""

    def __init__(self, *, directory: Any = None, approval_ok: ApprovalOk | None = None,
                 brownfield_verified: Callable[[Mapping[str, Any]], bool] | None = None,
                 system_evidence: Callable[[ReadView, str], Iterable[str]] | None = None,
                 runtime_manifest: Callable[[ReadView, str], Any] | None = None,
                 retirement_evidence: Callable[[ReadView, str, set], Iterable[str]] | None = None,
                 system_failure: Callable[[ReadView, str], Mapping[str, Any] | None] | None = None,
                 research_tags: Callable[[ReadView, str], Mapping[str, Iterable[str]]] | None = None):
        self.research_tags = research_tags or (lambda view, project_id: {})
        self.directory, self.approval_ok, self.brownfield_verified = directory, approval_ok, brownfield_verified
        self.system_evidence, self.runtime_manifest = system_evidence, runtime_manifest
        self.retirement_evidence = retirement_evidence
        self.system_failure = system_failure

    def predicates(self) -> dict[str, Callable[[GuardContext], Any]]:
        return {"owner_action": self.owner_action, "suspension_resolved": self.suspension_resolved,
                "new_version_approved": self.new_version_approved, "research_required": self.research_required,
                "no_research_required": self.no_research_required, "redesign_needed": self.redesign_needed,
                "system_verification_failed": self.system_verification_failed,
                "change_request_accepted": self.change_request_accepted,
                "system_evidence_current": self.system_evidence_current,
                "runtime_manifest_current": self.runtime_manifest_current,
                "retirement_complete": self.retirement_complete}

    # ------------------------------------------------------------------------------------------ authorisation
    def _roles_there(self, ctx: GuardContext, who: Any) -> frozenset[str]:
        """P7-IR07: what the person may do in the project of the entity, by the transaction's own view."""
        project = ctx.entity.entity_id if ctx.machine == "project" else ctx.entity.data.get("project_id") or ctx.command.project_id
        return quotas.roles_there(ctx.view, project, who, self.directory.human_roles(who))

    def owner_action(self, ctx: GuardContext):
        who, why = _human_session(ctx, self.directory)
        if who is None:
            return False, why
        return _r("owner" in self._roles_there(ctx, who),
                  f"{who} does not hold the owner role (only an authenticated owner may take this action)")

    def _approval(self, ctx: GuardContext, kind: str) -> tuple[bool, str]:
        if self.approval_ok is None:
            return False, f"no approval check composed for {kind} (fail closed)"
        try:
            return _verdict(self.approval_ok(ctx, kind))
        except AsmhError as exc:
            return False, exc.detail

    # ------------------------------------------------------------------------------------------ task
    def suspension_resolved(self, ctx: GuardContext):
        reason = ctx.entity.data.get("suspension_reason")
        if not isinstance(reason, str) or not reason:
            return False, "no suspension reason recorded: nothing says what would resolve it"
        if reason in BUDGET_REASONS:
            need = budget_amounts(ctx.entity.data.get("suspension_need") or {})   # the refused reservation
            floor = first_call(None)
            why = resume_headroom(ctx.view, ctx.entity, {d: max(floor[d], need[d]) for d in floor})
            return (not why), "budget not raised: " + "; ".join(why)
        if reason in APPROVAL_REASONS:
            asked = sorted(c for c, r in (thaw(ctx.entity.data).get("consultations") or {}).items() if r.get("blocking")
                           and r.get("status") == "OPEN" and not r.get("recovery"))
            if asked:                  # RUN-05: a grant alone says yes to nothing: the question needs one of its options
                return False, (f"the owner has not answered the question {asked[0]} the run is suspended for (owner operation "
                               "CONSULTATION / answer)")
            ok, why = self._approval(ctx, "ASK")
            return ok, why or "ASK approval not granted"
        who, why = _human_session(ctx, self.directory)
        if who is None:
            # SW3-02: every T07 asks the owner (escalation.create); their GRANT of exactly THIS suspension's escalation
            # is the resume (K2 T11/T22 trigger approval.granted). B's approval_current: a grant of an earlier stop, of
            # changed task facts, denied, revoked or run out does not count.
            ok, _ = self._approval(ctx, "ESCALATION")
            return ok, "" if ok else (f"suspension {reason} is resolved by a human resume ({why}) or the owner's grant "
                                      "of its escalation")
        roles = self._roles_there(ctx, who)
        return _r(bool(RESUME_ROLES & roles), f"{who} may not resume a task (needs owner or operator)")

    # ------------------------------------------------------------------------------------------ requirement
    @staticmethod
    def new_version_approved(ctx: GuardContext):
        rid = ctx.entity.entity_id
        newer = [r.entity_id for r in ctx.view.projections("requirement")
                 if r.state == "APPROVED" and r.entity_id != rid and _supersedes(r.data) == rid]
        return _r(bool(newer), "no APPROVED requirement supersedes this version")

    # ------------------------------------------------------------------------------------------ project
    def _depth(self, ctx: GuardContext) -> tuple[int, str]:
        pid = _project_id(ctx)
        pj = ctx.view.projection("project", pid)

        def approved() -> bool:
            if pj is None:
                return False
            return self._approval(replace(ctx, machine="project", entity=pj, arg="DISCOVERY"), "DISCOVERY")[0]
        verified = self.brownfield_verified
        if getattr(verified, "needs_view", False):       # phase 2: the repository index record, read in this view
            verified = (lambda bb, port=verified: port(ctx.view, pid, bb))
        return research_depth(ctx.view, pid, discovery_approved=approved, brownfield_verified=verified,
                              owner_tags=frozenset(t for ts in self.research_tags(ctx.view, pid).values() for t in ts))

    def depth(self, ctx: GuardContext) -> tuple[int, str]:
        """The project-level depth P03/P04 decide with, for the phase 2 task-level selector (asmh.sched.phase2_research)."""
        return self._depth(ctx)

    def research_required(self, ctx: GuardContext):
        lvl, rule = self._depth(ctx)
        return _r(lvl >= 2, f"depth selector level {lvl} ({rule}) is below level 2")

    def no_research_required(self, ctx: GuardContext):
        lvl, rule = self._depth(ctx)
        return _r(lvl < 2, f"level {lvl} research required ({rule})")

    @staticmethod
    def _trigger_facts(ctx: GuardContext) -> tuple[Mapping[str, Any] | None, str]:
        actor = ctx.command.actor or {}
        if actor.get("kind") != "service":
            return None, "a trigger fact is stated only by the control plane or a controller, never by an agent or human"
        return ctx.command.guard_inputs or {}, ""

    def redesign_needed(self, ctx: GuardContext):
        facts, why = self._trigger_facts(ctx)
        if facts is None:
            return False, why
        if "design_gap" in facts:                       # CR-0066: read from the committed record, never from the stated fact
            from asmh.sched.phase2_adaptation import design_gap_problem
            why = design_gap_problem(ctx.view, ctx.entity.entity_id, facts["design_gap"])
            return why is None, why or ""
        return _r(facts.get("failure_class") == "ARCHITECTURAL_LIMIT" or facts.get("unimplementable_interface") is True,
                  "no architectural limit reported")

    def system_verification_failed(self, ctx: GuardContext):
        facts, why = self._trigger_facts(ctx)
        if facts is None:
            return False, why
        if not (facts.get("system_outcome") == "FAIL" and facts.get("failure_class") in REPAIRABLE):
            return False, "no repairable system failure"
        # CP20-02 residual: the stated failure is re-read from committed state, never taken from the command: it must be
        # the project's latest system verification, FAILED for the current system request, diagnosed (C13.10 rule
        # labels) with exactly the stated repairable class, and not already sent back once (P11's PLANNING task cites it)
        if self.system_failure is None:
            return False, "no system verification reader composed (fail closed)"
        pid = ctx.entity.entity_id
        f = self.system_failure(ctx.view, pid)
        if not f or f.get("record") != facts.get("system_record"):
            return False, (f"system verification {facts.get('system_record')!r} is not the project's latest failed "
                           f"one for its current system request")
        if f.get("failure_class") != facts.get("failure_class"):
            return False, (f"the controller diagnosed {f.get('failure_class')!r} "
                           f"({(f.get('diagnosis') or {}).get('recovery_class')}), not {facts.get('failure_class')!r}")
        from asmh.sched.project import system_failure_routed
        if system_failure_routed(ctx.view, pid, f["record"]):
            return False, f"system verification {f['record']} already sent the project back to IMPLEMENTATION"
        return True, ""

    def change_request_accepted(self, ctx: GuardContext):
        cr_id = ctx.entity.data.get("change_request")
        cr = ctx.view.projection("record:change_request", cr_id) if isinstance(cr_id, str) else None
        if cr is None:
            return False, "no change request recorded for the project"
        if cr.data.get("project_id") != ctx.entity.entity_id:
            return False, "the change request belongs to another project"
        by = cr.data.get("accepted_by")
        by = by.get("id") if isinstance(by, Mapping) else by
        if self.directory is None:
            return False, "no principal directory composed (fail closed)"
        return _r(isinstance(by, str) and self.directory.is_human(by) and "owner" in self._roles_there(ctx, by),
                  "the change request was not accepted by an owner")

    def system_evidence_current(self, ctx: GuardContext):
        if self.system_evidence is None:
            return False, "no system evidence source composed (fail closed)"
        outcomes = list(self.system_evidence(ctx.view, ctx.entity.entity_id))
        return _r(bool(outcomes) and all(o == "PASS" for o in outcomes), "no CURRENT PASS system evidence")

    def runtime_manifest_current(self, ctx: GuardContext):
        if self.runtime_manifest is None:
            return False, "no runtime manifest registry composed (fail closed)"
        ok, why = _verdict(self.runtime_manifest(ctx.view, ctx.entity.entity_id))
        return ok, why or "no current application runtime manifest covering every mandatory criterion"

    def retirement_complete(self, ctx: GuardContext):
        if self.retirement_evidence is None:
            return False, "no retirement evidence source composed (fail closed)"
        ops = {t.entity_id for t in _of_project(ctx.view, "task", ctx.entity.entity_id)
               if t.data.get("kind") == "OPERATIONS"}
        if not ops:
            return False, "no retirement OPERATIONS task"
        done = set(self.retirement_evidence(ctx.view, ctx.entity.entity_id, ops))
        missing = sorted(set(RETIREMENT_STEPS) - done)
        return _r(not missing, f"retirement records incomplete: missing {missing}")


def _supersedes(data: Mapping[str, Any]) -> str | None:
    s = data.get("supersedes")
    if isinstance(s, Mapping):
        s = s.get("id")
    return s if isinstance(s, str) else None


__all__ = ["APPROVAL_REASONS", "BUDGET_REASONS", "ControlPredicates", "REPAIRABLE", "RESUME_ROLES",
           "RETIREMENT_STEPS", "research_depth"]
