"""The five comparison-arm mechanisms of the vertical-slice protocol (asmh/evals/contracts/vertical-slice-protocol.yaml
arms A-E; LLD C17.10 and C17.14; FR-EV-13, FR-EV-17, FR-EV-20; checkpoint 21, owner decision 2026-12-17 14:13 UTC).

    A  STANDALONE    StandaloneAgent      one coding-agent session on the request.
    B  SPEC_DRIVEN   SpecDrivenAgent      Spec Kit style: specify -> plan -> tasks -> implement, each phase one
                                          session on the same workspace, guided by the documents the earlier phases
                                          wrote (specs/spec.md, specs/plan.md, specs/tasks.md).
    C  BEST_OF_N     BestOfN              independent samples of A, each in its own fresh workspace, until the matched
                                          budget is spent (at least `samples`, at most `max_samples`); the candidate
                                          is chosen from HARNESS-VISIBLE feedback only (the task's visible tests run in
                                          each sample's sandbox): hidden grading does not exist until after selection.
    D  REFINEMENT    SequentialRefinement A, then rounds on the same workspace: the visible tests run and their output
                                          is given back to the agent, until the matched budget or `max_rounds` ends.
    E  MINIMAL_HOH   MinimalHoH           a planner session (PLAN.md), a developer session, and an independent QA
                                          session on a COPY of the product (its own checks, a PASS/FAIL verdict with
                                          findings); a failed verdict gets bounded developer rework (`qa_rounds`).

F (full ASMH) and every F-minus ablation run on the composed control plane, never here.

Owner condition 2: nothing here uses ASMH's optimisable orchestration, planning, recovery or context management (no
import of asmh.sched, asmh.context, asmh.router, the conductor or C's stage adapters; tests/dev/test_cp21_arms_
mechanisms.py checks the import graph). The only planning and QA is what baseline E is defined to have. Every
session runs through asmh.evals.arm_runner on the shared mandatory controls; a mechanism sees only its
MechanismContext (no grader, no suite, no protected material, no model or control setting).

Identity (owner condition 4): `MECHANISM_KIND` is what a class executes; `settings()` is what an instance runs with;
asmh.evals.arms derives the arm's configuration identity from both and from the source of this module and of the
session runtime (IMPLEMENTATION_SOURCES).
"""
from __future__ import annotations

from typing import Any

from asmh.core.api import ValidationError
from asmh.evals.arm_runner import MechanismContext, MechanismOutcome

SOURCES = ("asmh.evals.arm_mechanisms", "asmh.evals.arm_runner", "asmh.evals.arm_guest", "asmh.evals.arm_isolation")

AGENT_SYSTEM = (
    "You are a coding agent working alone in a git repository (your current directory). Use the tools to read, "
    "write and run code. The repository's visible tests are run by run_tests. There is no network. When the work "
    "is complete, reply with a short summary and no tool call.")
SPEC_SYSTEM = (
    "You are a spec-driven coding agent (Spec Kit style). You work in phases; each phase writes its document under "
    "specs/ before any code is written, and later phases follow the earlier documents. There is no network. End each "
    "phase with a short summary and no tool call.")
SPEC_PHASES = {
    "specify": "Phase SPECIFY. Write specs/spec.md: the user-visible requirements and acceptance criteria of this "
               "request, nothing about implementation.\n\nRequest:\n{request}",
    "plan": "Phase PLAN. Read specs/spec.md and write specs/plan.md: the technical plan (structure, interfaces, data, "
            "tests) that satisfies it.\n\nRequest:\n{request}",
    "tasks": "Phase TASKS. Read specs/spec.md and specs/plan.md and write specs/tasks.md: an ordered list of small "
             "implementation tasks, each naming its files and its test.\n\nRequest:\n{request}",
    "implement": "Phase IMPLEMENT. Implement specs/tasks.md in order, following specs/plan.md, until every "
                 "acceptance criterion of specs/spec.md holds and the visible tests pass.\n\nRequest:\n{request}",
}
REFINE_PROMPT = (
    "Continue the work on this request in the same repository.\n\nRequest:\n{request}\n\nThe visible tests were run "
    "on your current work. Result: {verdict}. Output:\n{output}\n\nFix what fails; if everything passes, review the "
    "work against the request and improve what is missing or fragile.")
PLANNER_SYSTEM = (
    "You are the planner of a three-person team (planner, developer, QA). Read the repository and write PLAN.md: the "
    "steps the developer should take to satisfy the request, with the acceptance checks for each. Do not write "
    "product code. There is no network. End with a short summary and no tool call.")
DEVELOPER_SYSTEM = (
    "You are the developer of a three-person team (planner, developer, QA). Implement the request following "
    "PLAN.md. There is no network. When done, reply with a short summary and no tool call.")
QA_SYSTEM = (
    "You are the independent QA of a three-person team. You did not write this code and you cannot change the "
    "product: you work on a copy, and the only files you can write are under outputs/. Write your own checks of the "
    "request under outputs/, run them (and the visible tests), and end with exactly one line 'VERDICT: PASS' or "
    "'VERDICT: FAIL' followed by your findings.")
REWORK_PROMPT = (
    "Independent QA found problems in your implementation of this request.\n\nRequest:\n{request}\n\nQA findings:\n"
    "{findings}\n\nFix them, following PLAN.md.")

VISIBLE_SELECTORS = ("visible_tests",)       # best-of-N: harness-visible feedback only (owner condition 6)


def _positive_int(name: str, v: Any, lo: int = 1) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or v < lo:
        raise ValidationError(f"{name} must be an integer >= {lo}")
    return v


def _share(name: str, v: Any) -> float:
    if not isinstance(v, (int, float)) or isinstance(v, bool) or not 0 < v < 1:
        raise ValidationError(f"{name} must be a fraction in (0, 1)")
    return float(v)


class StandaloneAgent:
    """Arm A: one coding-agent session on the request, with the whole allocation."""
    MECHANISM_KIND = "STANDALONE"
    IMPLEMENTATION_SOURCES = SOURCES

    def settings(self) -> dict[str, Any]:
        return {"sessions": 1, "system": "AGENT_SYSTEM"}

    def execute(self, ctx: MechanismContext) -> MechanismOutcome:
        ws = ctx.start_workspace()
        r = ctx.session(role="developer", system=AGENT_SYSTEM, prompt=ctx.request, budget_usd=ctx.remaining_usd(),
                        workspace=ws)
        return MechanismOutcome(ws, {"sessions": [r.key], "outcome": r.outcome})


class SpecDrivenAgent:
    """Arm B: specify, plan, tasks, implement; each phase a session on the same workspace."""
    MECHANISM_KIND = "SPEC_DRIVEN"
    IMPLEMENTATION_SOURCES = SOURCES

    def __init__(self, *, document_phase_share: float = 0.1):
        self.document_phase_share = _share("document_phase_share", document_phase_share)
        if self.document_phase_share * 3 >= 1:
            raise ValidationError("the three document phases must leave budget for implement")

    def settings(self) -> dict[str, Any]:
        return {"phases": list(SPEC_PHASES), "document_phase_share": self.document_phase_share,
                "system": "SPEC_SYSTEM"}

    def execute(self, ctx: MechanismContext) -> MechanismOutcome:
        ws = ctx.start_workspace()
        total, keys = ctx.remaining_usd(), []
        for phase, prompt in SPEC_PHASES.items():
            cap = ctx.remaining_usd() if phase == "implement" else total * self.document_phase_share
            r = ctx.session(role=f"spec_{phase}", system=SPEC_SYSTEM, prompt=prompt.format(request=ctx.request),
                            budget_usd=cap, workspace=ws)
            keys.append({"phase": phase, "session": r.key, "outcome": r.outcome})
            if r.outcome == "BUDGET_EXHAUSTED" and ctx.remaining_usd() < ctx.call_floor_usd():
                break
        return MechanismOutcome(ws, {"phases": keys})


class BestOfN:
    """Arm C: independent samples of A at the matched budget; selection by visible feedback only."""
    MECHANISM_KIND = "BEST_OF_N"
    IMPLEMENTATION_SOURCES = SOURCES

    def __init__(self, *, samples: int = 4, max_samples: int = 16, select_by: str = "visible_tests"):
        self.samples = _positive_int("samples", samples, 2)
        self.max_samples = _positive_int("max_samples", max_samples, self.samples)
        if select_by not in VISIBLE_SELECTORS:
            raise ValidationError(f"best-of-N selects by harness-visible feedback only {VISIBLE_SELECTORS}, never "
                                  f"{select_by!r} (owner condition 6)")
        self.select_by = select_by

    def settings(self) -> dict[str, Any]:
        return {"samples": self.samples, "max_samples": self.max_samples, "select_by": self.select_by,
                "system": "AGENT_SYSTEM"}

    def execute(self, ctx: MechanismContext) -> MechanismOutcome:
        drawn: list[tuple[Any, Any]] = []
        while len(drawn) < self.max_samples and ctx.remaining_usd() >= ctx.call_floor_usd():
            cap = ctx.remaining_usd() / max(self.samples - len(drawn), 1)
            if cap < ctx.call_floor_usd():
                cap = ctx.remaining_usd()
            ws = ctx.start_workspace()
            r = ctx.session(role="developer", system=AGENT_SYSTEM, prompt=ctx.request, budget_usd=cap, workspace=ws,
                            feedback=True)
            drawn.append((ws, r))
        if not drawn:
            return MechanismOutcome(None, {"samples": [], "selected": None})
        index, why = select_visible([r.visible for _ws, r in drawn])
        record = {"samples": [{"session": r.key, "outcome": r.outcome, "spent_usd": r.spent_usd,
                               "visible": None if r.visible is None else r.visible.as_dict()} for _ws, r in drawn],
                  "selected": drawn[index][1].key, "selected_index": index, "selection": why}
        ctx.note(best_of_n_selection=record["selection"], selected=record["selected"])
        return MechanismOutcome(drawn[index][0], record)


def select_visible(feedback: list[Any]) -> tuple[int, str]:
    """The best-of-N choice from harness-visible feedback alone: the first sample whose visible tests passed, else the
    first sample. Its only input is the list of VisibleFeedback (no grade, no criterion, no suite)."""
    for i, f in enumerate(feedback):
        if f is not None and f.passed:
            return i, f"first sample whose visible tests passed (sample {i + 1} of {len(feedback)})"
    return 0, "no sample passed its visible tests: the first sample"


class SequentialRefinement:
    """Arm D: A, then rounds with the visible tests' output given back, on the same workspace."""
    MECHANISM_KIND = "REFINEMENT"
    IMPLEMENTATION_SOURCES = SOURCES

    def __init__(self, *, max_rounds: int = 8, feedback: str = "visible_tests"):
        self.max_rounds = _positive_int("max_rounds", max_rounds)
        if feedback not in VISIBLE_SELECTORS:
            raise ValidationError(f"refinement feeds back harness-visible feedback only {VISIBLE_SELECTORS}")
        self.feedback = feedback

    def settings(self) -> dict[str, Any]:
        return {"max_rounds": self.max_rounds, "feedback": self.feedback, "system": "AGENT_SYSTEM"}

    def execute(self, ctx: MechanismContext) -> MechanismOutcome:
        ws = ctx.start_workspace()
        rounds = []
        r = ctx.session(role="developer", system=AGENT_SYSTEM, prompt=ctx.request,
                        budget_usd=ctx.remaining_usd() / (self.max_rounds + 1), workspace=ws, feedback=True)
        rounds.append({"round": 0, "session": r.key, "outcome": r.outcome,
                       "visible": None if r.visible is None else r.visible.as_dict()})
        for k in range(1, self.max_rounds + 1):
            if ctx.remaining_usd() < ctx.call_floor_usd():
                break
            v = r.visible
            prompt = REFINE_PROMPT.format(request=ctx.request,
                                          verdict="PASS" if v is not None and v.passed else "FAIL",
                                          output=(v.output if v is not None else "(not run)")[-3000:])
            cap = ctx.remaining_usd() / (self.max_rounds + 1 - k)
            r = ctx.session(role="developer", system=AGENT_SYSTEM, prompt=prompt, budget_usd=cap, workspace=ws,
                            feedback=True)
            rounds.append({"round": k, "session": r.key, "outcome": r.outcome,
                           "visible": None if r.visible is None else r.visible.as_dict()})
        return MechanismOutcome(ws, {"rounds": rounds})


class MinimalHoH:
    """Arm E: planner, single developer, independent QA on a copy, bounded rework."""
    MECHANISM_KIND = "MINIMAL_HOH"
    IMPLEMENTATION_SOURCES = SOURCES

    def __init__(self, *, planner_share: float = 0.15, qa_share: float = 0.15, qa_rounds: int = 1):
        self.planner_share = _share("planner_share", planner_share)
        self.qa_share = _share("qa_share", qa_share)
        self.qa_rounds = _positive_int("qa_rounds", qa_rounds)
        if self.planner_share + self.qa_share * (self.qa_rounds + 1) >= 1:
            raise ValidationError("planner and QA shares must leave budget for the developer")

    def settings(self) -> dict[str, Any]:
        return {"planner_share": self.planner_share, "qa_share": self.qa_share, "qa_rounds": self.qa_rounds,
                "roles": ["planner", "developer", "qa"]}

    def execute(self, ctx: MechanismContext) -> MechanismOutcome:
        total = ctx.remaining_usd()
        qa_reserve = total * self.qa_share * (self.qa_rounds + 1)
        ws = ctx.start_workspace()
        steps = []
        p = ctx.session(role="planner", system=PLANNER_SYSTEM, prompt=ctx.request,
                        budget_usd=total * self.planner_share, workspace=ws)
        steps.append({"role": "planner", "session": p.key, "outcome": p.outcome})
        dev_cap = max(ctx.remaining_usd() - qa_reserve, 0.0) / (self.qa_rounds + 1)
        d = ctx.session(role="developer", system=DEVELOPER_SYSTEM, prompt=ctx.request, budget_usd=dev_cap,
                        workspace=ws)
        steps.append({"role": "developer", "session": d.key, "outcome": d.outcome})
        verdict = None
        for k in range(self.qa_rounds + 1):
            qa_ws = ctx.copy_workspace(ws)                       # QA never changes the product
            q = ctx.session(role="qa", system=QA_SYSTEM, prompt=ctx.request, budget_usd=total * self.qa_share,
                            workspace=qa_ws, feedback=True)
            verdict = qa_verdict(q.final_text)
            steps.append({"role": "qa", "session": q.key, "outcome": q.outcome, "verdict": verdict})
            if verdict == "PASS" or k == self.qa_rounds or ctx.remaining_usd() < ctx.call_floor_usd():
                break
            cap = max(ctx.remaining_usd() - total * self.qa_share, 0.0)
            d = ctx.session(role="developer", system=DEVELOPER_SYSTEM,
                            prompt=REWORK_PROMPT.format(request=ctx.request, findings=q.final_text[-3000:]),
                            budget_usd=cap, workspace=ws)
            steps.append({"role": "developer", "session": d.key, "outcome": d.outcome, "rework": k + 1})
        return MechanismOutcome(ws, {"steps": steps, "qa_verdict": verdict})


def qa_verdict(text: str) -> str:
    for line in reversed((text or "").splitlines()):
        s = line.strip().upper()
        if s.startswith("VERDICT:"):
            return "PASS" if s.split(":", 1)[1].strip().startswith("PASS") else "FAIL"
    return "NONE"


MECHANISMS: dict[str, type] = {"STANDALONE": StandaloneAgent, "SPEC_DRIVEN": SpecDrivenAgent, "BEST_OF_N": BestOfN,
                               "REFINEMENT": SequentialRefinement, "MINIMAL_HOH": MinimalHoH}


def arm_mechanism(composed: Any, model: Any) -> Any:
    """The ArmMechanism of a composed comparison mechanism: kind from its class, settings from the instance, and the
    shared model configuration (the same for every arm; mechanisms cannot change it)."""
    from asmh.evals.arms import ArmMechanism
    kind = getattr(type(composed), "MECHANISM_KIND", None)
    settings = dict(composed.settings())
    if "model" in settings:
        raise ValidationError("a mechanism cannot set the model configuration (C17.3)")
    return ArmMechanism(kind, composed, {**settings, "model": model.identity()}, frozenset(settings))


__all__ = ["MECHANISMS", "BestOfN", "MinimalHoH", "SequentialRefinement", "SpecDrivenAgent", "StandaloneAgent",
           "arm_mechanism", "qa_verdict", "select_visible"]
