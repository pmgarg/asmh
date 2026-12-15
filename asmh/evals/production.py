"""The exclusive production path of a registered benchmark trial (checkpoint 17 review CP17-06; LLD C17.3, FR-EV-17).

One registered trial runs only along this path, in this order:

  authorize_qualified_trial -> execution eligibility -> TrialRegister.start -> the trial project (its evaluation
  data names the register start line) -> Conductor (authenticated protected-input resolution, the authority recheck
  derived from the verified authorization at every round, the qualified microVM runtime as its launcher) -> the
  committed state of the project (trial_state) -> the independent frozen grader -> the trusted execution record
  (execution_body, signed by the EVALUATION_SERVICE signer port) -> TrialRegister.finish.

The batch then closes with `seal` (the register head, signed by the same service), the owner's audit completion (the
owner signs it: never here) and `asmh.evals.results.resolve_batch` + `analyse` (qualified analysis).

Nothing on this path takes a caller's word for what ran: the execution context comes from the composed runtime
(`observed_execution`: the running checkout, the environment recomputed from the benchmark artefacts, the arm
configuration the runtime was composed from, the evaluation adapter's isolation and CURRENT composed qualification,
the project's budget cap), the outcome from the conductor's committed limits record, provenance, isolation, spend and
the verified product from the project's committed state, and the grading from the frozen grader the authorization
names. A trial that is not eligible is refused BEFORE its register start line, so it never occupies a slot or spends.

Keys: the signer is a port. The real EVALUATION_SERVICE key is read by the deployment from its protected credential
file; tests use synthetic keys only.
"""
from __future__ import annotations

import math
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, evaluation_of, thaw
from asmh.security.api import exposure_problems
from asmh.evals import protected_roots as roots_inventory
from asmh.evals.conductor import Conductor
from asmh.evals.results import (EXECUTION_FORMAT, HEAD_FORMAT, OUTCOMES_DONE, REQUIRED_ISOLATION,
                                authorize_qualified_trial, execution_body, execution_eligibility_problems,
                                no_product_problem, qa_manifest_problem, register_head_body, trial_state)

# Conductor outcomes that are infrastructure failures of the trial runner, not of the arm under test
INFRASTRUCTURE_OUTCOMES = frozenset({"INFRASTRUCTURE_FAILURE"})


def harness_candidate(root: str | Path) -> dict[str, str]:
    """The running harness checkout {commit, tree}, read from git at `root` (never configured)."""
    def git(*a: str) -> str:
        return subprocess.run(["git", *a], cwd=str(root), capture_output=True, text=True, check=True).stdout.strip()
    if git("status", "--porcelain", "--untracked-files=no"):
        raise PolicyDenied("the running harness checkout has local changes: it is no candidate (CP17-06)")
    return {"commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}")}


def project_budget_usd(cp: Any, project_id: str) -> float | None:
    """The project's committed budget cap (project.budget.cost_usd), which the plane's budget ledger enforces."""
    with cp.store.read() as u:
        p = u.projections.get("project", project_id)
    v = ((thaw(p.data) if p is not None else {}).get("budget") or {}).get("cost_usd")
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def observed_execution(*, runtime: Any, config_digest: str, candidate_of: Callable[[], Mapping[str, str]],
                       environment_digest_of: Callable[[], str], budget_of: Callable[[], float | None],
                       protected_roots_of: Callable[[], Mapping[str, Any]] | None = None
                       ) -> Callable[[], dict[str, Any]]:
    """`execution_of` for the conductor: what the composed runtime is about to execute on, observed each time it is
    asked. `runtime`: the evaluation PiTrial (C's; microVM runtime, composed qualification). `config_digest`: the arm
    configuration this runtime was composed from (the deployment's own, never the trial's records).
    `protected_roots_of()`: the deployment's protected-root inventory (CP18-05), re-read each time; its digest is
    observed, or None when it is missing or incomplete (never eligible)."""
    def roots() -> str | None:
        try:
            inv = protected_roots_of() if protected_roots_of is not None else None
        except (PolicyDenied, OSError):
            return None
        return roots_inventory.digest(inv) if inv is not None and not roots_inventory.problems(inv) else None

    def of() -> dict[str, Any]:
        adapter = runtime.adapter
        why = runtime.qualification_problem() if getattr(runtime, "require_qualification", False) \
            else "the runtime does not require a composed qualification"
        return {"harness_candidate": dict(candidate_of()), "environment_digest": environment_digest_of(),
                "config_digest": config_digest,
                "runtime": {"isolation": getattr(adapter, "isolation", None),
                            "evaluation": bool(getattr(runtime, "evaluation", False)),
                            "qualified": why is None and bool(getattr(runtime, "evaluation", False)),
                            "adapter_digest": adapter.declare()["adapter"]["digest"], "problem": why},
                "budget_usd": budget_of(), "protected_roots": roots()}
    return of


class QualifiedTrialRunner:
    """Runs the registered trials of one preregistered batch on one composed control plane (`cp`) and evaluation
    runtime, along the path in the module docstring.

    Ports: `protocol_of()` the current protocol; `trust_of()` the current reviewer key register; `review`,
    `qualifications` the owner's protocol approval and the verified slice qualifications; `preregistration` the
    verified preregistration; `register` the batch's bound TrialRegister; `runtime` the evaluation PiTrial (qualified
    in this composition, `evaluation=True`); `candidate_of()`, `environment_digest_of()` the running checkout and the
    environment recomputed from the benchmark artefacts; `config_digest_of(arm)` the configuration this deployment
    composed for the arm; `create_project(authorization, registration, budget_usd) -> project id` the plane's intake
    of the trial project (its evaluation data: trial, arm, protocol digest, registration; its budget);
    `protected_sources(project_id)` the authenticated sources of its protected-input declaration (C's
    declare_protected_inputs_from_records); `grader(task, candidate, suite) -> grading` the independent frozen grader;
    `sign(format, body) -> record` the EVALUATION_SERVICE signer; `costs_of(project_id) -> {infra_usd, optimisation_usd}`
    and `human_minutes_of(project_id)` the measured per-trial costs; `protected_roots_of()` the deployment's
    protected-root inventory (asmh.evals.protected_roots.load of the evaluator deployment's own file, CP18-05). It is
    required: its digest must be the one the slice qualification's store probe covered (checked before the start
    line and at every protected boundary), and every agent run's exposure is checked against all of its roots."""

    def __init__(self, *, cp: Any, runtime: Any, register: Any, review: Any, qualifications: Mapping[str, Any],
                 preregistration: Any, protocol_of: Callable[[], Mapping[str, Any]], trust_of: Callable[[], Any],
                 candidate_of: Callable[[], Mapping[str, str]], environment_digest_of: Callable[[], str],
                 config_digest_of: Callable[[str], str],
                 create_project: Callable[[Any, str, float], str],
                 protected_sources: Callable[[str], Mapping[str, Any]],
                 grader: Callable[[str, str | None, Mapping[str, Any]], Mapping[str, Any] | None],
                 sign: Callable[[str, Mapping[str, Any]], Mapping[str, Any]], service: str,
                 costs_of: Callable[[str], Mapping[str, float]], human_minutes_of: Callable[[str], Mapping[str, float]],
                 human: Any, protected_roots_of: Callable[[], Mapping[str, Any]],
                 clock: Callable[[], datetime] | None = None, **conductor_kw: Any):
        if not getattr(runtime, "evaluation", False) or not getattr(runtime, "require_qualification", False):
            raise PolicyDenied("a registered trial runs only on an evaluation runtime that requires its composed "
                               "qualification (CP15-01, C1)")
        if not callable(protected_roots_of):
            raise PolicyDenied("a registered trial runs only with the deployment's protected-root inventory (CP18-05)")
        self.cp, self.runtime, self.register = cp, runtime, register
        self.review, self.qualifications, self.pre = review, dict(qualifications), preregistration
        self.protocol_of, self.trust_of = protocol_of, trust_of
        self.candidate_of, self.environment_digest_of, self.config_digest_of = (candidate_of, environment_digest_of,
                                                                                config_digest_of)
        self.create_project, self.protected_sources, self.grader = create_project, protected_sources, grader
        self.sign, self.service, self.costs_of, self.human_minutes_of = sign, service, costs_of, human_minutes_of
        self.human = human
        self.protected_roots_of = protected_roots_of
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.conductor_kw = conductor_kw

    def _now(self) -> str:
        return self.clock().isoformat().replace("+00:00", "Z")

    def budget_for(self, a: Any) -> float:
        """The trial project's budget cap: the arm's preregistered per-trial share, never above the authorization."""
        n = sum(1 for e in self.pre.inventory if e["arm"] == a.arm) or 1
        return round(min(a.budget_usd, a.budget_usd / n), 6)

    def _observed(self, a: Any, budget_of: Callable[[], float | None]) -> Callable[[], dict[str, Any]]:
        return observed_execution(runtime=self.runtime, config_digest=self.config_digest_of(a.arm),
                                  candidate_of=self.candidate_of, environment_digest_of=self.environment_digest_of,
                                  budget_of=budget_of, protected_roots_of=self.protected_roots_of)

    def run(self, trial_id: str) -> dict[str, Any]:
        """Run one registered trial to its signed execution record (returned) and finish it in the register."""
        p, trust = self.protocol_of(), self.trust_of()
        a = authorize_qualified_trial(p, trial_id=trial_id, review=self.review, qualifications=self.qualifications,
                                      preregistration=self.pre, trust=trust, authorized_at=self._now())
        budget = self.budget_for(a)
        problems = execution_eligibility_problems(a, self._observed(a, lambda: budget)())
        if problems:            # refused before its start line: it occupies no slot and spends nothing
            raise PolicyDenied(f"trial {trial_id} is not eligible to execute (CP17-06)", issues=problems)
        entry = self.pre.entry(trial_id)
        registration = self.register.start(trial_id, arm=a.arm, task=a.task, index=a.index, authorization=a)
        pid = self.create_project(a, registration, budget)
        ev = evaluation_of(self._project(pid)) or {}
        if (ev.get("trial_id"), ev.get("arm"), ev.get("registration"), ev.get("protocol_digest")) != \
                (trial_id, a.arm, registration, a.protocol_digest):
            raise PolicyDenied(f"trial {trial_id}: the created project {pid} is not this trial's registered project")
        execution_of = self._observed(a, lambda: project_budget_usd(self.cp, pid))
        conductor = Conductor(self.cp, pid, human=self.human, launcher=self.runtime,
                              protected_sources=self.protected_sources(pid), authorization=a,
                              protocol_of=self.protocol_of, trust_of=self.trust_of, execution_of=execution_of,
                              **self.conductor_kw)
        rec = conductor.run()
        observed = execution_of()
        return self._finish(a, entry, registration, pid, rec, observed)

    def _project(self, pid: str) -> Mapping[str, Any] | None:
        with self.cp.store.read() as u:
            p = u.projections.get("project", pid)
        return thaw(p.data) if p is not None else None

    def _finish(self, a: Any, entry: Mapping[str, Any], registration: str, pid: str, rec: Any,
                observed: Mapping[str, Any]) -> dict[str, Any]:
        st = trial_state(self.cp, pid, authorization={"digest": a.digest, "content": a.content()})
        # CP17-03 item 5 / CP18-05, post-execution: every agent run's recorded host exposure (B's run isolation
        # record) reaches none of the roots of the deployment's protected-root inventory, which is still the one the
        # authorization binds; else no signed execution exists for the trial and it can never be a result
        inv = self.protected_roots_of()
        if roots_inventory.problems(inv) or roots_inventory.digest(inv) != a.protected_roots_digest:
            raise PolicyDenied(f"trial {a.trial_id}: the protected-root inventory is missing or not the authorised "
                               f"one at completion (CP18-05)", issues=roots_inventory.problems(inv))
        roots = sorted(roots_inventory.paths(inv).values())
        why = qa_manifest_problem(st, str(rec.outcome))          # owner point 8: never sign on synthetic QA
        if why:
            raise PolicyDenied(f"trial {a.trial_id}: {why}")
        leaks = [x for r, paths in sorted((st.get("exposure") or {}).items()) for root in roots
                 for x in (exposure_problems(paths, root) if paths is not None else [f"run {r}: no exposure record"])]
        if leaks:
            raise PolicyDenied(f"trial {a.trial_id}: an agent run reached a protected root (CP17-03)", issues=leaks)
        conf = self.pre.arm_configurations[a.arm]
        infra = rec.outcome in INFRASTRUCTURE_OUTCOMES
        grading = None if infra else self._grade(a, st, str(rec.outcome))
        iso = sorted(set(st.get("isolation") or ()))
        models = set((st.get("model_provenance") or {}).values())
        ids = set((st.get("model_ids") or {}).values())
        costs = dict(self.costs_of(pid))
        usage = {"model_usd": float(st["provider_usd"]), "recovered_usd": float(st["recovered_usd"]),
                 "infra_usd": float(costs.get("infra_usd", math.nan)),
                 "optimisation_usd": float(costs.get("optimisation_usd", 0.0))}
        body = execution_body(
            batch_id=a.batch_id, trial=entry, registration=registration, config_digest=observed["config_digest"],
            environment_digest=observed["environment_digest"], outcome=str(rec.outcome),
            infrastructure_failure=infra, grading=grading,
            # what the committed state shows, never the configuration's claim: the resolver cross-checks both
            isolation=iso[0] if len(iso) == 1 else "MIXED:" + ",".join(iso),
            model=next(iter(models)) if len(models) == 1 else "MIXED:" + ",".join(sorted(models)),
            model_id=next(iter(ids)) if len(ids) == 1 else conf["model_id"],
            controls=list(conf["controls"]), usage=usage, human_minutes=dict(self.human_minutes_of(pid)),
            project_id=pid, service=self.service, completed_at=self._now(),
            harness_candidate=dict(observed["harness_candidate"]),
            verification_history=(st.get("verification_history") or {}).get("digest"))
        record = dict(self.sign(EXECUTION_FORMAT, body))
        self.register.finish(entry["trial_id"], execution=record)
        return record

    def _grade(self, a: Any, st: Mapping[str, Any], outcome: str) -> dict[str, Any] | None:
        """The frozen grader the authorization names grades the project's verified product. CP18-06: when the arm's
        engineering ended before any verified product existed, the candidate is None (never a fabricated commit)
        and the grader reports every hidden criterion FAIL; the trial is an unsuccessful trial with its cost and
        history, not an infrastructure failure. Its result must name exactly that grader, suite, task and
        candidate, and satisfy the no-product contract (results.no_product_problem)."""
        suite = thaw(a.grading["suite"])
        g = self.grader(a.task, st.get("candidate"), suite)
        g = thaw(g) if g is not None else None
        if not isinstance(g, Mapping) or (g.get("grader"), g.get("suite_digest"), g.get("task"), g.get("candidate")) \
                != (a.grading["grader"], suite.get("suite_digest"), a.task, st.get("candidate")):
            raise PolicyDenied(f"trial {a.trial_id}: the grading is not the authorised frozen grader's result for "
                               f"this task, suite and verified product (CP17-06, M03)")
        why = no_product_problem({"outcome": outcome, "grading": g})
        if why:
            raise PolicyDenied(f"trial {a.trial_id}: {why}")
        return dict(g)

    def seal(self) -> dict[str, Any]:
        """Close the batch's register with the service's signed head record (after every trial finished)."""
        head = dict(self.sign(HEAD_FORMAT, register_head_body(self.register, service=self.service,
                                                               sealed_at=self._now())))
        self.register.seal(head)
        return head


__all__ = ["INFRASTRUCTURE_OUTCOMES", "QualifiedTrialRunner", "harness_candidate", "observed_execution",
           "project_budget_usd", "REQUIRED_ISOLATION", "OUTCOMES_DONE"]
