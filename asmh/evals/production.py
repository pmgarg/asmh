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
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import TRIAL_RUNNER, Conflict, PolicyDenied, Unavailable, evaluation_of, thaw
from asmh.security.api import exposure_problems
from asmh.evals import protected_roots as roots_inventory
from asmh.evals.arms import ASMH, ArmMechanism, arm_kind, mechanism_problems
from asmh.evals.conductor import Conductor
from asmh.evals.protocol import require_separated_grader
from asmh.evals.results import (EXECUTION_FORMAT, HEAD_FORMAT, OUTCOMES_DONE, REQUIRED_ISOLATION,
                                authorize_qualified_trial, execution_body, execution_eligibility_problems,
                                no_product_problem, qa_manifest_problem, register_head_body, trial_state,
                                verify_execution)

# Conductor outcomes that are infrastructure failures of the trial runner, not of the arm under test
INFRASTRUCTURE_OUTCOMES = frozenset({"INFRASTRUCTURE_FAILURE"})
# Checkpoint 19 review CP19-06: a trial waiting for a person is not over. The runner returns WAITING and leaves it
# open in the register (no execution signed, no finish); the next run() of the same trial resumes it from committed
# state (its limits and waits continued) once the person has answered, until its committed wall limit ends it.
# BUDGET_EXHAUSTED stays final for a registered trial: its budget is the preregistered cap, no person can raise it.
WAITING_OUTCOMES = frozenset({"AWAITING_HUMAN"})
# CP18-04: the signed execution record, committed in the trial project (by the trial runner, once) BEFORE the register
# finish line, so a crash between the two is recovered with the same record, never a second signing
EXECUTION_RECORD = "trial_execution"

# Checkpoint 21 (stated limitation): what a QUALIFIED comparison-arm (A-E) trial still lacks on this runner. The arms'
# mechanisms run on asmh.evals.arm_runner over the shared run controls, with B's arm-session identity composed on the
# plane (SharedControls.from_plane; every tool call through ArmSessionPolicy, sessions closed, arm_session_problems
# checked); the microVM session isolation (asmh.evals.arm_runner.MICROVM_SESSION_GAP) and this path are missing.
ARM_TRIAL_PATH_GAP = (
    "QualifiedTrialRunner has no comparison-arm path: for an A-E trial run() would have to (1) compose "
    "SharedControls.from_plane on this plane with the deployment's run-token key set (this runner is given none: the "
    "K2 issuer is composed into the evaluation runtime by PiTrial.bind(run_identity=cp.run_identity(keys, kid))), the "
    "session gateways with the model inventory gate, and the protected-root and secret-location inventories; (2) run "
    "ArmRunner.run in the trial project create_project made after TrialRegister.start; (3) build the trial's "
    "execution body from the FINISHED arm_trial record and its arm sessions (an arm trial recorded "
    "INFRASTRUCTURE_FAILURE, a harness error, as an infrastructure failure with no grading; results.trial_state and "
    "execution_body "
    "read the project's K2 execution runs, their run isolation and model provenance records, which arm sessions do "
    "not have); (4) have the EVALUATION_SERVICE signer sign it only when ArmRunner.result_problems(project) is empty "
    "(B's arm_session_problems included); (5) TrialRegister.finish with it. None of this exists yet, so comparison-arm "
    "trials are refused before their start line")

_RUNNING: set = set()                 # (register identity, trial id) run in this process (CP18-04 concurrent starts)
_RUNNING_LOCK = threading.Lock()


def harness_candidate(root: str | Path) -> dict[str, str]:
    """The running harness checkout {commit, tree}, read from git at `root` (never configured). Checkpoint 21
    re-review CP21-04: only a CLEAN IMMUTABLE checkout is a candidate: its content hashes to the commit's tree (git's
    index is never consulted) and it holds no untracked or ignored input, planted bytecode or code in an output
    location (asmh.evals.execution_identity.checkout_identity); `git status --untracked-files=no` missed them all.
    Cold review 1 C1-03: and only when THIS PROCESS runs nothing else: the interpreter, its environment (the uv.lock
    distributions, verified against their RECORDs), sys.path, loaded modules and loader variables (PYTHONPATH...)
    are checked too (require_trusted). Before, a sitecustomize from PYTHONPATH ran and the clean commit was bound."""
    from asmh.evals.execution_identity import ExecutionIdentityError, require_trusted
    try:
        h, _interpreter = require_trusted(root)
    except ExecutionIdentityError as exc:
        raise PolicyDenied(f"the running harness is no candidate (CP17-06, CP21-04): {exc}") from None
    return {"commit": h["commit"], "tree": h["tree"]}


def project_budget_usd(cp: Any, project_id: str) -> float | None:
    """The project's committed budget cap (project.budget.cost_usd), which the plane's budget ledger enforces."""
    with cp.store.read() as u:
        p = u.projections.get("project", project_id)
    v = ((thaw(p.data) if p is not None else {}).get("budget") or {}).get("cost_usd")
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def observed_execution(*, runtime: Any, config_digest: str, candidate_of: Callable[[], Mapping[str, str]],
                       environment_digest_of: Callable[[], str], budget_of: Callable[[], float | None],
                       protected_roots_of: Callable[[], Mapping[str, Any]] | None = None,
                       mechanism_of: Callable[[], Mapping[str, Any]] | None = None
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
                "budget_usd": budget_of(), "protected_roots": roots(),
                # CP18-03: the composed mechanism, its kind and why it is not the arm's (empty: it is)
                "mechanism": dict(mechanism_of()) if mechanism_of is not None else None}
    return of


PLANE_WORKERS = frozenset({"verification", "system", "integration"})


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
    line and at every protected boundary), and every agent run's exposure is checked against all of its roots.
    `verification_plane_of(project_id) -> VerificationPlane` composes D's production verification and integration plane
    (asmh.sched.integration.plane.verification_plane) for the trial's own project, which exists only once run() has
    created it; its workers (verification, system, integration) are the trial's only verification path (CP19-07)."""

    def __init__(self, *, cp: Any, runtime: Any, register: Any, review: Any, qualifications: Mapping[str, Any],
                 preregistration: Any, protocol_of: Callable[[], Mapping[str, Any]], trust_of: Callable[[], Any],
                 candidate_of: Callable[[], Mapping[str, str]], environment_digest_of: Callable[[], str],
                 mechanism_of: Callable[[str], ArmMechanism], secret_paths_of: Callable[[], Sequence[str]],
                 create_project: Callable[[Any, str, float], str],
                 protected_sources: Callable[[str], Mapping[str, Any]],
                 grader: Callable[[str, str | None, Mapping[str, Any]], Mapping[str, Any] | None],
                 sign: Callable[[str, Mapping[str, Any]], Mapping[str, Any]], service: str,
                 costs_of: Callable[[str], Mapping[str, float]], human_minutes_of: Callable[[str], Mapping[str, float]],
                 human: Any, protected_roots_of: Callable[[], Mapping[str, Any]],
                 test_review: Any = None, verification_plane_of: Callable[[str], Any] | None = None, clock: Callable[[], datetime] | None = None,
                 requirement_review: Any = None, qa_signers: Any = None, **conductor_kw: Any):
        if not getattr(runtime, "evaluation", False) or not getattr(runtime, "require_qualification", False):
            raise PolicyDenied("a registered trial runs only on an evaluation runtime that requires its composed "
                               "qualification (CP15-01, C1)")
        if not callable(protected_roots_of):
            raise PolicyDenied("a registered trial runs only with the deployment's protected-root inventory (CP18-05)")
        # checkpoint 19 review CP19-05: a registered trial qualifies only through the human TEST_REVIEW qualification
        # path (asmh.evals.test_review_packet.QualificationTestReview): its worker requests the person's review of the
        # verified candidate's protected tests, its port decides them from the person's signed file, and its gate is a
        # completion fact, so the trial waits (WAITING, CP19-06) and is never DONE on development reviews
        if test_review is None or not all(callable(getattr(test_review, n, None))
                                          for n in ("step", "decide", "problems", "bind_product_qualification")):
            raise PolicyDenied("a registered trial runs only with the human test-review qualification path composed "
                               "(CP19-05)")
        self.test_review = test_review
        # checkpoint 23 fix wave Fruntime-01: the person's signed requirement review and stakeholder map
        # (asmh.evals.requirement_review.SignedRequirementReview: packets written, signed decisions ingested) as a
        # conductor worker. Checkpoint 23 pass 2 P2-RV-01: REQUIRED. Without it nobody was asked for the map or the
        # review and the trial ended STALLED at REQUIREMENTS (not a waiting outcome: finished as a failure)
        if requirement_review is None or not callable(getattr(requirement_review, "step", None)) \
                or getattr(requirement_review, "cp", None) is not cp:
            raise PolicyDenied("a registered trial runs only with the person's signed requirement review and "
                               "stakeholder map channel composed on its own plane (SignedRequirementReview; "
                               "C06.7, P2-RV-01)")
        self.requirement_review = requirement_review
        # CP19-07 (S1.9.1/S1.17.1/S1.18.1/S1.18.4): verification, system verification and merge run on D's production
        # plane composed for this trial's project, never on caller-supplied stand-ins
        if not callable(verification_plane_of):
            raise PolicyDenied("a registered trial runs only with the production verification plane composed for its "
                               "project (verification_plane_of, CP19-07)")
        shadow = sorted(PLANE_WORKERS & set(dict(conductor_kw.get("workers") or {})))
        if shadow:
            raise PolicyDenied(f"workers {shadow} belong to the trial's verification plane; a caller may not supply "
                               f"them (CP19-07)")
        self.verification_plane_of = verification_plane_of
        # checkpoint 24 round 4 (S1.18.1, FR-VR-32/36, K07): the trial's product validation reads the PROTECTED QA
        # signer register (asmh.evals.deployment.ProtectedQaSigners over the governance ref's qa-signers.json, re-read
        # at every use); the plane composed for each trial project must use exactly this port (_plane_workers)
        from asmh.evals.deployment import ProtectedQaSigners
        if not isinstance(qa_signers, ProtectedQaSigners):
            raise PolicyDenied("a registered trial runs only with the protected QA signer register composed "
                               "(asmh.evals.deployment.ProtectedQaSigners; S1.18.1)")
        self.qa_signers = qa_signers
        self.cp, self.runtime, self.register = cp, runtime, register
        self.review, self.qualifications, self.pre = review, dict(qualifications), preregistration
        self.protocol_of, self.trust_of = protocol_of, trust_of
        self.candidate_of, self.environment_digest_of = candidate_of, environment_digest_of
        self.mechanism_of, self.secret_paths_of = mechanism_of, secret_paths_of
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
        """CP18-03: the configuration digest is the composed mechanism's derived identity, never a label; the
        mechanism is re-read and checked against the arm at every observation (start, each round, DONE)."""
        m = self.mechanism_of(a.arm)

        def mechanism() -> dict[str, Any]:
            cur = self.mechanism_of(a.arm)
            conf = (self.pre.arm_configurations or {}).get(a.arm)
            probs = mechanism_problems(self.protocol_of(), a.arm, cur, conf)
            if cur is not None and cur.kind == ASMH and cur.composed is not self.cp:
                probs.append(f"arm {a.arm}'s ASMH mechanism is not the control plane this trial runs on (CP18-03)")
            return {"kind": getattr(cur, "kind", None), "config_digest": cur.config_digest() if cur else None,
                    "problems": probs}
        return observed_execution(runtime=self.runtime, config_digest=m.config_digest() if m else "",
                                  candidate_of=self.candidate_of, environment_digest_of=self.environment_digest_of,
                                  budget_of=budget_of, protected_roots_of=self.protected_roots_of,
                                  mechanism_of=mechanism)

    def run(self, trial_id: str) -> dict[str, Any]:
        """Run one registered trial to its signed execution record (returned) and finish it in the register. A trial
        that ends this call waiting for a person (WAITING_OUTCOMES) returns {"status": "WAITING", ...} instead and stays
        open: nothing is signed or finished, and a later run() (in this or a new process) continues it (CP19-06).

        CP18-04: the same call RESUMES a trial interrupted at any boundary, from durable state only, keeping its
        identity, authorization, budget, project and history: a started trial is re-authorised with its start line's
        own authorization time and must reproduce exactly that authorization digest; its project is the one whose
        evaluation data names its registration (created only if none exists); the conductor continues from the
        project's committed limits record (rounds, waits and a kept final outcome, never reset); a signed execution
        already committed in the project is reused, never signed again; a finished trial returns its execution. One
        runner at a time per trial (a concurrent start or resume is refused)."""
        e = self.pre.entry(trial_id) or {}
        if arm_kind(self.protocol_of(), str(e.get("arm"))) != ASMH:
            # CP18-03 / checkpoint 21 (limitation, stated): the comparison arms' mechanisms (A-E) run on
            # asmh.evals.arm_runner over the shared run controls (owner decision 2026-12-17, CR option 1), each
            # session on B's arm-session identity; a qualified, signed comparison-arm execution still needs a microVM
            # session isolation and this runner's arm path (ARM_TRIAL_PATH_GAP): their trials are refused here rather
            # than signed on declared or partly observed controls.
            from asmh.evals.arm_runner import MICROVM_SESSION_GAP
            raise PolicyDenied(f"trial {trial_id}: arm {e.get('arm')} is a comparison arm; its mechanism runs on the "
                               f"shared run controls (asmh.evals.arm_runner) but is not composed for qualified "
                               f"execution on the production runner (CP18-03)",
                               issues=[MICROVM_SESSION_GAP, ARM_TRIAL_PATH_GAP])
        # CP19-07 (S1.17.3/S1.17.5): a qualified trial's model calls go only through gateways that enforce the model
        # inventory and the supplier register; otherwise nothing starts (no start line, no project, no spend)
        gaps = list(getattr(self.cp, "model_inventory_problems", lambda: ["the plane reports no model inventory "
                                                                         "composition (S1.17.3)"])())
        if gaps:
            raise PolicyDenied(f"trial {trial_id}: " + "; ".join(gaps))
        # cp22d Fpolicy-05 (owner decision 2026-12-18, S1.13.1/S1.13.4): a qualified trial runs only on a plane whose
        # data protection holds: data classes enforced on every write, backups with a separately held KMS key backup,
        # and every store, evidence, artifact, temporary, log and backup path on verified encrypted storage. A plane
        # without the check is refused too (fail closed); nothing starts (no start line, no project, no spend)
        dp_problems = list(getattr(self.cp, "data_protection_problems", lambda: [
            "the plane reports no data-protection check (S1.13.1)"])())
        if dp_problems:
            raise PolicyDenied(f"trial {trial_id}: data protection: " + "; ".join(dp_problems), issues=dp_problems)
        # review 4 D-5: from phase 2 the plane decides with a signed bundle whose rollback is refused after a restart
        # (asmh.evals.deployment_start); a plane without one would only fail closed later, after the start line
        if int(getattr(self.cp, "deployed_phase", 1) or 1) >= 2:
            bundle = list(getattr(self.cp, "policy_bundle_problems", lambda: ["the plane reports no policy bundle check"])())
            if bundle:
                raise PolicyDenied(f"trial {trial_id}: " + "; ".join(bundle), issues=bundle)
        # checkpoint 24 round 4 (S1.18.1): no QA key, no qualified product validation: refused before the start line
        qa_problems = list(self.qa_signers.problems())
        if qa_problems:
            raise PolicyDenied(f"trial {trial_id}: QA signer register: " + "; ".join(qa_problems), issues=qa_problems)
        require_separated_grader(self.grader)          # P0EV-01: before the start line and any spend
        self._recovered(trial_id)
        with self._trial_lock(trial_id):
            entry = self.register.entries.get(trial_id)
            if entry is not None and entry.outcome is not None:          # boundary 6: finished (seal is separate)
                if entry.execution is None:
                    raise PolicyDenied(f"trial {trial_id} finished without a signed execution record (N03)")
                return dict(entry.execution)
            a = self._authorization(trial_id, entry)
            registration = entry.registration if entry is not None else \
                self.register.start(trial_id, arm=a.arm, task=a.task, index=a.index, authorization=a)
            pid = self._trial_project(a, registration)                    # boundary 1: created once
            record = self._saved_execution(a, registration, pid)          # boundaries 4/5: never signed twice
            if record is None:
                execution_of = self._observed(a, lambda: project_budget_usd(self.cp, pid))
                kw = dict(self.conductor_kw)
                kw.pop("keep_ending_outcomes", None)                     # Fe2e-01: never switched off by a caller
                self.test_review.inner = self.human                       # every other approval: the runner's human
                self._development_reviews(trial_id, pid)
                kw.pop("signed_requirement_reviews", None)               # P3-RV-08: never switched off by a caller
                kw.pop("jobs", None)                                     # checkpoint 24 round 4: never a caller's
                workers = {**dict(kw.pop("workers", None) or {}), **self._plane_workers(pid),
                           "qualification test review": self.test_review.step,
                           "requirement review": self.requirement_review.step}
                # checkpoint 24 round 4 (S1.13.1/S1.13.4, NFR-PR-02/07): the trial project's maintenance AND the
                # operations project's data-protection jobs (daily backup, monthly restore drill, lifecycle, KMS backup)
                from asmh.evals.deployment import trial_maintenance
                conductor = Conductor(self.cp, pid, human=self.test_review, launcher=self.runtime,
                                      jobs=trial_maintenance(self.cp, pid), signed_requirement_reviews=True,
                                      protected_sources=self.protected_sources(pid), authorization=a,
                                      protocol_of=self.protocol_of, trust_of=self.trust_of, execution_of=execution_of,
                                      workers=workers, qualification=self._qualification,
                                      keep_ending_outcomes=True, **kw)       # cp22 Fe2e-01: what it signs is kept
                rec = conductor.run()                                     # boundaries 2/3: continues its limits
                if rec.outcome in WAITING_OUTCOMES:                       # CP19-06: open, resumable, not finished
                    return {"status": "WAITING", "trial_id": trial_id, "project_id": pid,
                            "registration": registration, "outcome": str(rec.outcome),
                            "pending_human": [dict(x) for x in (rec.pending_human or [])], "rounds": int(rec.rounds)}
                record = self._finish(a, self.pre.entry(trial_id), registration, pid, rec, execution_of())
            self.register.finish(trial_id, execution=record)
            return record

    def _development_reviews(self, trial_id: str, project_id: str) -> None:
        """P3-RV-08: a trial project that already holds a DEVELOPMENT (scripted, caller-named) stakeholder map or
        requirement review can never qualify (the completion gate refuses it): refused before any round, so no run
        is spent on it. New decisions are taken only signed (the conductor's signed_requirement_reviews)."""
        with self.cp.store.read() as u:
            m = u.projections.get("record:stakeholder_map", project_id)
            dev = [f"stakeholder map ({m.data.get('use')})"] if m is not None and m.data.get("use") != "HUMAN" else []
            dev += [f"requirement review {r.entity_id} ({r.data.get('use')})"
                    for r in u.projections.list("record:requirement_review")
                    if r.data.get("project_id") == project_id and r.data.get("status") == "DECIDED"
                    and r.data.get("use") != "HUMAN"]
        if dev:
            raise PolicyDenied(f"trial {trial_id}: project {project_id} holds development requirement-review evidence "
                               f"that can never qualify: {dev} (P3-RV-08)", issues=dev)

    def _qualification(self, project_id: str) -> list[str]:
        """The qualified trial's completion gate: the human TEST_REVIEW qualification (CP19-05) and, Fcold-04 (C06.7
        "a DEVELOPMENT review is never qualified evidence"), the project's stakeholder map and every requirement
        review that gates its requirements re-verified as owner-signed HUMAN decisions against the reviewer register
        (asmh.req.api.qualified_review_problems; the record's `use` label alone is never trusted). A DEVELOPMENT or
        unsigned review keeps the trial from DONE, so it is never signed as a qualified execution."""
        from asmh.core.api import ReadView
        from asmh.req.api import qualified_review_problems
        out = list(self.test_review.problems(project_id) or ())
        with self.cp.store.read() as u:
            out += qualified_review_problems(ReadView(u), project_id, self.trust_of())
        return out

    def _recovered(self, trial_id: str) -> None:
        """Checkpoint 22 full review Fcore-02 (FR-CP-05, S1.3.2, C02.7): every (re)start of a trial runs on a plane
        whose recovery ran in THIS process before anything else: chain verified against the signed log anchor,
        projection divergence refused, expired leases reaped, EXECUTING intents to UNKNOWN (reconciled, never
        performed again) and every reservation a crashed gateway call left RESERVED settled at its maximum, so the
        signed execution never under-reports spend. ControlPlane.start runs once per plane object; a read-only store,
        a plane without the log anchor or without its store placement audited is refused (no start line, no spend)."""
        start = getattr(self.cp, "start", None)
        problems_of = getattr(self.cp, "recovery_problems", None)
        if not callable(start) or not callable(problems_of):
            raise PolicyDenied(f"trial {trial_id}: the plane composes no start-up recovery (C02.7, Fcore-02)")
        try:
            start()
        except Unavailable as exc:
            raise PolicyDenied(f"trial {trial_id}: the control plane's recovery left its store read-only: {exc}") \
                from None
        problems = list(problems_of())
        if problems:
            raise PolicyDenied(f"trial {trial_id}: " + "; ".join(problems), issues=problems)

    def _plane_workers(self, pid: str) -> dict[str, Callable[[str], Any]]:
        """The conductor workers of D's verification plane composed for the trial project ``pid`` (CP19-07). The plane
        must be this project's and must compose merges: a trial's product is complete only once merged and validated.
        Its product qualification (CP20-02) is bound into the qualification test review here, for
        this project only (cold review P2-10)."""
        plane = self.verification_plane_of(pid)
        if plane is None or getattr(plane, "project_id", None) != pid:
            raise PolicyDenied(f"the verification plane composed for trial project {pid} is not that project's "
                               f"(CP19-07)")
        workers = dict(plane.workers())
        missing = sorted(PLANE_WORKERS - set(workers))
        if missing:
            raise PolicyDenied(f"the verification plane of {pid} lacks workers {missing}: a registered trial needs "
                               f"verification, system verification and merges composed (CP19-07)")
        # checkpoint 24 round 4 (S1.18.1): its product validation verifies QA attestations against the runner's
        # protected QA signer register, never another register (a caller's, the checkout's, none)
        if getattr(getattr(plane, "product", None), "qa_signers", None) is not self.qa_signers:
            raise PolicyDenied(f"the verification plane of {pid} does not verify QA attestations against the "
                               f"protected QA signer register (S1.18.1)")
        # checkpoint 20 review CP20-02: the qualification review is of the complete product, as D's
        # product_qualification composed on this plane's own ports reads it (never a caller-supplied stand-in)
        pq = getattr(plane, "product_qualification", None)
        if not callable(pq):
            raise PolicyDenied(f"the verification plane of {pid} composes no product qualification: the qualification "
                               f"test review has no complete product to review (CP20-02)")
        # checkpoint 23 full review Fverify-03: T12/T22/P10/P12 read currency through the plane's env-bound readers
        from asmh.sched.api import currency_problem
        why = currency_problem(self.cp, plane)
        if why:
            raise PolicyDenied(f"trial project {pid}: environment currency is not bound: {why}")
        # cold review P2-10: bound for THIS project only (one review serves every trial project of the runner; a
        # shared attribute would let the plane composed last answer for every project)
        self.test_review.bind_product_qualification(pid, pq)
        return {k: workers[k] for k in sorted(PLANE_WORKERS)}

    @contextmanager
    def _trial_lock(self, trial_id: str):
        """One runner per trial: in this process, and across processes through an exclusive lock file beside a
        file-backed register."""
        key = (id(self.register) if self.register.path is None else str(self.register.path), trial_id)
        with _RUNNING_LOCK:
            if key in _RUNNING:
                raise PolicyDenied(f"trial {trial_id} is being run by another runner: no concurrent start or resume "
                                   f"(CP18-04)")
            _RUNNING.add(key)
        fd = None
        try:
            if self.register.path is not None:
                import fcntl
                fd = os.open(f"{self.register.path}.{trial_id}.lock", os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise PolicyDenied(f"trial {trial_id} is being run by another runner process (CP18-04)") from None
            yield
        finally:
            if fd is not None:
                os.close(fd)
            with _RUNNING_LOCK:
                _RUNNING.discard(key)

    def _authorization(self, trial_id: str, entry: Any) -> Any:
        """A new trial: authorised now, and eligible BEFORE its start line (it occupies no slot and spends nothing
        otherwise). A started trial: re-authorised at its start line's own time; anything but exactly that
        authorization digest (authority withdrawn or changed since) refuses the resume, and the trial stays open in
        the register (the batch can never resolve around it: no silent discard)."""
        p, trust = self.protocol_of(), self.trust_of()
        if entry is None:
            a = authorize_qualified_trial(p, trial_id=trial_id, review=self.review, qualifications=self.qualifications,
                                          preregistration=self.pre, trust=trust, authorized_at=self._now())
            budget = self.budget_for(a)
            problems = execution_eligibility_problems(a, self._observed(a, lambda: budget)())
            if problems:
                raise PolicyDenied(f"trial {trial_id} is not eligible to execute (CP17-06)", issues=problems)
            return a
        started = entry.authorization or {}
        at = (started.get("content") or {}).get("authorized_at")
        a = authorize_qualified_trial(p, trial_id=trial_id, review=self.review, qualifications=self.qualifications,
                                      preregistration=self.pre, trust=trust, authorized_at=str(at))
        if a.digest != started.get("digest"):
            raise PolicyDenied(f"trial {trial_id} cannot resume: its authority is not the authorization it started "
                               f"under (CP18-04, CP16-03)")
        return a

    def _trial_project(self, a: Any, registration: str) -> str:
        """The trial's project: the one whose evaluation data names its registration, else created now (once). Its
        budget is the trial's own share, never reset or raised on resume."""
        with self.cp.store.read() as u:
            found = [x.entity_id for x in u.projections.list("project")
                     if (evaluation_of(thaw(x.data)) or {}).get("registration") == registration]
        if len(found) > 1:
            raise PolicyDenied(f"trial {a.trial_id}: {len(found)} projects name its registration (CP18-04)")
        pid = found[0] if found else self.create_project(a, registration, self.budget_for(a))
        ev = evaluation_of(self._project(pid)) or {}
        if (ev.get("trial_id"), ev.get("arm"), ev.get("registration"), ev.get("protocol_digest")) != \
                (a.trial_id, a.arm, registration, a.protocol_digest):
            raise PolicyDenied(f"trial {a.trial_id}: the created project {pid} is not this trial's registered project")
        if project_budget_usd(self.cp, pid) != self.budget_for(a):
            raise PolicyDenied(f"trial {a.trial_id}: project {pid}'s budget is not the trial's share "
                               f"{self.budget_for(a)} (no budget reset on resume, CP18-04)")
        return pid

    def _saved_execution(self, a: Any, registration: str, pid: str) -> dict[str, Any] | None:
        """The signed execution committed in the project before a crash (written by the trial runner), checked to be
        this trial's, or None."""
        with self.cp.store.read() as u:
            r = u.projections.get(f"record:{EXECUTION_RECORD}", pid)
        if r is None:
            return None
        record = dict(thaw(r.data).get("execution") or {})
        body = verify_execution(record, self.trust_of())
        if (body.get("trial_id"), body.get("registration"), body.get("project_id")) != (a.trial_id, registration, pid):
            raise PolicyDenied(f"trial {a.trial_id}: project {pid} holds another trial's execution record (CP18-04)")
        return record

    def _project(self, pid: str) -> Mapping[str, Any] | None:
        with self.cp.store.read() as u:
            p = u.projections.get("project", pid)
        return thaw(p.data) if p is not None else None

    def _finish(self, a: Any, entry: Mapping[str, Any], registration: str, pid: str, rec: Any,
                observed: Mapping[str, Any]) -> dict[str, Any]:
        st = trial_state(self.cp, pid, authorization={"digest": a.digest, "content": a.content()})
        if st.get("open_reservations"):
            # Fcore-02: a model call still RESERVED has no booked spend; signing now would under-report the trial's
            # model spend (the arms are cost-matched). The next start of a runner process settles it (C02.7 step 8)
            raise PolicyDenied(f"trial {a.trial_id}: {len(st['open_reservations'])} budget reservation(s) of project "
                               f"{pid} are still open: no execution is signed with unbooked spend (Fcore-02)",
                               issues=list(st["open_reservations"]))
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
            controls=self._observed_controls(st, roots), usage=usage, human_minutes=dict(self.human_minutes_of(pid)),
            project_id=pid, service=self.service, completed_at=self._now(),
            harness_candidate=dict(observed["harness_candidate"]),
            verification_history=(st.get("verification_history") or {}).get("digest"))
        record = dict(self.sign(EXECUTION_FORMAT, body))
        try:                                  # CP18-04: committed once, before the register finish line
            self.cp.engine.put_record(EXECUTION_RECORD, pid, {"execution": record}, project_id=pid,
                                      actor=dict(TRIAL_RUNNER), idempotency_key=f"{EXECUTION_RECORD}:{pid}",
                                      expected_version=0)
        except Conflict:
            return self._saved_execution(a, registration, pid)
        return record

    def _observed_controls(self, st: Mapping[str, Any], roots: Sequence[str]) -> list[str]:
        """CP18-03: the mandatory controls signed are the ones OBSERVED enforced for every agent run of the project
        (B's observed_controls over the committed policy decisions and sandbox isolation records, against the
        deployment's protected-root and secret-location inventories), never copied from the configuration."""
        from asmh.security.api import observed_controls
        runs = sorted((st.get("model_provenance") or {}).keys())
        return list(observed_controls(self.cp.engine, runs, protected_roots=roots,
                                      secret_paths=list(self.secret_paths_of() or ()))["controls"])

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
        """Close the batch's register with the service's signed head record (after every trial finished). A
        register already sealed returns its head record (CP18-04: sealing is resumable, never repeated)."""
        if getattr(self.register, "sealed", False):
            return dict(self.register.head_record)
        head = dict(self.sign(HEAD_FORMAT, register_head_body(self.register, service=self.service,
                                                               sealed_at=self._now())))
        self.register.seal(head)
        return head


__all__ = ["ARM_TRIAL_PATH_GAP", "INFRASTRUCTURE_OUTCOMES", "WAITING_OUTCOMES", "PLANE_WORKERS", "QualifiedTrialRunner", "harness_candidate", "observed_execution",
           "project_budget_usd", "REQUIRED_ISOLATION", "OUTCOMES_DONE"]
