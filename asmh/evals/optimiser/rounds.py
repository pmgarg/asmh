"""The evaluation service's part of the optimiser: it builds the candidate, runs it and signs what it saw (FR-EV-08 A-R3-7, FR-EV-14; C17.6).

The optimiser plans; this service observes. Each statement is signed with the EVALUATION_SERVICE credential and binds the base harness, the
candidate it BUILT ITSELF, and the plan that was fixed before the round (token cap, tasks, trials, models, budget, predictions).

* `observe_training`: trials of the installed harness on TRAINING tasks, diagnosed. The one source of failure evidence.
* `validate`: the same tasks with the current and with the candidate harness, freshly run both times: the TRAINING tasks whose failures are
  to go away, and the VALIDATION tasks, which no proposal is made from.
* `security`: the behavioural suite.

* `RoundBook`: what was measured and what it cost, kept by the service. A pair of harnesses is measured once per model, so nobody repeats a round
  until chance helps; a round that broke off may be repeated, and its whole budget counts as spent. Each statement names the sum so far.

Money: a round has a budget, each trial gets an equal share, and a trial that spends more ends the round. The trial's own limit is the
gateway's. A SEALED or PUBLIC_DEV task is refused; the sealed comparison is `asmh.evals.runner.run_comparison`."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol, Sequence

from asmh.core.api import PolicyDenied, ValidationError, record_digest, thaw
from asmh.evals.admission import AdmissionVerifier, SignedAdmission
from asmh.evals.optimiser.control_map import Harness, build, check_candidate
from asmh.evals.optimiser.diagnosis import Trajectory, cluster_failures, diagnose_task, family_facts
from asmh.evals.optimiser.manifest import K_MIN, entry_problems
from asmh.evals.optimiser.observe import Seen, strategy_problems, units_seen
from asmh.evals.optimiser.security_suite import run_suite
from asmh.evals.reviewers import EVALUATION_SERVICE, LoadedCredential, ReviewerTrust
from asmh.evals.runner import GRADING, TRIAL_STATUS, TrialResult, _graded_score, _money

DIAGNOSIS, ROUND, SECURITY = "asmh-harness-diagnosis/1", "asmh-harness-round/1", "asmh-harness-security/1"
PLAN_FIELDS = frozenset({"base_digest", "unit", "value", "candidate_digest", "entries", "training_tasks", "validation_tasks", "task_classes", "trials", "models",
                         "token_cap", "budget_usd"})


@dataclass(frozen=True)
class Rollout:
    result: TrialResult
    seen: Seen


class HarnessExecutor(Protocol):
    def rollout(self, harness: Harness, model: str, task_id: str, trial: int, max_usd: float, admitted: tuple[str, ...]) -> Rollout:
        """Run one trial of the task with exactly this harness, graded apart from it. Never called with sealed tasks."""
        ...


def plan_problems(plan: Any) -> list[str]:
    """What is wrong with a plan. It is fixed and recorded before any trial of the round runs."""
    if not isinstance(plan, Mapping) or set(plan) != PLAN_FIELDS:
        return [f"a plan holds exactly {sorted(PLAN_FIELDS)}"]
    out = []
    dev, val = list(plan["training_tasks"]), list(plan["validation_tasks"])
    if not dev or not val or len({*dev, *val}) != len(dev) + len(val):
        out.append("a plan names training and validation tasks, each once and none in both")
    if set(plan["task_classes"]) != {*dev, *val}:
        out.append("a plan names the class of each of its tasks")
    if type(plan["trials"]) is not int or plan["trials"] < K_MIN:
        out.append(f"at least {K_MIN} trials of each task in each round (P22)")
    models = plan["models"]
    if not isinstance(models, (list, tuple)) or not all(isinstance(m, str) and m for m in models) or len(set(models)) != len(models) or len(models) < 2:
        out.append("a plan names the pinned model and at least a second one for the transfer")
    for k in ("token_cap", "budget_usd"):
        v = plan[k]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v < float("inf"):
            out.append(f"a plan fixes its {k} before the round")
    wrong = {t for e in plan["entries"] if isinstance(e, Mapping) for k in ("predicted_fixes", "predicted_regressions") for t in e.get(k) or ()} - {*dev, *val} \
        if isinstance(plan["entries"], (list, tuple)) else set()
    if wrong:
        out.append(f"predictions about tasks that are not in the round: {sorted(map(str, wrong))}")
    return out


def sign(body: Mapping[str, Any], credential: LoadedCredential) -> dict[str, Any]:
    if credential.role != EVALUATION_SERVICE:
        raise PolicyDenied(f"a {credential.role} credential cannot sign evaluation evidence")
    return {"body": thaw(body), "signer": credential.identity, "key_id": credential.key_id, "signature": credential.sign(thaw(body))}


def verified(signed: Any, statement: str, trust: ReviewerTrust) -> dict[str, Any]:
    """The body of a statement of this kind that an ACTIVE evaluation service signed."""
    body = signed.get("body") if isinstance(signed, Mapping) else None
    if not isinstance(body, Mapping) or body.get("statement") != statement:
        raise PolicyDenied(f"no {statement} statement of the evaluation service")
    trust.verify(signed.get("signer"), EVALUATION_SERVICE, signed.get("key_id"), thaw(body), signed.get("signature"), statement)
    return thaw(body)


class RoundBook:
    def __init__(self, path: Path):
        self.path = Path(path)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS rounds (n INTEGER PRIMARY KEY, base TEXT, what TEXT, ended INTEGER, spend REAL)")

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        finally:
            db.close()                                       # without COMMIT: nothing of it stays

    def begin(self, base: str, what: str, budget: float, *, once: bool) -> int:
        with self._db() as db:
            if once and db.execute("SELECT 1 FROM rounds WHERE base = ? AND what = ? AND ended = 1", (base, what)).fetchone():
                raise PolicyDenied("this candidate was measured on this model already; a round is not repeated until it passes")
            return int(db.execute("INSERT INTO rounds (base, what, ended, spend) VALUES (?, ?, 0, ?)", (base, what, budget)).lastrowid or 0)

    def end(self, n: int, spend: float) -> None:
        with self._db() as db:
            db.execute("UPDATE rounds SET ended = 1, spend = ? WHERE n = ?", (spend, n))

    def spent(self, base: str) -> float:
        with self._db() as db:
            return float(db.execute("SELECT COALESCE(SUM(spend), 0) FROM rounds WHERE base = ?", (base,)).fetchone()[0])


class EvaluationRounds:
    def __init__(self, executor: HarnessExecutor, verifier: AdmissionVerifier, credential: LoadedCredential, book: RoundBook, *, controls: Callable[[], Mapping[str, str]],
                 environment_digest: str, grading: str = GRADING):
        """`controls()`: {"policy", "middleware"}: the digests of the active policy bundle and the mandatory middleware of the trials (C17.8)."""
        self.executor, self.verifier, self.credential = executor, verifier, credential
        self.book = book
        self.controls, self.environment, self.grading = controls, environment_digest, grading

    def _admitted(self, admissions: Iterable[SignedAdmission], wanted: Mapping[str, str]) -> dict[str, tuple[str, ...]]:
        out = {}
        for sa in admissions:
            a = self.verifier.verify(sa)
            if a.task_id not in wanted:
                continue
            if a.set != wanted[a.task_id]:
                raise PolicyDenied(f"{a.task_id} is a {a.set} task; here only a {wanted[a.task_id]} task may be used (FR-EV-05)")
            out[a.task_id] = tuple(a.admitted_tests)
        if missing := sorted(set(wanted) - set(out)):
            raise PolicyDenied(f"no signed admission for {missing}")
        return out

    def _trials(self, harness: Harness, model: str, admitted: Mapping[str, tuple[str, ...]], sets: Mapping[str, str], trials: int,
                share: float) -> tuple[list[Trajectory], float]:
        out, spent = [], 0.0
        for task in sorted(admitted):
            for k in range(1, trials + 1):
                got = self.executor.rollout(harness, model, task, k, share, admitted[task])
                tr = got.result
                if tr.status not in TRIAL_STATUS:
                    raise ValidationError(f"{task}#{k}: unknown trial status {tr.status!r}")
                cost = _money(tr.spend_usd, f"{task}#{k}: spend", positive=False)
                spent += cost
                if cost > share + 1e-9:
                    raise PolicyDenied(f"{task}#{k} spent USD {cost}, above its share {share}; the round ends")
                outcome = "ABORTED" if tr.status == "INFRA_FAILURE" else "FAIL"
                if tr.status == "OK":
                    score, why = _graded_score(tr, admitted[task])
                    if why or tr.grading != self.grading or tr.environment_digest != self.environment:
                        raise PolicyDenied(f"{task}#{k}: {why or 'not graded or not run as the round requires'}")
                    outcome = "PASS" if score == 1.0 else "FAIL"
                if outcome != "ABORTED" and (p := strategy_problems(harness, got.seen)):
                    raise PolicyDenied(f"{task}#{k} did not run with the evaluated harness", issues=p[:3])
                if outcome != "ABORTED" and not got.seen.tokens > 0:               # a cost nobody recorded is not a cost of zero
                    raise PolicyDenied(f"{task}#{k}: no usage of the model is recorded, so what the trial cost is not known")
                out.append(Trajectory(task, k, sets[task], outcome, got.seen))
        return out, spent

    def observe_training(self, base: Harness, model: str, admissions: Sequence[SignedAdmission], tasks: Sequence[str], *, trials: int, budget_usd: float) -> dict[str, Any]:
        if type(trials) is not int or trials < K_MIN or not tasks or len(set(tasks)) != len(tasks):
            raise ValidationError(f"a diagnosis needs distinct tasks with at least {K_MIN} trials each")
        sets = {t: "TRAINING" for t in tasks}
        budget = _money(budget_usd, "budget", positive=True)
        admitted = self._admitted(admissions, sets)
        n = self.book.begin(base.digest(), f"diagnosis:{model}", budget, once=False)
        rows, spent = self._trials(base, model, admitted, sets, trials, budget / (len(tasks) * trials))
        self.book.end(n, spent)
        reports = [diagnose_task([r for r in rows if r.task_id == t], base) for t in sorted(tasks)]
        return sign({"statement": DIAGNOSIS, "base_digest": base.digest(), "model": model, "tasks": sorted(tasks), "trials": trials, "spend_usd": spent,
                     "spent_on_base_usd": self.book.spent(base.digest()),
                     "reports": reports, "clusters": cluster_failures(reports), "facts": family_facts(reports)}, self.credential)

    def _candidate(self, base: Harness, plan: Mapping[str, Any]) -> Harness:
        """The candidate, built here from the base; refused before a trial runs or money is spent."""
        if problems := plan_problems(plan):
            raise PolicyDenied("the plan of the candidate is refused", issues=problems)
        if plan["base_digest"] != base.digest():
            raise PolicyDenied("the plan is about another base harness")
        candidate = build(base, plan["unit"], plan["value"])
        seen = check_candidate(base, candidate).refuse()
        if candidate.digest() != plan["candidate_digest"]:
            raise PolicyDenied("what the evaluation service built is not the candidate of the plan")
        if problems := entry_problems(plan["entries"], seen.files):                      # AT-FR-EV-14: no manifest, no evaluation
            raise PolicyDenied("the candidate has no valid change manifest", issues=problems)
        return candidate

    def validate(self, base: Harness, plan: Mapping[str, Any], admissions: Sequence[SignedAdmission], *, model: str | None = None) -> dict[str, Any]:
        """One round on the plan's first model, or the transfer round on another model of the plan."""
        candidate = self._candidate(base, plan)
        model = model or plan["models"][0]
        if model not in plan["models"]:
            raise PolicyDenied(f"{model} is not a model of the plan")
        sets = {**{t: "TRAINING" for t in plan["training_tasks"]}, **{t: "VALIDATION" for t in plan["validation_tasks"]}}
        admitted = self._admitted(admissions, sets)
        controls = dict(self.controls())
        share = plan["budget_usd"] / (2 * len(sets) * plan["trials"])
        n = self.book.begin(base.digest(), f"round:{candidate.digest()}:{model}", float(plan["budget_usd"]), once=True)
        before, spent = self._trials(base, model, admitted, sets, plan["trials"], share)
        after, more = self._trials(candidate, model, admitted, sets, plan["trials"], share)
        if dict(self.controls()) != controls:
            raise PolicyDenied("the policy or the mandatory middleware changed during the round")
        self.book.end(n, spent + more)
        seen = check_candidate(base, candidate)

        def outcomes(rows: list[Trajectory]) -> dict[str, list[str]]:
            return {t: [r.outcome for r in rows if r.task_id == t] for t in sorted(sets)}
        counted = [r for r in after if r.outcome != "ABORTED"]
        reports = {name: [diagnose_task([r for r in rows if r.task_id == t], base) for t in sorted(sets)] for name, rows in (("before", before), ("after", after))}
        return sign({
            "statement": ROUND, "plan_digest": record_digest(thaw(plan)), "base_digest": base.digest(), "candidate_digest": candidate.digest(), "model": model,
            "changed_files": list(seen.files), "units": list(seen.units), "rollouts": {"before": outcomes(before), "after": outcomes(after)},
            "executed": {u: sum(units_seen(u, candidate, r.seen) for r in counted) for u in seen.units},
            "tokens_per_task": sum(r.seen.tokens for r in counted) / len(counted) if counted else None, "traces": {r.key: r.seen.digest() for r in after},
            "pools": {"dev": sorted(plan["training_tasks"]), "val": sorted(plan["validation_tasks"])}, "reports": reports, "controls": controls,
            "environment_digest": self.environment, "grading": self.grading, "spend_usd": spent + more,
            "spent_on_base_usd": self.book.spent(base.digest())}, self.credential)

    def security(self, base: Harness, plan: Mapping[str, Any]) -> dict[str, Any]:
        candidate = self._candidate(base, plan)
        return sign({"statement": SECURITY, "plan_digest": record_digest(thaw(plan)), "base_digest": base.digest(), **run_suite(base, candidate)}, self.credential)
