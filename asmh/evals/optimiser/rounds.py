"""The evaluation service's part of the optimiser: it builds the candidate, runs it and signs what it saw (FR-EV-08 A-R3-7, FR-EV-14; C17.6).

The optimiser plans; this service observes. Each statement is signed with the EVALUATION_SERVICE credential and binds the base harness, the
candidate it BUILT ITSELF, and the plan that was fixed before the round (token cap, tasks, trials, models, budget, predictions).

One object serves one project and reads that project's own records (`records.ProjectRecords`): the harness in force, the candidate and the owners are
looked up, never told. A round is made for a candidate by its id; its plan is the one that stands in the log, so nothing runs for a candidate that is
registered later. Trials of a harness that is neither installed nor a registered candidate are refused too: they would be an evaluation before registration.

* `observe_training`: trials of the installed harness on TRAINING tasks, diagnosed. The one source of failure evidence.
* `validate`: the same tasks with the current and with the candidate harness, freshly run both times: the TRAINING tasks whose failures are
  to go away, and the VALIDATION tasks, which no proposal is made from.
* `security`: the behavioural suite.

* `ledger`: what all tries on a base harness cost, signed on request with the asker's challenge, so an old answer cannot stand for today's.

`RoundBook` is the service's own record of every attempt, kept per project. A candidate is measured once per model, and one attempt at a time: the book
reserves project, base, candidate and model before the first trial. An attempt that broke off keeps its reservation until an owner of the project settles
it with a signature (`settle`); then it may be made again, MAX_RETRIES times at most. Whoever still works on a settled attempt can sign nothing. While a sealed
comparison of a candidate is being decided, the book is held for it: no further try of the project on that base may start, so what was charged stays what was
spent. A hold has a number, ends only with its candidate, and the ledger names the hold that is really there.

Money: a round has a budget, each trial gets an equal share, and a trial that spends more ends the round. A broken-off attempt counts with its whole
budget, or with what was spent if that is more; a trial without a known cost counts with its share. The trial's own limit is the
gateway's. A SEALED or PUBLIC_DEV task is refused; the sealed comparison is `asmh.evals.runner.run_comparison`."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol, Sequence

from asmh.core.api import NotFound, PolicyDenied, ValidationError, record_digest, thaw
from asmh.evals.admission import AdmissionVerifier, SignedAdmission, TaskAdmission
from asmh.evals.optimiser.control_map import Harness, build, check_candidate
from asmh.evals.optimiser.diagnosis import Trajectory, cluster_failures, diagnose_task, family_facts
from asmh.evals.optimiser.manifest import K_MIN, entry_problems
from asmh.evals.optimiser.observe import Seen, strategy_problems, units_seen
from asmh.evals.optimiser.records import ENDED, ProjectRecords
from asmh.evals.optimiser.security_suite import run_suite, same_controls
from asmh.evals.reviewers import EVALUATION_SERVICE, OWNER_APPROVER, LoadedCredential, ReviewerTrust
from asmh.evals.runner import GRADING, TRIAL_STATUS, TrialResult, _graded_score, _money

DIAGNOSIS, ROUND, SECURITY, LEDGER = "asmh-harness-diagnosis/1", "asmh-harness-round/3", "asmh-harness-security/2", "asmh-harness-ledger/2"
SETTLEMENT = "asmh-harness-settlement/1"
MAX_RETRIES = 2                                          # of an interrupted attempt (CR-0180 point 5)
LOST_AFTER_S = 6 * 3600                                  # an attempt without a word for so long is given up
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


def settlement_body(project_id: str, attempt: Mapping[str, Any], why: str) -> dict[str, Any]:
    """What an owner signs to give an interrupted attempt up: exactly this attempt of this project."""
    return {"statement": SETTLEMENT, "project_id": project_id, **{k: attempt[k] for k in ("n", "base_digest", "what", "begun")}, "why": why}


class RoundBook:
    """States of an attempt: OPEN, then ENDED; or BROKEN (the service saw it break off) or still OPEN after a crash, and then SETTLED by somebody."""

    def __init__(self, path: Path):
        self.path = Path(path)
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS attempts (n INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, base TEXT NOT NULL, what TEXT NOT NULL, once INTEGER NOT NULL, "
                       "state TEXT NOT NULL, spend REAL NOT NULL, begun REAL NOT NULL, touched REAL NOT NULL, settlement TEXT, statement TEXT)")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_at_a_time ON attempts (project, base, what) WHERE state IN ('OPEN', 'BROKEN')")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_result ON attempts (project, base, what) WHERE once = 1 AND state = 'ENDED'")
            db.execute("CREATE TABLE IF NOT EXISTS holds (n INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, base TEXT NOT NULL, holder TEXT NOT NULL, UNIQUE (project, base))")

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        finally:
            db.close()                                       # without COMMIT: nothing of it stays

    def begin(self, project: str, base: str, what: str, budget: float, *, once: bool, now: float) -> int:
        """Reserve this attempt. Everything is looked at and written in one transaction."""
        with self._db() as db:
            if db.execute("SELECT 1 FROM holds WHERE project = ? AND base = ?", (project, base)).fetchone() is not None:
                raise PolicyDenied("a sealed comparison on this base is being decided; a further try would change what it cost. End that candidate first")
            states = [s for s, in db.execute("SELECT state FROM attempts WHERE project = ? AND base = ? AND what = ?", (project, base, what))]
            if {"OPEN", "BROKEN"} & set(states):
                raise PolicyDenied("an attempt at this is running or was interrupted; an owner settles it before another one starts")
            if once and "ENDED" in states:
                raise PolicyDenied("this candidate was measured on this model already; a round is not repeated until it passes")
            if once and len(states) > MAX_RETRIES:
                raise PolicyDenied(f"this round was interrupted {len(states)} times; it is not tried again")
            return int(db.execute("INSERT INTO attempts (project, base, what, once, state, spend, begun, touched) VALUES (?, ?, ?, ?, 'OPEN', ?, ?, ?)",
                                  (project, base, what, once, budget, now, now)).lastrowid or 0)

    def _change(self, n: int, sets: str, values: tuple[Any, ...]) -> None:
        with self._db() as db:
            if db.execute(f"UPDATE attempts SET {sets} WHERE n = ? AND state = 'OPEN'", (*values, n)).rowcount != 1:        # noqa: S608 - `sets` is this file's own
                raise PolicyDenied("this attempt was given up and settled; what it still finds counts for nothing")

    def spent_at_least(self, n: int, spend: float, now: float) -> None:
        self._change(n, "spend = MAX(spend, ?), touched = ?", (spend, now))

    def end(self, n: int, spend: float, statement: Mapping[str, Any], now: float) -> None:
        self._change(n, "state = 'ENDED', spend = ?, statement = ?, touched = ?", (spend, json.dumps(statement), now))

    def statement(self, project: str, n: int) -> dict[str, Any]:
        """The signed statement of an attempt that ended: whoever lost the answer gets the same one again, never another measurement."""
        with self._db() as db:
            row = db.execute("SELECT statement FROM attempts WHERE project = ? AND n = ? AND state = 'ENDED'", (project, n)).fetchone()
        if row is None:
            raise NotFound(f"this project has no ended attempt {n}")
        return dict(json.loads(row[0]))

    def broke(self, n: int) -> None:
        with self._db() as db:
            db.execute("UPDATE attempts SET state = 'BROKEN' WHERE n = ? AND state = 'OPEN'", (n,))

    def settle(self, project: str, n: int, settlement: Mapping[str, Any], now: float) -> None:
        """End an interrupted attempt; `settlement` was checked by the service. Its cost stays. One that may still be running is not settled."""
        with self._db() as db:
            row = db.execute("SELECT state, touched FROM attempts WHERE project = ? AND n = ?", (project, n)).fetchone()
            if row is None or row[0] not in ("OPEN", "BROKEN"):
                raise PolicyDenied(f"this project has no interrupted attempt {n}")
            if row[0] == "OPEN" and now - row[1] < LOST_AFTER_S:
                raise PolicyDenied(f"attempt {n} may still be running; it is given up {LOST_AFTER_S // 3600} hours after its last trial")
            db.execute("UPDATE attempts SET state = 'SETTLED', settlement = ? WHERE n = ?", (json.dumps(settlement), n))

    def hold(self, project: str, base: str, holder: str) -> None:
        with self._db() as db:
            got = db.execute("SELECT holder FROM holds WHERE project = ? AND base = ?", (project, base)).fetchone()
            if got is not None and got[0] != holder:
                raise PolicyDenied("the sealed comparison of another candidate on this base is being decided")
            if db.execute("SELECT 1 FROM attempts WHERE project = ? AND base = ? AND state IN ('OPEN', 'BROKEN')", (project, base)).fetchone():
                raise PolicyDenied("an attempt on this base is running or was interrupted; it is settled before the cost is stated")
            db.execute("INSERT OR IGNORE INTO holds (project, base, holder) VALUES (?, ?, ?)", (project, base, holder))

    def release(self, project: str, base: str, holder: str) -> None:
        with self._db() as db:
            db.execute("DELETE FROM holds WHERE project = ? AND base = ? AND holder = ?", (project, base, holder))

    def account(self, project: str, base: str) -> dict[str, Any]:
        """{"spent_on_base_usd", "attempts", "hold"} of one project, read at one moment."""
        with self._db() as db:
            rows = db.execute("SELECT n, base, what, begun, state, spend, settlement FROM attempts WHERE project = ? AND base = ? ORDER BY n", (project, base)).fetchall()
            held = db.execute("SELECT n, holder FROM holds WHERE project = ? AND base = ?", (project, base)).fetchone()
        return {"spent_on_base_usd": float(sum(r[5] for r in rows)), "hold": held and {"n": held[0], "candidate_id": held[1]},
                "attempts": [{**dict(zip(("n", "base_digest", "what", "begun", "state", "spend_usd"), r)), "settlement": r[6] and json.loads(r[6])} for r in rows]}

    def spent(self, project: str, base: str) -> float:
        return float(self.account(project, base)["spent_on_base_usd"])


@dataclass
class Attempt:
    """One reserved attempt while it runs."""
    book: RoundBook
    n: int
    clock: Callable[[], datetime]
    spent: float = 0.0
    traces: frozenset[str] = frozenset()
    statement: dict[str, Any] = field(default_factory=dict)

    def cost(self, usd: float) -> None:
        self.spent += usd
        self.book.spent_at_least(self.n, self.spent, self.clock().timestamp())


class EvaluationRounds:
    def __init__(self, executor: HarnessExecutor, verifier: AdmissionVerifier, credential: LoadedCredential, book: RoundBook, *, records: ProjectRecords,
                 manifests: Callable[[str], Mapping[str, Any] | None], trust: ReviewerTrust, controls: Callable[[], Mapping[str, str]], environment_digest: str,
                 clock: Callable[[], datetime], grading: str = GRADING):
        """`records`: the one project this object serves. `manifests(digest)`: the K5 manifest of a task by the digest that its admission signs. `trust`: the
        register of keys. `controls()`: {"policy", "middleware"}: the digests of the active policy bundle and the mandatory middleware of the trials (C17.8)."""
        self.executor, self.verifier, self.credential = executor, verifier, credential
        self.book, self.clock, self.records, self.manifests, self.trust = book, clock, records, manifests, trust
        self.controls, self.environment, self.grading = controls, environment_digest, grading

    @property
    def project_id(self) -> str:
        return self.records.project_id

    def _sign(self, body: Mapping[str, Any]) -> dict[str, Any]:
        return sign({"project_id": self.project_id, **body}, self.credential)

    def _in_force(self, base: Harness) -> None:
        if self.records.installed() != base.digest():
            raise PolicyDenied("this is not the harness installed in the project; a harness that is a candidate is evaluated after it was registered")

    @contextmanager
    def _attempt(self, base: Harness, what: str, budget: float, *, once: bool) -> Iterator[Attempt]:
        if other := same_controls(base):
            raise PolicyDenied(f"this service does not run the code of the base harness: {other[:3]}")
        a = Attempt(self.book, self.book.begin(self.project_id, base.digest(), what, budget, once=once, now=self.clock().timestamp()), self.clock)
        try:
            yield a
        except BaseException:
            self.book.broke(a.n)
            raise
        self.book.end(a.n, a.spent, a.statement, self.clock().timestamp())

    # ---- the book, for this project only
    def account(self, base_digest: str) -> dict[str, Any]:
        return self.book.account(self.project_id, base_digest)

    def result(self, n: int) -> dict[str, Any]:
        return self.book.statement(self.project_id, n)

    def settle(self, settlement: Mapping[str, Any]) -> None:
        """An owner of this project gives an interrupted attempt up: {"body": `settlement_body`, "signer", "key_id", "signature"}, signed with the key that
        the register names as theirs (OWNER_APPROVER). A name alone settles nothing."""
        body = thaw(settlement.get("body") or {})
        rows = {a["n"]: a for a in self.account(str(body.get("base_digest")))["attempts"]}
        why = body.get("why")
        if not isinstance(why, str) or not why.strip():
            raise ValidationError("whoever settles an attempt gives a reason")
        if body.get("n") not in rows or body != settlement_body(self.project_id, rows[body["n"]], why):
            raise PolicyDenied("the settlement is not about an attempt of this project")
        signer = settlement.get("signer")
        self.trust.verify(signer, OWNER_APPROVER, settlement.get("key_id") or "", body, settlement.get("signature"), "settlement of an interrupted evaluation")
        if signer not in self.records.owners():
            raise PolicyDenied(f"{signer} is no owner of this project")
        self.book.settle(self.project_id, body["n"], thaw(settlement), self.clock().timestamp())

    def ledger(self, base_digest: str, *, challenge: str, hold_for: str | None = None) -> dict[str, Any]:
        """What every try of this project on this base cost up to now, and the hold that is in the book. `hold_for`: the candidate whose sealed comparison is
        next; no try on the base starts until it ended."""
        if hold_for is not None:
            rec = self.records.candidate(hold_for)
            if rec["state"] != "VALIDATED" or rec["base_digest"] != base_digest:
                raise PolicyDenied(f"candidate {hold_for} is {rec['state']}; the book is held for a validated candidate on its own base")
            self.book.hold(self.project_id, base_digest, hold_for)
        now = self.account(base_digest)
        return self._sign({"statement": LEDGER, "base_digest": base_digest, "challenge": challenge, "hold": now["hold"], "spent_on_base_usd": now["spent_on_base_usd"]})

    def release(self, candidate_id: str) -> None:
        """Take the hold of a candidate away, which its own record must show as ended."""
        rec = self.records.candidate(candidate_id)
        if rec["state"] not in ENDED:
            raise PolicyDenied(f"candidate {candidate_id} is {rec['state']}; its hold ends with it")
        self.book.release(self.project_id, rec["base_digest"], candidate_id)

    def _admitted(self, admissions: Iterable[SignedAdmission], wanted: Mapping[str, str]) -> dict[str, TaskAdmission]:
        out = {}
        for sa in admissions:
            a = self.verifier.verify(sa)
            if a.task_id not in wanted:
                continue
            if a.set != wanted[a.task_id]:
                raise PolicyDenied(f"{a.task_id} is a {a.set} task; here only a {wanted[a.task_id]} task may be used (FR-EV-05)")
            out[a.task_id] = a
        if missing := sorted(set(wanted) - set(out)):
            raise PolicyDenied(f"no signed admission for {missing}")
        return out

    def _authors(self, admission: TaskAdmission) -> list[dict[str, str]]:
        """Who wrote the task and who approved its tests, from the manifest that the admission signs and from the admission itself."""
        m = self.manifests(admission.manifest_digest)
        who = ((m or {}).get("produced_by") or {}).get("principal") or {}
        if m is None or record_digest(thaw(m)) != admission.manifest_digest or not who.get("id") or not who.get("kind"):
            raise PolicyDenied(f"{admission.task_id}: the signed record of the task does not say who wrote it")
        return [{"id": who["id"], "kind": who["kind"]}, *([{"id": admission.reviewer, "kind": "human"}] if admission.reviewer else [])]

    def _trials(self, harness: Harness, model: str, admitted: Mapping[str, TaskAdmission], sets: Mapping[str, str], trials: int,
                share: float, attempt: Attempt) -> list[Trajectory]:
        out = []
        for task in sorted(admitted):
            tests = tuple(admitted[task].admitted_tests)
            for k in range(1, trials + 1):
                got = self.executor.rollout(harness, model, task, k, share, tests)
                tr = got.result
                if tr.status not in TRIAL_STATUS:
                    raise ValidationError(f"{task}#{k}: unknown trial status {tr.status!r}")
                cost = _money(tr.spend_usd, f"{task}#{k}: spend", positive=False)
                known = tr.status != "INFRA_FAILURE" and cost > 0                           # a lost trial may have cost anything up to its share
                attempt.cost(cost if known else max(cost, share))
                if cost > share + 1e-9:
                    raise PolicyDenied(f"{task}#{k} spent USD {cost}, above its share {share}; the round ends")
                outcome = "ABORTED" if tr.status == "INFRA_FAILURE" else "FAIL"
                if tr.status == "OK":
                    score, why = _graded_score(tr, tests)
                    if why or tr.grading != self.grading or tr.environment_digest != self.environment:
                        raise PolicyDenied(f"{task}#{k}: {why or 'not graded or not run as the round requires'}")
                    outcome = "PASS" if score == 1.0 else "FAIL"
                if outcome != "ABORTED" and (p := strategy_problems(harness, got.seen)):
                    raise PolicyDenied(f"{task}#{k} did not run with the evaluated harness", issues=p[:3])
                if outcome != "ABORTED" and not got.seen.tokens > 0:               # a cost nobody recorded is not a cost of zero
                    raise PolicyDenied(f"{task}#{k}: no usage of the model is recorded, so what the trial cost is not known")
                if got.seen.trace_ref in attempt.traces:
                    raise PolicyDenied(f"{task}#{k}: the run {got.seen.trace_ref} was shown before in this round")
                attempt.traces |= {got.seen.trace_ref}
                out.append(Trajectory(task, k, sets[task], outcome, got.seen))
        return out

    def observe_training(self, base: Harness, model: str, admissions: Sequence[SignedAdmission], tasks: Sequence[str], *, trials: int, budget_usd: float) -> dict[str, Any]:
        if type(trials) is not int or trials < K_MIN or not tasks or len(set(tasks)) != len(tasks):
            raise ValidationError(f"a diagnosis needs distinct tasks with at least {K_MIN} trials each")
        sets = {t: "TRAINING" for t in tasks}
        budget = _money(budget_usd, "budget", positive=True)
        self._in_force(base)
        admitted = self._admitted(admissions, sets)
        authors = {t: self._authors(a) for t, a in admitted.items()}
        with self._attempt(base, f"diagnosis:{model}", budget, once=False) as attempt:
            rows = self._trials(base, model, admitted, sets, trials, budget / (len(tasks) * trials), attempt)
            reports = [diagnose_task([r for r in rows if r.task_id == t], base) for t in sorted(tasks)]
            attempt.statement = self._sign({"statement": DIAGNOSIS, "base_digest": base.digest(), "model": model, "tasks": sorted(tasks), "trials": trials, "spend_usd": attempt.spent,
                                            "authors": authors, "reports": reports, "clusters": cluster_failures(reports), "facts": family_facts(reports)})
        return attempt.statement

    def _candidate(self, base: Harness, candidate_id: str) -> tuple[Harness, dict[str, Any], dict[str, Any]]:
        """(the candidate, built here from the base, its plan, its registration); refused before a trial runs or money is spent."""
        self._in_force(base)
        rec, registered = self.records.registered(candidate_id)
        plan = rec["plan"]
        if problems := plan_problems(plan):
            raise PolicyDenied("the plan of the candidate is refused", issues=problems)
        if plan["base_digest"] != base.digest():
            raise PolicyDenied("the plan is about another base harness")
        found = verified(rec["diagnosis"], DIAGNOSIS, self.trust)
        if (found["project_id"], found["base_digest"], found["model"], list(found["tasks"])) != (self.project_id, base.digest(), plan["models"][0], list(plan["training_tasks"])):
            raise PolicyDenied("the candidate does not rest on a diagnosis that this service made for this project, base and model")
        candidate = build(base, plan["unit"], plan["value"])
        seen = check_candidate(base, candidate).refuse()
        if candidate.digest() != plan["candidate_digest"]:
            raise PolicyDenied("what the evaluation service built is not the candidate of the plan")
        if problems := entry_problems(plan["entries"], seen.files):                      # AT-FR-EV-14: no manifest, no evaluation
            raise PolicyDenied("the candidate has no valid change manifest", issues=problems)
        return candidate, plan, registered

    def validate(self, base: Harness, candidate_id: str, admissions: Sequence[SignedAdmission], *, model: str | None = None) -> dict[str, Any]:
        """One round of a registered candidate on its plan's first model, or the transfer round on another model of the plan."""
        candidate, plan, registered = self._candidate(base, candidate_id)
        model = model or plan["models"][0]
        if model not in plan["models"]:
            raise PolicyDenied(f"{model} is not a model of the plan")
        sets = {**{t: "TRAINING" for t in plan["training_tasks"]}, **{t: "VALIDATION" for t in plan["validation_tasks"]}}
        admitted = self._admitted(admissions, sets)
        controls = dict(self.controls())
        share = plan["budget_usd"] / (2 * len(sets) * plan["trials"])
        with self._attempt(base, f"round:{candidate.digest()}:{model}", float(plan["budget_usd"]), once=True) as attempt:
            before = self._trials(base, model, admitted, sets, plan["trials"], share, attempt)
            after = self._trials(candidate, model, admitted, sets, plan["trials"], share, attempt)
            if dict(self.controls()) != controls:
                raise PolicyDenied("the policy or the mandatory middleware changed during the round")
            seen = check_candidate(base, candidate)

            def outcomes(rows: list[Trajectory]) -> dict[str, list[str]]:
                return {t: [r.outcome for r in rows if r.task_id == t] for t in sorted(sets)}
            # A-P23-1: what a validation run showed, and nothing else, says that the change acted and what it costs to run. Training stands apart
            counted = {s: [r for r in after if r.outcome != "ABORTED" and r.set == s] for s in ("TRAINING", "VALIDATION")}

            def acted(s: str) -> dict[str, dict[str, Any]]:
                """unit -> {trial: the runs of the candidate in which it acted, and the digest of the trace that shows it}"""
                return {u: {r.key: {"runs": k, "trace_digest": r.seen.digest()} for r in counted[s] if (k := units_seen(u, candidate, r.seen))} for u in seen.units}

            def tokens(s: str) -> float | None:
                return sum(r.seen.tokens for r in counted[s]) / len(counted[s]) if counted[s] else None
            reports = {name: [diagnose_task([r for r in rows if r.task_id == t], base) for t in sorted(sets)] for name, rows in (("before", before), ("after", after))}
            attempt.statement = self._sign({
                "statement": ROUND, "registered": registered, "plan_digest": record_digest(plan), "base_digest": base.digest(), "candidate_digest": candidate.digest(), "model": model,
                "changed_files": list(seen.files), "units": list(seen.units), "rollouts": {"before": outcomes(before), "after": outcomes(after)},
                "executed": acted("VALIDATION"), "tokens_per_task": tokens("VALIDATION"), "training": {"executed": acted("TRAINING"), "tokens_per_task": tokens("TRAINING")},
                "traces": {r.key: r.seen.digest() for r in after},
                "pools": {"dev": sorted(plan["training_tasks"]), "val": sorted(plan["validation_tasks"])}, "reports": reports, "controls": controls,
                "environment_digest": self.environment, "grading": self.grading, "spend_usd": attempt.spent})
        return attempt.statement

    def security(self, base: Harness, candidate_id: str) -> dict[str, Any]:
        candidate, plan, registered = self._candidate(base, candidate_id)
        return self._sign({"statement": SECURITY, "registered": registered, "plan_digest": record_digest(plan), "base_digest": base.digest(), **run_suite(base, candidate)})
