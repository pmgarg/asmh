"""Trial register and human cost accounting of a vertical-slice run batch (S1.15.2; CR-0012 C4 and amendment 3;
checkpoint 12 pre-trial review EXIT 8 and 9).

No silent discards (amendment 3 item 3): every trial is entered in the register when it STARTS, before anything is
known about its result, and is ended exactly once with its outcome. The scores the registered analysis uses are
derived from the register only (`TrialRegister.scores`), so

* a trial that was started and never ended refuses the analysis (it cannot be dropped by not reporting it);
* a second trial for the same (arm, task, index) refuses the analysis (no rerun of an unlucky trial);
* every outcome stays in the statistics: DONE, AWAITING_HUMAN, STALLED, BUDGET_EXHAUSTED, ROUND_LIMIT, ... with the
  graded score (an unsuccessful trial scores what its admitted hidden tests give, usually 0), and an infrastructure
  failure as None, which the protocol scores as its registered infrastructure_failure_score;
* the report carries the count of trials by outcome per arm and the register digest.

The register is an append-only JSON-lines file whose entries are hash-chained, so a removed or edited line is found
when it is loaded (`TrialRegister.load` raises). A last line cut off by a crash is refused too, with the command that drops it.

Human cost (EXIT 8): every human minute is accounted by kind (`HUMAN_COST_PARTS`):

* approval_review: minutes a person spent deciding approvals in the trial (measured per trial);
* fallback_qa: minutes of human QA where exact criterion matching failed (amendment 3; measured per trial);
* owner_audit: the owner's CR-0012 C3 audit minutes of the batch, charged to the candidate arm (F);
* qa_preparation: the per-slice human QA pre-attestation minutes, amortised evenly over the F and F-minus trials of
  that slice in the batch (protocol v3; amendment 3 item 5; `QA_PREPARATION_METHOD` is stated in every report).
"""
from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import Conflict, PolicyDenied, ValidationError, line_log, record_digest, thaw

HUMAN_COST_PARTS = ("approval_review", "fallback_qa", "owner_audit", "qa_preparation")
PER_TRIAL_PARTS = ("approval_review", "fallback_qa")
QA_PREPARATION_METHOD = ("human QA pre-attestation minutes of each slice are amortised evenly over that slice's arm F "
                         "and F-minus trials of the run batch; each arm carries its trials' share (protocol v3 "
                         "human_steps.qa_manifest.cost, CR-0012 amendment 3 item 5)")
GENESIS = "sha256:" + "0" * 64
CRITERION_VERDICTS = ("PASS", "FAIL")


def grading_result(grading: Any) -> tuple[float, float]:
    """The primary endpoint of one graded trial (re-review M03): complete_product_success is BINARY, 1.0 only when
    the product passed every hidden acceptance criterion the grader evaluated, else 0.0. The share of criteria passed
    is returned beside it and is reported only as a DESCRIPTIVE coverage figure, never as the primary score.
    `grading["criteria"]` maps criterion id -> PASS | FAIL; an empty or malformed set never succeeds (ValidationError)."""
    crit = grading.get("criteria") if isinstance(grading, Mapping) else None
    if not isinstance(crit, Mapping) or not crit or any(v not in CRITERION_VERDICTS for v in crit.values()) \
            or any(not isinstance(k, str) or not k for k in crit):
        raise ValidationError("criterion-level grading is a non-empty map of criterion id -> PASS | FAIL")
    passed = sum(1 for v in crit.values() if v == "PASS")
    return (1.0 if passed == len(crit) else 0.0), passed / len(crit)


def _minutes(v: Any, what: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
        raise ValidationError(f"{what} must be a finite number of minutes >= 0")
    return float(v)


@dataclass
class TrialEntry:
    trial_id: str
    arm: str
    task: str
    index: int
    outcome: str | None = None            # None while the trial runs
    score: float | None = None
    infrastructure_failure: bool = False
    human_minutes: dict = field(default_factory=dict)
    labels: dict = field(default_factory=dict)  # {"isolation": MICROVM|CONTAINER|..., "model": PROVIDER|TEST_DOUBLE}
    registration: str = ""                # hash of the trial's start line (arm F projects carry it: N03)
    authorization: dict | None = None     # CP16-03: the authorization it started under ({digest, content})
    execution: dict | None = None         # the signed asmh-trial-execution/1 record it ended with (N03)


class TrialRegister:
    """Append-only, hash-chained register of one run batch. `path` None keeps it in memory (tests).

    Re-review N03: bound to the owner's signed preregistration (asmh.evals.results.verify_preregistration), the
    register's first line names its digest and `start` refuses any trial outside that exact inventory; `start`
    returns the start line's hash, which an arm F project carries in its fixed evaluation data, so the event log
    shows the registration came first. A trial ends with the evaluation service's signed execution record, and the
    final head is sealed with the service's signed head record; nothing is appended after the seal. Only a bound,
    sealed register with signed executions reaches a qualified analysis (asmh.evals.results.resolve_batch)."""

    def __init__(self, batch_id: str, path: str | os.PathLike | None = None, *, preregistration: Any = None):
        if not batch_id:
            raise ValidationError("a trial register needs a batch id")
        self.batch_id, self.path = batch_id, None if path is None else Path(path)
        self.entries: dict[str, TrialEntry] = {}
        self.head = GENESIS
        self._lines: list[dict] = []
        self.preregistration_digest: str | None = None
        self.unsealed_head: str | None = None
        self.head_record: dict | None = None
        self._inventory: dict[str, Mapping[str, Any]] | None = None
        self._prereg: str | None = None
        if preregistration is not None:
            self._bind(preregistration)
            self._write({"event": "bind", "preregistration": preregistration.digest})

    def _bind(self, pre: Any) -> None:
        if not getattr(pre, "verified", False):
            raise PolicyDenied("a trial register binds only a verified owner preregistration (N03)")
        if pre.batch_id != self.batch_id:
            raise PolicyDenied(f"preregistration is for batch {pre.batch_id}, not {self.batch_id}")
        self._inventory = {e["trial_id"]: dict(e) for e in pre.inventory}
        self._prereg = pre.digest

    @property
    def sealed(self) -> bool:
        return self.head_record is not None

    # ------------------------------------------------------------------ one rule for writes and replay (M04)
    def _check(self, body: Mapping[str, Any]) -> None:
        """Every line, written now or replayed from disk, passes the same checks against the state before it:
        nothing after the seal; the binding only first and only to the expected preregistration; a start only for an
        inventory trial, never twice and never a second trial in the same slot; a finish only for a started, open
        trial, its execution record naming this batch, trial and the start line's hash, with valid minutes and score;
        the seal only over the current head, with no open trial."""
        ev = body.get("event")
        if self.head_record is not None:
            raise PolicyDenied(f"trial register {self.batch_id} is sealed: nothing follows its signed head")
        if ev == "bind":
            if self._lines or self.preregistration_digest is not None:
                raise PolicyDenied("a register binds its preregistration once, on its first line")
            if self._prereg is not None and body.get("preregistration") != self._prereg:
                raise PolicyDenied("the register is bound to another preregistration")
        elif ev == "start":
            tid, slot = body.get("trial_id"), (body.get("arm"), body.get("task"), body.get("index"))
            if self._inventory is not None and self._inventory.get(tid) != \
                    {"trial_id": tid, "arm": slot[0], "task": slot[1], "index": slot[2]}:
                raise PolicyDenied(f"trial {tid} {slot} is not in the preregistered inventory (N03)")
            if self._prereg is not None and self.preregistration_digest != self._prereg:
                raise PolicyDenied("a bound register starts trials only after its binding line")
            if self._prereg is not None:
                a = body.get("authorization")
                c = (a.get("content") if isinstance(a, Mapping) else None) or {}
                if not isinstance(a, Mapping) or a.get("digest") != record_digest(c) \
                        or (c.get("trial_id"), c.get("arm"), c.get("task"), c.get("index")) != (tid, *slot) \
                        or c.get("preregistration_digest") != self._prereg or c.get("batch_id") != self.batch_id:
                    raise PolicyDenied(f"trial {tid}: a bound register starts a trial only under its own "
                                       f"authorization (CP16-03)")
            if tid in self.entries:
                raise PolicyDenied(f"trial {tid} already registered")
            if any((e.arm, e.task, e.index) == slot for e in self.entries.values()):
                raise PolicyDenied(f"arm {slot[0]} task {slot[1]} trial {slot[2]} already started: a rerun would "
                                   f"discard a result")
        elif ev == "finish":
            e = self.entries.get(body.get("trial_id"))
            if e is None:
                raise PolicyDenied(f"trial {body.get('trial_id')} was never started")
            if e.outcome is not None:
                raise PolicyDenied(f"trial {e.trial_id} already ended ({e.outcome}): results are never replaced")
            x = body.get("execution")
            if x is not None:
                b = (x.get("body") if isinstance(x, Mapping) else None) or {}
                if b.get("trial_id") != e.trial_id or b.get("registration") != e.registration \
                        or b.get("batch_id") != self.batch_id:
                    raise PolicyDenied(f"the execution record is not for trial {e.trial_id} as registered")
            if not body.get("outcome"):
                raise ValidationError("a trial ends with an outcome")
            s = body.get("score")
            if body.get("infrastructure_failure"):
                if s is not None:
                    raise ValidationError("an infrastructure failure carries no score")
            elif isinstance(s, bool) or not isinstance(s, (int, float)) or not 0 <= s <= 1:
                raise ValidationError("a trial that is not an infrastructure failure needs a score in [0, 1]")
            mins = body.get("human_minutes")
            if not isinstance(mins, Mapping) or set(mins) != set(PER_TRIAL_PARTS):
                raise ValidationError(f"per-trial human minutes need exactly {list(PER_TRIAL_PARTS)}")
            for k in PER_TRIAL_PARTS:
                _minutes(mins[k], f"human_minutes.{k}")
        elif ev == "seal":
            if self.open_trials():
                raise PolicyDenied(f"trials started but never ended: {self.open_trials()}")
            rb = ((body.get("record") or {}).get("body") if isinstance(body.get("record"), Mapping) else None) or {}
            if body.get("head") != self.head or rb.get("head") != self.head or rb.get("batch_id") != self.batch_id \
                    or rb.get("count") != len(self):
                raise PolicyDenied("the head record does not name this register's current head")
        else:
            raise PolicyDenied(f"unknown register event {ev!r}")

    def _apply(self, body: Mapping[str, Any], line_hash: str) -> None:
        ev = body["event"]
        if ev == "bind":
            self.preregistration_digest = body["preregistration"]
        elif ev == "seal":
            self.unsealed_head, self.head_record = body["head"], thaw(body["record"])
        elif ev == "start":
            self.entries[body["trial_id"]] = TrialEntry(body["trial_id"], body["arm"], body["task"], body["index"],
                                                        registration=line_hash,
                                                        authorization=thaw(body.get("authorization")))
        else:
            e = self.entries[body["trial_id"]]
            e.outcome, e.score = body["outcome"], body["score"]
            e.infrastructure_failure, e.human_minutes = body["infrastructure_failure"], dict(body["human_minutes"])
            e.labels = dict(body.get("labels") or {})
            e.execution = thaw(body["execution"]) if body.get("execution") else None

    def _write(self, body: dict) -> str:
        self._check(body)
        line = {"prev": self.head, "batch_id": self.batch_id, **body}
        line["hash"] = record_digest(line)
        if self.path is not None:
            import fcntl
            with self.path.open("a+b") as f:
                # CP18-04: one writer at a time, and only on the head this register replayed; another process's
                # line (a concurrent start, a second runner) makes this write a Conflict: reload and look again
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                f.seek(0)
                lines = line_log.whole_lines(f.read(), self.path)
                on_disk = json.loads(lines[-1])["hash"] if lines else GENESIS
                if on_disk != self.head:
                    raise Conflict(f"trial register {self.path} was written by another writer: reload it (CP18-04)")
                line_log.append_line(f, json.dumps(line, sort_keys=True).encode())
        self._lines.append(line)
        self.head = line["hash"]
        self._apply(body, line["hash"])
        return line["hash"]

    @classmethod
    def load(cls, batch_id: str, path: str | os.PathLike, *, preregistration: Any = None) -> "TrialRegister":
        """Rebuild a register from disk by replaying every line through the same checks as a write (M04): the chain,
        then `_check` against the state before the line, then the same `_apply` (the registration digest is the
        start line's hash). A duplicate, a line out of rule, or anything after the seal is refused. So is a file whose last line
        was cut off by a crash, with the repair (tools/repair_line_log.py) that drops that line only (P0A-10)."""
        reg = cls(batch_id)
        if preregistration is not None:
            reg._bind(preregistration)
        p = Path(path)
        for n, raw in enumerate(line_log.whole_lines(p.read_bytes(), p), 1):
            try:
                line = dict(json.loads(raw))
            except (ValueError, TypeError):
                raise PolicyDenied(f"trial register line {n} altered: it is no record (no silent discards)") from None
            h = line.pop("hash", None)
            if line.get("prev") != reg.head or record_digest(line) != h or line.get("batch_id") != batch_id:
                raise PolicyDenied(f"trial register line {n} altered, removed or out of order (no silent discards)")
            body = {k: v for k, v in line.items() if k not in ("prev", "batch_id")}
            try:
                reg._check(body)
            except (PolicyDenied, ValidationError) as e:
                raise PolicyDenied(f"trial register line {n} breaks the register's rules: {e.detail}") from None
            reg._lines.append({**line, "hash": h})
            reg.head = h
            reg._apply(body, h)
        if preregistration is not None and reg.preregistration_digest != preregistration.digest:
            raise PolicyDenied("the register on disk is not bound to this preregistration")
        reg.path = p
        return reg

    # ------------------------------------------------------------------ writes
    def start(self, trial_id: str, *, arm: str, task: str, index: int, authorization: Any = None) -> str:
        """Enter a trial BEFORE it runs. A second trial for the same (arm, task, index) is refused (no reruns); on a
        bound register, so is any trial that is not exactly in the preregistered inventory, and any trial without
        its verified authorization (checkpoint 16 review CP16-03: asmh.evals.results.authorize_qualified_trial, which
        re-establishes the owner's protocol approval, the slice qualification and every signing key's current status
        before anything starts). The start line carries the authorization, so the sealed register shows what each
        trial started under. Returns the start line's hash (the trial's registration digest)."""
        body = {"event": "start", "trial_id": trial_id, "arm": arm, "task": task, "index": int(index)}
        if authorization is not None or self._prereg is not None:
            if authorization is None or not getattr(authorization, "verified", False):
                raise PolicyDenied(f"trial {trial_id}: no verified trial authorization (CP16-03)")
            body["authorization"] = {"digest": authorization.digest, "content": authorization.content()}
        return self._write(body)

    def finish(self, trial_id: str, *, outcome: str | None = None, score: float | None = None,
               human_minutes: Mapping[str, Any] | None = None, infrastructure_failure: bool = False,
               labels: Mapping[str, str] | None = None, execution: Mapping[str, Any] | None = None) -> None:
        """End a started trial once. With `execution` (the evaluation service's signed asmh-trial-execution/1
        record) every value comes from that record and none may be given beside it; its signature is checked by the
        resolver. Without it the caller's outcome, score, minutes and labels are kept, and the trial can only ever
        reach a DESCRIPTIVE result (re-review N03)."""
        if execution is not None:
            if outcome is not None or score is not None or human_minutes is not None or labels or infrastructure_failure:
                raise ValidationError("a trial ends with its signed execution record alone: no caller values beside it")
            b = (execution.get("body") if isinstance(execution, Mapping) else None) or {}
            outcome = b.get("outcome")
            score = None if b.get("infrastructure_failure") else grading_result(b.get("grading"))[0]
            infrastructure_failure, human_minutes = bool(b.get("infrastructure_failure")), b.get("human_minutes")
            labels = {"isolation": str(b.get("isolation")), "model": str(b.get("model"))}
        human_minutes = human_minutes or {}
        missing = [k for k in PER_TRIAL_PARTS if k not in human_minutes]
        extra = sorted(set(human_minutes) - set(PER_TRIAL_PARTS))
        if missing or extra:
            raise ValidationError(f"per-trial human minutes need exactly {list(PER_TRIAL_PARTS)} "
                                  f"(missing {missing}, unknown {extra})")
        mins = {k: _minutes(human_minutes[k], f"human_minutes.{k}") for k in PER_TRIAL_PARTS}
        if infrastructure_failure:
            score = None
        body = {"event": "finish", "trial_id": trial_id, "outcome": outcome,
                "score": score if score is None or isinstance(score, bool) or not isinstance(score, (int, float))
                else float(score), "infrastructure_failure": bool(infrastructure_failure),
                "human_minutes": mins, "labels": {str(k): str(v) for k, v in (labels or {}).items()}}
        if execution is not None:
            body["execution"] = thaw(execution)
        self._write(body)

    def seal(self, head_record: Mapping[str, Any]) -> None:
        """Close the register with the evaluation service's signed head record (asmh.evals.results
        register_head_body over `head`). Refused while a trial is open or when the record names another head; the
        resolver checks its signature. Nothing is appended afterwards."""
        self._write({"event": "seal", "head": self.head, "record": thaw(head_record)})

    # ------------------------------------------------------------------ reads
    def open_trials(self) -> list[str]:
        return sorted(t for t, e in self.entries.items() if e.outcome is None)

    def scores(self) -> dict[str, dict[str, list[float | None]]]:
        """{arm: {task: [score by trial index]}} from every registered trial. Refused while any trial is open."""
        if self.open_trials():
            raise PolicyDenied(f"trials started but never ended: {self.open_trials()} (no silent discards)")
        out: dict[str, dict[str, dict[int, float | None]]] = {}
        for e in self.entries.values():
            out.setdefault(e.arm, {}).setdefault(e.task, {})[e.index] = e.score
        return {a: {t: [v for _, v in sorted(by.items())] for t, by in ts.items()} for a, ts in out.items()}

    def outcomes(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for e in self.entries.values():
            k = "INFRASTRUCTURE_FAILURE" if e.infrastructure_failure else str(e.outcome)
            out.setdefault(e.arm, {})[k] = out.setdefault(e.arm, {}).get(k, 0) + 1
        return out

    def human_minutes(self, arm: str, *, candidate: str = "F", audit_minutes: float = 0.0,
                      qa_preparation_by_slice: Mapping[str, float] | None = None,
                      slice_of_task: Mapping[str, str] | None = None) -> dict[str, float]:
        """The arm's human minutes by kind (HUMAN_COST_PARTS). Owner audit goes to the candidate arm only. QA
        preparation of a slice is amortised evenly over that slice's candidate AND F-minus trials (the arms with human
        steps; protocol v3 human_steps.qa_manifest.cost), so each of those arms carries its trials' share."""
        mine = [e for e in self.entries.values() if e.arm == arm]
        out = {k: sum(float(e.human_minutes.get(k, 0.0)) for e in mine) for k in PER_TRIAL_PARTS}
        out["owner_audit"] = _minutes(audit_minutes, "audit_minutes") if arm == candidate else 0.0
        per = self.per_trial_qa_preparation(candidate=candidate, qa_preparation_by_slice=qa_preparation_by_slice or {},
                                            slice_of_task=slice_of_task or {})
        out["qa_preparation"] = sum(per.get(e.trial_id, 0.0) for e in mine)
        return out

    def per_trial_qa_preparation(self, *, candidate: str = "F", qa_preparation_by_slice: Mapping[str, float],
                                 slice_of_task: Mapping[str, str]) -> dict[str, float]:
        """The amortised QA preparation minutes per trial of the candidate and its F-minus ablations (reported with
        QA_PREPARATION_METHOD)."""
        return qa_preparation_shares([(e.trial_id, e.arm, e.task) for e in self.entries.values()],
                                     qa_preparation_by_slice, slice_of_task, candidate=candidate)

    def label_problems(self, arm: str, required: Mapping[str, str]) -> list[str]:
        """Trials of `arm` whose evidence labels are not the required ones (e.g. isolation MICROVM, model PROVIDER):
        a container run or a test-double model is never reported as the qualified configuration (E11, C6)."""
        out = []
        for e in sorted(self.entries.values(), key=lambda e: e.trial_id):
            if e.arm != arm:
                continue
            bad = {k: e.labels.get(k, "UNDECLARED") for k, v in required.items() if e.labels.get(k) != v}
            if bad:
                out.append(f"trial {e.trial_id}: {bad}")
        return out

    @property
    def digest(self) -> str:
        return self.head

    def __len__(self) -> int:
        return len(self.entries)


def human_step_arm(arm: str, candidate: str = "F") -> bool:
    """The arms whose loop has human steps (protocol v3 human_steps.arms: F and F-minus)."""
    return arm == candidate or arm.startswith(candidate + "-")


def qa_preparation_shares(trials: Any, qa_preparation_by_slice: Mapping[str, float],
                          slice_of_task: Mapping[str, str], *, candidate: str = "F") -> dict[str, float]:
    """trial id -> its share of its slice's QA pre-attestation minutes: each slice's minutes divided evenly over that
    slice's trials of the candidate and of every F-minus arm in the batch (protocol v3: "amortised evenly over that
    slice's arm F and F-minus trials of the run batch"). `trials`: (trial_id, arm, task) tuples."""
    by_slice: dict[str, list[str]] = {}
    for tid, arm, task in trials:
        sid = slice_of_task.get(task)
        if human_step_arm(arm, candidate) and sid is not None:
            by_slice.setdefault(sid, []).append(tid)
    return {t: _minutes(qa_preparation_by_slice.get(s, 0.0), "qa_preparation") / len(ts)
            for s, ts in by_slice.items() for t in ts}


def require_parts(minutes: Mapping[str, Any] | None, what: str) -> list[str]:
    """Problems with a human cost breakdown: every HUMAN_COST_PARTS kind present, finite and >= 0."""
    if not isinstance(minutes, Mapping):
        return [f"{what}: no human cost breakdown by kind {list(HUMAN_COST_PARTS)} (EXIT 8)"]
    out = [f"{what}: human cost kind {k} missing" for k in HUMAN_COST_PARTS if k not in minutes]
    out += [f"{what}: unknown human cost kind {k}" for k in sorted(set(minutes) - set(HUMAN_COST_PARTS))]
    for k in HUMAN_COST_PARTS:
        v = minutes.get(k)
        if k in minutes and (isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0):
            out.append(f"{what}: human cost {k} must be a finite number of minutes >= 0")
    return out


REQUIRED_LABELS = {"isolation": "MICROVM", "model": "PROVIDER"}       # what a qualified arm F trial ran under

__all__ = ["human_step_arm", "qa_preparation_shares", "CRITERION_VERDICTS", "grading_result", "REQUIRED_LABELS", "HUMAN_COST_PARTS", "PER_TRIAL_PARTS", "QA_PREPARATION_METHOD", "TrialEntry", "TrialRegister",
           "require_parts"]
