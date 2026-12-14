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
when it is loaded (`TrialRegister.load` raises).

Human cost (EXIT 8): every human minute is accounted by kind (`HUMAN_COST_PARTS`):

* approval_review: minutes a person spent deciding approvals in the trial (measured per trial);
* fallback_qa: minutes of human QA where exact criterion matching failed (amendment 3; measured per trial);
* owner_audit: the owner's CR-0012 C3 audit minutes of the batch, charged to the candidate arm (F);
* qa_preparation: the per-slice human QA pre-attestation minutes, charged to arm F and amortised evenly over the F
  trials of that slice in the batch (amendment 3 item 5; `QA_PREPARATION_METHOD` is stated in every report).
"""
from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest, thaw

HUMAN_COST_PARTS = ("approval_review", "fallback_qa", "owner_audit", "qa_preparation")
PER_TRIAL_PARTS = ("approval_review", "fallback_qa")
QA_PREPARATION_METHOD = ("human QA pre-attestation minutes of each slice are charged to arm F and amortised evenly "
                         "over the arm F trials of that slice in the run batch (CR-0012 amendment 3 item 5)")
GENESIS = "sha256:" + "0" * 64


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
        if preregistration is not None:
            self._bind(preregistration)
            body = {"event": "bind", "preregistration": preregistration.digest}
            self._append(body)
            self._apply(body)

    def _bind(self, pre: Any) -> None:
        if not getattr(pre, "verified", False):
            raise PolicyDenied("a trial register binds only a verified owner preregistration (N03)")
        if pre.batch_id != self.batch_id:
            raise PolicyDenied(f"preregistration is for batch {pre.batch_id}, not {self.batch_id}")
        self._inventory = {e["trial_id"]: e for e in pre.inventory}

    @property
    def sealed(self) -> bool:
        return self.head_record is not None

    # ------------------------------------------------------------------ persistence
    def _append(self, body: dict) -> None:
        if self.head_record is not None:
            raise PolicyDenied(f"trial register {self.batch_id} is sealed: nothing is appended after its signed head")
        line = {"prev": self.head, "batch_id": self.batch_id, **body}
        line["hash"] = record_digest(line)
        if self.path is not None:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(line, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
        self._lines.append(line)
        self.head = line["hash"]

    @classmethod
    def load(cls, batch_id: str, path: str | os.PathLike, *, preregistration: Any = None) -> "TrialRegister":
        reg = cls(batch_id)
        if preregistration is not None:
            reg._bind(preregistration)
        p = Path(path)
        for n, raw in enumerate(p.read_text("utf-8").splitlines(), 1):
            line = json.loads(raw)
            h = line.pop("hash", None)
            if line.get("prev") != reg.head or record_digest(line) != h or line.get("batch_id") != batch_id:
                raise PolicyDenied(f"trial register line {n} altered, removed or out of order (no silent discards)")
            reg._apply({k: v for k, v in line.items() if k not in ("prev", "batch_id")})
            reg._lines.append({**line, "hash": h})
            reg.head = h
        if preregistration is not None and reg.preregistration_digest != preregistration.digest:
            raise PolicyDenied("the register on disk is not bound to this preregistration")
        reg.path = p
        return reg

    def _apply(self, body: Mapping[str, Any]) -> None:
        if body["event"] == "bind":
            if self.entries or self.preregistration_digest is not None:
                raise PolicyDenied("a register binds its preregistration once, on its first line")
            self.preregistration_digest = body["preregistration"]
        elif body["event"] == "seal":
            self.unsealed_head, self.head_record = body["head"], dict(body["record"])
        elif body["event"] == "start":
            self.entries[body["trial_id"]] = TrialEntry(body["trial_id"], body["arm"], body["task"], body["index"],
                                                        registration=body.get("registration", ""))
        else:
            e = self.entries[body["trial_id"]]
            e.outcome, e.score = body["outcome"], body["score"]
            e.infrastructure_failure, e.human_minutes = body["infrastructure_failure"], dict(body["human_minutes"])
            e.labels = dict(body.get("labels") or {})
            e.execution = dict(body["execution"]) if body.get("execution") else None

    # ------------------------------------------------------------------ writes
    def start(self, trial_id: str, *, arm: str, task: str, index: int) -> str:
        """Enter a trial BEFORE it runs. A second trial for the same (arm, task, index) is refused (no reruns); on a
        bound register, so is any trial that is not exactly in the preregistered inventory. Returns the start line's
        hash (the trial's registration digest)."""
        if self._inventory is not None and self._inventory.get(trial_id) != \
                {"trial_id": trial_id, "arm": arm, "task": task, "index": int(index)}:
            raise PolicyDenied(f"trial {trial_id} ({arm}, {task}, {index}) is not in the preregistered inventory (N03)")
        if trial_id in self.entries:
            raise PolicyDenied(f"trial {trial_id} already registered")
        if any((e.arm, e.task, e.index) == (arm, task, index) for e in self.entries.values()):
            raise PolicyDenied(f"arm {arm} task {task} trial {index} already started: a rerun would discard a result")
        body = {"event": "start", "trial_id": trial_id, "arm": arm, "task": task, "index": int(index)}
        self._append(body)
        self._apply({**body, "registration": self.head})
        return self.head

    def finish(self, trial_id: str, *, outcome: str | None = None, score: float | None = None,
               human_minutes: Mapping[str, Any] | None = None, infrastructure_failure: bool = False,
               labels: Mapping[str, str] | None = None, execution: Mapping[str, Any] | None = None) -> None:
        """End a started trial once. With `execution` (the evaluation service's signed asmh-trial-execution/1
        record) every value comes from that record and none may be given beside it; its signature is checked by the
        resolver. Without it the caller's outcome, score, minutes and labels are kept, and the trial can only ever
        reach a DESCRIPTIVE result (re-review N03)."""
        e = self.entries.get(trial_id)
        if e is None:
            raise PolicyDenied(f"trial {trial_id} was never started")
        if e.outcome is not None:
            raise PolicyDenied(f"trial {trial_id} already ended ({e.outcome}): results are never replaced")
        if execution is not None:
            if outcome is not None or score is not None or human_minutes is not None or labels or infrastructure_failure:
                raise ValidationError("a trial ends with its signed execution record alone: no caller values beside it")
            b = (execution.get("body") if isinstance(execution, Mapping) else None) or {}
            if b.get("trial_id") != trial_id or b.get("registration") != e.registration \
                    or b.get("batch_id") != self.batch_id:
                raise PolicyDenied(f"the execution record is not for trial {trial_id} as registered")
            outcome, score = b.get("outcome"), b.get("score")
            infrastructure_failure, human_minutes = bool(b.get("infrastructure_failure")), b.get("human_minutes") or {}
            labels = {"isolation": str(b.get("isolation")), "model": str(b.get("model"))}
        if human_minutes is None:
            raise ValidationError("a trial ends with its per-trial human minutes")
        if not outcome:
            raise ValidationError("a trial ends with an outcome")
        if infrastructure_failure:
            score = None
        elif isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 1:
            raise ValidationError("a trial that is not an infrastructure failure needs a score in [0, 1]")
        missing = [k for k in PER_TRIAL_PARTS if k not in human_minutes]
        extra = sorted(set(human_minutes) - set(PER_TRIAL_PARTS))
        if missing or extra:
            raise ValidationError(f"per-trial human minutes need exactly {list(PER_TRIAL_PARTS)} "
                                  f"(missing {missing}, unknown {extra})")
        mins = {k: _minutes(human_minutes[k], f"human_minutes.{k}") for k in PER_TRIAL_PARTS}
        body = {"event": "finish", "trial_id": trial_id, "outcome": outcome,
                "score": None if score is None else float(score), "infrastructure_failure": bool(infrastructure_failure),
                "human_minutes": mins, "labels": {str(k): str(v) for k, v in (labels or {}).items()}}
        if execution is not None:
            body["execution"] = thaw(execution)
        self._append(body)
        self._apply(body)

    def seal(self, head_record: Mapping[str, Any]) -> None:
        """Close the register with the evaluation service's signed head record (asmh.evals.results
        register_head_body over `head`). Refused while a trial is open or when the record names another head; the
        resolver checks its signature. Nothing is appended afterwards."""
        if self.open_trials():
            raise PolicyDenied(f"trials started but never ended: {self.open_trials()}")
        b = (head_record.get("body") if isinstance(head_record, Mapping) else None) or {}
        if b.get("head") != self.head or b.get("batch_id") != self.batch_id or b.get("count") != len(self):
            raise PolicyDenied("the head record does not name this register's current head")
        body = {"event": "seal", "head": self.head, "record": thaw(head_record)}
        self._append(body)
        self._apply(body)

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
        """The arm's human minutes by kind (HUMAN_COST_PARTS). Audit and QA preparation go to the candidate arm only;
        QA preparation of a slice is charged once, amortised over the candidate's trials of that slice."""
        mine = [e for e in self.entries.values() if e.arm == arm]
        out = {k: sum(float(e.human_minutes.get(k, 0.0)) for e in mine) for k in PER_TRIAL_PARTS}
        out["owner_audit"] = _minutes(audit_minutes, "audit_minutes") if arm == candidate else 0.0
        prep = 0.0
        if arm == candidate:
            slices = {(slice_of_task or {}).get(e.task) for e in mine}
            for sid, m in (qa_preparation_by_slice or {}).items():
                if sid in slices:
                    prep += _minutes(m, f"qa_preparation_by_slice.{sid}")
        out["qa_preparation"] = prep
        return out

    def per_trial_qa_preparation(self, *, candidate: str = "F", qa_preparation_by_slice: Mapping[str, float],
                                 slice_of_task: Mapping[str, str]) -> dict[str, float]:
        """The amortised QA preparation minutes per candidate trial (reported with QA_PREPARATION_METHOD)."""
        by_slice: dict[str, list[str]] = {}
        for e in self.entries.values():
            if e.arm == candidate and slice_of_task.get(e.task) is not None:
                by_slice.setdefault(slice_of_task[e.task], []).append(e.trial_id)
        return {t: _minutes(qa_preparation_by_slice.get(s, 0.0), "qa_preparation") / len(ts)
                for s, ts in by_slice.items() for t in ts}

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

__all__ = ["REQUIRED_LABELS", "HUMAN_COST_PARTS", "PER_TRIAL_PARTS", "QA_PREPARATION_METHOD", "TrialEntry", "TrialRegister",
           "require_parts"]
