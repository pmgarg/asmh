"""Identity and recovery record of a persistent development trial's kept state (checkpoint 20 review CP20-05).

A real-model development trial that waits for a person keeps its whole state in a directory on the runner and is
resumed by a later process (checkpoint 19 review CP19-01). The directory's name is a SHORT digest prefix of the
reservation (AF_UNIX socket paths under it must stay short), so the name proves nothing: two reservations can resolve
to the same directory. This module keeps, inside the directory, one identity record (``trial-identity.json``) that
says whose state it is and under what it ran, and checks it before any carried state is loaded:

* identity: the COMPLETE reservation and the project id; a resume of another reservation or project is refused;
* environment: the harness commit and tree (and whether the work tree was dirty), the model, the runtime images and
  verification environment digests and the trial configuration. A resume in a different environment is refused
  unless an explicit reconciliation record (format ``asmh-trial-reconciliation/1``) names every changed field with
  its exact old and new value, a reason and who decided, for exactly this generation of the trial;
* budget: the ORIGINAL trial budget is fixed when the trial begins and never reset. Each process's allowance is the
  smaller of its dispatch budget and what the original budget has left after the cumulative spend; nothing is
  allowed once the original budget is spent;
* status: a process marks the record RUNNING (durably) before it drives the trial and ends it, in its orderly
  finalization, as SUSPENDED_AWAITING_HUMAN (a human wait), STOPPED (an orderly stop that may be resumed) or FINISHED
  (a final outcome: never resumed). A resume that finds RUNNING knows the previous process was lost abruptly (killed,
  host loss): it reports ABRUPT_PROCESS_LOSS, and since that process never recorded its spend it is charged its whole
  allowance (an upper bound) unless the reconciliation record states the lost process's spend;
* integrity: the record carries the SHA-256 of its own canonical body (a partial or edited record is refused) and
  of the carried state file it names (a carried file that is not the one recorded is never unpickled). Every write is
  durable and atomic: a temporary file in the same directory, fsync, rename, fsync of the directory. A carried state
  file is written under a generation-specific name BEFORE the record that names it, so the record's rename is the
  single commit point and a crash at any moment leaves a consistent previous record.

Development evidence only; the module decides nothing about qualification.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import pickle
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

FORMAT = "asmh-trial-state/1"
RECONCILIATION_FORMAT = "asmh-trial-reconciliation/1"
IDENTITY_FILE = "trial-identity.json"

RUNNING = "RUNNING"
SUSPENDED = "SUSPENDED_AWAITING_HUMAN"
STOPPED = "STOPPED"
FINISHED = "FINISHED"
STATUSES = (RUNNING, SUSPENDED, STOPPED, FINISHED)

ORDERLY_SUSPENSION = "ORDERLY_SUSPENSION"          # the previous process ended waiting for a person
ORDERLY_STOP = "ORDERLY_STOP"                      # the previous process ended in order for another reason
ABRUPT_PROCESS_LOSS = "ABRUPT_PROCESS_LOSS"        # the previous process never reached its finalization

ENVIRONMENT_FIELDS = ("harness", "model_id", "runtime", "config")
_REQUIRED = {"format": str, "reservation": str, "project_id": (str, type(None)), "status": str, "generation": int,
             "harness": dict, "model_id": str, "runtime": dict, "config": dict, "budget_usd": (int, float),
             "charged_usd": (int, float), "process": dict, "carry": (dict, type(None)), "carried": dict,
             "history": list, "reconciliations": list, "digest": str}
_EPS = 1e-9


class TrialStateError(RuntimeError):
    """The kept state cannot be used as asked: nothing was loaded and nothing was changed."""


@dataclass(frozen=True)
class Environment:
    """What a process runs the trial under. Every value must be JSON data (compared in canonical form)."""
    harness: Mapping[str, Any]            # {"commit", "tree", "dirty"}
    model_id: str
    runtime: Mapping[str, Any]            # runtime image and verification environment digests
    config: Mapping[str, Any]             # the trial's configuration and committed limits

    def as_dict(self) -> dict:
        return {"harness": dict(self.harness), "model_id": self.model_id, "runtime": dict(self.runtime),
                "config": dict(self.config)}


@dataclass(frozen=True)
class Resumption:
    """What a resuming process may use: the carried state, the record (now RUNNING for this process) and its budget."""
    record: dict
    carry: Any
    recovery: str                         # ORDERLY_SUSPENSION | ORDERLY_STOP | ABRUPT_PROCESS_LOSS
    budget_usd: float                     # the original trial budget (never reset)
    charged_usd: float                    # cumulative spend counted before this process (incl. unaccounted_usd)
    unaccounted_usd: float                # a lost process's spend, charged at its upper bound unless reconciled
    allowance_usd: float                  # this process's cap: min(dispatch budget, budget_usd - charged_usd)
    reconciled: tuple[str, ...]           # environment fields an explicit reconciliation accepted


# ------------------------------------------------------------------------------------------------ durable files
def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def file_sha256(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write `path` durably and atomically: tmp in the same directory (never followed if it is a link), fsync,
    rename over the target, fsync of the directory. A crash leaves either the old file or the new one."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass
        raise
    _fsync_dir(path.parent)


def _seal(body: dict) -> dict:
    body = {k: v for k, v in body.items() if k != "digest"}
    return {**body, "digest": sha256_bytes(canonical(body))}


def _write_record(state_dir: Path, record: dict) -> dict:
    sealed = _seal(record)
    atomic_write(Path(state_dir) / IDENTITY_FILE, json.dumps(sealed, indent=1, sort_keys=True).encode())
    return sealed


def read_record(state_dir: Path) -> dict:
    """The identity record of a state directory, checked whole (format, every field and type, its own digest).
    Missing, partial, corrupt or edited: TrialStateError."""
    path = Path(state_dir) / IDENTITY_FILE
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raise TrialStateError(f"{path.parent.name}: no identity record ({IDENTITY_FILE}); the kept state cannot be "
                              "attributed to a reservation and is never loaded") from None
    try:
        rec = json.loads(raw)
    except ValueError as exc:
        raise TrialStateError(f"{path.parent.name}: identity record is not valid JSON (partial or corrupt): "
                              f"{exc}") from None
    if not isinstance(rec, dict):
        raise TrialStateError(f"{path.parent.name}: identity record is not an object")
    missing = sorted(set(_REQUIRED) - set(rec))
    if missing:
        raise TrialStateError(f"{path.parent.name}: identity record is partial: missing {missing}")
    for k, t in _REQUIRED.items():
        if not isinstance(rec[k], t) or (t is int and isinstance(rec[k], bool)):
            raise TrialStateError(f"{path.parent.name}: identity record field {k!r} has the wrong type")
    if rec["format"] != FORMAT:
        raise TrialStateError(f"{path.parent.name}: identity record format {rec['format']!r} is not {FORMAT!r}")
    if rec["status"] not in STATUSES:
        raise TrialStateError(f"{path.parent.name}: unknown status {rec['status']!r}")
    try:
        want = sha256_bytes(canonical({k: v for k, v in rec.items() if k != "digest"}))
    except ValueError as exc:
        raise TrialStateError(f"{path.parent.name}: identity record holds non-JSON values: {exc}") from None
    if rec["digest"] != want:
        raise TrialStateError(f"{path.parent.name}: identity record digest does not match its body (partial or "
                              "edited record)")
    for k in ("budget_usd", "charged_usd"):
        if not math.isfinite(float(rec[k])) or float(rec[k]) < 0:
            raise TrialStateError(f"{path.parent.name}: identity record field {k!r} is not a finite amount >= 0")
    return rec


# ------------------------------------------------------------------------------------------------ identities
def harness_identity(repo: Path) -> dict:
    """The harness commit and tree of a git work tree, and whether tracked files differ from that commit."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True,
                              timeout=60).stdout.strip()
    return {"commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
            "dirty": bool(git("status", "--porcelain", "--untracked-files=no"))}


def _check_environment(env: Environment) -> dict:
    d = env.as_dict()
    if not isinstance(env.model_id, str) or not env.model_id:
        raise TrialStateError("environment: model_id is required")
    h = d["harness"]
    if not (isinstance(h.get("commit"), str) and h["commit"] and isinstance(h.get("tree"), str) and h["tree"]
            and isinstance(h.get("dirty"), bool)):
        raise TrialStateError("environment: harness needs commit, tree and dirty")
    try:
        canonical(d)
    except (TypeError, ValueError) as exc:
        raise TrialStateError(f"environment: not JSON data: {exc}") from None
    return json.loads(canonical(d))


def _amount(x: Any, what: str) -> float:
    if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(float(x)) or float(x) < 0:
        raise TrialStateError(f"{what} must be a finite amount >= 0, not {x!r}")
    return float(x)


# ------------------------------------------------------------------------------------------------ lifecycle
def check_owner(state_dir: Path, reservation: str, *, resume: bool, preexisting: tuple[str, ...] = ()) -> None:
    """The first check, before ANYTHING in `state_dir` is used (e.g. before keys kept there are loaded): a directory
    with a record belongs to its record's complete reservation only; a resume needs a record; a new trial needs a
    directory that is absent or holds only `preexisting` entries. Reads only the record; changes nothing."""
    state_dir = Path(state_dir)
    if (state_dir / IDENTITY_FILE).exists() or resume:
        rec = read_record(state_dir)
        if rec["reservation"] != reservation:
            raise TrialStateError(f"state directory {state_dir.name} belongs to reservation {rec['reservation']!r}, "
                                  f"not {reservation!r} (the abbreviated state id collides); nothing loaded")
        if not resume:
            raise TrialStateError(f"reservation {reservation!r} already has a trial in {state_dir.name}: resume it, "
                                  "never start a second one")
        return
    extra = sorted(e.name for e in state_dir.iterdir() if e.name not in preexisting) if state_dir.is_dir() else []
    if extra:
        raise TrialStateError(f"state directory {state_dir.name} already holds state with no identity record "
                              f"({extra[:5]}); it cannot be attributed and is never reused")


def begin(state_dir: Path, *, reservation: str, env: Environment, budget_usd: float, process: Mapping[str, Any],
          carried: Mapping[str, Any] | None = None, preexisting: tuple[str, ...] = ()) -> dict:
    """Begin a NEW trial in `state_dir`: the directory holds no record and nothing but `preexisting` entries (made
    for this reservation after check_owner). Writes the record, RUNNING, generation 0, with the original budget and
    this process's allowance (= that budget)."""
    state_dir = Path(state_dir)
    if not reservation:
        raise TrialStateError("a trial needs its complete reservation id")
    if (state_dir / IDENTITY_FILE).exists():
        try:
            other = read_record(state_dir).get("reservation")
        except TrialStateError as exc:
            raise TrialStateError(f"{state_dir.name} already holds an unusable identity record ({exc}); "
                                  "never overwritten") from None
        if other == reservation:
            raise TrialStateError(f"reservation {reservation!r} already has a trial in {state_dir.name}: resume it, "
                                  "never start a second one")
        raise TrialStateError(f"state directory {state_dir.name} belongs to reservation {other!r}, not "
                              f"{reservation!r} (the abbreviated state id collides); never shared")
    check_owner(state_dir, reservation, resume=False, preexisting=preexisting)
    budget = _amount(budget_usd, "budget_usd")
    if budget <= 0:
        raise TrialStateError("a trial needs a budget > 0")
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    rec = {"format": FORMAT, "reservation": reservation, "project_id": None, "status": RUNNING, "generation": 0,
           **_check_environment(env), "budget_usd": budget, "charged_usd": 0.0,
           "process": {**json.loads(canonical(dict(process))), "generation": 0, "allowance_usd": budget},
           "carry": None, "carried": json.loads(canonical(dict(carried or {}))), "history": [],
           "reconciliations": []}
    return _write_record(state_dir, rec)


def _reconcile(rec: dict, env: dict, reconciliation: Mapping[str, Any] | None,
               reservation: str) -> tuple[tuple[str, ...], dict | None]:
    """The environment fields that differ, each accepted by the reconciliation record or refused."""
    differs = [f for f in ENVIRONMENT_FIELDS if canonical(rec[f]) != canonical(env[f])]
    # a dirty work tree is not identified by its commit and tree: it never matches without reconciliation
    if "harness" not in differs and (rec["harness"].get("dirty") or env["harness"].get("dirty")):
        differs.insert(0, "harness")
    if reconciliation is None:
        if differs:
            detail = "; ".join(f"{f}: {json.dumps(rec[f], sort_keys=True)[:300]} -> "
                               f"{json.dumps(env[f], sort_keys=True)[:300]}" for f in differs)
            raise TrialStateError(f"the resume runs in a different environment than the trial ({detail}); refused "
                                  f"without an explicit reconciliation record ({RECONCILIATION_FORMAT})")
        return (), None
    r = dict(reconciliation)
    if r.get("format") != RECONCILIATION_FORMAT:
        raise TrialStateError(f"reconciliation record format must be {RECONCILIATION_FORMAT!r}")
    if r.get("reservation") != reservation or r.get("project_id") != rec["project_id"]:
        raise TrialStateError("reconciliation record names another reservation or project; identity is never "
                              "reconciled")
    if r.get("generation") != rec["generation"]:
        raise TrialStateError(f"reconciliation record is for generation {r.get('generation')!r}, the trial is at "
                              f"{rec['generation']} (stale or premature record: remove it)")
    if not (isinstance(r.get("reason"), str) and r["reason"].strip() and isinstance(r.get("by"), str)
            and r["by"].strip()):
        raise TrialStateError("reconciliation record needs a reason and who decided (by)")
    accept = r.get("accept") or {}
    if not isinstance(accept, dict) or set(accept) - set(ENVIRONMENT_FIELDS):
        raise TrialStateError(f"reconciliation record accepts only {ENVIRONMENT_FIELDS}")
    for f in differs:
        a = accept.get(f)
        if not isinstance(a, dict) or canonical(a.get("from")) != canonical(rec[f]) \
                or canonical(a.get("to")) != canonical(env[f]):
            raise TrialStateError(f"environment field {f!r} changed and the reconciliation record does not accept "
                                  "exactly this change (from the recorded value to the current one)")
    if set(accept) - set(differs):
        raise TrialStateError(f"reconciliation record accepts changes that did not happen "
                              f"({sorted(set(accept) - set(differs))}): stale record")
    lost = r.get("lost_process_charged_usd")
    if lost is not None:
        lost = _amount(lost, "lost_process_charged_usd")
    return tuple(differs), {"generation": rec["generation"], "fields": list(differs), "reason": r["reason"],
                            "by": r["by"], "lost_process_charged_usd": lost, "record_sha256": sha256_bytes(canonical(r))}


def resume(state_dir: Path, *, reservation: str, env: Environment, dispatch_budget_usd: float,
           process: Mapping[str, Any], reconciliation: Mapping[str, Any] | None = None,
           load_carry: Callable[[bytes], Any] = pickle.loads) -> Resumption:
    """Resume the trial kept in `state_dir`. Every check runs BEFORE the carried state is loaded; any failure raises
    TrialStateError with nothing loaded and nothing written. On success the record is RUNNING for this process."""
    state_dir = Path(state_dir)
    rec = read_record(state_dir)
    if rec["reservation"] != reservation:
        raise TrialStateError(f"state directory {state_dir.name} belongs to reservation {rec['reservation']!r}, not "
                              f"{reservation!r} (the abbreviated state id collides); nothing loaded")
    if rec["status"] == FINISHED:
        raise TrialStateError(f"the trial of {reservation!r} reached a final outcome; it is never resumed")
    project = rec["project_id"]
    carry_ref = rec["carry"]
    if not project or not carry_ref:
        raise TrialStateError(f"the trial of {reservation!r} never kept a project and carried state (the first "
                              "process ended before its plane existed); nothing to resume")
    if not (isinstance(carry_ref.get("file"), str) and isinstance(carry_ref.get("sha256"), str)
            and carry_ref.get("project_id") == project and "/" not in carry_ref["file"]):
        raise TrialStateError("identity record names its carried state inconsistently")
    env_d = _check_environment(env)
    reconciled, rec_entry = _reconcile(rec, env_d, reconciliation, reservation)
    recovery = {RUNNING: ABRUPT_PROCESS_LOSS, SUSPENDED: ORDERLY_SUSPENSION, STOPPED: ORDERLY_STOP}[rec["status"]]
    budget = float(rec["budget_usd"])
    unaccounted = 0.0
    if recovery == ABRUPT_PROCESS_LOSS:
        held = _amount(rec["process"].get("allowance_usd"), "lost process allowance_usd")
        stated = rec_entry and rec_entry["lost_process_charged_usd"]
        unaccounted = held if stated is None else stated
        if unaccounted > held + _EPS:
            raise TrialStateError(f"reconciled lost-process spend {unaccounted} exceeds that process's allowance "
                                  f"{held}")
    elif rec_entry and rec_entry["lost_process_charged_usd"] is not None:
        raise TrialStateError("reconciliation states a lost process's spend, but the previous process ended in order")
    charged = round(float(rec["charged_usd"]) + unaccounted, 6)
    dispatch = _amount(dispatch_budget_usd, "dispatch budget")
    allowance = round(min(dispatch, budget - charged), 6)
    if allowance <= _EPS:
        raise TrialStateError(f"the original trial budget USD {budget} is spent (USD {charged} counted); never reset")
    data = (state_dir / carry_ref["file"]).read_bytes() if (state_dir / carry_ref["file"]).is_file() else None
    if data is None or sha256_bytes(data) != carry_ref["sha256"]:
        raise TrialStateError("the carried state is missing or is not the one the identity record names; never "
                              "loaded")
    carry = load_carry(data)
    if isinstance(carry, Mapping) and carry.get("project") not in (None, project):
        raise TrialStateError("the carried state names another project than the identity record")
    prev = rec["process"]
    gen = rec["generation"] + 1
    new = {**rec, **env_d, "status": RUNNING, "generation": gen, "charged_usd": charged,
           "process": {**json.loads(canonical(dict(process))), "generation": gen, "allowance_usd": allowance,
                       "recovery": recovery},
           "history": rec["history"] + [{**prev, "ended": "LOST" if recovery == ABRUPT_PROCESS_LOSS else rec["status"],
                                         **({"unaccounted_usd": unaccounted} if unaccounted else {})}],
           "reconciliations": rec["reconciliations"] + ([{**rec_entry, "from": {f: rec[f] for f in reconciled},
                                                          "to": {f: env_d[f] for f in reconciled}}]
                                                        if rec_entry else [])}
    written = _write_record(state_dir, new)
    return Resumption(record=written, carry=carry, recovery=recovery, budget_usd=budget, charged_usd=charged,
                      unaccounted_usd=unaccounted, allowance_usd=allowance, reconciled=reconciled)


def status_of(outcome: str | None) -> str:
    """The record status an orderly finalization leaves for a trial outcome."""
    from asmh.evals.conductor import FINAL_OUTCOMES
    if outcome == "AWAITING_HUMAN":
        return SUSPENDED
    if outcome in FINAL_OUTCOMES:
        return FINISHED
    return STOPPED


def finalize(state_dir: Path, *, reservation: str, outcome: str | None, charged_usd: float,
             project_id: str | None = None, carry_bytes: bytes | None = None,
             carried: Mapping[str, Any] | None = None) -> dict:
    """The orderly end of the RUNNING process: adds its spend (`charged_usd`, an upper bound including calls still
    in flight) to the cumulative spend, keeps the new carried state (written BEFORE the record that names it) and
    sets the status from the outcome. With no carry_bytes the previous carried state stays the trial's."""
    state_dir = Path(state_dir)
    rec = read_record(state_dir)
    if rec["reservation"] != reservation:
        raise TrialStateError(f"state directory {state_dir.name} belongs to reservation {rec['reservation']!r}")
    if rec["status"] != RUNNING:
        raise TrialStateError(f"only a RUNNING trial is finalized (found {rec['status']})")
    spent = _amount(charged_usd, "charged_usd")
    if rec["project_id"] and project_id and project_id != rec["project_id"]:
        raise TrialStateError(f"the trial's project is {rec['project_id']!r}, not {project_id!r}")
    project = rec["project_id"] or project_id
    carry, old = rec["carry"], rec["carry"]
    if carry_bytes is not None:
        if not project:
            raise TrialStateError("carried state needs the trial's project id")
        name = f"carry-{rec['generation']}.pickle"
        atomic_write(state_dir / name, carry_bytes)
        carry = {"file": name, "sha256": sha256_bytes(carry_bytes), "project_id": project}
    status = status_of(outcome)
    new = {**rec, "project_id": project, "status": status, "carry": carry,
           "charged_usd": round(float(rec["charged_usd"]) + spent, 6),
           "process": {**rec["process"], "charged_usd": round(spent, 6), "outcome": outcome},
           "carried": {**rec["carried"], **json.loads(canonical(dict(carried or {})))}}
    written = _write_record(state_dir, new)
    if old and carry and old["file"] != carry["file"]:          # after the commit point only
        try:
            (state_dir / old["file"]).unlink()
        except FileNotFoundError:
            pass
    return written


def resumable(record: Mapping[str, Any]) -> bool:
    return record.get("status") in (SUSPENDED, STOPPED) and bool(record.get("carry"))
