"""Identity and recovery record of a persistent development trial's kept state (checkpoint 20 review CP20-05).

A real-model development trial that waits for a person keeps its whole state in a directory on the runner and is
resumed by a later process (checkpoint 19 review CP19-01). The directory's name is a SHORT digest prefix of the
reservation (AF_UNIX socket paths under it must stay short), so the name proves nothing: two reservations can resolve
to the same directory. This module keeps, inside the directory, one identity record (``trial-identity.json``) that
says whose state it is and under what it ran, and checks it before any carried state is loaded:

* identity: the COMPLETE reservation and the project id; a resume of another reservation or project is refused;
* environment: the harness commit and tree (and whether the work tree was dirty), the model, the runtime images and
  verification environment digests and the trial configuration. Checkpoint 21 re-review CP21-04: the harness identity
  is the checkout AS IT IS ON DISK (its content hashed to the commit's tree; every untracked or ignored input,
  planted bytecode and code in an output location listed) and the runtime names the interpreter that runs it
  (executable, environment and standard library digests; sys.path, loaded modules, bytecode and loader variables:
  asmh.evals.execution_identity). A trial begins and resumes only on a trustworthy, non-null identity (the kept
  record's and this process's), checked before anything kept is loaded; a reconciliation never accepts an untrusted
  one. A resume in a different environment is refused
  unless an explicit reconciliation record names every changed field with its exact old and new value, a reason and
  who decided, for exactly this generation of the trial. Checkpoint 21 cold review 2 N2-08: the record is
  AUTHENTICATED (format ``asmh-trial-reconciliation/2``): signed, after the person typed the confirmation phrase shown
  with the change, by an ACTIVE registered OWNER_APPROVER key (cold review 3 N3-04: the owner's role only, never
  INDEPENDENT_VERIFIER, which is not an owner role; ``RECONCILIATION_SIGNER_ROLES``, not the source review's
  SIGNER_ROLES), verified through ReviewerTrust over the reviewer register READ FROM THE PROTECTED GOVERNANCE REF
  (``governance_register``: the workflow fetches it to the runner's temp directory and passes its path in
  ``$ASMH_REVIEWER_REGISTER``; the dispatched checkout's register is never a trust anchor, and without that copy no
  reconciliation is verified: a lost process stays charged its whole allowance and an environment change stays
  refused; ``tools/reviewer_cli.py reconcile``), and bound to the reservation, project, generation and the MAC of the
  exact identity record it answers, so an unsigned, edited, foreign-trial or replayed record is refused. A refused
  resume leaves ``reconciliation-request.json`` (the changed fields, untrusted: the signed record is checked against
  the real values) for the CLI to show;
* budget: the ORIGINAL trial budget is fixed when the trial begins and never reset. Each process's allowance is the
  smaller of its dispatch budget and what the original budget has left after the cumulative spend; nothing is
  allowed once the original budget is spent;
* status: a process marks the record RUNNING (durably) before it drives the trial and ends it, in its orderly
  finalization, as SUSPENDED_AWAITING_HUMAN (a human wait), STOPPED (an orderly stop that may be resumed) or FINISHED
  (a final outcome: never resumed). A resume that finds RUNNING knows the previous process was lost abruptly (killed,
  host loss): it reports ABRUPT_PROCESS_LOSS, and since that process never recorded its spend it is charged its whole
  allowance (an upper bound) unless a SIGNED reconciliation record states the lost process's spend (the only way
  that charge is lowered);
* continuation (checkpoint 21 cold review P1-3): the trial begins on its base reservation and each later process is
  dispatched on its own single-use continuation reservation ``<base>-resume-<N>`` (N >= 1; the legacy
  ``<base>-resume`` is N 1). Every generation binds the exact reservation id it consumed into the record (its
  ``process``, then its ``history`` entry, and the ``consumed`` list); a reservation already consumed by a generation
  is refused, and N must equal the number of generations so far (no gap, no reuse);
* integrity (checkpoint 21 cold review P2-1): the record is authenticated with HMAC-SHA256 under a RUNNER-HELD key
  (``$ASMH_TRIAL_STATE_KEY_FILE``, default ``~/.config/asmh/trial-state-key``; made 0600 when absent; never in the
  state directory, the repository or a log): an edited record, even with a recomputed digest, is refused. The record
  also names the SHA-256 of the carried state file (a carried file that is not the one recorded is never unpickled).
  The key protects against an edit of the runner's disk by anyone who cannot read the key; spend authority does not
  rest on the record alone: a resume counts the larger of the record's cumulative spend and the project's budget
  account in the hash-chained trial store (``store_spend_of``). Every write is durable and atomic: a temporary file
  in the same directory, fsync, rename, fsync of the directory. A carried state file is written under a
  generation-specific name BEFORE the record that names it, so the record's rename is the single commit point and a
  crash at any moment leaves a consistent previous record;
* exclusion (P2-3): a process holds an exclusive ``flock`` on ``<state>/.trial.lock`` for its whole life
  (``lock_state``), so two processes never drive (or resume) the same trial at once; a RUNNING record found under the
  lock therefore belongs to a process that is gone;
* carried state vs committed state (P2-2): the carried plane clock comes from the last ORDERLY finalization while the
  trial store may hold later commits (a process lost abruptly); ``reconcile_carry`` moves the clock forward to the
  latest committed event time, never backwards.

Development evidence only; the module decides nothing about qualification.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import math
import os
import pickle
import secrets
import stat
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.evals import execution_identity as EI

STANDING_JOB = "standing data-protection job"
FORMAT = "asmh-trial-state/2"
UNKEYED_FORMATS = ("asmh-trial-state/1",)          # checkpoint 20: unkeyed digest; never trusted again
RECONCILIATION_FORMAT = "asmh-trial-reconciliation/2"           # signed by a registered owner key (CP21 N2-08)
UNSIGNED_RECONCILIATION_FORMATS = ("asmh-trial-reconciliation/1",)  # plain JSON: never accepted again
RECONCILIATION_REQUEST_FORMAT = "asmh-trial-reconciliation-request/1"
# cold review 3 N3-04: who may sign a trial reconciliation (it can lower a lost process's charge and accept a changed
# harness or model): the owner's OWNER_APPROVER key only (asmh.evals.reviewers.OWNER_APPROVER). Not the source
# review's SIGNER_ROLES, which also admits INDEPENDENT_VERIFIER (not an owner role).
RECONCILIATION_SIGNER_ROLES = ("OWNER_APPROVER",)
# cold review 3 N3-04: the reviewer register the trial verifies the owner's signatures against, as fetched by the
# workflow from the protected governance ref (governance/phase1-controls:governance/reviewers/register.json) to the
# runner's temp directory; never the dispatched checkout's copy
REVIEWER_REGISTER_ENV = "ASMH_REVIEWER_REGISTER"
RECONCILIATION_REQUEST = "reconciliation-request.json"
IDENTITY_FILE = "trial-identity.json"
LOCK_FILE = ".trial.lock"
WORK_DIR = "w"                             # the trial's work tree in its state directory, and beside it
PROTECTED_DIR = f"{WORK_DIR}-protected"    # its protected tests (what the trial's plane is composed with)
KEY_ENV = "ASMH_TRIAL_STATE_KEY_FILE"
DEFAULT_KEY_FILE = "~/.config/asmh/trial-state-key"
RESUME_MARK = "-resume"

FORFEITED = "budget given up for a lost process, not measured spending (CR-0094)"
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
             "history": list, "reconciliations": list, "consumed": list, "key_id": str, "mac": str}
_EPS = 1e-9


class TrialStateError(RuntimeError):
    """The kept state cannot be used as asked: nothing was loaded and nothing was changed."""


class TrialHeld(TrialStateError):
    """Another process holds the trial's lock. The only TrialStateError that says nothing is wrong (DEC28-09)."""


@dataclass(frozen=True)
class Environment:
    """What a process runs the trial under. Every value must be JSON data (compared in canonical form)."""
    harness: Mapping[str, Any]            # {"commit", "tree", "dirty", "execution"} (execution_identity)
    model_id: str
    runtime: Mapping[str, Any]            # runtime image and verification environment digests, "interpreter"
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
    reservation_id: str = ""              # the continuation reservation this generation consumed
    continuation: int = 0                 # its N (= this generation)
    store_charged_usd: float = 0.0        # the trial store's project budget account (spent + reserved) at resume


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


# ------------------------------------------------------------------------------------------------ runner key
def key_file() -> Path:
    """Where the runner keeps the record's MAC key: $ASMH_TRIAL_STATE_KEY_FILE, default ~/.config/asmh/trial-state-key
    (the runner's config directory, next to its model key; never in the repository or a state directory)."""
    return Path(os.path.expanduser(os.environ.get(KEY_ENV) or DEFAULT_KEY_FILE))


def runner_key(state_dir: Path | str | None = None) -> bytes:
    """The runner-held MAC key, made (0600, in a 0700 directory) when absent. Refused: a key inside `state_dir` (it
    would travel with what it protects), a link, a file not owned by this user or open to group or others, or a key
    shorter than 32 bytes. The key's value is never printed."""
    path = key_file()
    if state_dir is not None:
        sd = Path(state_dir).resolve()
        if path.resolve() == sd or path.resolve().is_relative_to(sd):
            raise TrialStateError(f"the trial-state key file must be outside the state directory ({KEY_ENV})")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not os.path.lexists(path):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
        except FileExistsError:
            pass                                       # another process made it first: read theirs
        else:
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(32) + "\n")
                f.flush()
                os.fsync(f.fileno())
            _fsync_dir(path.parent)
    try:
        fd = os.open(path, os.O_RDONLY | nofollow)
    except OSError as exc:
        raise TrialStateError(f"the trial-state key file cannot be opened ({type(exc).__name__}; a link is never "
                              f"followed): {KEY_ENV}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TrialStateError("the trial-state key file is not a regular file")
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise TrialStateError("the trial-state key file must be owned by this user with mode 0600 (no group or "
                                  "other access)")
        with os.fdopen(os.dup(fd), "rb") as f:
            key = f.read().strip()
    finally:
        os.close(fd)
    if len(key) < 32:
        raise TrialStateError("the trial-state key is shorter than 32 bytes")
    return key


LOG_ANCHOR_DIR = "log-anchor"              # in the state directory: the trial store's signed checkpoint inventory
LOG_WITNESS_DIR = "trial-log-witness"      # beside the runner key, OUTSIDE the state directory: its witnesses
LOG_ANCHOR_KEY_LABEL = b"asmh trial event-log anchor checkpoint key v1"


def log_anchor_of(state_dir: Path | str, reservation: str) -> Any:
    """Checkpoint 23 F-core-02: the development trial's signed event-log anchor, composed from the runner's state.

    * key: derived (HMAC-SHA256) from the runner-held trial-state key (outside the checkout and the state directory,
      ``runner_key``), so it is never the record's own MAC key and never travels with the store it protects;
    * anchor file: ``<state>/log-anchor/anchor.json`` (the control plane's, outside the work tree's sandbox root);
    * witness: ``<runner key dir>/trial-log-witness/<reservation>.json``, outside the state directory, so a loss or
      rollback of the state directory never takes the witness with it;
    * store id: ``asmh-trial:<base reservation>``: distinct per trial store (never the shared default).
    No owner-authorization verifier is composed: a development trial's adopt/restore is refused (a lost or cut store
    is never re-anchored; the trial is not resumed)."""
    from asmh.core.api import LogAnchor
    if not isinstance(reservation, str) or not reservation or "/" in reservation or "\\" in reservation \
            or reservation.startswith(".") or _run_id_refusal(reservation):
        raise TrialStateError(f"log anchor: not a reservation id: {reservation!r}")
    state_dir = Path(state_dir)
    key = hmac.new(runner_key(state_dir), LOG_ANCHOR_KEY_LABEL, hashlib.sha256).digest()
    witness = key_file().parent / LOG_WITNESS_DIR / f"{reservation}.json"
    sd = state_dir.resolve()
    if witness.resolve() == sd or witness.resolve().is_relative_to(sd):
        raise TrialStateError("the trial's log-anchor witness must be outside the state directory")
    return LogAnchor(state_dir / LOG_ANCHOR_DIR / "anchor.json", key, witness=witness,
                     store_id=f"asmh-trial:{reservation}")


def _key_id(key: bytes) -> str:
    return "hmac-key:" + hashlib.sha256(b"asmh-trial-state-key-id\0" + key).hexdigest()[:16]


def _mac(key: bytes, body: dict) -> str:
    return "hmac-sha256:" + hmac.new(key, canonical(body), hashlib.sha256).hexdigest()


def _seal(body: dict, key: bytes) -> dict:
    body = {k: v for k, v in body.items() if k not in ("mac", "digest")}
    body["key_id"] = _key_id(key)
    return {**body, "mac": _mac(key, body)}


def _write_record(state_dir: Path, record: dict) -> dict:
    sealed = _seal(record, runner_key(state_dir))
    atomic_write(Path(state_dir) / IDENTITY_FILE, json.dumps(sealed, indent=1, sort_keys=True).encode())
    return sealed


def read_record(state_dir: Path) -> dict:
    """The identity record of a state directory, checked whole (format, every field and type, its MAC under the
    runner-held key). Missing, partial, corrupt, edited or made under another key: TrialStateError."""
    path = Path(state_dir) / IDENTITY_FILE
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raise TrialStateError(f"{path.parent.name}: no identity record ({IDENTITY_FILE}); the kept state cannot be "
                              "attributed to a reservation and is never loaded") from None
    except OSError as exc:
        raise TrialStateError(f"{path.parent.name}: the identity record is there but cannot be read ({type(exc).__name__})") from None
    try:
        rec = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise TrialStateError(f"{path.parent.name}: identity record is not valid JSON (partial or corrupt): "
                              f"{exc}") from None
    if not isinstance(rec, dict):
        raise TrialStateError(f"{path.parent.name}: identity record is not an object")
    if rec.get("format") in UNKEYED_FORMATS:
        raise TrialStateError(f"{path.parent.name}: identity record format {rec['format']!r} is unkeyed (its digest "
                              "can be recomputed by anyone who edits it); it is never trusted: start a new trial")
    missing = sorted(set(_REQUIRED) - set(rec))
    if missing:
        raise TrialStateError(f"{path.parent.name}: identity record is partial: missing {missing}")
    for k, t in _REQUIRED.items():
        if not isinstance(rec[k], t) or (t is int and isinstance(rec[k], bool)):
            raise TrialStateError(f"{path.parent.name}: identity record field {k!r} has the wrong type")
    if rec["format"] != FORMAT:
        raise TrialStateError(f"{path.parent.name}: identity record format {rec['format']!r} is not {FORMAT!r}")
    key = runner_key(state_dir)
    if rec["key_id"] != _key_id(key):
        raise TrialStateError(f"{path.parent.name}: identity record was made under another trial-state key (not this "
                              "runner's key file); never trusted")
    try:
        want = _mac(key, {k: v for k, v in rec.items() if k != "mac"})
    except ValueError as exc:
        raise TrialStateError(f"{path.parent.name}: identity record holds non-JSON values: {exc}") from None
    if not hmac.compare_digest(rec["mac"], want):
        raise TrialStateError(f"{path.parent.name}: identity record MAC does not verify under the runner's key "
                              "(partial or edited record)")
    if rec["status"] not in STATUSES:
        raise TrialStateError(f"{path.parent.name}: unknown status {rec['status']!r}")
    for k in ("budget_usd", "charged_usd"):
        if not math.isfinite(float(rec[k])) or float(rec[k]) < 0:
            raise TrialStateError(f"{path.parent.name}: identity record field {k!r} is not a finite amount >= 0")
    return rec


# ------------------------------------------------------------------------------------------------ exclusion
_HELD: dict[str, list] = {}                # lock path -> [fd, holders] (re-entrant within one process)


class StateLock:
    """An exclusive flock on <state>/.trial.lock, held by this process (re-entrant: the module-level hold of the
    real-model trial and its driver share one). The kernel drops it when the process dies, however it dies."""

    def __init__(self, path: str):
        self.path = path
        self._released = False

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        held = _HELD.get(self.path)
        if held is None:
            return
        held[1] -= 1
        if held[1] <= 0:
            _HELD.pop(self.path, None)
            try:
                fcntl.flock(held[0], fcntl.LOCK_UN)
            finally:
                os.close(held[0])

    def __enter__(self) -> "StateLock":
        return self

    def __exit__(self, *exc) -> None:
        self.release()


def _own_dir(d: Path, what: str) -> os.stat_result | None:
    """The stat of `d` when it is a real directory (not a link) owned by this process's effective user and writable
    by nobody else; None when it does not exist. Anything else is refused (TrialStateError)."""
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise TrialStateError(f"the {what} {d} is a link: trial state is kept only in the runner user's own "
                              "directory; nothing adopted")
    if not stat.S_ISDIR(st.st_mode):
        raise TrialStateError(f"the {what} {d} is not a directory; nothing adopted")
    if st.st_uid != os.geteuid():
        raise TrialStateError(f"the {what} {d} is owned by uid {st.st_uid}, not by this runner user "
                              f"(uid {os.geteuid()}): it may hold planted state or keys; nothing adopted")
    if st.st_mode & 0o022:
        raise TrialStateError(f"the {what} {d} is group- or world-writable (mode {oct(stat.S_IMODE(st.st_mode))}): "
                              "anyone could have planted or replaced its entries; nothing adopted")
    return st


def check_state_dirs(state_dir: Path, *, create: bool = False) -> None:
    """Checkpoint 22 FEVALS-03: the trial state root (state_dir's parent, default /var/tmp/asmh-rs under a
    world-writable /var/tmp) and the state directory must be real directories owned by the runner user and writable by
    nobody else, before anything kept there (identity record, carried state, the synthetic keys) is adopted. With
    `create`, missing ones are made (mode 0700) and an own state directory readable by others is tightened to 0700."""
    state_dir = Path(state_dir)
    root = state_dir.parent
    if _own_dir(root, "trial state root") is None:
        if not create:
            return
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        _own_dir(root, "trial state root")
    st = _own_dir(state_dir, "trial state directory")
    if st is None:
        if not create:
            return
        try:
            state_dir.mkdir(mode=0o700)
        except FileExistsError:
            pass
        st = _own_dir(state_dir, "trial state directory")
    if create and st is not None and st.st_mode & 0o077:
        os.chmod(state_dir, 0o700, follow_symlinks=False)


def lock_state(state_dir: Path, *, purpose: str = "", wait_s: float = 0.0) -> StateLock:
    """Take the trial's exclusive lock for this process, without waiting: another process holding it (a concurrent
    begin or resume of the same trial) is refused with TrialStateError and nothing is read or written. The state root
    and directory must be the runner user's own (check_state_dirs, FEVALS-03) before the lock is taken there.
    ``wait_s``: how long to wait for a holder whose ``purpose`` is STANDING_JOB, and for no other (V-RB-07: the hourly job holds
    the lock of an idle trial for some seconds)."""
    state_dir = Path(state_dir)
    check_state_dirs(state_dir, create=True)
    path = os.path.realpath(state_dir / LOCK_FILE)
    if path in _HELD:
        _HELD[path][1] += 1
        return StateLock(path)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    until, holder = time.monotonic() + wait_s, None
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                before, holder = holder, os.pread(fd, 64, 0).decode(errors="replace").strip()
                # a holder names itself just after it took the lock: the name before it is read twice at most
                if time.monotonic() >= until or STANDING_JOB not in holder and before == holder:
                    raise
                time.sleep(0.2)
    except BlockingIOError:
        os.close(fd)
        raise TrialHeld(f"state directory {state_dir.name} is held by another process ({holder or 'unknown'}): "
                              "two processes never drive or resume one trial at once") from None
    except BaseException:
        os.close(fd)
        raise
    os.ftruncate(fd, 0)
    os.pwrite(fd, f"pid {os.getpid()} {purpose}".strip().encode() + b"\n", 0)
    _HELD[path] = [fd, 1]
    return StateLock(path)


# ------------------------------------------------------------------------------------------------ continuation
def _run_id_refusal(reservation_id: str) -> str:
    """Why a reservation id is not one the reservation rules can admit (asmh.security.api, the ONE rule the gate tool
    and the gateway apply): whitespace or control characters (the ledger lint refuses such run ids) or a malformed
    continuation id (`evaluate_reservation`'s RUN_ID rule, decided from the id alone before any ledger is read)."""
    from asmh.security.api import RESERVATION_TRIAL, evaluate_reservation
    if not reservation_id.isprintable() or any(c.isspace() for c in reservation_id):
        return "a reservation id has no whitespace or control characters"
    v = evaluate_reservation({}, reservation_id, 1.0, RESERVATION_TRIAL)
    return v.reason if v.code == "RUN_ID" else ""


def continuation_of(reservation_id: str) -> tuple[str, int]:
    """(base reservation, N) of a dispatched reservation id: `<base>` is the trial's first generation (N 0),
    `<base>-resume-<N>` its N-th continuation (N >= 1) and the legacy `<base>-resume` N 1. A malformed resume suffix
    (`-resume-0`, `-resume-x`, `-resume-01`), a continuation of a continuation, or an id with whitespace or control
    characters is refused. Cold review 2 N2-17: the parse is the reservation rules' own
    (asmh.security.api.reservation_continuation_of and evaluate_reservation's RUN_ID rule), never a second one."""
    from asmh.security.api import reservation_continuation_of
    if not isinstance(reservation_id, str) or not reservation_id.strip():
        raise TrialStateError("a trial needs its complete reservation id")
    why = _run_id_refusal(reservation_id)
    if why:
        raise TrialStateError(f"reservation {reservation_id!r}: {why}; a continuation is <base>-resume-<N> with N >= 1")
    cont = reservation_continuation_of(reservation_id)
    if cont is None:
        return reservation_id, 0
    base, n = cont
    if reservation_continuation_of(base) is not None or _run_id_refusal(base):
        raise TrialStateError(f"reservation {reservation_id!r} continues a continuation; continuations are numbered "
                              "on the base reservation (<base>-resume-<N>)")
    return base, n


def _check_continuation(rec: Mapping[str, Any], reservation_id: str) -> int:
    """The continuation number this dispatch may consume on `rec`, or TrialStateError: another trial's reservation,
    one already consumed by a generation, or one out of order (N must be the number of generations so far)."""
    base, n = continuation_of(reservation_id)
    if base != rec["reservation"]:
        raise TrialStateError(f"reservation {reservation_id!r} continues {base!r}, not this trial "
                              f"({rec['reservation']!r})")
    if n == 0:
        raise TrialStateError(f"reservation {reservation_id!r} is the trial's base reservation: consumed by generation "
                              "0; a resume is dispatched on <base>-resume-<N>")
    for c in rec["consumed"]:
        if not isinstance(c, dict):
            raise TrialStateError("identity record lists a consumed reservation inconsistently")
        if c.get("reservation_id") == reservation_id or c.get("continuation") == n:
            raise TrialStateError(f"reservation {reservation_id!r} (continuation {n}) was already consumed by "
                                  f"generation {c.get('generation')}; a reservation is consumed by exactly one "
                                  f"generation: dispatch {rec['reservation']}-resume-{rec['generation'] + 1}")
    want = rec["generation"] + 1
    if n != want:
        raise TrialStateError(f"reservation {reservation_id!r} is continuation {n}, but the trial has had {want} "
                              f"generation(s): the next is {rec['reservation']}-resume-{want} (no gap, no reuse)")
    return n


# ------------------------------------------------------------------------------------------------ identities
def harness_identity(repo: Path) -> dict:
    """The harness commit and tree of a git work tree, and whether its tracked content differs from that commit.
    CP21-04: `dirty` is the working tree's content hashed against the commit's tree (asmh.evals.execution_identity),
    never `git status` (an --assume-unchanged or --skip-worktree index entry, a clean filter or an fsmonitor hook hid
    a change from it). Untracked and ignored inputs are not part of this triple: ``execution_identity`` adds them."""
    h = EI.checkout_identity(repo)
    return {k: h[k] for k in ("commit", "tree", "dirty")}


def execution_identity(repo: Path) -> dict:
    """CP21-04: the harness identity a trial records: commit, tree, dirty and the checkout's execution identity
    (``execution``: every untracked or ignored input, planted bytecode and code in an output location found in the
    checkout; empty for a clean immutable checkout). See asmh.evals.execution_identity."""
    return EI.checkout_identity(repo)


def interpreter_identity(repo: Path) -> dict:
    """CP21-04: the interpreter running the checkout at `repo` (executable, environment and standard library
    digests; unexpected sys.path entries, loaded modules, bytecode and loader variables). A trial records it as
    ``runtime["interpreter"]``."""
    return EI.interpreter_identity(repo)


def require_trusted_execution(repo: Path) -> tuple[dict, dict]:
    """CP21-04: (execution identity, interpreter identity) of this process running the checkout at `repo`, or
    TrialStateError: the paid entry point's first check, before it takes the trial or composes anything paid."""
    try:
        return EI.require_trusted(repo)
    except EI.ExecutionIdentityError as exc:
        raise TrialStateError(f"{exc}: refused before the trial is opened or any model is called") from None


isolate_bytecode = EI.isolate_bytecode
measure_execution = EI.measure          # (execution identity, interpreter identity), one bytecode verification pass


def _require_trusted(d: Mapping[str, Any], what: str) -> None:
    """CP21-04: a trial begins and resumes only on a trustworthy, non-null execution identity, the kept record's and
    this process's (asmh.evals.execution_identity.problems); a reconciliation accepts a CHANGE of identity, never an
    untrusted one."""
    why = EI.problems(d)
    if why:
        raise TrialStateError(f"{what} has no trustworthy execution identity ({'; '.join(why)[:2000]}); refused "
                              "before anything kept is loaded or any model is called")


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
def check_owner(state_dir: Path, reservation: str, *, resume: bool, preexisting: tuple[str, ...] = (),
                reservation_id: str | None = None) -> None:
    """The first check, before ANYTHING in `state_dir` is used (e.g. before keys kept there are loaded): a directory
    with a record belongs to its record's complete reservation only; a resume needs a record (and, given its
    dispatched `reservation_id`, one this trial has not consumed and that is next in order); a new trial needs a
    directory that is absent or holds only `preexisting` entries (and the lock file). Reads only; changes nothing."""
    state_dir = Path(state_dir)
    if (state_dir / IDENTITY_FILE).exists() or resume:
        rec = read_record(state_dir)
        if rec["reservation"] != reservation:
            raise TrialStateError(f"state directory {state_dir.name} belongs to reservation {rec['reservation']!r}, "
                                  f"not {reservation!r} (the abbreviated state id collides); nothing loaded")
        if not resume:
            raise TrialStateError(f"reservation {reservation!r} already has a trial in {state_dir.name}: resume it, "
                                  "never start a second one")
        if reservation_id is not None:
            _check_continuation(rec, reservation_id)
        return
    allowed = set(preexisting) | {LOCK_FILE}
    extra = sorted(e.name for e in state_dir.iterdir() if e.name not in allowed) if state_dir.is_dir() else []
    if extra:
        raise TrialStateError(f"state directory {state_dir.name} already holds state with no identity record "
                              f"({extra[:5]}); it cannot be attributed and is never reused")


def begin(state_dir: Path, *, reservation: str, env: Environment, budget_usd: float, process: Mapping[str, Any],
          carried: Mapping[str, Any] | None = None, preexisting: tuple[str, ...] = ()) -> dict:
    """Begin a NEW trial in `state_dir` on its base `reservation` (consumed by generation 0): the directory holds no
    record and nothing but `preexisting` entries (made for this reservation after check_owner). Writes the record,
    RUNNING, generation 0, with the original budget and this process's allowance (= that budget)."""
    state_dir = Path(state_dir)
    if not reservation:
        raise TrialStateError("a trial needs its complete reservation id")
    if continuation_of(reservation)[1] != 0:
        raise TrialStateError(f"reservation {reservation!r} is a continuation: it resumes a trial, never begins one")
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
    env_d = _check_environment(env)
    _require_trusted(env_d, "this process")
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    rec = {"format": FORMAT, "reservation": reservation, "project_id": None, "status": RUNNING, "generation": 0,
           **env_d, "budget_usd": budget, "charged_usd": 0.0,
           "process": {**json.loads(canonical(dict(process))), "generation": 0, "allowance_usd": budget,
                       "reservation_id": reservation, "continuation": 0},
           "carry": None, "carried": json.loads(canonical(dict(carried or {}))), "history": [],
           "reconciliations": [], "consumed": [{"reservation_id": reservation, "continuation": 0, "generation": 0}]}
    return _write_record(state_dir, rec)


def _differs(rec: Mapping[str, Any], env: Mapping[str, Any]) -> list[str]:
    differs = [f for f in ENVIRONMENT_FIELDS if canonical(rec[f]) != canonical(env[f])]
    # a dirty work tree is not identified by its commit and tree: it never matches without reconciliation
    if "harness" not in differs and (rec["harness"].get("dirty") or env["harness"].get("dirty")):
        differs.insert(0, "harness")
    return differs


def reconciliation_binding(rec: Mapping[str, Any]) -> dict:
    """What a reconciliation answers: the trial (reservation, project), its generation and the MAC of the exact
    identity record (it changes with every generation and every write: a signed record is never reused)."""
    return {"reservation": rec["reservation"], "project_id": rec["project_id"], "generation": rec["generation"],
            "record_mac": rec["mac"], "previous_status": rec["status"],
            "lost_process_allowance_usd": rec["process"].get("allowance_usd") if rec["status"] == RUNNING else None}


def _write_request(state_dir: Path, rec: Mapping[str, Any], env: Mapping[str, Any], differs: list[str]) -> None:
    """For the owner's ``reviewer_cli.py reconcile``: the change a refused resume met. Untrusted (a convenience to
    show): the signed record is checked against the record's and this process's real values."""
    body = {"format": RECONCILIATION_REQUEST_FORMAT, **reconciliation_binding(rec),
            "changes": {f: {"from": rec[f], "to": env[f]} for f in differs}}
    try:
        atomic_write(Path(state_dir) / RECONCILIATION_REQUEST, json.dumps(body, indent=1, sort_keys=True).encode())
    except OSError:                                   # the refusal stands; only the convenience file is missing
        pass


def reconciliation_body(rec: Mapping[str, Any], *, accept: Mapping[str, Any], reason: str, identity: str, role: str,
                        key_id: str, lost_process_charged_usd: float | None = None,
                        reconciled_at: str | None = None) -> dict:
    """The unsigned reconciliation of the trial whose identity record is ``rec`` (read with the runner key)."""
    if role not in RECONCILIATION_SIGNER_ROLES:
        raise TrialStateError(f"a trial reconciliation is signed with an owner key, one of "
                              f"{list(RECONCILIATION_SIGNER_ROLES)}, not {role}")
    if not (isinstance(reason, str) and reason.strip()):
        raise TrialStateError("a trial reconciliation needs a reason")
    if set(accept) - set(ENVIRONMENT_FIELDS):
        raise TrialStateError(f"a trial reconciliation accepts only {ENVIRONMENT_FIELDS}")
    for f, a in accept.items():
        if not isinstance(a, Mapping) or canonical(a.get("from")) != canonical(rec[f]):
            raise TrialStateError(f"the change of {f!r} does not start from the trial's recorded value (stale request)")
    lost = None
    if lost_process_charged_usd is not None:
        if rec["status"] != RUNNING:
            raise TrialStateError("a lost process's spend is stated only when the previous process was lost "
                                  "(the record is RUNNING)")
        lost = _amount(lost_process_charged_usd, "lost_process_charged_usd")
        held = _amount(rec["process"].get("allowance_usd"), "lost process allowance_usd")
        if lost > held + _EPS:
            raise TrialStateError(f"reconciled lost-process spend {lost} exceeds that process's allowance {held}")
    return {"format": RECONCILIATION_FORMAT, **reconciliation_binding(rec),
            "accept": json.loads(canonical({f: {"from": a["from"], "to": a["to"]} for f, a in accept.items()})),
            "lost_process_charged_usd": lost, "reason": reason.strip()[:2000],
            "reviewer": {"identity": identity, "role": role, "key_id": key_id},
            "reconciled_at": reconciled_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def reconciliation_phrase(body: Mapping[str, Any]) -> str:
    return "RECONCILE TRIAL " + sha256_bytes(canonical(dict(body))).split(":", 1)[-1][:16]


def reconciliation_summary(body: Mapping[str, Any]) -> str:
    """What the person is shown before signing: the trial, every changed field (old -> new) and the charge."""
    lines = [f"Trial reconciliation: reservation {body['reservation']}, project {body['project_id']}, generation "
             f"{body['generation']} (previous process: {body['previous_status']})"]
    for f, a in sorted((body.get("accept") or {}).items()):
        lines += [f"  {f}:", f"    from {json.dumps(a['from'], sort_keys=True)}",
                  f"    to   {json.dumps(a['to'], sort_keys=True)}"]
    if not body.get("accept"):
        lines += ["  no environment change"]
    held = body.get("lost_process_allowance_usd")
    if held is not None:
        stated = body.get("lost_process_charged_usd")
        lines += [f"  lost process: allowance USD {held}; charged USD "
                  + (f"{stated} (LOWERED by this signature)" if stated is not None else f"{held} (its full allowance: budget given up, not measured spending)")]
    lines += [f"  reason: {body['reason']}"]
    r = body.get("reviewer") or {}
    lines += [f"Signer {r.get('identity')} ({r.get('role')}, {r.get('key_id')})"]
    return "\n".join(lines)


def sign_reconciliation(body: Mapping[str, Any], credential: Any, confirm: Callable[[str], str]) -> dict:
    """Sign after the person types the exact confirmation phrase shown with the change (as the human reviews are)."""
    if body.get("format") != RECONCILIATION_FORMAT:
        raise TrialStateError("not a trial reconciliation")
    r = body.get("reviewer") or {}
    if (r.get("identity"), r.get("role"), r.get("key_id")) != (credential.identity, credential.role, credential.key_id):
        raise TrialStateError("the reconciliation names another signer, role or key: not this credential")
    if credential.role not in RECONCILIATION_SIGNER_ROLES:
        raise TrialStateError(f"a {credential.role} credential cannot sign a trial reconciliation (the owner's "
                              f"{'/'.join(RECONCILIATION_SIGNER_ROLES)} key only)")
    phrase = reconciliation_phrase(body)
    from asmh.core.api import screen
    typed = confirm(reconciliation_summary(screen.marked(body)) + f"\n\nType exactly: {phrase}\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise TrialStateError("the person did not confirm this exact reconciliation; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(dict(body))}


def governance_register(path: str | os.PathLike | None, *, checkout: Path | str) -> Any:
    """Cold review 3 N3-04: the reviewer register the trial verifies the owner's signatures against (a trial
    reconciliation, the person's source review): the copy of ``governance/reviewers/register.json`` the workflow
    fetched from the PROTECTED governance ref (governance/phase1-controls) to the runner's temp directory and passed
    as ``$ASMH_REVIEWER_REGISTER``. The dispatched checkout's register is never the trust anchor: a key added there by
    whoever pushed the dispatched branch signs nothing. TrialStateError (fail closed) when no path is given, when the
    path lies inside the dispatched checkout `checkout`, or when the file is missing or not a reviewer register."""
    from asmh.core.api import AsmhError
    from asmh.evals.reviewers import ReviewerRegister
    if not path or not str(path).strip():
        raise TrialStateError(f"no reviewer register from the protected governance ref (${REVIEWER_REGISTER_ENV}, "
                              "fetched by the workflow from governance/phase1-controls); the dispatched checkout's "
                              "register is never used: refused")
    p = Path(path).expanduser()
    try:
        inside = p.resolve().is_relative_to(Path(checkout).resolve())
    except OSError:
        inside = True
    if inside:
        raise TrialStateError(f"${REVIEWER_REGISTER_ENV} names a file inside the dispatched checkout: the trust anchor "
                              "is the protected governance ref's register (fetched to the runner's temp directory)")
    if not p.is_file():
        raise TrialStateError(f"the governance reviewer register ${REVIEWER_REGISTER_ENV} is not a file: refused")
    try:
        return ReviewerRegister.load(p)
    except (AsmhError, ValueError, OSError, KeyError, TypeError) as exc:
        raise TrialStateError(f"the governance reviewer register is not a valid reviewer register: {exc}") from None


def verify_reconciliation(signed: Any, rec: Mapping[str, Any], trust: Any) -> dict:
    """The body of a signed reconciliation of exactly this identity record, by an ACTIVE registered OWNER_APPROVER key
    (N3-04; `trust` is a ReviewerTrust over the governance ref's register, ``governance_register``).
    TrialStateError otherwise: unsigned (plain JSON, the checkpoint 20 format), edited (the signature or the
    confirmation fails), another trial or project, another generation or record state (stale or replayed), no
    verifier."""
    from asmh.core.api import AsmhError
    if isinstance(signed, Mapping) and signed.get("format") in UNSIGNED_RECONCILIATION_FORMATS:
        raise TrialStateError(f"reconciliation record format {signed['format']!r} is unsigned plain JSON: never "
                              f"accepted (sign one with tools/reviewer_cli.py reconcile: {RECONCILIATION_FORMAT})")
    if not isinstance(signed, Mapping) or not isinstance(signed.get("body"), Mapping) or "signature" not in signed:
        raise TrialStateError(f"reconciliation record is not a signed {RECONCILIATION_FORMAT} record")
    body = json.loads(canonical(dict(signed["body"])))
    if body.get("format") != RECONCILIATION_FORMAT:
        raise TrialStateError(f"reconciliation record format must be {RECONCILIATION_FORMAT!r}")
    if body.get("reservation") != rec["reservation"] or body.get("project_id") != rec["project_id"]:
        raise TrialStateError("reconciliation record names another reservation or project; identity is never "
                              "reconciled")
    if body.get("generation") != rec["generation"]:
        raise TrialStateError(f"reconciliation record is for generation {body.get('generation')!r}, the trial is at "
                              f"{rec['generation']} (stale or premature record: remove it)")
    if not hmac.compare_digest(str(body.get("record_mac")), rec["mac"]) \
            or canonical(body) != canonical({**body, **reconciliation_binding(rec)}):
        raise TrialStateError("reconciliation record answers another state of the trial's identity record (stale or "
                              "replayed: remove it and sign the current one)")
    done = {e.get("record_sha256") for e in rec["reconciliations"] if isinstance(e, Mapping)}
    if sha256_bytes(canonical(body)) in done:
        raise TrialStateError("reconciliation record was already applied (replayed)")
    if (signed.get("confirmation") or {}).get("phrase") != reconciliation_phrase(body):
        raise TrialStateError("reconciliation record has no confirmation for its exact content")
    r = body.get("reviewer") or {}
    if r.get("role") not in RECONCILIATION_SIGNER_ROLES:
        raise TrialStateError(f"reconciliation record is signed with an owner key, one of "
                              f"{list(RECONCILIATION_SIGNER_ROLES)}, not {r.get('role')!r}")
    if trust is None:
        raise TrialStateError("no reviewer register to verify the reconciliation record's signature; refused")
    try:
        trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), body, signed.get("signature"),
                     "trial reconciliation")
    except AsmhError as exc:
        raise TrialStateError(f"reconciliation record refused: {exc}") from None
    if not (isinstance(body.get("reason"), str) and body["reason"].strip()):
        raise TrialStateError("reconciliation record needs a reason and who decided (by)")
    return body


def _reconcile(rec: dict, env: dict, reconciliation: Mapping[str, Any] | None, trust: Any,
               state_dir: Path) -> tuple[tuple[str, ...], dict | None]:
    """The environment fields that differ, each accepted by the signed reconciliation record or refused."""
    differs = _differs(rec, env)
    if reconciliation is None:
        if differs:
            _write_request(state_dir, rec, env, differs)
            detail = "; ".join(f"{f}: {json.dumps(rec[f], sort_keys=True)[:300]} -> "
                               f"{json.dumps(env[f], sort_keys=True)[:300]}" for f in differs)
            raise TrialStateError(f"the resume runs in a different environment than the trial ({detail}); refused "
                                  f"without an explicit reconciliation record signed by a registered owner key "
                                  f"({RECONCILIATION_FORMAT}: tools/reviewer_cli.py reconcile)")
        return (), None
    r = verify_reconciliation(reconciliation, rec, trust)
    accept = r.get("accept") or {}
    if not isinstance(accept, dict) or set(accept) - set(ENVIRONMENT_FIELDS):
        raise TrialStateError(f"reconciliation record accepts only {ENVIRONMENT_FIELDS}")
    for f in differs:
        a = accept.get(f)
        if not isinstance(a, dict) or canonical(a.get("from")) != canonical(rec[f]) \
                or canonical(a.get("to")) != canonical(env[f]):
            _write_request(state_dir, rec, env, differs)
            raise TrialStateError(f"environment field {f!r} changed and the reconciliation record does not accept "
                                  "exactly this change (from the recorded value to the current one)")
    if set(accept) - set(differs):
        raise TrialStateError(f"reconciliation record accepts changes that did not happen "
                              f"({sorted(set(accept) - set(differs))}): stale record")
    lost = r.get("lost_process_charged_usd")
    if lost is not None:
        lost = _amount(lost, "lost_process_charged_usd")
    by = r["reviewer"]
    return tuple(differs), {"generation": rec["generation"], "fields": list(differs), "reason": r["reason"],
                            "by": by.get("identity"), "signer": {k: by.get(k) for k in ("identity", "role", "key_id")},
                            "lost_process_charged_usd": lost, "record_sha256": sha256_bytes(canonical(r))}


def resume(state_dir: Path, *, reservation: str, reservation_id: str, env: Environment,
           dispatch_budget_usd: float, process: Mapping[str, Any],
           store_spent_usd: Callable[[str], float], reconciliation: Mapping[str, Any] | None = None,
           load_carry: Callable[[bytes], Any] = pickle.loads, trust: Any = None) -> Resumption:
    """Resume the trial kept in `state_dir` on its continuation reservation `reservation_id` (`<reservation>-resume-<N>`,
    N = the generations so far; consumed by this generation). Every check runs BEFORE the carried state is loaded; any
    failure raises TrialStateError with nothing loaded and nothing written (but ``reconciliation-request.json``, the
    change an environment refusal met, for the owner's command). On success the record is RUNNING for this
    process. `store_spent_usd(project_id)`: what the trial's hash-chained store has counted against the project's
    budget account (store_spend_of); the cumulative spend is the larger of it and the record's (spend authority does
    not rest on a file on the runner's disk alone). `reconciliation`: a SIGNED reconciliation record, verified with
    `trust` (ReviewerTrust over the PROTECTED governance ref's reviewer register, governance_register; CP21 cold
    review 2 N2-08, cold review 3 N3-04); it is the only way to accept an
    environment change or to lower a lost process's charge below its full allowance."""
    state_dir = Path(state_dir)
    rec = read_record(state_dir)
    if rec["reservation"] != reservation:
        raise TrialStateError(f"state directory {state_dir.name} belongs to reservation {rec['reservation']!r}, not "
                              f"{reservation!r} (the abbreviated state id collides); nothing loaded")
    if rec["status"] == FINISHED:
        raise TrialStateError(f"the trial of {reservation!r} reached a final outcome; it is never resumed")
    n = _check_continuation(rec, reservation_id)
    project = rec["project_id"]
    carry_ref = rec["carry"]
    if not project or not carry_ref:
        raise TrialStateError(f"the trial of {reservation!r} never kept a project and carried state (the first "
                              "process ended before its plane existed); nothing to resume")
    if not (isinstance(carry_ref.get("file"), str) and isinstance(carry_ref.get("sha256"), str)
            and carry_ref.get("project_id") == project and "/" not in carry_ref["file"]):
        raise TrialStateError("identity record names its carried state inconsistently")
    _require_trusted(rec, "the trial's identity record")
    env_d = _check_environment(env)
    reconciled, rec_entry = _reconcile(rec, env_d, reconciliation, trust, state_dir)
    _require_trusted(env_d, "this process")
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
    store_usd = round(_amount(store_spent_usd(project), "the trial store's project spend"), 6)
    charged = round(max(float(rec["charged_usd"]) + unaccounted, store_usd), 6)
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
                       "recovery": recovery, "reservation_id": reservation_id, "continuation": n,
                       "store_charged_usd": store_usd},
           "history": rec["history"] + [{**prev, "ended": "LOST" if recovery == ABRUPT_PROCESS_LOSS else rec["status"],
                                         **({"unaccounted_usd": unaccounted} if unaccounted else {})}],
           "consumed": rec["consumed"] + [{"reservation_id": reservation_id, "continuation": n, "generation": gen}],
           "reconciliations": rec["reconciliations"] + ([{**rec_entry, "from": {f: rec[f] for f in reconciled},
                                                          "to": {f: env_d[f] for f in reconciled}}]
                                                        if rec_entry else [])}
    written = _write_record(state_dir, new)
    return Resumption(record=written, carry=carry, recovery=recovery, budget_usd=budget, charged_usd=charged,
                      unaccounted_usd=unaccounted, allowance_usd=allowance, reconciled=reconciled,
                      reservation_id=reservation_id, continuation=n, store_charged_usd=store_usd)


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
             carried: Mapping[str, Any] | None = None, store_spent_usd: float | None = None,
             now: datetime | None = None) -> dict:
    """The orderly end of the RUNNING process: adds its spend (`charged_usd`, an upper bound including calls still
    in flight) to the cumulative spend, keeps the new carried state (written BEFORE the record that names it) and
    sets the status from the outcome. With no carry_bytes the previous carried state stays the trial's. With
    `store_spent_usd` (the trial store's project account), the cumulative spend is never less than it. The record states the machine's time (`now`) of this end: the
    trial's own clock stands still between its processes, and a retention period counts from the last real use (V-WB-01)."""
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
    cumulative = float(rec["charged_usd"]) + spent
    if store_spent_usd is not None:
        cumulative = max(cumulative, _amount(store_spent_usd, "the trial store's project spend"))
    new = {**rec, "project_id": project, "status": status, "carry": carry,
           "ended_at": (now or datetime.now(timezone.utc)).isoformat(),
           "charged_usd": round(cumulative, 6),
           "process": {**rec["process"], "charged_usd": round(spent, 6), "outcome": outcome},
           "carried": {**rec["carried"], **json.loads(canonical(dict(carried or {})))}}
    written = _write_record(state_dir, new)
    if old and carry and old["file"] != carry["file"]:          # after the commit point only
        try:
            (state_dir / old["file"]).unlink()
        except FileNotFoundError:
            pass
    return written


def keep_first_carry(state_dir: Path, *, reservation: str, project_id: str, carry_bytes: bytes) -> dict:
    """The trial's project and first carried state, kept while its first process still RUNS (CORE-02): a process lost before any
    orderly end leaves a trial that can be attributed and resumed, not only a store. A record that already carries a state is
    left alone (the last orderly end's stays the trial's). The status stays RUNNING: a loss is still ABRUPT_PROCESS_LOSS."""
    state_dir = Path(state_dir)
    rec = read_record(state_dir)
    if rec["reservation"] != reservation or rec["status"] != RUNNING:
        raise TrialStateError(f"only the RUNNING trial of {reservation!r} keeps its first carried state")
    if rec["carry"]:
        return rec
    if not project_id or rec["project_id"] not in (None, "", project_id):
        raise TrialStateError(f"the trial's project is {rec['project_id']!r}, not {project_id!r}")
    name = f"carry-{rec['generation']}-first.pickle"          # never the name finalize writes: each record names whole bytes
    atomic_write(state_dir / name, carry_bytes)
    return _write_record(state_dir, {**rec, "project_id": project_id,
                                     "carry": {"file": name, "sha256": sha256_bytes(carry_bytes), "project_id": project_id}})


def begin_upkeep(state_dir: Path, summary: Mapping[str, Any] | None) -> None:
    """Before the standing job writes to the store of a trial that may be resumed (owner choice G): the record keeps the log anchor
    (run_archive.log_anchor_summary) as the trial left it, so that `end_upkeep` can tell the job's own writes from a generation that
    was never archived, also when the job was killed in between. Under the state lock."""
    rec = read_record(state_dir)
    if "upkeep" not in rec:
        _write_record(Path(state_dir), {**rec, "upkeep": {"before": None if summary is None else dict(summary)}})


def end_upkeep(state_dir: Path, summary: Mapping[str, Any] | None, *, recorded: Callable[[], Any], write: Callable[[Mapping[str, Any]], Any]) -> bool:
    """After those writes. CR-0070 refuses a resume when the store moved on after its last archive entry. Only where that entry was
    exactly the anchor the job began with does the store's new anchor get one (`write`): a generation that was killed before its
    entry stays as impossible to resume as it was (owner decision 20). True: there is a new entry, and the owner signs a new archive
    checkpoint before a resume. What `recorded` or `write` raises leaves the record as it is, for the next run."""
    rec = read_record(state_dir)
    if "upkeep" not in rec:
        return False
    before, new = rec["upkeep"]["before"], False
    if before is not None and summary is not None and dict(summary) != before and recorded() == before:
        write(summary)
        new = True
    _write_record(Path(state_dir), {k: v for k, v in rec.items() if k != "upkeep"})
    return new


def resumable(record: Mapping[str, Any]) -> bool:
    return record.get("status") in (SUSPENDED, STOPPED) and bool(record.get("carry"))


# ------------------------------------------------------------------------------------------------ the $0 preview
DEFAULT_STATE_ROOT = "/var/tmp/asmh-rs"
STATE_ROOT_ENV = "ASMH_RUN_STATE_ROOT"


def state_dir_of(reservation_id: str, root: Path | str | None = None) -> Path:
    """The runner directory that keeps the whole state of the trial `reservation_id` belongs to (CP19-01): one per
    BASE reservation (every generation `<base>-resume-<N>` maps to it), named by a six-character digest prefix that
    proves nothing (the identity record inside names the complete reservation). `root`: default $ASMH_RUN_STATE_ROOT,
    else /var/tmp/asmh-rs. Pure: makes nothing."""
    base = continuation_of(reservation_id)[0]
    root = Path(root or os.environ.get(STATE_ROOT_ENV) or DEFAULT_STATE_ROOT)
    return root / hashlib.sha256(base.encode()).hexdigest()[:6]


def generation_allowance(state_dir: Path | str, *, reservation_id: str, dispatch_budget_usd: float) -> float:
    """Cold review 2 N2-14: what the generation dispatched on `reservation_id` with `dispatch_budget_usd` may spend,
    from the KEPT identity record, for the $0 steps before the paid run (the reservation gate and the strict scale
    preflight check this amount, not the dispatch input). Takes no lock and writes nothing in the state directory.

    A first generation (the base reservation) may spend its dispatch budget; its directory must hold no identity
    record. A continuation runs every check `resume` runs on the record before it loads anything (owner, final
    outcome, continuation order and single use, kept project and carried state) and returns
    min(dispatch, original budget - record's cumulative spend - the lost process's whole allowance after an abrupt
    loss). That is the most `resume` can give when this amount is the process's dispatch budget: a reconciliation can
    only lower the lost process's charge (resume then gives exactly this amount) and the trial store's own count can
    only raise the cumulative spend (resume then gives less)."""
    state_dir = Path(state_dir)
    check_state_dirs(state_dir)                      # FEVALS-03: only the runner user's own state counts (no writes)
    dispatch = _amount(dispatch_budget_usd, "dispatch budget")
    if dispatch <= _EPS:
        raise TrialStateError("a trial needs a budget > 0")
    reservation, n = continuation_of(reservation_id)
    if n == 0:
        if (state_dir / IDENTITY_FILE).exists():
            raise TrialStateError(f"reservation {reservation!r} already has a trial in {state_dir.name}: resume it on "
                                  "a continuation reservation, never start a second one")
        return round(dispatch, 6)
    rec = read_record(state_dir)
    if rec["reservation"] != reservation:
        raise TrialStateError(f"state directory {state_dir.name} belongs to reservation {rec['reservation']!r}, not "
                              f"{reservation!r} (the abbreviated state id collides)")
    if rec["status"] == FINISHED:
        raise TrialStateError(f"the trial of {reservation!r} reached a final outcome; it is never resumed")
    _check_continuation(rec, reservation_id)
    if not rec["project_id"] or not rec["carry"]:
        raise TrialStateError(f"the trial of {reservation!r} never kept a project and carried state; nothing to "
                              "resume")
    _require_trusted(rec, "the trial's identity record")
    held = _amount(rec["process"].get("allowance_usd"), "lost process allowance_usd") if rec["status"] == RUNNING \
        else 0.0
    charged = round(float(rec["charged_usd"]) + held, 6)
    allowance = round(min(dispatch, float(rec["budget_usd"]) - charged), 6)
    if allowance <= _EPS:
        raise TrialStateError(f"the original trial budget USD {rec['budget_usd']} is spent (USD {charged} counted); "
                              "never reset")
    return allowance


def whole_budget(state_dir: Path | str, *, reservation_id: str, dispatch_budget_usd: float) -> float:
    """V-P1B-01, V-P1B-05: the budget of the WHOLE trial that the process dispatched on `reservation_id` belongs to, for what is
    sized or counted over all generations (the broker's limit, a task's share, the owner's protocol). Its first generation makes it
    (the dispatch budget); a continuation reads it from the kept identity record. What this process may spend is `generation_allowance`."""
    reservation, n = continuation_of(reservation_id)
    if n == 0:
        return round(_amount(dispatch_budget_usd, "dispatch budget"), 6)
    state_dir = Path(state_dir)
    check_state_dirs(state_dir)
    rec = read_record(state_dir)
    if rec["reservation"] != reservation:
        raise TrialStateError(f"state directory {state_dir.name} belongs to reservation {rec['reservation']!r}, not {reservation!r} "
                              "(the abbreviated state id collides)")
    return float(rec["budget_usd"])


# ------------------------------------------------------------------------------------------------ the trial store
def store_spend_of(store: Any) -> Callable[[str], float]:
    """What the trial's own state store has counted against a project's budget account (spent + reserved, USD): the
    spend authority a resume weighs against the record. The store's event chain is verified when it is opened; a
    store that failed that verification (read-only) or does not hold the project is refused."""
    def spent(project_id: str) -> float:
        from asmh.core.api import ReadView, budget_account
        why = getattr(store, "read_only_reason", None)
        if why:
            raise TrialStateError(f"the trial store is not trustworthy ({why}); nothing resumed")
        with store.read() as u:
            if u.projections.get("project", project_id) is None:
                raise TrialStateError(f"the trial store does not hold the identity record's project {project_id!r}")
            acc = budget_account(ReadView(u), "project", project_id) or {}
        return round(sum(float((acc.get(k) or {}).get("cost_usd", 0.0) or 0.0) for k in ("spent", "reserved")), 6)
    return spent


def _parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def latest_event_time(store: Any, project_id: str | None = None) -> datetime | None:
    """The latest time stamped on any event committed in the trial store, or on any of ``project_id`` (None: there is none)."""
    latest = None
    for e in store.iter_events():
        if project_id is not None and e.envelope["project_id"] != project_id:
            continue
        t = _parse_ts(str(e.envelope["ts"]))
        latest = t if latest is None or t > latest else latest
    return latest


def reconcile_carry(carry: Any, store: Any, project_id: str) -> dict:
    """Bring the carried state up to what the trial store has committed since it was kept (P2-2). The carried state
    comes from the last ORDERLY finalization; after an abrupt process loss the store holds later commits stamped by a
    plane clock that moved on. The carried plane clock (an object with a timezone-aware `at`) is moved forward to the
    latest committed event time of the trial's project, never backwards. The operations project's events do not count: the
    standing data-protection job writes them in the machine's time while the trial waits (V-SA-02, owner choice G). The carried project must be the record's. The real-model trial
    carries nothing else that the store supersedes (its agents' repositories come from the runtime, not the carry).
    Returns what changed (reported)."""
    if not isinstance(carry, Mapping) or carry.get("project") != project_id:
        raise TrialStateError("the carried state does not name the identity record's project")
    clock = carry.get("clock")
    at = getattr(clock, "at", None)
    if not isinstance(at, datetime) or at.tzinfo is None:
        raise TrialStateError("the carried state has no plane clock with a timezone-aware time")
    latest = latest_event_time(store, project_id)
    out = {"clock": {"carried": at.isoformat(), "latest_event": latest.isoformat() if latest else None}}
    if latest is not None and latest > at:
        clock.at = latest
        out["clock"]["moved_forward_s"] = round((latest - at).total_seconds(), 3)
    out["clock"]["now"] = clock.at.isoformat()
    return out


def anchor_rollback_problems(local: Mapping[str, Any] | None, checkpointed: Mapping[str, Any] | None) -> list[str]:
    """CR-0070 (E02 external rollback witness): why a resumed trial store is behind the owner's archive chain
    checkpoint. ``local``: asmh.evals.run_archive.log_anchor_summary of the trial's anchor now; ``checkpointed``: the
    latest summary of the same store under the owner's signed head (run_archive.checkpointed_log_anchor). A resume
    needs both. A lower generation is a rollback of store, anchor and witness together (the local checks cannot see
    it); the same generation with another digest is a diverged inventory. A higher generation means the store moved on
    after its last checkpointed archive: a generation ran whose archive was not written or not checkpointed, and CR-0070
    clause 4 says such a generation cannot be resumed. The trial driver writes the archive last (after the conductor's
    final anchor) and checks before the next start anchors again, so a resume in order sees the same generation."""
    if checkpointed is None:
        return ["NO_CHECKPOINTED_ANCHOR: no archive of this trial store is under the owner's signed archive chain "
                "checkpoint; the owner checkpoints the chain head after the generation's archive (replay_checks.py "
                "--checkpoint-request, tools/reviewer_cli.py archive-checkpoint) before a resume"]
    if local is None:
        return ["ANCHOR_INVALID: the trial store's log anchor is absent or does not verify"]
    if local.get("store_id") != checkpointed.get("store_id"):
        return [f"ANCHOR_FOREIGN: the local anchor is of store {local.get('store_id')!r}, the checkpointed one of "
                f"{checkpointed.get('store_id')!r}"]
    lg, cg = local.get("generation"), checkpointed.get("generation")
    if not isinstance(lg, int) or not isinstance(cg, int):
        return ["ANCHOR_INVALID: an anchor generation is not an integer"]
    if lg < cg:
        return [f"ANCHOR_ROLLBACK: the trial store's log anchor is at generation {lg}, behind generation {cg} under "
                "the owner's signed archive checkpoint (store, anchor and witness rolled back together)"]
    if lg > cg:
        return [f"ANCHOR_UNARCHIVED: the trial store's log anchor is at generation {lg}, after generation {cg} under the "
                "owner's signed archive checkpoint: a generation ran whose archive was not written or not checkpointed "
                "(CR-0070 clause 4: it cannot be resumed; a killed one: CR-0094, asmh.evals.late_recovery)"]
    if lg == cg and local.get("digest") != checkpointed.get("digest"):
        return [f"ANCHOR_DIVERGED: generation {lg} of the trial store's log anchor differs from the one under the "
                "owner's signed archive checkpoint"]
    if checkpointed.get("store_head") and local.get("store_head") != checkpointed["store_head"]:
        return [f"ANCHOR_LATE_CHANGED: the store's last event is {local.get('store_head')}, not {checkpointed['store_head']} of the owner's "
                "signed late statement (CR-0094)"]
    return []

