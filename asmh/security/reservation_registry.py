"""Runner-local consumed-reservation registry: runtime single use of a reservation for EVERY purpose (cold review 2
N2-10).

The ledger rules (asmh.security.reservation_rules) make a reservation single use once its actual spend is recorded on
the governance branch. Between a dispatch and that record the same still-open reservation would pass the gate and the
gateway again on every later dispatch. This registry closes that window on the runner: before the FIRST paid call of a
process, B's RoutedGateway claims the reservation id here (`claim`), and an id claimed by one process is refused to
every other process, for good: a process that crashed or was killed keeps its claim (no reuse after a crash; the owner
records the actual and reserves anew). Claims by the same process (several gateways of one trial generation, one
benchmark batch's sessions, one smoke run) are the same claim.

A claim records the claiming process: pid, its start time (/proc/<pid>/stat field 22, clock ticks since boot) and the
boot id, so a later process that reuses the pid is another process; and the purpose the reservation was claimed for.

The aggregate account (checkpoint 22 CP21-05). The claim also holds the reservation's ONE spend account, which B's
gateway uses for every paid call of the claiming process, whatever route, client, gateway instance, composition or
thread makes it: `reserve` holds the call's MAXIMUM cost before it is forwarded (refused `[AGGREGATE]` when settled +
in flight + maximum would pass the account's limit, the reservation's aggregate allowance by the ledger rules,
reservation_rules.allowance, set by the first call and only ever lowered) and returns a ticket; `settle` replaces the
ticket's maximum with the measured cost, once. A call never settled (the process crashed, the settlement write was
lost) stays at its maximum: nothing here releases, resets or reconciles an account (the owner records the actual on
the ledger and reserves anew). In one process a reservation lives in ONE registry file: moving it to another file
($ASMH_RESERVATION_REGISTRY changed) is refused `[REGISTRY]`, so no second empty account can be opened. Paid workflows
run on the one runner labelled asmh-paid, whose registry this is; a second runner would have its own registry, which is
why the paid workflows are pinned to that label (the single-runner assumption).

The file. JSON {"version": 1, "claims": {<reservation id>: {pid, process_start, boot_id, purpose, claimed_at,
account: {limit_usd, settled_usd, inflight: {<ticket>: <maximum USD>}, calls, overruns}}}},
read and rewritten under an exclusive fcntl.flock on a sibling lock file, written to a temporary file, fsynced,
renamed over the registry and the directory fsynced. An unreadable or malformed registry refuses every claim (fail
closed; it is never reset here). Location: $ASMH_RESERVATION_REGISTRY, else $XDG_STATE_HOME/asmh/, else
~/.config/asmh/ (consumed-reservations.json), never inside a git work tree or this source tree (a file the dispatched
checkout carries or a branch could replace is not a record of what this runner spent).

The witness (checkpoint 22 cold review 1 C1-01). The registry's location follows the environment and a missing file
reads as empty, so on its own it could not tell "never claimed" from "claimed, then lost or claimed elsewhere": a
second registry location (another $ASMH_RESERVATION_REGISTRY, HOME or XDG_STATE_HOME), a deleted registry or a
replaced one would open a fresh, full account. Every claim therefore also leaves an existence WITNESS outside the
registry directory, at a location no environment variable moves (`witness_root`: the runner account's home as the
password database gives it, .local/state/asmh/reservation-witness; only the code can change it), one file per
reservation, MACed (HMAC-SHA256) with a runner key kept beside the witnesses (`witness.key`, 0600, made with the
first witness). The witness names the registry file holding the claim and the digest and sequence number of the
claim's CURRENT entry (account included): each reserve and settle extends the entry's hash chain (`chain`: seq, prev)
and advances the witness under both locks. Fail closed, `[REGISTRY]`, with what to do, whenever the two disagree: a
witness naming another registry (a second location on this runner), a witness whose registry lost the claim (deleted,
reprovisioned, replaced), an entry whose digest is not the witnessed one (an older copy, an edit, a lost write), a
witness that is not authentic, witnesses without their key, a chained claim without its witness. A reservation with
no claim and no witness (never used on this runner) still starts. What this cannot see: a second RUNNER (its disk
holds neither file) and the loss of both the registry and the witness root; the first is why paid workflows run only
on the runner labelled asmh-paid (a control of the workflows, not relied on alone: a reservation is also single use on
the governance ledger, and a trial's keyed identity record refuses a reservation it already consumed,
asmh.evals.trial_resume), the second leaves the trial's record and the ledger as the remaining witnesses.

Overruns (cold review 1 C1-09). A settlement above the call's held maximum (a provider that answered beyond
max_tokens or the byte bound) is charged as measured, recorded in the account (`overruns`, `overrun_events`) and in the
witness, and CLOSES the account (`blocked`): every later call on the reservation is refused `[OVERRUN]` before it is
forwarded, until the owner reconciles on the ledger and reserves anew.

What a settlement rests on (checkpoint 23 CP22-01). B's gateway settles a call below its held maximum only on
protocol-complete, valid provider usage (asmh.security.gateway.assess_usage) and says so (`basis` "MEASURED"); every
other settlement books the maximum (or more) with basis "MAXIMUM". The account keeps both apart (`measured_usd`,
`uncertain_usd`, `uncertain_calls`) and `account()` reports `inflight_usd` and `exposure_usd` (settled + in flight).
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import math
import os
import pwd
import secrets
import socket
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from asmh.core.api import PolicyDenied

ENV = "ASMH_RESERVATION_REGISTRY"
FILE_NAME = "consumed-reservations.json"
VERSION = 1
_SOURCE_ROOT = Path(__file__).resolve().parents[2]
_LOCK = threading.Lock()
_CLAIMED: dict[tuple[int, str, str], str] = {}   # (pid, registry path, reservation) -> purpose, claimed by this process
_FALLBACK_START: dict[int, str] = {}              # no /proc: one random start token per pid of this interpreter
_BOUND: dict[tuple[int, str], str] = {}          # (pid, reservation) -> the one registry file it lives in, this process

# C1-01: where the witnesses live. None = the runner account's home from the password database (never $HOME,
# $XDG_STATE_HOME or $ASMH_RESERVATION_REGISTRY). Only code sets it (tests: a temporary directory, in process).
WITNESS_ROOT: Path | None = None
WITNESS_FORMAT = "asmh-reservation-witness/1"
WITNESS_KEY = "witness.key"
_WITNESS_LOCK = ".witness.lock"


def default_path() -> Path:
    env = os.environ.get(ENV, "")
    if env:
        return Path(env)
    state = os.environ.get("XDG_STATE_HOME", "")
    base = Path(state) / "asmh" if state else Path.home() / ".config" / "asmh"
    return base / FILE_NAME


def location_problem(path: Path) -> str:
    """Why `path` may not hold the registry (empty: it may): it lies in this source tree or in any git work tree."""
    p = Path(os.path.abspath(path)).resolve()
    try:
        p.relative_to(_SOURCE_ROOT)
        return f"the reservation registry {p} lies inside the source tree {_SOURCE_ROOT}"
    except ValueError:
        pass
    for d in (p.parent, *p.parent.parents):
        if (d / ".git").exists():
            return f"the reservation registry {p} lies inside the git work tree {d}"
    return ""


def process_identity(pid: int | None = None) -> dict[str, Any]:
    """This process as a claimant: pid, start time and boot id (a reused pid after a restart is another process)."""
    pid = os.getpid() if pid is None else pid
    start: str | None = None
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        start = stat.rsplit(")", 1)[1].split()[19]          # field 22 (starttime); fields after ")" start at 3
    except (OSError, IndexError):
        start = None
    if start is None:
        start = "token:" + _FALLBACK_START.setdefault(pid, uuid.uuid4().hex)
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot = ""
    return {"pid": pid, "process_start": start, "boot_id": boot}


def _same_process(claim: Any, me: dict[str, Any]) -> bool:
    return isinstance(claim, dict) and all(claim.get(k) == me[k] for k in ("pid", "process_start", "boot_id"))


def _read(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"version": VERSION, "claims": {}}
    try:
        d = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as e:
        raise PolicyDenied(f"[REGISTRY] the reservation registry {path} cannot be read: {type(e).__name__} "
                           f"(fail closed)") from e
    if not isinstance(d, dict) or d.get("version") != VERSION or not isinstance(d.get("claims"), dict):
        raise PolicyDenied(f"[REGISTRY] the reservation registry {path} is malformed (fail closed)")
    return d


def _write(path: Path, d: dict[str, Any]) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".consumed-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    dfd = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def claims(path: Path | str | None = None) -> dict[str, Any]:
    """The recorded claims (read-only view; for reports and tests)."""
    return dict(_read(Path(path) if path is not None else default_path())["claims"])


def _resolve(path: Path | str | None, reservation: str) -> Path:
    if not isinstance(reservation, str) or not reservation:
        raise PolicyDenied("[REGISTRY] a reservation id is required to claim it")
    path = Path(path) if path is not None else default_path()
    why = location_problem(path)
    if why:
        raise PolicyDenied(f"[REGISTRY] {why}; set {ENV} to a runner-local path outside the repository")
    return path


def _check_bound(reservation: str, path: Path) -> tuple[int, str]:
    """CP21-05 single-runner rule, in this process: a reservation lives in ONE registry file (its claim and its
    account); moving it to another file ($ASMH_RESERVATION_REGISTRY changed mid-process) would open a second, empty
    account. Caller holds _LOCK."""
    key = (os.getpid(), reservation)
    where = os.path.abspath(path)
    bound = _BOUND.get(key)
    if bound is not None and bound != where:
        raise PolicyDenied(f"[REGISTRY] reservation {reservation!r} is held in the registry {bound} by this process; "
                           f"it cannot be spent through another registry ({where})")
    return key


@contextmanager
def _transaction(path: Path):
    """The registry document under the exclusive lock (caller holds _LOCK): yields it; a caller that changed it calls
    _write itself before leaving."""
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock_fd = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as e:
        raise PolicyDenied(f"[REGISTRY] the reservation registry {path} cannot be opened: {type(e).__name__} "
                           f"(fail closed)") from e
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield _read(path)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _store(path: Path, d: dict[str, Any]) -> None:
    try:
        _write(path, d)
    except OSError as e:
        raise PolicyDenied(f"[REGISTRY] the reservation registry {path} cannot be written: {type(e).__name__} "
                           f"(fail closed)") from e


# ------------------------------------------------------------------------------------------- the witness (C1-01)
def witness_root() -> Path:
    """Where this runner's witnesses live: WITNESS_ROOT, else <home of this uid in the password database>/.local/
    state/asmh/reservation-witness. No environment variable moves it."""
    if WITNESS_ROOT is not None:
        return Path(WITNESS_ROOT)
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir
    except KeyError as e:
        raise PolicyDenied(f"[REGISTRY] uid {os.getuid()} has no entry in the password database, so the reservation "
                           f"witness has no fixed place (fail closed): run paid work as the runner's own account") from e
    return Path(home) / ".local" / "state" / "asmh" / "reservation-witness"


def _canon(x: Any) -> bytes:
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def entry_digest(entry: Any) -> str:
    """SHA-256 of a registry claim entry (account and chain included), as its witness records it."""
    return hashlib.sha256(_canon(entry)).hexdigest()


def _witness_file(root: Path, reservation: str) -> Path:
    return root / ("w-" + hashlib.sha256(reservation.encode()).hexdigest()[:40] + ".json")


def runner_identity() -> dict[str, str]:
    """Which machine a claim was made on (recorded, for reports; the asmh-paid label pins paid workflows to one)."""
    try:
        machine = Path("/etc/machine-id").read_text().strip()
    except OSError:
        machine = ""
    return {"machine_id": machine, "host": socket.gethostname(), "runner": os.environ.get("RUNNER_NAME", "")}


class _Witness:
    """The witness root under its exclusive lock (caller holds the registry's lock): read and write one reservation's
    witness, authenticated with the runner key."""

    def __init__(self, root: Path, lock_fd: int):
        self.root, self._fd = root, lock_fd
        self._key: bytes | None = None

    def key(self, create: bool) -> bytes | None:
        if self._key is not None:
            return self._key
        kp = self.root / WITNESS_KEY
        try:
            raw = kp.read_bytes()
        except FileNotFoundError:
            raw = None
        except OSError as e:
            raise PolicyDenied(f"[REGISTRY] the reservation witness key {kp} cannot be read: {type(e).__name__} "
                               f"(fail closed)") from e
        if raw is None:
            if any(self.root.glob("w-*.json")):
                raise PolicyDenied(f"[REGISTRY] the reservation witnesses in {self.root} have lost their key {kp}: "
                                   f"no witness can be verified and no reservation they hold starts afresh (fail "
                                   f"closed); the owner records the actual spend of each and reserves anew")
            if not create:
                return None
            raw = secrets.token_bytes(32)
            try:
                fd = os.open(str(kp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
            except OSError as e:
                raise PolicyDenied(f"[REGISTRY] the reservation witness key {kp} cannot be made: {type(e).__name__} "
                                   f"(fail closed)") from e
        if len(raw) != 32:
            raise PolicyDenied(f"[REGISTRY] the reservation witness key {kp} is malformed (fail closed)")
        self._key = raw
        return raw

    def _mac(self, doc: dict[str, Any], key: bytes) -> str:
        return hmac.new(key, _canon({k: v for k, v in doc.items() if k != "mac"}), hashlib.sha256).hexdigest()

    def read(self, reservation: str) -> dict[str, Any] | None:
        f = _witness_file(self.root, reservation)
        try:
            raw = f.read_text("utf-8")
        except FileNotFoundError:
            self.key(create=False)                 # witnesses without their key fail closed here too
            return None
        except OSError as e:
            raise PolicyDenied(f"[REGISTRY] the reservation witness {f} cannot be read: {type(e).__name__} "
                               f"(fail closed)") from e
        key = self.key(create=False)
        try:
            doc = json.loads(raw)
        except ValueError:
            doc = None
        ok = (isinstance(doc, dict) and key is not None and doc.get("format") == WITNESS_FORMAT
              and doc.get("reservation") == reservation and isinstance(doc.get("mac"), str)
              and hmac.compare_digest(doc["mac"], self._mac(doc, key)) and isinstance(doc.get("seq"), int)
              and isinstance(doc.get("head"), str) and isinstance(doc.get("registry"), str))
        if not ok:
            raise PolicyDenied(f"[REGISTRY] the witness {f} of reservation {reservation!r} is not authentic (MAC) or "
                               f"is malformed: fail closed; the owner records the actual spend and reserves anew")
        return doc

    def write(self, doc: dict[str, Any]) -> None:
        key = self.key(create=True)
        doc = {**doc, "format": WITNESS_FORMAT}
        doc["mac"] = self._mac(doc, key)
        try:
            _write(_witness_file(self.root, doc["reservation"]), doc)
        except OSError as e:
            raise PolicyDenied(f"[REGISTRY] the reservation witness in {self.root} cannot be written: "
                               f"{type(e).__name__} (fail closed)") from e


@contextmanager
def _witnessed():
    """The witness root under its exclusive lock (taken after the registry's: one order, no cycle)."""
    root = witness_root()
    why = location_problem(root / WITNESS_KEY)
    if why:
        raise PolicyDenied(f"[REGISTRY] {why} (the reservation witness)")
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(str(root / _WITNESS_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as e:
        raise PolicyDenied(f"[REGISTRY] the reservation witness root {root} cannot be opened: {type(e).__name__} "
                           f"(fail closed)") from e
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield _Witness(root, fd)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _check_witness(reservation: str, path: Path, held: Any, w: dict[str, Any] | None) -> None:
    """The registry's claim and the witness agree, or PolicyDenied `[REGISTRY]` (fail closed)."""
    where = os.path.abspath(path)
    tail = "; the owner records the reservation's actual spend on the ledger and reserves anew (never a fresh account)"
    if w is None:
        if isinstance(held, dict) and "chain" in held:
            raise PolicyDenied(f"[REGISTRY] reservation {reservation!r} is claimed in {where} but its witness in "
                               f"{witness_root()} is gone (fail closed){tail}")
        return
    if w["registry"] != where:
        raise PolicyDenied(f"[REGISTRY] reservation {reservation!r} was claimed on this runner through the registry "
                           f"{w['registry']} (its witness in {witness_root()}); another registry ({where}: another "
                           f"${ENV}, HOME or XDG_STATE_HOME) would open a second account (fail closed){tail}")
    if held is None:
        raise PolicyDenied(f"[REGISTRY] the registry {where} has lost reservation {reservation!r}'s claim and account "
                           f"(deleted, reprovisioned or replaced) while its witness in {witness_root()} remains "
                           f"(fail closed){tail}")
    chain = held.get("chain") if isinstance(held, dict) else None
    if not isinstance(chain, dict) or chain.get("seq") != w["seq"] or entry_digest(held) != w["head"]:
        raise PolicyDenied(f"[REGISTRY] reservation {reservation!r}'s account in {where} is not the one its witness "
                           f"records (an older copy, an edit or a lost write; witnessed seq {w['seq']}) (fail closed)"
                           f"{tail}")


def _commit(path: Path, d: dict[str, Any], reservation: str, wit: _Witness, w: dict[str, Any] | None) -> None:
    """Extend the claim entry's hash chain, write the registry, then advance the witness to the new entry."""
    entry = d["claims"][reservation]
    prev = w["head"] if w is not None else ""
    seq = (w["seq"] if w is not None else 0) + 1
    entry["chain"] = {"seq": seq, "prev": prev}
    _store(path, d)
    acct = entry.get("account") or {}
    wit.write({"reservation": reservation, "registry": os.path.abspath(path), "purpose": entry.get("purpose"),
               "claimant": {k: entry.get(k) for k in ("pid", "process_start", "boot_id")},
               "runner": entry.get("runner"), "claimed_at": entry.get("claimed_at"), "seq": seq,
               "head": entry_digest(entry), "blocked": acct.get("blocked", "")})


def claims_witnessed(reservation: str) -> dict[str, Any]:
    """The reservation's verified witness ({} when it has none; PolicyDenied `[REGISTRY]` when it is not
    authentic); read-only, for reports and tests."""
    with _witnessed() as wit:
        return wit.read(reservation) or {}


def claim(reservation: str, purpose: str, path: Path | str | None = None) -> None:
    """Claim `reservation` for this process (PolicyDenied `[CONSUMED] ...` when another process, alive or not, already
    claimed it; `[REGISTRY] ...` when the registry cannot be used). Idempotent within one process."""
    path = _resolve(path, reservation)
    me = process_identity()
    key = (me["pid"], os.path.abspath(path), reservation)
    with _LOCK:
        bound = _check_bound(reservation, path)
        if key in _CLAIMED:
            if _CLAIMED[key] != purpose:
                raise PolicyDenied(f"[CONSUMED] reservation {reservation!r} was claimed by this process for "
                                   f"{_CLAIMED[key]}, not {purpose}; a reservation serves one kind of run")
            return
        with _transaction(path) as d, _witnessed() as wit:
            held = d["claims"].get(reservation)
            w = wit.read(reservation)
            _check_witness(reservation, path, held, w)
            if held is not None:
                if not _same_process(held, me) or held.get("purpose") != purpose:
                    raise PolicyDenied(
                        f"[CONSUMED] reservation {reservation!r} was already claimed by another process (pid "
                        f"{held.get('pid') if isinstance(held, dict) else '?'}, purpose "
                        f"{held.get('purpose') if isinstance(held, dict) else '?'}); a reservation is single use: "
                        f"record its actual spend and reserve anew")
            else:
                d["claims"][reservation] = {**me, "purpose": purpose, "runner": runner_identity(),
                                            "claimed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                _commit(path, d, reservation, wit, w)
            _CLAIMED[key] = purpose
            _BOUND[bound] = os.path.abspath(path)


# ------------------------------------------------------------------------------------- the aggregate account (CP21-05)
def _num(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _own_account(d: dict[str, Any], reservation: str, purpose: str | None, path: Path) -> dict[str, Any]:
    """The claim's account, only for the process that holds the claim (and, given `purpose`, for that purpose)."""
    held = d["claims"].get(reservation)
    if not _same_process(held, process_identity()) or (purpose is not None and held.get("purpose") != purpose):
        raise PolicyDenied(f"[CONSUMED] reservation {reservation!r} is not claimed by this process"
                           + (f" for {purpose}" if purpose is not None else "")
                           + "; claim it before its first paid call (a reservation serves one process and one kind "
                             "of run)")
    acct = held.get("account")
    if acct is None:
        return {}
    if not (isinstance(acct, dict) and _num(acct.get("limit_usd")) and _num(acct.get("settled_usd"))
            and isinstance(acct.get("inflight"), dict) and all(_num(v) for v in acct["inflight"].values())
            and isinstance(acct.get("calls"), int)
            and all(_num(acct.get(k, 0.0)) for k in ("measured_usd", "uncertain_usd"))
            and isinstance(acct.get("uncertain_calls", 0), int)):
        raise PolicyDenied(f"[REGISTRY] the account of reservation {reservation!r} in {path} is malformed "
                           f"(fail closed)")
    return acct


def reserve(reservation: str, purpose: str, amount_usd: float, limit_usd: float,
            path: Path | str | None = None) -> str:
    """Before a paid call is forwarded: hold its MAXIMUM cost `amount_usd` in the reservation's ONE account (every
    gateway, route, client and thread of the claiming process together) and return the call's ticket. The account's
    limit is the reservation's aggregate allowance as the ledger rules give it now (`limit_usd`,
    reservation_rules.allowance); it is set by the first call and only ever lowered. Refused `[AGGREGATE]` when what
    is settled + what is in flight + `amount_usd` exceeds it; `[CONSUMED]` when this process has not claimed the
    reservation for `purpose`; `[REGISTRY]` when the registry cannot be used (nothing is forwarded on any refusal)."""
    if not (_num(amount_usd) and amount_usd > 0):
        raise PolicyDenied(f"[AGGREGATE] the maximum cost of a call must be a positive number, not {amount_usd!r}")
    if not (_num(limit_usd) and limit_usd >= 0):
        raise PolicyDenied(f"[AGGREGATE] the reservation's allowance must be a non-negative number, not {limit_usd!r}")
    path = _resolve(path, reservation)
    with _LOCK:
        _check_bound(reservation, path)
        with _transaction(path) as d, _witnessed() as wit:
            w = wit.read(reservation)
            _check_witness(reservation, path, d["claims"].get(reservation), w)
            acct = _own_account(d, reservation, purpose, path)
            if acct.get("blocked") or int(acct.get("overruns", 0) or 0) > 0:
                raise PolicyDenied(
                    f"[OVERRUN] reservation {reservation!r} is closed: "
                    f"{acct.get('blocked') or 'a call was charged above its held maximum'}; no further call is "
                    f"forwarded on it (the owner reconciles the actual spend on the ledger and reserves anew)")
            if not acct:
                acct = {"limit_usd": float(limit_usd), "settled_usd": 0.0, "inflight": {}, "calls": 0, "overruns": 0}
                d["claims"][reservation]["account"] = acct
            lowered = limit_usd < acct["limit_usd"]
            if lowered:
                acct["limit_usd"] = float(limit_usd)
            held = acct["settled_usd"] + sum(acct["inflight"].values())
            if held + amount_usd > acct["limit_usd"] + 1e-12:
                if lowered:
                    _commit(path, d, reservation, wit, w)
                raise PolicyDenied(
                    f"[AGGREGATE] reservation {reservation!r}: settled {round(acct['settled_usd'], 6)} + in flight "
                    f"{round(held - acct['settled_usd'], 6)} + this call's maximum {round(amount_usd, 6)} exceeds its "
                    f"allowance {acct['limit_usd']} (one account for every gateway of the reservation)")
            ticket = "tkt-" + uuid.uuid4().hex
            acct["inflight"][ticket] = float(amount_usd)
            acct["calls"] += 1
            _commit(path, d, reservation, wit, w)
            return ticket


def settle(reservation: str, ticket: str, charged_usd: float, path: Path | str | None = None, *,
           basis: str | None = None) -> None:
    """Settle a forwarded call's ticket with its measured cost (charged even above the held maximum: the overrun is
    counted, never hidden; an unknown cost (NaN) keeps the whole maximum). A ticket settles once: an unknown or already
    settled ticket is refused `[SETTLEMENT]` and changes nothing. If this never happens (crash, lost write), the call
    stays in the account at its maximum: it is never released.

    Checkpoint 23 CP22-01: `basis` is what the charge rests on, as B's gateway decided it (asmh.security.gateway
    assess_usage): "MEASURED" (complete provider usage) adds to the account's `measured_usd`; anything else (the
    gateway's "MAXIMUM", or no basis at all) adds to `uncertain_usd` / `uncertain_calls` (booked conservatively, the
    actual cost unproven). The account's `settled_usd` holds both."""
    path = _resolve(path, reservation)
    with _LOCK:
        _check_bound(reservation, path)
        with _transaction(path) as d, _witnessed() as wit:
            w = wit.read(reservation)
            _check_witness(reservation, path, d["claims"].get(reservation), w)
            acct = _own_account(d, reservation, None, path)
            if not isinstance(ticket, str) or ticket not in acct.get("inflight", {}):
                raise PolicyDenied(f"[SETTLEMENT] ticket {ticket!r} is not in flight under reservation "
                                   f"{reservation!r} (unknown or already settled)")
            held = acct["inflight"].pop(ticket)
            cost = float(charged_usd) if _num(charged_usd) and charged_usd >= 0 else held
            if cost > held + 1e-12:
                # C1-09: charged as measured (never hidden), recorded, and the account is closed to further calls
                acct["overruns"] = int(acct.get("overruns", 0)) + 1
                at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                acct.setdefault("overrun_events", []).append(
                    {"ticket": ticket, "held_usd": held, "charged_usd": cost, "at": at})
                acct["blocked"] = (f"overrun: call {ticket} was charged USD {round(cost, 6)} above its held maximum "
                                   f"USD {round(held, 6)} at {at} (settled now USD "
                                   f"{round(acct['settled_usd'] + cost, 6)} of a limit of USD {acct['limit_usd']}); "
                                   f"flagged for the owner's reconciliation")
            acct["settled_usd"] += cost
            if basis == "MEASURED":
                acct["measured_usd"] = float(acct.get("measured_usd", 0.0)) + cost
            else:
                acct["uncertain_usd"] = float(acct.get("uncertain_usd", 0.0)) + cost
                acct["uncertain_calls"] = int(acct.get("uncertain_calls", 0)) + 1
            _commit(path, d, reservation, wit, w)


def account(reservation: str, path: Path | str | None = None) -> dict[str, Any]:
    """The reservation's account as the registry holds it (read-only; for reports and tests): {purpose, limit_usd,
    settled_usd, inflight: {ticket: maximum}, calls, overruns, overrun_events, blocked}; {} when it has no account.
    Checkpoint 23 CP22-01 diagnostics: `measured_usd` (settled on complete provider usage), `uncertain_usd` /
    `uncertain_calls` (booked at the maximum, usage unproven), `inflight_usd` (maxima still held) and `exposure_usd`
    (settled + in flight: what the reservation may have spent, never above `limit_usd` by the account's rule)."""
    held = claims(path).get(reservation)
    if not isinstance(held, dict) or not isinstance(held.get("account"), dict):
        return {}
    a = held["account"]
    inflight = dict(a.get("inflight") or {})
    flying = sum(v for v in inflight.values() if _num(v))
    settled = a.get("settled_usd")
    return {"purpose": held.get("purpose"), "limit_usd": a.get("limit_usd"), "settled_usd": settled,
            "inflight": inflight, "calls": a.get("calls"), "overruns": a.get("overruns", 0),
            "overrun_events": list(a.get("overrun_events") or []), "blocked": a.get("blocked", ""),
            "measured_usd": a.get("measured_usd", 0.0), "uncertain_usd": a.get("uncertain_usd", 0.0),
            "uncertain_calls": a.get("uncertain_calls", 0), "inflight_usd": flying,
            "exposure_usd": (settled if _num(settled) else float("nan")) + flying}


class Authority:
    """One reservation's aggregate account as B's gateway uses it for one call path: `reserve(maximum) -> ticket`
    before forwarding, `settle(ticket, charged)` after. The registry file (resolved once, here) is the authority;
    any number of these objects on one reservation are the same account."""

    def __init__(self, reservation: str, purpose: str, limit_usd: float, path: Path | str | None = None):
        self.reservation, self.purpose, self.limit_usd = reservation, purpose, limit_usd
        self.path = _resolve(path, reservation)

    def reserve(self, amount_usd: float) -> str:
        return reserve(self.reservation, self.purpose, amount_usd, self.limit_usd, self.path)

    def settle(self, ticket: str, charged_usd: float, *, basis: str | None = None) -> None:
        settle(self.reservation, ticket, charged_usd, self.path, basis=basis)
