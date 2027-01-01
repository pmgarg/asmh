"""Run archive and $0 replay of the current checks over real agent output (owner, 2026-12-17 07:31 UTC: "we are not
validating code properly. We are wasting lots of credit").

Run 44 (USD 3.29) stopped at DESIGN because CR-0024's deterministic test analysis refused tests real agents wrote
(a wildcard design path, assertions through helpers). The composed suites passed: their scripted agents write one
neat shape of test. Checks must also be tried on what real agents produced, at no model cost, before credit is spent.

* :func:`write_archive` (called by the real-model trial in ``finally``) keeps a run's committed state on the runner
  under a private directory (0700/0600, never uploaded, never in a report): every projection of the project and the
  protected tests (body + controller facts). Protected tests are the project's own tier 2 tests, not held-out grading
  material.
* :func:`replay` loads every archive and re-runs the CURRENT deterministic checks with no model call: D's CR-0024
  analysis of every protected test against the run's design compilation, with C's criterion facets, as the
  operator's ``test_analysis_passes`` check reads it. It reports, per test, the outcome then and now.
* The gate: a test that the CURRENT analysis refuses but that passed independent verification on the verified
  candidate of its run (its obligation PASSED) is a probable false refusal. The real-model workflow refuses to spend
  while any exists. Every other refusal is listed for a person to read, never silently counted as fine.

Checkpoint 19 review CP19-04 (replay evidence authority). A positive case is no longer inferred from a SUCCEEDED task
alone. Each case is bound to the exact test (the digest of the archived body, equal to the digest the controller
recorded), the requirement version (the test's, equal to the version APPROVED in the run), the verified candidate (the
build task's obligation set) and the signed evidence ids of PASS observations of the test's obligation on it. Evidence
revoked in the run's store (archived with the run) or invalidated later (``evals/replay/invalidated.json``, e.g. the
vacuous results of runs 40/41/43, RM-43) never makes a positive case. A refusal is classified:

  REGRESSION          the case is a bound positive and a check that PASSED then refuses now: blocks the paid run;
  NEW_CHECK_REFUSES_BOUND_POSITIVE
                      the case is a bound positive and only checks the archived analysis did not have refuse it
                      (checkpoint 22 FEVALS-05, owner decision 2026-12-18: run 44's class): blocks the paid run;
  CORRECT_REJECTION   an owner invalidation SIGNED with an OWNER_APPROVER key of the governance ref's reviewer
                      register, bound to this exact case, its evidence and every refusing check, names the test as
                      defective (asmh.evals.replay_gate; FEVALS-05: a plain ``defective_test`` entry releases nothing);
  STRENGTHENED        only checks the archived analysis did not have refuse a case WITHOUT PASS authority: listed;
  STILL_REFUSED       the analysis refused it then too;
  UNCONFIRMED         no bound positive (no evidence, revoked or invalidated evidence, stale test): listed.

An archive directory that misses a file or whose counts disagree is INCOMPLETE and also blocks (it cannot be
replayed); no archive at all is reported as such. The printed report carries handles, obligations, criteria,
classifications and check NAMES only; the analysis details (which can quote test code) go to a private report file
(0600) under the archive root, never to a job log of this public repository.

Checkpoint 20 review CP20-04 (exact positive replay authority). A positive case is no longer inferred from the task
projection's observations: it rests on the SIGNED evidence record, archived as B's store re-verified it at archive time,
and on D's direct test binding of that record (``asmh.verify.api.evidence_tests``: signed evidence id -> the one
verification attempt that lists it, hash-chained in the event log -> the attempt's ``tests``, the handle, body digest
and outcome of every protected test it executed for the obligation), also taken at archive time (``evidence.json``;
format 3; digests only, never a body). Each case carries ``evidence_authority``:

  PASS         every evidence id of the case is a signed PASS record of the test's obligation, criterion and APPROVED
               requirement version, on the verified candidate, whose id is the one the build task's verification
               attempt derives and lists (``evidence_id_for``/``evidence_attempt_problems``), not revoked (the run's
               revocation list archived) and not invalidated; D reports no problem for it, names the build task's
               attempt and the test's obligation, and every test it lists under this handle has ``test_digest`` equal
               to the digest of the ARCHIVED body and outcome PASS: the exact archived body is the body that ran;
  UNCONFIRMED  the authority is missing: no signed evidence archived (no evidence store), revocation information not
               archived (never read as "none revoked"), an evidence id the store did not hold or whose signature
               failed, an attempt not archived, any problem D reports (no single attempt lists the evidence, a broken
               evidence/attempt chain, an attempt recorded before D's per-test binding without ``tests``, no test for
               the obligation), or an archive written before D's binding (format 1 or 2: legacy, never PASS);
  EXCLUDED     the authority contradicts the case: revoked or invalidated evidence, a record for another obligation,
               requirement, candidate or attempt, an attempt that ran another body of the test (a differing digest),
               ran no test with this handle, or did not pass it, a stale test.

Only a case with verified PASS authority can be a REGRESSION or a NEW_CHECK_REFUSES_BOUND_POSITIVE; every other
refusal stays listed (UNCONFIRMED / CORRECT_REJECTION / STRENGTHENED / STILL_REFUSED as above). Nothing is inferred from
the whole-suite digest or the free-text ``result.details``. Checkpoint 22 FEVALS-05: an invalidation entry still keeps
a case's evidence out of the bound-positive count (``evidence_authority`` EXCLUDED), but only an owner-signed one
(asmh.evals.replay_gate: OWNER_APPROVER of the governance ref's register, bound to the case, its evidence, reason and
every refusing check) releases a blocking classification; ``gate_bound_positive`` says whether the case still blocks.

Archive completeness (ARCHIVE_INCOMPLETE, blocks like INCOMPLETE): ``archive.json`` declares what the archive must
hold (files, the protected-test handles, the evidence ids the run's projections name, the projection count); a
declared item missing, or an evidence id named by an archived projection but not declared, makes the archive
ARCHIVE_INCOMPLETE, never silently skipped; so is an archived evidence record without its archived test binding.
Protected test bodies stay only in the private ``protected-tests.json``; no body is copied into the evidence file (its
test bindings carry handles and body digests only), a case or a report.

Checkpoint 21 cold review P2-5 (CP20-04 residuals).

* Seal (format 4). B's store re-verifies each record's signature when it is archived, but the archive held the
  verified records and the unsigned parts (attempt projections, D's test binding) as plain JSON that the replay
  trusted. B's ``EvidenceStore`` has no public getter for the raw signed envelopes, so they cannot be archived and
  re-verified at replay (ask for B: see the CP21 report). The archive is therefore SEALED instead: ``seal.json`` holds
  the SHA-256 of every other archive file and the run, MACed (HMAC-SHA-256) with a runner-held key: a file of 32
  random bytes under the runner's config directory (``$ASMH_RUN_ARCHIVE_SEAL_KEY``, default
  ``~/.config/asmh/run-archive-seal.key``; created 0600 on first archive, refused when it is readable by others, not
  the runner's own, a link, or inside this repository; never printed, never in the archive or a report). The replay
  verifies the seal before it reads a case: a file changed, added or removed, or a MAC that does not verify, is
  ARCHIVE_INCOMPLETE (blocks; a person inspects it). An archive written before the seal (format 3, ``UNSEALED``)
  and recorded as such, or one sealed with a key the owner retired (``RETIRED_KEY``), is replayed with every case
  UNCONFIRMED, never PASS. Checkpoint 21 cold review 2 N2-07: a removed or downgraded seal must not
  hide a regression. A format 4 archive without its seal is ARCHIVE_INCOMPLETE (it is sealed before it is renamed
  into place, so this is never a crash). An unsealed archive of an earlier format is accepted while the runner holds
  no seal key; once it holds one, only when the sealed legacy manifest (``legacy-archives.json`` in the archive root,
  MACed with the runner key, written ONCE: by :func:`write_archive` when it creates the runner's key, or by the
  owner's ``replay_checks.py --record-legacy`` on a runner that already held a key) records the archive with its
  present digest; any other unsealed archive is ARCHIVE_INCOMPLETE (blocks), never quarantined or replayed.
  Checkpoint 21 cold review 3 N3-03: an edited ``key_id`` or a deleted key must not hide a regression either. The MAC
  is verified before the ``key_id`` is acted on: a seal whose MAC verifies under this runner's key once its key_id is
  set back to this runner's is MISMATCH. Once the runner has sealed history (a seal or a format 4 archive under a
  ``run-*`` directory, the legacy manifest, or the retired-keys record), a seal that does not verify under the
  runner's key and names another key is ``FOREIGN_KEY``, ARCHIVE_INCOMPLETE (blocks), unless the owner's retired-keys
  record (``retired-seal-keys.json``, MACed with the runner's current key, extended only by the owner's
  ``replay_checks.py --retire-key`` dry run then ``--yes``) lists that archive under that key_id with its present
  digest (``RETIRED_KEY``: replayed UNCONFIRMED). A missing or unusable key with sealed history is ``KEY_LOST``: every
  sealed archive is ARCHIVE_INCOMPLETE, the replay is not ok, and :func:`write_archive` refuses to create a new key
  over it; the owner restores the key, or (lost for good) runs ``--retire-key`` which creates a new key and records
  the archives the lost key sealed (and the pre-seal archives its legacy manifest recorded) for the owner to inspect.
  A fresh runner (no key file, no sealed history) behaves as before the seal.
* Durable, atomic writes. Every file is written to a temporary name, fsynced, renamed and its directory fsynced. A
  run's archive is assembled in a staging directory (``.staging-run-<run>-<token>``) whose seal is written last (the
  commit point), then renamed into place (an older archive of the run is renamed aside first and removed after). A
  crash therefore leaves the old complete archive, or a staging directory that never became ``run-<run>``. The replay
  recovers first: an old archive renamed aside with no ``run-<run>`` is renamed back; a staging directory, a leftover
  old copy or a torn ``run-*`` directory of the earlier writer (no ``archive.json``, no seal, recorded in the legacy
  manifest once the runner holds a key) is QUARANTINED: moved under ``quarantine/`` with a ``QUARANTINED.json``
  reason, listed loudly in the report, never replayed and never blocking every later paid run. The staging directory
  is the only uncommitted state of the current writer: a ``run-*`` directory is never quarantined for a missing seal.
* Multi-criterion obligations (run 32 record keys). An obligation's evidence is one signed record per criterion it
  covers: the obligation's own key for the criterion its results name, ``<obligation>#<criterion>`` for each sibling
  criterion. A test filed under a sibling criterion is resolved against the sibling record the build attempt lists
  under ``<obligation>#<criterion>`` (signed criterion, D's binding of that record), never EXCLUDED because the
  obligation-key record names the other criterion.
* Vacuity. The replay counts the cases with PASS authority (bound positives); only they can be a REGRESSION. With none
  the gate cannot detect any false refusal: ``replay`` reports ``vacuous`` and the command prints ``REPLAY GATE
  VACUOUS: 0 bound positives`` (non-blocking, but never a silent PASS).

Checkpoint 21 review CP21-03 (authenticated archive inventory, replay completeness). A seal protects the files of an
archive that is there; deleting a whole committed ``run-*`` directory, or the whole root, left a replay that passed
(vacuously), so missing historical authority looked like a first bootstrap. The runner now keeps an inventory of every
committed format 4 archive (``run-archive-inventory.json`` beside the seal key, outside every archive root): entries
{seq, prev, op, root, run, digest, at}, each chained to the hash of the one before (a contiguous monotonic sequence),
the whole MACed with the seal key and written atomically and durably; the archive root carries a MACed copy of the
head (``inventory-head.json``), so a rolled-back inventory is behind it. Writes and replays hold the runner-wide
inventory lock. :func:`write_archive` is one transaction: staging -> sealed -> ``prepare`` (digest) -> installed ->
``commit``; recovery commits an installed archive or puts the previous one back and ``abort``s. The replay
(:func:`inventory_state`, :func:`archive_problems`) then distinguishes:

  BOOTSTRAP           no key, no inventory, no witness, no sealed history: reported BOOTSTRAP_UNCONFIRMED and NOT ok
                      (checkpoint 22 cold review C1-05: a wiped runner looks the same) until the owner's explicit
                      :func:`first_bootstrap` creates the key and the genesis (``by: owner``); then VALID (unsealed
                      legacy archives, e.g. runs 45/46, replay UNCONFIRMED; the gate says VACUOUS);
  ARCHIVE_LOST        a committed archive (or its whole root) is missing: blocks;
  ARCHIVE_INCOMPLETE  a sealed archive the inventory never committed, under another name, an older or replaced copy,
                      a retired archive brought back, or a committed one now unsealed / re-sealed: blocks;
  INVENTORY_LOST / INVENTORY_INVALID / INVENTORY_ROLLBACK / KEY_LOST: block (a key without its inventory, or a
                      self-declared empty one, is never read as "nothing committed").

Checkpoint 22 cold review C1-05: every inventory write also writes a MACed second witness of its head OUTSIDE the
config directory and every archive root (:func:`witness_path`: ``$ASMH_RUN_ARCHIVE_WITNESS`` or the runner state
directory). A wipe of the config directory plus the archive root leaves it: the runner is KEY_LOST (never a bootstrap,
and :func:`first_bootstrap` is refused); a witness ahead of the inventory is INVENTORY_ROLLBACK even when the root's
head copy was rolled back too. The witness is absent only on a runner from before it (rewritten by the next write).

Owner steps, traceable in the chain and never a source of positive authority: ``record_inventory`` (a runner that
held a key before the inventory: records only archives verified SEALED with its key), ``retire_archive`` (one
committed archive, moved under ``retired/``), and ``retire_key`` after a lost key (the old inventory is kept aside and
named, with every committed archive lost with it, in the new chain's ``rekey`` entry).
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import stat
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

FORMAT = "asmh-run-archive/4"                         # format 3 + seal.json (CP21 P2-5)
BOUND_FORMAT = "asmh-run-archive/3"                   # D's direct test binding, written before the seal
NO_EVIDENCE_FORMATS = ("asmh-run-archive/1",)         # no signed evidence archived: every case is UNCONFIRMED
LEGACY_FORMATS = NO_EVIDENCE_FORMATS + ("asmh-run-archive/2",)   # no direct test binding: every case is UNCONFIRMED
BOUND_FORMATS = (BOUND_FORMAT, FORMAT)                # carry D's per-test binding of every archived record
KNOWN_FORMATS = LEGACY_FORMATS + BOUND_FORMATS        # every format but FORMAT is unsealed: never PASS
SEAL = "seal.json"
SEAL_FORMAT = "asmh-run-archive-seal/1"
SEAL_KEY_ENV = "ASMH_RUN_ARCHIVE_SEAL_KEY"
SEAL_KEY_BYTES = 32
SEALED, UNSEALED, KEY_LOST, FOREIGN_KEY, RETIRED_KEY, MISMATCH = (
    "SEALED", "UNSEALED", "KEY_LOST", "FOREIGN_KEY", "RETIRED_KEY", "MISMATCH")
SEAL_BLOCKING = (MISMATCH, FOREIGN_KEY, KEY_LOST)    # CP21 cold review 3 N3-03: never replayed, ARCHIVE_INCOMPLETE
LEGACY_MANIFEST = "legacy-archives.json"           # CP21 N2-07: the sealed allowlist of pre-seal archives
LEGACY_MANIFEST_FORMAT = "asmh-run-archive-legacy/1"
RETIRED_KEYS = "retired-seal-keys.json"            # CP21 N3-03: the owner's record of archives of retired keys
RETIRED_KEYS_FORMAT = "asmh-run-archive-retired/1"
KEY_HELD, KEY_NONE = "HELD", "NONE"                # runner key states (with KEY_LOST)
QUARANTINE = "quarantine"
QUARANTINE_REASON = "QUARANTINED.json"
STAGING = ".staging-run-"
REPLACED = ".replaced-run-"
VACUOUS = "REPLAY GATE VACUOUS: 0 bound positives"
INVENTORY = "run-archive-inventory.json"          # CP21-03: beside the seal key, outside the archive tree
INVENTORY_LOCK = "run-archive-inventory.lock"
INVENTORY_FORMAT = "asmh-run-archive-inventory/1"
INVENTORY_HEAD = "inventory-head.json"            # CP21-03: the root's MACed copy of the inventory head (rollback)
INVENTORY_HEAD_FORMAT = "asmh-run-archive-inventory-head/1"
INVENTORY_GENESIS_PREV = "sha256:" + "0" * 64
INVENTORY_GENESIS_OPS = ("genesis", "rekey")
INVENTORY_OPS = INVENTORY_GENESIS_OPS + ("prepare", "commit", "abort", "baseline_root", "baseline", "retire",
                                         "adopt", "retire_key", "migrate_root", "migrate",       # CP22-04: these four
                                         "anchor",       # CR-0072: a log anchor of a run whose content is not archived
                                         "late_anchor")  # CR-0094: ... of a killed generation, signed by the owner
# CP22-04: the owner-operation entries of the chain; each written from CP23 carries the owner-signed authorization
# (asmh.evals.replay_gate, OWNER_APPROVER of the governance register) that the gate re-verifies
OWNER_ENTRY_OPS = ("baseline_root", "retire", "adopt", "retire_key", "migrate_root", "rekey", "late_anchor")
ROOT_UNKNOWN = "ROOT_UNKNOWN"                       # CP22-04: an archive root the runner's inventory never named
NO_HISTORY = "NO_HISTORY"                           # CP22-04: an owner-signed first bootstrap, nothing committed since
HISTORY = "HISTORY"
INV_BOOTSTRAP, INV_VALID, INV_LOST, INV_INVALID, INV_ROLLBACK = (
    "BOOTSTRAP", "VALID", "INVENTORY_LOST", "INVENTORY_INVALID", "INVENTORY_ROLLBACK")
# checkpoint 22 cold review C1-05: BOOTSTRAP is never ok by itself (a wiped runner looks the same); a first bootstrap
# is the owner's explicit act (:func:`first_bootstrap`, ``replay_checks.py --first-bootstrap``), after which the
# inventory is VALID
INVENTORY_OK = (INV_VALID,)
BOOTSTRAP_UNCONFIRMED = "BOOTSTRAP_UNCONFIRMED"
WITNESS_ENV = "ASMH_RUN_ARCHIVE_WITNESS"           # C1-05: the inventory head's second witness, outside the config dir
WITNESS = "run-archive-witness.json"
WITNESS_FORMAT = "asmh-run-archive-witness/1"
ARCHIVE_LOST = "ARCHIVE_LOST"                     # CP21-03: a committed archive that is not where it was committed
RETIRED_DIR = "retired"
_RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_REPO = Path(__file__).resolve().parents[2]
INVALIDATIONS_FORMAT = "asmh-replay-invalidations/1"
FILES = ("archive.json", "projections.jsonl", "protected-tests.json", "evidence.json")
EVENT_LOG = "events.jsonl"                         # S2.7.2: the run's controller events; archives before Dec 24 2026 have none
LEGACY_FILES = ("archive.json", "projections.jsonl", "protected-tests.json")
# FEVALS-05 (owner decision 2026-12-18 10:24 UTC, Option A with safeguards): a check the archived analysis did not have
# that refuses a bound positive (verified, cryptographically bound PASS evidence of the exact test) blocks paid
# execution like a regression of an existing check (run 44's class); STRENGTHENED stays for cases without PASS
# authority (UNCONFIRMED legacy or unbound): listed, never blocking
NEW_CHECK_REFUSES_BOUND_POSITIVE = "NEW_CHECK_REFUSES_BOUND_POSITIVE"
BLOCKING = ("REGRESSION", NEW_CHECK_REFUSES_BOUND_POSITIVE)
INCOMPLETE = "ARCHIVE_INCOMPLETE"
# cp23 F-EVALS-03: the problem prefix of a test binding whose read FAILED at archive time (ARCHIVE_INCOMPLETE); the
# second form is what archives written before this marker recorded for the same failure
BINDING_UNREADABLE = "BINDING_UNREADABLE"
_LEGACY_UNREADABLE = ("the test binding could not be read (", "the run's event log is unreadable (")
AUTHORITY = ("PASS", "UNCONFIRMED", "EXCLUDED")
EVIDENCE_AUTHORITY = "B EvidenceStore.get (signature and project re-verified) at archive time"
BINDING_AUTHORITY = "D asmh.verify.api.evidence_tests over the project's event log at archive time"
BINDING_KEYS = ("attempt_id", "obligation_id", "tests", "suite", "problems")
ATTEMPT = "record:verification_attempt"
PURPOSE = "run archive for the $0 replay of current checks (owner 2026-12-17)"


class SealKeyError(ValueError):
    """The runner's archive seal key cannot be used (the message never carries the key or its path)."""


def _private_dir(path: Path, *, new: bool = False) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=not new)
    os.chmod(path, 0o700)
    return path


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path: Path, data: str | bytes) -> None:
    """Atomic and durable (CP21 P2-5): a private temporary file in the same directory, fsynced, renamed over ``path``,
    then the directory fsynced. A crash leaves the old file or the new one, never a torn one."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode("utf-8") if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    _fsync_dir(path.parent)


# ------------------------------------------------------------------------------------------- seal (CP21 P2-5)
def seal_key_path() -> Path:
    """Where the runner keeps its archive seal key: ``$ASMH_RUN_ARCHIVE_SEAL_KEY``, else the runner config directory."""
    env = os.environ.get(SEAL_KEY_ENV)
    if env:
        return Path(env).expanduser()
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "asmh" / "run-archive-seal.key"


def _seal_key(*, create: bool, lost: bool = False) -> tuple[bytes | None, str]:
    """(key, "") or (None, why not). ``create``: a missing key is made (32 random bytes, 0600, parent 0700). Refused:
    a key inside this repository, a link or non-regular file, a file of another user or readable/writable by others, a
    wrong length. ``lost`` (CP21 N3-03: the runner has sealed history): a missing key is KEY_LOST, never made anew.
    The reason names the setting, never the key or its path."""
    p = seal_key_path()
    where = f"the run-archive seal key (${SEAL_KEY_ENV} or the runner config directory)"
    try:
        Path(os.path.abspath(p)).relative_to(_REPO)
        return None, f"{where} is inside the repository (refused: the key never lives in the repository)"
    except ValueError:
        pass
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        if lost:
            return None, (f"KEY_LOST: {where} does not exist but this runner has sealed archives; restore the key, "
                          "or have the owner run replay_checks.py --retire-key")
        if not create:
            return None, f"{where} does not exist on this runner"
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        key = os.urandom(SEAL_KEY_BYTES)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError:                       # made concurrently: read that one
            return _seal_key(create=False)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
            f.flush()
            os.fsync(f.fileno())
        _fsync_dir(p.parent)
        return key, ""
    if not stat.S_ISREG(st.st_mode):
        return None, f"{where} is not a regular file (a link or other file is refused)"
    if st.st_uid != os.getuid() or st.st_mode & 0o077:
        return None, f"{where} must be the runner's own file with mode 0600"
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        key = f.read(SEAL_KEY_BYTES + 1)
    if len(key) != SEAL_KEY_BYTES:
        return None, f"{where} is not {SEAL_KEY_BYTES} bytes"
    return key, ""


def _key_id(key: bytes) -> str:
    return hmac.new(key, b"asmh-run-archive-seal key id", hashlib.sha256).hexdigest()[:16]


def _canonical(o: Any) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _files_of(d: Path) -> dict[str, str]:
    """name -> sha256 of every entry of an archive directory but the seal (anything not a regular file is listed as
    such, so it can never pass a seal)."""
    out = {}
    for f in sorted(Path(d).iterdir()):
        if f.name == SEAL:
            continue
        out[f.name] = "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest() \
            if f.is_file() and not f.is_symlink() else "not a regular file"
    return out


def _mac(key: bytes, body: Mapping) -> str:
    return "hmac-sha256:" + hmac.new(key, _canonical(dict(body)), hashlib.sha256).hexdigest()


def _seal(d: Path, run: str, key: bytes) -> None:
    """Write ``seal.json`` (the commit point of an archive): every other file's digest and the run, MACed."""
    body = {"format": SEAL_FORMAT, "run": str(run), "files": _files_of(d), "key_id": _key_id(key)}
    _write(Path(d) / SEAL, json.dumps({**body, "mac": _mac(key, body)}, indent=1, sort_keys=True))


def seal_status(d: Path) -> dict:
    """{status, problems} of an archive's seal: SEALED (verified with this runner's key), UNSEALED (no seal), KEY_LOST
    (a seal exists, so this runner has sealed history, and its key is missing or unusable), FOREIGN_KEY (the MAC does
    not verify under this runner's key and the seal names another key), RETIRED_KEY (such an archive that the owner's
    retired-keys record lists with its present digest) or MISMATCH (a file changed, added or removed, the MAC does not
    verify under this runner's key_id, or the key_id was edited). Only SEALED lets a case be PASS; MISMATCH,
    FOREIGN_KEY and KEY_LOST block (:data:`SEAL_BLOCKING`).

    Checkpoint 21 cold review 3 N3-03: the MAC is verified before the key_id is acted on. A seal whose MAC verifies
    with this runner's key once its key_id is set back to this runner's was written by this runner and then edited:
    MISMATCH, never FOREIGN_KEY."""
    d = Path(d)
    f = d / SEAL
    if not f.exists():
        return {"status": UNSEALED, "problems": ["the archive has no seal"]}
    try:
        s = json.loads(f.read_text(encoding="utf-8"))
        if not isinstance(s, dict) or s.get("format") != SEAL_FORMAT or not isinstance(s.get("files"), dict):
            raise ValueError("not a seal")
    except (ValueError, OSError) as e:
        return {"status": MISMATCH, "problems": [f"the seal is unreadable ({type(e).__name__})"]}
    key, why = _seal_key(create=False)
    if key is None:
        return {"status": KEY_LOST, "problems": [f"KEY_LOST: the seal cannot be verified: {why} (this runner has "
                                                 "sealed archives, so its key is lost: blocking)"]}
    mine = _key_id(key)
    body = {k: v for k, v in s.items() if k != "mac"}
    if not hmac.compare_digest(str(s.get("mac")), _mac(key, body)):
        if not hmac.compare_digest(str(s.get("key_id")), mine) \
                and hmac.compare_digest(str(s.get("mac")), _mac(key, {**body, "key_id": mine})):
            return {"status": MISMATCH, "problems": ["the seal's key_id was altered (its MAC verifies with this "
                                                     "runner's key under this runner's key_id)"]}
        if hmac.compare_digest(str(s.get("key_id")), mine):
            return {"status": MISMATCH, "problems": ["the seal's MAC does not verify (the seal was altered)"]}
        return _foreign(d, s)
    if not hmac.compare_digest(str(s.get("key_id")), mine):     # a MAC of this key names this key: never reached
        return {"status": MISMATCH, "problems": ["the seal names another key under this runner's MAC"]}
    out = []
    have, sealed = _files_of(d), s["files"]
    for name in sorted(set(have) | set(sealed)):
        if name not in have:
            out.append(f"sealed file {name} is missing")
        elif name not in sealed:
            out.append(f"file {name} is not in the seal")
        elif not hmac.compare_digest(str(sealed[name]), have[name]):
            out.append(f"file {name} differs from its sealed digest")
    try:
        run = json.loads((d / "archive.json").read_text(encoding="utf-8")).get("run")
    except (ValueError, OSError, AttributeError):
        run = None
    if run is not None and str(run) != s.get("run"):
        out.append(f"the archive names run {run!r}, its seal run {s.get('run')!r}")
    return {"status": MISMATCH if out else SEALED, "problems": out}


def _foreign(d: Path, s: Mapping) -> dict:
    """An archive whose seal does not verify under this runner's key and names another key: RETIRED_KEY when the
    owner's retired-keys record (MACed with this runner's key) lists it under that key_id with its present digest,
    else FOREIGN_KEY (blocks: this runner has sealed history, so an unverifiable seal is never read as foreign)."""
    r = retired_keys(Path(d).parent)
    rec = r["archives"].get(Path(d).name) if r["status"] == "VALID" else None
    if rec is not None and rec.get("kind") == "sealed" \
            and hmac.compare_digest(str(rec.get("key_id")), str(s.get("key_id"))) \
            and hmac.compare_digest(str(rec.get("digest")), _dir_digest(d)):
        return {"status": RETIRED_KEY, "problems": ["the archive was sealed with a runner key the owner retired "
                                                    "(unverifiable: replayed UNCONFIRMED)"]}
    why = ("the archive changed after the owner retired its key" if rec is not None else
           f"not in the owner's retired-keys record ({'; '.join(r['problems'])})" if r["status"] != "VALID" else
           "not in the owner's retired-keys record")
    return {"status": FOREIGN_KEY, "problems": [
        f"FOREIGN_KEY: the seal does not verify under this runner's key and names another key: {why} (blocking; "
        "the owner inspects it and runs replay_checks.py --retire-key)"]}


# ------------------------------------------------------- runner key state and retired keys (CP21 cold review 3 N3-03)
def _key_held() -> bool:
    """The runner holds a seal key once its key file exists (usable or not: an unusable key never relaxes a check)."""
    return os.path.lexists(seal_key_path())


def sealed_history(root: Path) -> bool:
    """This runner has sealed something under ``root``: a legacy manifest, retired-keys record or inventory head exists
    under it, the runner's archive inventory exists (CP21-03), its archive authority witness exists (C1-05: outside
    the config directory and every archive root), or a ``run-*`` directory holds a seal or declares the
    sealed format. Then a missing or unusable key is KEY_LOST (blocks) and an
    unverifiable seal is FOREIGN_KEY (blocks) unless the owner retired it."""
    root = Path(root)
    if os.path.lexists(root / LEGACY_MANIFEST) or os.path.lexists(root / RETIRED_KEYS) \
            or os.path.lexists(root / INVENTORY_HEAD) or os.path.lexists(inventory_path()) \
            or _witness_present():
        return True                                  # CP21-03: an inventory (or its head copy) is sealed history
    return any(d.is_dir() and (os.path.lexists(d / SEAL) or _format_of(d) == FORMAT) for d in root.glob("run-*"))


def key_state(root: Path) -> dict:
    """{status, problems} of the runner's seal key for ``root``: HELD (usable), NONE (no key file and no sealed
    history: a fresh runner, as before the seal) or KEY_LOST (missing or unusable while sealed history exists, or an
    unusable key file: blocks every replay until the owner restores it or retires it). Never the key or its path."""
    key, why = _seal_key(create=False)
    if key is not None:
        return {"status": KEY_HELD, "problems": []}
    history = sealed_history(root)
    if not _key_held() and not history:
        return {"status": KEY_NONE, "problems": []}
    if history:
        return {"status": KEY_LOST, "problems": [f"{why}; this runner has sealed history (sealed archives or its "
                                                 "legacy manifest), so none of it can be verified and a regression "
                                                 "could be hidden"]}
    return {"status": KEY_LOST, "problems": [f"{why}; the key file exists but cannot be used (an archive written now "
                                             "would be refused)"]}


def _dir_digest(d: Path) -> str:
    """The digest an owner's retirement records: the directory name, every file's digest and the seal's bytes."""
    f = Path(d) / SEAL
    seal = "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() and not f.is_symlink() else None
    return "sha256:" + hashlib.sha256(_canonical({"name": Path(d).name, "files": _files_of(d),
                                                  "seal": seal})).hexdigest()


def retired_keys(root: Path, key: bytes | None = None) -> dict:
    """{status, archives, key_id, problems} of the owner's retired-keys record: ABSENT, VALID (its MAC verifies with
    this runner's key, or ``key``) or INVALID. ``archives``: name -> {key_id, digest, retired_at} of every archive the
    owner accepted as unverifiable (sealed with a retired key, or pre-seal and recorded by a retired key's manifest).
    ``key_id``: the key the record claims (unverified when INVALID)."""
    f = Path(root) / RETIRED_KEYS
    if not os.path.lexists(f):
        return {"status": "ABSENT", "archives": {}, "key_id": None, "problems": ["no retired-keys record"]}
    try:
        m = json.loads(f.read_text(encoding="utf-8"))
        if not isinstance(m, dict) or m.get("format") != RETIRED_KEYS_FORMAT \
                or not isinstance(m.get("archives"), dict) \
                or not all(isinstance(v, dict) for v in m["archives"].values()):
            raise ValueError("not a retired-keys record")
    except (ValueError, OSError) as e:
        return {"status": "INVALID", "archives": {}, "key_id": None,
                "problems": [f"the retired-keys record is unreadable ({type(e).__name__})"]}
    if key is None:
        key, why = _seal_key(create=False)
        if key is None:
            return {"status": "INVALID", "archives": {}, "key_id": m.get("key_id"),
                    "problems": [f"the retired-keys record cannot be verified: {why}"]}
    body = {k: v for k, v in m.items() if k != "mac"}
    if not hmac.compare_digest(str(m.get("key_id")), _key_id(key)) \
            or not hmac.compare_digest(str(m.get("mac")), _mac(key, body)):
        return {"status": "INVALID", "archives": {}, "key_id": m.get("key_id"),
                "problems": ["the retired-keys record's MAC does not verify with this runner's key (altered or "
                             "foreign)"]}
    return {"status": "VALID", "archives": {str(k): dict(v) for k, v in m["archives"].items()},
            "key_id": m.get("key_id"), "problems": []}


def _seal_key_id(d: Path) -> Any:
    try:
        s = json.loads((Path(d) / SEAL).read_text(encoding="utf-8"))
        return s.get("key_id") if isinstance(s, dict) else None
    except (ValueError, OSError):
        return None


def _manifest_claims(root: Path) -> tuple[Any, dict]:
    """(claimed key_id, archives) of the legacy manifest as written, unverified (for the owner's retire listing)."""
    try:
        m = json.loads((Path(root) / LEGACY_MANIFEST).read_text(encoding="utf-8"))
        return m.get("key_id"), {str(k): str(v) for k, v in (m.get("archives") or {}).items()}
    except (ValueError, OSError, AttributeError):
        return None, {}


def _retirable(root: Path, key: bytes | None) -> dict[str, dict]:
    """name -> {key_id, digest, kind} of every ``run-*`` archive the owner may retire under ``key`` (this runner's
    usable key, or None: a new key replaces a lost one): a sealed archive whose MAC does not verify under ``key`` and
    that names another key (never one whose seal was edited under this key: MISMATCH), and, while the legacy manifest
    was MACed by another key (so it can never verify again), every unsealed archive of an earlier format that manifest
    names with its present digest. A format 4 archive without its seal is never retirable."""
    root = Path(root)
    mine = _key_id(key) if key is not None else None
    man_key, man = _manifest_claims(root)
    man_foreign = os.path.lexists(root / LEGACY_MANIFEST) and (mine is None or str(man_key) != mine)
    done = retired_keys(root, key)["archives"] if key is not None else {}
    st = inventory_state(root) if key is not None else None
    mine_committed = set(st["committed"]) | set(st["pending"]) if st is not None and st["status"] == INV_VALID \
        else set()
    out: dict[str, dict] = {}
    for d in sorted(root.glob("run-*")):
        if not d.is_dir():
            continue
        if _run_of(d) in mine_committed:             # CP21-03: committed under this key: a replaced seal is tampering
            continue
        if os.path.lexists(d / SEAL):
            st = seal_status(d) if key is not None else {"status": KEY_LOST}
            if st["status"] in (FOREIGN_KEY, KEY_LOST):
                out[d.name] = {"key_id": str(_seal_key_id(d)), "digest": _dir_digest(d), "kind": "sealed"}
        elif man_foreign and _format_of(d) != FORMAT and d.name in man \
                and hmac.compare_digest(man[d.name], _legacy_digest(d)) \
                and str((done.get(d.name) or {}).get("digest")) != _dir_digest(d):     # not retired already
            out[d.name] = {"key_id": None if man_key is None else str(man_key), "digest": _dir_digest(d),
                           "kind": "pre-seal"}
    return out


def retire_key(root: Path, *, write: bool = False, authorization: Any = None, trust: Any = None) -> dict:
    """The owner's step for archives this runner can no longer verify (CP21 cold review 3 N3-03): after a key
    rotation, or when the runner's key is lost (KEY_LOST) and cannot be restored. Lists every retirable archive
    (:func:`_retirable`) with the key_id its seal claims and its present digest; with ``write``, records them in the
    retired-keys record MACed with the runner's key (a lost key is replaced by a new one first) and keeps the entries
    an earlier, still valid record holds. A recorded archive is replayed UNCONFIRMED, never PASS, and only while its
    digest is unchanged. Refused while the key file exists but is unusable (fix it, or move it aside if it is lost)."""
    root = Path(root)
    key, why = _seal_key(create=False)
    if key is None and _key_held():
        raise SealKeyError(f"the runner's seal key is unusable: {why}. Restore it (the runner's own file, mode 0600, "
                           f"{SEAL_KEY_BYTES} bytes), or move it aside if it is lost, then retire")
    new_key = key is None
    archives = _retirable(root, key)
    st = inventory_state(root) if key is not None else None
    refused = sorted(f"run-{r}" for r in (set(st["committed"]) | set(st["pending"]))
                     if (root / f"run-{r}").is_dir() and seal_status(root / f"run-{r}")["status"] != SEALED) \
        if st is not None and st["status"] == INV_VALID else []
    out = {"archives": archives, "new_key": new_key, "written": False, "refused": refused,
           "lost": _lost_with_key(root) if new_key else [],
           "request": owner_op_request("retire_key", root, archives=archives, new_key=new_key)}
    if not write or not (archives or new_key):        # a lost key is replaced even when nothing is listed
        return out
    auth = _authorize(out["request"], authorization, trust)       # CP22-04: the owner's signed act
    if new_key:
        with _inventory_lock(create=True):
            key, why = _seal_key(create=True)
            if key is None:
                raise SealKeyError(why)
            out["rekey"] = _rekey_inventory(root, key, archives, auth)
    elif st is not None and st["status"] == INV_VALID:            # the signed act is in the chain (applies once)
        with _inventory_lock():
            inv = _append(key, st["_inv"], {"op": "retire_key", "root": st["root"], "by": "owner",
                                            "archives": sorted(archives), "authorization": auth})
            _write_head(root, key, inv["head"])
    prev = retired_keys(root, key)
    entries = dict(prev["archives"]) if prev["status"] == "VALID" else {}
    at = _now()
    for name, a in archives.items():
        entries[name] = {"key_id": a["key_id"], "digest": a["digest"], "kind": a["kind"], "retired_at": at}
    body = {"format": RETIRED_KEYS_FORMAT, "key_id": _key_id(key), "archives": dict(sorted(entries.items()))}
    _write(root / RETIRED_KEYS, json.dumps({**body, "mac": _mac(key, body)}, indent=1, sort_keys=True))
    return {**out, "written": True}


# ------------------------------------------------------------------- pre-seal archives (CP21 cold review 2 N2-07)
class LegacyManifestError(ValueError):
    """The legacy manifest cannot be written (it exists already, or the runner has no usable seal key)."""


def _legacy_digest(d: Path) -> str:
    """The digest of an unsealed archive directory as recorded: its name and the digest of every file in it."""
    return "sha256:" + hashlib.sha256(_canonical({"name": Path(d).name, "files": _files_of(d)})).hexdigest()


def _format_of(d: Path) -> Any:
    try:
        return json.loads((Path(d) / "archive.json").read_text(encoding="utf-8")).get("format")
    except (ValueError, AttributeError, OSError):
        return None


def _unsealed_legacy(root: Path) -> dict[str, str]:
    """name -> digest of every ``run-*`` directory that may be a pre-seal archive: no seal and not of the sealed format
    (a format 4 archive is renamed into place only once sealed, so an unsealed one is never pre-seal)."""
    out = {}
    for d in sorted(Path(root).glob("run-*")):
        if d.is_dir() and not os.path.lexists(d / SEAL) and _format_of(d) != FORMAT:
            out[d.name] = _legacy_digest(d)
    return out


def legacy_manifest(root: Path) -> dict:
    """{status, archives, problems} of the archive root's legacy manifest: ABSENT, VALID (its MAC verifies with this
    runner's seal key) or INVALID (unreadable, unverifiable, or altered). Only a VALID manifest admits an unsealed
    archive while the runner holds a key."""
    f = Path(root) / LEGACY_MANIFEST
    if not os.path.lexists(f):
        return {"status": "ABSENT", "archives": {}, "problems": ["no legacy manifest is recorded"]}
    try:
        m = json.loads(f.read_text(encoding="utf-8"))
        if not isinstance(m, dict) or m.get("format") != LEGACY_MANIFEST_FORMAT \
                or not isinstance(m.get("archives"), dict):
            raise ValueError("not a legacy manifest")
    except (ValueError, OSError) as e:
        return {"status": "INVALID", "archives": {}, "problems": [f"the legacy manifest is unreadable "
                                                                  f"({type(e).__name__})"]}
    key, why = _seal_key(create=False)
    if key is None:
        return {"status": "INVALID", "archives": {}, "problems": [f"the legacy manifest cannot be verified: {why}"]}
    body = {k: v for k, v in m.items() if k != "mac"}
    if not hmac.compare_digest(str(m.get("key_id")), _key_id(key)) \
            or not hmac.compare_digest(str(m.get("mac")), _mac(key, body)):
        return {"status": "INVALID", "archives": {},
                "problems": ["the legacy manifest's MAC does not verify with this runner's key (altered or foreign)"]}
    return {"status": "VALID", "archives": {str(k): str(v) for k, v in m["archives"].items()}, "problems": []}


def _write_legacy_manifest(root: Path, archives: Mapping[str, str], key: bytes) -> Path:
    """Write the legacy manifest ONCE: assembled in a private temporary file, fsynced, then hard-linked to its name,
    which fails when a manifest exists (never replaced)."""
    root = Path(root)
    f = root / LEGACY_MANIFEST
    body = {"format": LEGACY_MANIFEST_FORMAT, "recorded_at": _now(), "archives": dict(sorted(archives.items())),
            "key_id": _key_id(key)}
    tmp = root / f".{LEGACY_MANIFEST}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(json.dumps({**body, "mac": _mac(key, body)}, indent=1, sort_keys=True).encode("utf-8"))
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(tmp, f)
        except FileExistsError:
            raise LegacyManifestError("a legacy manifest is already recorded (it is written once, never replaced)") \
                from None
    finally:
        os.unlink(tmp)
    _fsync_dir(root)
    return f


def record_legacy(root: Path, *, write: bool = False) -> dict:
    """The owner's one-time step on a runner that already held a seal key before this manifest existed (a runner that
    creates its key in :func:`write_archive` records it there automatically): list every unsealed ``run-*`` archive
    (format 3 or lower, or a directory the earlier writer left without ``archive.json``) with its digest and, with
    ``write``, seal that list as the legacy manifest. Refused when a manifest exists or the key is not usable. The
    owner reads the list first: an archive recorded here is replayed UNCONFIRMED, never PASS."""
    root = Path(root)
    if os.path.lexists(root / LEGACY_MANIFEST):
        raise LegacyManifestError("a legacy manifest is already recorded (it is written once, never replaced)")
    key, why = _seal_key(create=False)
    if key is None:
        raise LegacyManifestError(f"no usable seal key: {why}")
    archives = _unsealed_legacy(root)
    if write:
        _write_legacy_manifest(root, archives, key)
    return {"archives": archives, "written": bool(write)}


def _legacy_problems(d: Path) -> list[str]:
    """Why an unsealed archive directory (no seal) may not be replayed. A format 4 archive without its seal is never
    the result of a crash (it is sealed before it is renamed into place): its seal was removed. An unsealed archive of
    an earlier format is admitted while the runner holds no seal key (as before the seal), and once it holds one only
    when the sealed legacy manifest records it with its present digest: otherwise its seal was removed and its format
    downgraded, or it changed after it was recorded."""
    d = Path(d)
    if _format_of(d) == FORMAT:
        return ["a format 4 archive without its seal (removed: an archive is renamed into place only once sealed)"]
    if not _key_held() and not sealed_history(d.parent):     # N3-03: a deleted key relaxes nothing
        return []
    r = retired_keys(d.parent)                   # N3-03: a pre-seal archive of a retired key's manifest
    rec = r["archives"].get(d.name) if r["status"] == "VALID" else None
    if rec is not None and rec.get("kind") == "pre-seal":
        if hmac.compare_digest(str(rec.get("digest")), _dir_digest(d)):
            return []
        return ["an unsealed pre-seal archive that changed after the owner retired its key"]
    m = legacy_manifest(d.parent)
    if m["status"] != "VALID":
        return [f"an unsealed archive while this runner holds a seal key or has sealed history, and {p}"
                for p in m["problems"]]
    rec = m["archives"].get(d.name)
    if rec is None:
        return ["an unsealed archive not recorded in the sealed legacy manifest of pre-seal archives (a removed or "
                "downgraded seal)"]
    if not hmac.compare_digest(rec, _legacy_digest(d)):
        return ["an unsealed pre-seal archive that changed after the legacy manifest recorded it"]
    return []


# ----------------------------------------------------- the runner's archive inventory (checkpoint 21 review CP21-03)
class InventoryError(ValueError):
    """The runner's archive inventory cannot be used or extended (lost, altered, rolled back, or refused)."""


_LOCK_DEPTH = [0]


def inventory_path() -> Path:
    """The runner's archive inventory: beside its seal key, outside every (transient) archive root."""
    return seal_key_path().parent / INVENTORY


def witness_path() -> Path:
    """Checkpoint 22 cold review C1-05: where the runner keeps the second witness of its inventory head:
    ``$ASMH_RUN_ARCHIVE_WITNESS``, else the runner's state directory (``$XDG_STATE_HOME`` or ``~/.local/state``)
    ``/asmh/run-archive-witness.json``: outside the config directory that holds the seal key and the inventory, and
    outside every archive root, so a loss of those two places does not remove it."""
    env = os.environ.get(WITNESS_ENV)
    if env:
        return Path(env).expanduser()
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state") / "asmh" / WITNESS


def _witness_present() -> bool:
    return os.path.lexists(witness_path())


def _read_witness() -> dict | None:
    """The witness as written (unverified: its MAC is checked against the key where one is held), None when absent,
    ``{"unreadable": ...}`` when it cannot be parsed."""
    p = witness_path()
    if not os.path.lexists(p):
        return None
    try:
        if not stat.S_ISREG(os.lstat(p).st_mode):
            raise ValueError("not a regular file")
        m = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(m, dict) or m.get("format") != WITNESS_FORMAT:
            raise ValueError("not an archive authority witness")
    except (ValueError, OSError) as e:
        return {"unreadable": type(e).__name__}
    return m


def _witness_claim(w: Mapping | None) -> dict | None:
    """What a (possibly unverifiable) witness claims: the key id and the inventory head, for traceable records."""
    if w is None:
        return None
    if "unreadable" in w:
        return {"unreadable": w["unreadable"]}
    return {"key_id": w.get("key_id"), "seq": w.get("seq"), "hash": w.get("hash"), "at": w.get("at")}


def _write_witness(key: bytes, head: Mapping) -> None:
    """Write the inventory head's second witness (MACed with the seal key), atomically and durably. Refused inside the
    repository or in the config directory of the key (it would be lost with it)."""
    p = witness_path()
    if _inside_repo(p):
        raise InventoryError("the archive authority witness would be inside the repository (refused)")
    if os.path.realpath(p.parent) == os.path.realpath(inventory_path().parent):
        raise InventoryError(f"the archive authority witness must be outside the runner's config directory "
                             f"(${WITNESS_ENV} or the runner state directory)")
    _private_dir(p.parent)
    body = {"format": WITNESS_FORMAT, "key_id": _key_id(key), "seq": head["seq"], "hash": head["hash"], "at": _now()}
    _write(p, json.dumps({**body, "mac": _mac(key, body)}, indent=1, sort_keys=True))


def _witness_problems(key: bytes, inv: Mapping) -> list[str]:
    """Problems of the VALID inventory against the witness outside the config directory: a witness ahead of the
    inventory, or naming an entry it does not hold with that hash, means the inventory was rolled back or replaced
    (INVENTORY_ROLLBACK) even when the root's head copy was rolled back with it. Absent or behind: stale (a runner from
    before the witness, or an interrupted write; rewritten with the next inventory write). Under a key a later rekey
    entry names as its predecessor: stale too."""
    w = _read_witness()
    if w is None:
        return []
    if "unreadable" in w:
        return [f"the runner's archive authority witness is unreadable ({w['unreadable']})"]
    body = {k: v for k, v in w.items() if k != "mac"}
    if not hmac.compare_digest(str(w.get("key_id")), _key_id(key)) \
            or not hmac.compare_digest(str(w.get("mac")), _mac(key, body)):
        rekeyed = {str((e.get("previous") or {}).get("key_id")) for e in inv["entries"] if e.get("op") == "rekey"} \
            | {str((e.get("lost_witness") or {}).get("key_id")) for e in inv["entries"]
               if e.get("op") in ("rekey", "baseline_root")}
        if str(w.get("key_id")) in rekeyed:
            return []
        return ["the runner's archive authority witness does not verify with this runner's key (altered or foreign)"]
    seq, entries = w.get("seq"), inv["entries"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0 or seq >= len(entries) \
            or not hmac.compare_digest(_entry_hash(entries[seq]), str(w.get("hash"))):
        return [f"INVENTORY_ROLLBACK: the runner's archive authority witness (outside its config directory) names "
                f"entry {seq!r}, which the runner's inventory (head entry {inv['head']['seq']}) does not hold with "
                "that hash: the inventory was rolled back or replaced"]
    return []


def _inside_repo(p: Path) -> bool:
    try:
        Path(os.path.abspath(p)).relative_to(_REPO)
        return True
    except ValueError:
        return False


def _root_id(root: Path) -> str:
    """The identity of an archive root in the inventory: its resolved absolute path (a moved root is another root)."""
    return os.path.realpath(Path(root))


def _content_digest(d: Path) -> str:
    """The committed identity of a sealed archive, independent of its directory name: the digest of every file and of
    the seal's bytes (the seal names the run and is MACed)."""
    f = Path(d) / SEAL
    seal = "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() and not f.is_symlink() else None
    return "sha256:" + hashlib.sha256(_canonical({"files": _files_of(d), "seal": seal})).hexdigest()


def _entry_hash(e: Mapping) -> str:
    return "sha256:" + hashlib.sha256(_canonical(dict(e))).hexdigest()


@contextmanager
def _inventory_lock(*, create: bool = False):
    """The runner-wide inventory lock (an exclusive ``flock`` beside the inventory, released when the process dies):
    archive writes, recovery and replay never interleave. Re-entrant within a process. Never creates the runner's
    config directory unless ``create`` (a replay never creates it)."""
    p = inventory_path()
    if _LOCK_DEPTH[0] or _inside_repo(p) or (not p.parent.is_dir() and not create):
        _LOCK_DEPTH[0] += 1
        try:
            yield
        finally:
            _LOCK_DEPTH[0] -= 1
        return
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(p.with_name(INVENTORY_LOCK), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        _LOCK_DEPTH[0] += 1
        try:
            yield
        finally:
            _LOCK_DEPTH[0] -= 1
    finally:
        os.close(fd)


def _read_inventory(key: bytes | None) -> dict:
    """{status, entries, head, key_id, problems, raw} of the runner's inventory: ABSENT, VALID (MAC with this runner's
    key, contiguous sequence, every entry chained to the hash of the one before, head = last entry) or INVALID."""
    p = inventory_path()
    out: dict = {"status": "ABSENT", "entries": [], "head": None, "key_id": None, "problems": [], "raw": None}
    if not os.path.lexists(p):
        return out
    try:
        if not stat.S_ISREG(os.lstat(p).st_mode):
            raise ValueError("not a regular file")
        raw = p.read_bytes()
        m = json.loads(raw.decode("utf-8"))
        if not isinstance(m, dict) or m.get("format") != INVENTORY_FORMAT or not isinstance(m.get("entries"), list) \
                or not all(isinstance(e, dict) for e in m["entries"]):
            raise ValueError("not an archive inventory")
    except (ValueError, OSError) as e:
        return {**out, "status": "INVALID", "problems": [f"the archive inventory is unreadable ({type(e).__name__})"]}
    out.update(raw=raw, key_id=m.get("key_id"), head=m.get("head"), claimed=m["entries"])
    if key is None:
        return {**out, "status": "INVALID", "problems": ["the archive inventory cannot be verified without the "
                                                          "runner's seal key"]}
    body = {k: v for k, v in m.items() if k != "mac"}
    if not hmac.compare_digest(str(m.get("key_id")), _key_id(key)) \
            or not hmac.compare_digest(str(m.get("mac")), _mac(key, body)):
        return {**out, "status": "INVALID", "problems": ["the archive inventory's MAC does not verify with this "
                                                          "runner's key (rewritten, or another key's)"]}
    prev, probs = INVENTORY_GENESIS_PREV, []
    for i, e in enumerate(m["entries"]):
        if e.get("seq") != i or e.get("prev") != prev:
            probs.append(f"inventory entry {i} is not chained to the entry before it (omitted or reordered)")
            break
        if (i == 0) != (e.get("op") in INVENTORY_GENESIS_OPS) or e.get("op") not in INVENTORY_OPS:
            probs.append(f"inventory entry {i} has operation {e.get('op')!r} out of place")
            break
        prev = _entry_hash(e)
    if not m["entries"]:
        probs.append("the archive inventory has no genesis entry (an empty inventory is never trusted)")
    elif not probs and m.get("head") != {"seq": len(m["entries"]) - 1, "hash": prev}:
        probs.append("the archive inventory's head does not name its last entry")
    if probs:
        return {**out, "status": "INVALID", "problems": probs}
    return {**out, "status": "VALID", "entries": list(m["entries"])}


def _write_inventory(key: bytes, entries: list[dict]) -> dict:
    """Write the whole chain (MACed, head = last entry) atomically and durably; returns the head."""
    p = inventory_path()
    if _inside_repo(p):
        raise InventoryError("the archive inventory would be inside the repository (refused)")
    head = {"seq": len(entries) - 1, "hash": _entry_hash(entries[-1])}
    body = {"format": INVENTORY_FORMAT, "key_id": _key_id(key), "entries": entries, "head": head}
    _write(p, json.dumps({**body, "mac": _mac(key, body)}, indent=1, sort_keys=True))
    _write_witness(key, head)                       # C1-05: the second witness, outside the config directory
    return head


def _append(key: bytes, inv: Mapping, *new: Mapping) -> dict:
    """Append entries to a VALID (or, for a genesis, ABSENT) inventory: never rewrites an earlier entry."""
    entries = list(inv["entries"])
    for e in new:
        entries.append({**dict(e), "seq": len(entries),
                        "prev": _entry_hash(entries[-1]) if entries else INVENTORY_GENESIS_PREV, "at": _now()})
    head = _write_inventory(key, entries)
    return {**inv, "status": "VALID", "entries": entries, "head": head}


def _write_head(root: Path, key: bytes, head: Mapping) -> None:
    """The archive root's MACed copy of the inventory head (a rollback witness beside the archives it covers)."""
    body = {"format": INVENTORY_HEAD_FORMAT, "root": _root_id(root), "seq": head["seq"], "hash": head["hash"],
            "key_id": _key_id(key)}
    _write(Path(root) / INVENTORY_HEAD, json.dumps({**body, "mac": _mac(key, body)}, indent=1, sort_keys=True))


def _root_view(entries: Iterable[Mapping], rid: str) -> dict:
    """The committed state of one archive root: {committed: run -> {digest, seq, op}, pending: run -> {digest, prev,
    seq}, retired: run -> {seq, digest, moved_to}, last_seq}."""
    committed: dict[str, dict] = {}
    pending: dict[str, dict] = {}
    retired: dict[str, dict] = {}
    last = None
    for e in entries:
        if e.get("root") != rid and e.get("from_root") != rid:
            continue
        op, last = e.get("op"), e.get("seq")
        if op in ("baseline_root", "genesis", "rekey", "adopt", "retire_key", "migrate_root"):
            continue
        run = str(e.get("run"))
        if op == "migrate":                          # CP22-04: the owner's migration of a committed archive
            if e.get("root") == rid:
                pending.pop(run, None)
                retired.pop(run, None)
                committed[run] = {"digest": e.get("digest"), "seq": e.get("seq"), "op": op}
            else:                                    # moved out of this root: never committed here again
                committed.pop(run, None)
                retired[run] = {"seq": e.get("seq"), "digest": e.get("digest"), "moved_to": None,
                                "migrated_to": e.get("root")}
            continue
        if op == "prepare":
            pending[run] = {"digest": e.get("digest"), "prev": (committed.get(run) or {}).get("digest"),
                            "seq": e.get("seq")}
        elif op in ("commit", "baseline"):
            pending.pop(run, None)
            retired.pop(run, None)
            committed[run] = {"digest": e.get("digest"), "seq": e.get("seq"), "op": op}
        elif op == "abort":
            pending.pop(run, None)
        elif op == "retire":
            committed.pop(run, None)
            retired[run] = {"seq": e.get("seq"), "digest": e.get("digest"), "moved_to": e.get("moved_to")}
    return {"committed": committed, "pending": pending, "retired": retired, "last_seq": last}


def _head_problems(root: Path, key: bytes, inv: Mapping) -> tuple[list[str], bool]:
    """(problems, stale) of the archive root's inventory head against the VALID inventory. Ahead of the inventory, or
    naming an entry the inventory does not hold with that hash: the inventory was rolled back (blocks). Naming another
    root: the root was moved or copied (blocks). Absent or behind: stale (an interrupted write; recovery rewrites it
    from the inventory). Under the key a later rekey entry names as its predecessor: stale too."""
    f = Path(root) / INVENTORY_HEAD
    last = _root_view(inv["entries"], _root_id(root))["last_seq"]
    if not os.path.lexists(f):
        return [], last is not None
    try:
        m = json.loads(f.read_text(encoding="utf-8"))
        if not isinstance(m, dict) or m.get("format") != INVENTORY_HEAD_FORMAT:
            raise ValueError("not an inventory head")
    except (ValueError, OSError) as e:
        return [f"the archive root's inventory head is unreadable ({type(e).__name__})"], False
    body = {k: v for k, v in m.items() if k != "mac"}
    if not hmac.compare_digest(str(m.get("mac")), _mac(key, body)) \
            or not hmac.compare_digest(str(m.get("key_id")), _key_id(key)):
        rekeyed = {str((e.get("previous") or {}).get("key_id")) for e in inv["entries"] if e.get("op") == "rekey"}
        if str(m.get("key_id")) in rekeyed:
            return [], last is not None
        return ["the archive root's inventory head does not verify with this runner's key (altered or foreign)"], False
    if m.get("root") != _root_id(root):
        return ["the archive root's inventory head names another archive root (a moved or copied root is never the "
                "committed one)"], False
    seq, entries = m.get("seq"), inv["entries"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0 or seq >= len(entries) \
            or not hmac.compare_digest(_entry_hash(entries[seq]), str(m.get("hash"))):
        return [f"INVENTORY_ROLLBACK: the archive root's inventory head names entry {seq!r}, which the runner's "
                f"inventory (head entry {inv['head']['seq']}) does not hold with that hash: the inventory was rolled "
                "back or replaced"], False
    return [], last is not None and seq < last


def inventory_state(root: Path) -> dict:
    """{status, problems, head, root, committed, pending, retired, other_roots, stale_head} of the runner's archive
    inventory for ``root`` (checkpoint 21 review CP21-03):

      BOOTSTRAP           no seal key, no inventory and no sealed history under ``root`` (no seal, format 4 archive,
                          legacy manifest, retired-keys record or inventory head): a fresh runner with no prior
                          authority to lose (unsealed legacy archives replay UNCONFIRMED, vacuously);
      VALID               the inventory verifies (MAC, contiguous hash chain, head) and the root's head copy is not
                          ahead of it: ``committed`` lists every archive this root must hold, with its digest;
      KEY_LOST            the key is missing or unusable while an inventory or sealed history exists (blocks);
      INVENTORY_LOST      the runner holds a key but no inventory: prior authority is expected, never read as none;
      INVENTORY_INVALID   altered, foreign, unchained, empty or unreadable (blocks);
      INVENTORY_ROLLBACK  the root's MACed head copy names a later or another entry than the inventory holds (blocks)."""
    root = Path(root)
    rid = _root_id(root)
    base: dict = {"root": rid, "head": None, "committed": {}, "pending": {}, "retired": {}, "other_roots": {},
                  "stale_head": False}
    key, why = _seal_key(create=False)
    present = os.path.lexists(inventory_path())
    if key is None:
        if not present and not _key_held() and not sealed_history(root):
            # C1-05: reported, never ok by itself: only the owner's explicit first bootstrap continues
            return {**base, "status": INV_BOOTSTRAP, "problems": [
                f"{BOOTSTRAP_UNCONFIRMED}: no seal key, no archive inventory, no archive authority witness and no "
                "sealed history on this runner. A first bootstrap is never inferred from absence (a runner whose "
                "config directory and archive root were lost looks the same): the owner confirms a genuinely new "
                "runner with `python tools/replay_checks.py --first-bootstrap [ARCHIVE_ROOT]` (the real-model "
                "workflow's first_bootstrap dispatch input)"]}
        w = _read_witness()
        return {**base, "status": KEY_LOST, "problems": [
            f"KEY_LOST: the archive inventory cannot be verified: {why}"
            + ("; the runner has an archive inventory" if present else "")
            + (f"; the runner's archive authority witness (outside its config directory) records inventory entry "
               f"{(_witness_claim(w) or {}).get('seq')!r} under key {(_witness_claim(w) or {}).get('key_id')!r}: "
               "prior archive authority existed and is never read as a first bootstrap" if w is not None else "")]}
    if not present:
        return {**base, "status": INV_LOST, "problems": [
            "INVENTORY_LOST: the runner holds a seal key but no archive inventory, so prior archive authority is "
            "expected and cannot be confirmed (a missing inventory is never read as an empty one); restore it from "
            "the runner's backup, or the owner runs replay_checks.py --record-inventory"]}
    inv = _read_inventory(key)
    if inv["status"] != "VALID":
        return {**base, "status": INV_INVALID, "problems": [f"INVENTORY_INVALID: {p}" for p in inv["problems"]]}
    view = _root_view(inv["entries"], rid)
    others: dict[str, dict] = {}
    for r in sorted({str(e.get("root")) for e in inv["entries"] if e.get("root") and e.get("root") != rid}):
        v = _root_view(inv["entries"], r)
        if v["committed"]:
            others[r] = v
    probs, stale = _head_problems(root, key, inv)
    probs = probs + _witness_problems(key, inv)      # C1-05: the witness outside the config dir and the root
    status = INV_VALID if not probs else INV_ROLLBACK if any("ROLLBACK" in p for p in probs) else INV_INVALID
    return {**base, "status": status, "problems": probs, "head": inv["head"], "committed": view["committed"],
            "pending": view["pending"], "retired": view["retired"], "other_roots": others,
            "stale_head": bool(stale) and not probs, "_inv": inv}


def _seal_run(d: Path) -> Any:
    try:
        s = json.loads((Path(d) / SEAL).read_text(encoding="utf-8"))
        return s.get("run") if isinstance(s, dict) else None
    except (ValueError, OSError):
        return None


def _run_of(d: Path) -> str:
    return Path(d).name[len("run-"):]


def _inventory_problems(d: Path, seal: str) -> list[str]:
    """Why an archive directory is not the one the runner's inventory committed (CP21-03). A SEALED archive must be
    the run's latest committed entry, under its own name, with its digest: anything else is an unexpected identity, a
    rename, a retired archive brought back, or a replaced / rolled-back copy. An archive the inventory committed that
    is now unsealed, downgraded or sealed under another key never hides behind the legacy manifest or the owner's
    retired-keys record."""
    d = Path(d)
    st = inventory_state(d.parent)
    run = _run_of(d)
    if seal == SEALED:
        if st["status"] != INV_VALID:
            return [f"the runner's archive inventory is {st['status']}: this sealed archive's committed identity "
                    f"cannot be confirmed ({'; '.join(st['problems']) or 'no inventory'})"]
        out = []
        if _seal_run(d) is not None and d.name != f"run-{_seal_run(d)}":
            out.append(f"the directory {d.name} holds the sealed archive of run {_seal_run(d)!r} (renamed)")
        c, p = st["committed"].get(run), st["pending"].get(run)
        digest = _content_digest(d)
        if c is None:
            if p is not None and p["digest"] == digest:
                out.append(f"an interrupted archive write: prepared at inventory entry {p['seq']} but never "
                           "committed (recovery settles it)")
            elif run in st["retired"] and st["retired"][run].get("migrated_to"):
                out.append(f"migrated by the owner to another archive root at inventory entry "
                           f"{st['retired'][run]['seq']}: a copy left or restored in the old root is never committed "
                           "again (CP22-04)")
            elif run in st["retired"]:
                out.append(f"retired by the owner at inventory entry {st['retired'][run]['seq']}: a retired archive "
                           "brought back is never committed again")
            else:
                out.append("not committed in the runner's archive inventory (an unexpected archive identity: never "
                           "replayed)")
        elif not hmac.compare_digest(str(c["digest"]), digest):
            out.append(f"differs from the digest the runner's inventory committed at entry {c['seq']} (a replaced or "
                       "rolled-back archive)")
        return out
    if st["status"] == INV_VALID and (run in st["committed"] or run in st["pending"]):
        e = st["committed"].get(run) or st["pending"][run]
        return [f"committed as a sealed format 4 archive in the runner's archive inventory at entry {e['seq']} but now "
                f"{seal}: a removed seal, downgraded format or replaced seal never hides a committed archive"]
    return []


def _resolve_pending(root: Path, key: bytes, st: Mapping) -> tuple[list[dict], list[dict]]:
    """Settle archive writes that died between their inventory ``prepare`` and ``commit`` (under the lock, so the
    writer is dead): installed (``run-<run>`` holds the prepared digest) -> ``commit``; not installed -> the previous
    committed archive is put back (renamed back from aside) and the write ``abort``ed. Anything else stays pending
    and blocks. Returns (restored, resolved)."""
    root = Path(root)
    inv = st["_inv"]
    restored: list[dict] = []
    resolved: list[dict] = []
    for run, p in sorted(st["pending"].items()):
        final = root / f"run-{run}"
        if final.is_dir() and _content_digest(final) == p["digest"]:
            inv = _append(key, inv, {"op": "commit", "root": st["root"], "run": run, "digest": p["digest"],
                                     "note": "recovered: the interrupted write had installed the archive"})
            resolved.append({"archive": final.name, "resolution": "committed", "seq": inv["head"]["seq"]})
            continue
        if not final.exists() and p["prev"] is not None:
            for aside in sorted(root.glob(f"{REPLACED}{run}-*")):
                if aside.is_dir() and _aside_run(aside.name, REPLACED) == run \
                        and _content_digest(aside) == p["prev"]:
                    os.rename(aside, final)
                    _fsync_dir(root)
                    restored.append({"archive": final.name, "from": aside.name})
                    break
        here = _content_digest(final) if final.is_dir() else None
        if here == p["prev"]:                        # the previous committed archive (or none) stands
            inv = _append(key, inv, {"op": "abort", "root": st["root"], "run": run, "digest": p["digest"],
                                     "note": "recovered: the interrupted write never installed the archive"})
            resolved.append({"archive": final.name, "resolution": "aborted", "seq": inv["head"]["seq"]})
    if resolved and Path(root).is_dir():
        _write_head(root, key, inv["head"])
    return restored, resolved


def _expected_problems(st: Mapping, root: Path) -> list[dict]:
    """Every archive the inventory committed in ``root`` that is not where it was committed: a missing directory or the
    whole root lost. CP22-04: :func:`replay` calls it for EVERY archive root the inventory names (and replays the
    archives there), so another root's archives are no longer only checked for presence."""
    out = []
    root = Path(root)
    for run, c in sorted(st["committed"].items()):
        if not (root / f"run-{run}").is_dir():
            out.append({"archive": f"run-{run}", "root": root.name, "classification": ARCHIVE_LOST, "problems": [
                f"committed in the runner's archive inventory at entry {c['seq']} but missing"
                + ("" if root.is_dir() else " (the whole archive root is missing)")
                + ": committed archive authority is never lost silently; restore it, or the owner retires it "
                  "(replay_checks.py --retire-archive)"]})
    for run, p in sorted(st["pending"].items()):
        if not (root / f"run-{run}").is_dir() and run not in st["committed"]:
            out.append({"archive": f"run-{run}", "root": root.name, "classification": ARCHIVE_LOST, "problems": [
                f"an archive write prepared at inventory entry {p['seq']} was neither committed nor recovered"]})
    return out


# ------------------------------------------- owner-signed archive-authority operations (checkpoint 22 review CP22-04)
def runner_binding() -> str:
    """The identity of this runner's archive authority that an owner operation is bound to: the resolved seal key and
    witness locations and the host name (a digest: no path is printed). Another config or witness directory is
    another runner: an authorization signed for this one never applies there."""
    return "sha256:" + hashlib.sha256(_canonical({
        "seal_key": os.path.realpath(seal_key_path()), "witness": os.path.realpath(witness_path()),
        "host": socket.gethostname()})).hexdigest()


def _rid_digest(rid: str) -> str:
    return "sha256:" + hashlib.sha256(str(rid).encode("utf-8")).hexdigest()


def _file_digest(p: Path) -> str | None:
    if not os.path.lexists(p):
        return None
    try:
        if not stat.S_ISREG(os.lstat(p).st_mode):
            return "not a regular file"
        return "sha256:" + hashlib.sha256(Path(p).read_bytes()).hexdigest()
    except OSError:
        return "unreadable"


def owner_op_request(op: str, root: Path, **items: Any) -> dict:
    """What the owner signs for an archive-authority operation (the dry run prints it): the operation, this runner
    (:func:`runner_binding`), the archive root (digest and name), the digests of the runner's inventory and witness
    bytes AS THEY ARE NOW (so a signed operation applies once: every operation rewrites both) and its own items."""
    root = Path(root)
    return {"op": op, "binding": json.loads(_canonical({
        "runner": runner_binding(), "root": _rid_digest(_root_id(root)), "root_name": root.name,
        "inventory": _file_digest(inventory_path()), "witness": _file_digest(witness_path()), **items}))}


def checkpoint_request(root: Path, *, checkpoints: Any = None, trust: Any = None) -> dict:
    """cp23 fix wave 2 (F-EVALS-01): what the owner signs as an archive chain checkpoint (``replay_checks.py
    --checkpoint-request`` prints it): this runner (:func:`runner_binding`), the archive root (digest and name), the
    seal key id, the hash of the chain's genesis entry and its head (position and hash), read from the VALID inventory;
    ``chain``: the inventory entries from genesis to the head (cp23 pass 3 P3-ER-01: the owner's CLI recomputes the
    hash chain and checks itself that it extends every earlier checkpoint of the owner's governance list); ``extends``:
    this runner's own dry-run diagnosis against the governance copy (``checkpoints``), for the workflow log only: it
    is runner-written, so the owner's CLI never reads or shows it. InventoryError while the inventory is not VALID
    for ``root``."""
    from asmh.evals import replay_gate as RG
    root = Path(root)
    key, why = _seal_key(create=False)
    if key is None:
        raise InventoryError(f"no usable seal key: {why}")
    with _inventory_lock():
        st = inventory_state(root)
        if st["status"] != INV_VALID:
            raise InventoryError(f"the archive inventory is {st['status']}: " + "; ".join(st["problems"]))
        entries = st["_inv"]["entries"]
    rid = _rid_digest(_root_id(root))
    extends = RG.archive_checkpoint_status(checkpoints, entries, runner=runner_binding(), root=rid,
                                           key_id=_key_id(key), trust=trust)
    return {"kind": RG.CHECKPOINT_REQUEST_KIND, "binding": json.loads(_canonical({
        "runner": runner_binding(), "root": rid, "root_name": root.name, "key_id": _key_id(key),
        "genesis": _entry_hash(entries[0]), "head": dict(st["head"])})),
        "chain": json.loads(_canonical(list(entries))),
        "extends": {"ok": bool(extends["generation"]) and not [p for p in extends["problems"]
                                                                 if "MISMATCH" in p or "REFUSED" in p],
                    "generation": extends["generation"], "head": extends["head"], "tail": extends["tail"],
                    "problems": extends["problems"]}}


def _authorize(request: Mapping, authorization: Any, trust: Any) -> dict:
    """The owner-signed record authorizing exactly ``request`` (verified against the governance register), or
    InventoryError: nothing is written."""
    from asmh.evals import replay_gate as RG
    probs = RG.archive_op_problems(authorization, request, trust)
    if probs:
        raise InventoryError(f"OWNER_AUTHORIZATION refused for {request.get('op')}: " + "; ".join(probs))
    return json.loads(_canonical(dict(authorization)))


def _known_roots(entries: Iterable[Mapping]) -> list[str]:
    """Every archive root the inventory names, in order of first appearance."""
    out: list[str] = []
    for e in entries:
        for k in ("root", "from_root"):
            r = e.get(k)
            if isinstance(r, str) and r and r not in out:
                out.append(r)
    return out


def _has_history(entries: Iterable[Mapping]) -> bool:
    """Anything was ever committed or retired (NO_HISTORY: only a first bootstrap / adoption since)."""
    return any(e.get("op") in ("prepare", "commit", "baseline", "retire", "migrate", "anchor", "late_anchor")
               or (e.get("op") == "rekey" and (e.get("previous") or e.get("lost_committed_archives")
                                               or e.get("retired_archives")))
               or (e.get("op") == "baseline_root" and e.get("replaces_lost_inventory")) for e in entries)


# cp23 F-EVALS-01: the owner operation each inventory entry that carries an authorization records
AUTHORIZED_OP_OF_ENTRY = {"genesis": "first_bootstrap", "adopt": "adopt_inventory", "baseline_root": "record_inventory",
                          "retire": "retire_archive", "retire_key": "retire_key", "rekey": "retire_key",
                          "migrate_root": "migrate_root", "late_anchor": "late_anchor"}
LATE_FIELDS = ("run", "reservation", "lost_reservation", "trial_generation", "log_anchor", "store_head", "last_recorded_anchor",
               "charged_usd", "lost_allowance_usd", "store_counted_usd", "reason")


def _inventory_digest_at(key: bytes, entries: list[Mapping], i: int) -> str | None:
    """The digest of the inventory file as :func:`_write_inventory` wrote it holding ``entries[:i]`` (None: no
    inventory yet): what :func:`owner_op_request` bound an operation appended at entry ``i`` to."""
    if i <= 0:
        return None
    prefix = [dict(x) for x in entries[:i]]
    body = {"format": INVENTORY_FORMAT, "key_id": _key_id(key), "entries": prefix,
            "head": {"seq": i - 1, "hash": _entry_hash(prefix[-1])}}
    data = json.dumps({**body, "mac": _mac(key, body)}, indent=1, sort_keys=True)
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def _signature_id(a: Mapping) -> str:
    return "sha256:" + hashlib.sha256(_canonical({"body": a.get("body"), "signature": a.get("signature")})).hexdigest()


def entry_authorization_problems(entries: list[Mapping], i: int, trust: Any, key: bytes | None) -> list[str]:
    """cp23 F-EVALS-01: why the owner-signed record embedded in inventory entry ``i`` does not authorize THAT entry,
    re-verified at replay time (never only at write time): the signature (governance register), the operation the
    entry records, this runner (:func:`runner_binding`), the entry's archive root, the exact chain state before the
    entry (the inventory bytes it was signed over; a first bootstrap only at the genesis of a runner with no inventory
    and no witness; a key replacement over the inventory it replaced), the entry's own items (run and digest, archives,
    destination root, adopted head), the record's validity window at the entry's time, and single use (one signed
    record authorizes one entry). A copy of a genuine record from another runner, root, chain state or operation, or
    an expired one, never authorizes anything."""
    from asmh.evals import replay_gate as RG
    e = entries[i]
    a = e.get("authorization")
    probs = RG.archive_op_signature_problems(a, trust)
    if probs:
        return probs
    body = json.loads(_canonical(dict(a["body"])))
    op = e.get("op")
    b = body.get("binding") if isinstance(body.get("binding"), dict) else {}
    want = AUTHORIZED_OP_OF_ENTRY.get(op)
    if body.get("op") != want:
        probs.append(f"the signed record authorizes {body.get('op')!r}, not this {op!r} entry ({want!r})")
    if b.get("runner") != runner_binding():
        probs.append("the signed record is bound to another runner (another host, seal key or witness location)")
    if b.get("root") != _rid_digest(str(e.get("root"))):
        probs.append("the signed record is bound to another archive root")
    if op == "genesis":
        if i != 0 or b.get("inventory") is not None or b.get("witness") is not None:
            probs.append("a first bootstrap authorizes only the genesis of a runner with no inventory and no witness")
    elif op == "rekey":
        if i != 0 or b.get("inventory") != ((e.get("previous") or {}).get("digest")):
            probs.append("the signed key replacement is bound to another inventory than the one it replaced")
    elif op == "baseline_root" and all(x.get("op") == "genesis" and x.get("authorization") is None
                                       for x in entries[:i]):
        pass        # a baseline over a lost inventory: bound to bytes that are gone (recorded: replaces_lost_inventory)
    elif key is None or b.get("inventory") != _inventory_digest_at(key, entries, i):
        probs.append("the signed record is bound to another inventory state than the chain before this entry "
                     "(replayed from elsewhere, or reused)")
    after = [x for x in entries[i + 1:]]
    if op == "retire":
        if (b.get("run"), b.get("digest")) != (e.get("run"), e.get("digest")):
            probs.append("the signed retirement names another archive or digest")
    elif op == "late_anchor":
        if any(b.get(k) != e.get(k) for k in LATE_FIELDS):
            probs.append("the signed late statement says something else than this entry")
    elif op == "retire_key":
        if sorted(b.get("archives") or ()) != sorted(e.get("archives") or ()) or b.get("new_key"):
            probs.append("the signed key retirement names other archives")
    elif op == "rekey":
        if sorted(b.get("archives") or ()) != sorted(e.get("retired_archives") or ()) or b.get("new_key") is not True:
            probs.append("the signed key replacement names other archives")
    elif op == "adopt":
        head = {"seq": i - 1, "hash": _entry_hash(entries[i - 1])} if i else None
        if b.get("head") != e.get("adopted_head") or e.get("adopted_head") != head:
            probs.append("the signed adoption names another inventory head")
    elif op == "migrate_root":
        moved = {}
        for x in after:
            if x.get("op") != "migrate" or x.get("from_root") != e.get("root"):
                break
            moved[f"run-{x.get('run')}"] = x.get("digest")
        if b.get("to_root") != _rid_digest(str(e.get("to_root"))) or (b.get("archives") or {}) != moved:
            probs.append("the signed migration names another destination or other archives")
    elif op == "baseline_root":
        base = {}
        for x in after:
            if x.get("op") != "baseline" or x.get("root") != e.get("root"):
                break
            base[f"run-{x.get('run')}"] = x.get("digest")
        if (b.get("archives") or {}) != base:
            probs.append("the signed baseline names other archives")
    t, d, x = RG._epoch(e.get("at")), RG._epoch(body.get("decided_at")), RG._epoch(body.get("expires_at"))
    if t is None or d is None or x is None or not d <= t <= x or x - d > RG.ARCHIVE_OP_MAX_VALID_S:
        probs.append("the entry was not written within the signed record's validity window")
    sid = _signature_id(a)
    if any(isinstance(y.get("authorization"), Mapping) and _signature_id(y["authorization"]) == sid
           for y in entries[:i]):
        probs.append("the signed record already authorized an earlier entry (single use)")
    return probs


def owner_authority(entries: list[Mapping], trust: Any, key: bytes | None = None, *,
                    now: float | None = None) -> dict:
    """{authorized, problems, root_of_trust, root_of_trust_current} of an inventory chain (CP22-04): ``authorized``
    only when an entry carries an owner-signed first bootstrap, adoption, baseline or key retirement verified against
    the governance register (``trust``), and every owner-operation entry after the last such one (retire, migration,
    baseline, key retirement) carries a verified owner-signed authorization of its own operation. A runner state
    anyone could create (another config or witness directory, a writer's own genesis, an unsigned owner-style entry)
    is never authorized.

    cp23 F-EVALS-01: "verified" is :func:`entry_authorization_problems` (signature AND binding to the entry, chain
    state, items, window and single use), re-checked here at every replay; a signature alone authorizes nothing.
    ``key``: the runner's seal key (the chain state an operation was signed over is recomputed with it; default: the
    runner's own). ``root_of_trust_current``: the root of trust's signed window contains ``now`` (the gate requires it
    for a chain with no archive history, :func:`asmh.evals.replay_gate.record_gate_pass`)."""
    from asmh.evals import replay_gate as RG
    if key is None:
        key, _why = _seal_key(create=False)
    root_at, probs, refused = None, [], []
    for i, e in enumerate(entries):
        a = e.get("authorization")
        if a is None:
            continue
        p = entry_authorization_problems(entries, i, trust, key)
        if not p and (a.get("body") or {}).get("op") in RG.ARCHIVE_ROOT_OF_TRUST_OPS:
            root_at = i
        elif p and isinstance(a, Mapping) and (a.get("body") or {}).get("op") in RG.ARCHIVE_ROOT_OF_TRUST_OPS:
            refused += [f"inventory entry {e.get('seq')} ({e.get('op')}): {x}" for x in p]
    if root_at is None:
        probs.append("no owner-signed first bootstrap, adoption, baseline or key retirement in the runner's archive "
                     "inventory (the owner runs replay_checks.py --first-bootstrap or --adopt-inventory with a signed "
                     "--authorization)")
        probs += refused
    marker = None
    for i, e in enumerate(entries):
        op = e.get("op")
        if op in OWNER_ENTRY_OPS or op == "genesis":
            marker = e
        if root_at is None or i <= root_at:
            continue
        if op in OWNER_ENTRY_OPS:
            p = entry_authorization_problems(entries, i, trust, key)
            if p:
                probs += [f"inventory entry {e.get('seq')} ({op}): {x}" for x in p]
        elif op in ("baseline", "migrate"):          # covered only by the signed marker entry that lists it
            body = ((marker or {}).get("authorization") or {}).get("body") or {}
            listed = (body.get("binding") or {}).get("archives") or {}
            if f"run-{e.get('run')}" not in listed or listed.get(f"run-{e.get('run')}") != e.get("digest"):
                probs.append(f"inventory entry {e.get('seq')} ({op} of run-{e.get('run')}) is not listed by the "
                             "owner's signed operation before it")
    current = False
    if root_at is not None:
        body = entries[root_at]["authorization"].get("body") or {}
        t = float(time.time() if now is None else now)
        d, x = RG._epoch(body.get("decided_at")), RG._epoch(body.get("expires_at"))
        current = d is not None and x is not None and d <= t <= x
    return {"authorized": not probs, "problems": probs,
            "root_of_trust": None if root_at is None else entries[root_at].get("seq"),
            "root_of_trust_current": current}


def adopt_inventory(root: Path, *, write: bool = False, authorization: Any = None, trust: Any = None) -> dict:
    """The owner's adoption of an inventory chain written before CP22-04 (or by a writer's own genesis): the owner
    vouches for the chain as it is now (bound to the digest of its bytes) with a signed ``adopt_inventory``. Refused
    while the inventory is not VALID for ``root``."""
    root = Path(root)
    key, why = _seal_key(create=False)
    if key is None:
        raise InventoryError(f"no usable seal key: {why}")
    with _inventory_lock():
        st = inventory_state(root)
        if st["status"] != INV_VALID:
            raise InventoryError(f"the archive inventory is {st['status']}: " + "; ".join(st["problems"]))
        known = _known_roots(st["_inv"]["entries"])
        if known and st["root"] not in known:
            raise InventoryError(f"{ROOT_UNKNOWN}: the runner's archive inventory never named this archive root")
        request = owner_op_request("adopt_inventory", root, head=st["head"])
        out = {"request": request, "written": False}
        if not write:
            return out
        auth = _authorize(request, authorization, trust)
        inv = _append(key, st["_inv"], {"op": "adopt", "root": st["root"], "by": "owner", "authorization": auth,
                                        "adopted_head": st["head"]})
        if root.is_dir():
            _write_head(root, key, inv["head"])
        return {**out, "written": True, "head": inv["head"]}


def migrate_root(src: Path, dst: Path, *, write: bool = False, authorization: Any = None, trust: Any = None) -> dict:
    """The owner's migration of every committed archive of archive root ``src`` to ``dst`` (CP22-04): each must be
    present with its committed digest; the inventory records a signed ``migrate_root`` and one ``migrate`` entry per
    archive (the archive is committed in ``dst`` and closed in ``src``), then the directories are moved. A copy left
    or restored in ``src`` is never committed again. A crash between the record and the move blocks (ARCHIVE_LOST in
    ``dst``, not committed in ``src``) until the owner finishes the move."""
    src, dst = Path(src), Path(dst)
    key, why = _seal_key(create=False)
    if key is None:
        raise InventoryError(f"no usable seal key: {why}")
    with _inventory_lock():
        st = inventory_state(src)
        if st["status"] != INV_VALID:
            raise InventoryError(f"the archive inventory is {st['status']}: " + "; ".join(st["problems"]))
        rid, did = st["root"], _root_id(dst)
        if rid == did:
            raise InventoryError("an archive root is never migrated onto itself")
        if st["pending"]:
            raise InventoryError("an archive write of this root is not settled (run the replay first)")
        if not st["committed"]:
            raise InventoryError("no committed archive in this archive root to migrate")
        bad = sorted(f"run-{r}" for r, c in st["committed"].items()
                     if not (src / f"run-{r}").is_dir() or _content_digest(src / f"run-{r}") != c["digest"])
        if bad:
            raise InventoryError(f"committed archive(s) {', '.join(bad)} missing or changed: restore or retire them "
                                 "first (a migration never drops committed authority)")
        clash = sorted(f"run-{r}" for r in st["committed"] if os.path.lexists(dst / f"run-{r}"))
        if clash:
            raise InventoryError(f"{', '.join(clash)} already exist(s) in the destination archive root")
        dv = inventory_state(dst) if dst.is_dir() or did in _known_roots(st["_inv"]["entries"]) else None
        if dv is not None and dv["status"] != INV_VALID:
            raise InventoryError(f"the destination archive root is {dv['status']}: " + "; ".join(dv["problems"]))
        archives = {f"run-{r}": c["digest"] for r, c in sorted(st["committed"].items())}
        request = owner_op_request("migrate_root", src, to_root=_rid_digest(did), to_name=dst.name,
                                   archives=archives)
        out = {"request": request, "archives": archives, "written": False}
        if not write:
            return out
        auth = _authorize(request, authorization, trust)
        inv = _append(key, st["_inv"], {"op": "migrate_root", "root": rid, "to_root": did, "by": "owner",
                                        "authorization": auth},
                      *({"op": "migrate", "root": did, "from_root": rid, "run": n[len("run-"):], "digest": dg}
                        for n, dg in archives.items()))
        dst = _private_dir(dst)
        for n in archives:
            os.rename(src / n, dst / n)
        _fsync_dir(src)
        _fsync_dir(dst)
        _write_head(src, key, inv["head"])
        _write_head(dst, key, inv["head"])
        return {**out, "written": True, "head": inv["head"]}


def record_inventory(root: Path, *, write: bool = False, authorization: Any = None, trust: Any = None) -> dict:
    """The owner's step for a runner that held a seal key before the inventory existed (checkpoint 21 writers), or
    whose inventory is lost for good: list every archive under ``root`` sealed with this runner's key (verified SEALED,
    format 4: signed and bound evidence) with its digest and, with ``write``, record them as ``baseline`` entries.
    Unsealed (legacy, e.g. runs 45/46), foreign or retired-key archives are never recorded: they stay UNCONFIRMED.
    Refused while the inventory holds any entry for this root or does not verify. A lost inventory is named in the
    record (the head the root still carries), so the baseline is traceable and never looks like a first bootstrap."""
    root = Path(root)
    key, why = _seal_key(create=False)
    if key is None:
        raise InventoryError(f"no usable seal key: {why}")
    with _inventory_lock(create=True):
        inv = _read_inventory(key)
        if inv["status"] == "INVALID":
            raise InventoryError("the archive inventory exists but does not verify ("
                                 + "; ".join(inv["problems"]) + "): restore it from the runner's backup")
        rid = _root_id(root)
        if any(e.get("root") == rid for e in inv["entries"]):
            raise InventoryError("the archive inventory already records this archive root (a baseline is never "
                                 "written over committed history)")
        archives, skipped = {}, {}
        for d in (sorted(root.glob("run-*")) if root.is_dir() else ()):
            if not d.is_dir():
                continue
            s = seal_status(d)["status"]
            if s == SEALED and _seal_run(d) == _run_of(d) and _format_of(d) == FORMAT:
                archives[d.name] = _content_digest(d)
            else:
                skipped[d.name] = s
        lost = None
        try:
            h = json.loads((root / INVENTORY_HEAD).read_text(encoding="utf-8"))
            lost = {"seq": h.get("seq"), "hash": h.get("hash"), "key_id": h.get("key_id")} \
                if isinstance(h, dict) else None
        except (ValueError, OSError):
            pass
        request = owner_op_request("record_inventory", root, archives=archives)
        out = {"archives": archives, "skipped": skipped, "replaces_lost_inventory": lost, "written": False,
               "request": request}
        if not write:
            return out
        auth = _authorize(request, authorization, trust)          # CP22-04: the owner's signed act
        new: list[dict] = [] if inv["entries"] else [
            {"op": "genesis", "reason": "owner baseline (replay_checks.py --record-inventory)", "by": "owner"}]
        new.append({"op": "baseline_root", "root": rid, "replaces_lost_inventory": lost, "by": "owner",
                    "authorization": auth,
                    "lost_witness": _witness_claim(_read_witness()) if not inv["entries"] else None,
                    "skipped": dict(sorted(skipped.items()))})
        new += [{"op": "baseline", "root": rid, "run": _run_of(Path(n)), "digest": dg, "by": "owner"}
                for n, dg in archives.items()]
        inv = _append(key, inv, *new)
        if root.is_dir():
            _write_head(root, key, inv["head"])
        return {**out, "written": True, "head": inv["head"]}


def retire_archive(root: Path, run: str, *, reason: str = "", write: bool = False, authorization: Any = None,
                   trust: Any = None) -> dict:
    """The owner's explicit, traceable retirement of one committed archive (CP21-03): the inventory records a
    ``retire`` entry (run, committed digest, reason, where the directory went) and the directory, if present, is moved
    under ``retired/`` (never replayed). A retired archive brought back is never committed again; nothing here can
    make an archive a positive."""
    root = Path(root)
    run = str(run)
    if not _RUN.fullmatch(run):
        raise ValueError("a run archive name is letters, digits, '.', '_' or '-'")
    key, why = _seal_key(create=False)
    if key is None:
        raise InventoryError(f"no usable seal key: {why}")
    with _inventory_lock(create=True):
        st = inventory_state(root)
        if st["status"] != INV_VALID:
            raise InventoryError(f"the archive inventory is {st['status']}: " + "; ".join(st["problems"]))
        c = st["committed"].get(run)
        if c is None:
            raise InventoryError(f"run-{run} is not a committed archive of this archive root")
        d = root / f"run-{run}"
        out = {"archive": d.name, "digest": c["digest"], "seq": c["seq"], "present": d.is_dir(),
               "matches": d.is_dir() and _content_digest(d) == c["digest"], "written": False,
               "request": owner_op_request("retire_archive", root, run=run, digest=c["digest"])}
        if not write:
            return out
        auth = _authorize(out["request"], authorization, trust)   # CP22-04: the owner's signed act
        moved = None
        if d.is_dir():
            dest = _private_dir(root / RETIRED_DIR) / f"{d.name}-{secrets.token_hex(4)}"
            os.rename(d, dest)
            _fsync_dir(root)
            moved = f"{RETIRED_DIR}/{dest.name}"
        inv = _append(key, st["_inv"], {"op": "retire", "root": st["root"], "run": run, "digest": c["digest"],
                                        "present_digest_matched": out["matches"], "moved_to": moved,
                                        "reason": str(reason)[:500] or "owner retirement", "by": "owner",
                                        "authorization": auth})
        if root.is_dir():
            _write_head(root, key, inv["head"])
        if moved:
            _write(root / moved / QUARANTINE_REASON, json.dumps(
                {"from": d.name, "reason": "retired by the owner", "inventory_seq": inv["head"]["seq"],
                 "at": _now()}, indent=1))
        return {**out, "written": True, "moved_to": moved, "inventory_seq": inv["head"]["seq"]}


def _rekey_inventory(root: Path, key: bytes, retired: Iterable[str], authorization: Any = None) -> dict:
    """After the owner replaced a lost key (:func:`retire_key`): the old inventory (MACed with the lost key, so never
    verifiable again) is kept aside, traceably, and a new chain starts with a ``rekey`` entry naming the old file's
    digest, the key and head it claims, the archives retired with it and every archive it claims committed in
    ``root`` that is missing (lost with the key: never authority again)."""
    p = inventory_path()
    old = _read_inventory(None)
    previous, lost = None, []
    if old["raw"] is not None:
        rid = _root_id(root)
        claimed = _root_view([e for e in old.get("claimed") or () if isinstance(e, dict)], rid)
        lost = sorted(f"run-{r}" for r in claimed["committed"] if not (Path(root) / f"run-{r}").is_dir())
        aside = p.with_name(f"{INVENTORY}.superseded-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}")
        os.rename(p, aside)
        _fsync_dir(p.parent)
        previous = {"digest": "sha256:" + hashlib.sha256(old["raw"]).hexdigest(), "key_id": old["key_id"],
                    "head": old["head"], "kept_as": aside.name}
    inv = _append(key, {"entries": []}, {"op": "rekey", "previous": previous, "root": _root_id(root),
                                         "retired_archives": sorted(retired), "lost_committed_archives": lost,
                                         "lost_witness": _witness_claim(_read_witness()), "by": "owner",
                                         "authorization": authorization})
    if Path(root).is_dir():
        _write_head(root, key, inv["head"])
    return {"previous": previous, "lost": lost}


def _lost_with_key(root: Path) -> list[str]:
    """The archives the (unverifiable) inventory of a lost key claims committed in ``root`` that are missing."""
    old = _read_inventory(None)
    claimed = _root_view([e for e in old.get("claimed") or () if isinstance(e, dict)], _root_id(root))
    return sorted(f"run-{r}" for r in claimed["committed"] if not (Path(root) / f"run-{r}").is_dir())


def first_bootstrap(root: Path, *, authorization: Any = None, trust: Any = None) -> dict:
    """Checkpoint 22 cold review C1-05: the owner's explicit first bootstrap of a genuinely new runner
    (``replay_checks.py --first-bootstrap``, carried by a workflow dispatch input, so the act is visible in the run's
    record). Allowed only while :func:`inventory_state` is BOOTSTRAP: no seal key, no inventory, no archive authority
    witness and no sealed history under ``root``. It creates the seal key, the inventory's genesis entry (``by:
    owner``, naming the step) and its witness, the root with its head copy, and (as the first key always does) the
    legacy manifest of the unsealed pre-seal archives already there (runs 45/46: replayed UNCONFIRMED, never PASS).
    From then on the runner holds authority state, so absence is never read as "nothing committed". Refused, writing
    nothing, anywhere else: lost authority continues only through the owner's restore or lost-key retirement."""
    root = Path(root)

    def refuse_unless_new() -> None:
        st = inventory_state(root)
        if st["status"] != INV_BOOTSTRAP:
            raise InventoryError(f"this runner is not a new runner (archive inventory {st['status']}"
                                 + "".join(f"; {p}" for p in st["problems"] if not p.startswith(BOOTSTRAP_UNCONFIRMED))
                                 + "): a first bootstrap is never recorded over prior or lost archive authority")
    refuse_unless_new()                               # refused before anything (the config directory) is created
    request = owner_op_request("first_bootstrap", root)
    auth = _authorize(request, authorization, trust)  # CP22-04: an owner-signed record of THIS runner and root
    with _inventory_lock(create=True):
        refuse_unless_new()                           # and again under the runner-wide lock
        key, why = _seal_key(create=True)
        if key is None:
            raise SealKeyError(why)
        inv = _append(key, {"entries": []}, {
            "op": "genesis", "by": "owner", "root": _root_id(root), "authorization": auth,
            "reason": "owner first bootstrap (replay_checks.py --first-bootstrap): no seal key, no archive inventory, "
                      "no archive authority witness and no sealed history on this runner"})
        root = _private_dir(root)
        legacy = _unsealed_legacy(root)
        if not os.path.lexists(root / LEGACY_MANIFEST):
            _write_legacy_manifest(root, legacy, key)
        _write_head(root, key, inv["head"])
        return {"head": inv["head"], "legacy": legacy}


# --------------------------------------------------------------------------------------------- write an archive
def write_archive(root: Path, run: str, store: Any, project_id: str, protected: Any, controller: Mapping, *,
                  evidence_store: Any = None, log_anchor: Mapping | None = None) -> Path:
    """Archive one run's committed state under ``root/run-<run>`` (replaced if it exists). Returns the directory.
    ``evidence_store``: B's signed evidence store of the project, whose revocations are archived with the run
    (CP19-04: revoked evidence never makes a positive replay case). CP21 P2-5: assembled in a staging directory,
    every file written atomically and durably, sealed last (the commit point), then renamed into place.
    ``log_anchor`` (CR-0070, E02 external rollback witness): :func:`log_anchor_summary` of the run's event-log anchor
    at archive time, recorded in the inventory's ``prepare`` entry, so the owner's signed checkpoint of the chain head
    (governance/archive-chain-checkpoints.json) also fixes the anchor generation the store had reached."""
    anchor_entry = _log_anchor_entry(log_anchor)
    if getattr(store, "content_cipher", None) is not None:
        from asmh.core.api import PolicyDenied
        # checkpoint 23 fix Fcold-05: an archive holds the run's projections and protected bodies OPENED, outside the
        # per-project encryption, retention and crypto-shredding boundary; a data-protected plane never writes one
        raise PolicyDenied("run archive refused: the store is under per-project encryption (data protection composed) "
                           "and an archive would copy its opened content outside that boundary (development runs "
                           "on synthetic data only)")
    if protected is not None and not hasattr(protected, "read_body"):
        from asmh.core.api import PolicyDenied
        raise PolicyDenied("run archive refused: the protected tests lie with the verification controller's service (owner decision I) "
                           "and no body leaves it")
    run = str(run)
    if not _RUN.fullmatch(run):
        raise ValueError("a run archive name is letters, digits, '.', '_' or '-'")
    first_key = not _key_held()
    # N3-03: never a silent new key over archives the lost one sealed (KEY_LOST)
    key, why = _seal_key(create=True, lost=first_key and sealed_history(Path(root)))
    if key is None:
        raise SealKeyError(why)
    root = _private_dir(Path(root))
    with _inventory_lock(create=True):               # CP21-03: one writer, recovery or replay at a time
        inv = _read_inventory(key)
        if inv["status"] == "ABSENT":
            if not first_key:                        # a key without its inventory: lost, never a new empty one
                raise InventoryError("INVENTORY_LOST: the runner holds a seal key but no archive inventory; restore "
                                     "it, or the owner runs replay_checks.py --record-inventory")
            inv = _append(key, inv, {"op": "genesis", "reason": "first bootstrap: the runner's first seal key, no "
                                     "archive inventory and no sealed history"})
        elif inv["status"] != "VALID":
            raise InventoryError("the runner's archive inventory does not verify: " + "; ".join(inv["problems"]))
        if first_key and not os.path.lexists(root / LEGACY_MANIFEST):
            # CP21 N2-07: this runner's first key. Every unsealed archive here predates the seal: recorded once, sealed.
            try:
                _write_legacy_manifest(root, _unsealed_legacy(root), key)
            except LegacyManifestError:              # recorded concurrently: that one stands
                pass
        stage = _private_dir(root / f"{STAGING}{run}-{secrets.token_hex(4)}", new=True)
        try:
            _fill(stage, run, store, project_id, protected, controller, evidence_store)
            _seal(stage, run, key)                   # the archive's content is sealed: still uncommitted
            _fsync_dir(stage)
        except Exception:                            # an orderly failure leaves nothing; a crash leaves the stage
            shutil.rmtree(stage, ignore_errors=True)
            raise
        # CP21-03 transaction: staging -> sealed -> inventory ``prepare`` (digest) -> installed -> ``commit``. A crash
        # before ``prepare`` leaves an uncommitted stage (quarantined); after it, recovery commits an installed
        # archive or puts the previous one back and aborts (:func:`_resolve_pending`): never an archive the
        # inventory does not name, never a committed archive silently gone.
        rid = _root_id(root)
        digest = _content_digest(stage)
        inv = _append(key, inv, {"op": "prepare", "root": rid, "run": run, "digest": digest, "format": FORMAT,
                                 "key_id": _key_id(key), **anchor_entry})
        _write_head(root, key, inv["head"])
        final = _install(root, stage, run)
        inv = _append(key, inv, {"op": "commit", "root": rid, "run": run, "digest": digest})
        _write_head(root, key, inv["head"])
        return final


def write_log_anchor_entry(root: Path | str, run: str, log_anchor: Mapping) -> int:
    """CR-0072 (CR-0070 under per-project encryption): record ONLY the run's event-log anchor summary
    (:func:`log_anchor_summary`: store id, generation, witness digest) as one ``anchor`` entry of the runner's archive
    inventory, for a run whose store is under per-project encryption. Fcold-05 stands: no projection, protected body,
    evidence or other content of the run is written or opened (:func:`write_archive` still refuses such a store). The
    owner's signed archive chain checkpoint then covers the anchor exactly as it covers a ``prepare`` entry's
    (:func:`anchors_under`), so a resume behind it is refused (CR-0070). Returns the entry's sequence number. The
    inventory must already be VALID (an owner-signed first bootstrap made its genesis): an anchor never starts one."""
    entry = _log_anchor_entry(log_anchor)
    if not entry:
        raise ValueError("an anchor entry needs the run's log anchor summary")
    run = str(run)
    if not _RUN.fullmatch(run):
        raise ValueError("a run archive name is letters, digits, '.', '_' or '-'")
    key, why = _seal_key(create=False)
    if key is None:
        raise SealKeyError(why)
    root = _private_dir(Path(root))
    with _inventory_lock(create=True):
        inv = _read_inventory(key)
        if inv["status"] != "VALID":
            raise InventoryError("the runner's archive inventory does not verify (an anchor entry never starts or "
                                 "repairs one): " + "; ".join(inv.get("problems") or [inv["status"]]))
        inv = _append(key, inv, {"op": "anchor", "root": _root_id(root), "run": run, "key_id": _key_id(key),
                                 "content": "NOT_ARCHIVED: per-project encryption (Fcold-05, CR-0072)", **entry})
        _write_head(root, key, inv["head"])
        return int(inv["head"]["seq"])


def write_late_anchor(root: Path, said: Mapping, *, authorization: Any, trust: Any) -> int:
    """CR-0094 clause 5: the ``late_anchor`` entry of a killed generation, exactly as the owner signed it
    (asmh.evals.late_recovery). It is marked LATE and is no archive: nothing of the generation was kept as evidence."""
    if set(said) != set(LATE_FIELDS):
        raise ValueError(f"a late statement holds {LATE_FIELDS}")
    said = json.loads(_canonical({**said, **_log_anchor_entry(said["log_anchor"])}))
    key, why = _seal_key(create=False)
    if key is None:
        raise SealKeyError(why)
    root = Path(root)
    with _inventory_lock(create=True):
        st = inventory_state(root)
        if st["status"] != INV_VALID:
            raise InventoryError(f"the archive inventory is {st['status']}: " + "; ".join(st["problems"]))
        auth = _authorize(owner_op_request("late_anchor", root, **said), authorization, trust)
        inv = _append(key, st["_inv"], {"op": "late_anchor", "root": st["root"], "key_id": _key_id(key), "by": "owner",
                                        "content": "LATE, NOT_ARCHIVED: the generation was killed before its archive (CR-0094)",
                                        **said, "authorization": auth})
        _write_head(root, key, inv["head"])
        return int(inv["head"]["seq"])


def _install(root: Path, stage: Path, run: str) -> Path:
    """Rename the committed staging directory to ``run-<run>``; an older archive of the run is renamed aside first
    (a crash in between leaves it to be renamed back by the replay's recovery) and removed after."""
    final = root / f"run-{run}"
    old = None
    if final.exists():
        old = root / f"{REPLACED}{run}-{secrets.token_hex(4)}"
        os.rename(final, old)
        _fsync_dir(root)
    os.rename(stage, final)
    _fsync_dir(root)
    if old is not None:
        shutil.rmtree(old, ignore_errors=True)
    return final


def _fill(d: Path, run: str, store: Any, project_id: str, protected: Any, controller: Mapping,
          evidence_store: Any) -> None:
    with store.read() as u:
        rows = [{"type": p.entity_type, "id": p.entity_id, "state": p.state, "version": p.version,
                 "last_seq": p.last_seq, "data": p.data} for p in u.projections.list()
                if p.data.get("project_id") in (None, project_id) or p.entity_id == project_id]
        events = u.events.since(0, project_id=project_id)
    from asmh.req.api import write_log
    _write(d / EVENT_LOG, write_log(events))      # the trajectory monitor replays it (asmh.req.trajectory_replay)
    _write(d / "projections.jsonl", "".join(json.dumps(r, sort_keys=True, default=_plain) + "\n" for r in rows))
    tests = []
    if protected is not None:
        for row in protected.inventory(controller, purpose=PURPOSE):
            h = row["handle"]
            facts = protected.review_facts(controller, h, purpose=PURPOSE)
            rec = protected.record_of(controller, h, purpose=PURPOSE)
            body = protected.read_body(controller, h, purpose=PURPOSE)
            tests.append({"handle": h, "inventory": row, "facts": facts, "record": rec,
                          "body": body.decode("utf-8", errors="replace")})
    _write(d / "protected-tests.json", json.dumps(tests, indent=1, sort_keys=True, default=_plain))
    revoked = None
    if evidence_store is not None:
        try:
            revoked = sorted(str(i) for i in evidence_store.revoked_ids())
        except Exception:                            # noqa: BLE001 - unreadable: recorded as unknown, never as none
            revoked = None
    wanted = _referenced_evidence(rows)
    ev = _archive_evidence(evidence_store, wanted)
    ev.update(_test_bindings(store, project_id, ev["records"], rows))
    _write(d / "evidence.json", json.dumps(ev, indent=1, sort_keys=True, default=_plain))
    _write(d / "archive.json", json.dumps({"format": FORMAT, "run": run, "project_id": project_id,
                                           "projections": len(rows), "protected_tests": len(tests),
                                           "revoked_evidence": revoked,
                                           "expected": {"files": [*FILES, EVENT_LOG], "projections": len(rows),
                                                        "protected_tests": sorted(t["handle"] for t in tests),
                                                        "evidence_ids": wanted}}, indent=1))


def _referenced_evidence(rows: Iterable[Mapping]) -> list[str]:
    """Every evidence id the run's projections name: task observations and verification attempts."""
    out: set[str] = set()
    for r in rows:
        data = r.get("data") or {}
        if r.get("type") == "task":
            for o in (data.get("obligation_set") or {}).get("observed") or ():
                if isinstance(o, Mapping) and o.get("evidence_id"):
                    out.add(str(o["evidence_id"]))
        elif r.get("type") == ATTEMPT and isinstance(data.get("evidence_ids"), Mapping):
            out.update(str(v) for v in data["evidence_ids"].values() if v)
    return sorted(out)


def _archive_evidence(evidence_store: Any, wanted: Iterable[str]) -> dict:
    """The signed evidence records named by the run, each re-verified by B's store (signature, signer, project) as it
    is read. An id the store does not hold, or whose record fails verification, is recorded as such (never dropped):
    the replay treats it as missing authority. No store: no authority at all."""
    if evidence_store is None:
        return {"authority": None, "records": {}, "not_in_store": [], "rejected": {}}
    from asmh.core.api import AsmhError, NotFound
    records, missing, rejected = {}, [], {}
    for eid in wanted:
        try:
            records[eid] = evidence_store.get(eid)
        except NotFound:
            missing.append(eid)
        except AsmhError as e:                       # EvidenceRejected / ValidationError: signature or record refused
            rejected[eid] = type(e).__name__
    return {"authority": EVIDENCE_AUTHORITY, "records": records, "not_in_store": missing, "rejected": rejected}


class _EventLog:
    """The engine view D's ``evidence_tests`` reads (``engine.store.iter_events``), over the run's store, with the
    event log read once for all records."""

    def __init__(self, store: Any):
        events = list(store.iter_events())
        self.count = len(events)
        self.store = type("_Events", (), {"iter_events": staticmethod(lambda: iter(events))})()


def _attempts_listing(rows: Iterable[Mapping]) -> dict[str, list[str]]:
    """evidence id -> the ids of the run's committed ``record:verification_attempt`` projections that list it."""
    out: dict[str, list[str]] = {}
    for r in rows or ():
        if r.get("type") != ATTEMPT:
            continue
        ids = ((r.get("data") or {}).get("evidence_ids") or {}) if isinstance(r.get("data"), Mapping) else {}
        for e in (ids.values() if isinstance(ids, Mapping) else ()):
            out.setdefault(str(e), []).append(str(r.get("id")))
    return out


def _silent_read(eid: str, b: Mapping, listing: Mapping[str, list], events: int | None) -> str | None:
    """cp23 fix wave 2 (P2-EVALS-04): why a binding the reader returned WITHOUT raising is still a reader failure
    (None: it is not): the reader saw no attempt listing ``eid`` while the run's committed attempt projection lists it
    (the event log and the projections disagree: a reader or store inconsistency, never a property of the evidence),
    or the event log yielded no event at all for a run that holds verified evidence."""
    if b.get("attempt_id"):
        return None
    if events == 0:
        return (f"{BINDING_UNREADABLE}: the run's event log yielded no event at all, but the run holds verified "
                f"evidence {eid} (an empty read is never an unconfirmed binding)")
    if listing.get(str(eid)):
        return (f"{BINDING_UNREADABLE}: the event log yielded no verification attempt listing evidence {eid}, but the "
                f"run's committed attempt projection(s) {', '.join(sorted(listing[str(eid)]))} list it (a silent "
                "reader or store inconsistency, never a property of the evidence)")
    return None


def _test_bindings(store: Any, project_id: str, records: Mapping[str, Any], rows: Iterable[Mapping] = ()) -> dict:
    """D's direct binding of every archived (verified) evidence record to the exact protected tests its attempt ran
    (``evidence_tests``): {attempt_id, obligation_id, tests [{handle, test_digest, outcome}], suite, problems} per
    evidence id. Handles and digests only. A binding that cannot be read is recorded with that problem (never
    dropped, never inferred). cp23 F-EVALS-03: a binding whose READ failed (an exception in the reader, an unreadable
    event log) is marked :data:`BINDING_UNREADABLE` and makes the archive ARCHIVE_INCOMPLETE (blocks): a reader defect
    must never turn every case into UNCONFIRMED and the replay into a passing VACUOUS one. A binding D reports with
    a problem of the record itself (legacy attempt, no test for the obligation) stays UNCONFIRMED, as before."""
    from asmh.core.api import thaw
    from asmh.verify.api import evidence_tests
    out: dict[str, dict] = {}
    listing = _attempts_listing(rows)
    events = None
    try:
        engine = _EventLog(store) if records else None
        events = engine.count if engine is not None else None
    except Exception as e:                           # noqa: BLE001 - no event log: the archive is INCOMPLETE
        engine, why = None, f"{BINDING_UNREADABLE}: the run's event log is unreadable ({type(e).__name__})"
    for eid, rec in records.items():
        if engine is None:
            out[eid] = {"attempt_id": None, "obligation_id": (rec or {}).get("obligation_id"), "tests": [],
                        "suite": {}, "problems": [why]}
            continue
        try:
            b = evidence_tests(engine, project_id, thaw(rec))
        except Exception as e:                       # noqa: BLE001 - recorded as a problem, never as a binding
            b = {"attempt_id": None, "obligation_id": (rec or {}).get("obligation_id"), "tests": [], "suite": {},
                 "problems": [f"{BINDING_UNREADABLE}: the test binding could not be read ({type(e).__name__})"]}
        out[eid] = {k: thaw(b.get(k)) for k in BINDING_KEYS}
        silent = _silent_read(eid, out[eid], listing, events)
        if silent:                                   # P2-EVALS-04: an empty read is a reader failure too
            out[eid]["problems"] = [silent] + list(out[eid].get("problems") or ())
    return {"binding_authority": BINDING_AUTHORITY if records else None, "tests": out}


def _plain(o: Any) -> Any:
    if isinstance(o, Mapping):
        return dict(o)
    if isinstance(o, (tuple, set, frozenset)):
        return list(o)
    if isinstance(o, bytes):
        return o.decode("utf-8", errors="replace")
    return str(o)


def load(d: Path) -> dict:
    d = Path(d)
    meta = json.loads((d / "archive.json").read_text(encoding="utf-8"))
    if meta.get("format") not in KNOWN_FORMATS:
        raise ValueError(f"{d.name}: not a run archive")
    rows = [json.loads(line) for line in (d / "projections.jsonl").read_text(encoding="utf-8").splitlines() if line]
    ev = d / "evidence.json"
    evidence = json.loads(ev.read_text(encoding="utf-8")) \
        if meta.get("format") not in NO_EVIDENCE_FORMATS and ev.is_file() else None
    return {**meta, "rows": rows, "tests": json.loads((d / "protected-tests.json").read_text(encoding="utf-8")),
            "evidence": evidence, "seal": seal_status(d)}


def _design(rows: list[dict]) -> Mapping | None:
    """The run's current design compilation (the record P07 read: latest, not superseded, valid K5 + overlay)."""
    from asmh.arch.api import DESIGN_RECORD
    from asmh.verify.api import validate_design_compilation
    recs = [r for r in rows if r["type"] == DESIGN_RECORD and not r["data"].get("superseded")]
    if not recs:
        return None
    content = max(recs, key=lambda r: (r.get("last_seq", 0), r["version"]))["data"].get("content")
    return content if isinstance(content, dict) and not validate_design_compilation(content) else None


class _RowsView:
    """The archived projection rows as the read view D's ``criteria_texts`` reads (``projections(type)``)."""

    def __init__(self, rows: list[dict]):
        self._rows = rows

    def projections(self, entity_type: str) -> list[Any]:
        from types import SimpleNamespace
        return [SimpleNamespace(entity_type=r["type"], entity_id=r["id"], state=r["state"], version=r["version"],
                                data=r["data"]) for r in self._rows if r["type"] == entity_type]


def _criteria(rows: list[dict], project_id: str) -> dict[str, dict]:
    """The run's current APPROVED criterion texts exactly as the live checks get them (cp23 F-EVALS-03): D's
    ``criteria_texts`` over the archived rows, so each carries its requirement {id, version} binding (CP22-05: the
    route check refuses a criterion text without it against a design that pins requirement versions) and a stale
    requirement's criteria are left out. A private copy of that function here drifted from it once (every real
    case then replayed as a ``route`` REGRESSION); it is never copied again."""
    from asmh.verify.api import criteria_texts
    return criteria_texts(_RowsView(rows), project_id)


LEGACY_UNROUTABLE = "LEGACY_UNROUTABLE"
# the enum of K5 requirement.schema.json "kind" (required, no default; the same set D routes by:
# asmh.verify.capabilities.REQUIREMENT_KINDS, which this module may not import)
K5_REQUIREMENT_KINDS = ("BUSINESS", "FUNCTIONAL", "NON_FUNCTIONAL")


def _unroutable_requirement(crit: Mapping) -> str | None:
    """cp23 fix wave 2 (P2-EVALS-03): why an archived criterion text's requirement binding cannot be routed by the
    current check (None: it can): K5 requirement.schema.json REQUIRES ``kind`` (no default) and ``statement``; an
    archived row without them predates their routing (Fverify-01)."""
    req = crit.get("requirement") if isinstance(crit, Mapping) else None
    if not isinstance(req, Mapping):
        return None
    if req.get("kind") not in K5_REQUIREMENT_KINDS or not str(req.get("statement") or "").strip():
        return (f"{LEGACY_UNROUTABLE}: the archived requirement {req.get('id')} v{req.get('version')} carries no "
                f"K5 kind/statement (kind {req.get('kind')!r}; both are required by the schema, with no default): the "
                "current route check cannot be replayed on it (never a regression, never a bound positive)")
    return None


def _digest(body: str) -> str:
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()


def _verified_cases(rows: list[dict]) -> dict[str, dict]:
    """Obligation -> {candidate, evidence_ids, attempt} for the obligations the run's build tasks claim verified: the
    expected obligations of a build task that SUCCEEDED, with the evidence ids of its PASS observations of the
    obligation's own key and the verification attempt that published them (a test filed under a sibling criterion is
    then resolved to that criterion's ``<obligation>#<criterion>`` record, :func:`_criterion_record`). This is only
    the INDEX of what to authenticate: a case's authority is the signed record (:func:`_authority`), never this
    projection."""
    out: dict[str, dict] = {}
    for r in sorted(rows, key=lambda x: x.get("last_seq", 0)):
        if r["type"] != "task" or r["state"] != "SUCCEEDED" \
                or r["data"].get("kind") not in ("IMPLEMENTATION", "REPAIR"):
            continue
        obs = r["data"].get("obligation_set") or {}
        cand = obs.get("candidate") if isinstance(obs.get("candidate"), str) else None
        att = obs.get("attempt_id") or (r["data"].get("verification_job") or {}).get("attempt_id")
        for e in obs.get("expected") or ():
            ob = str(e.get("id"))
            ev = sorted({str(o["evidence_id"]) for o in obs.get("observed") or ()
                         if isinstance(o, Mapping) and o.get("evidence_id") and o.get("outcome") == "PASS"
                         and str(o.get("obligation_id") or "") == ob})
            out[ob] = {"candidate": cand, "evidence_ids": ev, "task": r["id"],
                       "attempt": str(att) if isinstance(att, str) else None}
    return out


def _criterion_record(att: Mapping | None, ob: Any, crit: Any) -> str | None:
    """The id of the sibling-criterion record ``<obligation>#<criterion>`` that the build attempt lists (run 32: the
    obligation's own key is the record of the criterion its results name; each other criterion it covers has its own
    signed record under this key). None: the attempt lists none (the obligation-key record is the case's)."""
    if not isinstance(att, Mapping) or not isinstance(ob, str) or not isinstance(crit, str) or not crit:
        return None
    eid = ((att.get("data") or {}).get("evidence_ids") or {}).get(f"{ob}#{crit}")
    return str(eid) if isinstance(eid, str) and eid else None


def _verified_obligations(rows: list[dict]) -> set[str]:
    return set(_verified_cases(rows))


def _approved_versions(rows: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        if r["type"] == "requirement" and r["state"] == "APPROVED":
            v = r["data"].get("version")             # the requirement's own version, never the entity's
            if isinstance(v, int) and not isinstance(v, bool):
                out[r["id"]] = max(out.get(r["id"], 0), v)
    return out


def load_invalidations(path: Path | None) -> list[dict]:
    """The repository's list of results invalidated after their run (owner CR-0022 condition: keep the history, never
    count a vacuous result): entries {run, handle?, obligation?, evidence_ids?, test_digest?, defective_test?, reason,
    ref}. None: the caller names no list. A list that is named and not there, or not usable, is refused: read as "nothing was
    invalidated" it would count the vacuous results again."""
    from asmh.core.api import ValidationError, documents
    if path is None:
        return []
    d = documents.read(path, "the replay invalidation list")
    if d.get("format") != INVALIDATIONS_FORMAT or not isinstance(d.get("entries"), list) or not all(isinstance(e, dict) for e in d["entries"]):
        raise ValidationError(f"{path}: not a replay invalidation list")
    return [dict(e) for e in d["entries"]]


def _invalidated(inv: Iterable[Mapping], run: str, case: Mapping) -> list[Mapping]:
    """The entries naming this case: a plain (legacy, unsigned) entry by its selectors; an owner-signed record
    (asmh.evals.replay_gate) by its run and handle, its exact binding then checked by ``invalidation_problems``."""
    from asmh.evals.replay_gate import is_signed
    hits = []
    for e in inv:
        if is_signed(e):
            b = e["body"]
            if str(b.get("run")) == str(run) and b.get("handle") == case.get("handle"):
                hits.append(e)
            continue
        if str(e.get("run")) != str(run):
            continue
        if any(e.get(k) is not None and e.get(k) != case.get(k) for k in ("handle", "obligation", "test_digest")):
            continue
        ids = set(e.get("evidence_ids") or ())
        if ids and not ids & (set(case.get("evidence_ids") or ()) | set(case.get("obligation_evidence_ids") or ())):
            continue
        hits.append(e)
    return hits


def _authority(a: Mapping, t: Mapping, case: Mapping,
               attempts: Mapping[str, Mapping]) -> tuple[str, list[str], list[str]]:
    """(PASS | UNCONFIRMED | EXCLUDED, why not PASS (missing authority), why excluded) of one case (module text)."""
    from asmh.verify.api import evidence_attempt_problems
    missing: list[str] = []
    excluded: list[str] = []
    ev = a.get("evidence")
    if not isinstance(ev, Mapping) or not ev.get("authority"):
        missing.append("no signed evidence archived with the run (no evidence authority)")
    if a.get("revoked_evidence") is None:
        missing.append("the run's revocations were not archived (never read as none revoked)")
    seal = a.get("seal") if isinstance(a.get("seal"), Mapping) else {}
    if seal.get("status") != SEALED:                 # CP21 P2-5: the unsigned parts are trusted only when sealed
        missing += [f"archive seal {seal.get('status') or 'not verified'}: {p}"
                    for p in seal.get("problems") or ["no seal status"]]
    bindings = ev.get("tests") if isinstance(ev, Mapping) and a.get("format") in BOUND_FORMATS else None
    if isinstance(ev, Mapping) and ev.get("authority") and not isinstance(bindings, Mapping):
        missing.append(f"archive format {a.get('format')!r} carries no direct test binding (legacy: unconfirmed)")
    revoked = set(a.get("revoked_evidence") or ())
    ids = list(case.get("evidence_ids") or ())
    if not ids:
        return ("UNCONFIRMED", missing, excluded)
    att_id = case.get("attempt")
    att = attempts.get(att_id) if att_id else None
    if att is None:
        missing.append(f"the verification attempt {att_id!r} that published the evidence is not archived")
    elif (att.get("data") or {}).get("status") != "EXECUTED":
        excluded.append(f"attempt {att_id} is {(att.get('data') or {}).get('status')!r}, not EXECUTED")
    records = (ev.get("records") or {}) if isinstance(ev, Mapping) else {}
    handle, digest = t["handle"], case["test_digest"]
    req = case["requirement"]
    for eid in ids:
        if eid in revoked:
            excluded.append(f"evidence {eid} revoked in the run's store")
        if isinstance(ev, Mapping) and eid in (ev.get("not_in_store") or ()):
            missing.append(f"evidence {eid} is not in the run's evidence store")
            continue
        if isinstance(ev, Mapping) and eid in (ev.get("rejected") or {}):
            missing.append(f"evidence {eid} failed re-verification ({ev['rejected'][eid]})")
            continue
        rec = records.get(eid)
        if not isinstance(rec, Mapping):
            if isinstance(ev, Mapping) and ev.get("authority"):
                missing.append(f"evidence {eid} is not in the archive")
            continue
        subj = rec.get("subject") or {}
        rreq = subj.get("requirement") or {}
        if rec.get("id") != eid or (rec.get("result") or {}).get("outcome") != "PASS":
            excluded.append(f"evidence {eid} is not a signed PASS record")
        if rec.get("obligation_id") != case["obligation"]:
            excluded.append(f"evidence {eid} is for obligation {rec.get('obligation_id')!r}")
        if (rreq.get("id"), rreq.get("version"), rreq.get("criterion_id")) != \
                (req.get("id"), req.get("version"), case.get("criterion")):
            excluded.append(f"evidence {eid} is for another requirement version or criterion")
        if subj.get("source_commit") != case.get("candidate"):
            excluded.append(f"evidence {eid} is for another candidate")
        if att is not None:
            excluded += [f"evidence {eid}: {p}" for p in evidence_attempt_problems(rec, att)]
        if isinstance(bindings, Mapping):
            m, x = _binding(eid, bindings.get(eid), case, handle, digest)
            missing += m
            excluded += x
    return ("EXCLUDED" if excluded else "UNCONFIRMED" if missing else "PASS", missing, excluded)


def _binding(eid: str, b: Any, case: Mapping, handle: str, digest: str) -> tuple[list[str], list[str]]:
    """(missing, excluded) of D's archived test binding of evidence ``eid`` for the case's test (module text): any
    problem D reported is missing authority (never inferred, never read as a contradiction either); a binding that
    names another attempt or obligation, lists no test with this handle, another body digest of it, or an outcome
    other than PASS contradicts the case."""
    if not isinstance(b, Mapping):
        return [f"evidence {eid}: no test binding archived"], []
    probs = [str(p) for p in b.get("problems") or ()]
    if probs or not isinstance(b.get("tests"), list):
        return [f"evidence {eid}: test binding unconfirmed: {p}" for p in probs or ["no test list"]], []
    excluded = []
    if b.get("attempt_id") != case.get("attempt"):
        excluded.append(f"evidence {eid} was published by attempt {b.get('attempt_id')!r}, not the build task's "
                        f"attempt {case.get('attempt')!r}")
    if b.get("obligation_id") != case["obligation"]:
        excluded.append(f"evidence {eid} is bound to obligation {b.get('obligation_id')!r}")
    mine = [x for x in b["tests"] if isinstance(x, Mapping) and x.get("handle") == handle]
    if not mine:
        excluded.append(f"evidence {eid}: its attempt ran no test {handle} for {case['obligation']}")
    for x in mine:
        if x.get("test_digest") != digest:
            excluded.append(f"evidence {eid}: its attempt ran another body of test {handle} (test digest differs "
                            "from the archived body)")
        elif x.get("outcome") != "PASS":
            excluded.append(f"evidence {eid}: test {handle} was {x.get('outcome')!r} in its attempt, not PASS")
    return [], excluded


def replay_archive(a: Mapping, invalidations: Iterable[Mapping] = (), trust: Any = None) -> dict:
    """The current analysis of every archived protected test of one run (no model call), each case bound to its test
    digest, requirement version, candidate and evidence, and every refusal classified (see the module text).

    FEVALS-05: ``trust`` is a ReviewerTrust over the reviewer register of the PROTECTED governance ref (None: no owner
    signature can be verified). Every invalidation entry naming a case keeps its evidence out of the bound positives
    (``evidence_authority`` EXCLUDED, as before); only an owner-signed record bound to the exact case and every check
    refusing it now RELEASES a blocking classification. ``gate_bound_positive``: the case is verified PASS evidence
    and no authenticated owner decision released it (the blocking classes need it)."""
    from asmh.evals.replay_gate import check_implementation, invalidation_problems, selector
    from asmh.req.api import criterion_facets
    from asmh.verify.api import analyse_test as analyse
    impl = check_implementation(analyse)       # CP23-06: the checks that refuse now (an invalidation binds them)
    inv = list(invalidations)
    comp = _design(a["rows"])
    crits = _criteria(a["rows"], a.get("project_id"))
    verified = _verified_cases(a["rows"])
    approved = _approved_versions(a["rows"])
    revoked = a.get("revoked_evidence")
    attempts = {r["id"]: r for r in a["rows"] if r["type"] == ATTEMPT}
    obligations = {o["id"]: o for o in (comp or {}).get("test_obligations") or ()}
    out = []
    for t in a["tests"]:
        rec, facts = t["record"], t["facts"]
        then = facts.get("analysis") or {}
        ob_id = rec.get("obligation_id")
        req = rec.get("requirement") or {}
        digest = _digest(t["body"])
        v = verified.get(ob_id) or {}
        own = list(v.get("evidence_ids") or ())
        # CP21 P2-5: a test filed under a sibling criterion of its obligation is bound by that criterion's record
        sib = _criterion_record(attempts.get(v.get("attempt") or ""), ob_id, rec.get("criterion")) if own else None
        case = {"run": a["run"], "handle": t["handle"], "obligation": ob_id, "criterion": rec.get("criterion"),
                "test_digest": digest, "requirement": {"id": req.get("id"), "version": req.get("version")},
                "candidate": v.get("candidate"), "evidence_ids": [sib] if sib else own,
                "obligation_evidence_ids": own, "attempt": v.get("attempt"), "then": then.get("ok"),
                "verified_obligation": ob_id in verified, "check_implementation": dict(impl)}
        unbound, excluded = [], []
        if facts.get("body_digest") != digest:
            excluded.append("the archived body is not the body the controller recorded")
        if approved.get(str(req.get("id"))) != req.get("version"):
            excluded.append("the test's requirement version is not the APPROVED one of its run (stale test)")
        if not case["verified_obligation"] or not case["candidate"] or not case["evidence_ids"]:
            unbound.append("no verified candidate with PASS evidence for the test's obligation")
        auth, missing, contra = _authority(a, t, case, attempts)
        unbound += missing
        excluded += contra
        # FEVALS-05: verified historical evidence (PASS before any invalidation) vs unconfirmed legacy evidence
        verified_pass = not excluded and not unbound and auth == "PASS"
        hits = _invalidated(inv, a["run"], case)
        if hits:
            excluded.append("invalidated: " + "; ".join(f"{selector(h).get('ref')}: {selector(h).get('reason')}"
                                                        for h in hits))
        case["evidence_authority"] = "EXCLUDED" if excluded else "UNCONFIRMED" if unbound or auth != "PASS" else "PASS"
        case["bound_positive"] = case["evidence_authority"] == "PASS"
        case["verified_positive"] = verified_pass
        case["gate_bound_positive"] = verified_pass
        case["invalidations"] = {"released": [], "refused": []}
        case["unbound"] = excluded + unbound
        ob, crit = obligations.get(ob_id), crits.get(rec.get("criterion"))
        if ob is None or crit is None:
            case.update(now=None, refused_by=[], classification="NOT_REPLAYABLE",
                        why="obligation or criterion not in the run's accepted design/requirements")
            out.append(case)
            continue
        legacy = _unroutable_requirement(crit)
        if legacy:
            # cp23 fix wave 2 (P2-EVALS-03): an archived requirement row without the K5-required kind/statement
            # (written before those fields were routed, Fverify-01) cannot be routed by the current check: never read
            # as a REGRESSION of that check, and never a bound positive either (the current analysis cannot confirm
            # it). Listed as LEGACY_UNROUTABLE, non-blocking, like an UNCONFIRMED legacy case.
            case.update(now=None, refused_by=[], classification=LEGACY_UNROUTABLE, why=legacy,
                        evidence_authority="UNCONFIRMED" if case["evidence_authority"] == "PASS"
                        else case["evidence_authority"], bound_positive=False, gate_bound_positive=False)
            case["unbound"] = case["unbound"] + [legacy]
            out.append(case)
            continue
        fac = criterion_facets(crit)
        pol = next((p for p in ("REFUSAL", "ERROR") if p in (fac.get("polarity") or ())), None)
        r = analyse(rec, t["body"].encode("utf-8"), ob, comp, criteria_texts=crits,
                    values=list(fac.get("then_values") or ()), polarity=pol)
        refused_by = sorted(k for k, c in r["checks"].items() if c.get("ok") is False)
        case.update(now=r["ok"], refused_by=refused_by,
                    why="; ".join(f"{k}: {r['checks'][k]['detail']}" for k in refused_by))
        then_checks = then.get("checks") or {}
        released = []
        if not r["ok"]:
            for h in hits:                       # FEVALS-05: only an authenticated owner decision releases a refusal
                probs = invalidation_problems(h, case, refused_by, trust)
                sel = selector(h)
                if probs:
                    case["invalidations"]["refused"].append({"ref": sel.get("ref"), "why": "; ".join(probs)})
                else:
                    released.append(sel)
                    case["invalidations"]["released"].append(
                        {"ref": sel.get("ref"), "checks": list(sel.get("checks") or ()),
                         "defective_test": sel.get("defective_test"),
                         "signer": dict(sel.get("reviewer") or {})})
        case["gate_bound_positive"] = verified_pass and not released
        if r["ok"]:
            case["classification"] = "ACCEPTED"
        elif any(h.get("defective_test") is True for h in released):
            case["classification"] = "CORRECT_REJECTION"
        elif then.get("ok") is False:
            case["classification"] = "STILL_REFUSED"
        elif all(k not in then_checks for k in refused_by):
            case["classification"] = NEW_CHECK_REFUSES_BOUND_POSITIVE if case["gate_bound_positive"] \
                else "STRENGTHENED"
        elif case["gate_bound_positive"] and any((then_checks.get(k) or {}).get("ok") is not False for k in refused_by
                                                 if k in then_checks):
            case["classification"] = "REGRESSION"
        else:
            case["classification"] = "UNCONFIRMED"
        out.append(case)
    return {"run": a["run"], "design": comp is not None, "revocations_archived": revoked is not None,
            "seal": (a.get("seal") or {}).get("status") if isinstance(a.get("seal"), Mapping) else None,
            "bound_positives": sum(1 for x in out if x["bound_positive"]),
            "evidence_archived": isinstance(a.get("evidence"), Mapping) and bool(a["evidence"].get("authority")),
            "tests": out,
            "false_refusals": [x for x in out if x["classification"] in BLOCKING],
            "refusals": [x for x in out if x["now"] is False]}


def archive_problems(d: Path) -> list[str]:
    """Why an archive directory cannot be replayed (missing files, wrong format, counts that disagree, a seal that does
    not match its files)."""
    d = Path(d)
    try:
        fmt = json.loads((d / "archive.json").read_text(encoding="utf-8")).get("format") \
            if (d / "archive.json").is_file() else FORMAT
    except (ValueError, AttributeError, OSError) as e:
        return [f"unreadable: {type(e).__name__}"]
    missing = [f for f in (LEGACY_FILES if fmt in NO_EVIDENCE_FORMATS else FILES) if not (d / f).is_file()]
    if missing:
        return [f"missing {', '.join(missing)}"]
    seal = seal_status(d)                # CP21 P2-5: verified before any content is read; a seal is never ignored
    if seal["status"] in SEAL_BLOCKING:  # N3-03: an unverifiable seal (foreign key, lost key) blocks like a mismatch
        return [f"seal: {p}" for p in seal["problems"]]
    if seal["status"] == UNSEALED:       # CP21 N2-07: a removed or downgraded seal blocks; only staging is uncommitted
        probs = _legacy_problems(d)
        if probs:
            return probs
    probs = _inventory_problems(d, seal["status"])   # CP21-03: the identity the runner's inventory committed
    if probs:
        return probs
    try:
        a = load(d)
    except (ValueError, KeyError, OSError, AttributeError, TypeError) as e:
        return [f"unreadable: {type(e).__name__}"]
    out = []
    if a.get("projections") != len(a["rows"]):
        out.append(f"{len(a['rows'])} projections archived, {a.get('projections')} recorded")
    if a.get("protected_tests") != len(a["tests"]):
        out.append(f"{len(a['tests'])} protected tests archived, {a.get('protected_tests')} recorded")
    if fmt in NO_EVIDENCE_FORMATS:
        return out                       # format 1 declares no contents and no evidence: replayed, all UNCONFIRMED
    exp = a.get("expected")
    if not isinstance(exp, Mapping):
        return out + ["the archive does not declare its expected contents"]
    gone = [f for f in exp.get("files") or () if not (d / str(f)).is_file()]
    if gone:
        out.append(f"missing declared file(s) {', '.join(map(str, gone))}")
    if exp.get("projections") != len(a["rows"]):
        out.append(f"{len(a['rows'])} projections archived, {exp.get('projections')} declared")
    have = {t.get("handle") for t in a["tests"]}
    lost = sorted(str(h) for h in exp.get("protected_tests") or () if h not in have)
    if lost:
        out.append(f"declared protected test(s) missing: {', '.join(lost)}")
    ev = a.get("evidence") if isinstance(a.get("evidence"), Mapping) else {}
    if ev.get("authority"):
        held = set(ev.get("records") or {}) | set(ev.get("not_in_store") or ()) | set(ev.get("rejected") or {})
        declared = set(map(str, exp.get("evidence_ids") or ()))
        absent = sorted(declared - held)
        if absent:
            out.append(f"declared evidence missing: {', '.join(absent)}")
        undeclared = sorted(set(_referenced_evidence(a["rows"])) - declared)
        if undeclared:
            out.append(f"evidence named by archived projections but not declared: {', '.join(undeclared)}")
        if fmt in BOUND_FORMATS:         # format 3 and 4: every archived record carries D's test binding
            bound = ev.get("tests") if isinstance(ev.get("tests"), Mapping) else {}
            unbound = sorted(set(ev.get("records") or {}) - set(bound))
            if unbound:
                out.append(f"evidence without its archived test binding: {', '.join(unbound)}")
            unread = sorted(str(e) for e, b in bound.items() if isinstance(b, Mapping) and any(
                isinstance(p, str) and (p.startswith(BINDING_UNREADABLE) or p.startswith(_LEGACY_UNREADABLE))
                for p in b.get("problems") or ()))
            if unread:                   # cp23 F-EVALS-03: a reader failure is never an unconfirmed (passing) case
                out.append(f"the test binding of {', '.join(unread)} could not be read when the archive was written "
                           "(a reader failure, not a property of the evidence): the archive is incomplete")
            # cp23 fix wave 2 (P2-EVALS-04): archives written before the write-time check: a binding with no attempt
            # for evidence the archived attempt projections list is the same silent reader failure
            listing = _attempts_listing(a["rows"])
            silent = sorted(str(e) for e, b in bound.items() if e not in unread and isinstance(b, Mapping)
                            and _silent_read(str(e), b, listing, None))
            if silent:
                out.append(f"the archived test binding of {', '.join(silent)} names no verification attempt, but the "
                           "archived attempt projections list that evidence (a silent reader failure when the "
                           "archive was written): the archive is incomplete")
    return out


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _quarantine(root: Path, d: Path, reason: str) -> dict:
    """Move ``d`` aside under ``root/quarantine/`` with its reason (never replayed, never deleted)."""
    q = _private_dir(Path(root) / QUARANTINE)
    dest = q / f"{d.name.lstrip('.')}-{secrets.token_hex(4)}"
    os.rename(d, dest)
    _fsync_dir(Path(root))
    _write(dest / QUARANTINE_REASON, json.dumps({"from": d.name, "reason": reason, "at": _now()}, indent=1))
    return {"archive": d.name, "classification": "QUARANTINED", "reason": reason,
            "moved_to": f"{QUARANTINE}/{dest.name}"}


def _aside_run(name: str, prefix: str) -> str | None:
    """The run of a ``<prefix><run>-<8 hex>`` directory name."""
    run, sep, tok = name[len(prefix):].rpartition("-")
    return run if sep and run and re.fullmatch(r"[0-9a-f]{8}", tok) else None


def recover(root: Path) -> dict:
    """CP21 P2-5: settle what an interrupted :func:`write_archive` left before anything is replayed. An old archive
    renamed aside with no ``run-<run>`` in its place is renamed back (it was complete); a staging directory, a
    leftover old copy and a ``run-*`` directory without ``archive.json`` that the earlier, non-atomic writer left (it
    wrote that file last) are quarantined with their reason.

    Checkpoint 21 cold review 2 N2-07: the staging directory is the only uncommitted state. A ``run-*`` directory is
    committed: it is quarantined only when it is such a torn directory of the earlier writer (no seal, and either the
    runner holds no seal key yet or the sealed legacy manifest records it with its present digest). Any other
    ``run-*`` directory, a format 4 archive without its seal among them, stays in place and is ARCHIVE_INCOMPLETE
    (:func:`archive_problems`): removing a seal never makes an archive non-blocking."""
    root = Path(root)
    with _inventory_lock():
        return _recover(root)


def _recover(root: Path) -> dict:
    restored: list[dict] = []
    quarantined: list[dict] = []
    resolved: list[dict] = []
    key, _ = _seal_key(create=False)
    st = inventory_state(root) if key is not None else None
    if st is not None and st["status"] == INV_VALID and st["pending"]:      # CP21-03: prepared, never committed
        restored, resolved = _resolve_pending(root, key, st)
    for d in sorted(root.glob(REPLACED + "*")):
        if not d.is_dir():
            continue
        run = _aside_run(d.name, REPLACED)
        if run is not None and not (root / f"run-{run}").exists():
            os.rename(d, root / f"run-{run}")
            _fsync_dir(root)
            restored.append({"archive": f"run-{run}", "from": d.name})
        else:
            quarantined.append(_quarantine(root, d, "an older copy left by an interrupted replace (a newer archive of "
                                                    "the run is in place)"))
    for d in sorted(root.glob(STAGING + "*")):
        if d.is_dir():
            quarantined.append(_quarantine(root, d, "an interrupted archive write: never committed (renamed into "
                                                    "place)"))
    for d in sorted(root.glob("run-*")):
        if not d.is_dir():
            continue
        if os.path.lexists(d / "archive.json") or os.path.lexists(d / SEAL):
            continue                                 # committed: replayed, or ARCHIVE_INCOMPLETE (never moved aside)
        if not _legacy_problems(d):                  # the earlier writer's torn directory (recorded, if a key is held)
            quarantined.append(_quarantine(root, d, "an interrupted archive write: no archive.json (written last)"))
    if key is not None and root.is_dir():
        st = inventory_state(root)
        if st["status"] == INV_VALID and st["stale_head"]:     # behind after an interrupted write: from the inventory
            _write_head(root, key, st["head"])
    return {"restored": restored, "quarantined": quarantined, "resolved": resolved}


def replay(root: Path, *, invalidations: Path | None = None, recover_interrupted: bool = True,
           trust: Any = None, checkpoints: Any = "env") -> dict:
    """Replay every archive under ``root``. ``ok`` is False while any REGRESSION or INCOMPLETE archive exists.
    ``bound_positives`` counts the cases with PASS authority (the only ones that can be a REGRESSION); with none the
    gate is ``vacuous``. Interrupted writes (a staging directory, an older copy, a torn directory of the earlier
    writer) are recovered or quarantined first (:func:`recover`), never blocking; a ``run-*`` archive whose seal was
    removed or downgraded is never quarantined: it is ARCHIVE_INCOMPLETE and blocks (CP21 N2-07). CP21-03: ``ok`` is
    also False while the runner's archive inventory is not VALID (checkpoint 22 cold review C1-05: BOOTSTRAP too, until
    the owner's explicit :func:`first_bootstrap`), or any archive it committed is missing (``missing``, ARCHIVE_LOST).
    FEVALS-05: ``ok`` is also False while a NEW check refuses a bound positive (NEW_CHECK_REFUSES_BOUND_POSITIVE);
    ``trust`` (ReviewerTrust over the PROTECTED governance ref's reviewer register, or None) verifies the owner-signed
    invalidations, the only ones that release a blocking case.

    Checkpoint 22 review CP22-04: the archive root given is only where the replay starts. It replays EVERY archive
    root the runner's inventory names (each committed archive, and every ``run-*`` directory there, with each root's
    own head and lost-archive checks), so selecting, initializing, renaming or moving to another root can never drop a
    committed archive's regression. A root the inventory never named is ROOT_UNKNOWN (blocks: a new or empty root is
    never read as "no history"). ``roots`` reports each root with its counts; ``history`` is NO_HISTORY only while
    nothing was ever committed or retired (an owner-signed first bootstrap): never regression coverage.
    ``inventory.owner_authorized`` says whether the chain descends from an owner-signed root of trust and every owner
    operation in it is signed (:func:`owner_authority`, against ``trust``): the gate pass requires it.

    cp23 fix wave 2 (F-EVALS-01 R1/R2/R3): ``inventory.checkpoint`` is the chain checked against the owner-signed
    chain-head checkpoints ``checkpoints`` (the governance ref's list, ``replay_gate.governance_checkpoints``; None:
    absent; default: the list named by ``$ASMH_ARCHIVE_CHECKPOINTS``, never a file inside the checkout) by
    :func:`asmh.evals.replay_gate.archive_checkpoint_status`: the gate pass requires it ``ok``."""
    from asmh.evals import replay_gate as RG
    if isinstance(checkpoints, str) and checkpoints == "env":
        checkpoints, _probs = RG.governance_checkpoints(os.environ.get(RG.CHECKPOINTS_ENV), checkout=_REPO)
    inv = load_invalidations(invalidations)
    root = Path(root)
    with _inventory_lock():                        # CP21-03: no archive write interleaves with recovery and reading
        rec = recover(root) if recover_interrupted else {"restored": [], "quarantined": [], "resolved": []}
        key = key_state(root)                      # N3-03: KEY_LOST blocks (never every case UNCONFIRMED)
        st = inventory_state(root)                 # CP21-03: what this runner committed, and where
        # the verified chain (MAC, hash chain), also when this root's head or the witness disagrees with it: every
        # root it names is replayed whatever the root given
        entries = st["_inv"]["entries"] if "_inv" in st else []
        known = _known_roots(entries)
        root_problems = []
        if known and st["root"] not in known:
            root_problems.append({"root": root.name, "classification": ROOT_UNKNOWN, "problems": [
                f"{ROOT_UNKNOWN}: the runner's archive inventory never named this archive root (a new, empty, renamed, "
                f"moved or linked root is never read as no history); the inventory names {len(known)} root(s), all "
                "replayed here; the owner migrates a root with replay_checks.py --migrate-root"]})
        roots = [(root, st)] + [(Path(r), None) for r in known if r != st["root"]]
        runs, incomplete, lost, per_root = [], [], [], []
        for n, (r, rst) in enumerate(roots):
            if n and recover_interrupted and r.is_dir():
                o = recover(r)
                for k in ("restored", "quarantined", "resolved"):
                    rec[k] = list(rec.get(k) or ()) + list(o.get(k) or ())
            rst = rst if rst is not None else inventory_state(r)
            row = {"root": r.name, "id": _rid_digest(_root_id(r))[:23], "requested": n == 0,
                   "inventory": rst["status"], "committed": len(rst["committed"]), "archives": 0, "tests": 0,
                   "bound_positives": 0, "blocking": 0, "missing": 0, "incomplete": 0}
            if n and rst["status"] != INV_VALID:   # another root's own head disagrees (copied, rolled back)
                incomplete.append({"archive": "(archive root)", "root": r.name, "classification": INCOMPLETE,
                                   "problems": [f"the archive root is {rst['status']}: {p}" for p in rst["problems"]]})
                row["incomplete"] += 1
            for d in (sorted(r.glob("run-*")) if r.is_dir() else ()):
                if not d.is_dir():
                    continue
                probs = archive_problems(d)
                if probs:                          # another root's entries name it (the given root's: as before)
                    incomplete.append({"archive": d.name, **({"root": r.name} if n else {}),
                                       "classification": INCOMPLETE, "problems": probs})
                    row["incomplete"] += 1
                    continue
                x = replay_archive(load(d), inv, trust)
                x["root"] = r.name
                for t in x["tests"]:
                    t["root"] = r.name
                runs.append(x)
                row["archives"] += 1
                row["tests"] += len(x["tests"])
                row["bound_positives"] += sum(1 for t in x["tests"] if t.get("evidence_authority") == "PASS")
                row["blocking"] += len(x["false_refusals"])
            if rst["status"] == INV_VALID:
                m = _expected_problems(rst, r)
                lost += m
                row["missing"] = len(m)
            per_root.append(row)
        authority_chain = owner_authority(entries, trust) if entries else {
            "authorized": False, "problems": [f"the archive inventory is {st['status']}"], "root_of_trust": None,
            "root_of_trust_current": False}
        history = (HISTORY if _has_history(entries) else NO_HISTORY) if entries else None
        ckey, _why = _seal_key(create=False)
        checkpoint = RG.archive_checkpoint_status(
            checkpoints, entries if st["status"] == INV_VALID else [], runner=runner_binding(),
            root=_rid_digest(st["root"]), key_id=_key_id(ckey) if ckey else None, trust=trust)
    false = [x for r in runs for x in r["false_refusals"]]
    cases = [x for r in runs for x in r["tests"]]
    authority = {k: sum(1 for x in cases if x.get("evidence_authority") == k) for k in AUTHORITY}
    seals: dict[str, int] = {}
    for r in runs:
        seals[r.get("seal") or UNSEALED] = seals.get(r.get("seal") or UNSEALED, 0) + 1
    inventory = {"status": st["status"], "problems": list(st["problems"]), "head": st["head"],
                 "committed": len(st["committed"]), "retired": len(st["retired"]),
                 "other_roots": len(st["other_roots"]), "bootstrap": st["status"] == INV_BOOTSTRAP,
                 "resolved": list(rec.get("resolved") or ()), "roots": len(known),
                 "owner_authorized": authority_chain["authorized"],
                 "authorization_problems": authority_chain["problems"],
                 "root_of_trust": authority_chain["root_of_trust"],
                 "root_of_trust_current": authority_chain["root_of_trust_current"], "checkpoint": checkpoint}
    return {"archives": len(runs), "tests": len(cases),
            "ok": not false and not incomplete and key["status"] != KEY_LOST and st["status"] in INVENTORY_OK
            and not lost and not root_problems,    # C1-05: BOOTSTRAP is not ok; CP22-04: nor an unknown root
            "archive_root": str(root),             # CP23-06: the root replayed (the gate pass binds it)
            "key": key, "inventory": inventory, "missing": lost, "root_problems": root_problems,
            "roots": per_root, "history": history,
            "bound_positives": authority["PASS"], "authority": authority, "vacuous": authority["PASS"] == 0,
            "seals": seals, "false_refusals": false, "incomplete": incomplete, "quarantined": rec["quarantined"],
            "restored": rec["restored"], "refusals": [x for r in runs for x in r["refusals"]], "runs": runs}


def public_summary(r: Mapping) -> dict:
    """What may be printed (a public job log): no test body, no analysis detail (it can quote test code), no key."""
    keep = ("run", "handle", "obligation", "criterion", "then", "now", "verified_obligation", "bound_positive",
            "gate_bound_positive", "evidence_authority", "classification", "refused_by")
    return {"archives": r["archives"], "tests": r["tests"], "ok": r["ok"], "incomplete": r["incomplete"],
            "key": dict(r.get("key") or {}), "inventory": dict(r.get("inventory") or {}),
            "missing": list(r.get("missing") or ()), "root_problems": list(r.get("root_problems") or ()),
            "roots": list(r.get("roots") or ()), "history": r.get("history"),
            "bound_positives": r.get("bound_positives", 0), "authority": r.get("authority") or {},
            "vacuous": r.get("vacuous", True), "seals": r.get("seals") or {},
            "quarantined": list(r.get("quarantined") or ()), "restored": list(r.get("restored") or ()),
            "regressions": [{k: x[k] for k in keep} for x in r["false_refusals"]],
            "other_refusals": [{k: x[k] for k in keep} for x in r["refusals"] if x not in r["false_refusals"]]}


def write_private_report(root: Path, r: Mapping) -> Path:
    """The full replay (details included) in a 0600 file under the private archive root."""
    f = Path(root) / "replay-report.json"
    _write(f, json.dumps(r, indent=1, sort_keys=True, default=_plain))
    return f


__all__ = ["HISTORY", "NO_HISTORY", "ROOT_UNKNOWN", "adopt_inventory", "migrate_root", "owner_authority",
           "entry_authorization_problems", "AUTHORIZED_OP_OF_ENTRY", "BINDING_UNREADABLE",
           "owner_op_request", "runner_binding",
           "ARCHIVE_LOST", "AUTHORITY", "BLOCKING", "BOOTSTRAP_UNCONFIRMED", "FORMAT",
           "NEW_CHECK_REFUSES_BOUND_POSITIVE", "INVENTORY", "INVENTORY_HEAD", "KEY_LOST",
           "LEGACY_FORMATS",
           "LEGACY_MANIFEST", "INCOMPLETE", "INVALIDATIONS_FORMAT", "RETIRED_KEYS", "SEAL_KEY_ENV", "InventoryError",
           "LegacyManifestError", "SealKeyError", "VACUOUS", "archive_problems", "inventory_path", "inventory_state",
           "key_state", "legacy_manifest", "load", "load_invalidations", "public_summary", "record_inventory",
           "record_legacy", "recover", "replay", "replay_archive", "retire_archive", "retire_key", "retired_keys",
           "seal_key_path", "seal_status", "sealed_history", "first_bootstrap", "witness_path", "write_archive",
           "write_log_anchor_entry", "write_private_report"]


# ------------------------------------------- CR-0070: the event-log anchor under the owner's archive chain checkpoint
# The trial store's log anchor and its witness (asmh.core.log_anchor) are MACed with keys the runner's OS account
# holds, so that account can roll back the store, the anchor and the witness together and every local check still
# passes. The run archive's inventory chain is checkpointed by the owner on the protected governance ref, outside
# runner authority (asmh.evals.replay_gate). Each archive's ``prepare`` entry carries the anchor summary of its store;
# a resume compares its local anchor with the latest summary under the owner's signed head
# (asmh.evals.trial_resume.anchor_rollback_problems): a store behind it was rolled back and is refused.
LOG_ANCHOR_FIELDS = ("store_id", "generation", "digest")


def log_anchor_summary(anchor: Any) -> dict | None:
    """{store_id, generation, digest} of a VALID log anchor (``digest``: its witness's inventory digest); None when
    the anchor is absent or does not verify."""
    st = anchor.state()
    w = st.witness or {}
    if st.status != "VALID" or not isinstance(st.generation, int) or not isinstance(w.get("digest"), str):
        return None
    return {"store_id": str(anchor.store_id), "generation": int(st.generation), "digest": str(w["digest"])}


def _log_anchor_entry(summary: Mapping | None) -> dict:
    if summary is None:
        return {}
    ok = isinstance(summary, Mapping) and set(summary) == set(LOG_ANCHOR_FIELDS) \
        and isinstance(summary.get("store_id"), str) and summary["store_id"] \
        and isinstance(summary.get("generation"), int) and not isinstance(summary.get("generation"), bool) \
        and summary["generation"] >= 1 and isinstance(summary.get("digest"), str) and summary["digest"]
    if not ok:
        raise ValueError("a run archive's log anchor is {store_id, generation >= 1, digest} (log_anchor_summary)")
    return {"log_anchor": {k: summary[k] for k in LOG_ANCHOR_FIELDS}}


def anchors_under(entries: list, signed_seq: int, store_id: str) -> dict | None:
    """The latest log anchor summary of ``store_id`` that a COMMITTED archive recorded at or before the chain position
    ``signed_seq`` (the owner's signed head): the ``prepare`` entry's summary, counted once its ``commit`` (or a
    recovery commit of the same run and digest) is also inside the signed prefix."""
    prepared: dict = {}
    latest = None
    for e in entries[:signed_seq + 1]:
        op = e.get("op")
        if op == "prepare" and isinstance(e.get("log_anchor"), Mapping):
            prepared[(e.get("run"), e.get("digest"))] = e["log_anchor"]
        elif op == "anchor" and isinstance(e.get("log_anchor"), Mapping):
            # CR-0072: an encrypted store's run is never archived (Fcold-05); its anchor is one inventory entry
            if e["log_anchor"].get("store_id") == store_id:
                latest = dict(e["log_anchor"])
        elif op == "late_anchor" and isinstance(e.get("log_anchor"), Mapping):
            # CR-0094: what the owner signed for a killed generation holds for the store as it was stated, to its last event
            if e["log_anchor"].get("store_id") == store_id:
                latest = {**e["log_anchor"], "store_head": dict(e.get("store_head") or {})}
        elif op == "commit":
            a = prepared.get((e.get("run"), e.get("digest")))
            if a is not None and a.get("store_id") == store_id:
                latest = dict(a)
    return latest


def recorded_log_anchor(store_id: str) -> dict | None:
    """The newest log anchor summary of ``store_id`` in this runner's archive inventory, signed by the owner or not yet; None when
    there is none, and when the inventory cannot be read or does not verify (then nothing counts as recorded)."""
    key, _why = _seal_key(create=False)
    if key is None:
        return None
    with _inventory_lock():
        inv = _read_inventory(key)
    return anchors_under(list(inv["entries"]), len(inv["entries"]) - 1, store_id) if inv["status"] == "VALID" else None


def checkpointed_log_anchor(root: Path, store_id: str, *, checkpoints: Any, trust: Any) -> tuple[dict | None, list]:
    """(summary, problems): the latest anchor summary of ``store_id`` under the owner's latest VALID archive chain
    checkpoint of this runner and ``root``. Problems when the inventory is not VALID or the chain is not anchored by a
    current owner checkpoint (asmh.evals.replay_gate.archive_checkpoint_status): then nothing is trusted."""
    from asmh.evals import replay_gate as RG
    root = Path(root)
    key, why = _seal_key(create=False)
    if key is None:
        return None, [f"no usable seal key: {why}"]
    with _inventory_lock():
        st = inventory_state(root)
        if st["status"] != INV_VALID:
            return None, [f"the archive inventory is {st['status']}: " + "; ".join(st["problems"])]
        entries = list(st["_inv"]["entries"])
    status = RG.archive_checkpoint_status(checkpoints, entries, runner=runner_binding(),
                                          root=_rid_digest(_root_id(root)), key_id=_key_id(key), trust=trust)
    if not status["ok"]:
        return None, list(status["problems"])
    signed = anchors_under(entries, int(status["head"]["seq"]), store_id)
    newest = anchors_under(entries, len(entries) - 1, store_id)
    if newest is not None and newest != signed:
        # CR-0070 clause 4: the owner checkpoints the head that holds the PREVIOUS generation's archive before each
        # resume; a later archive of this store in the unsigned tail would leave that generation unwitnessed
        return None, [f"ANCHOR_NOT_CHECKPOINTED: an archive of store {store_id!r} (anchor generation "
                      f"{newest.get('generation')}) lies after the owner's signed head; the owner checkpoints the "
                      "current chain head before this resume"]
    return signed, []
