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
  CORRECT_REJECTION   the invalidation list names the test as defective: refusing it now is right;
  STRENGTHENED        only checks the archived analysis did not have refuse it (a new or stricter check): listed;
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

Only a PASS case can be a REGRESSION; every other refusal stays listed (UNCONFIRMED / CORRECT_REJECTION / STRENGTHENED
/ STILL_REFUSED as above). Nothing is inferred from the whole-suite digest or the free-text ``result.details``.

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
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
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
_RUN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_REPO = Path(__file__).resolve().parents[2]
INVALIDATIONS_FORMAT = "asmh-replay-invalidations/1"
FILES = ("archive.json", "projections.jsonl", "protected-tests.json", "evidence.json")
LEGACY_FILES = ("archive.json", "projections.jsonl", "protected-tests.json")
BLOCKING = ("REGRESSION",)
INCOMPLETE = "ARCHIVE_INCOMPLETE"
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
    """This runner has sealed something under ``root``: a legacy manifest or retired-keys record exists, or a ``run-*``
    directory holds a seal or declares the sealed format. Then a missing or unusable key is KEY_LOST (blocks) and an
    unverifiable seal is FOREIGN_KEY (blocks) unless the owner retired it."""
    root = Path(root)
    if os.path.lexists(root / LEGACY_MANIFEST) or os.path.lexists(root / RETIRED_KEYS):
        return True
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
    out: dict[str, dict] = {}
    for d in sorted(root.glob("run-*")):
        if not d.is_dir():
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


def retire_key(root: Path, *, write: bool = False) -> dict:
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
    out = {"archives": archives, "new_key": new_key, "written": False}
    if not write or not (archives or new_key):        # a lost key is replaced even when nothing is listed
        return out
    if new_key:
        key, why = _seal_key(create=True)
        if key is None:
            raise SealKeyError(why)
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


# --------------------------------------------------------------------------------------------- write an archive
def write_archive(root: Path, run: str, store: Any, project_id: str, protected: Any, controller: Mapping, *,
                  evidence_store: Any = None) -> Path:
    """Archive one run's committed state under ``root/run-<run>`` (replaced if it exists). Returns the directory.
    ``evidence_store``: B's signed evidence store of the project, whose revocations are archived with the run
    (CP19-04: revoked evidence never makes a positive replay case). CP21 P2-5: assembled in a staging directory,
    every file written atomically and durably, sealed last (the commit point), then renamed into place."""
    run = str(run)
    if not _RUN.fullmatch(run):
        raise ValueError("a run archive name is letters, digits, '.', '_' or '-'")
    first_key = not _key_held()
    # N3-03: never a silent new key over archives the lost one sealed (KEY_LOST)
    key, why = _seal_key(create=True, lost=first_key and sealed_history(Path(root)))
    if key is None:
        raise SealKeyError(why)
    root = _private_dir(Path(root))
    if first_key and not os.path.lexists(root / LEGACY_MANIFEST):
        # CP21 N2-07: this runner's first key. Every unsealed archive here predates the seal: recorded once, sealed.
        try:
            _write_legacy_manifest(root, _unsealed_legacy(root), key)
        except LegacyManifestError:                  # recorded concurrently: that one stands
            pass
    stage = _private_dir(root / f"{STAGING}{run}-{secrets.token_hex(4)}", new=True)
    try:
        _fill(stage, run, store, project_id, protected, controller, evidence_store)
        _seal(stage, run, key)                       # commit point: an unsealed directory is never replayed
        _fsync_dir(stage)
        return _install(root, stage, run)
    except Exception:                                # an orderly failure leaves nothing; a crash leaves the stage
        shutil.rmtree(stage, ignore_errors=True)
        raise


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
    ev.update(_test_bindings(store, project_id, ev["records"]))
    _write(d / "evidence.json", json.dumps(ev, indent=1, sort_keys=True, default=_plain))
    _write(d / "archive.json", json.dumps({"format": FORMAT, "run": run, "project_id": project_id,
                                           "projections": len(rows), "protected_tests": len(tests),
                                           "revoked_evidence": revoked,
                                           "expected": {"files": list(FILES), "projections": len(rows),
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
        self.store = type("_Events", (), {"iter_events": staticmethod(lambda: iter(events))})()


def _test_bindings(store: Any, project_id: str, records: Mapping[str, Any]) -> dict:
    """D's direct binding of every archived (verified) evidence record to the exact protected tests its attempt ran
    (``evidence_tests``): {attempt_id, obligation_id, tests [{handle, test_digest, outcome}], suite, problems} per
    evidence id. Handles and digests only. A binding that cannot be read is recorded with that problem (never
    dropped, never inferred): the replay treats it as unconfirmed."""
    from asmh.core.api import thaw
    from asmh.verify.api import evidence_tests
    out: dict[str, dict] = {}
    try:
        engine = _EventLog(store) if records else None
    except Exception as e:                           # noqa: BLE001 - no event log: every binding unconfirmed
        engine, why = None, f"the run's event log is unreadable ({type(e).__name__})"
    for eid, rec in records.items():
        if engine is None:
            out[eid] = {"attempt_id": None, "obligation_id": (rec or {}).get("obligation_id"), "tests": [],
                        "suite": {}, "problems": [why]}
            continue
        try:
            b = evidence_tests(engine, project_id, thaw(rec))
        except Exception as e:                       # noqa: BLE001 - recorded as a problem, never as a binding
            b = {"attempt_id": None, "obligation_id": (rec or {}).get("obligation_id"), "tests": [], "suite": {},
                 "problems": [f"the test binding could not be read ({type(e).__name__})"]}
        out[eid] = {k: thaw(b.get(k)) for k in BINDING_KEYS}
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


def _criteria(rows: list[dict]) -> dict[str, dict]:
    out = {}
    for r in rows:
        if r["type"] == "requirement" and r["state"] == "APPROVED":
            for c in r["data"].get("acceptance_criteria") or ():
                out[c["id"]] = {k: c.get(k) for k in ("given", "when", "then")}
    return out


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
    ref}. Missing file: no invalidation."""
    if path is None or not Path(path).is_file():
        return []
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if d.get("format") != INVALIDATIONS_FORMAT:
        raise ValueError(f"{path}: not a replay invalidation list")
    return [dict(e) for e in d.get("entries") or ()]


def _invalidated(inv: Iterable[Mapping], run: str, case: Mapping) -> list[Mapping]:
    hits = []
    for e in inv:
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


def replay_archive(a: Mapping, invalidations: Iterable[Mapping] = ()) -> dict:
    """The current analysis of every archived protected test of one run (no model call), each case bound to its test
    digest, requirement version, candidate and evidence, and every refusal classified (see the module text)."""
    from asmh.req.api import criterion_facets
    from asmh.verify.api import analyse_test as analyse
    inv = list(invalidations)
    comp = _design(a["rows"])
    crits = _criteria(a["rows"])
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
                "verified_obligation": ob_id in verified}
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
        hits = _invalidated(inv, a["run"], case)
        if hits:
            excluded.append("invalidated: " + "; ".join(f"{h.get('ref')}: {h.get('reason')}" for h in hits))
        case["evidence_authority"] = "EXCLUDED" if excluded else "UNCONFIRMED" if unbound or auth != "PASS" else "PASS"
        case["bound_positive"] = case["evidence_authority"] == "PASS"
        case["unbound"] = excluded + unbound
        ob, crit = obligations.get(ob_id), crits.get(rec.get("criterion"))
        if ob is None or crit is None:
            case.update(now=None, refused_by=[], classification="NOT_REPLAYABLE",
                        why="obligation or criterion not in the run's accepted design/requirements")
            out.append(case)
            continue
        fac = criterion_facets(crit)
        pol = next((p for p in ("REFUSAL", "ERROR", "LIMIT") if p in (fac.get("polarity") or ())), None)
        r = analyse(rec, t["body"].encode("utf-8"), ob, comp, criteria_texts=crits,
                    values=list(fac.get("then_values") or ()), polarity=pol)
        refused_by = sorted(k for k, c in r["checks"].items() if c.get("ok") is False)
        case.update(now=r["ok"], refused_by=refused_by,
                    why="; ".join(f"{k}: {r['checks'][k]['detail']}" for k in refused_by))
        then_checks = then.get("checks") or {}
        if r["ok"]:
            case["classification"] = "ACCEPTED"
        elif any(h.get("defective_test") for h in hits):
            case["classification"] = "CORRECT_REJECTION"
        elif then.get("ok") is False:
            case["classification"] = "STILL_REFUSED"
        elif all(k not in then_checks for k in refused_by):
            case["classification"] = "STRENGTHENED"
        elif case["bound_positive"] and any((then_checks.get(k) or {}).get("ok") is not False for k in refused_by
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
    except (ValueError, AttributeError) as e:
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
    try:
        a = load(d)
    except (ValueError, KeyError, json.JSONDecodeError) as e:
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
    restored, quarantined = [], []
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
    return {"restored": restored, "quarantined": quarantined}


def replay(root: Path, *, invalidations: Path | None = None, recover_interrupted: bool = True) -> dict:
    """Replay every archive under ``root``. ``ok`` is False while any REGRESSION or INCOMPLETE archive exists.
    ``bound_positives`` counts the cases with PASS authority (the only ones that can be a REGRESSION); with none the
    gate is ``vacuous``. Interrupted writes (a staging directory, an older copy, a torn directory of the earlier
    writer) are recovered or quarantined first (:func:`recover`), never blocking; a ``run-*`` archive whose seal was
    removed or downgraded is never quarantined: it is ARCHIVE_INCOMPLETE and blocks (CP21 N2-07)."""
    inv = load_invalidations(invalidations)
    rec = recover(root) if recover_interrupted else {"restored": [], "quarantined": []}
    key = key_state(root)                          # N3-03: KEY_LOST blocks (never every case UNCONFIRMED)
    runs, incomplete = [], []
    for d in sorted(Path(root).glob("run-*")):
        if not d.is_dir():
            continue
        probs = archive_problems(d)
        if probs:
            incomplete.append({"archive": d.name, "classification": INCOMPLETE, "problems": probs})
            continue
        runs.append(replay_archive(load(d), inv))
    false = [x for r in runs for x in r["false_refusals"]]
    cases = [x for r in runs for x in r["tests"]]
    authority = {k: sum(1 for x in cases if x.get("evidence_authority") == k) for k in AUTHORITY}
    seals: dict[str, int] = {}
    for r in runs:
        seals[r.get("seal") or UNSEALED] = seals.get(r.get("seal") or UNSEALED, 0) + 1
    return {"archives": len(runs), "tests": len(cases),
            "ok": not false and not incomplete and key["status"] != KEY_LOST, "key": key,
            "bound_positives": authority["PASS"], "authority": authority, "vacuous": authority["PASS"] == 0,
            "seals": seals, "false_refusals": false, "incomplete": incomplete, "quarantined": rec["quarantined"],
            "restored": rec["restored"], "refusals": [x for r in runs for x in r["refusals"]], "runs": runs}


def public_summary(r: Mapping) -> dict:
    """What may be printed (a public job log): no test body, no analysis detail (it can quote test code), no key."""
    keep = ("run", "handle", "obligation", "criterion", "then", "now", "verified_obligation", "bound_positive",
            "evidence_authority", "classification", "refused_by")
    return {"archives": r["archives"], "tests": r["tests"], "ok": r["ok"], "incomplete": r["incomplete"],
            "key": dict(r.get("key") or {}),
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


__all__ = ["AUTHORITY", "FORMAT", "KEY_LOST", "LEGACY_FORMATS", "LEGACY_MANIFEST", "INCOMPLETE", "INVALIDATIONS_FORMAT",
           "RETIRED_KEYS", "SEAL_KEY_ENV", "LegacyManifestError", "SealKeyError", "VACUOUS", "archive_problems",
           "key_state", "legacy_manifest", "load", "load_invalidations", "public_summary", "record_legacy", "recover",
           "replay", "replay_archive", "retire_key", "retired_keys", "seal_key_path", "seal_status", "sealed_history",
           "write_archive", "write_private_report"]
