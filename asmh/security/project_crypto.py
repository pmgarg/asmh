"""Per-project envelope encryption at the control plane's content boundary (cp23 B1, Fpolicy-05 owner decision
2026-12-18: per-project encryption is a mandatory PHASE 1 requirement; NFR-PR-01/02/04/07, LLD C19, S1.13.1/S1.13.4).

`ProjectCipher(kms)` seals project content with the project's CONTENT KEY: one AES-256 data key per project, held
by the KMS only wrapped by the project's key-encryption key (`Kms.project_content_key`). Every sealed value is
AES-256-GCM with a fresh 96-bit nonce; its associated data binds

* a clear header (format version, algorithm, project id, key id): the key id is a one-way commitment to the content
  key, so a value sealed under another KMS's key (a swapped or rolled-back key file) is refused by name;
* the project the caller EXPECTS (from the store's own clear metadata, e.g. the event's project or the evidence
  store's bound project): a value of another project presented as this one is refused;
* the record identity the caller supplies (store, kind, ids, version, sequence): a value moved to another record or
  replayed into a later version of the same record does not authenticate.

SCOPES (SEC-01, NFR-PR-02). A value may name a scope `<data class>/<epoch>` in its clear header; it is then sealed under that
scope's own key (`Kms.scope_key`, wrapped by the project's key like the content key). A retention period ends by destroying
one scope's key, everywhere, so what it sealed is gone from the stores and from every backup while the rest of the project
stays. The scope is part of the associated data: a value cannot be moved to another scope or lose its own. A value without a
scope (written before there were any) is under the project's content key and ends only with the whole project. Epochs:

* `d<YYYY-MM-DD>`: the UTC day of writing. Artifacts, evidence, logs and stored answers, and in a project's event log and the state
  derived from it every record of a class that is not in STATE_CLASSES (prompt traces, memory, test data): it ends with its period,
  also while the project is in use. A record that is written again is under the day of its newest version.
* `state-<n>`: the records of STATE_CLASSES in a project's log and state: its specification and its audit trail, which every decision
  of the project rests on as long as it goes on. One key per class; its period counts from the project's last event. n grows
  when a project goes on after such a scope was destroyed. What is kept beyond its period because of that is reported
  (`retention_scan.in_use_beyond`), never silently.

UNDATED (V-ZB-03). The day of writing is the machine's word. While that may not be believed (`Kms.clock_check`), a scope that is written to
is noted as undated in the KMS and in every custodian copy, and its period counts from the first look with a right clock, whatever its
name says. So is everything this process sealed before the clock was moved under it (`machine_clock.clock_offset`). Nothing more is
written under a name whose period began that way: the day gets a second name, `d<YYYY-MM-DD>-2` (`day_scope`).

A scope is EXPIRED only because the plane's hash-chained log says so (`expire`, filled by the control plane) or, for a KMS restored
from the custodian's sealed copy, because that copy does (`trust_destroyed`). A scope key that is missing for no recorded
reason is LOST: an error, never "expired".

Who stores what in clear: ids, digests, versions, sequence numbers, timestamps, data classes and project ids (the
metadata the stores index and the hash chain links). Requirement text, prompts, artifact bodies, evidence payloads and
projection data are sealed.

Key status is the KMS's: REVOKED (reads and writes refused until reinstated), SHREDDED (the project's KEK and every
data key it wraps are destroyed in the KMS, its snapshots and its custodian backups: every copy of the ciphertext,
in stores and backups, is unrecoverable), MISSING (a project key or content key the KMS once registered is gone, or a
key id does not match: never re-minted silently). `block(project, status)` additionally pins a status the plane
recorded in its hash-chained log, so a KMS file rolled back to before a revocation or shred cannot reopen the content
through the plane.

`SealedLog` is the plane's per-project log file: every line is one sealed record, appended under the project key.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import logging
import os
import re
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, canonical_json, line_log, listing
from asmh.security.machine_clock import CLOCK_JUMP_S, clock_offset
from asmh.security.privacy import DEFAULT_RETENTION_DAYS, KeyUnavailable, Kms, scope_record

log = logging.getLogger("asmh.security")

MAGIC = b"ASMHPE1\0"
_LINE_START = base64.b64encode(MAGIC)[:len(MAGIC) * 8 // 6]             # how every line of a sealed log begins
SEALED = "asmh_sealed"                    # the marker key of a sealed JSON value
VERSION = "v1"
ALG = "A256GCM"


STATE_CLASSES = frozenset({"SPEC", "EVIDENCE_AUDIT"})      # module doc: kept as long as the project goes on
_EPOCH = re.compile(r"state-[1-9][0-9]*|d[0-9]{4}-[0-9]{2}-[0-9]{2}(-[2-9]|-[1-9][0-9]+)?")
_HEAD = 1024                              # base64 characters that always hold a sealed value's clear header


def scope_class(scope: str) -> str:
    return scope.split("/", 1)[0]


DAY_S = 86400.0


def _day_of(scope: str) -> float | None:
    epoch = scope.split("/", 1)[1]
    if epoch.startswith("state-"):
        return None
    if not _EPOCH.fullmatch(epoch):
        raise ValueError(f"no day: {epoch!r}")
    return datetime.strptime(epoch[:11], "d%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()


def scope_begins(scope: str, last_event: float | None) -> float | None:
    """When the retention period of a scope begins, in epoch seconds: the start of its day, so nothing written on that day is kept longer
    than the period, or the project's last event (None: no event)."""
    day = _day_of(scope)
    return last_event if day is None else day


def scope_due(scope: str, last_event: float | None, days: int) -> float | None:
    """From when the daily job ends a scope: a day before its period is over, so that it is over on time (NFR-PR-02 "within the
    configured period"), and never while its day still runs."""
    begin, day = scope_begins(scope, last_event), _day_of(scope)
    if begin is None:
        return None
    return max(begin + (days - 1) * DAY_S, begin + DAY_S if day is not None else begin)


def undated_due(scope: str, since: float | None, last_event: float | None, now: float, days: int) -> float | None:
    """`scope_due` for a scope that was written to while the time could not be believed (V-ZB-03): the day in its name says nothing. `since`:
    from when it counts (Kms.undated). A project's state counts from its last use after that, a use dated later than now not. None: not
    to be said yet."""
    if since is None:
        return None
    if _day_of(scope) is None and last_event is not None and last_event <= now:
        since = max(since, last_event)
    return since + (days - 1) * DAY_S


def list_digest(idents: Iterable[str]) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(sorted(set(idents)))).hexdigest()


class SealRefused(PolicyDenied):
    """A sealed value that does not open: wrong project, wrong record, wrong key or tampered (fail closed)."""


def is_sealed(value: Any) -> bool:
    return isinstance(value, Mapping) and value.get(SEALED) == VERSION and isinstance(value.get("blob"), str)


def is_sealed_bytes(blob: Any) -> bool:
    return isinstance(blob, (bytes, bytearray)) and bytes(blob[:len(MAGIC)]) == MAGIC


class ProjectCipher:
    def __init__(self, kms: Kms, *, trust_destroyed: bool = False):
        """`trust_destroyed`: `kms` was restored from the custodian's sealed copy, so its own note of a destroyed scope key counts."""
        self.kms, self.trust_destroyed = kms, trust_destroyed
        self._expired: set[tuple[str, str]] = set()
        self._lists: dict[tuple[str, str], dict[str, str] | None] = {}
        # the retention period in days of (project, data class): the control plane's configured ones
        self.days: Callable[[str, str], int] = lambda _project, tag: DEFAULT_RETENTION_DAYS[tag]
        # the time of writing, in epoch seconds, that names the day a value is sealed under: the retention period counts from it
        self.today: Callable[[], float] = kms.clock
        self._blocked: dict[str, str] = {}
        # V-ZB-02, V-ZB-05: whether the job of another trial ended a scope of what the trials share (the control plane's word)
        self.ended_elsewhere: Callable[[str, str], bool] = lambda _project, _scope: False
        self._asking = threading.local()
        self._sealed_here: set[tuple[str, str]] = set()
        self._offset: float | None = None
        self._looking = threading.local()          # the project whose owners this thread looks up (`before_shred`)
        self._lock = threading.Lock()
        # checkpoint 23 fix Fpolicy-05: the content key id each project's sealed content was last seen under (seeded
        # by the control plane from the state store's sealed headers, updated on every seal and open). The KMS is
        # never its own witness of which keys existed: a write that gets another key id records the key loss.
        self._seen: dict[tuple[str, str | None], str] = {}
        # checkpoint 23 fix Fpolicy-06: the composed boundary roots ({"evidence": ...}); None = not composed
        self.roots: Mapping[str, Any] | None = None
        # checkpoint 23 fix wave 2 (Fpolicy-08): the plane's sensitive-class gate, (data class) -> None or raises;
        # every store built with this cipher (artifact, evidence, sealed log) applies it
        self.sensitive_gate: Any = None

    def note_kid(self, project: str, kid: str, scope: str | None = None) -> None:
        if isinstance(project, str) and isinstance(kid, str) and kid:
            with self._lock:
                self._seen[(project, scope)] = kid

    # ------------------------------------------------------------------------------------------------ scopes
    def state_scope(self, project: str, data_class: Any) -> str | None:
        """The scope a record of the project's log and state is sealed in; None without a data class (content nothing classed)."""
        if data_class not in DEFAULT_RETENTION_DAYS:
            return None
        if data_class not in STATE_CLASSES:
            return self.day_scope(data_class, project)
        n = 1
        while (project, f"{data_class}/state-{n}") in self._expired:
            n += 1
        return f"{data_class}/state-{n}"

    def day_scope(self, data_class: str, project: str) -> str:
        """The scope of what is written now and kept as it is. V-XBB-01: a day that a wrong clock already used, and whose period has begun
        or is over, gets a second name (`-2`, `-3`): what is written now has a period of its own, and the old content's is not made longer."""
        day = f"{data_class}/d{datetime.fromtimestamp(self.today(), timezone.utc):%Y-%m-%d}"
        name, n = day, 1
        while self.kms.counts_already(project, name) or self.expired(project, name):
            n += 1
            name = f"{day}-{n}"
        return name

    def answer_scope(self, project: str) -> str:
        """The scope of a stored answer: a copy that may hold content of any class, so it goes with the shortest-lived one."""
        return self.day_scope(min((c for c in DEFAULT_RETENTION_DAYS if c != "CUSTOMER_DATA"), key=lambda c: (self.days(project, c), c)), project)

    def expire(self, project: str, scope: str, lists: Mapping[str, str] | None = None) -> None:
        """Withhold a scope whose destruction the plane's log records: no read, and no further write under it. `lists`: store -> the digest
        of the list of what the scope held there (`list_digest`), as the log records it."""
        with self._lock:
            self._expired.add((project, scope))
            self._lists[(project, scope)] = None if lists is None else dict(lists)

    def require_listed(self, project: str, scope: str, store: str, idents: Iterable[str]) -> None:
        """V-UB-03: the scope in a sealed header is only what whoever wrote the file says, and an expired scope opens nothing that could
        prove it. So everything a store holds under an expired scope must be exactly what the log lists for it. No list known (an older backup's stores in a drill): not checked here."""
        lists = self._lists.get((project, scope))
        if lists is not None and lists.get(store) != list_digest(idents):
            raise SealRefused(f"the {store} of {project} name {scope}, deleted at the end of its retention period, for other records than "
                              f"the ones the log lists as deleted: altered, refused")

    def unexpire(self, project: str, scope: str) -> None:
        with self._lock:
            self._expired.discard((project, scope))

    def expired_scopes(self) -> set[tuple[str, str]]:
        with self._lock:
            return set(self._expired)

    def expired(self, project: str, scope: str | None) -> bool:
        return scope is not None and ((project, scope) in self._expired or (
            self.trust_destroyed and self.kms.was_destroyed(scope_record(project, scope))))

    def scope_of(self, sealed: Any) -> str | None:
        """The scope a sealed value (bytes, or its JSON form) names in its header. Authenticated only once the value is opened."""
        if is_sealed(sealed):
            try:
                sealed = base64.b64decode(sealed["blob"][:_HEAD], validate=True)
            except ValueError as e:
                raise SealRefused("sealed value is not base64") from e
        elif not isinstance(sealed, (bytes, bytearray)):
            raise SealRefused("value is not sealed (no per-project envelope): refused")
        scope = self.header(bytes(sealed[:_HEAD])).get("scope")
        if scope is not None and not (isinstance(scope, str) and scope_class(scope) in DEFAULT_RETENTION_DAYS
                                      and _EPOCH.fullmatch(scope.partition("/")[2])):
            raise SealRefused(f"sealed header names no scope: {scope!r}")
        return scope

    def value_readable(self, project: str, sealed: Any) -> bool:
        """False when the value is withheld: its project's key is revoked or shredded, or its scope is expired."""
        return self.readable(project) and not self.expired(project, self.scope_of(sealed))

    def without_content(self, sealed: Mapping[str, Any]) -> dict[str, Any]:
        """A sealed JSON value reduced to its clear header: what a store keeps in place of deleted content."""
        blob = base64.b64decode(sealed["blob"])
        return {**sealed, "blob": base64.b64encode(blob[:self.header(blob)["_end"]]).decode("ascii")}

    # ---------------------------------------------------------------------------------------------- key status
    def block(self, project: str, status: str) -> None:
        """Pin REVOKED or SHREDDED for `project` (from the plane's hash-chained record), whatever the KMS file says."""
        if status not in ("REVOKED", "SHREDDED"):
            raise ValidationError(f"not a blocking key status: {status!r}")
        with self._lock:
            if self._blocked.get(project) != "SHREDDED":
                self._blocked[project] = status

    def unblock(self, project: str) -> None:
        with self._lock:
            if self._blocked.get(project) == "REVOKED":
                del self._blocked[project]

    def _pin(self, project: str) -> str | None:
        pinned = self._blocked.get(project)
        return None if pinned == "SHREDDED" and getattr(self._looking, "project", None) == project else pinned

    @contextmanager
    def before_shred(self, project: str) -> Iterator[None]:
        """V-ZD-05: while a shred is ordered and its key is still there, this thread can read whose project it is, before anything is
        destroyed. The KMS's own status counts as ever: a revoked or destroyed key opens nothing."""
        self._looking.project = project
        try:
            yield
        finally:
            self._looking.project = None

    def status(self, project: str) -> str | None:
        return self._pin(project) or self.kms.project_status(project)

    def readable(self, project: str) -> bool:
        """False for a REVOKED or SHREDDED project (its content is withheld, never served), and for one that this process's key session is
        not for (another trial's, on the shared volume)."""
        return self.kms.serves(project) and self.status(project) not in ("REVOKED", "SHREDDED")

    def _key(self, project: str, scope: str | None = None, *, create: bool) -> tuple[bytes, str]:
        if not isinstance(project, str) or not project:
            raise ValidationError("project content is sealed under a project id")
        pinned = self._pin(project)
        if pinned == "SHREDDED":
            raise KeyUnavailable(f"project {project}'s key was crypto-shredded: its content is unrecoverable",
                                 status="SHREDDED")
        if pinned == "REVOKED":
            raise KeyUnavailable(f"project {project}'s key is revoked: reads and writes are refused", status="REVOKED")
        if self.expired(project, scope):
            raise KeyUnavailable(f"content of {project} ({scope}) was deleted at the end of its retention period: its key is "
                                 f"destroyed", status="EXPIRED")
        unknown = create and self.kms.project_status(project) is None      # the KMS holds nothing of this project: a new one, or a loss
        if scope is None:
            key, kid = self.kms.project_content_key(project, create=create)
        else:
            try:
                key, kid = self.kms.scope_key(project, scope, create=create)
            except KeyUnavailable as e:
                if e.key_status not in ("DESTROYED", "MISSING"):
                    raise
                if self._ended_elsewhere(project, scope):
                    raise KeyUnavailable(f"content of {project} ({scope}) was deleted at the end of its retention period by another trial's "
                                         "job: its key is destroyed", status="EXPIRED") from e
                said = " The KMS file says it was destroyed, but the plane's log records no such deletion." \
                    if e.key_status == "DESTROYED" else ""
                self.kms.record_key_loss(project, f"key of {scope}")
                raise KeyUnavailable(f"the key of {scope} of project {project} is lost: recover the KMS from its custodian copy."
                                     + said, status="LOST") from e
        seen = self._seen.get((project, scope))
        if seen is not None and seen != kid:
            # the plane sealed this project's content under `seen` and the KMS now hands out another key (minted over
            # a KMS rolled back to before the project was keyed, or swapped): recorded, never silent (Fpolicy-05)
            self.kms.record_key_loss(project, f"content key {seen} (the plane's sealed content names it; the KMS "
                                              f"no longer holds it)")
        elif unknown:
            self._note_lost_keys(project)
        if create:
            self.note_kid(project, kid, scope)
        return key, kid

    def _ended_elsewhere(self, project: str, scope: str) -> bool:
        """Asked at most once at a time: the plane reads its own sealed records for the answer."""
        if getattr(self._asking, "now", False):
            return False
        self._asking.now = True
        try:
            return self.ended_elsewhere(project, scope)
        finally:
            self._asking.now = False

    def _note_lost_keys(self, project: str) -> None:
        """The KMS did not know a project that the plane sealed content of, and gave it a key just now. The write may be the first one of
        a new day or class, whose own key was never seen, so every key that was seen is looked for (the custodian may have given it back)."""
        with self._lock:
            seen = {s: kid for (p, s), kid in self._seen.items() if p == project and (project, s) not in self._expired}
        for s, kid in seen.items():
            try:
                now = (self.kms.project_content_key(project, create=False) if s is None else self.kms.scope_key(project, s, create=False))[1]
            except KeyUnavailable:
                now = None
            if now != kid:
                self.kms.record_key_loss(project, f"content key {kid} (the plane's sealed content names it; the KMS no longer holds it)")

    def _date(self, project: str, scope: str) -> None:
        """V-ZB-03: before something is sealed under `scope`: whether the day may be believed (module doc)."""
        if self.kms.clock_check is None:
            return
        self.look_at_clock()
        with self._lock:
            self._sealed_here.add((project, scope))
        if self.kms.clock_check() is not None:
            self.kms.note_undated(project, scope)

    def look_at_clock(self) -> None:
        """When the machine's clock was moved since the last look, everything this process sealed so far is undated."""
        offset = clock_offset()
        with self._lock:
            moved = 0.0 if self._offset is None else offset - self._offset
            self._offset, sealed = offset, sorted(self._sealed_here) if abs(moved) > CLOCK_JUMP_S else []
        for project, scope in sealed:
            self.kms.note_undated(project, scope)
        if sealed:
            log.warning("the machine's clock was moved by %.0f s: the retention period of what was written before counts from now", moved)

    def ensure_key(self, project: str, scope: str | None) -> None:
        """Make the key exist now (before the custodian's copy is taken, for what is sealed right after it)."""
        self._key(project, scope, create=True)

    # ------------------------------------------------------------------------------------------------- bytes
    @staticmethod
    def _aad(header: bytes, project: str, aad: Mapping[str, Any]) -> bytes:
        return canonical_json({"header": header.decode("utf-8"), "project": project, "record": dict(aad)})

    def seal(self, project: str, aad: Mapping[str, Any], data: bytes, *, scope: str | None = None) -> bytes:
        if not isinstance(data, (bytes, bytearray)):
            raise ValidationError("sealed content is bytes")
        if scope is not None:
            self._date(project, scope)
        key, kid = self._key(project, scope, create=True)
        header = canonical_json({"v": VERSION, "alg": ALG, "project": project, "kid": kid,
                                 **({} if scope is None else {"scope": scope})})
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, bytes(data), self._aad(header, project, aad))
        return MAGIC + len(header).to_bytes(4, "big") + header + nonce + ct

    @staticmethod
    def header(blob: bytes) -> dict[str, Any]:
        if not is_sealed_bytes(blob):
            raise SealRefused("content is not sealed (no per-project envelope): refused")
        n = int.from_bytes(blob[len(MAGIC):len(MAGIC) + 4], "big")
        raw = bytes(blob[len(MAGIC) + 4:len(MAGIC) + 4 + n])
        try:
            h = json.loads(raw)
        except ValueError as e:
            raise SealRefused("sealed header is not readable") from e
        if not isinstance(h, dict) or h.get("v") != VERSION or h.get("alg") != ALG:
            raise SealRefused("sealed header is not a v1 A256GCM envelope")
        return {**h, "_raw": raw, "_end": len(MAGIC) + 4 + n}

    def open(self, project: str, aad: Mapping[str, Any], blob: bytes) -> bytes:
        h = self.header(bytes(blob))
        if h.get("project") != project:
            raise SealRefused(f"content sealed for project {h.get('project')!r} presented as {project!r}: refused")
        key, kid = self._key(project, self.scope_of(blob), create=False)
        if h.get("kid") != kid:
            raise SealRefused(f"content of {project} was sealed under key {h.get('kid')!r}, not the project's "
                              f"registered key {kid!r} (key file swapped or rolled back): refused")
        end = h["_end"]
        try:
            return AESGCM(key).decrypt(bytes(blob[end:end + 12]), bytes(blob[end + 12:]),
                                       self._aad(h["_raw"], project, aad))
        except InvalidTag:
            raise SealRefused(f"sealed content of {project} does not authenticate for this record (associated data "
                              f"mismatch, moved, replayed or tampered): refused") from None

    # -------------------------------------------------------------------------------------------------- JSON
    def seal_json(self, project: str, aad: Mapping[str, Any], value: Any, *, scope: str | None = None) -> dict[str, Any]:
        blob = self.seal(project, aad, canonical_json(value), scope=scope)
        return {SEALED: VERSION, "project": project, "blob": base64.b64encode(blob).decode("ascii")}

    def open_json(self, project: str, aad: Mapping[str, Any], sealed: Any) -> Any:
        if not is_sealed(sealed):
            raise SealRefused("value is not sealed (no per-project envelope): refused")
        if sealed.get("project") != project:
            raise SealRefused(f"content sealed for project {sealed.get('project')!r} presented as {project!r}: "
                              f"refused")
        try:
            blob = base64.b64decode(sealed["blob"], validate=True)
        except ValueError as e:
            raise SealRefused("sealed value is not base64") from e
        return json.loads(self.open(project, aad, blob))


class SealedLog:
    """A per-project, append-only log file of sealed lines (one base64 sealed record per line, bound to the file's
    project, the log name and the line number, so lines cannot be moved, reordered or replayed between files)."""

    def __init__(self, root: str | os.PathLike, cipher: ProjectCipher, *, name: str = "plane"):
        self.root, self.cipher, self.name = Path(root), cipher, name
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        self._lock = threading.Lock()

    def path(self, project: str) -> Path:
        if not isinstance(project, str) or not project or "/" in project or project.startswith("."):
            raise ValidationError(f"not a project id: {project!r}")
        return self.root / f"{project}.{self.name}.sealed.log"

    def _lines(self, project: str) -> list[bytes]:
        try:
            raw = self.path(project).read_bytes()
        except FileNotFoundError:
            return []
        except OSError as e:
            raise Unavailable(f"the sealed log {self.path(project).name} is there but cannot be read ({type(e).__name__})") from None
        return line_log.written_lines(raw)                       # P0A-10: a line cut off by a crash was never written

    def length(self, project: str) -> int:
        """How many lines were written, those past their retention period too."""
        return len(self._lines(project))

    def append(self, project: str, record: Mapping[str, Any]) -> int:
        if isinstance(record.get("data_class"), str):          # CR-0029 R3-a: whatever the protection status
            from asmh.core.api import RUNTIME_PHASE, store_class_refusal
            store_class_refusal(record["data_class"], RUNTIME_PHASE, f"{self.name} log line")
        gate = getattr(self.cipher, "sensitive_gate", None)
        if gate is not None and isinstance(record.get("data_class"), str):
            gate(record["data_class"])            # checkpoint 23 fix wave 2 (Fpolicy-08): a classed log line too
        with self._lock:
            fd = os.open(self.path(project), os.O_RDWR | os.O_CREAT, 0o600)
            with os.fdopen(fd, "r+b") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                raw = f.read()
                f.truncate(raw.rfind(b"\n") + 1)                # what a crash left of a line, never acknowledged
                n = len(line_log.written_lines(raw))
                line_log.append_line(f, self._sealed_line(project, record, n))
            return n

    def _sealed_line(self, project: str, record: Mapping[str, Any], n: int) -> bytes:
        tag = record["data_class"] if isinstance(record.get("data_class"), str) else "EVIDENCE_AUDIT"
        return base64.b64encode(self.cipher.seal(project, {"store": "log", "log": self.name, "line": n}, canonical_json(dict(record)),
                                                 scope=self.cipher.day_scope(tag, project)))

    def read(self, project: str) -> Iterator[dict[str, Any]]:
        """The lines that are not past their retention period."""
        lines = []
        for n, line in enumerate(self._lines(project)):
            try:
                lines.append(base64.b64decode(line, validate=True))
            except ValueError:                                       # V-YCC-04: it named no file
                raise SealRefused(f"line {n + 1} of the sealed log {self.path(project).name} is not a sealed line") from None
        scopes = [self.cipher.scope_of(blob) for blob in lines]
        for scope in {s for s in scopes if self.cipher.expired(project, s)}:
            self.cipher.require_listed(project, scope, "logs", [f"{self.path(project).name}:{n}" for n, s in enumerate(scopes) if s == scope])
        for n, blob in enumerate(lines):
            if not self.cipher.expired(project, scopes[n]):
                yield json.loads(self.cipher.open(project, {"store": "log", "log": self.name, "line": n}, blob))


def unsealed_files(root: str | os.PathLike, *, skip_suffixes: tuple[str, ...] = (".class", ".expired")) -> list[str]:
    """Every regular file under `root` whose content is not a sealed per-project envelope (an artifact object, or a
    sealed log line). SQLite stores are checked by their own row scan, not here."""
    out = []
    base = Path(root)
    if not base.exists():
        return out
    for dirpath, _dirs, files in os.walk(base, onerror=listing.unread):
        for f in sorted(files):
            p = Path(dirpath) / f
            if Path(f.removesuffix(".tmp")).suffix in skip_suffixes or p.is_symlink() or not p.is_file():
                continue
            try:
                with open(p, "rb") as fh:
                    head = fh.read(len(MAGIC) * 2)
            except FileNotFoundError:                                # deleted or put in its place meanwhile: another trial's job or writer
                continue
            if f.endswith(".sealed.log"):
                try:
                    raw = p.read_bytes()
                    rest = raw[raw.rfind(b"\n") + 1:]                 # FR-11-7: a line that a crash cut off is the start of a sealed one
                    ok = _LINE_START.startswith(rest[:len(_LINE_START)]) and re.fullmatch(rb"[A-Za-z0-9+/=]*", rest) is not None and \
                        all(is_sealed_bytes(base64.b64decode(line, validate=True)[:len(MAGIC)]) for line in line_log.written_lines(raw))
                except ValueError:
                    ok = False
            else:
                ok = head.startswith(MAGIC)
            if not ok:
                out.append(os.fspath(p))
    return out
