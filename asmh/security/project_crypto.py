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

Who stores what in clear: ids, digests, versions, sequence numbers, timestamps, data classes and project ids (the
metadata the stores index and the hash chain links). Requirement text, prompts, artifact bodies, evidence payloads,
projection data, stored answers (idempotency) and outbox arguments are sealed.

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
import json
import os
import threading
from pathlib import Path
from typing import Any, Iterator, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from asmh.core.api import PolicyDenied, ValidationError, canonical_json
from asmh.security.privacy import KeyUnavailable, Kms

MAGIC = b"ASMHPE1\0"
SEALED = "asmh_sealed"                    # the marker key of a sealed JSON value
VERSION = "v1"
ALG = "A256GCM"


class SealRefused(PolicyDenied):
    """A sealed value that does not open: wrong project, wrong record, wrong key or tampered (fail closed)."""


def is_sealed(value: Any) -> bool:
    return isinstance(value, Mapping) and value.get(SEALED) == VERSION and isinstance(value.get("blob"), str)


def is_sealed_bytes(blob: Any) -> bool:
    return isinstance(blob, (bytes, bytearray)) and bytes(blob[:len(MAGIC)]) == MAGIC


class ProjectCipher:
    def __init__(self, kms: Kms):
        self.kms = kms
        self._blocked: dict[str, str] = {}
        self._lock = threading.Lock()
        # checkpoint 23 fix Fpolicy-05: the content key id each project's sealed content was last seen under (seeded
        # by the control plane from the state store's sealed headers, updated on every seal and open). The KMS is
        # never its own witness of which keys existed: a write that gets another key id records the key loss.
        self._seen: dict[str, str] = {}
        # checkpoint 23 fix Fpolicy-06: the composed boundary roots ({"evidence": ...}); None = not composed
        self.roots: Mapping[str, Any] | None = None
        # checkpoint 23 fix wave 2 (Fpolicy-08): the plane's sensitive-class gate, (data class) -> None or raises;
        # every store built with this cipher (artifact, evidence, sealed log) applies it
        self.sensitive_gate: Any = None
        # SEC-03: the plane's operations project; a stored answer that belongs to no project is sealed under its key
        self.operations_project: str | None = None

    def note_kid(self, project: str, kid: str) -> None:
        if isinstance(project, str) and isinstance(kid, str) and kid:
            with self._lock:
                self._seen[project] = kid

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

    def status(self, project: str) -> str | None:
        return self._blocked.get(project) or self.kms.project_status(project)

    def readable(self, project: str) -> bool:
        """False for a REVOKED or SHREDDED project (its content is withheld, never served)."""
        return self.status(project) not in ("REVOKED", "SHREDDED")

    def _key(self, project: str, *, create: bool) -> tuple[bytes, str]:
        if not isinstance(project, str) or not project:
            raise ValidationError("project content is sealed under a project id")
        pinned = self._blocked.get(project)
        if pinned == "SHREDDED":
            raise KeyUnavailable(f"project {project}'s key was crypto-shredded: its content is unrecoverable",
                                 status="SHREDDED")
        if pinned == "REVOKED":
            raise KeyUnavailable(f"project {project}'s key is revoked: reads and writes are refused", status="REVOKED")
        key, kid = self.kms.project_content_key(project, create=create)
        seen = self._seen.get(project)
        if seen is not None and seen != kid:
            # the plane sealed this project's content under `seen` and the KMS now hands out another key (minted over
            # a KMS rolled back to before the project was keyed, or swapped): recorded, never silent (Fpolicy-05)
            self.kms.record_key_loss(project, f"content key {seen} (the plane's sealed content names it; the KMS "
                                              f"no longer holds it)")
        if create:
            self.note_kid(project, kid)
        return key, kid

    # ------------------------------------------------------------------------------------------------- bytes
    @staticmethod
    def _aad(header: bytes, project: str, aad: Mapping[str, Any]) -> bytes:
        return canonical_json({"header": header.decode("utf-8"), "project": project, "record": dict(aad)})

    def seal(self, project: str, aad: Mapping[str, Any], data: bytes) -> bytes:
        if not isinstance(data, (bytes, bytearray)):
            raise ValidationError("sealed content is bytes")
        key, kid = self._key(project, create=True)
        header = canonical_json({"v": VERSION, "alg": ALG, "project": project, "kid": kid})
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
        key, kid = self._key(project, create=False)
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
    def seal_json(self, project: str, aad: Mapping[str, Any], value: Any) -> dict[str, Any]:
        blob = self.seal(project, aad, canonical_json(value))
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
            return self.path(project).read_bytes().splitlines()
        except FileNotFoundError:
            return []

    def append(self, project: str, record: Mapping[str, Any]) -> int:
        if isinstance(record.get("data_class"), str):          # CR-0029 R3-a: whatever the protection status
            from asmh.core.api import RUNTIME_PHASE, store_class_refusal
            store_class_refusal(record["data_class"], RUNTIME_PHASE, f"{self.name} log line")
        gate = getattr(self.cipher, "sensitive_gate", None)
        if gate is not None and isinstance(record.get("data_class"), str):
            gate(record["data_class"])            # checkpoint 23 fix wave 2 (Fpolicy-08): a classed log line too
        with self._lock:
            n = len(self._lines(project))
            blob = self.cipher.seal(project, {"store": "log", "log": self.name, "line": n}, canonical_json(dict(record)))
            fd = os.open(self.path(project), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "ab") as f:
                f.write(base64.b64encode(blob) + b"\n")
                f.flush()
                os.fsync(f.fileno())
            return n

    def read(self, project: str) -> Iterator[dict[str, Any]]:
        for n, line in enumerate(self._lines(project)):
            yield json.loads(self.cipher.open(project, {"store": "log", "log": self.name, "line": n},
                                              base64.b64decode(line, validate=True)))


def unsealed_files(root: str | os.PathLike, *, skip_suffixes: tuple[str, ...] = (".class",)) -> list[str]:
    """Every regular file under `root` whose content is not a sealed per-project envelope (an artifact object, or a
    sealed log line). SQLite stores are checked by their own row scan, not here."""
    out = []
    base = Path(root)
    if not base.exists():
        return out
    for dirpath, _dirs, files in os.walk(base):
        for f in sorted(files):
            p = Path(dirpath) / f
            if p.suffix in skip_suffixes or p.is_symlink() or not p.is_file():
                continue
            with open(p, "rb") as fh:
                head = fh.read(len(MAGIC) * 2)
            if f.endswith(".sealed.log"):
                try:
                    ok = all(is_sealed_bytes(base64.b64decode(line, validate=True)[:len(MAGIC)])
                             for line in p.read_bytes().splitlines())
                except ValueError:
                    ok = False
            else:
                ok = head.startswith(MAGIC)
            if not ok:
                out.append(os.fspath(p))
    return out
