"""Signed log checkpoints kept outside the state store (LLD C02.1, C02.3; NFR-AU-01, FR-CP-02; checkpoint 22 full
review Fcore-01).

A hash chain cut at its tail, or rewritten end to end with every hash recomputed, still links. The log is therefore
anchored by `(project_id, seq, hash)` checkpoints MAC-signed with the control plane's key (held outside the store and
every sandbox, like this file). `LogAnchor.anchor(store)` is the chain-verification job: it verifies the chain against
every checkpoint already held, and only a verified chain gets a new checkpoint of each project's head. On start the
recovery manager verifies the chain against `checkpoints()` with the same key, so an event at or below an anchored
sequence that was removed or changed sends the store read-only.

The file is the control plane's own (owner-only mode, written atomically). It never lives inside a sandbox or
workspace root (checked by the composition with the same placement audit as the state store).
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Mapping

from asmh.core.eventlog import checkpoint, checkpoint_signature_ok, sign_checkpoint
from asmh.core.interfaces import Unavailable, ValidationError

ANCHOR_FORMAT = "asmh.eventlog.anchors/v1"
KEEP_PER_PROJECT = 64            # the newest anchors of each project (older ones are implied by the chain links)


class LogAnchor:
    """`path`: the anchor file (outside the state store's file and every sandbox root). `key`: the control plane's
    checkpoint MAC key (>= 32 bytes; the deployment reads it from its protected credential file)."""

    def __init__(self, path: str | os.PathLike, key: bytes):
        if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
            raise ValidationError("the log checkpoint key must be at least 32 bytes")
        self.path, self.key = Path(path), bytes(key)
        self._lock = threading.Lock()

    def checkpoints(self) -> list[dict[str, Any]]:
        """The signed checkpoints held. A missing file is none yet; an unreadable one fails closed."""
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise Unavailable(f"log anchor file unreadable: {exc}") from None
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise Unavailable("log anchor file is not valid JSON (tampered or damaged): human restore") from None
        if not isinstance(doc, Mapping) or doc.get("format") != ANCHOR_FORMAT or \
                not isinstance(doc.get("checkpoints"), list):
            raise Unavailable("log anchor file has an unknown format (tampered or damaged): human restore")
        return [dict(c) for c in doc["checkpoints"] if isinstance(c, Mapping)]

    def exists(self) -> bool:
        """Whether the anchor file is there. Once a store has events it must be (checkpoint 22 second pass N-01): a
        missing file is then a deleted anchor, not a fresh start, and the composition refuses to start."""
        return self.path.exists()

    def adopt(self, store: Any) -> list[dict[str, Any]]:
        """The explicit, human-run first anchoring of a store that already has events but never had an anchor file
        (a deployment from before checkpoint 22). Refused when a file already exists; the chain must still verify.
        Never called by the control plane itself: a missing file found at start is a restore case."""
        with self._lock:
            if self.exists():
                raise ValidationError("the log anchor file already exists: adoption is only for a store never anchored")
        return self.anchor(store)

    def anchor(self, store: Any) -> list[dict[str, Any]]:
        """Verify the chain against every held checkpoint; on failure the store goes read-only and nothing is
        anchored (raises Unavailable). Else sign each project's head and keep it. Returns the new checkpoints."""
        with self._lock:
            held = self.checkpoints()
            report = store.verify_or_read_only(checkpoints=held, checkpoint_key=self.key)
            if not report.ok:
                raise Unavailable("event chain verification failed against the signed log checkpoints: the store is "
                                  "read-only (human restore required)")
            have = {(c.get("project_id"), c.get("seq")) for c in held}
            new = [sign_checkpoint(checkpoint(p, s, h), self.key) for p, (s, h) in sorted(report.heads.items())
                   if (p, s) not in have]
            if new or not self.exists():          # the file exists from the first verified start on (N-01)
                self._write(held + new)
            return new

    def _write(self, cps: list[dict[str, Any]]) -> None:
        by_project: dict[str, list[dict[str, Any]]] = {}
        for c in cps:
            if checkpoint_signature_ok(c, self.key):
                by_project.setdefault(str(c["project_id"]), []).append(c)
        kept = [c for _p, cs in sorted(by_project.items())
                for c in sorted(cs, key=lambda c: c["seq"])[-KEEP_PER_PROJECT:]]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps({"format": ANCHOR_FORMAT, "checkpoints": kept}, sort_keys=True).encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)


__all__ = ["ANCHOR_FORMAT", "LogAnchor"]
