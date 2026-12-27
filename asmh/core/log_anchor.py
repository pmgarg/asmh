"""Signed log checkpoints kept outside the state store (LLD C02.1, C02.3; NFR-AU-01, FR-CP-02; checkpoint 22 full
review Fcore-01, second pass N-01, independent review CP22-03).

A hash chain cut at its tail, or rewritten end to end with every hash recomputed, still links. The log is therefore
anchored by `(project_id, seq, hash)` checkpoints MAC-signed with the control plane's key (held outside the store and
every sandbox, like this file). `LogAnchor.anchor(store)` is the chain-verification job: it verifies the chain against
every checkpoint already held, and only a verified chain gets a new checkpoint of each project's head. On start the
control plane verifies the chain against the held checkpoints with the same key, so an event at or below an anchored
sequence that was removed or changed sends the store read-only.

CP22-03: signing each checkpoint is not enough. The verifier checks only the checkpoints presented, so an anchor file
whose list was emptied (or had entries removed, or was replaced by an older valid copy) let a cut log pass. Now:

* the WHOLE inventory is authenticated: one MAC (the checkpoint key) over the complete ordered checkpoint list, a
  monotonic `generation`, the digest of the generation before it (`prev`), the store identity (`store_id` and the
  store's first event) and the explicit initialization record (`init`: bootstrap / adopt / restore, by whom);
* a separately located, MACed durable WITNESS of the latest generation and the inventory's digest lives outside the
  anchor file's directory (owner-only mode). An anchor older than the witness is a rollback; a missing, corrupt or
  foreign witness after initialization, a witness without its anchor file, or a wrong identity is refused;
* write order is crash-safe: anchor temp + fsync -> replace + directory fsync -> witness temp + fsync -> replace +
  directory fsync. A crash between the two replaces leaves the anchor exactly one generation ahead of the witness
  with `prev` equal to the witness's digest: the authenticated successor of the witnessed state, accepted and rolled
  forward by the next write (`interrupted`). Anything else is refused;
* writers hold a process lock and an inter-process `flock` beside the anchor file (readers too, so a reader never
  pairs an old anchor with a new witness);
* nothing is ever re-anchored, adopted or cleared automatically on loss or corruption: the store goes read-only with
  the diagnostics and the remedy. The only automatic initialization is the first bootstrap of an EMPTY store with
  neither anchor nor witness (`init.op == "bootstrap"`, events 0). A store that has events and no anchor/witness is
  `adopt`ed, and an invalid inventory is `restore`d, only with the owner's signed authorization (capability
  LOG_ANCHOR_RECOVERY, bound to this store id, the operation and the exact store head the owner validated), after the
  chain verifies against every checkpoint that still authenticates individually; the record names who decided and
  what was replaced;
* checkpoint 23 fix (Fpolicy-07): a restore authorization also binds the sha256 of the exact damaged anchor and
  witness files the owner inspected (`recovery_binding()`) and a nonce, and is at most 24 h long; the witness records
  the authorizations already used and the highest sequence ever anchored, so the same envelope never restores again
  and a head below that sequence (a log cut after more work was anchored) is refused whoever authorizes it.

Checkpoint 23 F-core-01 (store-only cut of not-yet-anchored history): the first bootstrap used to record no store
identity (``first_event`` None, no checkpoint), and ``anchor()`` bound whatever store it saw next, so a writer with
access to the STORE ONLY could wipe it or swap in a foreign store before the first nightly anchor (and have it bound,
with no owner). Now the bootstrap of an empty store first commits a GENESIS event into it (``record:store_genesis``:
this store id and a random nonce; ``_write_genesis``) and generation 1 binds it (``first_event`` and a signed
checkpoint of its head); ``identity_problems`` refuses a store whose first event is not the bound one AND an inventory
that binds no identity over a store with events; ``anchor()`` never binds an identity itself (the owner's ``restore``
does). A crash between the genesis commit and the bootstrap's write is finished by the next start (the store holds
nothing but this store id's genesis). The control plane anchors the head at every start, every maintenance heartbeat
and every conductor round (``ControlPlane.anchor_due``); the remaining window (commits since the last anchor) is a
stated residual.

Checkpoint 23 fix wave 2 (Fpolicy-07 PARTIAL): single use and the anchored high-water mark also live IN THE STORE
FILE, outside the event rows a cut removes and outside both anchor files: every inventory write ends with a MACed
mark in the store's meta table (`log_anchor_mark`: generation, highest anchored seq, consumed owner authorizations).
An inventory older than the mark (anchor and witness rolled back together, or inspected bytes written back), a head
below the marked seq, an unverifiable mark, and an empty store carrying a mark are refused; restore and adopt refuse a
consumed authorization; adopt is at most 24 h long and needs a nonce like restore.

Checkpoint 23 pass 3 (P3-PC-01): the mark failed open when ABSENT ("a store from before the mark") and accepted an
OLDER COPY. Now the MACed inventory and the witness record `mark_floor` (the generation of the store's mark when they
were written): a missing mark, or one of this store below the floor, is refused; and the store's genesis is written
with the idempotency key GENESIS_MARKED_KEY (hash-chained, bound by first_event and every authorization's head), so a
mark-era store without a mark is refused even with the anchor and the witness deleted too.

Trust (owner standing rule): the checkpoint key (control plane credential, outside the store and every sandbox); the
anchor file and the witness (both written only by the control plane holding that key); the owner's signer register
for adopt/restore. Residual (restated at pass 3): an actor who can write the store FILE (tail cut + one older mark row;
no whole-store copy, no KMS change) AND the anchor file AND the witness location can put back an older consistent
triple of all three and replay, within 24 h, an owner authorization consumed after it (no external monotonic counter
exists in Phase 1; an owner/governance-held anchor is proposed in CR-DRAFT-CP22-03); any two of the three are
refused. A wipe of the
store, the anchor and the witness together is indistinguishable from a new deployment (recorded as a bootstrap of an
empty store, so no history is ever claimed). The witness location is a deployment choice that should be on another
volume/backup set than the anchor file.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import stat
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from asmh.core.eventlog import checkpoint, checkpoint_signature_ok, key_id, sign_checkpoint, utc_timestamp
from asmh.core.interfaces import (Conflict, PolicyDenied, Unavailable, ValidationError, canonical_json, is_digest,
                                  new_id)

ANCHOR_FORMAT = "asmh.eventlog.anchors/v2"
LEGACY_ANCHOR_FORMATS = ("asmh.eventlog.anchors/v1",)
WITNESS_FORMAT = "asmh.eventlog.anchor-witness/v1"
MARK_FORMAT = "asmh.eventlog.anchor-mark/v1"      # checkpoint 23 fix wave 2: the anchor's mark kept in the store
RECOVERY_CAPABILITY = "LOG_ANCHOR_RECOVERY"
GENESIS_RECORD = "store_genesis"          # F-core-01: the first event of an anchored store (its identity)
GENESIS_FORMAT = "asmh.store-genesis/v1"
# checkpoint 23 pass 3 (P3-PC-01): the idempotency key of a genesis written by code that keeps the store's anchor mark.
# It is in the genesis event's envelope (plaintext, hash-chained, bound by the anchor's first_event and by every
# owner authorization's head), so a store that started with it must carry a mark for ever: a deleted mark is refused.
GENESIS_MARKED_KEY = "store-genesis/anchor-mark"
GENESIS_ACTOR = {"id": "asmh-control-plane", "kind": "service"}
INIT_OPS = ("bootstrap", "adopt", "restore")
ABSENT, VALID, INVALID = "ABSENT", "VALID", "INVALID"
KEEP_PER_PROJECT = 64            # the newest anchors of each project (older ones are implied by the chain links)
MAX_FILE_BYTES = 8 * 1024 * 1024
_CP_KEYS = frozenset({"kind", "project_id", "seq", "hash", "created_at", "key_id", "signature"})
REMEDY = ("human action: restore the anchor file AND its witness from the control plane's backup, or, after "
          "validating the history, LogAnchor.restore with the owner's signed LOG_ANCHOR_RECOVERY authorization")

# Crash-injection seam for the write-boundary tests (None in production): called with the boundary name.
_FAULT_HOOK: Callable[[str], None] | None = None


def _fault(stage: str) -> None:
    if _FAULT_HOOK is not None:
        _FAULT_HOOK(stage)


def _mac(key: bytes, body: Mapping[str, Any]) -> str:
    return "hmac-sha256:" + hmac.new(key, canonical_json(dict(body)), hashlib.sha256).hexdigest()


def _digest(doc: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(dict(doc))).hexdigest()


def _is_int(v: Any, lo: int = 0) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= lo


def _is_under(p: Path, d: Path) -> bool:
    try:
        Path(os.path.realpath(p)).relative_to(os.path.realpath(d))
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class AnchorState:
    """What the anchor file and its witness say, checked together (read-only). `status`: ABSENT (neither file:
    never initialized), VALID or INVALID (`problems` say why). `interrupted`: the anchor is the authenticated
    successor of the witnessed generation (a crash between the two replaces); the next write rolls it forward."""
    status: str
    problems: tuple[str, ...] = ()
    generation: int | None = None
    checkpoints: tuple[dict, ...] = ()
    doc: dict | None = field(default=None, repr=False)
    witness: dict | None = field(default=None, repr=False)
    interrupted: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "problems": list(self.problems), "generation": self.generation,
                "checkpoints": len(self.checkpoints), "interrupted": self.interrupted,
                "init": (self.doc or {}).get("init")}


class LogAnchor:
    """`path`: the anchor file (outside the state store's file and every sandbox root). `key`: the control plane's
    checkpoint MAC key (>= 32 bytes; the deployment reads it from its protected credential file). `witness`: where
    the inventory's second witness lives (required; outside the anchor file's directory). `store_id`: the identity of
    the store this inventory anchors. `authorize(authorization, request) -> {decided_by, decision_ref, ...}`: the
    owner-authorization verifier for adopt/restore (asmh.policy.api log_anchor_recovery_authorizer); None = refused."""

    def __init__(self, path: str | os.PathLike, key: bytes, *, witness: str | os.PathLike,
                 store_id: str = "asmh-control-plane",
                 authorize: Callable[[Mapping[str, Any], Mapping[str, Any]], Mapping[str, Any]] | None = None):
        if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
            raise ValidationError("the log checkpoint key must be at least 32 bytes")
        if witness is None:
            raise ValidationError("the log anchor needs a separately located witness (CP22-03)")
        if not isinstance(store_id, str) or not store_id:
            raise ValidationError("the log anchor's store id is a non-empty string")
        self.path, self.key, self.witness = Path(path), bytes(key), Path(witness)
        self.store_id, self.authorize = store_id, authorize
        if _is_under(self.witness, self.path.parent):
            raise ValidationError("the log anchor's witness must be outside the anchor file's directory (CP22-03: a "
                                  "loss or rollback of that directory must not take the witness with it)")
        self._lock = threading.RLock()
        self._depth = 0

    # ------------------------------------------------------------------------------------------------ reading

    def exists(self) -> bool:
        """Whether the anchor file is there (lexists: a planted link counts, and is then refused as not regular)."""
        return os.path.lexists(self.path)

    def checkpoints(self) -> list[dict[str, Any]]:
        """The checkpoints of a VALID inventory; [] when never initialized (ABSENT). Any other state fails closed
        (Unavailable with the diagnostics)."""
        st = self.state()
        if st.status == ABSENT:
            return []
        if st.status != VALID:
            raise Unavailable("the signed event-log anchor inventory is invalid: " + "; ".join(st.problems)
                              + f" ({REMEDY})")
        return [dict(c) for c in st.checkpoints]

    def state(self) -> AnchorState:
        """The anchor file and its witness checked together (never writes either)."""
        with self._locked(create=False):
            return self._state()

    @staticmethod
    def _read(p: Path, what: str) -> tuple[dict | None, str | None]:
        if not os.path.lexists(p):
            return None, None
        try:
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                return None, f"the {what} is not a regular file"
            if st.st_mode & 0o022:
                return None, f"the {what} is group/world writable (owner-only mode required)"
            if st.st_size > MAX_FILE_BYTES:
                return None, f"the {what} is too large"
            doc = json.loads(p.read_bytes().decode("utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            return None, f"the {what} is unreadable or not valid JSON ({type(exc).__name__}): tampered or damaged"
        if not isinstance(doc, dict):
            return None, f"the {what} is not a JSON object"
        return doc, None

    def _mac_ok(self, doc: Mapping[str, Any]) -> bool:
        body = {k: v for k, v in doc.items() if k != "mac"}
        try:
            return hmac.compare_digest(str(doc.get("key_id")), key_id(self.key)) and \
                hmac.compare_digest(str(doc.get("mac")), _mac(self.key, body))
        except (TypeError, ValueError):
            return False

    def _check_anchor_doc(self, doc: dict) -> list[str]:
        fmt = doc.get("format")
        if fmt in LEGACY_ANCHOR_FORMATS:
            return [f"the anchor file has the legacy format {fmt} whose checkpoint list is not authenticated as a "
                    "whole (its completeness cannot be proved)"]
        if fmt != ANCHOR_FORMAT:
            return [f"the anchor file has an unknown format {fmt!r}"]
        if not self._mac_ok(doc):
            return ["the anchor inventory's signature (MAC over the complete checkpoint list, generation and "
                    "identity) does not verify: entries removed, emptied, altered, forged or another key's"]
        probs = []
        if doc.get("store_id") != self.store_id:
            probs.append(f"the anchor file belongs to store {doc.get('store_id')!r}, not {self.store_id!r} "
                         "(wrong store/project identity)")
        if not _is_int(doc.get("generation"), 1):
            probs.append("the anchor file's generation is not a positive integer")
        prev = doc.get("prev")
        if prev is not None and not (isinstance(prev, str) and is_digest(prev)):
            probs.append("the anchor file's predecessor digest is malformed")
        init = doc.get("init")
        if not isinstance(init, dict) or init.get("op") not in INIT_OPS or not init.get("by"):
            probs.append("the anchor file has no valid initialization record")
        floor = doc.get("mark_floor")
        if floor is not None and not (_is_int(floor, 1) and _is_int(doc.get("generation"), 1)
                                      and floor <= doc["generation"]):
            probs.append("the anchor file's store-mark floor is malformed")
        first = doc.get("first_event")
        if first is not None and not (isinstance(first, dict) and _is_int(first.get("seq"), 1)
                                      and isinstance(first.get("hash"), str) and is_digest(first["hash"])):
            probs.append("the anchor file's store identity (first event) is malformed")
        cps = doc.get("checkpoints")
        if not isinstance(cps, list):
            return probs + ["the anchor file's checkpoint list is missing"]
        seqs: set[int] = set()
        last: tuple[str, int] | None = None
        for i, c in enumerate(cps):
            if not isinstance(c, dict) or set(c) != _CP_KEYS:
                probs.append(f"checkpoint entry {i} is malformed (not a checkpoint object)")
                continue
            if not checkpoint_signature_ok(c, self.key):
                probs.append(f"checkpoint entry {i} has an invalid signature")
                continue
            pid, seq, h = c.get("project_id"), c.get("seq"), c.get("hash")
            if not isinstance(pid, str) or not pid or not _is_int(seq, 1) or not isinstance(h, str) \
                    or not is_digest(h):
                probs.append(f"checkpoint entry {i} is malformed")
                continue
            if seq in seqs:
                probs.append(f"checkpoint entry {i} duplicates or conflicts with another checkpoint at seq {seq}")
            seqs.add(seq)
            if last is not None and (pid, seq) <= last:
                probs.append(f"checkpoint entry {i} is out of order (the inventory is not in its canonical order)")
            last = (pid, seq)
        return probs

    def _check_witness_doc(self, w: dict) -> list[str]:
        if w.get("format") != WITNESS_FORMAT:
            return [f"the anchor witness has an unknown format {w.get('format')!r}"]
        if not self._mac_ok(w):
            return ["the anchor witness does not verify with the checkpoint key (altered or foreign)"]
        probs = []
        if w.get("store_id") != self.store_id:
            probs.append(f"the anchor witness belongs to store {w.get('store_id')!r}, not {self.store_id!r} "
                         "(wrong store/project identity)")
        if not _is_int(w.get("generation"), 1) or not (isinstance(w.get("digest"), str) and is_digest(w["digest"])):
            probs.append("the anchor witness is malformed")
        elif w.get("mark_floor") is not None and not (_is_int(w["mark_floor"], 1)
                                                      and w["mark_floor"] <= w["generation"]):
            probs.append("the anchor witness's store-mark floor is malformed")
        return probs

    def _state(self) -> AnchorState:
        doc, a_err = self._read(self.path, "anchor file")
        wit, w_err = self._read(self.witness, "anchor witness")
        a_present, w_present = os.path.lexists(self.path), os.path.lexists(self.witness)
        if not a_present and not w_present:
            return AnchorState(ABSENT)
        probs: list[str] = []
        if not a_present:
            gen = wit.get("generation") if isinstance(wit, dict) else None
            probs.append(f"the signed event-log anchor file is missing although its witness ({self.witness}) "
                         f"records generation {gen!r}: deleted or lost")
        elif a_err:
            probs.append(a_err)
        if not w_present:
            probs.append(f"the anchor witness ({self.witness}) is missing after initialization: deleted or lost")
        elif w_err:
            probs.append(w_err)
        if doc is not None:
            probs += self._check_anchor_doc(doc)
        if wit is not None:
            probs += self._check_witness_doc(wit)
        if probs:
            return AnchorState(INVALID, tuple(probs), doc=doc, witness=wit)
        a_gen, w_gen, d = doc["generation"], wit["generation"], _digest(doc)
        interrupted = False
        if a_gen == w_gen:
            if not hmac.compare_digest(d, wit["digest"]):
                probs.append(f"the anchor file is not the inventory its witness records for generation {a_gen} "
                             "(replaced by another valid copy)")
        elif a_gen < w_gen:
            probs.append(f"ROLLBACK: the anchor file is generation {a_gen} but its witness records generation "
                         f"{w_gen}: an older copy was put back (later checkpoints omitted)")
        elif a_gen == w_gen + 1 and doc.get("prev") == wit["digest"]:
            interrupted = True                     # crash between the anchor's and the witness's replace
        else:
            probs.append(f"the anchor file (generation {a_gen}) is not the successor of the witnessed generation "
                         f"{w_gen}: the witness was rolled back or the inventory forked")
        if probs:
            return AnchorState(INVALID, tuple(probs), doc=doc, witness=wit)
        return AnchorState(VALID, (), a_gen, tuple(dict(c) for c in doc["checkpoints"]), doc, wit, interrupted)

    def identity_problems(self, store: Any, st: AnchorState | None = None) -> list[str]:
        """The store against the inventory's identity: its first event must be the one recorded. An inventory that
        records no identity is accepted only over an EMPTY store (F-core-01: never bound to a store with events by
        anything but the owner's restore)."""
        st = st or self.state()
        first = (st.doc or {}).get("first_event")
        have = _first_event(store)
        if first is None:
            if have is None:
                return []
            return [f"the anchor inventory binds no store identity but the store has events (first {have!r}): a "
                    "store-only writer may have replaced or cut it before it was bound; it is bound only by the "
                    "owner's signed LogAnchor.restore"]
        if have != first:
            return [f"the store's first event {have!r} is not the one the anchor inventory recorded {first!r}: a "
                    "different store (wrong store/project identity) or its beginning was removed"]
        return []

    # ------------------------------------------------------------------------------------------------ writing

    @contextlib.contextmanager
    def _locked(self, *, create: bool = True) -> Iterator[None]:
        """The process lock and the inter-process flock beside the anchor file (re-entrant in this object)."""
        with self._lock:
            if self._depth:
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                return
            fd = None
            if create:
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if self.path.parent.is_dir():
                import fcntl
                fd = os.open(self.path.with_name(self.path.name + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                             0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
            self._depth = 1
            try:
                yield
            finally:
                self._depth = 0
                if fd is not None:
                    os.close(fd)                    # releases the flock

    @staticmethod
    def _atomic(path: Path, data: bytes, stage: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        _fault(f"{stage}-temp")
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        _fault(f"{stage}-replaced")

    def _valid_witness(self) -> dict | None:
        """The present witness when it authenticates with the key and names this store (else None)."""
        w, err = self._read(self.witness, "anchor witness")
        if w is None or err or self._check_witness_doc(w):
            return None
        return w

    def _write_witness(self, doc: Mapping[str, Any]) -> None:
        # checkpoint 23 fix Fpolicy-07: the witness also carries the highest sequence ever anchored (a restore of a
        # log cut below it is refused) and the owner authorizations already used (single use), carried forward from
        # the witness it replaces
        prior = self._valid_witness() or {}
        consumed = [c for c in (prior.get("consumed") or []) if isinstance(c, str)]
        init = doc.get("init") or {}
        for c in (init.get("authorization"), init.get("nonce")):
            if isinstance(c, str) and c and c not in consumed:
                consumed.append(c)
        seqs = [c.get("seq") for c in doc.get("checkpoints") or [] if isinstance(c, dict) and _is_int(c.get("seq"))]
        high = max([*seqs, prior.get("high_seq") if _is_int(prior.get("high_seq")) else 0])
        body = {"format": WITNESS_FORMAT, "key_id": key_id(self.key), "store_id": self.store_id,
                "generation": doc["generation"], "digest": _digest(doc), "at": utc_timestamp(),
                "high_seq": high, "consumed": consumed[-256:], "mark_floor": doc.get("mark_floor")}
        self._atomic(self.witness, json.dumps({**body, "mac": _mac(self.key, body)}, sort_keys=True).encode(),
                     "witness")

    def _commit(self, *, generation: int, prev: str | None, init: Mapping[str, Any],
                first_event: Mapping[str, Any] | None, cps: list[dict[str, Any]], store: Any = None
                ) -> dict[str, Any]:
        """Anchor first, then the witness, then the store's mark (the crash-safe order: see the module docstring; a
        mark one write behind is never a problem, only a mark AHEAD of the inventory is)."""
        by_project: dict[str, list[dict[str, Any]]] = {}
        for c in cps:
            by_project.setdefault(str(c["project_id"]), []).append(c)
        kept = [c for _p, cs in sorted(by_project.items())
                for c in sorted(cs, key=lambda c: c["seq"])[-KEEP_PER_PROJECT:]]
        # checkpoint 23 pass 3 (P3-PC-01): the inventory and its witness record the generation of the store's mark
        # present when they are written (`mark_floor`): the mark is never below it afterwards (it is written last, so
        # it is that generation until this write's mark lands), and it is never absent once it is a number
        prior = self._store_mark(store)[0] if store is not None else None
        floor = int(prior["generation"]) if prior is not None and prior.get("store_id") == self.store_id else None
        if floor is not None and floor > generation:
            floor = None                   # never: callers refuse a mark ahead of the inventory before writing
        body = {"format": ANCHOR_FORMAT, "key_id": key_id(self.key), "store_id": self.store_id,
                "generation": generation, "prev": prev, "init": dict(init),
                "first_event": dict(first_event) if first_event else None, "checkpoints": kept,
                "mark_floor": floor}
        doc = {**body, "mac": _mac(self.key, body)}
        self._atomic(self.path, json.dumps(doc, sort_keys=True).encode("utf-8"), "anchor")
        self._write_witness(doc)
        if store is not None:
            self._write_mark(store, doc)
        return doc

    # ---------------------------------------------------------- checkpoint 23 fix wave 2 (Fpolicy-07): the store mark
    def _store_mark(self, store: Any) -> tuple[dict | None, str | None]:
        """The anchor's mark kept in the store's meta table (not in the event rows a cut removes): the newest
        inventory generation written, the highest sequence ever anchored and the owner authorizations consumed,
        MACed with the checkpoint key. (None, None) when absent: whether that is allowed (a store from before the
        mark) or refused (deleted) is `_mark_presence_problems`'s decision (checkpoint 23 pass 3)."""
        read = getattr(store, "anchor_mark", None)
        raw = read() if callable(read) else None
        if raw is None:
            return None, None
        try:
            m = json.loads(raw)
        except ValueError:
            m = None
        if not isinstance(m, dict) or m.get("format") != MARK_FORMAT or not self._mac_ok(m):
            return None, ("the store's log anchor mark does not verify with the checkpoint key (altered or foreign: "
                          "a store-file writer cannot forge it; owner action after review: remove it)")
        if not _is_int(m.get("generation"), 1) or not _is_int(m.get("high_seq")) \
                or not isinstance(m.get("consumed"), list) or not isinstance(m.get("store_id"), str):
            return None, "the store's log anchor mark is malformed"
        return m, None

    def _write_mark(self, store: Any, doc: Mapping[str, Any]) -> None:
        write = getattr(store, "set_anchor_mark", None)
        if not callable(write):
            return
        prior, _err = self._store_mark(store)
        prior = prior or {}               # a mark of another store id: its consumed list and high seq carry over
        wit = self._valid_witness() or {}
        consumed = [c for c in (prior.get("consumed") or []) if isinstance(c, str)]
        init = doc.get("init") or {}
        for c in (*(wit.get("consumed") or []), init.get("authorization"), init.get("nonce")):
            if isinstance(c, str) and c and c not in consumed:
                consumed.append(c)
        seqs = [c.get("seq") for c in doc.get("checkpoints") or [] if isinstance(c, dict) and _is_int(c.get("seq"))]
        high = max([*seqs, prior.get("high_seq") if _is_int(prior.get("high_seq")) else 0,
                    wit.get("high_seq") if _is_int(wit.get("high_seq")) else 0])
        gen = int(doc["generation"])
        if prior.get("store_id") == self.store_id:
            gen = max(gen, int(prior.get("generation") or 0))
        body = {"format": MARK_FORMAT, "key_id": key_id(self.key), "store_id": self.store_id, "generation": gen,
                "high_seq": high, "consumed": consumed[-1024:], "at": utc_timestamp()}
        write(json.dumps({**body, "mac": _mac(self.key, body)}, sort_keys=True))

    def mark_problems(self, store: Any, st: AnchorState | None = None) -> list[str]:
        """The inventory against the store's mark: a mark that does not verify, an inventory OLDER than the mark (the
        anchor file and the witness rolled back together, or written back from inspected copies), or a store head
        below the highest sequence ever anchored (committed history cut)."""
        st = st or self.state()
        m, err = self._store_mark(store)
        if err:
            return [err]
        out = self._mark_presence_problems(store, m, st)
        if m is None:
            return out
        if m["store_id"] != self.store_id:
            out.append(f"the store's anchor mark belongs to store {m['store_id']!r}, not {self.store_id!r} (wrong "
                       f"store identity; an owner's adopt/restore re-anchors it under this id)")
        elif st.status == VALID and st.generation is not None and m["generation"] > st.generation:
            out.append(f"ROLLBACK: the anchor inventory is generation {st.generation} but the store's anchor mark "
                       f"records generation {m['generation']}: the anchor file and its witness were rolled back "
                       f"together (older copies put back)")
        head = store_head(store)
        if head["seq"] < m["high_seq"]:
            out.append(f"the store's head seq {head['seq']} is below seq {m['high_seq']} that the store's anchor mark "
                       f"records as anchored: committed history was cut")
        return out

    def _mark_floor(self, st: AnchorState | None) -> tuple[int | None, str]:
        """The highest store-mark generation an AUTHENTICATED inventory or witness records (`mark_floor`), and which
        one says so. The anchor document counts only when its MAC verifies; the witness only when it verifies and
        names this store (an INVALID state during restore still has a verifying witness)."""
        best: tuple[int | None, str] = (None, "")
        doc = (st.doc if st is not None else None) or None
        if isinstance(doc, dict) and doc.get("format") == ANCHOR_FORMAT and self._mac_ok(doc) \
                and doc.get("store_id") == self.store_id and _is_int(doc.get("mark_floor"), 1):
            best = (doc["mark_floor"], f"anchor inventory (generation {doc.get('generation')!r})")
        wit = self._valid_witness()
        if wit is not None and _is_int(wit.get("mark_floor"), 1) and (best[0] is None or wit["mark_floor"] > best[0]):
            best = (wit["mark_floor"], f"anchor witness (generation {wit.get('generation')!r})")
        return best

    def _mark_presence_problems(self, store: Any, mark: Mapping[str, Any] | None, st: AnchorState | None
                                ) -> list[str]:
        """Checkpoint 23 pass 3 (P3-PC-01): the store's mark against what says it must exist. ABSENT: refused when
        the authenticated inventory or witness records a mark floor, or when the store's own genesis (its first
        event, hash-chained and bound by the anchor and every owner authorization's head) was written by code that
        keeps the mark (except while the store holds only that genesis: a crash inside the first bootstrap). OLDER
        COPY: a mark of this store below the recorded floor is refused. A mark from before marks existed (legacy
        inventory and genesis) is still optional."""
        if not callable(getattr(store, "anchor_mark", None)):
            return []
        floor, src = self._mark_floor(st)
        if mark is None or mark.get("store_id") != self.store_id:
            # a mark of ANOTHER store (same key, copied in) stands for nothing of this store's: as good as absent
            what = "MISSING" if mark is None else f"replaced by the mark of store {mark.get('store_id')!r}"
            if floor is not None:
                return [f"the store's log anchor mark is {what} although the {src} records that the store held mark "
                        f"generation {floor}: it was deleted (a store-file writer can delete the mark, not forge it); "
                        f"restore the store file from backup"]
            gp = _genesis_marked_project(store)
            if gp is not None and (mark is None or gp == _genesis_project(self.store_id)) \
                    and not self._only_own_genesis(store):
                return [f"the store's log anchor mark is {what} although the store's genesis (its first event) was "
                        "written by code that keeps the mark: it was deleted (a store-file writer can delete the "
                        "mark, not forge it); restore the store file from backup"]
            return []
        if floor is not None and int(mark["generation"]) < floor:
            return [f"ROLLBACK: the store's log anchor mark is generation {mark['generation']} but the {src} records "
                    f"that the store held mark generation {floor}: an older copy of the mark was written back"]
        return []

    @staticmethod
    def _refuse(store: Any, problems: list[str]) -> None:
        reason = "the signed event-log anchor inventory is invalid: " + "; ".join(problems) + f" ({REMEDY})"
        enter = getattr(store, "enter_read_only", None)
        if callable(enter):
            enter(reason)
        raise Unavailable(reason)

    def open_for_start(self, store: Any, *, by: str = "control-plane start (empty store)") -> list[dict[str, Any]]:
        """What ControlPlane.start trusts (read-only on any doubt, never re-anchored): ABSENT with an EMPTY store is
        the first bootstrap (recorded `init.op == "bootstrap"`); ABSENT with events is a missing anchor (adopt with
        the owner's authorization); INVALID or a wrong identity sends the store read-only with the diagnostics.
        Returns the VALID inventory's checkpoints."""
        with self._locked():
            st = self._state()
            if st.status == ABSENT:
                if _first_event(store) is not None and not self._only_own_genesis(store):
                    self._refuse(store, [
                        "the signed event-log anchor file is missing for a store that already has events, and so is "
                        "its witness (deleted, or never adopted; LogAnchor.adopt with the owner's signed "
                        "authorization for a store from before anchors)"])
                self.bootstrap(store, by=by)
                st = self._state()
            if st.status == INVALID and st.doc is not None and not os.path.lexists(self.witness) \
                    and not self._check_anchor_doc(st.doc) and st.doc.get("generation") == 1 \
                    and (st.doc.get("init") or {}).get("op") == "bootstrap" \
                    and st.doc.get("first_event") is not None and st.doc.get("first_event") == _first_event(store) \
                    and self._only_own_genesis(store):
                self._write_witness(st.doc)       # a crash inside the first bootstrap of an empty store
                self._write_mark(store, st.doc)
                st = self._state()
            if st.status == VALID and (st.doc or {}).get("first_event") is None and _first_event(store) is None:
                # an inventory from before F-core-01 over a still EMPTY store: bind its genesis now (nothing to lose)
                first, cps = self._genesis_bound(store)
                if st.interrupted:
                    self._write_witness(st.doc)              # CORE-05: never two generations ahead of the witness
                self._commit(generation=st.generation + 1, prev=_digest(st.doc), init=st.doc["init"],
                             first_event=first, cps=[dict(c) for c in st.checkpoints] + cps, store=store)
                st = self._state()
            if st.status != VALID:
                self._refuse(store, list(st.problems) + self.mark_problems(store, st))
            idp = self.identity_problems(store, st) + self.mark_problems(store, st)
            if idp:
                self._refuse(store, idp)
            return [dict(c) for c in st.checkpoints]

    def bootstrap(self, store: Any, *, by: str) -> dict[str, Any]:
        """The first initialization of an EMPTY store that has neither anchor file nor witness: generation 1 with an
        explicit `bootstrap` record (never used for a store with events, nor over any existing state)."""
        with self._locked():
            if self._state().status != ABSENT:
                raise ValidationError("the log anchor (or its witness) already exists: not a first bootstrap")
            if _first_event(store) is not None and not self._only_own_genesis(store):
                raise ValidationError("the store already has events: a first bootstrap is only for an empty store "
                                      "(LogAnchor.adopt with the owner's authorization)")
            mark, err = self._store_mark(store)
            if mark is not None or err:
                # checkpoint 23 fix wave 2: an EMPTY store that carries an anchor mark was anchored before: its events
                # were removed (with the anchor file and the witness); never bootstrapped over
                self._refuse(store, [err or f"the store carries the anchor mark of generation {mark['generation']} "
                                            f"(anchored up to seq {mark['high_seq']}) but its events and the anchor "
                                            f"files are gone: removed, not new"])
            first, cps = self._genesis_bound(store)
            return self._commit(generation=1, prev=None, first_event=first, cps=cps, store=store,
                                init={"op": "bootstrap", "by": str(by), "at": utc_timestamp(), "events": 0,
                                      "genesis": dict(first)})

    @property
    def genesis_project(self) -> str:
        """The pseudo-project of the store's own first record: a sealed store has a project key of this name too, so whoever is asked for
        the store's keys must serve it beside the store's real projects."""
        return _genesis_project(self.store_id)

    def _genesis_bound(self, store: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """F-core-01: the store's genesis (written now when the store is empty) and the signed checkpoint of its
        verified head: what generation 1 binds."""
        if _first_event(store) is None:
            _write_genesis(store, self.store_id)
        if not self._only_own_genesis(store):
            raise Conflict("the store gained other events during its first bootstrap (restart the control plane)")
        report = store.verify_chain()
        if not report.ok:
            raise Unavailable("the store's genesis does not verify")
        cps = [sign_checkpoint(checkpoint(p, s, h), self.key) for p, (s, h) in sorted(report.heads.items())]
        return _first_event(store), cps

    def _only_own_genesis(self, store: Any) -> bool:
        """The store holds exactly one event: this store id's genesis (what a crash inside the bootstrap leaves)."""
        evs = []
        for e in store.iter_events():
            evs.append(e)
            if len(evs) > 1:
                return False
        if len(evs) != 1:
            return False
        ev = evs[0]
        try:
            after = (ev.payload or {}).get("projection") or {}
        except Exception:                          # noqa: BLE001 - unreadable (sealed, damaged): not ours
            return False
        data = after.get("data") or {}
        return after.get("entity_type") == f"record:{GENESIS_RECORD}" and data.get("format") == GENESIS_FORMAT \
            and data.get("store_id") == self.store_id

    def anchor(self, store: Any) -> list[dict[str, Any]]:
        """Verify the chain against every held checkpoint of a VALID inventory and the store's identity; on any
        failure the store goes read-only and nothing is anchored (raises Unavailable). Else sign each project's head
        and write the next generation. An interrupted write (witness one generation behind) is rolled forward.
        Returns the new checkpoints."""
        with self._locked():
            st = self._state()
            if st.status == ABSENT:
                raise Unavailable("the signed event-log anchor is not initialized (ControlPlane.start bootstraps an "
                                  "empty store; a store with events is adopted with the owner's authorization)")
            if st.status != VALID:
                self._refuse(store, list(st.problems))
            idp = self.identity_problems(store, st) + self.mark_problems(store, st)
            if idp:
                self._refuse(store, idp)
            held = [dict(c) for c in st.checkpoints]
            report = store.verify_or_read_only(checkpoints=held, checkpoint_key=self.key)
            if not report.ok:
                raise Unavailable("event chain verification failed against the signed log checkpoints: the store is "
                                  "read-only (human restore required)")
            have = {(c["project_id"], c["seq"]) for c in held}
            new = [sign_checkpoint(checkpoint(p, s, h), self.key) for p, (s, h) in sorted(report.heads.items())
                   if (p, s) not in have]
            first = st.doc.get("first_event")         # F-core-01: never bound here (identity_problems refused)
            if new:
                if st.interrupted:
                    # internal review CORE-05: the witness first catches up with the anchor file it is one write behind. Were it
                    # skipped, a second failed witness write in a row would leave the anchor two generations ahead: INVALID, and
                    # the store read-only for good. A write that fails here leaves the state as it was: one behind, VALID
                    self._write_witness(st.doc)
                self._commit(generation=st.generation + 1, prev=_digest(st.doc), init=st.doc["init"],
                             first_event=first, cps=held + new, store=store)
            else:
                if st.interrupted:
                    self._write_witness(st.doc)   # recovery of the interrupted write
                mark, _err = self._store_mark(store)
                if mark is None or mark["generation"] < st.generation:
                    self._write_mark(store, st.doc)          # a mark one write behind (or from before marks)
            return new

    # ------------------------------------------------------------------------------- owner-authorized recovery

    def recovery_binding(self) -> dict[str, Any]:
        """What an owner's restore authorization binds besides the store head (checkpoint 23 fix Fpolicy-07): the
        sha256 of the exact anchor file and witness bytes present now (None when absent). The owner signs it after
        inspecting those files, so the envelope restores only THAT damaged state, never a later one."""
        with self._locked(create=False):
            out = {}
            for name, p in (("anchor", self.path), ("witness", self.witness)):
                try:
                    out[name] = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest() if os.path.lexists(p) else None
                except OSError:
                    out[name] = "unreadable"
            return out

    def _authorized(self, op: str, authorization: Mapping[str, Any] | None, head: Mapping[str, Any],
                    replaces: Mapping[str, Any] | None = None) -> dict:
        if self.authorize is None:
            raise PolicyDenied(f"log anchor {op} refused: no owner-authorization verifier is composed")
        if not isinstance(authorization, Mapping):
            raise PolicyDenied(f"log anchor {op} needs the owner's signed {RECOVERY_CAPABILITY} authorization")
        request = {"capability": RECOVERY_CAPABILITY, "operation": op, "store_id": self.store_id, "head": dict(head)}
        if replaces is not None:
            request["replaces"] = dict(replaces)
        grant = self.authorize(authorization, request)
        if not isinstance(grant, Mapping) or not grant.get("decided_by") or not grant.get("decision_ref"):
            raise PolicyDenied(f"log anchor {op}: the authorization names no decider or decision")
        out = {"by": str(grant["decided_by"]), "decision_ref": str(grant["decision_ref"]),
               "authorization": _digest(authorization)}
        if isinstance(grant.get("nonce"), str) and grant["nonce"]:
            out["nonce"] = grant["nonce"]
        return out

    def adopt(self, store: Any, *, authorization: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        """The explicit, owner-authorized first anchoring of a store that has events but neither anchor file nor
        witness (a deployment from before checkpoint 22). The chain must verify; the authorization binds this store
        id and its exact head. Never called by the control plane itself. Returns the new checkpoints."""
        with self._locked():
            if self._state().status != ABSENT:
                raise ValidationError("the log anchor file or its witness already exists: adoption is only for a "
                                      "store never anchored (an invalid inventory is restored, not adopted)")
            report = store.verify_chain()
            if not report.ok:
                raise Unavailable("the event chain does not verify: nothing to adopt (restore the store)")
            head = store_head(store)
            if head["events"] == 0:
                raise ValidationError("the store is empty: ControlPlane.start bootstraps it")
            who = self._authorized("adopt", authorization, head)
            mark = self._consumable(store, who, head, "adopt", self._state())
            new = [sign_checkpoint(checkpoint(p, s, h), self.key) for p, (s, h) in sorted(report.heads.items())]
            self._commit(generation=int((mark or {}).get("generation") or 0) + 1, prev=None,
                         first_event=_first_event(store), cps=new, store=store,
                         init={"op": "adopt", "at": utc_timestamp(), "head": head, **who})
            return new

    def _consumable(self, store: Any, who: Mapping[str, Any], head: Mapping[str, Any], op: str,
                    st: AnchorState | None = None) -> dict | None:
        """Checkpoint 23 fix wave 2 (Fpolicy-07): single use recorded where the replayed anchor/witness bytes cannot
        restore it: the store's MACed mark (consumed authorizations, highest anchored seq). Refuses a nonce-less
        authorization, one already consumed, a head below the marked seq, and an unverifiable mark. Returns the
        mark (or None when the store carries none)."""
        if not who.get("nonce"):
            raise PolicyDenied(f"an owner {op} authorization carries a nonce (single use)")
        mark, err = self._store_mark(store)
        if err:
            raise PolicyDenied(f"log anchor {op} refused: {err}")
        # checkpoint 23 pass 3 (P3-PC-01): a deleted or older mark no longer reads as "a store from before the mark"
        presence = self._mark_presence_problems(store, mark, st)
        if presence:
            raise PolicyDenied(f"log anchor {op} refused: " + "; ".join(presence))
        if mark is not None:
            if who["authorization"] in mark["consumed"] or who["nonce"] in mark["consumed"]:
                raise PolicyDenied(f"this owner {op} authorization was already used (single use; the store's anchor "
                                   f"mark records it)")
            if head["seq"] < mark["high_seq"]:
                raise Unavailable(f"the store's head seq {head['seq']} is below seq {mark['high_seq']} that the "
                                  f"store's anchor mark records as anchored: committed history was cut (restore the "
                                  f"store from backup)")
        return mark

    def restore(self, store: Any, *, authorization: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        """The explicit, owner-authorized re-establishment of an INVALID inventory (lost/rolled-back/corrupt anchor
        or witness). The chain must verify against every checkpoint that still authenticates individually in the
        present anchor file; the authorization binds this store id and its exact head; the new generation is above
        every one seen and its record names who decided and the problems it replaces."""
        with self._locked():
            st = self._state()
            if st.status != INVALID and not (st.status == VALID and (self.identity_problems(store, st)
                                                                       or self.mark_problems(store, st))):
                raise ValidationError(f"the log anchor is {st.status}: restore is only for an invalid inventory or "
                                      "one whose store identity does not match")
            salvage = [dict(c) for c in ((st.doc or {}).get("checkpoints") or [])
                       if isinstance(c, dict) and set(c) == _CP_KEYS and checkpoint_signature_ok(c, self.key)]
            report = store.verify_chain(checkpoints=salvage, checkpoint_key=self.key)
            if not report.ok:
                raise Unavailable("the event chain does not verify against the surviving signed checkpoints: the "
                                  "history itself is damaged (restore the store from backup)")
            head = store_head(store)
            wit = self._valid_witness()
            if wit is not None and _is_int(wit.get("high_seq")) and head["seq"] < wit["high_seq"]:
                # checkpoint 23 fix Fpolicy-07: the authenticated witness saw sequence high_seq anchored; a store
                # whose head is below it lost committed history (never restored over, whoever authorizes)
                raise Unavailable(f"the store's head seq {head['seq']} is below seq {wit['high_seq']} that the anchor "
                                  f"witness recorded as anchored: committed history was cut (restore the store from "
                                  f"backup)")
            replaces = {"anchor": None, "witness": None}
            for name, p in (("anchor", self.path), ("witness", self.witness)):
                if os.path.lexists(p):
                    try:
                        replaces[name] = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
                    except OSError:
                        replaces[name] = "unreadable"
            who = self._authorized("restore", authorization, head, replaces)
            used = set((wit or {}).get("consumed") or ())
            if who["authorization"] in used or who.get("nonce") in used:
                raise PolicyDenied("this owner restore authorization was already used (single use; the witness "
                                   "records it)")
            mark = self._consumable(store, who, head, "restore", st)
            gens = [g for g in ((st.doc or {}).get("generation"), (st.witness or {}).get("generation"),
                                (mark or {}).get("generation")) if _is_int(g, 1)]
            new = [sign_checkpoint(checkpoint(p, s, h), self.key) for p, (s, h) in sorted(report.heads.items())]
            keep = {(c["project_id"], c["seq"]) for c in new}
            uniq = {(c["project_id"], c["seq"]): c for c in salvage if (c["project_id"], c["seq"]) not in keep}
            self._commit(generation=max(gens, default=0) + 1, prev=None, first_event=_first_event(store),
                         cps=list(uniq.values()) + new, store=store,
                         init={"op": "restore", "at": utc_timestamp(), "head": head, "replaced": list(st.problems),
                               **who})
            return new


def _write_genesis(store: Any, store_id: str) -> None:
    """F-core-01: the first event of an empty anchored store, a versioned record (rebuilt like any other) naming the
    store id and a random nonce, so no other store (even one bootstrapped with the same key and id) has the same
    first event. Refused (Conflict) when the store is not empty any more."""
    from asmh.core.eventlog import EventDraft
    from asmh.core.store import projection
    from asmh.core.transitions import CREATED_TYPE
    pid = _genesis_project(store_id)
    rid = new_id("art")
    etype = f"record:{GENESIS_RECORD}"
    data = {"format": GENESIS_FORMAT, "store_id": store_id, "nonce": os.urandom(16).hex(), "at": utc_timestamp(),
            "project_id": pid}
    after = {"entity_type": etype, "entity_id": rid, "state": "RECORDED", "version": 1, "data": data}
    with store.transaction() as u:
        if u.events.last_seq() != 0:
            raise Conflict("the store is not empty: no genesis")
        ev = u.events.append(EventDraft(pid, CREATED_TYPE, etype, rid, dict(GENESIS_ACTOR),
                                        {"projection": after, "note": "store genesis (F-core-01)"}, subject_version=1,
                                        idempotency_key=GENESIS_MARKED_KEY))
        u.projections.put(projection(etype, rid, "RECORDED", 1, data, ev.seq), expected_version=0)


GENESIS_IDENTITY_FIELDS = frozenset({"format", "store_id", "nonce", "at", "project_id"})


def genesis_identity_only(envelope: Mapping[str, Any], payload: Any) -> dict[str, Any] | None:
    """Checkpoint 23 fix wave 2 (P2-POLICY-CORE-05): the projection data of `envelope` when it is exactly a store
    genesis as `_write_genesis` writes it (subject record:store_genesis, created, its projection data holding ONLY the
    store identity: format, store id, random nonce, time, pseudo-project id); else None. Such a record carries no
    project content, so it is the one plaintext record a store protected after its first start may keep (any other
    field, type or shape is not exempt)."""
    from asmh.core.transitions import CREATED_TYPE
    subject = envelope.get("subject") or {}
    etype = f"record:{GENESIS_RECORD}"
    if envelope.get("type") != CREATED_TYPE or subject.get("type") != etype or not isinstance(payload, Mapping):
        return None
    if not set(payload) <= {"projection", "note", "data_class"} or payload.get("data_class", "EVIDENCE_AUDIT") \
            != "EVIDENCE_AUDIT" or not isinstance(payload.get("note", ""), str):
        return None
    after = payload.get("projection")
    if not isinstance(after, Mapping) or set(after) != {"entity_type", "entity_id", "state", "version", "data"} \
            or after.get("entity_type") != etype or after.get("entity_id") != subject.get("id"):
        return None
    data = after.get("data")
    if not isinstance(data, Mapping) or set(data) != GENESIS_IDENTITY_FIELDS or data.get("format") != GENESIS_FORMAT \
            or not all(isinstance(v, str) for v in data.values()) or data.get("project_id") != envelope.get(
                "project_id"):
        return None
    return dict(data)


def _genesis_project(store_id: str) -> str:
    """The pseudo-project id of `store_id`'s genesis (deterministic: the genesis envelope names its store this way)."""
    seed = hashlib.sha256(f"asmh-store-genesis\x00{store_id}".encode()).digest()
    return new_id("prj", ms=0, rand=seed[:10])


def _genesis_marked_project(store: Any) -> str | None:
    """Checkpoint 23 pass 3 (P3-PC-01): when the store's first event is a genesis written by code that keeps the
    anchor mark (its envelope's idempotency key), the genesis's pseudo-project id (it names the store id it was
    written for); else None. Read from the plaintext envelope, never from a sealed payload."""
    for e in store.iter_events():
        env = e.envelope if hasattr(e, "envelope") else e
        if env.get("seq") == 1 and (env.get("subject") or {}).get("type") == f"record:{GENESIS_RECORD}" \
                and env.get("idempotency_key") == GENESIS_MARKED_KEY:
            return str(env.get("project_id"))
        return None
    return None


def _genesis_requires_mark(store: Any) -> bool:
    return _genesis_marked_project(store) is not None


def _first_event(store: Any) -> dict[str, Any] | None:
    for e in store.iter_events():
        env = e.envelope if hasattr(e, "envelope") else e
        return {"seq": env["seq"], "hash": env["hash"]}
    return None


def store_head(store: Any) -> dict[str, Any]:
    """{events, seq, hash} of the store's last event (what an owner's recovery authorization binds)."""
    n, last = 0, None
    for e in store.iter_events():
        n += 1
        last = e.envelope if hasattr(e, "envelope") else e
    return {"events": n, "seq": last["seq"] if last else 0, "hash": last["hash"] if last else None}


__all__ = ["ABSENT", "ANCHOR_FORMAT", "GENESIS_MARKED_KEY", "GENESIS_RECORD", "INVALID", "MARK_FORMAT",
           "RECOVERY_CAPABILITY", "VALID", "WITNESS_FORMAT", "AnchorState", "genesis_identity_only",
           "LogAnchor", "store_head"]
