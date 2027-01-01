"""Checkpoint 27 / CP26-01: the decision channel's consumer acknowledgement store (the "ack store").

A signed owner decision is published into a channel directory (``asmh.evals.owner_decision``: the stakeholder map
``<review dir>/<project>/stakeholder-map.json``, the requirement review ``<review dir>/<project>/<review>/decision.json``)
and consumed there by :class:`asmh.evals.requirement_review.SignedRequirementReview`. The publisher can prove a delivery
by its receipt or by the delivered inode, but not after a crash between its publication (the link) and its receipt
once the channel consumed, moved away or deleted the delivered name: then only the CONSUMER knows whether the decision
was applied. This store is how the consumer says so, in the channel directory itself, one store per directory:

* ``<dir>/.owner-decision-acks/STORE.json``: created ONCE by the consumer (:func:`ensure_store`, before the directory
  can receive a decision: when the consumer writes the packet the decision answers), binding the store to the real
  path of its directory. Without it nothing is known (ABSENT), and the publisher never redelivers.
* ``<hex>.claim.json``: written by the consumer, durably and no-clobber, BEFORE it applies a decision whose signed
  digest (``record_digest`` of the decision as read, the publisher's journal ``decision_digest``) is ``sha256:<hex>``.
* ``<hex>.outcome.json``: written by the consumer AFTER its state transaction: APPLIED (recorded in the consumer's
  state store together with its authoritative acknowledgement ``record:owner_decision_ack``, asmh.req.service),
  DUPLICATE (that acknowledgement already existed: not applied again) or REFUSED (read and refused; nothing applied).
  An APPLIED or DUPLICATE outcome is final; REFUSED may later become APPLIED (a decision refused while its review was
  not yet open is applied by a later round).

What the publisher may conclude (:func:`status`): an outcome = the channel consumed the decision (never deliver it
again); a claim with no outcome = it may be applied (UNPROVEN: escalate); a VALID store with neither = the consumer
never began to apply this decision (the one case a publisher may redeliver, once). Anything malformed (empty, not a
regular file, a link, several names, writable by others, bound to another directory or digest) is INVALID and proves
nothing.

TRUST ANCHOR: the channel directory and this store are the runner OS user's own, not group/other writable (the
publisher checks both, as it checks the output directory); written only by the consumer. No key is held on the runner
(CP23-05), so, like the publisher's journal and receipt, nothing here carries a MAC: anything running as the runner
user can forge it. That residual is bounded by the authoritative acknowledgement in the consumer's state store: a
rolled-back or deleted claim can at worst cause one redelivery, which the consumer refuses as a DUPLICATE (it checks
that acknowledgement before applying and creates it create-only in the application's own transaction); a forged
outcome can at worst stop a redelivery (fail safe: the decision is then not applied, and the owner sees the request
open).
"""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ACK_DIR = ".owner-decision-acks"
STORE_FILE = "STORE.json"
STORE_FORMAT = "asmh-decision-ack-store/1"
ACK_FORMAT = "asmh-decision-ack/1"
CLAIM, OUTCOME = "claim", "outcome"
APPLIED, DUPLICATE, REFUSED = "APPLIED", "DUPLICATE", "REFUSED"
OUTCOMES = (APPLIED, DUPLICATE, REFUSED)
FINAL = (APPLIED, DUPLICATE)
# status() results
STORE_ABSENT, STORE_INVALID, INVALID, NONE, CLAIMED = "STORE_ABSENT", "STORE_INVALID", "INVALID", "NONE", "CLAIMED"
CONSUMED_BY_CHANNEL = OUTCOMES                # an outcome: the channel consumed the decision
_DIGEST = re.compile(r"^sha256:([0-9a-f]{64})\Z")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_LIMIT = 1 << 16


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hex(digest: Any) -> str:
    m = _DIGEST.match(str(digest))
    if not m:
        raise ValueError(f"not a sha256 decision digest: {digest!r}")
    return m.group(1)


def digest_of(decision: Any) -> str | None:
    """The signed digest the publisher's journal binds (``record_digest`` of the decision as read), or None when the
    file is not a JSON document a digest can be taken of."""
    from asmh.core.api import record_digest
    try:
        return record_digest(decision)
    except Exception:  # noqa: BLE001 - an undigestable document is not a publisher's decision
        return None


def _real(directory: Any) -> Path:
    return Path(os.path.realpath(os.path.abspath(directory)))


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_dir(p: Path) -> bool:
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and not stat.S_IMODE(st.st_mode) & 0o022


def _read_doc(p: Path) -> tuple[dict | None, str]:
    """(document, '') for a private regular file of this user with one name holding a JSON object; (None, why)
    otherwise ((None, '') when it is absent)."""
    try:
        fd = os.open(p, os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None, ""
    except OSError as e:
        return None, f"{p.name} cannot be opened as a regular file ({type(e).__name__})"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"{p.name} is not a regular file"
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022 or st.st_nlink != 1:
            return None, f"{p.name} is not a private, single-named file of this user"
        raw = b""
        while len(raw) <= _LIMIT:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(fd)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, f"{p.name} is not readable JSON (empty or malformed)"
    if not isinstance(doc, dict):
        return None, f"{p.name} is not a JSON object"
    return doc, ""


def _put(p: Path, doc: dict, *, replace: bool) -> bool:
    """Write `doc` whole at `p` (a private temporary file, fsynced, then linked no-clobber, or renamed over `p` when
    `replace`), then fsync the directory. Returns False when `p` existed and `replace` is false."""
    tmp = p.with_name(f".{p.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    raw = json.dumps(doc, sort_keys=True).encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        if replace:
            os.replace(tmp, p)
        else:
            try:
                os.link(tmp, p)
            except FileExistsError:
                return False
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
    _fsync_dir(p.parent)
    return True


def store_path(directory: Any) -> Path:
    return _real(directory) / ACK_DIR


def ensure_store(directory: Any) -> Path:
    """CONSUMER ONLY: the ack store of the channel directory `directory` (created with its manifest when absent).
    Raises PermissionError when a store is there that is not a private directory of this user with its manifest
    bound to this directory (the consumer never applies into a store it cannot trust)."""
    d = _real(directory)
    s = d / ACK_DIR
    if not os.path.lexists(s):
        try:
            os.mkdir(s, 0o700)
        except FileExistsError:
            pass
        _fsync_dir(d)
    if not _private_dir(s):
        raise PermissionError(f"{s} is not a private directory of this user: the decision ack store is not usable")
    for tmp in s.glob(".*.tmp-*"):                        # FR-08-5: killed between link and unlink in _put, a record has two names
        try:
            if os.path.samestat(os.lstat(tmp), os.lstat(s / tmp.name[1:].rsplit(".tmp-", 1)[0])):
                os.unlink(tmp)
        except FileNotFoundError:                         # not published, or gone meanwhile
            pass
    if not os.path.lexists(s / STORE_FILE):
        _put(s / STORE_FILE, {"format": STORE_FORMAT, "dir": str(d), "created_at": _ts()}, replace=False)
    doc, why = _read_doc(s / STORE_FILE)
    if doc is None or doc.get("format") != STORE_FORMAT or doc.get("dir") != str(d):
        raise PermissionError(f"{s / STORE_FILE} is not this directory's ack store manifest {why}".rstrip())
    return s


def _ack(directory: Path, digest: str, kind: str, file: str, **more: Any) -> dict:
    return {"format": ACK_FORMAT, "kind": kind, "decision_digest": digest, "dir": str(directory), "file": file,
            "at": _ts(), **more}


def claim(directory: Any, digest: str, file: str, inode: list | None = None) -> None:
    """CONSUMER ONLY, before applying: the durable, no-clobber claim of decision `digest` read from `file` (the
    channel file's inode, when given, tells a later round the same file from another delivery of the same bytes; an
    earlier claim of the same digest stands: the consumer was interrupted and tries again)."""
    s = ensure_store(directory)
    _put(s / f"{_hex(digest)}.{CLAIM}.json", _ack(_real(directory), digest, CLAIM, file, inode=inode), replace=False)


def claim_of(directory: Any, digest: str) -> dict | None:
    """CONSUMER: its own valid claim of `digest` in `directory` (None: none, or not a valid one)."""
    s = store_path(directory)
    if not _private_dir(s):
        return None
    doc, _ = _read_doc(s / f"{_hex(digest)}.{CLAIM}.json")
    if doc is None or doc.get("format") != ACK_FORMAT or doc.get("kind") != CLAIM \
            or doc.get("decision_digest") != digest or doc.get("dir") != str(_real(directory)):
        return None
    return doc


def record_outcome(directory: Any, digest: str, file: str, outcome: str, note: str = "") -> None:
    """CONSUMER ONLY, after its state transaction: the outcome of decision `digest`. APPLIED and DUPLICATE are final
    (never replaced); REFUSED is replaced by a later APPLIED or DUPLICATE."""
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome is one of {OUTCOMES}")
    s = ensure_store(directory)
    p = s / f"{_hex(digest)}.{OUTCOME}.json"
    cur, _ = _read_doc(p)
    if cur is not None and cur.get("outcome") in FINAL:
        return
    _put(p, _ack(_real(directory), digest, OUTCOME, file, outcome=outcome, note=str(note)[:500]),
         replace=cur is not None or os.path.lexists(p))


def pending_claims(directory: Any) -> list[tuple[str, str]]:
    """CONSUMER: (digest, file) of each decision claimed in `directory` with no outcome yet (an interrupted
    application: the consumer completes the outcome from its state store)."""
    s = store_path(directory)
    if not _private_dir(s):
        return []
    out = []
    for p in sorted(s.glob(f"*.{CLAIM}.json")):
        h = p.name.split(".", 1)[0]
        if not re.fullmatch(r"[0-9a-f]{64}", h) or os.path.lexists(s / f"{h}.{OUTCOME}.json"):
            continue
        doc, _ = _read_doc(p)
        if doc is not None and doc.get("decision_digest") == "sha256:" + h and isinstance(doc.get("file"), str):
            out.append(("sha256:" + h, doc["file"]))
    return out


def status(directory: Any, digest: str, file: str | None = None) -> tuple[str, dict | None, str]:
    """PUBLISHER (read only): what the consumer's ack store of `directory` says about decision `digest`:
    (STORE_ABSENT | STORE_INVALID | INVALID | NONE | CLAIMED | APPLIED | DUPLICATE | REFUSED, the outcome or claim
    document, why). `file` (the channel file name) must be the one each record names, when given."""
    d = _real(directory)
    s = d / ACK_DIR
    if not os.path.lexists(s):
        return STORE_ABSENT, None, f"no consumer ack store in {d}"
    if not _private_dir(s):
        return STORE_INVALID, None, f"{s} is not a private directory of this user"
    man, why = _read_doc(s / STORE_FILE)
    if man is None:
        return STORE_INVALID, None, f"{s} has no valid manifest ({why or 'absent'})"
    if man.get("format") != STORE_FORMAT or man.get("dir") != str(d):
        return STORE_INVALID, None, f"{s / STORE_FILE} is not this directory's ack store (bound to {man.get('dir')!r})"
    h = _hex(digest)
    found: dict[str, dict] = {}
    for kind in (CLAIM, OUTCOME):
        p = s / f"{h}.{kind}.json"
        if not os.path.lexists(p):
            continue
        doc, why = _read_doc(p)
        if doc is None:
            return INVALID, None, f"{p}: {why}"
        off = [k for k, v in {"format": ACK_FORMAT, "kind": kind, "decision_digest": digest, "dir": str(d)}.items()
               if doc.get(k) != v]
        if file is not None and doc.get("file") != file:
            off.append("file")
        if kind == OUTCOME and doc.get("outcome") not in OUTCOMES:
            off.append("outcome")
        if off:
            return INVALID, None, f"{p} is not this decision's {kind} (differs in {off})"
        found[kind] = doc
    if OUTCOME in found:
        o = found[OUTCOME]
        return o["outcome"], o, f"the consumer recorded {o['outcome']} for {digest} at {o.get('at')}"
    if CLAIM in found:
        return CLAIMED, found[CLAIM], (f"the consumer claimed {digest} at {found[CLAIM].get('at')} and recorded no "
                                       "outcome (it may have been applied)")
    return NONE, None, f"the consumer ack store {s} holds no claim and no outcome for {digest} (never applied)"


__all__ = ["ACK_DIR", "APPLIED", "CLAIMED", "CONSUMED_BY_CHANNEL", "DUPLICATE", "INVALID", "NONE", "REFUSED",
           "STORE_ABSENT", "STORE_INVALID", "claim", "claim_of", "digest_of", "ensure_store", "pending_claims", "record_outcome",
           "status", "store_path"]
