"""Checkpoint 24 / CP23-05: the owner's decisions are signed OFF the runner.

The owner's OWNER_APPROVER key never sits on the builder machine or on any runner (paid or free). A runner that needs
an owner decision (today: the stakeholder map and the REQUIREMENT_REVIEW of a real-model trial) exports an exact,
digest-bound REQUEST; the owner carries it to their own, independently controlled machine, checks it with a standalone
verifier that needs no runner state (:func:`check_request`: only the request file and this code), signs it offline
(the existing per-kind signing code, then :func:`seal`), and carries ONLY the signed decision back. The runner applies it
(:func:`import_decision`) only after checking, against ITS OWN copy of the request:

* the signature: an ACTIVE register entry for the signer's identity, role and key id in the reviewer register the
  caller passes (the PROTECTED governance ref's copy, ``$ASMH_REVIEWER_REGISTER``), verified with the register alone
  (SSH-ED25519; an HMAC owner key would have to be on the runner to verify, so it is refused when signing);
* the exact scope: kind, request id and digest, packet digest, runner name, the per-kind scope (project, review, set,
  binding, ask / map digest) and the expiry are all equal to the runner's copy (the transferred request is never
  trusted), and the inner decision verifies with the per-kind verifier for exactly that packet;
* the expiry: the runner's own clock before the request's ``expires_at`` (at most :data:`MAX_TTL_S` after issue);
* single use with durable delivery (checkpoint 25 / CP24-03): one digest-bound journal per request id in the
  runner's ledger directory, ``<request id>.used``, created no-clobber (a second creation fails) and advanced
  RECORDED -> PUBLISHED -> CONSUMED. The output target is checked BEFORE anything is recorded; RECORDED binds the
  request digest, the exact envelope digest, the output path and the output bytes' digest; PUBLISHED means the
  complete output is staged and fsynced; CONSUMED means it was renamed into place and its directory fsynced. Only
  CONSUMED is final: an exact replay of the SAME envelope to the SAME output resumes a RECORDED or PUBLISHED journal
  idempotently (a failed write, a stale conflict removed, a killed process); any other envelope or output for that
  request is refused, and after CONSUMED everything for that request is refused (replay). Before, the id was recorded
  with O_EXCL before the caller even checked its output, so a failed delivery burned the decision.
* proof of delivery is a receipt, never a name (checkpoint 26 / CP25-02). The journal carries a fresh transaction id
  and, at PUBLISHED, the inode of the staged copy; the staged copy is LINKED to the output name (atomic, never
  overwrites: no exists-then-rename); only then a receipt ``<request id>.receipt`` is written no-clobber in the ledger,
  bound to the request id and digest, the envelope digest, the full decision digest, the signer, the output path and
  its bytes' digest, the channel file (kind, path, delivered inode) and the transaction id; the journal then becomes
  DELIVERED (binding the receipt's sha256) and CONSUMED. Recovery accepts as proof only that receipt (regular file of
  this user, not a link, one name, not group/other writable, every field equal) or, before it exists, the published
  inode itself holding exactly the bytes (where the channel moved it); a directory entry with a matching name, a copy,
  a link or another request's file proves nothing. A receipt that is not this delivery's, a missing receipt once the
  journal says it was written, or a pending journal past expiry without proof is an explicit
  :class:`DeliveryEscalation` (journal ESCALATED: never CONSUMED without proof, never delivered twice, never dropped).
  The output directory must be this user's and not group/other writable. The trust anchor is the journal's: the
  ledger directory (this user's, not group/other writable); no key is held on the runner, so neither carries a MAC.
* at most once (checkpoint 27 / CP26-01). Before, PUBLISHED was written when the staged copy was complete and the
  link followed; a publisher that died after the link and before its receipt, once the channel had consumed, moved or
  deleted the delivered name, left exactly the state of a crash BEFORE the link, and the retry published the decision
  again. Now the staging journal write IS the publication intent (PUBLISHED, ``intent`` n, atomic, durable before any
  link), so a PUBLISHED journal without a receipt and without the delivered inode is AMBIGUOUS unless the journal
  proves that intent was never linked (``unlinked``: POSIX link() failed, so no link was created, and the staged inode
  still had one name). An ambiguous delivery is resolved only by the CONSUMER's record (asmh.evals.decision_acks: the
  channel directory's ack store, kept by asmh.evals.requirement_review, whose state transaction acknowledges every
  signed decision it applies, ``record:owner_decision_ack``, create-only): an outcome for this decision digest proves
  the channel consumed it (finalised CONSUMED, the receipt names that acknowledgement; never published again); a valid
  store with no claim and no outcome proves it was never applied (redelivered ONCE, ``redelivered`` records why);
  anything else (no store, an invalid store or record, a claim without an outcome, an ambiguity after the one
  redelivery, a checkpoint 26 journal) is ESCALATED as UNPROVEN, never delivered again, and listed for the owner
  (:func:`delivery_escalations`); an UNPROVEN escalation is later finalised only by that consumer proof. Past expiry
  nothing is delivered again (NOT_APPLIED where the store proves it was never applied). The consumer itself refuses a
  second delivery of an acknowledged decision (DUPLICATE), so even a forged or rolled-back ack store (the same-user
  residual: no MAC without a key on the runner) cannot make a decision apply twice.

No new cryptography: signatures are ``LoadedCredential.sign`` / ``ReviewerTrust.verify`` (asmh.evals.reviewers),
digests are ``record_digest`` (RFC 8785 + SHA-256). This module holds no key and makes none.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest, same_json, thaw

REQUEST_FORMAT = "asmh-owner-decision-request/1"
DECISION_FORMAT = "asmh-owner-decision/1"
MAX_TTL_S = 24 * 3600                       # an exported request is answerable for one day at most
DEFAULT_TTL_S = 24 * 3600
STAKEHOLDER_MAP, REQUIREMENT_REVIEW = "stakeholder-map", "requirement-review"
# CR-0029 (owner decision 2026-12-21): the owner's signed data-admission statement of a project (the packet is the
# plane's ControlPlane.data_admission_packet; the delivered decision is the signed statement admit_project_data takes)
DATA_ADMISSION = "data-admission"
KINDS = (STAKEHOLDER_MAP, REQUIREMENT_REVIEW, DATA_ADMISSION)
_ID = re.compile(r"^odr-[0-9a-f]{32}\Z")
_RUNNER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
_TS = "%Y-%m-%dT%H:%M:%SZ"


def _ts(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime(_TS)


def _parse(v: Any) -> datetime | None:
    try:
        return datetime.strptime(str(v), _TS).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _now(now: datetime | None) -> datetime:
    return now if now is not None else datetime.now(timezone.utc)


def _signer_roles(kind: str) -> tuple[str, ...]:
    from asmh.req.api import MAP_SIGNER_ROLES, REVIEW_SIGNER_ROLES
    if kind == DATA_ADMISSION:
        from asmh.core.api import DATA_ADMISSION_SIGNER_ROLES
        return DATA_ADMISSION_SIGNER_ROLES
    return MAP_SIGNER_ROLES if kind == STAKEHOLDER_MAP else REVIEW_SIGNER_ROLES


def scope_of(kind: str, packet: Mapping[str, Any]) -> dict:
    """What a decision of this kind is FOR, taken from the packet the runner wrote (and checked against it)."""
    from asmh.req.api import MAP_PACKET_FORMAT, REVIEW_PACKET_FORMAT as PACKET_FORMAT
    p = thaw(dict(packet))
    if kind == STAKEHOLDER_MAP:
        if p.get("format") != MAP_PACKET_FORMAT or not isinstance(p.get("map"), list) or not p.get("project_id"):
            raise ValidationError("not a stakeholder map packet")
        if p.get("digest") != record_digest({"map": p["map"]}):
            raise ValidationError("the stakeholder map packet's map digest does not match its map")
        return {"project_id": p["project_id"], "map_digest": p["digest"]}
    if kind == REQUIREMENT_REVIEW:
        if p.get("format") != PACKET_FORMAT or not p.get("ask") or not isinstance(p.get("items"), list):
            raise ValidationError("not a requirement review packet with an open ask")
        return {"project_id": p["project_id"], "review_id": p["review_id"], "set_digest": p["set_digest"],
                "binding": p["binding"], "ask": p["ask"], "items_digest": record_digest(sorted(p["items"]))}
    if kind == DATA_ADMISSION:
        from asmh.core.api import check_data_packet
        st = check_data_packet(p)
        return {"project_id": st["project_id"], "statement_digest": p["statement_digest"]}
    raise ValidationError(f"unknown decision kind {kind!r} (one of {list(KINDS)})")


def build_request(kind: str, packet: Mapping[str, Any], *, runner: str, ttl_s: int = DEFAULT_TTL_S,
                  now: datetime | None = None) -> dict:
    """The runner's export: the exact packet, its digest, what it is for, the runner, a fresh request id and an
    expiry. The runner keeps this file (its own copy is what an import is checked against) and prints its digest."""
    if not isinstance(runner, str) or not _RUNNER.match(runner):
        raise ValidationError("--runner: a runner name of letters, digits, '.', '_' or '-'")
    if not isinstance(ttl_s, int) or not 60 <= ttl_s <= MAX_TTL_S:
        raise ValidationError(f"ttl {ttl_s!r}: between 60 s and {MAX_TTL_S} s")
    t = _now(now)
    pk = thaw(dict(packet))
    return {"format": REQUEST_FORMAT, "kind": kind, "request_id": "odr-" + secrets.token_hex(16), "runner": runner,
            "scope": scope_of(kind, pk), "packet_digest": record_digest(pk), "issued_at": _ts(t),
            "expires_at": _ts(t + timedelta(seconds=ttl_s)), "packet": pk}


def check_request(request: Any, *, expect_digest: str | None, now: datetime | None = None) -> dict:
    """The standalone verifier (owner's machine, and the runner's own copy at import): the request is well formed,
    its packet hashes to its packet digest, its scope is the packet's, it is not expired and its whole digest is
    ``expect_digest`` (the digest the runner printed in its job log; None only on the runner, for its own copy).
    Needs nothing but the request: no runner state, no register, no key. Returns a summary to show the owner."""
    return _check_request(request, expect_digest=expect_digest, now=now, check_expiry=True)


def _check_request(request: Any, *, expect_digest: str | None, now: datetime | None, check_expiry: bool) -> dict:
    if not isinstance(request, Mapping) or request.get("format") != REQUEST_FORMAT:
        raise ValidationError(f"not a {REQUEST_FORMAT} request")
    r = thaw(dict(request))
    if r.get("kind") not in KINDS:
        raise ValidationError(f"unknown decision kind {r.get('kind')!r}")
    if not _ID.match(str(r.get("request_id"))) or not _RUNNER.match(str(r.get("runner"))):
        raise ValidationError("malformed request id or runner")
    if not isinstance(r.get("packet"), dict) or record_digest(r["packet"]) != r.get("packet_digest"):
        raise ValidationError("the packet digest does not match the packet (changed in transit)")
    if scope_of(r["kind"], r["packet"]) != r.get("scope"):
        raise ValidationError("the request's scope is not its packet's")
    issued, expires = _parse(r.get("issued_at")), _parse(r.get("expires_at"))
    if issued is None or expires is None or not timedelta(0) < expires - issued <= timedelta(seconds=MAX_TTL_S):
        raise ValidationError(f"malformed validity window (at most {MAX_TTL_S} s)")
    digest = record_digest(r)
    if expect_digest is not None and digest != expect_digest:
        raise ValidationError(f"request digest {digest} is not the expected {expect_digest} (the runner printed the "
                              "expected one in its job log: compare out of band)")
    if check_expiry and _now(now) >= expires:
        raise ValidationError(f"the request expired at {r['expires_at']}: ask the runner for a new export")
    return {"kind": r["kind"], "request_id": r["request_id"], "runner": r["runner"], "scope": r["scope"],
            "packet_digest": r["packet_digest"], "request_digest": digest, "issued_at": r["issued_at"],
            "expires_at": r["expires_at"]}


def summary_lines(summary: Mapping[str, Any]) -> list[str]:
    return [f"Owner decision request {summary['request_id']} ({summary['kind']}) from runner {summary['runner']}",
            f"  request digest {summary['request_digest']}", f"  packet digest  {summary['packet_digest']}",
            f"  scope {json.dumps(summary['scope'], sort_keys=True)}",
            f"  valid {summary['issued_at']} .. {summary['expires_at']} (once)"]


def confirm_with_request(summary: Mapping[str, Any], confirm: Callable[[str], str]) -> Callable[[str], str]:
    """The per-kind confirmation prompt, preceded by the request it answers (one phrase covers both)."""
    head = "\n".join(summary_lines(summary)) + "\n\n"
    return lambda text: confirm(head + text)


def seal(request: Mapping[str, Any], inner: Mapping[str, Any], credential: Any, *,
         now: datetime | None = None) -> dict:
    """The owner's offline envelope: binds the inner signed decision (the per-kind record the runner's channel
    ingests) to exactly this request (id, digest, packet digest, scope, runner, expiry), signed with the same key."""
    from asmh.evals.reviewers import SSH_ED25519
    if getattr(credential, "algorithm", None) != SSH_ED25519:
        raise PolicyDenied("offline owner decisions are signed with an SSH-ED25519 key: the runner verifies with the "
                           "public register alone (an HMAC key would have to be on the runner to verify)")
    summary = check_request(request, expect_digest=None, now=now)
    r = thaw(dict(request))
    if credential.role not in _signer_roles(r["kind"]):
        raise PolicyDenied(f"a {credential.role} key cannot sign a {r['kind']} decision")
    inner = thaw(dict(inner))
    body = {"format": DECISION_FORMAT, "kind": r["kind"], "request_id": r["request_id"],
            "request_digest": summary["request_digest"], "packet_digest": r["packet_digest"], "runner": r["runner"],
            "scope": r["scope"], "expires_at": r["expires_at"], "decision_digest": record_digest(inner),
            "signer": {"identity": credential.identity, "role": credential.role, "key_id": credential.key_id},
            "signed_at": _ts(_now(now))}
    return {"body": body, "decision": inner, "signature": credential.sign(body)}


def _verify_inner(kind: str, packet: Mapping[str, Any], inner: Any, trust: Any) -> dict:
    from asmh.req.api import verify_review_decision, verify_stakeholder_map
    if kind == DATA_ADMISSION:
        from asmh.core.api import check_data_packet, verify_data_statement
        st = check_data_packet(packet)
        body = verify_data_statement(inner, trust, expect=st)       # every statement field is the exported packet's
        return dict(body["attested_by"])
    if kind == STAKEHOLDER_MAP:
        body = verify_stakeholder_map(inner, trust, project_id=packet["project_id"])
        if not same_json(body["map"], packet["map"]):
            raise PolicyDenied("the signed stakeholder map is not the exported packet's map")
        return dict(body["confirmed_by"])
    body = verify_review_decision(inner, trust, project_id=packet["project_id"], review_id=packet["review_id"],
                                  set_digest=packet["set_digest"], binding=packet["binding"],
                                  items=list(packet["items"]), ask=packet["ask"])
    return dict(body["reviewer"])


def _ledger_dir(ledger: Any) -> Path:
    d = Path(ledger)
    try:
        st = os.lstat(d)
    except FileNotFoundError:
        raise PolicyDenied(f"no single-use ledger at {d}: refused (fail closed)") from None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022:
        raise PolicyDenied(f"the single-use ledger {d} must be a directory of this user, not writable by others")
    return d


def _verified(request: Mapping[str, Any], decision: Any, trust: Any, *, runner: str,
              now: datetime | None) -> tuple[dict, dict, dict, dict, bool]:
    """Every check of an import (unchanged since checkpoint 24): register, runner, exact scope, signature, the
    enclosed decision and its signer. Returns (request, summary, envelope body, inner decision, expired). Writes
    nothing. Expiry is returned, not raised (CP25-02): an expired request records and delivers nothing new, but the
    import still identifies its pending journal to settle it explicitly (:func:`_settle_expired`)."""
    if trust is None or not callable(getattr(trust, "verify", None)):
        raise PolicyDenied("no reviewer register: an owner decision cannot be verified (fail closed)")
    try:
        summary = _check_request(request, expect_digest=None, now=now, check_expiry=False)
    except ValidationError as e:
        raise PolicyDenied(f"the runner's own request is not answerable: {e}") from None
    r = thaw(dict(request))
    expired = _now(now) >= _parse(r["expires_at"])
    if r["runner"] != runner:
        raise PolicyDenied(f"the request was exported by runner {r['runner']!r}, not this runner {runner!r}")
    if not isinstance(decision, Mapping) or not isinstance(decision.get("body"), Mapping):
        raise ValidationError("not a signed owner decision")
    body = thaw(dict(decision["body"]))
    want = {"format": DECISION_FORMAT, "kind": r["kind"], "request_id": r["request_id"],
            "request_digest": summary["request_digest"], "packet_digest": r["packet_digest"], "runner": r["runner"],
            "scope": r["scope"], "expires_at": r["expires_at"]}
    off = sorted(k for k, v in want.items() if body.get(k) != v)
    if off:
        raise PolicyDenied(f"the signed decision answers another request (scope mismatch in {off})")
    signer = body.get("signer") or {}
    if signer.get("role") not in _signer_roles(r["kind"]):
        raise PolicyDenied(f"a {signer.get('role')} key cannot sign a {r['kind']} decision")
    trust.verify(str(signer.get("identity")), str(signer["role"]), str(signer.get("key_id")), body,
                 decision.get("signature"), "owner decision")
    inner = decision.get("decision")
    if not isinstance(inner, Mapping) or record_digest(thaw(dict(inner))) != body.get("decision_digest"):
        raise PolicyDenied("the enclosed decision is not the one the owner signed")
    who = _verify_inner(r["kind"], r["packet"], inner, trust)
    if (who.get("identity"), who.get("role"), who.get("key_id")) != (signer.get("identity"), signer.get("role"),
                                                                    signer.get("key_id")):
        raise PolicyDenied("the enclosed decision was signed by another key than the envelope")
    return r, summary, body, thaw(dict(inner)), expired


# ------------------------------------------------------------------------------- durable delivery (CP24-03, CP25-02)
JOURNAL_FORMAT = "asmh-owner-decision-journal/3"
_JOURNAL_V2 = "asmh-owner-decision-journal/2"        # checkpoint 26 journals (receipts; no publication intent)
_JOURNAL_V1 = "asmh-owner-decision-journal/1"        # checkpoint 25 journals (no transaction id, no receipt)
_RECEIPT_ERA = (JOURNAL_FORMAT, _JOURNAL_V2)
RECEIPT_FORMAT = "asmh-owner-decision-receipt/1"
RECORDED, PUBLISHED, DELIVERED, CONSUMED, ESCALATED = "RECORDED", "PUBLISHED", "DELIVERED", "CONSUMED", "ESCALATED"
_BOUND = ("request_id", "request_digest", "envelope_digest", "decision_digest", "signer", "out", "out_digest")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
ABSENT, VALID, INVALID = "ABSENT", "VALID", "INVALID"
# checkpoint 26 cold review: every escalation says what is known about the delivery (journal `escalation_delivery`).
# DELIVERED: the journal committed the delivery (state DELIVERED); only its receipt, the proof, is missing or not
# this delivery's: the decision WAS delivered and a second decision must not be asked for. NOT_DELIVERED: provably
# never published (journal RECORDED, or PUBLISHED with the staged copy holding the only name of its inode). UNPROVEN:
# anything else (whether it was delivered cannot be proven).
# checkpoint 27 / CP26-01: NOT_APPLIED: it may have been published, but the consumer's acknowledgement store proves it
# was never applied (the request expired before it could be delivered again).
ESC_DELIVERED, ESC_NOT_DELIVERED, ESC_UNPROVEN = "DELIVERED", "NOT_DELIVERED", "UNPROVEN"
ESC_NOT_APPLIED = "NOT_APPLIED"
_ESC_NEXT = {
    ESC_DELIVERED: "The decision WAS delivered (its journal committed the delivery); only its receipt, the proof of "
                   "that delivery, is missing or not verifiable. Do NOT ask the owner for a second decision: check "
                   "{out} and the channel's record by hand and restore the proof",
    ESC_NOT_DELIVERED: "The decision was NOT delivered. Check {out} and the channel's record by hand, then ask the "
                       "runner for a new export (a new request)",
    ESC_UNPROVEN: "Whether the decision was delivered cannot be proven. Check {out} and the channel's record by hand, "
                  "then ask the runner for a new export (a new request) only if the decision was not applied",
    ESC_NOT_APPLIED: "The decision may have been published, but the channel's acknowledgement store shows it was "
                     "never applied. Check {out} and the channel's record by hand, then ask the runner for a new "
                     "export (a new request)",
}


class DeliveryEscalation(PolicyDenied):
    """The explicit recovery result (CP25-02) when a pending delivery can be neither proven nor safely repeated: its
    receipt is missing although the journal says it was written, something that is not this delivery's receipt is in
    its place, the staged copy has a name outside the output directory, the journal predates receipts, or the request
    expired before the delivery was committed. The journal is ESCALATED (kept: never CONSUMED without proof, nothing
    delivered again, never deleted) and every later import of the request says so, with what is known about the
    delivery (journal `escalation_delivery`): a DELIVERED journal WAS delivered and only its receipt is missing (no
    second decision is asked for); NOT delivered only where proven (the owner then answers a NEW export); otherwise
    UNPROVEN (a new export only if the decision was not applied)."""


def output_bytes(inner: Mapping[str, Any]) -> bytes:
    """The exact bytes of the decision file the channel reads (deterministic: a replay writes the same bytes)."""
    return (json.dumps(thaw(dict(inner)), indent=1, sort_keys=True) + "\n").encode("utf-8")


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def _ledger_lock(d: Path):
    """One import at a time per ledger (an exclusive flock on the ledger directory itself: nothing is added to it)."""
    fd = os.open(d, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)                 # releases the lock


def _target(out: Any) -> Path:
    """The output file, bound to the real directory it is placed in (a relative or linked spelling of the same
    directory is the same output; another directory is another output). CP25-02: that directory must be this user's
    and not writable by group or others before anything in it is trusted (a staged copy, the delivered inode)."""
    p = Path(out)
    if p.name in ("", ".", ".."):
        raise PolicyDenied(f"--out {out}: not a file name")
    parent = Path(os.path.abspath(p.parent))
    try:
        os.stat(parent)
        real = Path(os.path.realpath(parent))
        st = os.lstat(real)
    except OSError as e:
        raise PolicyDenied(f"the output directory {parent} is not usable ({type(e).__name__}): nothing consumed") \
            from None
    if not stat.S_ISDIR(st.st_mode):
        raise PolicyDenied(f"the output directory {parent} is not a directory: nothing consumed")
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022:
        raise PolicyDenied(f"the output directory {real} must be this user's and not writable by group or others "
                           "(a shared directory cannot hold proof of a delivery): nothing consumed")
    return real / p.name


def _partial(target: Path) -> Path:
    return target.with_name(target.name + ".partial")


def _write_file(path: Path, data: bytes) -> os.stat_result:
    """A new file (never a link, never an existing one) holding exactly `data`, fsynced. Returns its fstat."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
        return os.fstat(fd)
    finally:
        os.close(fd)


def _read_regular(path: Path, limit: int) -> tuple[bytes, os.stat_result] | None:
    """The bytes (at most `limit` + 1) and fstat of `path` when it is a regular file opened without following a
    link; None when it is absent, a link or not a regular file. Any other I/O error is raised (a transient failure
    is a failed attempt, never a verdict about the file)."""
    try:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as e:
        if e.errno == errno.ELOOP:
            return None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        got = b""
        while len(got) <= limit:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            got += chunk
        return got, st
    finally:
        os.close(fd)


def _inode(st: os.stat_result) -> list:
    return [st.st_dev, st.st_ino]


def _is_staged(path: Path, data: bytes, inode: Any) -> os.stat_result | None:
    """`path` IS the inode the journal recorded at publication (a regular file, not a link) and holds exactly
    `data`: its fstat, else None. A name, a copy with the same bytes, a link or a directory is not it."""
    got = _read_regular(path, len(data))
    if got is None or _inode(got[1]) != list(inode or ()) or got[0] != data:
        return None
    return got[1]


def _find_delivered(target: Path, data: bytes, inode: Any) -> Path | None:
    """The delivered file itself, before its receipt exists: the output name or the name the channel moved it to
    (asmh.evals.review_files.move_aside keeps it in the same directory) that is the published inode holding exactly
    the bytes. Never decided by a name (CP25-02). Called only while the staged name still holds that inode (so a
    match is a hard link of it, never a reused inode number)."""
    if _is_staged(target, data, inode) is not None:
        return target
    try:
        entries = list(os.scandir(target.parent))
    except OSError:
        return None
    for e in entries:
        if e.name in (target.name, _partial(target).name):
            continue
        try:
            st = e.stat(follow_symlinks=False)          # lstat (a DirEntry's d_ino can differ from st_ino)
            if not stat.S_ISREG(st.st_mode) or _inode(st) != list(inode):
                continue
        except OSError:
            continue
        if _is_staged(Path(e.path), data, inode) is not None:
            return Path(e.path)
    return None


def _journal_tmp(d: Path, rid: str) -> Path:
    return d / f".{rid}.used.tmp-{os.getpid()}-{secrets.token_hex(4)}"


def _put_journal(d: Path, rid: str, doc: Mapping[str, Any], *, create: bool) -> None:
    """Write the journal whole: a private temporary file, fsynced, then linked to its name when created (fails when
    one exists: single use) or renamed over it when advanced; then the ledger directory is fsynced. A crash leaves
    the old journal or the new one, never a torn one (a stray temporary file is removed by the next import)."""
    j, tmp = d / f"{rid}.used", _journal_tmp(d, rid)
    try:
        _write_file(tmp, json.dumps(dict(doc), sort_keys=True).encode("utf-8"))
        if create:
            try:
                os.link(tmp, j)
            except FileExistsError:
                raise PolicyDenied(f"request {rid} was already used: a decision answers one request once "
                                   "(replay refused)") from None
        else:
            os.replace(tmp, j)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
    _fsync_dir(d)


# --- the receipt (CP25-02): written in the protected ledger only after the staged copy was linked into place
def _receipt_path(d: Path, rid: str) -> Path:
    return d / f"{rid}.receipt"


def _receipt_doc(doc: Mapping[str, Any], kind: str, taken_as: str | None, now: datetime | None,
                 consumer: Mapping[str, Any] | None = None) -> dict:
    """What a receipt binds: the request (id, digest), the envelope digest, the FULL decision digest, the signer, the
    output path and the sha256 of its bytes, the channel file (decision kind, path, the delivered inode, and the name
    the channel had already moved it to, if any) and the journal's transaction id. Checkpoint 27 / CP26-01: when the
    proof of the delivery is the consumer's own acknowledgement (its ack store recorded an outcome for exactly this
    decision digest), the receipt says so (``consumer``: the outcome and the acknowledgement)."""
    rec = {"format": RECEIPT_FORMAT, **{k: doc[k] for k in _BOUND}, "txn": doc["txn"],
           "channel": {"kind": kind, "file": doc["out"], "inode": list(doc["staged"]), "taken_as": taken_as},
           "delivered_at": _ts(_now(now))}
    if consumer is not None:
        rec["consumer"] = thaw(dict(consumer))
    return rec


def _put_receipt(d: Path, rid: str, rec: Mapping[str, Any]) -> str:
    """The receipt, whole and no-clobber (a private temporary file, fsynced, linked to its name; an existing receipt
    is never replaced), then the ledger fsynced. Returns the sha256 of its bytes (the journal binds it)."""
    raw = json.dumps(dict(rec), sort_keys=True).encode("utf-8")
    p, tmp = _receipt_path(d, rid), d / f".{rid}.receipt.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    try:
        _write_file(tmp, raw)
        try:
            os.link(tmp, p)
        except FileExistsError:
            raise PolicyDenied(f"a receipt for request {rid} appeared meanwhile: not replaced (run the same import "
                               "again to check it)") from None
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
    _fsync_dir(d)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _check_receipt(d: Path, rid: str, doc: Mapping[str, Any]) -> tuple[str, dict | None, str]:
    """(ABSENT | VALID | INVALID, receipt, why). VALID only for a regular file of this user in the ledger (not a link,
    one name, not group/other writable) whose every bound field equals the journal's: request, envelope, full decision
    digest, signer, output and its digest, transaction id, channel file and the published inode; and, once the
    journal recorded it, whose sha256 is the journal's ``receipt_digest``. Its name alone proves nothing."""
    for stray in d.glob(f".{rid}.receipt.tmp-*"):        # an interrupted receipt write of an earlier import
        try:
            os.unlink(stray)
        except FileNotFoundError:
            pass
    p = _receipt_path(d, rid)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return ABSENT, None, "no receipt"
    if not stat.S_ISREG(st.st_mode):
        return INVALID, None, f"{p} is not a regular file"
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o022 or st.st_nlink != 1:
        return INVALID, None, f"{p} is not a private, single-named file of this user"
    got = _read_regular(p, 1 << 20)
    if got is None or _inode(got[1]) != _inode(st):
        return INVALID, None, f"{p} changed while it was read"
    raw = got[0]
    try:
        rec = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return INVALID, None, f"{p} is not a readable receipt"
    if not isinstance(rec, dict) or rec.get("format") != RECEIPT_FORMAT:
        return INVALID, None, f"{p} is not a {RECEIPT_FORMAT} receipt"
    off = [k for k in (*_BOUND, "txn") if rec.get(k) != doc.get(k)]
    ch = rec.get("channel") if isinstance(rec.get("channel"), dict) else {}
    if ch.get("file") != doc.get("out") or ch.get("inode") != list(doc.get("staged") or ()):
        off.append("channel")
    if doc.get("receipt_digest") is not None and doc["receipt_digest"] != "sha256:" + hashlib.sha256(raw).hexdigest():
        off.append("receipt_digest")
    if off:
        return INVALID, rec, f"{p} is not this delivery's receipt (differs in {off})"
    return VALID, rec, f"receipt verified: {p}"


def _escalation_next(doc: Mapping[str, Any]) -> str:
    """What the operator does next, by what is known about the delivery (a journal from before the classification:
    UNPROVEN)."""
    kind = doc.get("escalation_delivery")
    return _ESC_NEXT.get(kind if kind in _ESC_NEXT else ESC_UNPROVEN, _ESC_NEXT[ESC_UNPROVEN]).format(
        out=doc.get("out"))


def _escalate(d: Path, rid: str, doc: Mapping[str, Any], why: str, now: datetime | None, delivery: str):
    """The defined recovery result: the journal is ESCALATED (kept) with what is known about the delivery
    (`delivery`: ESC_DELIVERED / ESC_NOT_DELIVERED / ESC_UNPROVEN) and the import raises DeliveryEscalation."""
    if delivery not in _ESC_NEXT:
        raise ValueError(f"unknown escalation delivery class {delivery!r}")
    esc = {**doc, "state": ESCALATED, "escalated_from": doc.get("state"), "escalation": why,
           "escalation_delivery": delivery, "escalated_at": _ts(_now(now))}
    _put_journal(d, rid, esc, create=False)
    raise DeliveryEscalation(
        f"ESCALATION: request {rid}: {why}. Its journal is now ESCALATED: nothing more is delivered for this request "
        f"and it is not marked used. {_escalation_next(esc)}")


def _load_journal(d: Path, rid: str) -> dict | None:
    """The journal document of `rid` (None: never recorded); PolicyDenied when the entry is not a readable journal."""
    for stray in d.glob(f".{rid}.used.tmp-*"):          # an interrupted journal write of an earlier import
        try:
            os.unlink(stray)
        except FileNotFoundError:
            pass
    j = d / f"{rid}.used"
    try:
        st = os.lstat(j)
    except FileNotFoundError:
        return None
    used = f"request {rid} was already used: a decision answers one request once (replay refused)"
    if not stat.S_ISREG(st.st_mode):
        raise PolicyDenied(f"{used}; its ledger entry is not a regular file")
    try:
        doc = json.loads(j.read_bytes().decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        raise PolicyDenied(f"{used}; its ledger entry is not a readable journal (fail closed)") from None
    if not isinstance(doc, dict) or doc.get("format") not in (*_RECEIPT_ERA, _JOURNAL_V1) \
            or doc.get("request_id") != rid:
        raise PolicyDenied(used)
    return doc


def _read_journal(d: Path, rid: str) -> dict | None:
    """The PENDING journal of `rid` (None: never recorded). An entry that is not a readable journal (a checkpoint 24
    entry, an empty or foreign file, a link) is a final use: refused, never treated as fresh. CONSUMED is refused
    (with its receipt checked and named); ESCALATED and a pending checkpoint 25 journal are escalations."""
    doc = _load_journal(d, rid)
    if doc is None:
        return None
    used = f"request {rid} was already used: a decision answers one request once (replay refused)"
    state = doc.get("state")
    if state == CONSUMED:
        if doc.get("format") not in _RECEIPT_ERA:
            raise PolicyDenied(f"{used}; it was delivered to {doc.get('out')} (a journal from before receipts)")
        status, _, why = _check_receipt(d, rid, doc)
        if status != VALID:
            raise DeliveryEscalation(f"{used}; it was delivered to {doc.get('out')}, but ESCALATION: its receipt is "
                                     f"{status.lower()} ({why}): check the delivery by hand")
        raise PolicyDenied(f"{used}; it was delivered to {doc.get('out')} ({why})")
    if state == ESCALATED:
        raise DeliveryEscalation(f"ESCALATION: request {rid} was escalated at {doc.get('escalated_at')}: "
                                 f"{doc.get('escalation')}. Nothing is delivered for it any more. "
                                 f"{_escalation_next(doc)}")
    if state not in (RECORDED, PUBLISHED, DELIVERED):
        raise PolicyDenied(f"{used}; its journal state {state!r} is unknown (fail closed)")
    if doc.get("format") not in _RECEIPT_ERA or not re.fullmatch(r"[0-9a-f]{32}", str(doc.get("txn"))):
        raise DeliveryEscalation(f"ESCALATION: request {rid} has a pending journal ({state}) from before delivery "
                                 "receipts: whether it was delivered cannot be proven; check "
                                 f"{doc.get('out')} by hand and ask the runner for a new export")
    return doc


# --- checkpoint 27 / CP26-01: the publication intent and the consumer's acknowledgement
_AMBIGUOUS = ("its publication intent was committed (journal PUBLISHED, intent {n}) but no receipt was written and "
              "the delivered name is gone: the publisher may have died after the link and the channel consumed, moved "
              "or deleted the file since")


def _stage(d: Path, rid: str, doc: dict, partial: Path, data: bytes, now: datetime | None, **more: Any) -> dict:
    """Stage the complete output (new file, fsynced, directory fsynced) and COMMIT THE PUBLICATION INTENT with its
    inode in ONE journal write: PUBLISHED, intent n+1 (checkpoint 27 / CP26-01: nothing is ever linked to the output
    name before this write is durable, so a PUBLISHED journal always says the publication may have happened, unless
    the journal later proves this very intent was never linked: ``unlinked``)."""
    st = _write_file(partial, data)
    _fsync_dir(partial.parent)
    if doc.get("state") == RECORDED:
        more = {**more, "format": JOURNAL_FORMAT}     # a checkpoint 26 RECORDED journal is staged under these rules
    return _commit_intent(d, rid, doc, now, staged=_inode(st), published_at=_ts(_now(now)), **more)


def _commit_intent(d: Path, rid: str, doc: Mapping[str, Any], now: datetime | None, **more: Any) -> dict:
    """A new publication intent (n+1) for the staged copy the journal binds, committed before its link."""
    n = int(doc.get("intent") or 0) + 1
    doc = {**{k: v for k, v in doc.items() if k != "unlinked"}, **more, "state": PUBLISHED, "intent": n,
           "intent_at": _ts(_now(now))}
    _put_journal(d, rid, doc, create=False)
    return doc


def _link(d: Path, rid: str, doc: Mapping[str, Any], partial: Path, target: Path, data: bytes) -> None:
    """The publication, only under the committed intent ``doc['intent']``: the staged copy is linked to the output name
    (atomic, never overwrites). POSIX link(): when it fails no link is created; if then the staged inode still has
    exactly one name, the journal records that THIS intent was never linked (``unlinked``), so the retry needs no
    other proof. When that record cannot be written the retry treats the intent as possibly linked (fail closed)."""
    try:
        os.link(partial, target)
    except OSError as e:
        try:
            ps = _is_staged(partial, data, doc["staged"])
            if ps is not None and ps.st_nlink == 1:
                _put_journal(d, rid, {**doc, "unlinked": doc["intent"]}, create=False)
        except OSError:
            pass
        if isinstance(e, FileExistsError):
            raise PolicyDenied(f"{target} exists: not overwritten (move it away and run the same import again)") \
                from None
        raise
    _fsync_dir(target.parent)


def _proven_unlinked(doc: Mapping[str, Any]) -> bool:
    """The journal's current intent provably never linked (a failed link with the staged inode holding one name)."""
    return doc.get("format") == JOURNAL_FORMAT and bool(doc.get("intent")) and doc.get("unlinked") == doc["intent"]


def _consumer(target: Path, doc: Mapping[str, Any]) -> tuple[str, dict | None, str]:
    """What the channel's consumer acknowledgement store says about this decision (asmh.evals.decision_acks)."""
    from asmh.evals import decision_acks as DA
    try:
        return DA.status(target.parent, doc["decision_digest"], target.name)
    except (OSError, ValueError) as e:
        return DA.STORE_INVALID, None, f"the consumer ack store cannot be read ({type(e).__name__})"


def _consumed_by_channel(st: str) -> bool:
    from asmh.evals import decision_acks as DA
    return st in DA.CONSUMED_BY_CHANNEL


def _prove_or_publish(d: Path, rid: str, doc: dict, target: Path, data: bytes, now: datetime | None
                      ) -> tuple[Path | None, dict | None, dict, bool]:
    """A PUBLISHED journal without a receipt: (where the delivered file is, the consumer's acknowledgement, the
    journal, published now). Proof first: the published inode itself (still linked beside the staged name) or the
    consumer's outcome for this decision digest. A publication only where it is proven not to repeat a delivery: this
    intent provably never linked, or (CP26-01) the consumer's ack store proves the decision was never applied, ONCE
    (``redelivered``, with why). Anything else is ambiguous: ESCALATED, UNPROVEN, never delivered again."""
    from asmh.evals import decision_acks as DA
    partial = _partial(target)
    ps = _is_staged(partial, data, doc["staged"])
    if ps is not None and ps.st_nlink > 1:
        at = _find_delivered(target, data, doc["staged"])
        if at is not None:
            return at, None, doc, False
        st, rec, why = _consumer(target, doc)
        if _consumed_by_channel(st):
            return None, {"outcome": st, "why": why, "ack": rec}, doc, False
        _escalate(d, rid, doc, f"its staged copy has a name outside the output directory (it may have been delivered "
                               f"and moved elsewhere); {why}", now, ESC_UNPROVEN)
    if _proven_unlinked(doc):
        if ps is None:                    # the staged copy was removed after the failed link: stage it again
            if os.path.lexists(target):
                raise PolicyDenied(f"{target} exists and its staged copy is gone: not overwritten, nothing consumed "
                                   "(move it away and run the same import again)")
            if os.path.lexists(partial):
                os.unlink(partial)
            doc = _stage(d, rid, doc, partial, data, now)
        else:
            doc = _commit_intent(d, rid, doc, now)
        _link(d, rid, doc, partial, target, data)
        return target, None, doc, True
    amb = _AMBIGUOUS.format(n=doc.get("intent", "of checkpoint 26"))
    if doc.get("format") != JOURNAL_FORMAT:
        _escalate(d, rid, doc, f"{amb}; the journal is from before publication intents and consumer "
                               "acknowledgements, so nothing can prove the decision was not applied", now, ESC_UNPROVEN)
    st, rec, why = _consumer(target, doc)
    if _consumed_by_channel(st):
        return None, {"outcome": st, "why": why, "ack": rec}, doc, False
    if st != DA.NONE:
        _escalate(d, rid, doc, f"{amb}; {why}: whether it was applied cannot be proven (not delivered again)", now,
                  ESC_UNPROVEN)
    if doc.get("redelivered"):
        _escalate(d, rid, doc, f"{amb}, after its one redelivery at {doc['redelivered'].get('at')}; {why}: it is "
                               "never delivered a third time", now, ESC_UNPROVEN)
    if os.path.lexists(target):
        raise PolicyDenied(f"{target} exists and is not this delivery's file: not overwritten, nothing consumed (move it "
                           "away and run the same import again)")
    red = {"at": _ts(_now(now)), "after_intent": doc.get("intent"),
           "why": f"{amb}; {why}: proven never applied, so delivered once more"}
    if ps is None:
        if os.path.lexists(partial):
            os.unlink(partial)
        doc = _stage(d, rid, doc, partial, data, now, redelivered=red)
    else:
        doc = _commit_intent(d, rid, doc, now, redelivered=red)
    _link(d, rid, doc, partial, target, data)
    return target, None, doc, True


def _deliver(d: Path, rid: str, doc: dict, target: Path, data: bytes, kind: str, now: datetime | None) -> bool:
    """Advance a pending journal to CONSUMED (module docstring). Returns True when the output is in place now; False
    when the delivery was proven committed earlier and the channel has since taken the file."""
    partial = _partial(target)
    at, consumer, published_now = None, None, False
    if doc["state"] == RECORDED:
        if os.path.lexists(target):
            raise PolicyDenied(f"{target} exists: not overwritten (move it away and run the same import again)")
        if os.path.lexists(partial):
            os.unlink(partial)                      # this journal's own interrupted staging (never published)
        doc = _stage(d, rid, doc, partial, data, now)
        _link(d, rid, doc, partial, target, data)
        at, published_now = target, True
    elif doc["state"] == PUBLISHED:
        status, _, why = _check_receipt(d, rid, doc)
        if status == INVALID:
            _escalate(d, rid, doc, f"something that is not its receipt is in the receipt's place ({why})", now,
                      ESC_UNPROVEN)
        if status == ABSENT:
            at, consumer, doc, published_now = _prove_or_publish(d, rid, doc, target, data, now)
    if doc["state"] == PUBLISHED:
        if at is not None or consumer is not None:
            rec = _receipt_doc(doc, kind, None if at in (None, target) else at.name, now, consumer)
            digest = _put_receipt(d, rid, rec)
        else:                                       # receipt written, journal not yet advanced
            digest = "sha256:" + hashlib.sha256(_receipt_path(d, rid).read_bytes()).hexdigest()
        doc = {**doc, "state": DELIVERED, "receipt_digest": digest, "delivered_at": _ts(_now(now))}
        _put_journal(d, rid, doc, create=False)
    # DELIVERED: committed; the receipt the journal binds is the proof
    status, _, why = _check_receipt(d, rid, doc)
    if status != VALID:
        _escalate(d, rid, doc, f"its delivery was committed (journal {doc['state']}) but its receipt is "
                               f"{'missing' if status == ABSENT else status.lower()} ({why}) although its journal says "
                               "it was written", now, ESC_DELIVERED)
    if _is_staged(partial, data, doc["staged"]) is not None:
        os.unlink(partial)                          # the staged name of the delivered inode
        _fsync_dir(target.parent)
    _put_journal(d, rid, {**doc, "state": CONSUMED, "consumed_at": _ts(_now(now))}, create=False)
    return published_now or _is_staged(target, data, doc["staged"]) is not None


def _settle_expired(d: Path, rid: str, doc: dict, target: Path, data: bytes, kind: str, now: datetime | None,
                    expired: str, expired_at: str):
    """A pending journal past its request's expiry: never delivered now, never left silently pending. A delivery
    committed or proven before (its receipt, the published inode itself, or the consumer's outcome for this decision)
    is finalised CONSUMED and said so; otherwise the journal is ESCALATED. `expired` is the refusal for an undelivered
    request (it asks for a new export), `expired_at` the bare fact (for a delivery that happened: a second decision is
    never asked for). Each escalation says what is known: a DELIVERED journal WAS delivered (only its receipt is
    missing); NOT delivered only where proven (RECORDED, or the current intent provably never linked and none before
    it); NOT_APPLIED where it may have been published but the consumer's ack store proves it was never applied;
    otherwise unproven."""
    from asmh.evals import decision_acks as DA
    partial = _partial(target)
    if doc["state"] in (PUBLISHED, DELIVERED):
        status, _, why = _check_receipt(d, rid, doc)
        at = consumer = None
        cst, cwhy = None, ""
        unlinked = _proven_unlinked(doc)
        if status == ABSENT and doc["state"] == PUBLISHED:
            ps = _is_staged(partial, data, doc["staged"])
            if ps is not None and ps.st_nlink > 1:
                at = _find_delivered(target, data, doc["staged"])
            if at is None and not unlinked and doc.get("format") == JOURNAL_FORMAT:
                cst, rec, cwhy = _consumer(target, doc)
                if _consumed_by_channel(cst):
                    consumer = {"outcome": cst, "why": cwhy, "ack": rec}
        if status == VALID or at is not None or consumer is not None:
            if at is not None or consumer is not None:
                digest = _put_receipt(d, rid, _receipt_doc(doc, kind, None if at in (None, target) else at.name, now,
                                                           consumer))
                doc = {**doc, "state": DELIVERED, "receipt_digest": digest, "delivered_at": _ts(_now(now))}
                _put_journal(d, rid, doc, create=False)
            if doc["state"] == PUBLISHED:
                digest = "sha256:" + hashlib.sha256(_receipt_path(d, rid).read_bytes()).hexdigest()
                doc = {**doc, "state": DELIVERED, "receipt_digest": digest, "delivered_at": _ts(_now(now))}
                _put_journal(d, rid, doc, create=False)
            if _check_receipt(d, rid, doc)[0] == VALID:
                if _is_staged(partial, data, doc["staged"]) is not None:
                    os.unlink(partial)
                    _fsync_dir(target.parent)
                _put_journal(d, rid, {**doc, "state": CONSUMED, "consumed_at": _ts(_now(now))}, create=False)
                how = (f"the channel acknowledged it ({consumer['outcome']})" if consumer is not None
                       else "receipt verified")
                raise PolicyDenied(f"{expired_at}; its delivery to {target} had been committed before ({how}): "
                                   f"request {rid} is now marked used (replay refused)")
        if doc["state"] == DELIVERED:               # committed: the receipt (the proof) is what is missing
            missing = "missing" if status == ABSENT else "not verifiable (something else is in its place)"
            _escalate(d, rid, doc, f"{expired_at} after its delivery to {target} was committed (journal DELIVERED), "
                                   f"but its receipt is {missing} ({why})", now, ESC_DELIVERED)
        if status == INVALID:
            _escalate(d, rid, doc, f"{expired_at} and something that is not its receipt is in the receipt's place "
                                   f"({why})", now, ESC_UNPROVEN)
        ps = _is_staged(partial, data, doc["staged"])
        if ps is not None and ps.st_nlink != 1:
            _escalate(d, rid, doc, f"{expired_at} with its journal PUBLISHED and its staged copy holding a name "
                                   "outside the output (it may have been delivered and moved elsewhere)", now,
                      ESC_UNPROVEN)
        if unlinked or cst == DA.NONE:
            if ps is not None:
                os.unlink(partial)                  # never delivered again: no stale staged copy is left
                _fsync_dir(target.parent)
            if unlinked and not doc.get("redelivered"):
                _escalate(d, rid, doc, f"{expired} before its delivery was committed (journal PUBLISHED, its "
                                       "publication provably never linked)", now, ESC_NOT_DELIVERED)
            _escalate(d, rid, doc, f"{expired} before its delivery was committed: it may have been published, but "
                                   f"{cwhy or 'the consumer ack store showed it was never applied'}", now,
                      ESC_NOT_APPLIED)
        amb = _AMBIGUOUS.format(n=doc.get("intent", "of checkpoint 26"))
        _escalate(d, rid, doc, f"{expired_at}; {amb}; "
                               f"{cwhy or 'the journal is from before consumer acknowledgements'}: whether it was "
                               "applied cannot be proven", now, ESC_UNPROVEN)
    _escalate(d, rid, doc, f"{expired} before its delivery was committed (journal {doc['state']}: provably never "
                           "published)", now, ESC_NOT_DELIVERED)


def _resolve_escalated(d: Path, rid: str, want: Mapping[str, Any], target: Path, data: bytes, kind: str,
                       now: datetime | None) -> None:
    """Checkpoint 27 / CP26-01: an UNPROVEN escalation of THIS delivery (same envelope, same output) is settled later
    only by proof that arrived since: the channel's consumer recorded an outcome for exactly this decision digest
    (e.g. it completed an interrupted round). Then the journal is finalised CONSUMED with a receipt naming that
    acknowledgement, and the import is refused as already used. Nothing is ever delivered from an escalation."""
    try:
        doc = _load_journal(d, rid)
    except PolicyDenied:
        return
    if not doc or doc.get("state") != ESCALATED or doc.get("format") != JOURNAL_FORMAT \
            or doc.get("escalation_delivery") != ESC_UNPROVEN or doc.get("escalated_from") != PUBLISHED \
            or any(doc.get(k) != want[k] for k in _BOUND) or _check_receipt(d, rid, doc)[0] != ABSENT:
        return
    st, rec, why = _consumer(target, doc)
    if not _consumed_by_channel(st):
        return
    esc = {k: doc.get(k) for k in ("escalation", "escalation_delivery", "escalated_at", "escalated_from")}
    doc = {**{k: v for k, v in doc.items() if k not in esc}, "state": PUBLISHED}
    digest = _put_receipt(d, rid, _receipt_doc(doc, kind, None, now, {"outcome": st, "why": why, "ack": rec}))
    doc = {**doc, "state": DELIVERED, "receipt_digest": digest, "delivered_at": _ts(_now(now)),
           "resolved_escalation": {**esc, "resolved_at": _ts(_now(now)), "proof": why}}
    _put_journal(d, rid, doc, create=False)
    if _check_receipt(d, rid, doc)[0] != VALID:
        return                                      # the next attempt escalates it as DELIVERED without its receipt
    if _is_staged(_partial(target), data, doc["staged"]) is not None:
        os.unlink(_partial(target))
        _fsync_dir(target.parent)
    _put_journal(d, rid, {**doc, "state": CONSUMED, "consumed_at": _ts(_now(now))}, create=False)
    raise PolicyDenied(f"request {rid} was already used: its escalated delivery to {target} is now proven: {why} "
                       "(replay refused)")


def import_decision(request: Mapping[str, Any], decision: Any, trust: Any, *, runner: str, ledger: Any,
                    out: Any = None, now: datetime | None = None) -> dict:
    """The runner's import: ``request`` is the runner's OWN exported copy, ``decision`` the transferred envelope,
    ``trust`` the governance register (ReviewerTrust without held keys), ``out`` the channel's decision file. Verifies
    everything first, then delivers the inner signed decision to ``out`` (the channel verifies it again on ingestion)
    through the request's journal (module docstring), and returns it. A refusal before the journal records nothing; a
    failure after it leaves the journal pending, and the exact same import resumes it. Raises when the delivery is
    refused or not final; :class:`DeliveryEscalation` when it can be neither proven nor safely repeated."""
    r, summary, body, inner, expired = _verified(request, decision, trust, runner=runner, now=now)
    late = (f"the runner's own request is not answerable: the request expired at {r['expires_at']}: ask the runner "
            "for a new export")
    if out is None:
        raise PolicyDenied(late if expired else
                           "an owner decision is imported only into its decision file (out): nothing recorded")
    d = _ledger_dir(ledger)
    target = _target(out)
    partial = _partial(target)
    data = output_bytes(inner)
    rid = r["request_id"]
    want = {"request_id": rid, "request_digest": summary["request_digest"],
            "envelope_digest": record_digest(thaw(dict(decision))), "decision_digest": body["decision_digest"],
            "signer": body.get("signer") or {}, "out": str(target),
            "out_digest": "sha256:" + hashlib.sha256(data).hexdigest()}
    with _ledger_lock(d):
        _resolve_escalated(d, rid, want, target, data, r["kind"], now)
        doc = _read_journal(d, rid)
        if doc is None:
            if expired:
                raise PolicyDenied(late)            # nothing recorded
            # the output target is checked BEFORE anything is recorded: a conflict consumes nothing
            for p in (target, partial):
                if os.path.lexists(p):
                    raise PolicyDenied(f"{p} exists: nothing consumed (move it away and run the same import again)")
            doc = {"format": JOURNAL_FORMAT, **want, "txn": secrets.token_hex(16), "state": RECORDED,
                   "recorded_at": _ts(_now(now))}
            _put_journal(d, rid, doc, create=True)
        else:
            off = [k for k in _BOUND if doc.get(k) != want[k]]
            if off:
                raise PolicyDenied(f"request {rid} is recorded for another delivery (differs in {off}): only the "
                                   f"exact same envelope to {doc.get('out')} completes it; nothing written")
        if expired:
            _settle_expired(d, rid, doc, target, data, r["kind"], now, late,
                            f"the request expired at {r['expires_at']}")
        if not _deliver(d, rid, doc, target, data, r["kind"], now):
            raise PolicyDenied(f"request {rid} was already used: its decision was delivered to {target} (receipt "
                               "verified) and has since been taken by the channel (replay refused)")
    return inner


def delivery_status(ledger: Any, request_id: str) -> dict:
    """What the ledger proves about one request (read only, under the ledger lock): its journal state and output, and
    whether its receipt verifies (VALID / ABSENT / INVALID, with the reason). For the operator and restart checks."""
    d = _ledger_dir(ledger)
    with _ledger_lock(d):
        try:
            doc = _load_journal(d, request_id)
        except PolicyDenied as e:
            return {"request_id": request_id, "state": "UNREADABLE", "receipt": ABSENT, "why": str(e)}
        if doc is None:
            return {"request_id": request_id, "state": None, "receipt": ABSENT, "why": "never recorded"}
        if doc.get("format") not in _RECEIPT_ERA:
            return {"request_id": request_id, "state": doc.get("state"), "out": doc.get("out"), "receipt": ABSENT,
                    "why": "a journal from before receipts"}
        status, _, why = _check_receipt(d, request_id, doc)
        consumer = ({"consumer": _consumer(Path(str(doc["out"])), doc)[0]}
                    if doc.get("out") and doc.get("decision_digest") else {})
        return {"request_id": request_id, "state": doc.get("state"), "out": doc.get("out"), "receipt": status,
                "why": why, **consumer, **({"redelivered": doc["redelivered"]} if doc.get("redelivered") else {}),
                **({"escalation": doc["escalation"],
                    "escalation_delivery": doc.get("escalation_delivery") or ESC_UNPROVEN,
                    "next": _escalation_next(doc)} if doc.get("escalation") else {})}


def delivery_escalations(ledger: Any, under: Any) -> list[dict]:
    """Checkpoint 27 / CP26-01: every ESCALATED delivery of the ledger whose output is under the directory `under`,
    with what is known and what the owner does next (surfaced to the owner with their open steps; read only). An
    unreadable ledger yields nothing here (the import itself refuses it)."""
    try:
        d = _ledger_dir(ledger)
    except PolicyDenied:
        return []
    root = os.path.realpath(os.path.abspath(under))
    out = []
    for j in sorted(d.glob("odr-*.used")):
        rid = j.name[:-len(".used")]
        if not _ID.match(rid):
            continue
        try:
            doc = _load_journal(d, rid)
        except PolicyDenied:
            continue
        if not doc or doc.get("state") != ESCALATED or not str(doc.get("out", "")).startswith(root + os.sep):
            continue
        out.append({"request_id": rid, "out": doc.get("out"), "escalated_at": doc.get("escalated_at"),
                    "escalation": doc.get("escalation"),
                    "escalation_delivery": doc.get("escalation_delivery") or ESC_UNPROVEN,
                    "next": _escalation_next(doc)})
    return out


__all__ = ["CONSUMED", "DECISION_FORMAT", "DELIVERED", "ESCALATED", "ESC_DELIVERED", "ESC_NOT_DELIVERED",
           "ESC_UNPROVEN", "JOURNAL_FORMAT", "KINDS", "MAX_TTL_S", "PUBLISHED", "RECEIPT_FORMAT", "RECORDED", "REQUEST_FORMAT",
           "REQUIREMENT_REVIEW", "STAKEHOLDER_MAP", "DATA_ADMISSION",
           "ESC_NOT_APPLIED", "DeliveryEscalation", "build_request", "check_request", "confirm_with_request",
           "delivery_escalations", "delivery_status",
           "import_decision", "output_bytes", "scope_of", "seal", "summary_lines"]
