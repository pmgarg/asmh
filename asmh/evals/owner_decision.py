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

No new cryptography: signatures are ``LoadedCredential.sign`` / ``ReviewerTrust.verify`` (asmh.evals.reviewers),
digests are ``record_digest`` (RFC 8785 + SHA-256). This module holds no key and makes none.
"""
from __future__ import annotations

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

from asmh.core.api import PolicyDenied, ValidationError, record_digest, thaw

REQUEST_FORMAT = "asmh-owner-decision-request/1"
DECISION_FORMAT = "asmh-owner-decision/1"
MAX_TTL_S = 24 * 3600                       # an exported request is answerable for one day at most
DEFAULT_TTL_S = 24 * 3600
STAKEHOLDER_MAP, REQUIREMENT_REVIEW = "stakeholder-map", "requirement-review"
KINDS = (STAKEHOLDER_MAP, REQUIREMENT_REVIEW)
_ID = re.compile(r"^odr-[0-9a-f]{32}$")
_RUNNER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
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
    if _now(now) >= expires:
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
    if kind == STAKEHOLDER_MAP:
        body = verify_stakeholder_map(inner, trust, project_id=packet["project_id"])
        if thaw(body["map"]) != thaw(packet["map"]):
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
              now: datetime | None) -> tuple[dict, dict, dict, dict]:
    """Every check of an import (unchanged since checkpoint 24): register, runner, exact scope, expiry, signature, the
    enclosed decision and its signer. Returns (request, summary, envelope body, inner decision). Writes nothing."""
    if trust is None or not callable(getattr(trust, "verify", None)):
        raise PolicyDenied("no reviewer register: an owner decision cannot be verified (fail closed)")
    try:
        summary = check_request(request, expect_digest=None, now=now)
    except ValidationError as e:
        raise PolicyDenied(f"the runner's own request is not answerable: {e}") from None
    r = thaw(dict(request))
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
    return r, summary, body, thaw(dict(inner))


# ------------------------------------------------------------------------------------- durable delivery (CP24-03)
JOURNAL_FORMAT = "asmh-owner-decision-journal/1"
RECORDED, PUBLISHED, CONSUMED = "RECORDED", "PUBLISHED", "CONSUMED"
_BOUND = ("request_id", "request_digest", "envelope_digest", "decision_digest", "signer", "out", "out_digest")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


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
    directory is the same output; another directory is another output)."""
    p = Path(out)
    if p.name in ("", ".", ".."):
        raise PolicyDenied(f"--out {out}: not a file name")
    parent = Path(os.path.abspath(p.parent))
    try:
        st = os.stat(parent)
    except OSError as e:
        raise PolicyDenied(f"the output directory {parent} is not usable ({type(e).__name__}): nothing consumed") \
            from None
    if not stat.S_ISDIR(st.st_mode):
        raise PolicyDenied(f"the output directory {parent} is not a directory: nothing consumed")
    return Path(os.path.realpath(parent)) / p.name


def _partial(target: Path) -> Path:
    return target.with_name(target.name + ".partial")


def _write_file(path: Path, data: bytes) -> None:
    """A new file (never a link, never an existing one) holding exactly `data`, fsynced."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


def _holds(path: Path, data: bytes) -> bool:
    """`path` is a regular file (not a link) holding exactly `data`."""
    try:
        fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        got = b""
        while len(got) <= len(data):
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            got += chunk
        return got == data
    finally:
        os.close(fd)


def _taken(target: Path, data: bytes) -> bool:
    """The channel took the delivered file: it moves a decision file aside once judged as
    ``<name>.<kind>-<UTC time>-<sha256 of its bytes, 16 hex>[-n]`` (asmh.evals.review_files.move_aside)."""
    mark = re.compile(re.escape(target.name) + r"\.[a-z]+-[0-9TZ]+-" + hashlib.sha256(data).hexdigest()[:16]
                      + r"(-[0-9]+)?$")
    try:
        return any(mark.match(n) for n in os.listdir(target.parent))
    except OSError:
        return False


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


def _read_journal(d: Path, rid: str) -> dict | None:
    """The journal of `rid` (None: never recorded). An entry that is not a readable journal (a checkpoint 24 entry,
    an empty or foreign file, a link) is a final use: refused, never treated as fresh."""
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
    if not isinstance(doc, dict) or doc.get("format") != JOURNAL_FORMAT or doc.get("request_id") != rid:
        raise PolicyDenied(used)
    if doc.get("state") == CONSUMED:
        raise PolicyDenied(f"{used}; it was delivered to {doc.get('out')}")
    if doc.get("state") not in (RECORDED, PUBLISHED):
        raise PolicyDenied(f"{used}; its journal state {doc.get('state')!r} is unknown (fail closed)")
    return doc


def import_decision(request: Mapping[str, Any], decision: Any, trust: Any, *, runner: str, ledger: Any,
                    out: Any = None, now: datetime | None = None) -> dict:
    """The runner's import: ``request`` is the runner's OWN exported copy, ``decision`` the transferred envelope,
    ``trust`` the governance register (ReviewerTrust without held keys), ``out`` the channel's decision file. Verifies
    everything first, then delivers the inner signed decision to ``out`` (the channel verifies it again on ingestion)
    through the request's journal (module docstring), and returns it. A refusal before the journal records nothing; a
    failure after it leaves the journal pending, and the exact same import resumes it. Raises when the delivery is
    refused or not final."""
    r, summary, body, inner = _verified(request, decision, trust, runner=runner, now=now)
    if out is None:
        raise PolicyDenied("an owner decision is imported only into its decision file (out): nothing recorded")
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
        doc = _read_journal(d, rid)
        if doc is None:
            # the output target is checked BEFORE anything is recorded: a conflict consumes nothing
            for p in (target, partial):
                if os.path.lexists(p):
                    raise PolicyDenied(f"{p} exists: nothing consumed (move it away and run the same import again)")
            doc = {"format": JOURNAL_FORMAT, **want, "state": RECORDED, "recorded_at": _ts(_now(now))}
            _put_journal(d, rid, doc, create=True)
        else:
            off = [k for k in _BOUND if doc.get(k) != want[k]]
            if off:
                raise PolicyDenied(f"request {rid} is recorded for another delivery (differs in {off}): only the "
                                   f"exact same envelope to {doc.get('out')} completes it; nothing written")
        if doc["state"] == RECORDED:
            if os.path.lexists(target):
                raise PolicyDenied(f"{target} exists: not overwritten (move it away and run the same import again)")
            if os.path.lexists(partial):
                os.unlink(partial)                      # this journal's own interrupted staging (never published)
            _write_file(partial, data)
            _fsync_dir(target.parent)
            doc = {**doc, "state": PUBLISHED, "published_at": _ts(_now(now))}
            _put_journal(d, rid, doc, create=False)
        # PUBLISHED: the complete output is staged; the rename into place is the delivery
        if not os.path.lexists(partial) and not os.path.lexists(target):
            if _taken(target, data):
                # staged, renamed into place and since taken by the channel (moved aside under a name carrying the
                # digest of these bytes): the delivery was committed; it is never repeated
                _put_journal(d, rid, {**doc, "state": CONSUMED, "consumed_at": _ts(_now(now))}, create=False)
                raise PolicyDenied(f"request {rid} was already used: its decision was delivered to {target} and has "
                                   "since been taken by the channel (replay refused)")
            _write_file(partial, data)                  # the staged copy was lost before its rename: stage it again
            _fsync_dir(target.parent)
        if os.path.lexists(partial):
            if os.path.lexists(target):
                raise PolicyDenied(f"{target} exists: not overwritten (move it away and run the same import again)")
            if not _holds(partial, data):
                os.unlink(partial)
                _write_file(partial, data)
            os.rename(partial, target)
        elif not _holds(target, data):
            raise PolicyDenied(f"{target} exists and is not this decision: not overwritten (move it away and run "
                               "the same import again)")
        _fsync_dir(target.parent)
        _put_journal(d, rid, {**doc, "state": CONSUMED, "consumed_at": _ts(_now(now))}, create=False)
    return inner


__all__ = ["CONSUMED", "DECISION_FORMAT", "JOURNAL_FORMAT", "KINDS", "MAX_TTL_S", "PUBLISHED", "RECORDED",
           "REQUEST_FORMAT", "REQUIREMENT_REVIEW", "STAKEHOLDER_MAP", "build_request", "check_request",
           "confirm_with_request", "import_decision", "output_bytes", "scope_of", "seal", "summary_lines"]
