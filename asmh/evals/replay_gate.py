"""The $0 replay gate before paid execution (checkpoint 22 full review FEVALS-05; owner decision 2026-12-18 10:24 UTC:
"Approve Option A with additional safeguards").

Run 44 lost USD 3.29 to NEW analysis checks that refused valid tests. A new check that refuses previously verified,
cryptographically bound PASS evidence (a bound positive of the replay, ``asmh.evals.run_archive``) now BLOCKS paid
execution: ``NEW_CHECK_REFUSES_BOUND_POSITIVE`` is in ``run_archive.BLOCKING`` with REGRESSION. STRENGTHENED stays for
refusals of tests without verified evidence (UNCONFIRMED legacy, unbound): listed, not blocking.

Owner invalidation (this module). The block is released only by an authenticated owner decision under trusted
governance: an ``asmh-replay-invalidation/3`` record

* signed by an ACTIVE ``OWNER_APPROVER`` key of the reviewer register READ FROM THE PROTECTED GOVERNANCE REF (the copy
  the workflow fetches to the runner's temp directory, ``$ASMH_REVIEWER_REGISTER``; ``trial_resume.governance_register``
  refuses a path inside the dispatched checkout), after the owner typed the confirmation phrase shown with the case;
* bound to exactly one replay case: the run (archive ``run-<run>``), handle, obligation, criterion, the digest of the
  archived test body, the verified candidate, the build attempt and the signed evidence ids, plus the reason, a
  reference and the CHECK NAMES it answers, and (checkpoint 23 CP23-06) the IMPLEMENTATION of those checks
  (:func:`check_implementation`: a same-named but materially changed check never inherits the decision). It releases
  a refusal only when every check refusing the test now is named and the checks refusing it now are the ones signed. ``defective_test: true`` makes the refusal a CORRECT_REJECTION (the new check is right); without it the
  evidence is invalidated (never a positive again, the refusal is listed, not blocking).

An unsigned entry (the plain JSON of ``evals/replay/invalidated.json`` written before this decision), a record signed
by any other role or by a key not ACTIVE in the governance register (a builder or development key, a key only the
dispatched checkout's register names), an edited record, a record for another test, run, digest, evidence or check,
or any record while no governance register is given, releases NOTHING: the case keeps blocking. With no OWNER_APPROVER
key registered on the governance ref the block simply holds (fail closed). Unsigned entries may still EXCLUDE evidence
from the count of bound positives (owner CR-0022: never count a vacuous result): they can make the gate stricter,
never weaker. If the test is valid and the new check is wrong, the check is fixed instead.

Gate pass record. ``tools/replay_checks.py`` writes, only when the replay PASSES, a gate pass record beside the
runner's archive seal key (``replay-gate-pass.json``, outside the checkout and the archive tree), MACed with the seal
key and bound to the checkout commit, the Actions run id and the time; a failing replay removes it. Every paid entry
point (the real-model trial driver for a first generation and every continuation, ``tools/pi_smoke.py``,
``tools/qualify_slice.py``, ``tools/bench_env.py trial``, ``tools/pipeline_baseline.py calibrate|run``) calls
:func:`require_gate_pass` before anything paid is composed and refuses without a fresh passing record of the same
commit and run. No model credit is spent to discover a failure the replay could have detected.

Checkpoint 23 CP23-06: the record (``asmh-replay-gate-pass/2``) also carries the CURRENT AUTHORITY the replay ran under
(:func:`current_authority`): the run ATTEMPT, the dispatch's reservation and generation, the runner binding, the
digests of the protected governance ref's reviewer register and archive chain checkpoint list, the check
implementation, the replayed archive root with the verified inventory's roots and head, and the owner checkpoint
re-derived against that governance. :func:`require_gate_pass` recomputes every field from its own source (never from
the record) and refuses on any difference or current problem: a rerun attempt, another reservation or generation,
another runner, a revoked or changed register or checkpoint set, a changed check, another archive path or root, or an
older copy of the record never passes. The real-model trial's paid composition (``PiRuntime`` with a real model,
tests/dev/test_integration_flow.py) calls it again immediately before anything paid is composed.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

INVALIDATION_FORMAT = "asmh-replay-invalidation/3"           # one signed owner decision (FEVALS-05; /3: CP23-06)
INVALIDATION_SIGNER_ROLES = ("OWNER_APPROVER",)              # the owner's role only (asmh.evals.reviewers)
# what a signed invalidation binds of its replay case (besides the evidence ids, the checks and the reason);
# checkpoint 23 CP23-06: and the implementation of the checks it answers (:func:`check_implementation`), so a
# same-named but materially changed check never inherits it
INVALIDATION_BINDING = ("run", "handle", "obligation", "criterion", "test_digest", "candidate", "attempt",
                        "check_implementation")
GATE_PASS_FORMAT = "asmh-replay-gate-pass/2"                 # /2: the current authority (CP23-06)
GATE_PASS_FILE = "replay-gate-pass.json"
GATE_PASS_MAX_AGE_S = 6 * 3600                               # longer than any paid workflow job (timeouts <= 300 min)


class ReplayGateError(RuntimeError):
    """A paid entry point found no fresh passing replay gate record for this checkout: nothing paid may start."""


def _canonical(o: Any) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


# ------------------------------------------------------------------- check implementation (checkpoint 23 CP23-06)
def _stable(c: Any) -> Any:
    """A process-independent description of a constant or captured value (no set order, no object address)."""
    if hasattr(c, "co_code"):
        return _code_digest(c)
    if isinstance(c, (set, frozenset)):
        return {"set": sorted(json.dumps(_stable(x), sort_keys=True) for x in c)}
    if isinstance(c, (tuple, list)):
        return [_stable(x) for x in c]
    if isinstance(c, dict):
        return {"dict": [[json.dumps(_stable(k), sort_keys=True), _stable(v)] for k, v in c.items()]}
    if c is None or isinstance(c, (bool, int, float, str)):
        return c
    if isinstance(c, bytes):
        return "bytes:" + hashlib.sha256(c).hexdigest()
    return re.sub(r" at 0x[0-9a-fA-F]+", "", repr(c))


def _code_digest(code: Any) -> Any:
    """A digest-ready description of a code object: its bytecode, names and constants (nested code objects too)."""
    return {"code": hashlib.sha256(code.co_code).hexdigest(), "names": list(code.co_names),
            "vars": list(code.co_varnames), "free": list(code.co_freevars),
            "consts": [_stable(c) for c in code.co_consts]}


def check_implementation(fn: Callable | None = None) -> dict:
    """{version, module, digest} of the analysis checks the replay runs now (default: ``asmh.verify.api.analyse_test``
    as resolved at this call, the function the replay calls). ``digest`` covers the analysing function's own code
    (bytecode, names, constants, defaults, closure values) and the bytes of the source file of the module defining it
    (its helper checks live there), and the analysis version. A check whose name stays but whose implementation
    changes has another digest. Module-granular on purpose (fail closed): any change of the analysis module voids the
    owner invalidations signed before it; the owner signs again for the changed check."""
    import inspect
    from asmh.verify import api as VAPI
    fn = VAPI.analyse_test if fn is None else fn
    target = inspect.unwrap(fn)
    code = getattr(target, "__code__", None)
    try:
        src = inspect.getsourcefile(target)
        source = "sha256:" + hashlib.sha256(Path(src).read_bytes()).hexdigest() if src else None
    except (OSError, TypeError):
        source = None
    cells = []
    for c in getattr(target, "__closure__", None) or ():
        try:
            cells.append(_stable(c.cell_contents))
        except ValueError:                                   # an empty cell
            cells.append(None)
    desc = {"version": VAPI.ANALYSIS_VERSION, "module": getattr(target, "__module__", None),
            "qualname": getattr(target, "__qualname__", None), "source": source,
            "code": _code_digest(code) if code is not None else _stable(target), "cells": cells,
            "defaults": _stable(getattr(target, "__defaults__", None)),
            "kwdefaults": _stable(getattr(target, "__kwdefaults__", None))}
    return {"version": VAPI.ANALYSIS_VERSION, "module": desc["module"],
            "digest": None if source is None else "sha256:" + hashlib.sha256(_canonical(desc)).hexdigest()}


def _impl_ok(impl: Any) -> bool:
    return isinstance(impl, Mapping) and isinstance(impl.get("digest"), str) and impl["digest"].startswith("sha256:")


# ------------------------------------------------------------------------------------- signed owner invalidations
def is_signed(entry: Any) -> bool:
    return isinstance(entry, Mapping) and isinstance(entry.get("body"), Mapping) and "signature" in entry


def selector(entry: Mapping) -> Mapping:
    """The fields an invalidation entry names (a signed record's body, or a plain legacy entry)."""
    return entry["body"] if is_signed(entry) else entry


def invalidation_body(case: Mapping, *, checks: Iterable[str], reason: str, ref: str, defective_test: bool,
                      identity: str, role: str, key_id: str, decided_at: str | None = None) -> dict:
    """The unsigned owner invalidation of one replay case (as the private replay report lists it)."""
    if role not in INVALIDATION_SIGNER_ROLES:
        raise ValueError(f"a replay invalidation is signed with the owner's {'/'.join(INVALIDATION_SIGNER_ROLES)} key "
                         f"only, not {role}")
    checks = sorted({str(c) for c in checks})
    if not checks or not all(checks):
        raise ValueError("a replay invalidation names the check(s) it answers")
    if not (isinstance(reason, str) and reason.strip()) or not (isinstance(ref, str) and ref.strip()):
        raise ValueError("a replay invalidation needs a reason and a reference")
    if not case.get("evidence_ids") or not case.get("test_digest"):
        raise ValueError("only a case with a test digest and signed evidence ids can be invalidated")
    if not _impl_ok(case.get("check_implementation")):
        raise ValueError("only a case that names the check implementation refusing it now can be invalidated "
                         "(CP23-06: replay it again with this version)")
    return {"format": INVALIDATION_FORMAT, **{k: case.get(k) for k in INVALIDATION_BINDING},
            "evidence_ids": sorted(case["evidence_ids"]), "checks": checks, "defective_test": bool(defective_test),
            "reason": reason.strip()[:2000], "ref": ref.strip()[:200],
            "reviewer": {"identity": identity, "role": role, "key_id": key_id},
            "decided_at": decided_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def invalidation_phrase(body: Mapping) -> str:
    return "INVALIDATE REPLAY CASE " + hashlib.sha256(_canonical(dict(body))).hexdigest()[:16]


def invalidation_summary(body: Mapping) -> str:
    r = body.get("reviewer") or {}
    return "\n".join([
        f"Replay invalidation: run {body.get('run')}, test {body.get('handle')} ({body.get('obligation')}, "
        f"{body.get('criterion')})",
        f"  test digest {body.get('test_digest')}; candidate {body.get('candidate')}; attempt {body.get('attempt')}",
        f"  evidence {', '.join(body.get('evidence_ids') or ())}",
        f"  checks answered: {', '.join(body.get('checks') or ())} (implementation "
        f"{(body.get('check_implementation') or {}).get('digest')}, {(body.get('check_implementation') or {}).get('version')}"
        "; a changed check implementation voids this decision)",
        "  decision: " + ("the TEST IS DEFECTIVE: the check is right to refuse it (CORRECT_REJECTION)"
                          if body.get("defective_test") else "the evidence is invalidated (never a positive again)"),
        "  If the test is valid and the check is wrong, do not sign: fix the check.",
        f"  reason: {body.get('reason')} ({body.get('ref')})",
        f"Signer {r.get('identity')} ({r.get('role')}, {r.get('key_id')})"])


def sign_invalidation(body: Mapping, credential: Any, confirm: Callable[[str], str]) -> dict:
    """Sign after the owner types the exact confirmation phrase shown with the case."""
    if body.get("format") != INVALIDATION_FORMAT:
        raise ValueError("not a replay invalidation")
    r = body.get("reviewer") or {}
    if (r.get("identity"), r.get("role"), r.get("key_id")) != (credential.identity, credential.role, credential.key_id):
        raise ValueError("the invalidation names another signer, role or key: not this credential")
    if credential.role not in INVALIDATION_SIGNER_ROLES:
        raise ValueError(f"a {credential.role} credential cannot sign a replay invalidation")
    phrase = invalidation_phrase(body)
    from asmh.core.api import screen
    typed = confirm(invalidation_summary(screen.marked(body)) + f"\n\nType exactly: {phrase}\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise ValueError("the owner did not confirm this exact invalidation; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(dict(body))}


def invalidation_problems(entry: Mapping, case: Mapping, refused_by: Iterable[str], trust: Any) -> list[str]:
    """Why ``entry`` does not release the refusal of ``case`` by the checks ``refused_by`` ([] : an authenticated
    owner decision bound to exactly this case and every refusing check)."""
    if not is_signed(entry):
        return ["unsigned invalidation entry: never releases a blocking case (FEVALS-05: an authenticated owner "
                f"decision, {INVALIDATION_FORMAT} signed with an OWNER_APPROVER key of the governance register)"]
    body = json.loads(_canonical(dict(entry["body"])))
    probs = []
    if body.get("format") != INVALIDATION_FORMAT:
        return [f"invalidation record format {body.get('format')!r} is not {INVALIDATION_FORMAT}"]
    for k in INVALIDATION_BINDING:
        if k == "check_implementation":
            if not _impl_ok(case.get(k)) or body.get(k) != case.get(k):
                probs.append("bound to another check implementation than the one refusing the case now (a same-named "
                             "but changed check never inherits an owner decision: the owner decides again)")
        elif _canonical(body.get(k)) != _canonical(case.get(k)):
            probs.append(f"bound to another {k} ({body.get(k)!r}, the case has {case.get(k)!r})")
    if not case.get("evidence_ids") or sorted(body.get("evidence_ids") or ()) != sorted(case.get("evidence_ids") or ()):
        probs.append("bound to other evidence than the case's signed evidence ids")
    refused = sorted(set(refused_by))
    missing = [c for c in refused if c not in set(body.get("checks") or ())]
    if not refused or missing:
        probs.append(f"does not answer the refusing check(s) {missing or refused}")
    if not (isinstance(body.get("reason"), str) and body["reason"].strip()):
        probs.append("no reason")
    if not isinstance(body.get("defective_test"), bool):
        probs.append("defective_test is not a boolean")
    if (entry.get("confirmation") or {}).get("phrase") != invalidation_phrase(body):
        probs.append("no owner confirmation of its exact content")
    r = body.get("reviewer") or {}
    if r.get("role") not in INVALIDATION_SIGNER_ROLES:
        probs.append(f"signed with role {r.get('role')!r}, not the owner's {'/'.join(INVALIDATION_SIGNER_ROLES)}")
    elif trust is None:
        probs.append("no reviewer register from the protected governance ref ($ASMH_REVIEWER_REGISTER): no owner "
                     "signature can be verified (fail closed)")
    else:
        from asmh.core.api import AsmhError
        try:
            trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), body, entry.get("signature"),
                         "replay invalidation")
        except AsmhError as exc:
            probs.append(f"signature refused: {exc}")
    return probs


# ------------------------------------------------------ owner archive-authority operations (checkpoint 22 CP22-04)
ARCHIVE_OP_FORMAT = "asmh-run-archive-owner-op/1"
ARCHIVE_OP_SIGNER_ROLES = ("OWNER_APPROVER",)
# first_bootstrap: a genuinely new runner (NO_HISTORY); adopt_inventory: the owner vouches for an inventory chain
# written before CP22-04 (no signed root); record_inventory: a baseline over a lost inventory; retire_archive: one
# committed archive retired; retire_key: archives of a retired or lost seal key (a lost key is replaced); migrate_root:
# every committed archive of one archive root moved to another (the old root's committed set closes)
ARCHIVE_OPS = ("first_bootstrap", "adopt_inventory", "record_inventory", "retire_archive", "retire_key",
               "migrate_root", "late_anchor")
# late_anchor (CR-0094): the anchor of a killed, unarchived generation, as asmh.evals.late_recovery stated it
# the operations that vouch for the inventory chain itself (a gate pass needs one, verified, in the chain)
ARCHIVE_ROOT_OF_TRUST_OPS = ("first_bootstrap", "adopt_inventory", "record_inventory", "retire_key")
ARCHIVE_OP_MAX_VALID_S = 24 * 3600


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(s: Any) -> float | None:
    try:
        return datetime.strptime(str(s), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def archive_op_body(request: Mapping, *, reason: str, ref: str, identity: str, role: str, key_id: str,
                    now: float | None = None, valid_s: float = ARCHIVE_OP_MAX_VALID_S) -> dict:
    """The unsigned owner authorization of one archive-authority operation: ``request`` is what the runner's dry run
    printed (``run_archive.owner_op_request``: the operation and its exact binding: the runner, the root, the digest of
    the runner's inventory and witness bytes as they are now, and the operation's own items)."""
    if role not in ARCHIVE_OP_SIGNER_ROLES:
        raise ValueError(f"an archive-authority operation is signed with the owner's "
                         f"{'/'.join(ARCHIVE_OP_SIGNER_ROLES)} key only, not {role}")
    if not isinstance(request, Mapping) or request.get("op") not in ARCHIVE_OPS \
            or not isinstance(request.get("binding"), Mapping):
        raise ValueError("not an archive-authority operation request (run the dry run on the runner)")
    if not (isinstance(reason, str) and reason.strip()) or not (isinstance(ref, str) and ref.strip()):
        raise ValueError("an archive-authority operation needs a reason and a reference")
    if not 0 < valid_s <= ARCHIVE_OP_MAX_VALID_S:
        raise ValueError(f"an archive-authority operation is valid for at most {ARCHIVE_OP_MAX_VALID_S} s")
    t = float(time.time() if now is None else now)
    return {"format": ARCHIVE_OP_FORMAT, "op": request["op"],
            "binding": json.loads(_canonical(dict(request["binding"]))),
            "reason": reason.strip()[:2000], "ref": ref.strip()[:200],
            "reviewer": {"identity": identity, "role": role, "key_id": key_id},
            "decided_at": _iso(t), "expires_at": _iso(t + valid_s)}


def archive_op_phrase(body: Mapping) -> str:
    return "AUTHORIZE ARCHIVE OPERATION " + hashlib.sha256(_canonical(dict(body))).hexdigest()[:16]


def archive_op_summary(body: Mapping) -> str:
    r = body.get("reviewer") or {}
    b = body.get("binding") or {}
    return "\n".join([f"Archive-authority operation {body.get('op')} on archive root {b.get('root_name')} "
                      f"({b.get('root')})", f"  binding: {json.dumps(b, sort_keys=True)}",
                      f"  valid {body.get('decided_at')} .. {body.get('expires_at')}",
                      "  It never makes an archive a positive; it changes which archives the replay gate must find.",
                      f"  reason: {body.get('reason')} ({body.get('ref')})",
                      f"Signer {r.get('identity')} ({r.get('role')}, {r.get('key_id')})"])


def sign_archive_op(body: Mapping, credential: Any, confirm: Callable[[str], str]) -> dict:
    """Sign after the owner types the exact confirmation phrase shown with the operation."""
    if body.get("format") != ARCHIVE_OP_FORMAT:
        raise ValueError("not an archive-authority operation")
    r = body.get("reviewer") or {}
    if (r.get("identity"), r.get("role"), r.get("key_id")) != (credential.identity, credential.role, credential.key_id):
        raise ValueError("the operation names another signer, role or key: not this credential")
    if credential.role not in ARCHIVE_OP_SIGNER_ROLES:
        raise ValueError(f"a {credential.role} credential cannot sign an archive-authority operation")
    phrase = archive_op_phrase(body)
    from asmh.core.api import screen
    typed = confirm(archive_op_summary(screen.marked(body)) + f"\n\nType exactly: {phrase}\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise ValueError("the owner did not confirm this exact operation; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(dict(body))}


def archive_op_signature_problems(entry: Any, trust: Any) -> list[str]:
    """Why ``entry`` is not an owner-signed archive-authority record verified against the governance register (role,
    confirmation and signature; the binding is checked by :func:`archive_op_problems`)."""
    if not is_signed(entry):
        return ["no owner-signed authorization record (an archive-authority operation is an authenticated owner act: "
                f"{ARCHIVE_OP_FORMAT} signed with an OWNER_APPROVER key of the governance register)"]
    body = json.loads(_canonical(dict(entry["body"])))
    if body.get("format") != ARCHIVE_OP_FORMAT or body.get("op") not in ARCHIVE_OPS:
        return [f"not an {ARCHIVE_OP_FORMAT} record"]
    probs = []
    if (entry.get("confirmation") or {}).get("phrase") != archive_op_phrase(body):
        probs.append("no owner confirmation of its exact content")
    r = body.get("reviewer") or {}
    if r.get("role") not in ARCHIVE_OP_SIGNER_ROLES:
        probs.append(f"signed with role {r.get('role')!r}, not the owner's {'/'.join(ARCHIVE_OP_SIGNER_ROLES)}")
    elif trust is None:
        probs.append("no reviewer register from the protected governance ref ($ASMH_REVIEWER_REGISTER): no owner "
                     "signature can be verified (fail closed)")
    else:
        from asmh.core.api import AsmhError
        try:
            trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), body, entry.get("signature"),
                         "archive-authority operation")
        except AsmhError as exc:
            probs.append(f"signature refused: {exc}")
    return probs


def archive_op_problems(entry: Any, request: Mapping, trust: Any, *, now: float | None = None) -> list[str]:
    """Why ``entry`` does not authorize exactly ``request`` now ([]: an owner-signed record of this operation, bound to
    this runner, root, authority state and items, not expired)."""
    probs = archive_op_signature_problems(entry, trust)
    if not is_signed(entry):
        return probs
    body = json.loads(_canonical(dict(entry["body"])))
    if body.get("op") != request.get("op"):
        probs.append(f"authorizes {body.get('op')!r}, not {request.get('op')!r}")
    want = json.loads(_canonical(dict(request.get("binding") or {})))
    have = body.get("binding") if isinstance(body.get("binding"), dict) else {}
    for k in sorted(set(want) | set(have)):
        if k not in have or k not in want or _canonical(have[k]) != _canonical(want[k]):
            probs.append(f"bound to another {k} (the runner's {k} changed since the dry run, or another runner, root "
                         "or operation)")
    t, d, e = float(time.time() if now is None else now), _epoch(body.get("decided_at")), _epoch(body.get("expires_at"))
    if d is None or e is None or not d <= t <= e or e - d > ARCHIVE_OP_MAX_VALID_S:
        probs.append("not valid now (expired, not yet valid or longer than the maximum validity)")
    return probs


# --------------------------------------- owner-signed archive chain-head checkpoint (cp23 fix wave 2, F-EVALS-01)
# The runner's inventory chain is MACed with the runner's seal key, which every process of the runner's OS account can
# read: such a process can roll the chain back, cut entries out of it and re-MAC it, or rebuild it after a wipe (pass-2
# probes R1/R2/R3). No key held by that account can tell those chains from the honest one. The external anchor is an
# owner-signed checkpoint of the chain head, kept on the PROTECTED governance ref
# (governance/archive-chain-checkpoints.json on governance/phase1-controls), fetched by the paid workflow to the
# runner's temp directory and named by $ASMH_ARCHIVE_CHECKPOINTS (never a file inside the dispatched checkout). The
# paid gate passes only when the latest checkpoint of this runner and archive root verifies against the governance
# register, is inside its signed window, and the current chain EXTENDS its signed head (same genesis, the signed entry
# at the signed position with the signed hash: no cut, no rollback, no rebuild) by at most its signed ``max_tail``
# entries. Without such a checkpoint the paid gate fails closed.
CHECKPOINT_FORMAT = "asmh-archive-chain-checkpoint/1"
CHECKPOINTS_FORMAT = "asmh-archive-chain-checkpoints/1"
CHECKPOINTS_ENV = "ASMH_ARCHIVE_CHECKPOINTS"
CHECKPOINTS_GOVERNANCE_PATH = "governance/archive-chain-checkpoints.json"
CHECKPOINT_SIGNER_ROLES = ("OWNER_APPROVER",)
CHECKPOINT_REQUEST_KIND = "archive-chain-checkpoint"
CHECKPOINT_MAX_VALID_S = 7 * 24 * 3600
CHECKPOINT_MAX_TAIL = 64
CHECKPOINT_BINDING = ("runner", "root", "root_name", "key_id", "genesis", "head")


def checkpoint_body(request: Mapping, *, generation: int, reason: str, ref: str, identity: str, role: str,
                    key_id: str, max_tail: int = 0, now: float | None = None,
                    valid_s: float = CHECKPOINT_MAX_VALID_S, nonce: str | None = None, reroot: bool = False) -> dict:
    """The unsigned owner checkpoint of the archive chain head the runner's dry run printed
    (``replay_checks.py --checkpoint-request``: ``run_archive.checkpoint_request``): bound to the runner, the archive
    root, the seal key id, the chain's genesis hash and its head (position and hash); ``generation`` (> the previous
    checkpoint of this runner and root), ``max_tail`` (entries the chain may grow past the signed head before the owner
    signs again; 0: the gate needs exactly the signed head), a validity window (<= 7 days) and a random nonce.
    ``reroot`` (cp23 pass 3 P3-ER-01): the owner's explicit, signed re-root of this runner and root (a key retirement
    or migration the owner made): from this generation on, the gate no longer requires the chain to extend the
    checkpoints of EARLIER generations. Without it, every earlier checkpoint must be extended."""
    if not isinstance(reroot, bool):
        raise ValueError("reroot is true or false")
    if role not in CHECKPOINT_SIGNER_ROLES:
        raise ValueError(f"an archive chain checkpoint is signed with the owner's {'/'.join(CHECKPOINT_SIGNER_ROLES)} "
                         f"key only, not {role}")
    b = request.get("binding") if isinstance(request, Mapping) else None
    if not isinstance(request, Mapping) or request.get("kind") != CHECKPOINT_REQUEST_KIND or not isinstance(b, Mapping) \
            or any(not b.get(k) and b.get(k) != 0 for k in CHECKPOINT_BINDING):
        raise ValueError("not an archive chain checkpoint request (run replay_checks.py --checkpoint-request on the "
                         "runner)")
    head = b.get("head")
    if not isinstance(head, Mapping) or not isinstance(head.get("seq"), int) or not head.get("hash"):
        raise ValueError("the checkpoint request names no chain head")
    if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
        raise ValueError("a checkpoint generation is an integer >= 1 (one more than the previous checkpoint's)")
    if not isinstance(max_tail, int) or isinstance(max_tail, bool) or not 0 <= max_tail <= CHECKPOINT_MAX_TAIL:
        raise ValueError(f"max_tail is an integer 0..{CHECKPOINT_MAX_TAIL}")
    if not (isinstance(reason, str) and reason.strip()) or not (isinstance(ref, str) and ref.strip()):
        raise ValueError("an archive chain checkpoint needs a reason and a reference")
    if not 0 < valid_s <= CHECKPOINT_MAX_VALID_S:
        raise ValueError(f"an archive chain checkpoint is valid for at most {CHECKPOINT_MAX_VALID_S} s")
    t = float(time.time() if now is None else now)
    out = {"format": CHECKPOINT_FORMAT, "binding": json.loads(_canonical({k: b[k] for k in CHECKPOINT_BINDING})),
           "generation": generation, "max_tail": max_tail, "nonce": nonce or os.urandom(16).hex(),
           "reason": reason.strip()[:2000], "ref": ref.strip()[:200],
           "reviewer": {"identity": identity, "role": role, "key_id": key_id},
           "decided_at": _iso(t), "expires_at": _iso(t + valid_s)}
    if reroot:
        out["reroot"] = True
    return out


def checkpoint_phrase(body: Mapping) -> str:
    return "CHECKPOINT ARCHIVE CHAIN " + hashlib.sha256(_canonical(dict(body))).hexdigest()[:16]


def checkpoint_summary(body: Mapping, extends: Any = None) -> str:
    """What the owner reads before typing the phrase. ``extends`` is the OWNER'S CLI's own finding
    (:func:`checkpoint_extension` over the owner's governance checkpoint list and the request's hash chain), never the
    runner's claim (cp23 pass 3 P3-ER-01: the request's runner-written ``extends`` field is not shown)."""
    r, b = body.get("reviewer") or {}, body.get("binding") or {}
    head = b.get("head") or {}
    ext = extends if isinstance(extends, Mapping) else {}
    prev = ext.get("previous") or {}
    if body.get("reroot"):
        verdict = (f"RE-ROOT: this head does NOT extend your earlier checkpoint(s) of this runner and root (latest "
                   f"generation {prev.get('generation')}); once signed, the gate stops requiring the chain to extend "
                   "them. Sign a re-root ONLY for a key retirement or migration you made yourself: a runner-side "
                   "rebuild of the chain looks exactly like this")
    elif ext.get("ok") and ext.get("first"):
        verdict = ("first checkpoint of this runner and archive root: it does NOT extend a verified earlier "
                   "checkpoint (there is none in your governance list)")
    elif ext.get("ok"):
        verdict = (f"checked by this CLI against your governance checkpoint list: the request's hash chain extends "
                   f"every checkpoint of this runner and root since the last re-root, the latest generation "
                   f"{prev.get('generation')} (head entry {(prev.get('head') or {}).get('seq')})")
    else:
        verdict = "it does NOT extend a verified earlier checkpoint: " + ("; ".join(ext.get("problems") or ())
                                                                          or "not checked")
    return "\n".join([
        f"Archive chain checkpoint generation {body.get('generation')} of archive root {b.get('root_name')} "
        f"({b.get('root')}) on runner {b.get('runner')}",
        f"  chain: genesis {b.get('genesis')}, head entry {head.get('seq')} {head.get('hash')}, seal key {b.get('key_id')}",
        "  " + verdict,
        f"  max_tail {body.get('max_tail')} (entries the chain may grow before the next checkpoint); valid "
        f"{body.get('decided_at')} .. {body.get('expires_at')}",
        "  Sign only a head a passing replay of a dispatched job printed.",
        f"  reason: {body.get('reason')} ({body.get('ref')})",
        f"Signer {r.get('identity')} ({r.get('role')}, {r.get('key_id')})"])


def sign_checkpoint(body: Mapping, credential: Any, confirm: Callable[[str], str], extends: Any = None) -> dict:
    """Sign after the owner types the exact confirmation phrase shown with the checkpoint."""
    if body.get("format") != CHECKPOINT_FORMAT:
        raise ValueError("not an archive chain checkpoint")
    r = body.get("reviewer") or {}
    if (r.get("identity"), r.get("role"), r.get("key_id")) != (credential.identity, credential.role, credential.key_id):
        raise ValueError("the checkpoint names another signer, role or key: not this credential")
    if credential.role not in CHECKPOINT_SIGNER_ROLES:
        raise ValueError(f"a {credential.role} credential cannot sign an archive chain checkpoint")
    phrase = checkpoint_phrase(body)
    from asmh.core.api import screen
    typed = confirm(checkpoint_summary(screen.marked(screen.marked(body)), screen.marked(extends)) + f"\n\nType exactly: {phrase}\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise ValueError("the owner did not confirm this exact checkpoint; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(dict(body))}


def checkpoint_id(entry: Mapping) -> str:
    return "sha256:" + hashlib.sha256(_canonical({"body": entry.get("body"),
                                                  "signature": entry.get("signature")})).hexdigest()


def governance_checkpoints(path: Any, *, checkout: Path | str) -> tuple[list | None, list[str]]:
    """(records, problems) of the owner's archive chain checkpoints: the copy of
    ``governance/archive-chain-checkpoints.json`` the workflow fetched from the PROTECTED governance ref to the runner's
    temp directory (``$ASMH_ARCHIVE_CHECKPOINTS``). Refused (None and a problem) when no path is given, the path lies
    inside the dispatched checkout, or the file is missing, unreadable or not a checkpoint list."""
    if not path or not str(path).strip():
        return None, [f"no owner archive chain checkpoints from the protected governance ref (${CHECKPOINTS_ENV}, "
                      f"fetched by the workflow from governance/phase1-controls:{CHECKPOINTS_GOVERNANCE_PATH})"]
    p = Path(str(path)).expanduser()
    try:
        inside = p.resolve().is_relative_to(Path(checkout).resolve())
    except OSError:
        inside = True
    if inside:
        return None, [f"${CHECKPOINTS_ENV} names a file inside the dispatched checkout: the anchor is the protected "
                      "governance ref's checkpoint list (fetched to the runner's temp directory)"]
    try:
        m = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, ["the owner archive chain checkpoint list is absent"]
    except (OSError, ValueError) as e:
        return None, [f"the owner archive chain checkpoint list is unreadable ({type(e).__name__})"]
    if not isinstance(m, dict) or m.get("format") != CHECKPOINTS_FORMAT or not isinstance(m.get("checkpoints"), list):
        return None, [f"the owner archive chain checkpoint list is not a {CHECKPOINTS_FORMAT} document"]
    return list(m["checkpoints"]), []


LATE_RECOVERY = "late_recovery"
LATE_RECOVERY_ACCEPTED = "ACCEPTED"


def late_recovery_problems(path: Any, *, checkout: Path | str) -> list[str]:
    """CR-0094 clause 1: why a killed, unarchived paid generation may not be recovered yet ([]: the owner accepted it). The word is in the
    same file as the owner's checkpoints on the protected governance ref (``"late_recovery": "ACCEPTED"``), which only a governance
    PR of the owner changes; the code cannot switch it on."""
    from asmh.core.api import ValidationError, documents
    _records, problems = governance_checkpoints(path, checkout=checkout)
    if problems:
        return problems
    try:
        said = documents.read(Path(str(path)).expanduser(), "the owner's checkpoint list").get(LATE_RECOVERY)
    except ValidationError as e:
        return [str(e)]
    return [] if said == LATE_RECOVERY_ACCEPTED else [
        "LATE_RECOVERY_OFF: recovery of a paid generation killed before its archive is off until the owner accepts it on the governance "
        f"ref ({CHECKPOINTS_GOVERNANCE_PATH}: \"{LATE_RECOVERY}\": \"{LATE_RECOVERY_ACCEPTED}\"; CR-0094 clause 1)"]


def checkpoint_signature_problems(entry: Any, trust: Any) -> list[str]:
    if not is_signed(entry):
        return ["not an owner-signed checkpoint record"]
    body = json.loads(_canonical(dict(entry["body"])))
    if body.get("format") != CHECKPOINT_FORMAT:
        return [f"not an {CHECKPOINT_FORMAT} record"]
    probs = []
    if (entry.get("confirmation") or {}).get("phrase") != checkpoint_phrase(body):
        probs.append("no owner confirmation of its exact content")
    r = body.get("reviewer") or {}
    if r.get("role") not in CHECKPOINT_SIGNER_ROLES:
        probs.append(f"signed with role {r.get('role')!r}, not the owner's {'/'.join(CHECKPOINT_SIGNER_ROLES)}")
    elif trust is None:
        probs.append("no reviewer register from the protected governance ref ($ASMH_REVIEWER_REGISTER): no owner "
                     "signature can be verified (fail closed)")
    else:
        from asmh.core.api import AsmhError
        try:
            trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), body, entry.get("signature"),
                         "archive chain checkpoint")
        except AsmhError as exc:
            probs.append(f"signature refused: {exc}")
    return probs


def _int_gen(g: Any) -> bool:
    return isinstance(g, int) and not isinstance(g, bool) and g >= 1


def _mine(records: Any, runner: str, root: str) -> list:
    return [x for x in records or () if is_signed(x) and isinstance(x["body"].get("binding"), Mapping)
            and x["body"]["binding"].get("runner") == runner and x["body"]["binding"].get("root") == root]


def checkpoint_epoch(mine: list) -> list:
    """cp23 pass 3 P3-ER-01: the checkpoints of one runner and root the current chain must EXTEND, latest first: every
    generation from the owner's latest signed re-root (``reroot: true`` in a signed body) on, or all of them when the
    owner never re-rooted. (Signatures and unique integer generations are checked by the caller.)"""
    rr = [x["body"]["generation"] for x in mine if x["body"].get("reroot") is True]
    floor = max(rr) if rr else 0
    return sorted((x for x in mine if x["body"]["generation"] >= floor),
                  key=lambda x: x["body"]["generation"], reverse=True)


def _extends_problems(required: list, entries: list, key_id: Any) -> list[str]:
    """Why ``entries`` (a hash chain) does not extend every checkpoint in ``required``: each must name the same seal
    key and genesis, and its signed head (position and hash) must be IN the chain (the hash chain makes that the whole
    signed prefix: nothing cut, rolled back, rewritten or rebuilt)."""
    from asmh.evals.run_archive import _entry_hash
    if not entries:
        return ["CHECKPOINT_MISMATCH: the runner has no verified archive chain"]
    genesis = _entry_hash(entries[0])
    out = []
    for x in required:
        body = json.loads(_canonical(dict(x["body"])))
        g, b = body["generation"], body.get("binding") or {}
        head = b.get("head") or {}
        seq = head.get("seq")
        if b.get("key_id") != key_id or b.get("genesis") != genesis:
            out.append(f"CHECKPOINT_MISMATCH: the current archive chain is not the one the owner signed at generation "
                       f"{g} (another seal key or genesis: rebuilt or replaced; only the owner's signed re-root "
                       "checkpoint starts a new chain)")
        elif not isinstance(seq, int) or isinstance(seq, bool) or not 0 <= seq < len(entries) \
                or not hmac.compare_digest(_entry_hash(entries[seq]), str(head.get("hash"))):
            out.append(f"CHECKPOINT_MISMATCH: the current archive chain ({len(entries)} entries) does not extend the "
                       f"owner's signed head (entry {seq}) of generation {g}: entries were cut, rolled back or "
                       "rewritten")
    return out


def _verified_mine(records: Any, runner: str, root: str, trust: Any) -> tuple[list, list[str]]:
    """(this runner's and root's checkpoints, problems): every one must verify against the governance register and
    carry a unique integer generation >= 1 (a forged, altered or duplicated one fails closed)."""
    mine = _mine(records, runner, root)
    bad = [p for x in mine for p in checkpoint_signature_problems(x, trust)]
    if bad:
        return mine, ["CHECKPOINT_REFUSED: a checkpoint of this runner and root does not verify against the "
                      "governance register (forged, altered or another role): " + "; ".join(sorted(set(bad)))]
    gens = [x["body"].get("generation") for x in mine]
    if any(not _int_gen(g) for g in gens):
        return mine, ["CHECKPOINT_REFUSED: a checkpoint generation is not an integer >= 1"]
    dup = sorted({g for g in gens if gens.count(g) > 1})
    if dup:
        return mine, [f"CHECKPOINT_REFUSED: {gens.count(dup[-1])} checkpoints of generation {dup[-1]} for this runner "
                      "and root (each generation must be unique)"]
    return mine, []


def archive_checkpoint_status(records: Any, entries: list, *, runner: str, root: str, key_id: str | None,
                              trust: Any, now: float | None = None) -> dict:
    """{ok, problems, generation, id, head, tail} of the current archive chain (``entries``: the VALID inventory
    entries, MAC and hash chain verified) against the owner's checkpoints (``records``, from
    :func:`governance_checkpoints`; None or [] : absent / empty). Only checkpoints of THIS runner (``runner``:
    ``run_archive.runner_binding()``, recomputed) and archive root (``root``: its digest) apply; every one must verify
    (a forged, altered or duplicated one in the list fails closed). The latest generation is the anchor for the window
    and the tail (an older one is never used while a newer exists). cp23 pass 3 P3-ER-01: the chain must EXTEND EVERY
    checkpoint of this runner and root since the owner's latest signed re-root (all of them without one): the signed
    genesis and seal key, and each signed head present at its signed position with its signed hash (the hash chain
    makes that the whole signed prefix: nothing before a head cut, rolled back or rebuilt). Before, only the latest
    was compared, so a rebuilt chain the owner was induced to sign as a new generation replaced the history. The chain
    grows at most the latest's ``max_tail`` entries past its head, and the latest is inside its signed window now."""
    out: dict = {"ok": False, "problems": [], "generation": None, "id": None, "head": None, "tail": None}
    fix = (" (the owner signs a checkpoint of the runner's current chain head: replay_checks.py --checkpoint-request "
           "on the runner, tools/reviewer_cli.py archive-checkpoint, then add it to "
           f"{CHECKPOINTS_GOVERNANCE_PATH} on governance/phase1-controls)")
    if not records:
        out["problems"].append("NO_CHECKPOINT: no owner-signed archive chain checkpoint (absent or empty list): the "
                               "paid gate fails closed" + fix)
        return out
    mine, bad = _verified_mine(records, runner, root, trust)
    if not mine:
        out["problems"].append("NO_CHECKPOINT: no owner-signed archive chain checkpoint of this runner and archive "
                               "root (a checkpoint of another runner or root never applies)" + fix)
        return out
    if bad:
        out["problems"] += bad
        return out
    required = checkpoint_epoch(mine)
    latest = required[0]
    top = latest["body"]["generation"]
    body = json.loads(_canonical(dict(latest["body"])))
    head = (body.get("binding") or {}).get("head") or {}
    out.update(generation=top, id=checkpoint_id(latest), head=head)
    probs = []
    t, d, x = float(time.time() if now is None else now), _epoch(body.get("decided_at")), _epoch(body.get("expires_at"))
    if d is None or x is None or not d <= t <= x or x - d > CHECKPOINT_MAX_VALID_S:
        probs.append(f"CHECKPOINT_EXPIRED: the latest checkpoint (generation {top}) is not valid now (expired, not yet "
                     "valid or longer than the maximum validity)" + fix)
    mismatch = _extends_problems(required, entries, key_id)
    probs += mismatch
    if not mismatch:
        out["tail"] = len(entries) - 1 - head["seq"]
        mt = body.get("max_tail")
        if not isinstance(mt, int) or isinstance(mt, bool) or not 0 <= mt <= CHECKPOINT_MAX_TAIL:
            probs.append("CHECKPOINT_REFUSED: the checkpoint's max_tail is not an integer 0..64")
        elif out["tail"] > mt:
            probs.append(f"CHECKPOINT_STALE: the archive chain grew {out['tail']} entries past the owner's signed head "
                         f"(generation {top} allows {mt}): entries after the signed head are protected only by the "
                         "runner's key" + fix)
    out["problems"] = probs
    out["ok"] = not probs
    return out


def request_chain_problems(request: Any) -> list[str]:
    """cp23 pass 3 P3-ER-01: why a checkpoint request's ``chain`` (the runner's inventory entries from genesis to the
    head, carried so the OWNER'S CLI checks the extension itself) is not the hash chain of the request's own binding:
    contiguous positions, each entry chained to the hash of the one before (genesis: the all-zero hash), the binding's
    genesis the hash of entry 0 and its head the last entry (position and hash). Without it the CLI cannot check
    anything, so it refuses."""
    from asmh.evals.run_archive import INVENTORY_GENESIS_PREV, _entry_hash
    b = request.get("binding") if isinstance(request, Mapping) else None
    chain = request.get("chain") if isinstance(request, Mapping) else None
    if not isinstance(b, Mapping) or not isinstance(chain, list) or not chain \
            or not all(isinstance(e, Mapping) for e in chain):
        return ["the request carries no archive chain (replay_checks.py --checkpoint-request of this version prints "
                "it): the extension cannot be checked"]
    prev = INVENTORY_GENESIS_PREV
    for i, e in enumerate(chain):
        if e.get("seq") != i or e.get("prev") != prev:
            return [f"the request's chain is not a hash chain at entry {i} (altered, cut or reordered)"]
        prev = _entry_hash(e)
    if b.get("genesis") != _entry_hash(chain[0]):
        return ["the request's binding names another genesis than its own chain (altered)"]
    if b.get("head") != {"seq": len(chain) - 1, "hash": prev}:
        return ["the request's binding names another head than the last entry of its own chain (altered)"]
    return []


def checkpoint_extension(request: Any, records: Any, *, trust: Any) -> dict:
    """The OWNER'S CLI's own check (cp23 pass 3 P3-ER-01; never the request's runner-written ``extends``):
    {ok, first, problems, chain_problems, next_generation, previous: {generation, head}, reroot_floor} of the request
    against the owner's governance checkpoint list ``records`` (their own copy of
    governance/archive-chain-checkpoints.json, verified against ``trust``). ok: the request's hash chain is
    consistent with its binding and extends EVERY verified checkpoint of the request's runner and root since the last
    re-root (same seal key and genesis, each signed head at its position with its hash); ``first``: there is none
    yet. ``next_generation``: one more than the highest generation of this runner and root."""
    out: dict = {"ok": False, "first": False, "problems": [], "chain_problems": request_chain_problems(request),
                 "next_generation": None, "previous": None}
    if records is None:
        out["problems"].append("no governance checkpoint list given (your copy of "
                               f"{CHECKPOINTS_GOVERNANCE_PATH} on governance/phase1-controls)")
        return out
    if trust is None:
        out["problems"].append("no reviewer register given: the earlier checkpoints cannot be verified")
        return out
    b = request.get("binding") if isinstance(request, Mapping) else None
    if not isinstance(b, Mapping):
        out["problems"].append("not an archive chain checkpoint request")
        return out
    mine, bad = _verified_mine(records, b.get("runner"), b.get("root"), trust)
    if bad:
        out["problems"] += bad
        return out
    if not mine:
        out.update(first=True, next_generation=1, ok=not out["chain_problems"])
        return out
    required = checkpoint_epoch(mine)
    top = required[0]["body"]
    out["next_generation"] = max(x["body"]["generation"] for x in mine) + 1
    out["previous"] = {"generation": top["generation"], "head": dict((top.get("binding") or {}).get("head") or {})}
    if out["chain_problems"]:
        return out
    out["problems"] = _extends_problems(required, list(request["chain"]), b.get("key_id"))
    out["ok"] = not out["problems"]
    return out


# ---------------------------------------------------------------------------------------------- gate pass record
def gate_pass_path() -> Path:
    """Beside the runner's archive seal key (the runner config directory), never in the checkout or archive tree."""
    from asmh.evals.run_archive import seal_key_path
    return seal_key_path().parent / GATE_PASS_FILE


# cp23 F-EVALS-05: a file the FREE (push-triggered, branch-code) runner's setup leaves in its account's home and state
# directories. A paid tool that finds it in its own runner state is sharing that state with free jobs: refused.
FREE_RUNNER_MARKER = ".asmh-free-runner"


def runner_state_problems() -> list[str]:
    """cp23 F-EVALS-05: why this runner's archive authority state (seal key, inventory, gate pass: the config
    directory; the witness: the state directory) is not private to the paid runner's own OS account: a directory or
    file there owned by another uid, or writable by group/others, or a free-runner marker (:data:`FREE_RUNNER_MARKER`)
    in $HOME or one of those directories. Runner labels are not isolation: the owner runs the paid runner under its
    own OS user (or host) with its own $HOME (CR-DRAFT-cp23-FEVALS-archive-authority.md, F-EVALS-05). What this
    cannot see: a free job
    running under the SAME uid without the marker; that is the owner's runner set-up, recorded as open."""
    from asmh.evals.run_archive import seal_key_path, witness_path
    uid = os.geteuid()
    probs: list[str] = []
    dirs = []
    for d in (seal_key_path().parent, witness_path().parent):
        if d not in dirs:
            dirs.append(d)
    for d in dirs:
        for q in (d, *(sorted(d.iterdir()) if d.is_dir() else ())):
            try:
                st = os.lstat(q)
            except OSError:
                continue
            if st.st_uid != uid:
                probs.append(f"{q.name or q}: owned by uid {st.st_uid}, not this runner's uid {uid}")
            elif stat.S_IMODE(st.st_mode) & 0o022 and not stat.S_ISLNK(st.st_mode):
                probs.append(f"{q.name or q}: writable by group or others (mode {stat.S_IMODE(st.st_mode):o})")
    for d in (Path.home(), *dirs):
        if os.path.lexists(Path(d) / FREE_RUNNER_MARKER):
            probs.append(f"a free-runner marker ({FREE_RUNNER_MARKER}) is in {'$HOME' if d == Path.home() else d.name}"
                         ": this account also runs free, branch-code jobs")
    return probs


def _require_private_state(what: str) -> None:
    probs = runner_state_problems()
    if probs:
        raise ReplayGateError(f"refused: replay gate: the runner's archive authority state is not private to the paid "
                              f"runner's OS account ({'; '.join(probs)}): {what} (labels are not isolation: the paid "
                              "runner needs its own OS user or host and its own $HOME)")


def checkout_commit(repo: Path | str) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True,
                             timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    c = out.stdout.strip()
    return c if out.returncode == 0 and len(c) in (40, 64) else None


def _run_id() -> str | None:
    return os.environ.get("GITHUB_RUN_ID") or None


def _env(name: str) -> str | None:
    v = os.environ.get(name)
    return v.strip() if isinstance(v, str) and v.strip() else None


def clear_gate_pass() -> None:
    try:
        gate_pass_path().unlink()
    except FileNotFoundError:
        pass


# ------------------------------------------------------------- the current replay authority (checkpoint 23 CP23-06)
# What a gate pass is bound to, each recomputed from its own current source by record_gate_pass AND require_gate_pass
# (never read back from the record): see :func:`current_authority`.
AUTHORITY_FIELDS = ("commit", "github_run", "github_run_attempt", "reservation", "runner", "governance", "checks",
                    "archive", "checkpoint")
ARCHIVE_ROOT_ENV = "ASMH_RUN_ARCHIVE"          # where a paid trial writes its run archive (kvm_real_model_trial)
RESERVATION_ENV = "ASMH_LEDGER_RUN"            # the paid step's reservation (the dispatch's ledger_run input)
DISPATCH_RESERVATION_INPUT = "ledger_run"      # the paid workflows' dispatch input naming the reservation


def paid_archive_root() -> Path:
    """The archive root a paid run writes to: ``$ASMH_RUN_ARCHIVE``, else ``~/asmh-run-archive`` (the trial driver's
    and tools/replay_checks.py's default)."""
    return Path(_env(ARCHIVE_ROOT_ENV) or Path.home() / "asmh-run-archive")


def dispatch_reservation() -> tuple[str | None, list[str]]:
    """(reservation, problems) of this dispatch: the paid step's ``$ASMH_LEDGER_RUN`` and the dispatch input
    ``ledger_run`` in the Actions event payload (``$GITHUB_EVENT_PATH``, written by the runner for every step: the
    replay step has no ``$ASMH_LEDGER_RUN``). Both, when both name one, must agree. None outside a dispatch."""
    env, ev, probs = _env(RESERVATION_ENV), None, []
    path = _env("GITHUB_EVENT_PATH")
    if path:
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            payload = None
            probs.append("the Actions event payload ($GITHUB_EVENT_PATH) is unreadable")
        inputs = payload.get("inputs") if isinstance(payload, dict) else None
        v = inputs.get(DISPATCH_RESERVATION_INPUT) if isinstance(inputs, dict) else None
        ev = v.strip() if isinstance(v, str) and v.strip() else None
    if env and ev and env != ev:
        probs.append(f"reservation: ${RESERVATION_ENV} ({env!r}) is not the dispatch's {DISPATCH_RESERVATION_INPUT} "
                     f"({ev!r})")
    return env or ev, probs


def _reservation(res: str | None) -> dict | None:
    """{id, base, generation} of a reservation id (generation N of ``<base>-resume-<N>``; 0 for a base reservation),
    by the reservation rules' own parse (asmh.security.api)."""
    if res is None:
        return None
    from asmh.security.api import reservation_continuation_of
    cont = reservation_continuation_of(res)
    base, gen = (res, 0) if cont is None else cont
    return {"id": res, "base": base, "generation": gen}


def _bytes_digest(p: Path) -> str | None:
    try:
        return "sha256:" + hashlib.sha256(Path(p).expanduser().read_bytes()).hexdigest()
    except OSError:
        return None


def _governance(repo: Path | str) -> tuple[dict, Any, Any, list[str]]:
    """({register, checkpoints} digests, trust, checkpoint records, problems) of the governance copies this step
    names: the reviewer register ($ASMH_REVIEWER_REGISTER) and the owner's archive chain checkpoint list
    ($ASMH_ARCHIVE_CHECKPOINTS), both fetched by the workflow from the PROTECTED governance ref to the runner's temp
    directory; a copy inside the dispatched checkout, an absent, empty or unreadable one is refused (fail closed). The
    digest is of the bytes before and after the parse (a file replaced while it is read is refused)."""
    from asmh.evals.reviewers import ReviewerTrust
    from asmh.evals.trial_resume import REVIEWER_REGISTER_ENV, TrialStateError, governance_register
    probs: list[str] = []
    out: dict = {"register": None, "checkpoints": None}
    trust = None
    rp = _env(REVIEWER_REGISTER_ENV)
    before = _bytes_digest(Path(rp)) if rp else None
    try:
        trust = ReviewerTrust(governance_register(rp, checkout=repo))
        out["register"] = before if before and before == _bytes_digest(Path(rp)) else None
        if out["register"] is None:
            probs.append("governance reviewer register: changed while it was read")
    except TrialStateError as e:
        probs.append(f"governance reviewer register: {e}")
    cp = _env(CHECKPOINTS_ENV)
    before = _bytes_digest(Path(cp)) if cp else None
    recs, cprobs = governance_checkpoints(cp, checkout=repo)
    probs += [f"governance checkpoint list: {p}" for p in cprobs]
    if recs is not None:
        out["checkpoints"] = before if before and before == _bytes_digest(Path(cp)) else None
        if out["checkpoints"] is None:
            probs.append("governance checkpoint list: changed while it was read")
    return out, trust, recs, probs


def current_authority(*, repo: Path | str, reservation: str | None = None, archive_root: Path | str | None = None,
                      commit: str | None = None) -> tuple[dict, list[str]]:
    """(authority, problems): what a paid step of this dispatch may rely on NOW, each field from its own current
    source, never from a gate pass record (checkpoint 23 CP23-06):

    * ``commit`` (the checkout's HEAD), ``github_run`` and ``github_run_attempt`` (the Actions run and its ATTEMPT: a
      rerun never inherits an earlier attempt's pass);
    * ``reservation`` {id, base, generation}: ``reservation`` (the paid caller's own) or the dispatch's
      (:func:`dispatch_reservation`); a caller and a dispatch that disagree are a problem;
    * ``runner`` (``run_archive.runner_binding``: seal-key and witness locations and host);
    * ``governance`` {register, checkpoints}: digests of the protected governance ref's copies this step names;
    * ``checks`` (:func:`check_implementation` of the analysis the replay runs);
    * ``archive`` {root, roots, head, key_id}: the archive root (``archive_root``, default :func:`paid_archive_root`),
      every root the runner's VERIFIED inventory names, its head and the seal key id;
    * ``checkpoint`` {id, generation, head}: the owner's chain-head checkpoint re-derived now
      (:func:`archive_checkpoint_status` over the governance list, the verified chain and the governance register);
      the chain's owner-signed root of trust is verified again too (``run_archive.owner_authority``).

    Any problem (no register or checkpoint list, a revoked or replaced key, an inventory not VALID, a root the
    inventory never named, no current owner checkpoint, ...) refuses."""
    from asmh.evals.run_archive import (INV_VALID, _has_history, _inventory_lock, _key_id, _known_roots,
                                        _rid_digest, _seal_key, inventory_state, owner_authority, runner_binding)
    probs: list[str] = []
    res, rprobs = dispatch_reservation()
    probs += rprobs
    if reservation is not None:
        if not isinstance(reservation, str) or not reservation.strip():
            probs.append("reservation: the paid step names no reservation")
        elif res is not None and reservation != res:
            probs.append(f"reservation: the paid step spends {reservation!r}, the dispatch names {res!r}")
        res = reservation
    governance, trust, recs, gprobs = _governance(repo)
    probs += gprobs
    root = Path(archive_root) if archive_root is not None else paid_archive_root()
    key, why = _seal_key(create=False)
    archive: dict = {"root": None, "roots": [], "head": None, "key_id": _key_id(key) if key else None}
    checkpoint: dict = {"id": None, "generation": None, "head": None}
    if key is None:
        probs.append(f"archive: {why}")
    else:
        with _inventory_lock():
            st = inventory_state(root)
        entries = st["_inv"]["entries"] if st["status"] == INV_VALID and "_inv" in st else []
        known = _known_roots(entries)
        archive.update(root=_rid_digest(st["root"]), roots=sorted(_rid_digest(r) for r in known), head=st["head"])
        if st["status"] != INV_VALID:
            probs.append(f"archive: the inventory for archive root {root.name} is {st['status']}: "
                         + "; ".join(st["problems"]))
        elif st["root"] not in known:
            probs.append(f"archive: the runner's inventory never named archive root {root.name} (another path or "
                         "root than the one replayed)")
        cs = archive_checkpoint_status(recs, entries, runner=runner_binding(), root=archive["root"],
                                       key_id=archive["key_id"], trust=trust)
        checkpoint = {"id": cs["id"], "generation": cs["generation"], "head": cs["head"]}
        probs += [f"checkpoint: {p}" for p in cs["problems"]]
        if entries:
            oa = owner_authority(entries, trust)
            if not oa["authorized"]:
                probs.append("archive: the inventory has no owner-signed root of trust verified against the current "
                             "governance register (" + "; ".join(oa["problems"] or ["none"]) + ")")
            elif not _has_history(entries) and not oa["root_of_trust_current"]:
                probs.append("archive: no archive history and the owner's root of trust is not current")
    auth = {"commit": commit, "github_run": _run_id(), "github_run_attempt": _env("GITHUB_RUN_ATTEMPT"),
            "reservation": _reservation(res), "runner": runner_binding(), "governance": governance,
            "checks": check_implementation(), "archive": json.loads(_canonical(archive)),
            "checkpoint": json.loads(_canonical(checkpoint))}
    return auth, probs


def _authority_mismatch(recorded: Any, current: Mapping) -> list[str]:
    rec = recorded if isinstance(recorded, Mapping) else {}
    out = []
    for k in AUTHORITY_FIELDS:
        if rec.get(k) != current.get(k):
            out.append(f"{k}: the passing replay was recorded for {json.dumps(rec.get(k), sort_keys=True)[:160]}, "
                       f"this step has {json.dumps(current.get(k), sort_keys=True)[:160]}")
    return out


def record_gate_pass(r: Mapping, *, commit: str | None, now: float | None = None,
                     repo: Path | str | None = None) -> dict:
    """Record a PASSING replay (``r`` from ``run_archive.replay``) for this commit and Actions run. ReplayGateError
    (and any earlier record removed) when the replay did not pass or the runner holds no seal key.

    Checkpoint 23 CP23-06: the record carries the CURRENT authority (:func:`current_authority`: run attempt, the
    dispatch's reservation and generation, runner, governance digests, check implementation, the replayed archive
    root and the verified inventory's roots and head, the re-derived owner checkpoint), computed here from those
    sources for the root the replay covered (``r["archive_root"]``), and refused on any current problem or when the
    re-derived checkpoint is not the one the replay checked."""
    from asmh.evals.run_archive import _REPO, HISTORY, _key_id, _mac, _seal_key, _write
    clear_gate_pass()
    _require_private_state("no gate pass is recorded")
    if not r.get("ok") or r.get("false_refusals") or (r.get("inventory") or {}).get("bootstrap"):
        raise ReplayGateError("the replay did not pass: no gate pass is recorded")
    if not (r.get("inventory") or {}).get("owner_authorized"):
        # CP22-04: the archive authority the replay covered descends from an owner-signed root of trust (first
        # bootstrap, adoption, baseline or key retirement); a runner state anyone could create (another config or
        # witness directory, a writer's own genesis) never passes the gate
        raise ReplayGateError("the runner's archive inventory has no owner-signed root of trust verified against the "
                              "governance register (" + "; ".join((r.get("inventory") or {}).get(
                                  "authorization_problems") or ["none"]) + "): no gate pass is recorded")
    inv = r.get("inventory") or {}
    if r.get("history") != HISTORY and not inv.get("root_of_trust_current"):
        # cp23 F-EVALS-01: an empty archive history (only a bootstrap or adoption since the root of trust) is what a
        # runner-user process reaches by wiping the authority state and re-using a genuine old owner record; it passes
        # only while that owner act is current (its signed window contains now: the owner has just bootstrapped or
        # adopted this runner). Otherwise the owner adopts the runner's chain again (replay_checks.py --adopt-inventory)
        raise ReplayGateError("the runner's archive inventory has no archive history and its owner-signed root of "
                              "trust is not current (outside its signed validity window): an empty history passes "
                              "the gate only right after the owner's own bootstrap or adoption; no gate pass is "
                              "recorded")
    cp = inv.get("checkpoint") if isinstance(inv.get("checkpoint"), Mapping) else {}
    if not cp.get("ok") or not cp.get("id"):
        # cp23 fix wave 2 (F-EVALS-01 residuals R1/R2/R3): the runner's key authenticates nothing against a
        # runner-user process; the chain must extend the owner's signed head (archive_checkpoint_status)
        raise ReplayGateError("the runner's archive chain is not anchored by a current owner-signed checkpoint ("
                              + "; ".join(cp.get("problems") or ["NO_CHECKPOINT: none was checked"])
                              + "): no gate pass is recorded")
    if not commit:
        raise ReplayGateError("the checkout commit is unknown: no gate pass is recorded")
    if not r.get("archive_root"):
        raise ReplayGateError("the replay names no archive root (CP23-06: a gate pass binds the root it replayed): "
                              "no gate pass is recorded")
    key, why = _seal_key(create=False)
    if key is None:
        raise ReplayGateError(f"no gate pass is recorded: {why}")
    authority, probs = current_authority(repo=_REPO if repo is None else repo, archive_root=r["archive_root"],
                                         commit=commit)
    if authority["checkpoint"]["id"] != cp["id"]:
        probs.append("checkpoint: the owner checkpoint re-derived now is not the one the replay checked")
    if probs:
        raise ReplayGateError("the replay's authority is not current (" + "; ".join(probs) + "): no gate pass is "
                              "recorded")
    body = {"format": GATE_PASS_FORMAT, "commit": commit, "github_run": _run_id(),
            "at": float(time.time() if now is None else now), "archives": int(r.get("archives") or 0),
            "tests": int(r.get("tests") or 0), "bound_positives": int(r.get("bound_positives") or 0),
            "vacuous": bool(r.get("vacuous")), "history": str(r.get("history") or ""),
            "roots": [{k: x.get(k) for k in ("root", "id", "committed", "archives", "tests", "bound_positives")}
                      for x in r.get("roots") or ()], "blocking": 0, "key_id": _key_id(key),
            "checkpoint": {"id": cp["id"], "generation": cp.get("generation"), "head": cp.get("head"),
                           "tail": cp.get("tail")},
            "authority": authority}
    rec = {**body, "mac": _mac(key, body)}
    _write(gate_pass_path(), json.dumps(rec, indent=1, sort_keys=True))
    return rec


def require_gate_pass(*, repo: Path | str, reservation: str | None = None, archive_root: Path | str | None = None,
                      now: float | None = None, max_age_s: float = GATE_PASS_MAX_AGE_S) -> dict:
    """The fresh passing replay gate record of this checkout's commit and this Actions run (``replay_checks.py`` in
    the same dispatch). ReplayGateError otherwise: a paid entry point starts nothing paid.

    Checkpoint 23 CP23-06: the record's ``authority`` must equal the authority RECOMPUTED now
    (:func:`current_authority`: this run ATTEMPT, ``reservation`` (the paid caller's own; default the dispatch's) and
    its generation, this runner, the governance register and checkpoint list this step names, the check
    implementation that runs, ``archive_root`` (default :func:`paid_archive_root`) with the verified inventory's
    roots and head, and the owner checkpoint re-derived against the current governance), with no current problem.
    Every paid entry point calls it; the real-model trial's paid composition calls it again
    (tests/dev/test_integration_flow.PiRuntime). ``now`` is the record clock (its age); the governance windows are
    checked at the real time."""
    from asmh.evals.run_archive import _key_id, _mac, _seal_key
    run_it = ("run `python tools/replay_checks.py` (the $0 replay of the current checks over archived real agent "
              "output) in this dispatch before any paid step; nothing was spent")
    _require_private_state("nothing paid starts")
    commit = checkout_commit(repo)
    if not commit:
        raise ReplayGateError(f"refused: replay gate: the checkout commit is unknown; {run_it}")
    p = gate_pass_path()
    try:
        rec = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ReplayGateError(f"refused: replay gate: no passing replay gate record on this runner; {run_it}") from None
    except (OSError, ValueError):
        raise ReplayGateError(f"refused: replay gate: the gate record is unreadable; {run_it}") from None
    key, why = _seal_key(create=False)
    if key is None:
        raise ReplayGateError(f"refused: replay gate: {why}; {run_it}")
    if not isinstance(rec, dict) or rec.get("format") != GATE_PASS_FORMAT:
        raise ReplayGateError(f"refused: replay gate: not a {GATE_PASS_FORMAT} record; {run_it}")
    body = {k: v for k, v in rec.items() if k != "mac"}
    if rec.get("key_id") != _key_id(key) or not hmac.compare_digest(str(rec.get("mac")), _mac(key, body)):
        raise ReplayGateError(f"refused: replay gate: the gate record does not verify under this runner's key; {run_it}")
    if rec.get("blocking") != 0:
        raise ReplayGateError(f"refused: replay gate: the recorded replay did not pass; {run_it}")
    if not isinstance(rec.get("checkpoint"), Mapping) or not rec["checkpoint"].get("id"):
        raise ReplayGateError("refused: replay gate: the recorded replay was not anchored by an owner-signed archive "
                              f"chain checkpoint; {run_it}")
    if rec.get("commit") != commit:
        raise ReplayGateError(f"refused: replay gate: the passing replay was of commit {str(rec.get('commit'))[:12]}, "
                              f"this checkout is {commit[:12]}; {run_it}")
    if rec.get("github_run") != _run_id():
        raise ReplayGateError(f"refused: replay gate: the passing replay belongs to another run "
                              f"({rec.get('github_run')!r}, this is {_run_id()!r}); {run_it}")
    age = float(time.time() if now is None else now) - float(rec.get("at") or 0)
    if not 0 <= age <= max_age_s:
        raise ReplayGateError(f"refused: replay gate: the passing replay is not fresh ({int(age)} s old, at most "
                              f"{int(max_age_s)} s); {run_it}")
    current, probs = current_authority(repo=repo, reservation=reservation, archive_root=archive_root, commit=commit)
    probs += _authority_mismatch(rec.get("authority"), current)
    if probs:
        raise ReplayGateError("refused: replay gate: the passing replay's authority is not this step's current "
                              "authority (CP23-06): " + "; ".join(probs) + f"; {run_it}")
    return rec


def require_paid_composition(reservation: str | None, *, what: str, repo: Path | str | None = None) -> dict:
    """Checkpoint 24 review, CP23-06 residual: the replay gate at the COMPOSITION of every paid model path, not only
    at the paid entry points (tools/bench_env.benchmark_gateway checked only the execution identity; tools/pi_smoke.py
    and the other entry functions gated before composing, so a direct composition skipped the gate).

    ``reservation`` is the reservation the composition itself will spend (B's RoutedGateway ``run``, the control
    plane builder's ``ledger_run``, the bench tools' benchmark reservation): :func:`require_gate_pass` for this
    checkout (``repo``, default the checkout this code runs from) bound to that reservation, so a pass of another
    reservation, generation, run attempt, runner, governance, check implementation or archive root never lets it
    compose. Called before any credential, ledger, reservation claim or network path is opened. ReplayGateError
    otherwise (callers in B and A turn it into their own refusal)."""
    from asmh.evals.run_archive import _REPO
    if not isinstance(reservation, str):
        # never None: require_gate_pass would then take the dispatch's reservation, not the one this composition spends
        raise ReplayGateError(f"refused: replay gate: {what} names no reservation it spends; nothing paid is composed")
    return require_gate_pass(repo=_REPO if repo is None else repo, reservation=reservation)   # a blank one is refused


__all__ = ["ARCHIVE_OPS", "ARCHIVE_OP_FORMAT", "late_recovery_problems", "LATE_RECOVERY", "LATE_RECOVERY_ACCEPTED", "ARCHIVE_OP_MAX_VALID_S", "ARCHIVE_ROOT_OF_TRUST_OPS",
           "archive_op_body", "archive_op_phrase", "archive_op_problems", "archive_op_signature_problems",
           "archive_op_summary", "sign_archive_op",
           "GATE_PASS_FILE", "GATE_PASS_FORMAT", "GATE_PASS_MAX_AGE_S", "INVALIDATION_BINDING", "INVALIDATION_FORMAT",
           "INVALIDATION_SIGNER_ROLES", "ReplayGateError", "checkout_commit", "clear_gate_pass", "gate_pass_path",
           "invalidation_body", "invalidation_phrase", "invalidation_problems", "invalidation_summary", "is_signed",
           "record_gate_pass", "require_gate_pass", "require_paid_composition", "selector", "sign_invalidation", "FREE_RUNNER_MARKER",
           "runner_state_problems", "CHECKPOINT_FORMAT", "CHECKPOINTS_FORMAT", "CHECKPOINTS_ENV",
           "CHECKPOINTS_GOVERNANCE_PATH", "CHECKPOINT_MAX_TAIL", "CHECKPOINT_MAX_VALID_S", "CHECKPOINT_SIGNER_ROLES",
           "archive_checkpoint_status", "checkpoint_body", "checkpoint_id", "checkpoint_phrase",
           "checkpoint_signature_problems", "checkpoint_summary", "governance_checkpoints", "sign_checkpoint",
           "AUTHORITY_FIELDS", "ARCHIVE_ROOT_ENV", "check_implementation", "current_authority", "dispatch_reservation",
           "paid_archive_root"]
