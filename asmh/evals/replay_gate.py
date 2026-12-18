"""The $0 replay gate before paid execution (checkpoint 22 full review FEVALS-05; owner decision 2026-12-18 10:24 UTC:
"Approve Option A with additional safeguards").

Run 44 lost USD 3.29 to NEW analysis checks that refused valid tests. A new check that refuses previously verified,
cryptographically bound PASS evidence (a bound positive of the replay, ``asmh.evals.run_archive``) now BLOCKS paid
execution: ``NEW_CHECK_REFUSES_BOUND_POSITIVE`` is in ``run_archive.BLOCKING`` with REGRESSION. STRENGTHENED stays for
refusals of tests without verified evidence (UNCONFIRMED legacy, unbound): listed, not blocking.

Owner invalidation (this module). The block is released only by an authenticated owner decision under trusted
governance: an ``asmh-replay-invalidation/2`` record

* signed by an ACTIVE ``OWNER_APPROVER`` key of the reviewer register READ FROM THE PROTECTED GOVERNANCE REF (the copy
  the workflow fetches to the runner's temp directory, ``$ASMH_REVIEWER_REGISTER``; ``trial_resume.governance_register``
  refuses a path inside the dispatched checkout), after the owner typed the confirmation phrase shown with the case;
* bound to exactly one replay case: the run (archive ``run-<run>``), handle, obligation, criterion, the digest of the
  archived test body, the verified candidate, the build attempt and the signed evidence ids, plus the reason, a
  reference and the CHECK NAMES it answers. It releases a refusal only when every check refusing the test now is
  named. ``defective_test: true`` makes the refusal a CORRECT_REJECTION (the new check is right); without it the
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
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

INVALIDATION_FORMAT = "asmh-replay-invalidation/2"           # one signed owner decision (FEVALS-05)
INVALIDATION_SIGNER_ROLES = ("OWNER_APPROVER",)              # the owner's role only (asmh.evals.reviewers)
# what a signed invalidation binds of its replay case (besides the evidence ids, the checks and the reason)
INVALIDATION_BINDING = ("run", "handle", "obligation", "criterion", "test_digest", "candidate", "attempt")
GATE_PASS_FORMAT = "asmh-replay-gate-pass/1"
GATE_PASS_FILE = "replay-gate-pass.json"
GATE_PASS_MAX_AGE_S = 6 * 3600                               # longer than any paid workflow job (timeouts <= 300 min)


class ReplayGateError(RuntimeError):
    """A paid entry point found no fresh passing replay gate record for this checkout: nothing paid may start."""


def _canonical(o: Any) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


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
        f"  checks answered: {', '.join(body.get('checks') or ())}",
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
    typed = confirm(invalidation_summary(body) + f"\n\nType exactly: {phrase}\n")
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
        if body.get(k) != case.get(k):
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
               "migrate_root")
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
    typed = confirm(archive_op_summary(body) + f"\n\nType exactly: {phrase}\n")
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
        if have.get(k) != want.get(k):
            probs.append(f"bound to another {k} (the runner's {k} changed since the dry run, or another runner, root "
                         "or operation)")
    t, d, e = float(time.time() if now is None else now), _epoch(body.get("decided_at")), _epoch(body.get("expires_at"))
    if d is None or e is None or not d <= t <= e or e - d > ARCHIVE_OP_MAX_VALID_S:
        probs.append("not valid now (expired, not yet valid or longer than the maximum validity)")
    return probs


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


def clear_gate_pass() -> None:
    try:
        gate_pass_path().unlink()
    except FileNotFoundError:
        pass


def record_gate_pass(r: Mapping, *, commit: str | None, now: float | None = None) -> dict:
    """Record a PASSING replay (``r`` from ``run_archive.replay``) for this commit and Actions run. ReplayGateError
    (and any earlier record removed) when the replay did not pass or the runner holds no seal key."""
    from asmh.evals.run_archive import HISTORY, _key_id, _mac, _seal_key, _write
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
    if not commit:
        raise ReplayGateError("the checkout commit is unknown: no gate pass is recorded")
    key, why = _seal_key(create=False)
    if key is None:
        raise ReplayGateError(f"no gate pass is recorded: {why}")
    body = {"format": GATE_PASS_FORMAT, "commit": commit, "github_run": _run_id(),
            "at": float(time.time() if now is None else now), "archives": int(r.get("archives") or 0),
            "tests": int(r.get("tests") or 0), "bound_positives": int(r.get("bound_positives") or 0),
            "vacuous": bool(r.get("vacuous")), "history": str(r.get("history") or ""),
            "roots": [{k: x.get(k) for k in ("root", "id", "committed", "archives", "tests", "bound_positives")}
                      for x in r.get("roots") or ()], "blocking": 0, "key_id": _key_id(key)}
    rec = {**body, "mac": _mac(key, body)}
    _write(gate_pass_path(), json.dumps(rec, indent=1, sort_keys=True))
    return rec


def require_gate_pass(*, repo: Path | str, now: float | None = None, max_age_s: float = GATE_PASS_MAX_AGE_S) -> dict:
    """The fresh passing replay gate record of this checkout's commit and this Actions run (``replay_checks.py`` in
    the same dispatch). ReplayGateError otherwise: a paid entry point starts nothing paid."""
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
    return rec


__all__ = ["ARCHIVE_OPS", "ARCHIVE_OP_FORMAT", "ARCHIVE_OP_MAX_VALID_S", "ARCHIVE_ROOT_OF_TRUST_OPS",
           "archive_op_body", "archive_op_phrase", "archive_op_problems", "archive_op_signature_problems",
           "archive_op_summary", "sign_archive_op",
           "GATE_PASS_FILE", "GATE_PASS_FORMAT", "GATE_PASS_MAX_AGE_S", "INVALIDATION_BINDING", "INVALIDATION_FORMAT",
           "INVALIDATION_SIGNER_ROLES", "ReplayGateError", "checkout_commit", "clear_gate_pass", "gate_pass_path",
           "invalidation_body", "invalidation_phrase", "invalidation_problems", "invalidation_summary", "is_signed",
           "record_gate_pass", "require_gate_pass", "selector", "sign_invalidation", "FREE_RUNNER_MARKER",
           "runner_state_problems"]
