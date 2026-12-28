"""The owner's signed approval of a held-out verifier suite, and the signed aggregate result measured on it (FR-VR-19; CR-0073).

The held-out suite, its candidates, protected tests, expected results and the raw result stay with the owner. Three signed
records leave their machine, each made with the owner's OWNER_APPROVER key of the governance reviewer register:

* the **approval** (``asmh-heldout-suite-approval/1``): this suite (id, kind, digest, counts), for this exact verifier (the
  computed version, which covers its code and the executor's identity), until an expiry date. Kept in
  ``governance/heldout-suite-approvals.json`` on the protected governance ref;
* the **revocation** (``asmh-heldout-suite-revocation/1``) of one approval, kept in the same file;
* the **result** (``asmh-heldout-suite-result/1``): the aggregate of one run (the counts per level, never a candidate), bound to
  the approval it was run under and to the digest of the raw result the owner keeps.

:func:`qualification_status` is the gate. It reads nothing but signed bodies and the running verifier's own identity and
refuses a missing, expired, revoked, wrongly signed, altered or version-mismatched approval, and every result that does not
qualify by itself (``asmh.verify.qualification.result_problems``). Bodies are built from closed field lists, so a field of the
suite or of the raw result that is not named here cannot reach a record.

On the owner's runner: ``python -m asmh.evals.heldout_approval request`` prints what to approve, ``aggregate`` reduces a raw
result to what may be shared, ``status`` answers whether the signed result is in force for the verifier of this checkout.
Every protected trial states the same answer in its report (``tests/dev/acceptance_run.verifier_qualification``). ``tools/reviewer_cli.py heldout-approve | heldout-revoke | heldout-result`` signs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ValidationError

SUITE_FORMAT = "asmh-verifier-suite/1"                   # asmh.verify.qualification; no import: signing needs no verifier code
APPROVALS_FORMAT = "asmh-heldout-suite-approvals/1"
APPROVAL_FORMAT = "asmh-heldout-suite-approval/1"
REVOCATION_FORMAT = "asmh-heldout-suite-revocation/1"
RESULT_FORMAT = "asmh-heldout-suite-result/1"
APPROVALS_GOVERNANCE_PATH = "governance/heldout-suite-approvals.json"
SIGNER_ROLE = "OWNER_APPROVER"
PURPOSE = "FR-VR-19 verifier qualification"
REQUIRED_ISOLATION = "MICROVM"
MAX_VALID_DAYS = 90

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_VERSION = re.compile(r"asmh-verifier@sha256:[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
_KIND = re.compile(r"[A-Z][A-Z_]{0,39}\Z")                     # a seeding method or a test mode
_LEVEL_COUNTS = ("level", "detected", "missed", "false_alarms", "fnr", "fpr")
_FIELDS = {
    APPROVAL_FORMAT: {"format", "purpose", "suite", "verifier_version", "executor", "required_isolation", "reason", "ref",
                      "reviewer", "decided_at", "expires_at"},
    REVOCATION_FORMAT: {"format", "approval", "reason", "ref", "reviewer", "decided_at"},
    RESULT_FORMAT: {"format", "approval", "suite", "verifier_version", "executor", "report", "incomplete_candidates",
                    "raw_result", "reviewer", "decided_at"},
}


def _canonical(o: Any) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest_of(o: Any) -> str:
    return "sha256:" + hashlib.sha256(_canonical(o)).hexdigest()


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(v: Any) -> datetime:
    return datetime.strptime(str(v), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _count(v: Any, what: str) -> int:
    if type(v) is not int or v < 0:
        raise ValidationError(f"{what} is a count")
    return v


# ---------------------------------------------------------------------------------------------- what may leave the runner
def suite_identity(packet: Mapping) -> dict:
    """The identity and the counts of a suite from its approval packet (``asmh.verify.qualification.approval_packet``)."""
    if not isinstance(packet, Mapping) or packet.get("format") != SUITE_FORMAT or packet.get("problems") != []:
        raise ValidationError("not the approval packet of a suite without problems")
    if packet.get("kind") != "HELD_OUT":
        raise ValidationError("only a held-out suite is approved for the qualification of a verifier")
    if not _ID.match(str(packet.get("id"))) or not _DIGEST.match(str(packet.get("digest"))):
        raise ValidationError("the approval packet names no suite id and digest")
    seeded, modes = dict(packet.get("seeded_by_level") or {}), dict(packet.get("protected_tests_by_mode") or {})
    if not set(seeded) <= {"1", "2", "3", "4", "5"} or not all(_KIND.match(str(k)) for m in (modes, *seeded.values()) for k in m):
        raise ValidationError("the approval packet counts something no suite has")
    return {"format": SUITE_FORMAT, "id": packet["id"], "kind": "HELD_OUT", "digest": packet["digest"],
            "known_good": _count(packet.get("known_good"), "known_good"), "criteria": _count(packet.get("criteria"), "criteria"),
            "seeded_by_level": {lv: {k: _count(n, "a seeded count") for k, n in sorted(m.items())} for lv, m in sorted(seeded.items())},
            "protected_tests_by_mode": {k: _count(n, "a test count") for k, n in sorted(modes.items())}}


def approval_request(packet: Mapping, executor: Any) -> dict:
    """What the owner signs an approval from: the suite's identity and THIS verifier on ``executor``."""
    from asmh.verify.api import verifier_version
    return {"suite": suite_identity(packet), "verifier_version": verifier_version(executor), "executor": dict(executor.identity())}


def aggregate(raw: Mapping) -> dict:
    """The part of a raw result (``asmh.verify.qualification.run_suite``) that may be shared: no candidate and no verdict on one."""
    from asmh.schemas import k5
    from asmh.verify.api import QUALIFICATION_REPORT_SCHEMA, QUALIFICATION_RESULT_FORMAT
    if not isinstance(raw, Mapping) or raw.get("format") != QUALIFICATION_RESULT_FORMAT:
        raise ValidationError("not the raw result of a suite run")
    rep = json.loads(_canonical(raw["report"]))
    k5().validate(QUALIFICATION_REPORT_SCHEMA, rep)
    rep["per_level"] = [{k: row[k] for k in _LEVEL_COUNTS} for row in rep["per_level"]]
    incomplete = {c for d in (raw.get("detail") or {}).values() for c in d.get("incomplete") or ()}
    return {"suite": {k: raw["suite"][k] for k in ("id", "kind", "digest")}, "verifier_version": raw["verifier_version"],
            "executor": dict(raw["executor"]), "report": rep, "incomplete_candidates": len(incomplete), "raw_result": digest_of(raw)}


# ---------------------------------------------------------------------------------------------- signing
def _signer(cred: Any) -> dict:
    if cred.role != SIGNER_ROLE:
        raise PolicyDenied(f"{cred.identity} holds {cred.role}: a held-out suite record is signed with the owner's {SIGNER_ROLE} key")
    return {"identity": cred.identity, "role": cred.role, "key_id": cred.key_id}


def _said(reason: Any, ref: Any) -> dict:
    if not (isinstance(reason, str) and reason.strip()) or not (isinstance(ref, str) and ref.strip()):
        raise ValidationError("give a reason and a reference")
    return {"reason": reason.strip()[:2000], "ref": ref.strip()[:200]}


def phrase(body: Mapping) -> str:
    what = {APPROVAL_FORMAT: "APPROVE HELD-OUT SUITE", REVOCATION_FORMAT: "REVOKE HELD-OUT APPROVAL",
            RESULT_FORMAT: "SIGN HELD-OUT RESULT"}[body["format"]]
    return f"{what} {hashlib.sha256(_canonical(body)).hexdigest()[:16]}"


def _sign(body: dict, cred: Any, confirm: Callable[[str], str]) -> dict:
    asked = phrase(body)
    typed = confirm(json.dumps(body, indent=1, sort_keys=True) + f"\n\nType exactly: {asked}\n")
    if not isinstance(typed, str) or typed.strip() != asked:
        raise ValidationError("the owner did not confirm this exact record; nothing signed")
    return {"body": body, "confirmation": {"phrase": asked, "method": "interactive"}, "signature": cred.sign(body)}


def sign_approval(cred: Any, request: Mapping, *, days: int, reason: str, ref: str, confirm: Callable[[str], str],
                  now: datetime | None = None) -> dict:
    who = _signer(cred)
    if type(days) is not int or not 1 <= days <= MAX_VALID_DAYS:
        raise ValidationError(f"an approval is valid for 1 to {MAX_VALID_DAYS} days")
    if not isinstance(request, Mapping) or not _VERSION.match(str(request.get("verifier_version"))):
        raise ValidationError("the request names no verifier version (python -m asmh.evals.heldout_approval request)")
    executor = dict(request.get("executor") or {})
    if executor.get("isolation") != REQUIRED_ISOLATION:
        raise ValidationError(f"the verifier must run in a {REQUIRED_ISOLATION}, not {executor.get('isolation')}")
    t = now or datetime.now(timezone.utc)
    return _sign({"format": APPROVAL_FORMAT, "purpose": PURPOSE, "suite": suite_identity({**request["suite"], "problems": []}),
                  "verifier_version": request["verifier_version"], "executor": executor, "required_isolation": REQUIRED_ISOLATION,
                  **_said(reason, ref), "reviewer": who, "decided_at": _iso(t), "expires_at": _iso(t + timedelta(days=days))},
                 cred, confirm)


def sign_revocation(cred: Any, approval: Mapping, *, reason: str, ref: str, confirm: Callable[[str], str],
                    now: datetime | None = None) -> dict:
    who = _signer(cred)
    if not isinstance(approval, Mapping) or (approval.get("body") or {}).get("format") != APPROVAL_FORMAT:
        raise ValidationError("not an approval record")
    return _sign({"format": REVOCATION_FORMAT, "approval": digest_of(approval["body"]), **_said(reason, ref), "reviewer": who,
                  "decided_at": _iso(now or datetime.now(timezone.utc))}, cred, confirm)


def sign_result(cred: Any, shared: Mapping, approval: Mapping, *, confirm: Callable[[str], str], now: datetime | None = None) -> dict:
    """Sign an :func:`aggregate` under the approval it was run for; an INVALID result is signed too (it is evidence)."""
    who = _signer(cred)
    a = approval.get("body") or {}
    if {k: (a.get("suite") or {}).get(k) for k in ("id", "kind", "digest")} != shared["suite"] \
            or any(a.get(k) != shared[k] for k in ("verifier_version", "executor")):
        raise ValidationError("the result was not measured on the suite, verifier and executor of this approval")
    return _sign({"format": RESULT_FORMAT, "approval": digest_of(a), **{k: shared[k] for k in (
        "suite", "verifier_version", "executor", "report", "incomplete_candidates", "raw_result")}, "reviewer": who,
        "decided_at": _iso(now or datetime.now(timezone.utc))}, cred, confirm)


# ---------------------------------------------------------------------------------------------- the gate
def record_problems(record: Any, fmt: str, trust: Any) -> list[str]:
    """Why ``record`` is no ``fmt`` record signed by the owner's ACTIVE key of the governance register (empty: it is)."""
    if not isinstance(record, Mapping) or not isinstance(record.get("body"), Mapping) or record["body"].get("format") != fmt:
        return [f"not a signed {fmt} record"]
    body = json.loads(_canonical(record["body"]))
    if set(body) != _FIELDS[fmt]:
        return [f"not the fields of a {fmt} record"]
    if (record.get("confirmation") or {}).get("phrase") != phrase(body):
        return ["the owner did not confirm this exact content"]
    r = body.get("reviewer")
    if not isinstance(r, Mapping) or r.get("role") != SIGNER_ROLE:
        return [f"not signed with the owner's {SIGNER_ROLE} key"]
    if trust is None:
        return ["no reviewer register of the protected governance ref: no signature can be verified"]
    try:
        trust.verify(str(r.get("identity")), SIGNER_ROLE, str(r.get("key_id")), body, record.get("signature"), "held-out suite record")
    except AsmhError as e:
        return [f"signature refused: {e}"]
    return []


def load_approvals(path: Path | str) -> dict:
    """The approvals file as fetched from the protected governance ref; anything else is refused."""
    try:
        return parse_approvals(Path(path).read_bytes())
    except OSError as e:
        raise ValidationError(f"the held-out suite approvals are unreadable ({type(e).__name__})") from None


def parse_approvals(raw: bytes) -> dict:
    try:
        m = json.loads(raw.decode("utf-8"))
    except ValueError as e:
        raise ValidationError(f"the held-out suite approvals are unreadable ({type(e).__name__})") from None
    if not isinstance(m, dict) or set(m) != {"format", "approvals", "revocations"} or m["format"] != APPROVALS_FORMAT \
            or not isinstance(m["approvals"], list) or not isinstance(m["revocations"], list):
        raise ValidationError(f"not a {APPROVALS_FORMAT} document")
    return m


def approval_problems(approvals: Mapping, digest: str, version: str, trust: Any, *, now: datetime | None = None) -> list[str]:
    """Why no approval ``digest`` is in force now for the verifier ``version`` (empty: one is)."""
    mine = [a for a in approvals.get("approvals") or () if isinstance(a, Mapping) and digest_of(a.get("body")) == digest]
    if not mine:
        return ["no such approval on the governance ref"]
    if not any(record_problems(a, APPROVAL_FORMAT, trust) == [] for a in mine):
        return [p for a in mine for p in record_problems(a, APPROVAL_FORMAT, trust)]
    body = mine[0]["body"]
    out = []
    for r in approvals.get("revocations") or ():
        bad = record_problems(r, REVOCATION_FORMAT, trust)
        if bad:                                     # it may name this approval: nothing counts until the owner repairs the file
            out.append("a revocation on the governance ref cannot be verified: " + "; ".join(bad))
        elif r["body"]["approval"] == digest:
            out.append("the owner revoked the approval")
    try:
        start, end = _time(body["decided_at"]), _time(body["expires_at"])
    except ValueError:
        return out + ["the approval has no validity period"]
    if not start < end <= start + timedelta(days=MAX_VALID_DAYS):
        out.append(f"the approval is valid for longer than {MAX_VALID_DAYS} days")
    if not start <= (now or datetime.now(timezone.utc)) < end:
        out.append(f"the approval is not in force now ({body['decided_at']} to {body['expires_at']})")
    if body["purpose"] != PURPOSE or body["required_isolation"] != REQUIRED_ISOLATION:
        out.append("the approval is for another purpose or isolation")
    if body["verifier_version"] != version:
        out.append("the approval is for another verifier version (its code or executor changed since)")
    return out


def qualification_status(result: Any, approvals: Mapping, executor: Any, trust: Any, *, now: datetime | None = None) -> list[str]:
    """Why the owner-signed aggregate ``result`` does not qualify the CURRENT verifier on ``executor`` (empty: it does)."""
    from asmh.verify.api import qualification_result_problems, verifier_version
    bad = record_problems(result, RESULT_FORMAT, trust)
    if bad:
        return [f"the qualification result: {b}" for b in bad]
    body = result["body"]
    t = now or datetime.now(timezone.utc)
    out = approval_problems(approvals, str(body["approval"]), verifier_version(executor), trust, now=t)
    approval = next((a["body"] for a in approvals.get("approvals") or ()
                     if isinstance(a, Mapping) and digest_of(a.get("body")) == body["approval"]), {})
    approved = approval.get("suite") or {}
    if approval:
        try:
            if not _time(approval["decided_at"]) <= _time(body["decided_at"]) < _time(approval["expires_at"]):
                out.append(f"the result was signed on {body['decided_at']}, outside the validity of its approval")
            if _time(body["decided_at"]) > t:
                out.append(f"the result is dated in the future ({body['decided_at']})")
        except ValueError:
            out.append("the result or its approval states no time")
    if body["incomplete_candidates"] != 0:
        out.append(f"the verifier did not complete on {body['incomplete_candidates']} candidate(s): repair it and run the suite again")
    ran = (body["report"].get("suite") or {}) if isinstance(body["report"], Mapping) else {}
    seeded = sum(n for m in (approved.get("seeded_by_level") or {}).values() for n in m.values())
    if approved and (ran.get("known_good_candidates"), ran.get("seeded_defect_candidates")) != (approved.get("known_good"), seeded):
        out.append("the run did not cover every candidate of the approved suite")
    want = {int(lv): sum(m.values()) for lv, m in (approved.get("seeded_by_level") or {}).items()}
    try:
        got = {r["level"]: r["detected"] + r["missed"] for r in body["report"]["per_level"] if r["detected"] + r["missed"]}
    except (KeyError, TypeError):
        got = None
    if approved and got != {lv: n for lv, n in want.items() if n}:
        out.append("the levels of the run do not count the approved suite's seeded candidates")
    return out + qualification_result_problems(body["report"], body, executor, [approved.get("digest")] if approved else [],
                                               required_isolation=REQUIRED_ISOLATION)


def qualification_report(result: Path | str, approvals: Path | str | bytes | None, executor: Any, trust: Any, *,
                         now: datetime | None = None) -> dict:
    """:func:`qualification_status` of the owner's result file, for a person or a run's report: ``in_force`` only when nothing
    is wrong, and every reason otherwise. A missing or unreadable file is a reason, never an error or a pass."""
    try:
        if approvals is None:
            raise ValidationError(f"the protected governance ref has no {APPROVALS_GOVERNANCE_PATH}")
        listed = parse_approvals(approvals) if isinstance(approvals, bytes) else load_approvals(approvals)
        try:
            signed = json.loads(Path(result).read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ValidationError("no signed qualification result: the held-out suite was not run on this verifier") from None
        except (OSError, ValueError) as e:
            raise ValidationError(f"the signed qualification result is unreadable ({type(e).__name__})") from None
        problems = qualification_status(signed, listed, executor, trust, now=now)
    except AsmhError as e:
        return {"in_force": False, "problems": [str(e)]}
    return {"in_force": not problems, "problems": problems}


def harness_commit(checkout: Path) -> str:
    """The commit whose files ``checkout`` holds; a checkout that differs from it, or is none, has no exact identity. The checkout may be root's while
    the verification controller's user asks (safe.directory)."""
    said = []
    for cmd in (("rev-parse", "--verify", "HEAD^{commit}"), ("status", "--porcelain", "--untracked-files=no")):
        r = subprocess.run(["git", "-c", f"safe.directory={checkout}", "-C", str(checkout), *cmd], capture_output=True, text=True, check=False, timeout=60)
        if r.returncode:
            raise ValidationError(f"the harness has no exact identity: {checkout} is no readable git checkout")
        said.append(r.stdout.strip())
    if said[1]:
        raise ValidationError("the harness has no exact identity: its checkout differs from its commit")
    return said[0]


def qualification_summary(result: Mapping, approvals: Mapping, executor: Any, trust: Any, *, harness: str, now: datetime | None = None) -> dict:
    """What the external reviewer asked for (review of 2026-12-28, section 9), from the owner-signed result and nothing else: counts and
    identities, no candidate. ``verdict`` is VALID only when the signed result is in force for the verifier that runs here."""
    problems = record_problems(result, RESULT_FORMAT, trust)
    if problems:
        raise ValidationError("no summary of a result that the owner did not sign: " + "; ".join(problems))
    from asmh.verify.api import QUALIFICATION_MANDATORY_LEVELS
    body, rep = result["body"], result["body"]["report"]
    problems, th = qualification_status(result, approvals, executor, trust, now=now), rep["thresholds"]
    levels = [{"level": r["level"], "mandatory": r["level"] in QUALIFICATION_MANDATORY_LEVELS, "seeded_defects": r["detected"] + r["missed"],
               "missed": r["missed"], "false_alarms": r["false_alarms"],
               "false_negative_rate": r["fnr"] if r["detected"] + r["missed"] else None,         # no seeded candidate: nothing was measured
               "false_positive_rate": r["fpr"]} for r in rep["per_level"]]
    measured = {r["level"]: r["false_negative_rate"] for r in levels}
    return {
        "format": "asmh-verifier-qualification-summary/1", "requirement": "FR-VR-19", "harness_commit": harness,
        "verifier_version": body["verifier_version"], "executor": dict(body["executor"]), "suite": dict(body["suite"]),
        "candidates": {"seeded_defect": rep["suite"]["seeded_defect_candidates"], "known_good": rep["suite"]["known_good_candidates"],
                       "incomplete": body["incomplete_candidates"]},
        "per_level": levels, "thresholds": {"max_false_negative_rate_mandatory_levels": th["max_fnr_mandatory"], "max_false_positive_rate": th["max_fpr"]},
        "mandatory_false_negative_rate_within_threshold": all(
            measured.get(lv) is not None and measured[lv] <= th["max_fnr_mandatory"] for lv in QUALIFICATION_MANDATORY_LEVELS),
        "false_positive_rate_within_threshold": all(r["false_positive_rate"] <= th["max_fpr"] for r in levels),
        "verdict": "NOT VALID" if problems else "VALID", "problems": problems,
        "signed_by": body["reviewer"], "signed_at": body["decided_at"], "approval": body["approval"], "signed_result": digest_of(body)}


def protected_status(result: Path | str, approvals: Path | str, register: Path | str, artefacts: Path | str,
                     rootfs: Path | str, *, summary: Path | str | None = None) -> dict:
    """:func:`qualification_report` for the verifier of this checkout on the microVM named, asked by a person or the exit packet.
    ``summary``: a new file for :func:`qualification_summary`, also of a result that is not in force. `approvals` and `register` are copies from the protected governance ref; one inside the checkout is refused."""
    from asmh.evals.reviewers import ReviewerTrust
    from asmh.evals.trial_resume import TrialStateError, governance_register
    from asmh.verify.api import FirecrackerExecutor
    checkout = Path(__file__).resolve().parents[2]
    if Path(approvals).resolve().is_relative_to(checkout):
        raise ValidationError("--approvals lies inside the checkout: copy it from the protected governance ref")
    try:
        trust = ReviewerTrust(governance_register(register, checkout=checkout))
    except TrialStateError as e:
        raise ValidationError(str(e)) from None
    executor = FirecrackerExecutor(Path(artefacts), Path(rootfs))
    if summary is not None:
        try:
            signed = json.loads(Path(result).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise ValidationError(f"the signed qualification result is unreadable ({type(e).__name__})") from None
        got = qualification_summary(signed, load_approvals(approvals), executor, trust, harness=harness_commit(checkout))
        with open(summary, "x", encoding="utf-8") as f:
            f.write(json.dumps(got, indent=1) + "\n")
    return qualification_report(result, approvals, executor, trust)


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m asmh.evals.heldout_approval")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("request", help="what the owner approves: the suite's identity and counts, and this verifier")
    for a in ("--suite", "--microvm-artefacts", "--microvm-rootfs", "--out"):
        r.add_argument(a, required=True)
    g = sub.add_parser("aggregate", help="reduce a raw result to the counts that may be shared")
    for a in ("--raw", "--out"):
        g.add_argument(a, required=True)
    s = sub.add_parser("status", help="is the owner's signed result in force for this verifier? (exit 1: no, with the reasons)")
    s.add_argument("--result", required=True, help="the result signed with reviewer_cli.py heldout-result")
    s.add_argument("--approvals", required=True, help=f"{APPROVALS_GOVERNANCE_PATH}, copied from governance/phase1-controls")
    s.add_argument("--register", required=True, help="governance/reviewers/register.json, copied from governance/phase1-controls")
    for a in ("--microvm-artefacts", "--microvm-rootfs"):
        s.add_argument(a, required=True)
    s.add_argument("--summary", help="also write the summary for the external reviewer to this new file (counts and identities only)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "status":
            got = protected_status(a.result, a.approvals, a.register, a.microvm_artefacts, a.microvm_rootfs, summary=a.summary)
            print("IN FORCE" if got["in_force"] else "NOT IN FORCE: " + "; ".join(got["problems"]))
            return 0 if got["in_force"] else 1
        if a.cmd == "request":
            from asmh.verify.api import FirecrackerExecutor, qualification_approval_packet
            out = approval_request(qualification_approval_packet(Path(a.suite)),
                                   FirecrackerExecutor(Path(a.microvm_artefacts), Path(a.microvm_rootfs)))
        else:
            out = aggregate(json.loads(Path(a.raw).read_text(encoding="utf-8")))
        with open(a.out, "x", encoding="utf-8") as f:
            f.write(json.dumps(out, indent=1, sort_keys=True) + "\n")
    except (AsmhError, OSError, ValueError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    print(f"written: {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(_main())


__all__ = ["APPROVALS_FORMAT", "APPROVALS_GOVERNANCE_PATH", "APPROVAL_FORMAT", "RESULT_FORMAT", "REVOCATION_FORMAT", "aggregate",
           "approval_problems", "approval_request", "digest_of", "load_approvals", "parse_approvals", "phrase", "qualification_report", "qualification_status",
           "record_problems", "sign_approval", "sign_result", "sign_revocation", "suite_identity"]
