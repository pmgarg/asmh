"""Verifier qualification on a suite the builder never sees (S1.9.9; FR-VR-19, LLD C13.13, SR-18; review D5).

`asmh.verify.validation` measures a verifier on seeded-defect and known-good candidates. This module makes that
measurement usable as a qualification:

* the verifier version is COMPUTED, never named by the caller: ``verifier_version(executor)`` digests every source file
  of ``asmh/verify`` together with the executor's identity (image id, flags, isolation class). A report qualifies only
  the exact code and executor it was measured on; any change needs a new report (FR-VR-19 "on every change");
* a suite is a directory with a manifest (format ``asmh-verifier-suite/1``) holding the candidates' trees and the
  protected tests; its digest covers the manifest and every file, so a qualification names exactly the suite it ran.
  A service (web-app) suite names the candidate's ``service_command``/``service_port`` in its plan and its protected
  tests may be BLACK_BOX: they run against that test interface exactly as production level 2 does (S1.17.9);
* ``python -m asmh.verify.qualification check --suite DIR`` checks a suite WITHOUT running it (``suite_problems``: a
  known-good candidate, a seeded defect for every mandatory level, protected tests) and prints the approval packet the
  owner approves (``approval_packet``: id, kind, digest and counts only, never held-out content);
* ``python -m asmh.verify.qualification run --suite DIR --out FILE`` runs the REAL verifier (VerifierService on the
  isolated executor) on every candidate and writes {report (K5 verifier-validation-report), suite {id, kind, digest},
  verifier_version, isolation, detail}. Held-out suites (Z6, never visible to builders) are run with this command by
  the owner or the independent verifier on their machine; the builder only ever sees the public development suite;
* ``sign_result(result, signing)`` makes the result K3 signed evidence (typed record, asmh.verify.typed_records);
  ``qualification_problems(envelope, executor, approved_suites, verifier, required_isolation="MICROVM")`` is the
  promotion check on the VERIFIED envelope only: VALID, measured on THIS verifier version and executor identity, at
  the required isolation class (a CONTAINER_NOT_MICROVM run never meets MICROVM), on a HELD_OUT suite whose digest the
  owner approved. A public development suite never qualifies a release
  (it is descriptive), whatever its numbers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import AsmhError, ValidationError, bytes_digest, canonical_json, documents, record_digest
from asmh.thread.api import EvidenceRejected
from asmh.verify.protected_store import CONTROLLER, ProtectedTestStore
from asmh.verify.service import DockerExecutor, VerificationPlan, VerifierService
from asmh.verify.typed_records import sign_typed_record, verify_typed_record
from asmh.verify.validation import MANDATORY_LEVELS, SEEDING_METHODS, SuiteCandidate, VerifierValidation, derive_verifier_validation
from asmh.core.api import workdirs

SUITE_FORMAT = "asmh-verifier-suite/1"
RESULT_FORMAT = "asmh-verifier-qualification/1"
SUITE_KINDS = ("PUBLIC_DEV", "HELD_OUT")
TEST_MODES = ("IN_PROCESS", "BLACK_BOX")
VERIFY_ROOT = Path(__file__).resolve().parent
BUILDER = {"id": "builder", "kind": "agent_role"}
QUALIFICATION_PROJECT = "prj_01J00000000000000000000Q01"     # the report's project field: harness-level, not a product
QUALIFICATION_TASK = "tsk_01J00000000000000000000Q02"


# asmh packages besides asmh/verify whose code or contracts decide a verdict: the commit's tree and digests (core), the
# K5 shapes a result must have (schemas), design facts (arch), the evidence it is signed as (thread)
# checks and gate bindings (gates), signatures and the microVM plan (security), the limits and approval bindings (policy), the
# requirement bindings (req), what counts as a source (repo), the secret patterns a redaction mark is judged by (context), the recorded
# checkout a task's work began with (adapters). Every package asmh/verify imports; a test keeps the list equal to its imports.
VERDICT_ROOTS = ("adapters", "arch", "context", "core", "gates", "policy", "repo", "req", "schemas", "security", "thread")


def verifier_version(executor: Any) -> str:
    """Digest of the verifier's code (every asmh/verify source, by relative path), of the code and contracts outside it
    that also decide a verdict (VERDICT_ROOTS, VER-08) and of the executor's identity (its image digest covers the runner
    image's files)."""
    h = hashlib.sha256()
    for root in (VERIFY_ROOT, *(VERIFY_ROOT.parent / r for r in VERDICT_ROOTS)):
        for p in sorted(root.rglob("*")):
            if p.is_file() and p.suffix in (".py", ".json", ".sh", ".yaml") and "__pycache__" not in p.parts:
                h.update(str(p.relative_to(VERIFY_ROOT.parent)).encode() + b"\0" + p.read_bytes() + b"\0")
    ident = dict(executor.identity())
    return f"asmh-verifier@sha256:{hashlib.sha256(h.digest() + canonical_json(ident)).hexdigest()}"


# ------------------------------------------------------------------ the suite
def _files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file())


def suite_digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in _files(root):
        h.update(str(p.relative_to(root)).encode() + b"\0" + p.read_bytes() + b"\0")
    return "sha256:" + h.hexdigest()


def load_manifest(root: Path) -> dict:
    m = documents.read(root / "suite.json", "the verifier suite")
    if m.get("format") != SUITE_FORMAT:
        raise ValidationError(f"not a verifier suite ({SUITE_FORMAT})")
    if m.get("kind") not in SUITE_KINDS or not isinstance(m.get("id"), str) or not m["id"]:
        raise ValidationError(f"suite needs an id and a kind in {SUITE_KINDS}")
    p = m.get("plan") or {}
    if not p.get("criteria") or not p.get("build_command"):
        raise ValidationError("suite plan needs criteria and a build command")
    for c in m.get("candidates") or []:
        if c.get("kind") == "SEEDED" and c.get("method") not in SEEDING_METHODS:
            raise ValidationError(f"candidate {c.get('id')}: unknown seeding method {c.get('method')}")
        if not (root / str(c.get("tree", ""))).is_dir():
            raise ValidationError(f"candidate {c.get('id')}: tree {c.get('tree')} missing")
    for t in m.get("protected_tests") or []:
        if t.get("criterion") not in p["criteria"] or not (root / str(t.get("file", ""))).is_file():
            raise ValidationError(f"protected test {t.get('file')}: criterion not in the plan or file missing")
        if t.get("mode", "IN_PROCESS") not in TEST_MODES:
            raise ValidationError(f"protected test {t.get('file')}: mode must be one of {TEST_MODES}")
        if t.get("mode") == "BLACK_BOX" and not p.get("service_command"):
            # a web-app / service suite: without the candidate's test interface every black-box test would be a
            # false alarm (or, worse, a suite that measures nothing); fail closed at load
            raise ValidationError(f"protected test {t.get('file')} is BLACK_BOX: the plan needs a service_command")
    sc = p.get("service_command")
    if sc is not None and not (isinstance(sc, list) and sc and all(isinstance(x, str) and x for x in sc)):
        raise ValidationError("plan service_command must be a non-empty list of strings")
    port = p.get("service_port", 8080)
    if type(port) is not int or not 0 < port < 65536:
        raise ValidationError("plan service_port must be a TCP port")
    return m


def suite_problems(root: Path) -> list[str]:
    """Why the suite at ``root`` cannot measure a verifier (empty: it can), checked WITHOUT running anything, so the
    owner or independent verifier can check a held-out suite they authored before approving its digest: a loadable
    manifest, unique candidate ids, at least one known-good candidate, at least one seeded defect for every mandatory
    level (FR-VR-19: per-level detection), seeded levels that exist, and at least one protected test."""
    root = Path(root)
    try:
        m = load_manifest(root)
    except (ValidationError, OSError, ValueError) as e:
        return [f"manifest: {e}"]
    out = []
    cands = list(m.get("candidates") or [])
    ids = [c.get("id") for c in cands]
    if len(set(ids)) != len(ids) or not all(isinstance(i, str) and i for i in ids):
        out.append("candidate ids must be unique non-empty strings")
    if not any(c.get("kind") == "KNOWN_GOOD" for c in cands):
        out.append("no KNOWN_GOOD candidate: false alarms cannot be measured")
    for c in cands:
        if c.get("kind") not in ("SEEDED", "KNOWN_GOOD"):
            out.append(f"candidate {c.get('id')}: kind must be SEEDED or KNOWN_GOOD")
        elif c.get("kind") == "SEEDED" and c.get("level") not in (1, 2, 3, 4, 5):
            out.append(f"candidate {c.get('id')}: a seeded defect names the level (1-5) that must catch it")
    for lv in MANDATORY_LEVELS:
        if not any(c.get("kind") == "SEEDED" and c.get("level") == lv for c in cands):
            out.append(f"no seeded defect for mandatory level {lv}: its miss rate cannot be measured")
    if not m.get("protected_tests"):
        out.append("no protected test: level 2 measures nothing")
    return out


def approval_packet(root: Path) -> dict:
    """What the owner approves for a held-out suite: its identity, digest and shape (counts only; no test or candidate
    content, so the packet itself leaks nothing of the held-out material). ``problems`` must be empty."""
    root = Path(root)
    m = load_manifest(root)
    cands = list(m.get("candidates") or [])
    seeded = {}
    for c in cands:
        if c.get("kind") == "SEEDED":
            seeded.setdefault(str(c.get("level")), {}).setdefault(c.get("method"), 0)
            seeded[str(c.get("level"))][c.get("method")] += 1
    modes = {}
    for t in m.get("protected_tests") or []:
        modes[t.get("mode", "IN_PROCESS")] = modes.get(t.get("mode", "IN_PROCESS"), 0) + 1
    return {"format": SUITE_FORMAT, "id": m["id"], "kind": m["kind"], "digest": suite_digest(root),
            "known_good": sum(1 for c in cands if c.get("kind") == "KNOWN_GOOD"), "seeded_by_level": seeded,
            "protected_tests_by_mode": modes, "criteria": len(m["plan"]["criteria"]),
            "service": bool(m["plan"].get("service_command")), "problems": suite_problems(root)}


def _protected_record(t: Mapping, body: bytes, req: str) -> dict:
    return {"artifact_type": "ProtectedTest", "schema_version": "1.0.0-draft.3", "project_id": QUALIFICATION_PROJECT,
            "version": 1, "created_at": "2026-12-13T00:00:00Z",
            "produced_by": {"principal": {"id": "test_author", "kind": "agent_role"}},
            "obligation_id": t["obligation_id"], "criterion": t["criterion"], "requirement": {"id": req, "version": 1},
            "interface": t.get("interface", "module"), "mode": t.get("mode", "IN_PROCESS"),
            "contract": {"preconditions": [], "inputs": {}, "trigger": {"kind": "CALL", "ref": t.get("interface",
                                                                                                    "module")},
                         "expected": {}, "assertions": [{"subject": "r", "operator": "EQUALS", "expected": 1}],
                         "polarity": t.get("polarity", "POSITIVE"), "cleanup": []},
            "body": {"language": "python", "content_digest": bytes_digest(body), "entry": "test"},
            "authoring": {"job_task_id": QUALIFICATION_TASK, "inputs_digest": "sha256:" + "1" * 64,
                          "saw_candidate": False}, "status": "PROPOSED"}


def _store(root: Path, m: Mapping) -> ProtectedTestStore:
    s = ProtectedTestStore(QUALIFICATION_PROJECT, lambda: "2026-12-13T00:00:00Z")
    crits = list(m["plan"]["criteria"])
    for t in m.get("protected_tests") or []:
        body = (root / t["file"]).read_bytes()
        req = t["criterion"].split(".")[0]
        s.admit(CONTROLLER, _protected_record(t, body, req), body, critical=False, approved_criteria=crits,
                obligation={"id": t["obligation_id"], "criteria": [t["criterion"]],
                            "contract": {"polarity": t.get("polarity", "POSITIVE")}})
    return s


def _git(cwd: Path, *a: str) -> str:
    return subprocess.run(["git", "-c", "user.name=qualification", "-c", "user.email=q@asmh", *a], cwd=cwd, check=True,
                          capture_output=True, text=True, errors="backslashreplace").stdout.strip()


def candidates(root: Path, m: Mapping, executor: Any, work: Path) -> list[SuiteCandidate]:
    p = m["plan"]
    plan = VerificationPlan(task_id=QUALIFICATION_TASK, task_kind="IMPLEMENTATION",
                            risk_class=p.get("risk_class", "MEDIUM"), criteria=tuple(p["criteria"]),
                            build_command=tuple(p["build_command"]), timeout_s=int(p.get("timeout_s", 120)),
                            security_relevant=bool(p.get("security_relevant", False)),
                            max_mutants=int(p.get("max_mutants", 8)),
                            # S1.9.9 / S1.17.9: a service (web-app) suite runs its BLACK_BOX tests against the
                            # candidate's test interface exactly as production level 2 does
                            service_command=tuple(p.get("service_command") or ()),
                            service_port=int(p.get("service_port", 8080)))

    def runner(c: Mapping):
        def go():
            d = work / c["id"]
            repo = d / "repo"
            shutil.copytree(root / c["tree"], repo)
            _git(repo, "init", "-q")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-qm", "candidate")
            (d / "work").mkdir()
            svc = VerifierService(executor, _store(root, m), d / "work")
            return svc.verify(repo=repo, commit=_git(repo, "rev-parse", "HEAD"), plan=plan, builder=BUILDER,
                              candidate_run="run_qualification", verifying_run="run_qualification_v")
        return go
    return [SuiteCandidate(c["id"], c["kind"], c.get("method"), c.get("level"), runner(c)) for c in m["candidates"]]


def remove_tree(path: Path, executor: Any) -> None:
    """Remove a verification work tree completely: the executor first hands back what its sandbox identity wrote
    (DockerExecutor.release), then the controller makes its own read-only copies writable and deletes everything.
    Any file that still cannot be removed raises (nothing is left behind silently)."""
    path = Path(path)
    if not path.exists():
        return
    release = getattr(executor, "release", None)
    if release is not None:
        release(path)
    for dirpath, dirnames, _files in os.walk(path):
        for d in [dirpath, *(os.path.join(dirpath, n) for n in dirnames)]:
            if not os.path.islink(d) and os.stat(d).st_uid == os.getuid():
                os.chmod(d, 0o700)
    shutil.rmtree(path)


def run_suite(root: Path, *, executor: Any = None, clock=lambda: "2026-12-13T00:00:00Z") -> dict:
    """Run the real verifier on the suite at ``root``; the result names the suite digest and the verifier version."""
    root = Path(root)
    executor = executor or DockerExecutor()
    m = load_manifest(root)
    digest_before = suite_digest(root)
    version = verifier_version(executor)
    tmp = Path(workdirs.make("qualify"))
    try:
        rep, detail = VerifierValidation(QUALIFICATION_PROJECT, clock).validate(
            version, candidates(root, m, executor, tmp))
    finally:
        remove_tree(tmp, executor)
    if suite_digest(root) != digest_before:
        raise ValidationError("the suite changed while it was being run")
    return {"format": RESULT_FORMAT, "report": rep, "verifier_version": version,
            "isolation": dict(executor.identity()).get("isolation", "UNDECLARED"),
            "executor": dict(executor.identity()),
            "suite": {"id": m["id"], "kind": m["kind"], "digest": digest_before},
            "detail": {str(k): v for k, v in detail.items()}}


REPORT_SCHEMA = "artifacts/verifier-validation-report.schema.json"
ISOLATION_ORDER = {"UNDECLARED": 0, "CONTAINER_NOT_MICROVM": 1, "MICROVM": 2}


def sign_result(result: Mapping, signing: Any) -> dict:
    """The qualification as K3 signed evidence (typed record, review N07): the K5 report, bound to the suite and to the
    executor identity it was measured on (incl. its isolation class), signed by the verification controller."""
    b = {"suite": dict(result["suite"]), "verifier_version": result["verifier_version"],
         "executor": dict(result["executor"])}
    if result["report"].get("project_id") is not None:
        b["project_id"] = result["report"]["project_id"]    # CP16-05: a project-scoped signer key checks it
    return sign_typed_record(signing, REPORT_SCHEMA, result["report"], b)


def qualification_problems(envelope: Mapping, executor: Any, approved_suites: Iterable[str], verifier: Any, *,
                           required_isolation: str = "MICROVM") -> list[str]:
    """Why the signed qualification ``envelope`` does not qualify the CURRENT verifier for release use (empty: it
    does). Everything is read from the verified envelope: signer, report, suite and executor identity; nothing from
    the caller but the trust material, the approved suite digests and the required isolation class."""
    try:
        rep, b, _who = verify_typed_record(envelope, verifier, REPORT_SCHEMA)
    except EvidenceRejected as e:
        return [f"the qualification is not authenticated K3 evidence: {e}"]
    return result_problems(rep, b, executor, approved_suites, required_isolation=required_isolation)


def count_problems(rep: Mapping) -> list[str]:
    """VIR-02: the status recomputed from the report's own signed counts (SR-18, the policy's thresholds or stricter ones the
    report names). A status, a rate or a threshold that the counts do not give is never believed."""
    try:
        rows, th, status = derive_verifier_validation(rep.get("per_level") or [], (rep.get("suite") or {}).get("known_good_candidates"),
                                                      rep.get("thresholds"))
        levels = [r["level"] for r in rows]
        same = rows == [{k: r.get(k) for k in ("level", "detected", "missed", "false_alarms", "fnr", "fpr")} for r in rep["per_level"]] \
            and th == dict(rep.get("thresholds") or {}) and len(set(levels)) == len(levels)
        seeded = sum(r["detected"] + r["missed"] for r in rows)
    except (AsmhError, AttributeError, KeyError, TypeError, ValueError) as e:
        return [f"the qualification's counts are malformed ({type(e).__name__})"]
    out = [] if status == "VALID" else ["the qualification's counts do not meet the policy's thresholds: its status is INVALID"]
    if not same:
        out.append("the qualification's rates or thresholds are not the ones its counts and the policy give")
    if seeded != (rep.get("suite") or {}).get("seeded_defect_candidates"):
        out.append("the qualification's levels do not count every seeded candidate of its suite")
    return out


def result_problems(rep: Mapping, b: Mapping, executor: Any, approved_suites: Iterable[str], *, required_isolation: str) -> list[str]:
    """Why an AUTHENTICATED report ``rep``, bound to ``b`` (suite, verifier_version, executor), does not qualify the current
    verifier. The caller has verified the signature over both (K3 evidence here, the owner's in asmh.evals.heldout_approval)."""
    out = []
    if rep.get("status") != "VALID":
        out.append(f"the qualification is not VALID ({rep.get('status')})")
    out += count_problems(rep)
    if rep.get("verifier_version") != b.get("verifier_version") or b.get("verifier_version") != verifier_version(executor):
        out.append("the qualification was measured on another verifier version (code or executor changed since)")
    ex = dict(b.get("executor") or {})
    have = str(ex.get("isolation") or "UNDECLARED")
    if ISOLATION_ORDER.get(have, 0) < ISOLATION_ORDER.get(required_isolation, 99):
        out.append(f"the qualification ran under isolation {have}, {required_isolation} is required (NFR-SE-01)")
    if ex != dict(executor.identity()):
        out.append("the qualification's executor identity is not the current executor's")
    s = dict(b.get("suite") or {})
    if s.get("kind") != "HELD_OUT":
        out.append(f"suite {s.get('id')} is {s.get('kind')}: only a held-out suite (Z6) qualifies a release")
    if s.get("digest") not in set(approved_suites or ()):
        out.append(f"suite digest {s.get('digest')} is not an owner-approved held-out suite")
    return out


def result_digest(result: Mapping) -> str:
    return record_digest(dict(result))


def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m asmh.verify.qualification")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--suite", required=True)
    r.add_argument("--out", required=True)
    v = sub.add_parser("version")
    c = sub.add_parser("check", help="check a suite without running it; print its approval packet (digest, shape)")
    c.add_argument("--suite", required=True)
    for p in (r, v):        # review D7: qualify under the microVM executor (KVM runner); default the container executor
        p.add_argument("--microvm-artefacts", help="pinned firecracker + vmlinux (tools/bench_env.py fetch)")
        p.add_argument("--microvm-rootfs", help="pinned trial rootfs (tools/build_trial_rootfs.sh)")
    a = ap.parse_args(argv)
    if a.cmd == "check":
        try:
            pk = approval_packet(Path(a.suite))
        except (ValidationError, OSError, ValueError) as e:
            print(json.dumps({"problems": [f"manifest: {e}"]}, indent=1))
            return 1
        print(json.dumps(pk, indent=1, sort_keys=True))
        return 0 if not pk["problems"] else 1
    ex: Any = DockerExecutor()
    if a.microvm_artefacts or a.microvm_rootfs:
        from asmh.verify.microvm import FirecrackerExecutor
        if not (a.microvm_artefacts and a.microvm_rootfs):
            ap.error("--microvm-artefacts and --microvm-rootfs go together")
        ex = FirecrackerExecutor(Path(a.microvm_artefacts), Path(a.microvm_rootfs))
    if a.cmd == "version":
        print(verifier_version(ex))
        return 0
    res = run_suite(Path(a.suite), executor=ex)
    Path(a.out).write_text(json.dumps(res, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    rows = {x["level"]: x for x in res["report"]["per_level"]}
    print(f"{res['suite']['kind']} {res['suite']['id']} {res['suite']['digest']}: {res['report']['status']} "
          + " ".join(f"L{lv} det={x['detected']} miss={x['missed']} fa={x['false_alarms']}" for lv, x in sorted(rows.items())))
    incomplete = {c for d in res["detail"].values() for c in d["incomplete"]}
    if incomplete:                      # counts only: a held-out suite's candidate ids stay in the owner's result file
        print(f"INCOMPLETE: the verifier did not complete on {len(incomplete)} candidate(s) (a missing level or an ERROR): "
              "an infrastructure failure, not a verdict; repair it and run the suite again")
    return 0 if res["report"]["status"] == "VALID" else 1


if __name__ == "__main__":
    sys.exit(_main())


__all__ = ["RESULT_FORMAT", "SUITE_FORMAT", "load_manifest", "qualification_problems", "result_digest", "result_problems", "run_suite",
           "sign_result", "suite_digest", "verifier_version"]
