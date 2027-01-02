#!/usr/bin/env python3
"""Independent verdicts on requirement acceptance (checkpoint 24 review CP24-01).

The builder's tiers (IMPLEMENTED .. BUILDER_VALIDATED in tools/requirement_checklist.py) are the builder's claim. A
row is DONE (INDEPENDENTLY_VERIFIED) only when, for every acceptance test (AT) of the row, a verdict record signed by
an ACTIVE INDEPENDENT_VERIFIER or OWNER_APPROVER entry of the public reviewer register
(governance/reviewers/register.json, SSH-ED25519: verified from the register alone, asmh.evals.reviewers) says
VERIFIED over exactly the current:

  requirement id, AT id, the frozen requirement clause and AT method + pass condition (digests of the exact frozen
  text), the map's AT entry (criterion, required level, nodes, named positive/negative assertions, artefacts, code
  paths: its canonical JSON digest) and the map's production composition roots, the SHA-256 of every test file the
  evidence runs (the node files, their conftest.py files and the tests.* helper modules they import), the SHA-256 of
  every code path file, the candidate commit and the CI records that show the evidence passed.

Any change to any of those makes the verdict stale (the checklist names which). The candidate may move only by the
checklist's own output files (tools/requirement_execution.py candidate_equivalent; this directory is one of them).

The builder never creates, signs or edits a verdict. It runs `export` (no key) to write the digest-bound request for
the reviewer or owner, who reviews it on their own machine and signs it there with their own key (`sign`, the same
interactive confirmation pattern as tools/reviewer_cli.py: the private key never leaves their machine; the builder
and CI never run `sign`). The signed record is placed at
candidates/integration/phase1-requirement-verdicts/<AT id>.json. `verify` (no key) checks every stored verdict.

Trust anchor: the reviewer register at governance/reviewers/register.json (written by the owner only: a protected
path) and the signer's private key (on the signer's machine only). The builder can write the verdict files, the map,
the tests and the execution record, none of which can make a signature verify.

  python tools/requirement_verdict.py export --requirement FR-CP-02 [--out DIR]   # or --all (BUILDER_VALIDATED rows)
  python tools/requirement_verdict.py verify [--requirement ID]
  python tools/requirement_verdict.py sign --request REQ.json --credential-file PATH --verdict VERIFIED|REJECTED
        --notes TEXT --out FILE        # the reviewer/owner, on their own machine, interactive terminal only
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import requirement_execution as RE  # noqa: E402
import requirement_map as M  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
REQUEST_FORMAT = "asmh-requirement-verdict-request/1"
# CP25-03 the runtime recorder and the runner; CP26-06 also the static checker that decides which marked assertions
# count (requirement_map), the ingestion of the CI/KVM records (requirement_execution) and the tiering
# (requirement_checklist): builder-writable, so a verdict binds their digests (protection: governance patch, cp27)
RECORDER_FILES = ("tests/dev/scenario_hits.py", "tools/run_tests.py", "tools/requirement_map.py",
                  "tools/requirement_execution.py", "tools/requirement_checklist.py")
VERDICT_FORMAT = "asmh-requirement-verdict/1"
VERDICT_DIR = "candidates/integration/phase1-requirement-verdicts"
REGISTER = "governance/reviewers/register.json"
VERDICTS = ("VERIFIED", "REJECTED")
SIGNER_ROLES = ("INDEPENDENT_VERIFIER", "OWNER_APPROVER")


def canonical(x) -> bytes:
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(x) -> str:
    return "sha256:" + hashlib.sha256(x if isinstance(x, bytes) else canonical(x)).hexdigest()


def _file_digest(root: Path, rel: str) -> str | None:
    p = root / rel
    if p.is_symlink() or not p.is_file():
        return None
    return "sha256:" + RE.sha256(p)


def _helper_closure(root: Path, files: list[str]) -> list[str]:
    """The node files, their conftest.py files and every in-tree tests.* / acceptance.* module they import
    (transitively)."""
    import ast
    seen: set[str] = set()
    todo = list(files)
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        seen.add(rel)
        todo += M._conftests(rel, root)
        src = M._source(root / rel)
        if src is None:
            continue
        for n in ast.walk(src[0]):
            mods = [n.module] if isinstance(n, ast.ImportFrom) and n.level == 0 else \
                [a.name for a in n.names] if isinstance(n, ast.Import) else []
            for mod in mods:
                h = M._module_path(root, mod)
                if h:
                    todo.append(h)
    return sorted(seen)


def _code_files(root: Path, paths: list[str]) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for c in paths:
        p = root / c
        if p.is_dir() and not p.is_symlink():
            for f in sorted(x for x in p.rglob("*") if x.is_file() and "__pycache__" not in x.parts):
                rel = f.relative_to(root).as_posix()
                out[rel] = _file_digest(root, rel)
        else:
            out[c] = _file_digest(root, c)
    return out


def ci_records(a: dict, results: dict) -> list[dict]:
    """The CI and KVM records that show the AT's mapped nodes passed on the candidate (the execution evidence the
    verdict binds). A KVM record (CP25-06) binds its workflow, run, attempt, job, runner, artifact and digest."""
    recs: dict[str, dict] = {}
    for n in a.get("nodes") or []:
        nid = n.get("id") if isinstance(n, dict) else None
        if not isinstance(nid, str):
            continue
        for r in RE.node_result(nid, results)[1]:
            kv = r.get("kvm") or {}
            if r.get("source") == "KVM":
                recs[r["junit"]] = {"source": "KVM", "junit": r["junit"], "junit_sha256": r["junit_sha256"],
                                    "commit": r["commit"], "workflow": kv.get("workflow"), "run_id": kv.get("run_id"),
                                    "run_attempt": kv.get("run_attempt"), "job_id": kv.get("job_id"),
                                    "job_name": kv.get("job_name"), "runner_name": kv.get("runner_name"),
                                    "runner_class": kv.get("runner_class"), "artifact_id": kv.get("artifact_id"),
                                    "artifact_digest": kv.get("artifact_digest")}
            elif r.get("source") == "CI":
                ci = r.get("ci") or {}
                recs[r["junit"]] = {"junit": r["junit"], "junit_sha256": r["junit_sha256"], "commit": r["commit"],
                                    "run_id": ci.get("run_id"), "run_attempt": ci.get("run_attempt"),
                                    "artifact_id": ci.get("artifact_id"), "artifact_digest": ci.get("artifact_digest")}
    return [recs[k] for k in sorted(recs)]


def request(root: Path, rid: str, a: dict, frozen_req: dict, frozen_at: dict, composition_roots, results: dict,
            candidate: str) -> dict:
    """The digest-bound verdict request of one AT (no key; the builder may write it)."""
    ids = [n["id"] for n in a.get("nodes") or [] if isinstance(n, dict) and isinstance(n.get("id"), str)]
    node_files = sorted({i.split("::", 1)[0] for i in ids if not i.startswith("kvm:")})
    # a KVM cell's test definition is its (protected) workflow file (CP25-06)
    kvm_files = sorted({RE.kvm_workflow_path(RE.kvm_node(i)[0]) for i in ids if RE.kvm_node(i)})
    return {
        "format": REQUEST_FORMAT, "requirement": rid, "at": a.get("id"),
        "frozen": {"clause": frozen_req["requirement"], "method": frozen_at["method"],
                   "pass_condition": frozen_at["pass_condition"]},
        "frozen_clause_digest": digest(f"{frozen_at['method']}\n{frozen_at['pass_condition']}".encode("utf-8")),
        "requirement_clause_digest": digest(frozen_req["requirement"].encode("utf-8")),
        "manifest_entry": a, "manifest_entry_digest": digest(a),
        "composition_roots": sorted(x for x in composition_roots or [] if isinstance(x, str)),
        "test_files": {f: _file_digest(root, f) for f in _helper_closure(root, node_files) + kvm_files},
        "code_files": _code_files(root, [c for c in a.get("code_paths") or [] if isinstance(c, str)]),
        "candidate": candidate, "ci_records": ci_records(a, results),
        # CP25-03: the code that produced the runtime scenario evidence inside those CI reports (builder-writable: the
        # verdict binds its digests, so a changed recorder needs a new independent verdict)
        "evidence_recorder": {f: _file_digest(root, f) for f in RECORDER_FILES},
        # CP26-06: what the builder's evidence does NOT establish (the reviewer judges assertion sufficiency)
        "evidence_limits": M.EVIDENCE_LIMITS,
        # CR-0031: the failed KVM executions of the candidate that would have failed this AT's cells and are excluded
        # as allow-listed pre-test failures (stage, failed step, CR-0031, allow-list digest): listed for the reviewer
        "kvm_precondition_exclusions": kvm_exclusions(root, ids)}


def kvm_exclusions(root: Path, ids: list[str]) -> list[dict]:
    """The CR-0031 exclusions whose cells are among the AT's nodes (none read when the AT has no KVM node)."""
    if not any(RE.kvm_node(i) or i.startswith(RE.KVM_TEST_PREFIX) for i in ids):
        return []
    return [{k: v for k, v in x.items() if k != "cells"} for x in RE.kvm_precondition_exclusions(root)
            if any(c == i or c.startswith(i + "[") for c in x["cells"] for i in ids)]


def confirmation_phrase(body: dict) -> str:
    return f"{str(body.get('verdict', '')).lower()} {body.get('request', {}).get('at')} {digest(body)[7:19]}"


def sign_verdict(req: dict, credential, *, verdict: str, notes: str, confirm) -> dict:
    """The reviewer's or owner's signature over one request, after they type the confirmation phrase. Run on the
    signer's own machine with their own credential (asmh.evals.reviewers.load_credential); tests use synthetic keys."""
    from asmh.core.api import PolicyDenied, ValidationError, screen
    if not isinstance(req, dict) or req.get("format") != REQUEST_FORMAT:
        raise ValidationError("not a requirement verdict request")
    if verdict not in VERDICTS:
        raise ValidationError(f"verdict must be one of {VERDICTS}")
    if credential.role not in SIGNER_ROLES:
        raise PolicyDenied(f"a {credential.role} credential cannot sign a requirement verdict")
    body = {"format": VERDICT_FORMAT, "request": req, "verdict": verdict, "notes": str(notes or ""),
            "reviewer": {"identity": credential.identity, "role": credential.role, "key_id": credential.key_id}}
    phrase = confirmation_phrase(body)
    q = screen.marked(req)                                                   # what is signed stays as it is
    shown = [f"Requirement {q['requirement']} {q['at']} ({q['frozen']['method']})",
             f"Pass condition: {q['frozen']['pass_condition']}", f"Candidate {q['candidate']}",
             f"Manifest entry {q['manifest_entry_digest']}", f"Verdict {verdict}", f"Type exactly: {screen.quoted(phrase)}"]
    typed = confirm("\n".join(shown) + "\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("the signer did not confirm this exact verdict; nothing signed")
    return {"body": body, "confirmation": {"phrase": phrase, "method": "interactive"},
            "signature": credential.sign(body)}


def load_trust(register_path: Path):
    """ReviewerTrust over the public register (no keys: only SSH-ED25519 entries can verify here), or (None, why)."""
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    try:
        if not Path(register_path).exists():
            return None, f"no reviewer register at {register_path}"
        return ReviewerTrust(ReviewerRegister.load(register_path)), None
    except Exception as ex:                                       # noqa: BLE001 - any invalid register verifies nothing
        return None, f"reviewer register invalid ({type(ex).__name__}: {str(ex)[:300]})"


def _stale(field: str, want, got) -> str:
    if isinstance(want, dict) and isinstance(got, dict):
        diff = sorted(k for k in set(want) | set(got) if want.get(k) != got.get(k))
        return f"stale verdict: {field} changed ({', '.join(diff[:3])}{' ...' if len(diff) > 3 else ''})"
    return f"stale verdict: {field} changed"


def verify_record(record, expected: dict, trust, root: Path, candidate: str) -> tuple[dict | None, str | None]:
    """(summary, None) when `record` is a VERIFIED verdict, validly signed by an ACTIVE register entry in a signer
    role with an SSH-ED25519 key, over exactly `expected` (the request recomputed now); (None, why) otherwise."""
    from asmh.core.api import PolicyDenied, ValidationError
    if trust is None:
        return None, "no reviewer register: no verdict can verify"
    if not isinstance(record, dict) or not isinstance(record.get("body"), dict):
        return None, "not a signed requirement verdict"
    body = record["body"]
    if body.get("format") != VERDICT_FORMAT or set(body) != {"format", "request", "verdict", "notes", "reviewer"}:
        return None, "not a requirement verdict (format or fields)"
    rv = body.get("reviewer") or {}
    if not isinstance(rv, dict) or rv.get("role") not in SIGNER_ROLES:
        return None, f"a requirement verdict is signed by an {' or '.join(SIGNER_ROLES)} register key"
    entry = trust.register.find(rv.get("identity"), rv.get("role"), rv.get("key_id"))
    if entry is None:
        return None, f"signer {rv.get('identity')!r} with key {rv.get('key_id')} is not in the reviewer register as {rv.get('role')}"
    if entry.get("algorithm") != "SSH-ED25519":
        return None, "only SSH-ED25519 register keys verify a requirement verdict offline"
    if (record.get("confirmation") or {}).get("phrase") != confirmation_phrase(body):
        return None, "the verdict has no confirmation for its exact content"
    try:
        trust.verify(str(rv["identity"]), str(rv["role"]), str(rv["key_id"]), body, record.get("signature"),
                     "requirement verdict")
    except (PolicyDenied, ValidationError) as ex:
        return None, f"verdict refused: {ex}"
    got = body.get("request")
    if not isinstance(got, dict) or set(got) != set(expected):
        return None, "stale verdict: the request has other fields than the current request"
    for k in expected:
        if k == "candidate":
            why = RE.candidate_equivalent(str(got.get(k)), candidate, root) if got.get(k) else "no candidate"
            if why:
                return None, f"stale verdict: candidate ({why})"
        elif got.get(k) != expected[k]:
            return None, _stale(k, expected[k], got.get(k))
    if body.get("verdict") != "VERIFIED":
        return None, f"independent verdict {body.get('verdict')}: {str(body.get('notes'))[:120]}"
    return {"identity": rv["identity"], "role": rv["role"], "key_id": rv["key_id"], "verdict": "VERIFIED",
            "candidate": got["candidate"]}, None


def stored(root: Path, at_id: str, verdict_dir: str = VERDICT_DIR) -> tuple[dict | None, str | None]:
    base = (root / verdict_dir)
    p = base / f"{at_id}.json"
    if not p.exists() and not p.is_symlink():
        return None, "no independent verdict"
    if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(base.resolve()):
        return None, "the verdict file is not a regular file in the verdict directory"
    try:
        return json.loads(p.read_text(encoding="utf-8")), None
    except ValueError:
        return None, "the verdict file is empty or not JSON"


def check(root: Path, rid: str, a: dict, frozen_req: dict, frozen_at: dict, composition_roots, results: dict,
          candidate: str, register_path: Path, verdict_dir: str = VERDICT_DIR, trust=None):
    """(summary, None) when a current, valid VERIFIED verdict is stored for this AT; (None, why) otherwise."""
    rec, why = stored(root, a.get("id"), verdict_dir)
    if why:
        return None, why
    if trust is None:
        trust, twhy = load_trust(register_path)
        if trust is None:
            return None, twhy
    exp = request(root, rid, a, frozen_req, frozen_at, composition_roots, results, candidate)
    return verify_record(rec, exp, trust, root, candidate)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("export", "verify", "sign"))
    ap.add_argument("--requirement", action="append", default=[])
    ap.add_argument("--all", action="store_true", help="export: every BUILDER_VALIDATED row")
    ap.add_argument("--out", default=None)
    ap.add_argument("--request")
    ap.add_argument("--credential-file")
    ap.add_argument("--verdict", choices=VERDICTS)
    ap.add_argument("--notes", default="")
    a = ap.parse_args(argv)
    if a.cmd == "sign":
        sys.path.insert(0, str(ROOT))
        from asmh.evals.reviewers import load_credential
        import reviewer_cli
        if not (a.request and a.credential_file and a.verdict and a.out):
            ap.error("sign needs --request, --credential-file, --verdict and --out")
        req = json.loads(Path(a.request).read_text(encoding="utf-8"))
        rec = sign_verdict(req, load_credential(Path(a.credential_file)), verdict=a.verdict, notes=a.notes,
                           confirm=reviewer_cli._tty_confirm)
        reviewer_cli._write_new(a.out, rec)
        return 0
    import requirement_checklist as RC
    rows = {r["requirement"]: r for r in RC.checklist("1")}
    unknown = [rid for rid in a.requirement if rid not in rows]
    if unknown:                                             # SW4-05: a name that means nothing is never "verified"
        ap.error(f"not a phase 1 requirement: {', '.join(unknown)}")
    if a.cmd == "export":
        want = a.requirement or ([k for k, r in rows.items() if r["reached"] in ("BUILDER_VALIDATED",
                                                                              "INDEPENDENTLY_VERIFIED")] if a.all else [])
        if not want:
            ap.error("export needs --requirement ID or --all")
        out = Path(a.out or "requirement-verdict-requests")
        out.mkdir(parents=True, exist_ok=True)
        for rid in want:
            r = rows[rid]
            if r["reached"] not in ("BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED"):
                print(f"{rid}: not BUILDER_VALIDATED ({r['reached']}); exported for reading only", file=sys.stderr)
            for at in r["acceptance_tests"]:
                (out / f"{at['id']}.request.json").write_text(json.dumps(at["verdict_request"], indent=1,
                                                                         sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"written": str(out), "requirements": want}))
        return 0
    res = {rid: [{"at": at["id"], "independent_verdict": at["independent_verdict"],
                  "verdict_problem": at["verdict_problem"]} for at in r["acceptance_tests"]]
           for rid, r in rows.items() if not a.requirement or rid in a.requirement}
    print(json.dumps(res, indent=1))
    # SW4-05: a requirement without an acceptance test is not verified, and nothing selected verifies nothing
    return 0 if res and all(v and all(x["independent_verdict"] for x in v) for v in res.values()) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
