#!/usr/bin/env python3
"""Per-requirement checklist of one phase (owner standing rule 2026-12-18 19:04 UTC; rebuilt for checkpoint 23 review
CP23-01): every requirement of the phase, its frozen clause and acceptance test (AT), the explicitly mapped evidence,
whether that evidence ran on the exact candidate, and a status that never confuses an AT mention with proof.

Sources (nothing is grepped; nothing is inferred from CI being green):
  design/baseline/07-rtm.csv, 09-acceptance-tests.md, tools/source-data/backlog.yaml   frozen requirement, clause,
                                                       MC flag, stories, AT id, AT method and pass condition
  candidates/integration/phase1-requirement-map.json  the versioned explicit mapping (tools/requirement_map.py)
  candidates/integration/phase1-requirement-execution.json + phase1-execution/*.xml   JUnit results bound to a
                                                       commit/tree/digest (tools/requirement_execution.py)
  candidates/integration/phase1-traceability-register.json   per story: class, implementation (tools/traceability_register.py)
  candidates/integration/phase1-requirement-open.json  builder holds from the per-AT pass (lower only)
  governance/change-requests/CR-NNNN.md               APPROVED change requests (the only source of a deferral)

Tiers, cumulative (a row reaches a tier only when it meets every lower one):
  NOT_IMPLEMENTED  a story is missing, unknown, ambiguous or not implemented in the register, or the mapping row's
                   stories are malformed
  IMPLEMENTED      every phase story is implemented (register class CANDIDATE_READY, IMPLEMENTED_*, UNVERIFIED, with
                   code) and the mapping row is well formed
  TEST_MAPPED      every AT has at least one mapped test function (by name/docstring/body reference or hand-checked)
  EXECUTED_LOCAL   every mapped node passed in a valid execution record of the candidate commit/tree, of any
                   source; at least one only in a LOCAL record (the builder's own run: builder-attested, never more)
  EXECUTED         every mapped node passed in a valid CI record of the candidate (a GitHub Actions shard artifact
                   downloaded and digest-checked by tools/requirement_execution.py ingest-ci; offline this checks the
                   stored artifact zip, report and record agree; `requirement_execution.py verify-ci` re-asks GitHub);
                   a node CI does not collect (a KVM cell kvm:<workflow>:<cell> or a tests/dev/kvm_*.py test) counts
                   only when it passed in a KVM record (`requirement_execution.py ingest-kvm`, CP25-06)
  BUILDER_VALIDATED  the builder's complete claim (checkpoint 24 review CP24-01: it is NOT done): executed in CI,
                   and for every AT: builder verdict PROVES; at least one positive and one negative case, each naming a
                   test node AND one marked assertion inside it (`# AT-..: POSITIVE|NEGATIVE <scenario>` on the assert
                   / pytest.raises line; positive and negative on different assertions; the exact case id of a
                   parametrised node, present and passed in the CI results) that passed in CI at the required level
                   and whose marked assertion EXECUTED in that node in every CI record of it (the runtime scenario-hit
                   record of tests/dev/scenario_hits.py inside the CI report, made on the candidate's test file: CP25-03);
                   the level counted is what the test composes (COMPOSED: the function, a fixture it requests or a
                   helper it calls uses a production composition-root symbol of the map in reachable code, AND a CI
                   record's runtime record shows the test called that root; REAL: also a passing KVM workflow record),
                   never the label; production code paths named; an Analysis AT has a measured-data
                   file that is a member of the candidate's CI/KVM artifact; no builder hold and no story with an open
                   integration item in the register.
  INDEPENDENTLY_VERIFIED  BUILDER_VALIDATED and, for every AT, a VERIFIED verdict signed by an ACTIVE
                   INDEPENDENT_VERIFIER or OWNER_APPROVER key of governance/reviewers/register.json over the current
                   frozen clause, map entry, test/code file digests, candidate and CI records
                   (tools/requirement_verdict.py). DONE in the counts = INDEPENDENTLY_VERIFIED.
Status = the tier reached, except BLOCKED (with blocked_on KVM, OWNER, CR, PHASE or REVIEW: the next step is not the
builder's), DEFERRED (an exact APPROVED CR names the requirement, its clause, the owner authorization and the
milestone; a draft never qualifies; a mandatory-control row is never deferred here) and PART_DEFERRED (owner decision
2, CR-0037: the row is EXECUTED and every AT either reaches BUILDER_VALIDATED or is PARTIAL with `deferred_parts`, each
part backed by an APPROVED CR that names the requirement and carries the part's clause text, owner authorization and
milestone, while the AT's phase part meets EVERY other BUILDER_VALIDATED check; no builder hold, no open integration
item. Allowed on mandatory rows because only the named part is deferred. A PART_DEFERRED row never reaches
BUILDER_VALIDATED or DONE; each deferred part is reported "deferred to <milestone> (<CR>), not tested"). A BUILDER_VALIDATED row is
blocked on REVIEW (the independent verdict). ACCEPTED is never set: phase acceptance is the reviewer's and the owner's.

  python tools/requirement_checklist.py [--phase 1] [--out candidates/integration/phase1-requirement-checklist]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import requirement_execution as RE  # noqa: E402
import requirement_map as M  # noqa: E402
import requirement_verdict as V  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RTM = ROOT / "design/baseline/07-rtm.csv"
AT_CATALOGUE = ROOT / "design/baseline/09-acceptance-tests.md"
BACKLOG = ROOT / "design/baseline/tools/source-data/backlog.yaml"
REGISTER = ROOT / "candidates/integration/phase1-traceability-register.json"
OPEN = ROOT / "candidates/integration/phase1-requirement-open.json"
MAP = ROOT / "candidates/integration/phase1-requirement-map.json"
EXECUTION = ROOT / "candidates/integration/phase1-requirement-execution.json"
CR_DIR = ROOT / "governance/change-requests"
REVIEWER_REGISTER = ROOT / V.REGISTER
VERDICT_DIR = V.VERDICT_DIR

TIERS = ("NOT_IMPLEMENTED", "IMPLEMENTED", "TEST_MAPPED", "EXECUTED_LOCAL", "EXECUTED", "BUILDER_VALIDATED",
         "INDEPENDENTLY_VERIFIED")
DONE = "INDEPENDENTLY_VERIFIED"
BUILDER_TOP = "BUILDER_VALIDATED"
STATUSES = TIERS + ("BLOCKED", "DEFERRED", "PART_DEFERRED")
WAITING = ("KVM", "OWNER", "CR", "PHASE", "REVIEW")          # blocked on someone or something other than builder code
IMPLEMENTED_CLASSES = ("CANDIDATE_READY", "IMPLEMENTED_CONNECTED", "IMPLEMENTED_NOT_COMPOSED", "UNVERIFIED")
LEVEL_RANK = {lvl: i for i, lvl in enumerate(M.LEVELS)}
CR_ID = re.compile(r"CR-[0-9]{4}")
APPROVED = re.compile(r"Status:\s*\*\*APPROVED\b")


def _norm(s: str) -> str:
    return " ".join(str(s).replace("**", "").split())


def deferral_check(rid: str, row: dict, frozen_clause: str, mandatory: bool) -> tuple[dict | None, str | None]:
    """(the deferral, None) when an exact APPROVED change request in governance/change-requests/ defers this
    requirement; (None, why not) otherwise; (None, None) when the row asks for no deferral."""
    d = row.get("deferral") if isinstance(row, dict) else None
    if not d:
        return None, None
    if not isinstance(d, dict) or any(not isinstance(d.get(k), str) or not d[k].strip()
                                      for k in ("cr", "clause", "owner_authorization", "milestone")):
        return None, "deferral needs cr, clause, owner_authorization and milestone"
    if mandatory:
        return None, (f"deferral via {d['cr']} refused: a phase 1 mandatory control is never deferred by this "
                      "checklist (the scope direction keeps every MC = Yes requirement in the phase 1 exit)")
    if not CR_ID.fullmatch(d["cr"]):
        return None, (f"deferral {d['cr']!r} is not a change-request id (CR-NNNN in governance/change-requests); "
                      "a draft never qualifies")
    p = CR_DIR / f"{d['cr']}.md"
    if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(CR_DIR.resolve()):
        return None, f"deferral {d['cr']}: no such change request in governance/change-requests"
    text = p.read_text(encoding="utf-8")
    first = text.splitlines()[0] if text.strip() else ""
    if not text.strip() or not APPROVED.search("\n".join(text.splitlines()[:15])) or "DRAFT" in first:
        return None, f"deferral {d['cr']}: the change request is not APPROVED (a draft never classifies DEFERRED)"
    if _norm(d["clause"]) != _norm(frozen_clause):
        return None, f"deferral {d['cr']}: the deferred clause is not the frozen clause of {rid}"
    if not re.search(rf"(?<![A-Z0-9-]){re.escape(rid)}(?![0-9])", text):
        return None, f"deferral {d['cr']} does not name {rid}"
    body = _norm(text)
    for k in ("clause", "owner_authorization", "milestone"):
        if _norm(d[k]) not in body:
            return None, f"deferral {d['cr']}: its {k.replace('_', ' ')} {d[k]!r} is not in the approved text"
    return {k: d[k] for k in ("cr", "clause", "owner_authorization", "milestone")}, None


_ITEM_START = re.compile(r"^\s*(?:>\s*)*(?:[0-9]+[a-z]?\.|[a-z]\.|[*-])\s")


def _cr_blocks(text: str) -> list[str]:
    """The CR's paragraphs and list items, each whitespace-normalised (quote markers and emphasis removed): a block
    ends at a blank line (also a quoted one) and a new block starts at each list item."""
    blocks, cur = [], []
    for line in text.splitlines():
        bare = re.sub(r"^\s*(?:>\s?)*", "", line)
        if not bare.strip() or _ITEM_START.match(line):
            if cur:
                blocks.append(_norm(" ".join(cur)))
            cur = [bare] if bare.strip() else []
            continue
        cur.append(bare)
    if cur:
        blocks.append(_norm(" ".join(cur)))
    return blocks


def deferred_parts_check(rid: str, a: dict) -> tuple[list[dict], list[str]]:
    """(the AT's deferred parts each backed by an APPROVED CR that names the requirement and carries the part's clause
    text, owner authorization and milestone; problems). Same CR rules as deferral_check, per part (a draft never
    qualifies). Unlike a row deferral this is allowed for a mandatory row: only the named part is deferred, the AT's
    phase part must still meet every BUILDER_VALIDATED check (_assess_at PHASE_PART)."""
    ok, bad = [], []
    for d in a.get("deferred_parts") or []:
        if not isinstance(d, dict) or not CR_ID.fullmatch(str(d.get("cr"))) or any(
                not isinstance(d.get(k), str) or not d[k].strip() for k in ("clause_part", "owner_authorization",
                                                                             "milestone")):
            bad.append(f"deferred part {str(d)[:60]}: not a CR-NNNN change request with clause_part, owner "
                       "authorization and milestone (a draft never qualifies)")
            continue
        p = CR_DIR / f"{d['cr']}.md"
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(CR_DIR.resolve()):
            bad.append(f"deferred part via {d['cr']}: no such change request in governance/change-requests")
            continue
        text = p.read_text(encoding="utf-8")
        first = text.splitlines()[0] if text.strip() else ""
        if not text.strip() or not APPROVED.search("\n".join(text.splitlines()[:15])) or "DRAFT" in first:
            bad.append(f"deferred part via {d['cr']}: the change request is not APPROVED")
            continue
        rid_re = re.compile(rf"(?<![A-Z0-9-]){re.escape(rid)}(?![0-9])")
        if not rid_re.search(text):
            bad.append(f"deferred part via {d['cr']} does not name {rid}")
            continue
        # checkpoint 30: read the text as _cr_blocks does (quote markers at line starts removed), so a part wrapped
        # over the lines of a quoted paragraph is found; the block check below still needs it inside one block
        body = " ".join(_cr_blocks(text))
        miss = [k for k in ("clause_part", "owner_authorization", "milestone") if _norm(d[k]) not in body]
        if miss:
            bad.append(f"deferred part via {d['cr']}: its {', '.join(miss)} not in the approved text")
            continue
        # checkpoint 30 cold review: the CR must defer THIS requirement's part: the requirement id and the part's text
        # in the same paragraph or list item (a CR that names the requirement in one place, e.g. "does not change
        # FR-VR-07", and carries the sentence elsewhere never qualifies)
        if not any(rid_re.search(b) and _norm(d["clause_part"]) in b for b in _cr_blocks(text)):
            bad.append(f"deferred part via {d['cr']}: no paragraph or list item of the approved text names {rid} "
                       "together with the part's clause text")
            continue
        ok.append({k: d[k] for k in ("clause_part", "cr", "owner_authorization", "milestone")})
    return ok, bad


def _story_state(s: str, reg: dict, backlog: set[str], phase: str) -> str | None:
    """None when the story is implemented (or is a later phase's story of the backlog), else why not."""
    if not M.STORY_RE.fullmatch(s):
        return f"ambiguous or malformed story id {s!r}"
    if s not in backlog:
        return f"story {s} is not in the frozen backlog"
    if not s.startswith(f"S{phase}."):
        return None
    r = reg.get(s)
    if r is None:
        return f"story {s} is not in the traceability register"
    if r.get("class") not in IMPLEMENTED_CLASSES or not r.get("implementation"):
        return f"story {s} is not implemented (ledger status {r.get('ledger_status') or 'unknown'})"
    return None


def checklist(phase: str = "1") -> list[dict]:
    funcs = M.test_functions(ROOT)
    backlog = M.backlog_story_ids(BACKLOG)
    mapping = M.load(MAP)
    per, glob = M.validate(mapping, phase, funcs=funcs, root=ROOT, rtm=RTM, catalogue=AT_CATALOGUE, stories=backlog)
    if mapping.get("error"):
        glob = [f"mapping file absent or unreadable ({mapping['error'][:80]})"] + glob
    mrows: dict[str, dict] = {}
    for r in mapping.get("rows") if isinstance(mapping.get("rows"), list) else []:
        if isinstance(r, dict) and isinstance(r.get("requirement"), str):
            mrows.setdefault(r["requirement"], r)
    reg = {r["story"]: r for r in json.loads(REGISTER.read_text(encoding="utf-8"))["rows"]}
    held = json.loads(OPEN.read_text(encoding="utf-8")).get("rows", {}) if OPEN.is_file() else {}
    results, exec_problems, candidate = RE.verify(ROOT, EXECUTION)
    cat = M.frozen_acceptance_tests(AT_CATALOGUE)
    trust, trust_why = V.load_trust(REVIEWER_REGISTER)
    ctx = {"root": ROOT, "composition_roots": mapping.get("composition_roots"), "catalogue": cat, "trust": trust,
           "trust_why": trust_why, "candidate": candidate}
    out = []
    for req in M.frozen_requirements(phase, RTM):
        rid, mandatory = req["req_id"], req["mc"] == "Yes"
        stories = req["stories"].split()
        mrow = mrows.get(rid) or {}
        errs = list(glob) + list(per.get(rid, []))
        if not mrow and not any("missing from the mapping" in e for e in errs):
            errs.append("requirement missing from the mapping")
        story_why = [] if stories else ["no story in the frozen RTM"]
        story_why += [w for s in stories if (w := _story_state(s, reg, backlog, phase))]
        story_why += [e for e in errs if "story" in e and e not in story_why]
        other_errs = [e for e in errs if e not in story_why]
        reasons = story_why + [f"mapping: {e}" for e in other_errs]
        ats_out: list[dict] = []
        tier_ok = {t: True for t in TIERS[1:]}
        tier_ok["IMPLEMENTED"] = not story_why and not other_errs and bool(mrow)
        blockers: list[str] = []
        part_ok = True                   # every AT is BUILDER_VALIDATED or its phase part is (PART_DEFERRED)
        for a in (mrow.get("acceptance_tests") or []) if not other_errs else []:
            a_out, a_reasons, a_tiers, a_block = _assess_at(a, funcs, results, mandatory, requirement=req, **ctx)
            phase_part = a_tiers.pop("PHASE_PART", False)       # not a tier: always taken out
            part_ok = part_ok and (phase_part or a_tiers.get(BUILDER_TOP, False))
            ats_out.append(a_out)
            reasons += a_reasons
            blockers += a_block
            for t, ok in a_tiers.items():
                tier_ok[t] = tier_ok[t] and ok
        if not ats_out:
            for t in TIERS[2:]:
                tier_ok[t] = False
        open_int = [s for s in stories if reg.get(s, {}).get("evidence_readiness") == "OPEN_INTEGRATION"]
        if open_int:
            tier_ok[BUILDER_TOP] = tier_ok[DONE] = False
            reasons.append("open integration item(s) in the register for " + ", ".join(
                f"{s} ({len(reg[s].get('open_integration') or [])})" for s in open_int))
        h = held.get(rid)
        if h:
            tier_ok[BUILDER_TOP] = tier_ok[DONE] = False
            reasons.insert(0, f"builder hold (per-AT pass, {h.get('blocked_on')}): {h.get('reason')}")
        reached = "NOT_IMPLEMENTED"
        for t in TIERS[1:]:
            if not tier_ok[t]:
                break
            reached = t
        if exec_problems and any("not executed on the candidate" in x for x in reasons):
            reasons += [f"execution evidence: {p}" for p in exec_problems]
        deferral, dwhy = deferral_check(rid, mrow, req["requirement"], mandatory)
        if dwhy:
            reasons.append(dwhy)
        blocked_on = None
        if reached == BUILDER_TOP:
            blocked_on = "REVIEW"            # the builder's full claim; DONE needs the independent verdict
        elif reached != DONE:
            owner = any(reg.get(s, {}).get("class") == "BLOCKED_ON_OWNER" for s in stories)
            blocked_on = ((h or {}).get("blocked_on") or next((b for b in blockers if b in WAITING), None)
                          or ("OWNER" if owner else "CODE"))
        status = reached
        if reached not in (DONE, BUILDER_TOP):
            status = "DEFERRED" if deferral else ("BLOCKED" if blocked_on in WAITING else reached)
            # PART_DEFERRED (owner decision 2, CR-0037): every AT is BUILDER_VALIDATED or is PARTIAL with validly
            # deferred parts whose phase part meets every other BUILDER_VALIDATED check; never DONE, never "passed"
            if not deferral and reached == "EXECUTED" and ats_out and not open_int and not h and part_ok \
                    and any(a_t["deferred_parts"] for a_t in ats_out) \
                    and all(a_t["builder_verdict"] == "PROVES" or a_t["deferred_parts"] for a_t in ats_out):
                status = "PART_DEFERRED"
        verdicts = [a["independent_verdict"] for a in ats_out]
        out.append({
            "requirement": rid, "mc": req["mc"], "mandatory": mandatory, "clause": req["requirement"],
            "stories": stories, "later_phase_stories": [s for s in stories if not s.startswith(f"S{phase}.")],
            "story_status": {s: (reg[s].get("class") if s in reg else "NOT_IN_REGISTER") for s in stories
                             if s.startswith(f"S{phase}.")},
            "status": status, "reached": reached, "blocked_on": blocked_on, "reasons": reasons,
            "deferral": deferral, "acceptance_tests": ats_out, "candidate": candidate,
            "independent_verdict": verdicts if reached == DONE else None})
    return out


def _measured_problem(art: dict, results: dict, root: Path) -> str | None:
    """None when a MEASURED_DATA artefact is the named member (not the test report) of the named artifact of a valid CI
    (or KVM) record of the candidate, whose stored zip hashes to the artifact digest GitHub reported (checked by
    requirement_execution), and the measured file recorded in the map (path, sha256) is byte-identical to it. The
    map names the producing STEP (workflow, artifact, member), never a run: the run comes after the map's commit."""
    import hashlib
    import zipfile
    pb = art.get("produced_by") if isinstance(art.get("produced_by"), dict) else {}
    member = pb.get("member")
    if not isinstance(member, str) or not member:
        return f"measured data {art.get('path')} names no producing artifact member"
    cands = []
    for v in results.values():
        for r in v:
            ci, kv = r.get("ci") or {}, r.get("kvm") or {}
            if r.get("source") == "CI" and pb.get("workflow") == RE.CI_WORKFLOW \
                    and pb.get("artifact_name") == f"test-results-{ci.get('shard')}":
                cands.append(RE._ci_paths(ci.get("run_id"), ci.get("shard"), ci.get("run_attempt")))
            elif r.get("source") == "KVM" and pb.get("workflow") == kv.get("workflow") \
                    and pb.get("artifact_name") == RE.kvm_artifact_name(Path(str(kv.get("workflow"))).stem):
                cands.append((RE.KVM_PROVENANCE, r["junit"]))       # the provenance is not measured data either
    if not cands:
        return (f"measured data {art.get('path')} is not produced by a valid CI/KVM record of the candidate "
                f"(produced_by {pb or None})")
    xml_rel, zip_rel = sorted(set(cands))[-1]
    if member == Path(xml_rel).name or member.startswith("test-results-"):
        return f"measured data {art.get('path')}: the test report is not measured data"
    try:
        with zipfile.ZipFile(root / zip_rel) as zf:
            data = zf.read(member)
    except (OSError, KeyError, zipfile.BadZipFile):
        return f"measured data {art.get('path')}: the producing artifact {zip_rel} holds no member {member}"
    if art.get("path"):
        p = root / str(art["path"])
        if hashlib.sha256(data).hexdigest() != art.get("sha256") or p.is_symlink() or not p.is_file() \
                or RE.sha256(p) != art.get("sha256"):
            return (f"measured data {art.get('path')} is not the member {member} of the producing artifact "
                    "(an unrelated measured file)")
    art["measured_sha256"] = hashlib.sha256(data).hexdigest()        # recorded in the checklist output
    return None


def _where(r: dict) -> str:
    ci, kv = r.get("ci") or {}, r.get("kvm") or {}
    f = r.get("attempt_failure") or {}
    if r.get("source") == "KVM":
        return (f"KVM {kv.get('workflow_name')} run {kv.get('run_id')} attempt {kv.get('run_attempt')}"
                + (f" (job {f.get('job_id')} {f.get('conclusion')}, {f.get('stage') or 'TEST_FAILED'}"
                   + (f" at step '{f['failed_step']}'" if f.get("failed_step") else "")
                   + (f", counted under policy {f['policy']}: {f.get('counted_because')}"
                      if f.get("stage") == "PRECONDITION_FAILED" else "")
                   + ")" if f else ""))
    s = f"CI run {ci.get('run_id')} attempt {ci.get('run_attempt')} shard {ci.get('shard')}"
    if f:
        s += f" (job {f.get('job_id')} {f.get('conclusion')}" + ("; no failing test named in its log: every node of "
                                                                 "that shard counts as failed)" if f.get("unattributed")
                                                                 else ")")
    return s


def _flaky_reason(node: str, recs: list[dict]) -> str | None:
    """CP25-05: a node that failed in one CI (or KVM) execution of the candidate and passed in another is FLAKY, never
    a pass (the candidate's attempt inventories: every run and attempt of ci.yml, or of the cell's KVM workflow, for
    the head SHA)."""
    bad = [r for r in recs if r.get("source") in ("CI", "KVM") and r.get("outcome") in ("failed", "error")]
    good = [r for r in recs if r.get("source") in ("CI", "KVM") and r.get("outcome") == "passed"]
    if not bad:
        return None
    src = "KVM" if all(r.get("source") == "KVM" for r in bad) else "CI"
    where = "; ".join(sorted({_where(r).replace("CI run", "run") for r in bad}))
    if not good:
        return f"{node} failed in {src}: {where}"
    return (f"FLAKY in {src}: {node} failed in {where}, passed in "
            + "; ".join(sorted({_where(r).replace("CI run", "run") for r in good})))


def _assess_at(a: dict, funcs: dict, results: dict, mandatory: bool, *, root: Path | None = None,
               composition_roots=None, requirement: dict | None = None, catalogue: dict | None = None, trust=None,
               trust_why: str | None = None, candidate: str | None = None):
    """Tiers of one AT. The builder tiers end at BUILDER_VALIDATED: builder verdict PROVES, every mapped node passed in
    CI, at least one positive and one negative case each naming a marked assertion (map: {node, scenario, case}) that
    passed in CI (the exact case of a parametrised node) at the required level, the level counted only as far as the
    test composes the production entry (and KVM records for REAL), the production code paths named, and for an
    Analysis AT a measured-data file produced by the candidate's CI/KVM run. INDEPENDENTLY_VERIFIED (DONE) further
    needs the independent verdict of tools/requirement_verdict.py over the current digests."""
    root = ROOT if root is None else root
    if composition_roots is None:
        composition_roots = M.load(MAP).get("composition_roots")
    aid = a["id"]
    reasons: list[str] = []
    blockers: list[str] = [a["blocked_on"]] if a.get("blocked_on") else []   # the reviewed blocker comes first
    nodes = [n["id"] for n in a.get("nodes") or []]
    level_of = {n["id"]: n["level"] for n in a.get("nodes") or []}
    ok = {"TEST_MAPPED": bool(nodes), "EXECUTED_LOCAL": bool(nodes), "EXECUTED": bool(nodes),
          BUILDER_TOP: bool(nodes), DONE: bool(nodes)}
    if not nodes:
        reasons.append(f"{aid}: no executable test mapped (no test function is recorded as proving it)")
    executed, ci_executed, local_only, unexecuted, collected, records = [], [], [], [], [], {}
    rec_keys = ("junit", "junit_sha256", "commit", "tree", "source", "ci_run", "ci", "kvm", "verification")
    for n in nodes:
        if not funcs.get(n.split("[", 1)[0], {}).get("collected"):
            # CP25-06: a KVM cell or a tests/dev/kvm_*.py test runs only in its KVM workflow on the self-hosted KVM
            # runner; only an ingested KVM record (GitHub-attested, like CI) executes it, never a LOCAL or CI record
            kvm_ok, recs = RE.node_result(n, results, "KVM")
            for r in recs:
                if r["source"] == "KVM":
                    records[r["junit"]] = {k: r.get(k) for k in rec_keys}
            if kvm_ok:
                executed.append(n)
                ci_executed.append(n)
                continue
            unexecuted.append(n)
            blockers.append("KVM")
            outs = sorted({r["outcome"] for r in recs if r["source"] == "KVM"})
            reasons.append(f"{aid}: {n} is not collected by the CI test run; it needs {RE.kvm_hint(n)}"
                           + (f"; it did not pass in the KVM records ({', '.join(outs)})" if outs
                              else "; no KVM record of the candidate shows it (not executed)"))
            flaky = _flaky_reason(n, recs)
            if flaky:
                reasons.append(f"{aid}: {flaky}")
            elif not recs:
                # no record names the cell, but the workflow's KVM attempt history may hold failed executions
                k = RE.kvm_node(n)
                wf = k[0] if k else RE.kvm_test_workflow(n)
                fails = [r for r in results.get(f"kvm:{wf}:verdict", []) if r.get("attempt_failure")] if wf else []
                if fails:
                    reasons.append(f"{aid}: {n} failed in KVM: its workflow's attempt history lists "
                                   + "; ".join(sorted({_where(r) for r in fails})) + " and no passing KVM record")
            continue
        collected.append(n)
        passed, recs = RE.node_result(n, results)
        ci_passed, _ = RE.node_result(n, results, "CI")
        for r in recs:
            records[r["junit"]] = {k: r.get(k) for k in rec_keys}
        if passed:
            executed.append(n)
            (ci_executed if ci_passed else local_only).append(n)
        else:
            unexecuted.append(n)
            outs = sorted({r["outcome"] for r in recs})
            reasons.append(f"{aid}: {n} not executed on the candidate" if not recs else
                           f"{aid}: {n} did not pass on the candidate ({', '.join(outs)})")
            flaky = _flaky_reason(n, recs)
            if flaky:
                reasons.append(f"{aid}: {flaky}")
    if unexecuted:
        ok["EXECUTED_LOCAL"] = ok["EXECUTED"] = ok[BUILDER_TOP] = False
    if local_only:
        ok["EXECUTED"] = ok[BUILDER_TOP] = False
        reasons.append(f"{aid}: {len(local_only)} node(s) passed only in LOCAL (builder-attested) records; EXECUTED and "
                       "BUILDER_VALIDATED need the candidate's CI shard reports (tools/requirement_execution.py "
                       "ingest-ci RUN_ID)")
    # level evidence: what each node's test actually composes (CP24-01), not the label
    eff: dict[str, str] = {}
    caps: list[str] = []
    for n in nodes:
        lvl, why = M.effective_level(n, level_of.get(n), funcs, root, composition_roots,
                                     RE.node_result(n, results, "KVM")[0])
        if lvl in ("COMPOSED", "REAL") and not str(n).startswith("kvm:") \
                and any(r.get("source") == "CI" for r in RE.node_result(n, results, "CI")[1]):
            # CP25-03: the static reach must be matched by the CI run's record of a composition-root call (a KVM cell's
            # level comes from its ingested KVM record, CP25-06)
            rwhy = RE.composition_call_problem(n, results, composition_roots, every=False)
            if rwhy:
                lvl, why = "COMPONENT", f"claimed {level_of.get(n)}, capped at COMPONENT: {rwhy}"
        eff[n] = lvl
        if why:
            caps.append(f"{n}: {why}")
    required = a["required_level"]
    provided = max((eff[n] for n in executed if eff[n] in LEVEL_RANK), key=LEVEL_RANK.get, default=None)
    parts, part_problems = deferred_parts_check(str((requirement or {}).get("req_id")), a) \
        if a.get("deferred_parts") else ([], [])
    reasons += [f"{aid}: {x}" for x in part_problems]
    reasons += [f"{aid}: {x['clause_part']}: deferred to {x['milestone']} ({x['cr']}), not tested" for x in parts]
    # the verdict check is applied after every other BUILDER_VALIDATED check (below), so the phase part of a PARTIAL
    # AT with deferred parts is judged by exactly those checks (PHASE_PART)
    not_proves = a.get("builder_verdict") != "PROVES"
    if not_proves:
        reasons.append(f"{aid}: builder verdict {a.get('builder_verdict')}"
                       + (f" ({a['verdict_reason']})" if a.get("verdict_reason")
                          else " (not yet read against the pass condition)"))
    if provided is None or LEVEL_RANK[provided] < LEVEL_RANK[required]:
        ok[BUILDER_TOP] = False
        if executed:
            reasons.append(f"{aid}: evidence provides {provided}, the AT requires {required}")
        if required == "REAL":
            blockers.append("KVM")
    reasons += [f"{aid}: level {c}" for c in caps]
    # scenario-level evidence: named, separately identified assertions that passed in CI (CP24-01)
    ev_errs = M.evidence_errors(a, funcs, root)
    if ev_errs:
        ok[BUILDER_TOP] = False
        reasons += [f"{aid}: evidence: {x}" for x in ev_errs]
    pol_level: dict[str, str | None] = {}
    for pol in ("positive", "negative"):
        cases = M.evidence_entries(a, pol)
        best = None
        for x in cases:
            if not isinstance(x, dict) or not isinstance(x.get("node"), str):
                continue
            node, case = x["node"], x.get("case")
            if x.get("scenario") is None:
                reasons.append(f"{aid}: {pol} case {node}: its assertion is not identified (scenario null)")
                continue
            inst = sorted(k[len(node):] for k in results if k.startswith(node + "["))
            if case is None and inst:
                reasons.append(f"{aid}: {pol} case {node} runs as parametrised cases {inst[:3]} in the records: "
                               "name the case that proves it")
                continue
            target = f"{node}[{case}]" if case is not None else node
            if case is not None and target not in results:
                reasons.append(f"{aid}: {pol} case {target} is not in the candidate's execution results "
                               "(missing parametrised case)")
                continue
            src = "CI" if funcs.get(node.split("[", 1)[0], {}).get("collected") else "KVM"
            if not RE.node_result(target, results, src)[0]:
                reasons.append(f"{aid}: {pol} case {target} did not pass in a {src} record of the candidate")
                continue
            # CP25-03: the marked assertion must have EXECUTED in that node in every CI record (runtime hit record)
            word, sc = M.POLARITY[pol], x["scenario"]
            lines = M.assertions_of(node, funcs, root)[0].get((aid, word, sc), [])
            if len(lines) != 1:
                continue                                    # the evidence error above says why
            hwhy = RE.scenario_hit_problem(target, funcs[node.split("[", 1)[0]]["file"], lines[0], f"{aid}: {word} {sc}",
                                           results, root)
            if hwhy:
                reasons.append(f"{aid}: {pol} case {target} ({sc}): the marked assertion is not proved executed: {hwhy}")
                continue
            lv = eff.get(node)
            if lv in ("COMPOSED", "REAL"):
                cwhy = RE.composition_call_problem(target, results, composition_roots, every=True)
                if cwhy:
                    reasons.append(f"{aid}: {pol} case {target} ({sc}) counts at COMPONENT: {cwhy}")
                    lv = "COMPONENT"
            if lv in LEVEL_RANK and (best is None or LEVEL_RANK[lv] > LEVEL_RANK[best]):
                best = lv
        pol_level[pol] = best
        if not cases:
            ok[BUILDER_TOP] = False
            reasons.append(f"{aid}: no {pol} case mapped" + (" (a mandatory control must show its refusal)"
                                                              if pol == "negative" and mandatory else ""))
        elif best is None or LEVEL_RANK[best] < LEVEL_RANK[required]:
            ok[BUILDER_TOP] = False
            reasons.append(f"{aid}: no identified {pol} assertion passed in CI at the required level {required} "
                           f"(best {best})")
    if not [c for c in a.get("code_paths") or [] if isinstance(c, str)]:
        ok[BUILDER_TOP] = False
        reasons.append(f"{aid}: no production code path named (the verdict binds their digests)")
    measured: list[dict] = []
    if a.get("evidence_kind") == "ANALYSIS":
        measured = [x for x in a.get("artefacts") or [] if isinstance(x, dict) and x.get("kind") == "MEASURED_DATA"]
        measured = [dict(x) for x in measured]
        probs = [_measured_problem(x, results, root) for x in measured]
        if not measured or any(probs):                    # P0B-05: an altered file blocks beside a good one
            ok[BUILDER_TOP] = False
            reasons.append(f"{aid}: an Analysis AT needs a measured data artefact (kind MEASURED_DATA) produced by a "
                           "CI/KVM step of the candidate and digest-bound; a unit test of the calculation is not the "
                           "analysis" + (f" ({'; '.join(p for p in probs if p)})" if measured else ""))
    # PHASE_PART (owner decision 2, CR-0037): a PARTIAL AT whose deferred parts are ALL backed by an APPROVED CR and
    # whose phase part meets every BUILDER_VALIDATED check other than the verdict (CI execution, required level,
    # identified positive and negative assertions at that level, scenario hits, code paths, measured data). The
    # verdict check then keeps the AT below BUILDER_VALIDATED: a deferred part never counts as passed.
    ok["PHASE_PART"] = bool(parts) and not part_problems and a.get("builder_verdict") == "PARTIAL" \
        and a.get("blocked_on") == "PHASE" and ok[BUILDER_TOP]
    if not_proves:
        ok[BUILDER_TOP] = False
    # independent verdict (DONE): never the builder's
    verdict, vwhy, vreq = None, "no requirement context: no verdict checked", None
    if requirement is not None and catalogue is not None and aid in catalogue:
        vreq = V.request(root, requirement["req_id"], a, requirement, catalogue[aid], composition_roots, results,
                         candidate or "")
        if not ok[BUILDER_TOP]:
            vwhy = "the builder evidence does not reach BUILDER_VALIDATED"
        else:
            rec, vwhy = V.stored(root, aid, VERDICT_DIR)
            if rec is not None:
                verdict, vwhy = V.verify_record(rec, vreq, trust, root, candidate or "") if trust else (None, trust_why)
    ok[DONE] = ok[BUILDER_TOP] and verdict is not None
    if ok[BUILDER_TOP] and verdict is None:
        reasons.append(f"{aid}: {vwhy}")
    out = {"id": aid, "method": a.get("method"), "evidence_kind": a.get("evidence_kind"), "required_level": required,
           "provided_level": provided, "claimed_provided_level": a.get("provided_level"),
           "evidence_level": {k: v for k, v in pol_level.items()}, "level_caps": caps,
           "builder_verdict": a.get("builder_verdict"), "verdict_reason": a.get("verdict_reason"),
           "independent_verdict": verdict, "verdict_problem": vwhy if verdict is None else None,
           "verdict_request": vreq, "nodes": nodes, "collected_nodes": collected,
           "positive": M.evidence_entries(a, "positive"), "negative": M.evidence_entries(a, "negative"),
           "executed_nodes": sorted(executed), "ci_executed_nodes": sorted(ci_executed),
           "local_only_nodes": sorted(local_only), "unexecuted_nodes": sorted(unexecuted),
           "execution": sorted(records.values(), key=lambda r: r["junit"]),
           "artefacts": a.get("artefacts") or [], "measured": measured, "code_paths": a.get("code_paths") or [],
           "limitations": a.get("limitations") or [], "blocked_on": a.get("blocked_on"),
           "deferred_parts": parts, "deferred_part_problems": part_problems}
    return out, reasons, ok, blockers


def counts(rows: list[dict]) -> dict:
    def c(sel):
        k = Counter(r["status"] for r in sel)
        d = {s: k.get(s, 0) for s in STATUSES}
        d["DONE"] = d[DONE]
        d["total"] = len(sel)
        d["reached"] = {t: sum(1 for r in sel if TIERS.index(r["reached"]) >= TIERS.index(t)) for t in TIERS}
        return d
    return {"all": c(rows), "mandatory": c([r for r in rows if r["mandatory"]])}


def unmapped_ats(rows: list[dict]) -> list[str]:
    """AT ids with no CI-collected test function mapped (a kvm-only node is mapped but not CI-executable)."""
    out = [a["id"] for r in rows for a in r["acceptance_tests"] if not a["collected_nodes"]]
    return sorted(out + [f"AT-{r['requirement']}" for r in rows if not r["acceptance_tests"]])


def reconcile(rows: list[dict], register: dict) -> list[str]:
    """Rows where the traceability register's story view and this checklist disagree, and why."""
    reg = {r["story"]: r for r in register["rows"]}
    out = []
    for r in rows:
        ready = [s for s in r["story_status"] if reg.get(s, {}).get("class") == "CANDIDATE_READY"
                 and reg[s].get("evidence_readiness") in ("COMPOSED_EVIDENCED", "EXECUTION_EVIDENCED")]
        all_ready = bool(r["story_status"]) and len(ready) == len(r["story_status"])
        if all_ready and r["reached"] not in (BUILDER_TOP, DONE):
            out.append(f"{r['requirement']}: register shows every story CANDIDATE_READY with composed/execution "
                       f"evidence; checklist {r['status']} (reached {r['reached']}): "
                       + ("; ".join(r["reasons"][:2]) or "-"))
        elif r["reached"] in (BUILDER_TOP, DONE) and not all_ready:
            out.append(f"{r['requirement']}: checklist {r['reached']} (its AT evidence) while the register does not show "
                       f"every story ready ({', '.join(f'{s} {c}' for s, c in r['story_status'].items())}); the "
                       "stories' other ledger items stay open in the register")
    return out


def _cell(s: str) -> str:
    return str(s).replace("|", "/").replace("\n", " ")


def render(rows: list[dict], phase: str, execution: dict | None = None, register_drift: list[str] | None = None,
           recon: list[str] | None = None) -> str:
    c = counts(rows)
    fmt = lambda d: ", ".join(f"{s} {d[s]}" for s in STATUSES)  # noqa: E731
    reach = lambda d: ", ".join(f"{t} {d['reached'][t]}" for t in TIERS[1:])  # noqa: E731
    lines = [f"# Phase {phase} requirement checklist (builder view, generated by tools/requirement_checklist.py)", "",
             "Mapping: candidates/integration/phase1-requirement-map.json (explicit, versioned, hand-checked; no "
             "grep of AT mentions). Execution: JUnit reports bound to the candidate commit/tree and digest "
             "(tools/requirement_execution.py). Only CI records (GitHub Actions shard artifacts, digest-checked by "
             "ingest-ci) make a row EXECUTED or BUILDER_VALIDATED; LOCAL builder runs reach at most EXECUTED_LOCAL. "
             "BUILDER_VALIDATED is the builder's claim (named positive/negative assertions, composed level, CI "
             "results). DONE = INDEPENDENTLY_VERIFIED: a VERIFIED verdict signed by a register INDEPENDENT_VERIFIER or "
             "OWNER_APPROVER key over the current digests (tools/requirement_verdict.py); the builder never writes "
             "one. No row is ACCEPTED here.", "",
             "## Counts", "",
             f"All {c['all']['total']} phase {phase} requirements: {fmt(c['all'])}. DONE (= INDEPENDENTLY_VERIFIED) {c['all']['DONE']}.",
             f"Mandatory-control (MC = Yes) {c['mandatory']['total']}: {fmt(c['mandatory'])}. "
             f"DONE {c['mandatory']['DONE']}.",
             f"Rows that reached at least each tier (all): {reach(c['all'])}.",
             f"Rows that reached at least each tier (mandatory): {reach(c['mandatory'])}.", "",
             "Not-DONE rows by blocked_on (all): " + ", ".join(f"{k} {v}" for k, v in sorted(Counter(
                 r["blocked_on"] for r in rows if r["status"] != DONE).items())) + ". CODE rows are builder "
             "work; KVM, OWNER, CR, PHASE and REVIEW rows wait on a workflow run, the owner, a CR, a later phase or "
             "the reviewer.", "",
             "Builder verdicts per AT (each read against the pass condition and the required level; PARTIAL and "
             "DOES_NOT_PROVE give the reason): " + ", ".join(
                 f"{k} {v}" for k, v in sorted(Counter(a["builder_verdict"] for r in rows
                                                       for a in r["acceptance_tests"]).items())) + ".", ""]
    if execution:
        lines += ["## Execution provenance", "",
                  f"Candidate commit {execution['candidate']} (the code commit the execution records bind); "
                  f"checked at {execution.get('checked_at', execution['candidate'])}.", ""]
        by = execution.get("records_by_source") or {}
        lines += [f"Records: CI {by.get('CI', 0)}, KVM {by.get('KVM', 0)}, LOCAL {by.get('LOCAL', 0)}. A KVM record is "
                  "the kvm-results artifact of a KVM workflow run of the candidate on the self-hosted KVM runner "
                  "(`tools/requirement_execution.py ingest-kvm RUN_ID`, digest-checked like CI; "
                  f"\"{RE.KVM_VERIFY_NOTE}\"). A LOCAL record is the builder's own "
                  "run (builder-attested: it can give EXECUTED_LOCAL, never EXECUTED or BUILDER_VALIDATED). A CI record is a "
                  "GitHub Actions shard artifact test-results-N of the candidate commit, downloaded by "
                  "`tools/requirement_execution.py ingest-ci RUN_ID` and checked against the artifact digest GitHub "
                  "reports; this report re-checks it offline only, so each is marked "
                  f"\"{RE.CI_VERIFY_NOTE}\".", ""]
        lines += ["| JUnit | Source | Commit | Tree | SHA-256 | Nodes passed / recorded |", "|---|---|---|---|---|---|"]
        for r in execution["records"]:
            ci, kv = r.get("ci") or {}, r.get("kvm") or {}
            src = (f"CI run {ci.get('run_id')} attempt {ci.get('run_attempt')}, artifact {ci.get('artifact_name')} "
                   f"{ci.get('artifact_id')} {str(ci.get('artifact_digest'))[:23]}; {RE.CI_VERIFY_NOTE}"
                   if r["source"] == "CI" else
                   f"KVM {kv.get('workflow_name')} run {kv.get('run_id')} attempt {kv.get('run_attempt')} job "
                   f"{kv.get('job_name')} on {kv.get('runner_name')} ({kv.get('runner_class')}), artifact "
                   f"{kv.get('artifact_name')} {kv.get('artifact_id')} {str(kv.get('artifact_digest'))[:23]}; "
                   f"{RE.KVM_VERIFY_NOTE}" if r["source"] == "KVM" else
                   "LOCAL (builder-attested)" if r["source"] == "LOCAL" else r["source"])
            lines.append(f"| {r['junit']} | {_cell(src)} | {r['commit'][:12]} | {r['tree'][:12]} | {r['sha256'][:16]} | "
                         f"{r['passed']} / {r['recorded']} |")
        for p in execution.get("problems") or []:
            lines.append(f"* not counted: {_cell(p)}")
        lines.append("")
        lines += ["## CI attempt history", "",
                  "Every run and attempt of the CI workflow for the candidate's head SHA, as the GitHub API lists it "
                  "(tools/requirement_execution.py ingest-ci records it; verify-ci re-fetches it). A node that failed "
                  "in any attempt and passed in another is FLAKY and never counts as a pass.", ""]
        invs = execution.get("ci_inventories") or []
        if not invs:
            lines.append("* no attempt inventory recorded: no CI record counts")
        for inv in invs:
            lines.append(f"Head {inv.get('head_sha')} (inventory {str(inv.get('digest'))[:23]}):")
            for run in inv.get("runs") or []:
                if run.get("excluded"):
                    lines.append(f"* run {run.get('run_id')}: excluded ({_cell(run['excluded'])})")
                    continue
                for at in run.get("attempts") or []:
                    sh = ", ".join(f"shard {x.get('shard')} {x.get('conclusion')}"
                                   + (f" (carried from attempt {x['carried_from']})" if x.get("carried_from") else "")
                                   + (f" failing {', '.join(x['failed_nodes'])}" if x.get("failed_nodes") else
                                      " (no failing test named)" if x.get("carried_from") is None
                                      and x.get("conclusion") != "success" else "")
                                   for x in at.get("shards") or [])
                    lines.append(f"* run {run.get('run_id')} attempt {at.get('attempt')}: {at.get('conclusion')}: "
                                 f"{_cell(sh) or 'no shard jobs'}")
        allow, allow_why = RE.kvm_precondition_allow_list()
        allow_ok = allow is not None
        lines += ["", "## KVM attempt history", "",
                  "Every run and attempt of each KVM workflow with KVM evidence for the candidate's head SHA, as the "
                  "GitHub API lists it (tools/requirement_execution.py ingest-kvm records it; verify-ci re-fetches it). "
                  "A failed attempt or run makes every cell of that workflow fail (FLAKY next to a passing run; "
                  f"except a {RE.KVM_PRECONDITION_CR} exclusion, below); a "
                  "cancelled or skipped job is listed and is not a failure (nor a pass). Each execution carries its "
                  "stage from the job's GitHub step list: SUCCESS, CANCELLED, PRECONDITION_FAILED (a step before the "
                  "workflow's first test step failed and no test step ran, e.g. the separation canary) or TEST_FAILED "
                  "(any other failure, also when the steps cannot show it was pre-test). KVM precondition policy "
                  f"{RE.KVM_PRECONDITION_POLICY}: "
                  + (f"({RE.KVM_PRECONDITION_CR}, owner-approved 2026-12-21) a failed execution is EXCLUDED - listed "
                     "here, not counted against the cells - only when its GitHub step list shows exactly one failed "
                     f"step, one of the {RE.KVM_PRECONDITION_CR} allow-listed pre-test steps of that workflow "
                     "(separation canary, provenance, host prerequisites, pinned Firecracker and kernel, rootfs and "
                     "images), with no test step run; every other failure counts against every cell of the workflow "
                     f"for that SHA (FLAKY next to a pass). {RE.KVM_PRECONDITION_CR} allow-list "
                     + ("sha256 " + RE.KVM_PRECONDITION_OVERLAY_SHA256[:16] + "." if allow_ok else
                        f"REFUSED ({allow_why}): nothing is excluded (fail closed).")
                     if RE.KVM_PRECONDITION_POLICY == "A" else
                     "every failed execution, PRECONDITION_FAILED included, counts against every cell of the workflow "
                     "for that SHA; a later green run of the same SHA does not make the history clean (policy B)."), ""]
        kinvs = execution.get("kvm_inventories") or []
        if not kinvs:
            lines.append("* no KVM attempt inventory recorded: no KVM record counts")
        for inv in kinvs:
            lines.append(f"Workflow {inv.get('workflow')} head {inv.get('head_sha')} (inventory "
                         f"{str(inv.get('digest'))[:23]}):")
            for run in inv.get("runs") or []:
                if run.get("excluded"):
                    lines.append(f"* run {run.get('run_id')}: excluded ({_cell(run['excluded'])})")
                    continue
                for at in run.get("attempts") or []:
                    js = []
                    wfn = Path(str(inv.get("workflow"))).stem
                    for x in at.get("jobs") or []:
                        out = RE.kvm_outcome(x.get("conclusion"))
                        stage, step = RE.kvm_stage(wfn, x)
                        what = (f"{stage} at step '{step}'" if step else stage)
                        excl, why = RE.kvm_precondition_decision(wfn, at, x) if out == "failed" else (None, "")
                        js.append(f"job {x.get('job_name')} {x.get('job_id')} {x.get('conclusion')} [{what}]"
                                  + (f" (carried from attempt {x['carried_from']})" if x.get("carried_from") else
                                     (" (failed before any test step ran, at an allow-listed pre-test step; listed, "
                                      f"not counted against the cells: {excl['cr']}, policy {excl['policy']}, "
                                      f"allow-list {excl['allow_list_sha256'][:23]})") if excl else
                                     (" (failed before any test step ran; counts against the workflow's cells: "
                                      f"{why})") if stage == "PRECONDITION_FAILED" else
                                     " (failed: the workflow's cells failed in this attempt)" if out == "failed" else
                                     " (cancelled: not a failure, not a pass)" if out == "cancelled" else ""))
                    if not js:
                        out = RE.kvm_outcome(at.get("conclusion"))
                        stage = RE.kvm_attempt_stage(at.get("conclusion"), [])
                        why = RE.kvm_precondition_decision(wfn, at, None)[1]
                        js.append(f"no KVM job ran [{stage}]"
                                  + ((" (failed before its KVM job started; counts against the workflow's cells: "
                                      f"{why})")
                                     if out == "failed" and at.get("conclusion") != "success" else
                                     " (cancelled: not a failure, not a pass)" if out == "cancelled" else ""))
                    lines.append(f"* run {run.get('run_id')} attempt {at.get('attempt')}: {at.get('conclusion')}: "
                                 f"{_cell(', '.join(js))}")
        flaky = execution.get("flaky") or {}
        lines += ["", f"FLAKY nodes: {len(flaky)}" + (":" if flaky else ".")]
        lines += [f"* `{n}`: {_cell(v)}" for n, v in sorted(flaky.items())]
        lines.append("")
    lines += ["## Gaps (mandatory first)", ""]
    gaps = sorted((r for r in rows if r["status"] != DONE), key=lambda r: (not r["mandatory"], r["requirement"]))
    for i, r in enumerate(gaps, 1):
        lines.append(f"{i}. **{r['requirement']}** (MC {r['mc']}) {r['status']}, reached {r['reached']}, blocked on "
                     f"{r['blocked_on']}: " + _cell("; ".join(r["reasons"][:4]) or "-"))
    un = unmapped_ats(rows)
    lines += ["", f"### AT ids not mapped to a CI-executable test function: {len(un)}", "", ", ".join(un) or "none", ""]
    lines += ["## Requirement-by-requirement evidence", "",
              "| Requirement | MC | Status | Reached | Blocked on | AT | Kind | Required / provided level | Builder "
              "verdict | Independent verdict | Positive / negative cases (assertion identified) / executed / mapped "
              "nodes | Nodes |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    ident = lambda cs: sum(1 for c in cs if isinstance(c, dict) and c.get("scenario"))  # noqa: E731
    for r in rows:
        for a in r["acceptance_tests"] or [{"id": "-", "evidence_kind": "-", "required_level": "-",
                                             "provided_level": "-", "builder_verdict": "-", "positive": [],
                                             "negative": [], "executed_nodes": [], "nodes": [],
                                             "independent_verdict": None}]:
            iv = a.get("independent_verdict")
            lines.append(f"| {r['requirement']} | {r['mc']} | {r['status']} | {r['reached']} | {r['blocked_on'] or '-'} | "
                         f"{a['id']} | {a['evidence_kind']} | {a['required_level']} / {a['provided_level'] or '-'} | "
                         f"{a['builder_verdict']} | {(iv['verdict'] + ' ' + iv['identity']) if iv else '-'} | "
                         f"{len(a['positive'])} ({ident(a['positive'])}) / {len(a['negative'])} "
                         f"({ident(a['negative'])}) / {len(a['executed_nodes'])} / {len(a['nodes'])} | "
                         + "<br>".join(f"`{n}`" for n in a["nodes"]) + " |")
    lines += ["", "## Reconciliation with the traceability register (tools/traceability_register.py)", ""]
    if register_drift is not None:
        lines += (["The stored register JSON equals a fresh tools/traceability_register.py build (class and readiness "
                   "of every story)."] if not register_drift else
                  ["The stored register JSON differs from a fresh build for: " + ", ".join(register_drift)]) + [""]
    lines += ["The register describes stories (ledger status, evidence kinds); this checklist describes requirements "
              "through their frozen AT. The previous checklist counted a requirement DONE when its stories were "
              "CANDIDATE_READY with composed/execution evidence and its AT id appeared anywhere under tests/. "
              f"Disagreements ({len(recon or [])}):", ""]
    lines += [f"* {_cell(x)}" for x in (recon or [])] or ["* none"]
    return "\n".join(lines) + "\n"


def execution_summary() -> dict:
    d = json.loads(EXECUTION.read_text(encoding="utf-8")) if EXECUTION.is_file() else {"records": []}
    results, problems, cand = RE.verify(ROOT, EXECUTION)
    flaky = {n: _flaky_reason(n, v["failed"] + v["passed"]) for n, v in RE.flaky_nodes(results).items()}
    recs = [{"junit": r["junit"], "source": r["source"], "ci_run": r.get("ci_run"), "commit": r["commit"],
             "tree": r["tree"], "sha256": r["sha256"], "recorded": len(r["nodes"]),
             "passed": sum(1 for v in r["nodes"].values() if v == "passed"),
             "ci": {k: v for k, v in (r.get("ci") or {}).items() if k != "nodes"} or None,
             "kvm": {k: v for k, v in (r.get("kvm") or {}).items() if k != "members"} or None,
             "verification": {"CI": RE.CI_VERIFY_NOTE, "KVM": RE.KVM_VERIFY_NOTE}.get(r["source"],
                                                                                    "LOCAL (builder-attested)")}
            for r in d.get("records") or []]
    invs = [i for i in d.get("ci_inventories") or [] if isinstance(i, dict)]
    kinvs = [i for i in d.get("kvm_inventories") or [] if isinstance(i, dict)]
    # checkpoint 27 review: `candidate` names the CODE commit the execution records bind (the commit CI and KVM ran
    # on), not the hand-off commit the checklist is regenerated at (which may differ only in the checklist outputs and
    # hand-off documents; RE.verify checks that). `checked_at` is that HEAD. Records on more than one commit (or none):
    # no single code candidate, so `candidate` stays the HEAD and `code_commits` lists them.
    code = sorted({r["commit"] for r in recs if isinstance(r.get("commit"), str) and r["commit"]})
    return {"candidate": code[0] if len(code) == 1 else cand, "checked_at": cand, "code_commits": code,
            "records": recs, "problems": problems,
            "ci_inventories": invs, "kvm_inventories": kinvs, "flaky": flaky,
            "records_by_source": dict(Counter(r["source"] for r in recs)),
            "local_only": bool(recs) and all(r["source"] == "LOCAL" for r in recs)}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", default="1")
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    rows = checklist(a.phase)
    import traceability_register as TR
    stored = json.loads(REGISTER.read_text(encoding="utf-8"))
    fresh = TR.build()
    key = lambda reg: {r["story"]: (r["class"], r["evidence_readiness"]) for r in reg["rows"]}  # noqa: E731
    drift = sorted(s for s in set(key(stored)) | set(key(fresh)) if key(stored).get(s) != key(fresh).get(s))
    recon = reconcile(rows, stored)
    ex = execution_summary()
    out = Path(a.out) if a.out else ROOT / f"candidates/integration/phase{a.phase}-requirement-checklist"
    out.with_suffix(".json").write_text(json.dumps({
        "format": "asmh-requirement-checklist/2", "phase": a.phase, "mapping_version": M.load(MAP).get("version"),
        "candidate": ex["candidate"], "counts": counts(rows), "execution": ex, "register_drift": drift,
        "unmapped_acceptance_tests": unmapped_ats(rows), "reconciliation": recon, "rows": rows}, indent=1) + "\n",
        encoding="utf-8")
    out.with_suffix(".md").write_text(render(rows, a.phase, ex, drift, recon), encoding="utf-8")
    c = counts(rows)
    print(json.dumps({k: {s: c[k][s] for s in STATUSES + ("DONE", "total")} for k in c}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
