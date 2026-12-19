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
                   stored artifact zip, report and record agree; `requirement_execution.py verify-ci` re-asks GitHub)
  VALIDATED        executed in CI, and for every AT: builder verdict PROVES, the level the CI-passed nodes provide is at least
                   the level the AT requires (COMPONENT < COMPOSED < REAL), a positive and a negative case passed, an
                   Analysis AT has its measured-data artefact; no builder hold and no story with an open integration
                   item in the register. DONE in the counts = VALIDATED.
Status = the tier reached, except BLOCKED (with blocked_on KVM, OWNER, CR, PHASE or REVIEW: the next step is not the
builder's) and DEFERRED (an exact APPROVED CR names the requirement, its clause, the owner authorization and the
milestone; a draft never qualifies; a mandatory-control row is never deferred here). ACCEPTED is never set: independent
acceptance is the reviewer's and the owner's.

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

ROOT = Path(__file__).resolve().parents[1]
RTM = ROOT / "design/baseline/07-rtm.csv"
AT_CATALOGUE = ROOT / "design/baseline/09-acceptance-tests.md"
BACKLOG = ROOT / "design/baseline/tools/source-data/backlog.yaml"
REGISTER = ROOT / "candidates/integration/phase1-traceability-register.json"
OPEN = ROOT / "candidates/integration/phase1-requirement-open.json"
MAP = ROOT / "candidates/integration/phase1-requirement-map.json"
EXECUTION = ROOT / "candidates/integration/phase1-requirement-execution.json"
CR_DIR = ROOT / "governance/change-requests"

TIERS = ("NOT_IMPLEMENTED", "IMPLEMENTED", "TEST_MAPPED", "EXECUTED_LOCAL", "EXECUTED", "VALIDATED")
STATUSES = TIERS + ("BLOCKED", "DEFERRED")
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
        for a in (mrow.get("acceptance_tests") or []) if not other_errs else []:
            a_out, a_reasons, a_tiers, a_block = _assess_at(a, funcs, results, mandatory)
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
            tier_ok["VALIDATED"] = False
            reasons.append("open integration item(s) in the register for " + ", ".join(
                f"{s} ({len(reg[s].get('open_integration') or [])})" for s in open_int))
        h = held.get(rid)
        if h:
            tier_ok["VALIDATED"] = False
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
        if reached != "VALIDATED":
            owner = any(reg.get(s, {}).get("class") == "BLOCKED_ON_OWNER" for s in stories)
            blocked_on = ((h or {}).get("blocked_on") or next((b for b in blockers if b in WAITING), None)
                          or ("OWNER" if owner else "CODE"))
        status = reached
        if reached != "VALIDATED":
            status = "DEFERRED" if deferral else ("BLOCKED" if blocked_on in WAITING else reached)
        out.append({
            "requirement": rid, "mc": req["mc"], "mandatory": mandatory, "clause": req["requirement"],
            "stories": stories, "later_phase_stories": [s for s in stories if not s.startswith(f"S{phase}.")],
            "story_status": {s: (reg[s].get("class") if s in reg else "NOT_IN_REGISTER") for s in stories
                             if s.startswith(f"S{phase}.")},
            "status": status, "reached": reached, "blocked_on": blocked_on, "reasons": reasons,
            "deferral": deferral, "acceptance_tests": ats_out, "candidate": candidate,
            "independent_verdict": None})
    return out


def _assess_at(a: dict, funcs: dict, results: dict, mandatory: bool):
    aid = a["id"]
    reasons: list[str] = []
    blockers: list[str] = [a["blocked_on"]] if a.get("blocked_on") else []   # the reviewed blocker comes first
    nodes = [n["id"] for n in a.get("nodes") or []]
    level_of = {n["id"]: n["level"] for n in a.get("nodes") or []}
    ok = {"TEST_MAPPED": bool(nodes), "EXECUTED_LOCAL": bool(nodes), "EXECUTED": bool(nodes),
          "VALIDATED": bool(nodes)}
    if not nodes:
        reasons.append(f"{aid}: no executable test mapped (no test function is recorded as proving it)")
    executed, ci_executed, local_only, unexecuted, collected, records = [], [], [], [], [], {}
    for n in nodes:
        if not funcs.get(n.split("[", 1)[0], {}).get("collected"):
            unexecuted.append(n)
            reasons.append(f"{aid}: {n} is not collected by the CI test run (it needs its own workflow run, "
                           "e.g. kvm-*); not executed")
            continue
        collected.append(n)
        passed, recs = RE.node_result(n, results)
        ci_passed, _ = RE.node_result(n, results, "CI")
        for r in recs:
            records[r["junit"]] = {k: r[k] for k in ("junit", "junit_sha256", "commit", "tree", "source", "ci_run",
                                                     "ci", "verification")}
        if passed:
            executed.append(n)
            (ci_executed if ci_passed else local_only).append(n)
        else:
            unexecuted.append(n)
            outs = sorted({r["outcome"] for r in recs})
            reasons.append(f"{aid}: {n} not executed on the candidate" if not recs else
                           f"{aid}: {n} did not pass on the candidate ({', '.join(outs)})")
    if unexecuted:
        ok["EXECUTED_LOCAL"] = ok["EXECUTED"] = ok["VALIDATED"] = False
    if local_only:
        ok["EXECUTED"] = ok["VALIDATED"] = False
        reasons.append(f"{aid}: {len(local_only)} node(s) passed only in LOCAL (builder-attested) records; EXECUTED and "
                       "VALIDATED need the candidate's CI shard reports (tools/requirement_execution.py ingest-ci "
                       "RUN_ID)")
    provided = max((level_of[n] for n in executed), key=LEVEL_RANK.get, default=None)
    provided_ci = max((level_of[n] for n in ci_executed), key=LEVEL_RANK.get, default=None)
    if provided_ci is None or LEVEL_RANK[provided_ci] < LEVEL_RANK[a["required_level"]]:
        ok["VALIDATED"] = False
    required = a["required_level"]
    if a.get("builder_verdict") != "PROVES":
        ok["VALIDATED"] = False
        reasons.append(f"{aid}: builder verdict {a.get('builder_verdict')}"
                       + (f" ({a['verdict_reason']})" if a.get("verdict_reason")
                          else " (not yet read against the pass condition)"))
    if provided is None or LEVEL_RANK[provided] < LEVEL_RANK[required]:
        ok["VALIDATED"] = False
        if executed:
            reasons.append(f"{aid}: evidence provides {provided}, the AT requires {required}")
        if required == "REAL":
            blockers.append("KVM")
    for pol in ("positive", "negative"):
        cases = a.get(pol) or []
        if not cases:
            ok["VALIDATED"] = False
            reasons.append(f"{aid}: no {pol} case mapped" + (" (a mandatory control must show its refusal)"
                                                              if pol == "negative" and mandatory else ""))
        elif any(c not in ci_executed for c in cases):
            ok["VALIDATED"] = False
    if a.get("evidence_kind") == "ANALYSIS":
        measured = [x for x in a.get("artefacts") or [] if x.get("kind") == "MEASURED_DATA" and x.get("sha256")]
        if not measured:
            ok["VALIDATED"] = False
            reasons.append(f"{aid}: an Analysis AT needs a measured data artefact (kind MEASURED_DATA, digest-bound); "
                           "a unit test of the calculation is not the analysis")
    out = {"id": aid, "method": a.get("method"), "evidence_kind": a.get("evidence_kind"), "required_level": required,
           "provided_level": provided, "claimed_provided_level": a.get("provided_level"),
           "builder_verdict": a.get("builder_verdict"), "verdict_reason": a.get("verdict_reason"),
           "independent_verdict": None, "nodes": nodes, "collected_nodes": collected,
           "positive": a.get("positive") or [], "negative": a.get("negative") or [],
           "executed_nodes": sorted(executed), "ci_executed_nodes": sorted(ci_executed),
           "local_only_nodes": sorted(local_only), "unexecuted_nodes": sorted(unexecuted),
           "execution": sorted(records.values(), key=lambda r: r["junit"]),
           "artefacts": a.get("artefacts") or [], "code_paths": a.get("code_paths") or [],
           "limitations": a.get("limitations") or [], "blocked_on": a.get("blocked_on")}
    return out, reasons, ok, blockers


def counts(rows: list[dict]) -> dict:
    def c(sel):
        k = Counter(r["status"] for r in sel)
        d = {s: k.get(s, 0) for s in STATUSES}
        d["DONE"] = d["VALIDATED"]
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
        if all_ready and r["status"] != "VALIDATED":
            out.append(f"{r['requirement']}: register shows every story CANDIDATE_READY with composed/execution "
                       f"evidence; checklist {r['status']} (reached {r['reached']}): "
                       + ("; ".join(r["reasons"][:2]) or "-"))
        elif r["status"] == "VALIDATED" and not all_ready:
            out.append(f"{r['requirement']}: checklist VALIDATED (its AT evidence) while the register does not show "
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
             "ingest-ci) make a row EXECUTED or VALIDATED; LOCAL builder runs reach at most EXECUTED_LOCAL. DONE = "
             "VALIDATED (builder view). Independent acceptance is separate: no row is ACCEPTED here.", "",
             "## Counts", "",
             f"All {c['all']['total']} phase {phase} requirements: {fmt(c['all'])}. DONE (= VALIDATED) {c['all']['DONE']}.",
             f"Mandatory-control (MC = Yes) {c['mandatory']['total']}: {fmt(c['mandatory'])}. "
             f"DONE {c['mandatory']['DONE']}.",
             f"Rows that reached at least each tier (all): {reach(c['all'])}.",
             f"Rows that reached at least each tier (mandatory): {reach(c['mandatory'])}.", "",
             "Not-DONE rows by blocked_on (all): " + ", ".join(f"{k} {v}" for k, v in sorted(Counter(
                 r["blocked_on"] for r in rows if r["status"] != "VALIDATED").items())) + ". CODE rows are builder "
             "work; KVM, OWNER, CR, PHASE and REVIEW rows wait on a workflow run, the owner, a CR, a later phase or "
             "the reviewer.", "",
             "Builder verdicts per AT (each read against the pass condition and the required level; PARTIAL and "
             "DOES_NOT_PROVE give the reason): " + ", ".join(
                 f"{k} {v}" for k, v in sorted(Counter(a["builder_verdict"] for r in rows
                                                       for a in r["acceptance_tests"]).items())) + ".", ""]
    if execution:
        lines += ["## Execution provenance", "", f"Candidate commit {execution['candidate']}.", ""]
        by = execution.get("records_by_source") or {}
        lines += [f"Records: CI {by.get('CI', 0)}, LOCAL {by.get('LOCAL', 0)}. A LOCAL record is the builder's own "
                  "run (builder-attested: it can give EXECUTED_LOCAL, never EXECUTED or VALIDATED). A CI record is a "
                  "GitHub Actions shard artifact test-results-N of the candidate commit, downloaded by "
                  "`tools/requirement_execution.py ingest-ci RUN_ID` and checked against the artifact digest GitHub "
                  "reports; this report re-checks it offline only, so each is marked "
                  f"\"{RE.CI_VERIFY_NOTE}\".", ""]
        lines += ["| JUnit | Source | Commit | Tree | SHA-256 | Nodes passed / recorded |", "|---|---|---|---|---|---|"]
        for r in execution["records"]:
            ci = r.get("ci") or {}
            src = (f"CI run {ci.get('run_id')} attempt {ci.get('run_attempt')}, artifact {ci.get('artifact_name')} "
                   f"{ci.get('artifact_id')} {str(ci.get('artifact_digest'))[:23]}; {RE.CI_VERIFY_NOTE}"
                   if r["source"] == "CI" else "LOCAL (builder-attested)" if r["source"] == "LOCAL" else r["source"])
            lines.append(f"| {r['junit']} | {_cell(src)} | {r['commit'][:12]} | {r['tree'][:12]} | {r['sha256'][:16]} | "
                         f"{r['passed']} / {r['recorded']} |")
        for p in execution.get("problems") or []:
            lines.append(f"* not counted: {_cell(p)}")
        lines.append("")
    lines += ["## Gaps (mandatory first)", ""]
    gaps = sorted((r for r in rows if r["status"] != "VALIDATED"), key=lambda r: (not r["mandatory"], r["requirement"]))
    for i, r in enumerate(gaps, 1):
        lines.append(f"{i}. **{r['requirement']}** (MC {r['mc']}) {r['status']}, reached {r['reached']}, blocked on "
                     f"{r['blocked_on']}: " + _cell("; ".join(r["reasons"][:4]) or "-"))
    un = unmapped_ats(rows)
    lines += ["", f"### AT ids not mapped to a CI-executable test function: {len(un)}", "", ", ".join(un) or "none", ""]
    lines += ["## Requirement-by-requirement evidence", "",
              "| Requirement | MC | Status | Reached | Blocked on | AT | Kind | Required / provided level | Builder "
              "verdict | Positive / negative / executed / mapped nodes | Nodes |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        for a in r["acceptance_tests"] or [{"id": "-", "evidence_kind": "-", "required_level": "-",
                                             "provided_level": "-", "builder_verdict": "-", "positive": [],
                                             "negative": [], "executed_nodes": [], "nodes": []}]:
            lines.append(f"| {r['requirement']} | {r['mc']} | {r['status']} | {r['reached']} | {r['blocked_on'] or '-'} | "
                         f"{a['id']} | {a['evidence_kind']} | {a['required_level']} / {a['provided_level'] or '-'} | "
                         f"{a['builder_verdict']} | {len(a['positive'])} / {len(a['negative'])} / "
                         f"{len(a['executed_nodes'])} / {len(a['nodes'])} | "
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
    _, problems, cand = RE.verify(ROOT, EXECUTION)
    recs = [{"junit": r["junit"], "source": r["source"], "ci_run": r.get("ci_run"), "commit": r["commit"],
             "tree": r["tree"], "sha256": r["sha256"], "recorded": len(r["nodes"]),
             "passed": sum(1 for v in r["nodes"].values() if v == "passed"),
             "ci": {k: v for k, v in (r.get("ci") or {}).items() if k != "nodes"} or None,
             "verification": RE.CI_VERIFY_NOTE if r["source"] == "CI" else "LOCAL (builder-attested)"}
            for r in d.get("records") or []]
    return {"candidate": cand, "records": recs, "problems": problems,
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
