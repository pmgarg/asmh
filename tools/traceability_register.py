#!/usr/bin/env python3
"""Phase 1 traceability register (checkpoint 17 review section 10): for every phase 1 story of the frozen backlog,
the requirement, design behaviour (HLD/LLD components), contracts, implementation, production call path, tests and
evidence status, generated from the frozen baseline (design/baseline/tools/source-data/backlog.yaml,
design/baseline/07-rtm.csv) and the implementation ledger (governance/implementation-ledger.json). Nothing here is
hand-entered: a gap in the ledger shows as a gap.

Classes (the review's): CANDIDATE_READY, IMPLEMENTED_CONNECTED (IMPLEMENTED with integrated evidence and no open
integration item), IMPLEMENTED_NOT_COMPOSED (IMPLEMENTED, component evidence or an open integration item), UNVERIFIED
(IMPLEMENTED with no CI run recorded for its candidate), INCOMPLETE (IN_PROGRESS / NOT_STARTED) and
BLOCKED_ON_OWNER (incomplete, and its ledger entry says `blocked_on: OWNER`; a note that only names an owner
prerequisite stays INCOMPLETE, because implementation work may also be open: checkpoint 18 review CP18-08 on S1.15.1).
No story is ACCEPTED here: acceptance is the owner's, after independent review.

Evidence readiness (CP18-08), kept apart from the class: the kinds of evidence recorded for the story, never merged
into one level: COMPONENT (its own tests), CONTRACT (tests pinning a frozen contract: K1-K6 conformance, parity,
schemas), COMPOSED (ControlPlane tests on the production call path), RUNTIME (tests that launch the real runtime or
sandbox in CI) and EXECUTION (a recorded KVM or real-model workflow run). Readiness: OPEN_INTEGRATION whenever a
mandatory integration item is open (whatever else is recorded: never concealed), else EXECUTION_EVIDENCED (composed and
an execution run), COMPOSED_EVIDENCED, COMPONENT_ONLY or NO_EVIDENCE.

Builder holds (checkpoint 23; candidates/integration/traceability-holds.json): the ledger is a protected governance
file that only the owner's workflow changes. Until it does, a builder hold can only LOWER what the register shows for a
story: it adds an open integration item (readiness OPEN_INTEGRATION) and, with `reopen: true`, classifies the story as
INCOMPLETE whatever the ledger status says. It never raises a class or a readiness, never removes a ledger item, and a
hold on a story outside the phase 1 backlog fails --check. Each hold names its source (review, owner decision) and the
ledger edit the owner is asked to make.

  python tools/traceability_register.py [--out-dir candidates/integration]   # writes .md and .json
  python tools/traceability_register.py --check                               # exit 1 if a story is missing
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
BACKLOG = ROOT / "design/baseline/tools/source-data/backlog.yaml"
RTM = ROOT / "design/baseline/07-rtm.csv"
LEDGER = ROOT / "governance/implementation-ledger.json"
HOLDS = ROOT / "candidates/integration/traceability-holds.json"
OWNER_WORDS = ("owner", "held-out", "held out", "key ceremony", "z6", "sealed-2")


def backlog_stories(phase: int = 1) -> list[dict]:
    d = yaml.safe_load(BACKLOG.read_text(encoding="utf-8"))
    out = []
    for ph in d["phases"]:
        for ep in ph.get("epics") or []:
            for s in ep.get("stories") or []:
                if str(s["id"]).startswith(f"S{phase}."):
                    out.append({**s, "epic": ep.get("id"), "epic_title": ep.get("title")})
    return out


def rtm() -> dict[str, dict]:
    with RTM.open(encoding="utf-8") as f:
        return {r["req_id"]: r for r in csv.DictReader(f)}


def _open_items(pending) -> list[str]:
    out = []
    for x in pending or []:
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict) and not x.get("exercised"):
            out.append(str(x.get("item")))
    return out


def classify(e: dict) -> tuple[str, list[str]]:
    status = e.get("status")
    why: list[str] = []
    text = " ".join(str(e.get(k) or "") for k in ("note", "limitations")).lower() + " " + \
        json.dumps(e.get("candidate") or {}).lower()
    if status == "ACCEPTED":
        return "ACCEPTED", ["accepted by the owner"]
    if status in ("IN_PROGRESS", "NOT_STARTED", None):
        later = [w for w in ("phase 2", "phase 3", "phase 4") if w in text]
        if later:
            return "INCOMPLETE", [f"ledger status {status}; depends on a {later[0]} capability (read the note)"]
        if e.get("blocked_on") == "OWNER":
            return "BLOCKED_ON_OWNER", ["incomplete; the ledger records blocked_on OWNER"]
        if any(w in text for w in OWNER_WORDS):
            return "INCOMPLETE", [f"ledger status {status}; the note names an owner-controlled prerequisite, but "
                                  "implementation work is not recorded as finished (read the note)"]
        return "INCOMPLETE", [f"ledger status {status}"]
    open_items = _open_items(e.get("integration_pending"))
    if status == "CANDIDATE_READY":
        if open_items:
            why.append(f"{len(open_items)} open integration item(s)")
        if e.get("evidence_scope") != "INTEGRATED":
            why.append(f"evidence scope {e.get('evidence_scope') or 'unrecorded'}")
        return "CANDIDATE_READY", why
    if not ((e.get("candidate") or {}).get("ci_run")):
        return "UNVERIFIED", ["no CI run recorded for its candidate"]
    if e.get("evidence_scope") == "INTEGRATED" and not open_items:
        return "IMPLEMENTED_CONNECTED", []
    return "IMPLEMENTED_NOT_COMPOSED", ([f"{len(open_items)} open integration item(s)"] if open_items else []) + \
        ([f"evidence scope {e.get('evidence_scope') or 'unrecorded'}"] if e.get("evidence_scope") != "INTEGRATED"
         else [])


def production_path(e: dict) -> list[str]:
    """The composed (ControlPlane) tests that exercise the story on the real production call path, as the ledger
    records them; empty = none recorded."""
    out = list(e.get("integrated_tests") or [])
    for x in e.get("integration_pending") or []:
        if isinstance(x, dict) and x.get("exercised"):
            out.append(str(x["exercised"]))
    return sorted(set(out))


CONTRACT_TEST = re.compile(r"tests/dev/test_(k[0-9]_|.*contract|.*conformance|.*parity|.*schemas)")
LEVEL_KIND = {"component": "COMPONENT", "contract": "CONTRACT", "engine": "COMPOSED", "composed": "COMPOSED",
              "runtime": "RUNTIME", "evidence": "COMPONENT"}


def evidence_kinds(e: dict) -> dict[str, list[str]]:
    """Every kind of evidence the ledger records for the story, with its references (CP18-08)."""
    out: dict[str, list[str]] = {}
    for t in e.get("acceptance_tests") or []:
        out.setdefault("CONTRACT" if CONTRACT_TEST.match(str(t)) else "COMPONENT", []).append(str(t))
    for lvl, refs in ((e.get("evidence_levels") or {}).get("levels") or {}).items():
        out.setdefault(LEVEL_KIND.get(lvl, "COMPONENT"), []).extend(str(r) for r in refs or [])
    if (comp := production_path(e)):
        out.setdefault("COMPOSED", []).extend(comp)
    cand = e.get("candidate") or {}
    runs = [str(r) for r in (cand.get("extra_runs") or []) + (cand.get("runner_runs") or [])]
    if runs:
        out.setdefault("EXECUTION", []).extend(runs)
    return {k: sorted(set(v)) for k, v in sorted(out.items())}


def readiness(e: dict) -> str:
    kinds = evidence_kinds(e)
    if _open_items(e.get("integration_pending")):
        return "OPEN_INTEGRATION"
    if "COMPOSED" in kinds and "EXECUTION" in kinds:
        return "EXECUTION_EVIDENCED"
    if "COMPOSED" in kinds:
        return "COMPOSED_EVIDENCED"
    if kinds:
        return "COMPONENT_ONLY"
    return "NO_EVIDENCE"


def holds(path: Path = HOLDS) -> list[dict]:
    """The builder holds (see the module docstring); none when the file is absent."""
    if not path.is_file():
        return []
    return list(json.loads(path.read_text(encoding="utf-8")).get("holds") or [])


def apply_holds(e: dict, hs: list[dict]) -> dict:
    """The ledger entry as the register shows it under the story's builder holds: each hold adds an open integration
    item; `reopen` classifies an IMPLEMENTED/CANDIDATE_READY story as IN_PROGRESS. Lower only, never higher."""
    if not hs:
        return e
    e = dict(e)
    e["integration_pending"] = list(e.get("integration_pending") or []) + [
        {"item": f"[builder hold {h.get('since', '?')}, {h.get('source', '?')}] {h['item']}"} for h in hs]
    if any(h.get("reopen") for h in hs) and e.get("status") in ("CANDIDATE_READY", "IMPLEMENTED"):
        e["ledger_status_before_hold"] = e.get("status")
        e["status"] = "IN_PROGRESS"
    return e


def build() -> dict:
    stories, req, led = backlog_stories(), rtm(), json.loads(LEDGER.read_text(encoding="utf-8"))
    ledger = led["stories"]
    rows, missing = [], []
    hold_list = holds()
    known = {s["id"] for s in stories}
    bad_holds = [str(h.get("story")) for h in hold_list if h.get("story") not in known or not h.get("item")]
    for s in stories:
        e = ledger.get(s["id"])
        if e is None:
            missing.append(s["id"])
            e = {}
        mine = [h for h in hold_list if h.get("story") == s["id"]]
        e = apply_holds(e, mine) if e else e
        reqs = list(s.get("reqs") or e.get("requirements") or [])
        r = [req.get(x) or {} for x in reqs]
        cls, why = classify(e) if e else ("INCOMPLETE", ["not in the ledger"])
        if e.get("ledger_status_before_hold"):
            why = [w.replace("ledger status IN_PROGRESS",
                             f"ledger status {e['ledger_status_before_hold']}, reopened by a builder hold") for w in why]
        if mine:
            why = why + [f"{len(mine)} builder hold(s) pending the owner's ledger update"]
        cand = e.get("candidate") or {}
        rows.append({
            "story": s["id"], "title": s.get("title"), "epic": s.get("epic"), "requirements": reqs,
            "design": sorted({c for x in r for c in (x.get("hld", "") + " " + x.get("lld", "")).split() if c}),
            "contracts": sorted({c for x in r for c in x.get("contracts", "").split() if c}),
            "acceptance": s.get("ac"), "implementation": list(e.get("code_refs") or []),
            "production_path": production_path(e), "tests": list(e.get("acceptance_tests") or []),
            "evidence_scope": e.get("evidence_scope"),
            "ledger_status": e.get("ledger_status_before_hold") or e.get("status"),
            "builder_holds": [{k: h.get(k) for k in ("item", "source", "since", "reopen", "ledger_edit")} for h in mine],
            "candidate": {k: cand.get(k) for k in ("branch", "commit", "ci_run") if cand.get(k)},
            "open_integration": _open_items(e.get("integration_pending")),
            "limitations": e.get("limitations"), "class": cls, "class_reasons": why,
            "evidence_kinds": evidence_kinds(e), "evidence_readiness": readiness(e) if e else "NO_EVIDENCE"})
    counts: dict[str, int] = {}
    ready: dict[str, int] = {}
    for x in rows:
        counts[x["class"]] = counts.get(x["class"], 0) + 1
        ready[x["evidence_readiness"]] = ready.get(x["evidence_readiness"], 0) + 1
    return {"format": "asmh-phase1-traceability/2", "stories": len(rows), "missing_from_ledger": missing,
            "builder_holds": sorted({h["story"] for h in hold_list if h.get("story") in known}),
            "bad_holds": bad_holds,
            "classes": dict(sorted(counts.items())), "evidence_readiness": dict(sorted(ready.items())), "rows": rows}


def markdown(reg: dict) -> str:
    out = ["# Phase 1 traceability register", "",
           "Generated by `tools/traceability_register.py` from the frozen backlog and RTM and the implementation "
           "ledger. No story is ACCEPTED here. A production path lists the composed (ControlPlane) tests the ledger "
           "records; `none recorded` means component evidence only.", "",
           f"Stories: {reg['stories']}. Classes: " + ", ".join(f"{k} {v}" for k, v in reg["classes"].items()) + ".",
           "Evidence readiness: " + ", ".join(f"{k} {v}" for k, v in reg["evidence_readiness"].items()) + ". "
           "CANDIDATE_READY is a builder submission status, not acceptance.", ""]
    if reg["missing_from_ledger"]:
        out += [f"Missing from the ledger: {', '.join(reg['missing_from_ledger'])}", ""]
    if reg.get("builder_holds"):
        out += [f"Builder holds (candidates/integration/traceability-holds.json, lower only, pending the owner's ledger "
                f"update): {', '.join(reg['builder_holds'])}. A held story's Evidence column shows its ledger status; "
                "its class and readiness include the hold.", ""]
    out += ["| Story | Title | Requirements | Design | Contracts | Implementation | Production path | Tests | "
            "Evidence | Class | Evidence readiness (kinds) |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for x in reg["rows"]:
        cand = x["candidate"]
        ev = (f"{x['ledger_status']}, {x['evidence_scope'] or 'scope unrecorded'}"
              + (f", {cand['commit'][:7]}" if cand.get("commit") else "")
              + (f", [CI]({cand['ci_run']})" if cand.get("ci_run") else ", no CI recorded"))
        cls = x["class"] + (f" ({'; '.join(x['class_reasons'])})" if x["class_reasons"] else "")
        cell = lambda v: "<br>".join(f"`{i}`" for i in v) if v else "none recorded"  # noqa: E731
        out.append(f"| {x['story']} | {x['title']} | {', '.join(x['requirements'])} | {' '.join(x['design'])} | "
                   f"{' '.join(x['contracts'])} | {cell(x['implementation'])} | {cell(x['production_path'])} | "
                   f"{len(x['tests'])} acceptance test(s) | {ev} | {cls} | {x['evidence_readiness']} "
                   f"({', '.join(f'{k} {len(v)}' for k, v in x['evidence_kinds'].items()) or 'none'}) |")
    pend = [x for x in reg["rows"] if x["open_integration"]]
    if pend:
        out += ["", "## Open integration items", ""]
        for x in pend:
            out += [f"* **{x['story']}**: " + "; ".join(x["open_integration"])]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out-dir", type=Path, default=ROOT / "candidates/integration")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    reg = build()
    if a.check:
        print(json.dumps({k: reg[k] for k in ("stories", "missing_from_ledger", "builder_holds", "bad_holds", "classes",
                                              "evidence_readiness")}, indent=1))
        return 1 if reg["missing_from_ledger"] or reg["bad_holds"] or reg["stories"] != 105 else 0
    a.out_dir.mkdir(parents=True, exist_ok=True)
    (a.out_dir / "phase1-traceability-register.json").write_text(json.dumps(reg, indent=1) + "\n", encoding="utf-8")
    (a.out_dir / "phase1-traceability-register.md").write_text(markdown(reg), encoding="utf-8")
    print(json.dumps({k: reg[k] for k in ("stories", "missing_from_ledger", "builder_holds", "bad_holds", "classes",
                                          "evidence_readiness")}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
