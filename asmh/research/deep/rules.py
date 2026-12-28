"""Trusted research rules: execution and dependency success (SR-09), claim status (SR-12), final synthesis audit
(SR-13) and spike replay consistency (SR-16).

Phase 5 stories S5.2.1, S5.2.2, S5.3.2, S5.3.3 (LLD C09.3, C09.5, C09.10, C09.14 to C09.17; FR-RS-05, FR-RS-09,
FR-RS-10). Ported from the frozen reference kernel (design/baseline/tools/asmh_ref/semantic.py: subtask_spec_digest,
claim_answers, answered_unknowns, accepted_subtasks, ready_frontier, derive_outcome, sr09_research_plan, derive_claim,
sr12_claims, derive_report_audit, sr13_report, derive_spike, sr16_spike); tests in tests/dev/test_phase5_rules.py
(reviewer CX-7, RX2-A3, audit AU7-H03, H06, H07, differential). Two deliberate production forms: digests are RFC 8785
record digests (LLD-0.2) instead of the kernel's sorted-JSON digest, and hosts are canonicalised with the security
module's canonical_host. Pure functions; reached at runtime only through gated operations that refuse below runtime
phase 5.
"""
from __future__ import annotations

import math
import re
import unicodedata
import urllib.parse as up
from typing import Any, Iterable, Mapping

from asmh.core.api import ValidationError, record_digest
from asmh.security.api import canonical_host

POLICY_VERSION = "asmh-research-policy-1"
POLICY = {"spike_rel_tol_max": 0.1}
QUALITY_PRIMARY = frozenset({"PRIMARY_PEER_REVIEWED", "PRIMARY_OFFICIAL", "PRIMARY_SOURCE_CODE"})
ELIGIBLE_QUALITY = QUALITY_PRIMARY | {"PRIMARY_PREPRINT", "SECONDARY"}      # allow-list (RV7-H03-d)
OUTCOMES = ("SOURCE_UNAVAILABLE", "EXPERT_REVIEW_REQUIRED", "SUFFICIENT", "BUDGET_EXHAUSTED", "INCONCLUSIVE")


def finite(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def policy_threshold(name: str, data_value: Any = None, tighter: str = "lower") -> float:
    """Policy value, tightened by a finite data value only in the stricter direction (J07 threshold authority)."""
    p = POLICY[name]
    if not finite(data_value):
        return p
    return min(p, data_value) if tighter == "lower" else max(p, data_value)


def _rel_pass(ref: Any, val: Any, rel_tol: float) -> bool:
    return finite(ref) and finite(val) and finite(rel_tol) and rel_tol >= 0 and abs(val - ref) <= rel_tol * abs(ref)


def _decode(v: str) -> str:
    def clean(s: str) -> str:
        s = unicodedata.normalize("NFKC", s)
        s = "".join(ch for ch in s if unicodedata.category(ch) != "Cf")
        return re.sub(r"[\u0000-\u001f\u007f]", "", s)
    h = clean(v)
    for _ in range(5):
        n = clean(up.unquote(h))
        if n == h:
            return h
        h = n
    return h


def canonical_name(v: Any) -> str | None:
    """People, organisations, publishers: decoded, NFKC, case-folded, letters and digits only (over-merging is the safe
    direction for independence). None for an empty name."""
    if v in (None, ""):
        return None
    s = "".join(ch for ch in _decode(str(v)).casefold() if ch.isalnum())
    return s or None


def url_host(v: Any) -> str:
    """Canonical host of a URL or scheme-less target; '' when there is none or it cannot be parsed."""
    if not isinstance(v, str) or not v.strip():
        return ""
    s = _decode(v).strip().replace("\\", "/")
    if "://" not in s:
        s = "//" + s
    try:
        h = up.urlsplit(s).hostname or ""
        return canonical_host(h) if h else ""
    except (ValueError, ValidationError):     # an unparsable host has no identity; the source id stands in
        return ""


# ---------------------------------------------------------------------------------------------- SR-09 plan execution

def subtask_spec_digest(node: Mapping[str, Any] | None) -> str | None:
    """Digest over question, type and addresses (not depends_on; RV11-J05-d)."""
    return None if node is None else record_digest({k: node.get(k) for k in ("question", "type", "addresses")})


def claim_answers(c: Mapping[str, Any], node: Mapping[str, Any] | None) -> bool:
    """J05: the independent check found claim c relevant to this subtask as currently defined."""
    return node is not None and any(a.get("subtask_id") == node["id"] and a.get("subtask_digest") ==
                                    subtask_spec_digest(node) for a in c.get("answers") or [])


def answered_unknowns(c: Mapping[str, Any], node: Mapping[str, Any] | None) -> list[str]:
    out: set[str] = set()
    addresses = (node or {}).get("addresses") or []
    for a in c.get("answers") or []:
        if node is not None and a.get("subtask_id") == node["id"] and a.get("subtask_digest") == subtask_spec_digest(node):
            us = a.get("unknowns")
            if us is None:
                us = addresses if len(addresses) == 1 else []
            out |= set(us) & set(addresses)
    return sorted(out)


def accepted_subtasks(plan: Mapping[str, Any], ledger: Mapping[str, Any] | None = None,
                      spike_subtasks: Iterable[str] = ()) -> set[str]:
    """CX-7, H07: a SUCCEEDED node counts for dependants only with committed evidence: a SUPPORTED claim the independent
    check found ANSWERS it, or, for SPIKE nodes, a REPLAYED_CONSISTENT report bound to that subtask id. Agent flags and
    the draft.3 boolean form are ignored."""
    nodes = {s["id"]: s for s in plan["subtasks"]}
    acc: set[str] = set()
    for c in (ledger or {}).get("claims", []):
        if c.get("status") == "SUPPORTED":
            acc |= {x for x in c.get("subtask_ids", []) if claim_answers(c, nodes.get(x))}
    spikes = {s["id"] for s in plan["subtasks"] if s.get("type") == "SPIKE"}
    acc -= spikes
    if isinstance(spike_subtasks, bool):
        spike_subtasks = ()
    return acc | (spikes & set(spike_subtasks))


def _dep_ok(d: str, nodes: Mapping[str, Mapping[str, Any]], accepted: set[str]) -> bool:
    ds = nodes.get(d)
    return ds is not None and (ds["status"] == "WAIVED" and bool(ds.get("waiver"))
                               or ds["status"] == "SUCCEEDED" and d in accepted)


def ready_frontier(plan: Mapping[str, Any], accepted: Iterable[str] | None = None) -> list[str]:
    nodes = {s["id"]: s for s in plan["subtasks"]}
    acc = set() if accepted is None else set(accepted)
    return [s["id"] for s in plan["subtasks"]
            if s["status"] == "PENDING" and all(_dep_ok(d, nodes, acc) for d in s["depends_on"])]


def derive_outcome(plan: Mapping[str, Any], ledger: Mapping[str, Any] | None = None, audit_pass: bool | None = None,
                   budget_exhausted: bool = False, source_unavailable: bool = False) -> str:
    """C09.10 / G16 derived outcome (IN_PROGRESS while work is pending)."""
    sts = plan["subtasks"]
    pending = [s for s in sts if s["status"] in ("PENDING", "RUNNING") and s["type"] != "SYNTHESIS"]
    supported: dict[str, bool] = {}
    for c in (ledger or {}).get("claims", []):
        if c["status"] == "SUPPORTED" and c["materiality"] == "DECISIVE":
            for st_id in c.get("subtask_ids", []):
                for s in sts:
                    if s["id"] == st_id and s.get("status") == "SUCCEEDED" and claim_answers(c, s):
                        for u in answered_unknowns(c, s):
                            supported[u] = True
    eph = plan.get("ephemeral_rubric")
    eph_none = bool(eph) and all(i.get("gap_type") == "NONE" for i in eph)
    if source_unavailable:
        return "SOURCE_UNAVAILABLE"
    if plan["level"] == 3:
        return "EXPERT_REVIEW_REQUIRED"
    if not pending and eph_none and all(supported.get(u) for u in plan["unknowns"]) and audit_pass:
        return "SUFFICIENT"
    if budget_exhausted:
        return "BUDGET_EXHAUSTED"
    if pending:
        return "IN_PROGRESS"
    return "INCONCLUSIVE"


def sr09_research_plan(plan: Mapping[str, Any], ledger: Mapping[str, Any] | None = None,
                       audit_pass: bool | None = None, accepted: Iterable[str] | None = None) -> list[str]:
    errors: list[str] = []
    nodes = {s["id"]: s for s in plan["subtasks"]}
    ev_ok = accepted_subtasks(plan, ledger) if accepted is None else set(accepted)
    last: dict[str, str] = {}                     # the LAST reflection outcome per action decides (G14)
    for r in plan.get("reflections", []):
        for o in r.get("outcomes", []):
            last[o["action_id"]] = o["result"]
    refl_ok = {a for a, res in last.items() if res in ("ACCEPTED", "REVISED_ACCEPTED")}
    for ex in plan.get("executions", []):
        for a in ex["action_ids"]:
            if a not in refl_ok:
                errors.append(f"SR-09: action {a} executed without an ACCEPTED reflection outcome")
    for s in plan["subtasks"]:
        if s["status"] in ("RUNNING", "SUCCEEDED", "FAILED"):
            for d in s["depends_on"]:
                ds = nodes.get(d)
                if not _dep_ok(d, nodes, ev_ok):
                    why = ("has no committed accepted evidence" if ds and ds["status"] == "SUCCEEDED"
                           else f"is {ds and ds['status']}")
                    errors.append(f"SR-09: {s['id']} ran although dependency {d} {why}")
        if s["status"] == "WAIVED" and not s.get("waiver"):
            errors.append(f"SR-09: {s['id']} WAIVED without waiver")
    ids = [x["id"] for x in plan.get("subtasks", [])]
    for d in sorted({x for x in ids if ids.count(x) > 1}):
        errors.append(f"SR-09: duplicate subtask id {d} (RV8-H07-b)")
    if plan.get("outcome") not in (None, "IN_PROGRESS"):
        derived = derive_outcome(plan, ledger, audit_pass)
        if plan["outcome"] == "SUFFICIENT" and derived != "SUFFICIENT":
            errors.append(f"SR-09: SUFFICIENT but derived {derived}")
    return errors


# ---------------------------------------------------------------------------------------------- SR-12 claim status

def _identity_keys(p: Mapping[str, Any], src: Mapping[str, Any]) -> set[tuple[str, str]]:
    ident = src.get("identity") or {}
    raw = {("org", canonical_name(src.get("catalog_org"))),
           ("host", canonical_name(src.get("url_host") or url_host(ident.get("url")))),
           ("pub", canonical_name(ident.get("publisher"))), ("pub", canonical_name(ident.get("authors_or_org"))),
           ("origin", canonical_name(p.get("checked_origin") or src.get("origin_experiment")))}
    keys = {(a, b) for a, b in raw if b}
    keys |= {("pub", b) for a, b in keys if a in ("org", "pub")}    # organisation and publisher share a namespace
    return keys or {("src", p["source_id"])}


def derive_claim(claim: Mapping[str, Any], sources: Mapping[str, Mapping[str, Any]]) -> dict:
    """H03/RV7-RV9: only eligible-quality sources count; independent origins are the connected groups of passages
    sharing any identity key (catalog organisation, host, publisher, origin experiment)."""
    pv = claim.get("passage_verdicts", [])
    sup = [p for p in pv if p["side"] == "SUPPORTING" and p["valid_quote"] and p["entailment"] == "SUPPORTS"]
    con = [p for p in pv if p["side"] == "CONTRADICTING" and p["valid_quote"] and p["entailment"] == "CONTRADICTS"]
    elig = [p for p in sup if p["source_id"] in sources and sources[p["source_id"]].get("quality") in ELIGIBLE_QUALITY]
    groups: list[set] = []
    for p in elig:
        k = _identity_keys(p, sources[p["source_id"]])
        for g in [g for g in groups if g & k]:
            groups.remove(g)
            k |= g
        groups.append(k)
    fresh_primary = [p for p in elig if sources[p["source_id"]].get("quality") in QUALITY_PRIMARY
                     and sources[p["source_id"]].get("fresh")]
    if sup and con:
        status = "CONTESTED"
    elif con:
        status = "CONTRADICTED"
    elif not sup or not elig:
        status = "UNSUPPORTED"
    else:
        status = "SUPPORTED"
        if claim["materiality"] == "DECISIVE":
            if not (len(groups) >= 2 or fresh_primary):
                status = "UNSUPPORTED"
            if claim.get("applicability", {}).get("match") in ("MISMATCH", "UNKNOWN"):
                status = "UNSUPPORTED"
            if claim.get("experimental_strength", {}).get("grade") == "NONE":
                status = "UNSUPPORTED"
    return {"status": status, "independent_origins": len(groups)}


def sr12_claims(ledger: Mapping[str, Any]) -> list[str]:
    src = {s["source_id"]: s for s in ledger.get("sources", [])}
    errors = []
    for c in ledger["claims"]:
        if c["status"] == "PROPOSED":
            continue
        d = derive_claim(c, src)
        if c["status"] != d["status"]:
            errors.append(f"SR-12: {c['id']} status {c['status']} but derived {d['status']}")
    return errors


# ---------------------------------------------------------------------------------------------- SR-13 synthesis audit

def _norm_text(x: Any) -> str:
    return re.sub(r"[\s.]+", " ", str(x or "").strip().lower()).strip()


def derive_report_audit(report: Mapping[str, Any], ledger: Mapping[str, Any]) -> dict:
    status = {c["id"]: c["status"] for c in ledger["claims"]}
    materiality = {c["id"]: c.get("materiality") for c in ledger["claims"]}
    bad: list[str] = []
    for c in report.get("cited_claims", []):
        if status.get(c) not in ("SUPPORTED", "CONTESTED"):
            bad.append(c)
    st = report.get("extracted_statements") or []
    for s in st:
        if s["material"] and s["verdict"] in ("OVERSTATED", "UNSUPPORTED"):
            bad.append(s["text"][:60])
        if s["material"] and s["verdict"] == "SUPPORTED" and status.get(s.get("matched_claim")) != "SUPPORTED":
            bad.append(s["text"][:60])
    if not st:
        bad.append("no statements extracted")
    if not str(report.get("recommendation") or "").strip() and not report.get("cited_claims"):
        bad.append("report has no recommendation and cites no claim (review round 10, RV10-H06-a)")
    mat = [s for s in st if s.get("material")]
    if (report.get("recommendation") or report.get("cited_claims")) and not mat:
        bad.append("report makes material assertions but no material statement was extracted")
    if mat and not any(s.get("verdict") == "SUPPORTED" and status.get(s.get("matched_claim")) == "SUPPORTED"
                       for s in mat if s.get("kind", "FACT") in ("FACT", "RECOMMENDATION")):
        bad.append("no material factual statement is supported by a SUPPORTED claim")
    if report.get("recommendation") and not any(s.get("kind") == "RECOMMENDATION" for s in mat):
        bad.append("the report's recommendation was not extracted as a material statement")
    for s in mat:
        if s.get("kind", "FACT") in ("HYPOTHESIS", "UNCERTAINTY") and not s.get("labelled"):
            bad.append("unlabelled hypothesis/uncertainty: " + s["text"][:40])
    unmatched = sorted(set(report.get("cited_claims") or []) - {s.get("matched_claim") for s in st})
    if unmatched:
        bad.append(f"cited claims with no extracted statement: {unmatched}")
    if (("extraction_report_digest" in report or "report_version_digest" in report)
            and report.get("extraction_report_digest") != report.get("report_version_digest")):
        bad.append("extraction not bound to this report version")
    if report.get("recommendation") and not any(
            s.get("kind") == "RECOMMENDATION" and _norm_text(s.get("text")) == _norm_text(report["recommendation"])
            for s in mat):
        bad.append("no extracted RECOMMENDATION statement states the report's actual recommendation (RV8-H06-a)")
    for s in mat:
        if s.get("kind") == "RECOMMENDATION":
            mc = s.get("matched_claim")
            if s.get("verdict") != "SUPPORTED" or status.get(mc) != "SUPPORTED" or materiality.get(mc) != "DECISIVE":
                bad.append(f"recommendation not backed by a SUPPORTED DECISIVE claim: {s['text'][:40]} -> {mc} "
                           f"{status.get(mc)} {materiality.get(mc)}")
    return {"status": "FAIL" if bad else "PASS", "unsupported": bad}


def sr13_report(report: Mapping[str, Any], ledger: Mapping[str, Any]) -> list[str]:
    d = derive_report_audit(report, ledger)
    a = report.get("audit")
    return [f"SR-13: audit {a['status']} but derived {d['status']} {d['unsupported']}"] if a and a["status"] != d["status"] \
        else []


# ---------------------------------------------------------------------------------------------- SR-16 spike replay

def derive_spike(rep: Mapping[str, Any], max_rel_tol: float | None = None) -> str:
    """CLAIMED until replayed; REPLAYED_CONSISTENT only when every claimed metric is replayed exactly once with a finite
    value within the policy tolerance (a record's rel_tol may only tighten it; RV10-H07-b/c, RV11-J07-b)."""
    if not rep.get("replay"):
        return "CLAIMED"
    claimed = {(m.get("name"), m.get("option")): m.get("value") for m in rep.get("metrics") or []}
    policy = POLICY["spike_rel_tol_max"] if max_rel_tol is None else max_rel_tol
    rt = rep["replay"].get("rel_tol", policy)
    if not finite(rt) or rt < 0:
        return "REPLAY_FAILED"
    tol = min(policy, rt)
    ms = rep["replay"].get("metrics") or []
    keys = [(m.get("name"), m.get("option")) for m in ms]
    ok = (bool(claimed) and len(keys) == len(set(keys)) and set(keys) == set(claimed)
          and all(finite(m.get("value")) and finite(claimed.get((m.get("name"), m.get("option"))))
                  and _rel_pass(claimed[(m["name"], m["option"])], m["value"], tol) for m in ms))
    return "REPLAYED_CONSISTENT" if ok else "REPLAY_FAILED"


def sr16_spike(rep: Mapping[str, Any]) -> list[str]:
    d = derive_spike(rep)
    return [f"SR-16: status {rep.get('status')} but derived {d}"] if rep.get("status") != d else []
