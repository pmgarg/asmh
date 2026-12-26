"""Deterministic research semantics of C09 (LLD C09.2, C09.5, C09.10, C09.14 to C09.17; SR-09, SR-12, SR-13, SR-16;
draft.4 audits H03, H06, H07; final audit J05).

A faithful port of the frozen reference kernel (design/baseline/tools/asmh_ref/semantic.py, sections SR-09, SR-12,
SR-13, SR-16, and kernel.commit_research_plan_update), checked differentially in tests/dev/test_research_semantics.py.
Every function is pure: it reads records the controller holds and returns derived values or problems. No function
takes a status, outcome or answer link from the research agent as a decision (SR-00): those are re-derived here.

Additions over the reference, all in the stricter direction:
* `plan_check` implements the six structural rules of C09.2 (the reference checks only duplicates and DAG-free rules).
* `plan_history_problems` is the controller history check of kernel.commit_research_plan_update (ran subtasks are
  immutable, unknowns only grow) as a pure function over the controller's history record.
* `derive_outcome` (deviation DEV-RS-1): a DECISIVE claim that is not SUPPORTED prevents SUFFICIENT, and a DECISIVE
  CONTESTED claim ends EXPERT_REVIEW_REQUIRED (FR-RS-06; LLD C09.10). The reference looks only for a supported claim
  per unknown, so a contested DECISIVE claim beside a supported one was SUFFICIENT there.
* `worst_applicability` (deviation DEV-RS-2): the applicability of a claim is the worst value over ALL its passages,
  independent of their order (LLD C09.14 G15 "matching applicability"). The reference takes the first passage's.
* `refile` (addition): a passage the independent check found contradicting is recorded as contradicting, whichever side the
  research agent filed it on (LLD C09.5). `derive_claim` itself is the reference's.
* `ledger_shape_problems`, `verdict_problems` (additions): duplicate ids and passages without exactly one verdict are
  refused; the reference reads the last duplicate and ignores a missing verdict.
"""
from __future__ import annotations

import hashlib
import math
import re
import unicodedata
import urllib.parse
from typing import Any, Iterable, Mapping

from asmh.core.api import record_digest

# ------------------------------------------------------------------------------------------------ constants
SUBTASK_TYPES = ("SEARCH", "READ", "INTEGRATE", "VERIFY_CLAIM", "SPIKE", "REPRODUCTION", "SYNTHESIS")
MAX_PLAN_DEPTH = 3                                     # C09.2 rule 2 (TBC in the baseline; policy value)
SPIKE_REL_TOL_MAX = 0.1                                # policy spike_rel_tol_max (reference semantic.POLICY)
AUTOMATED_LEVEL2_FROM_PHASE = 5                        # capability-availability.yaml research_level2 (test-checked)
AUTOMATED_LEVEL1_FROM_PHASE = 2                        # S2.3.1 (FR-RS-02): the level 1 pipeline (backlog phase 2)
QUALITY_PRIMARY = frozenset({"PRIMARY_PEER_REVIEWED", "PRIMARY_OFFICIAL", "PRIMARY_SOURCE_CODE"})
ELIGIBLE_QUALITY = QUALITY_PRIMARY | {"PRIMARY_PREPRINT", "SECONDARY"}        # allow-list (RV7-H03-d)
ACCEPTED_REFLECTIONS = ("ACCEPTED", "REVISED_ACCEPTED")
OUTCOMES = ("SUFFICIENT", "INCONCLUSIVE", "BUDGET_EXHAUSTED", "SOURCE_UNAVAILABLE", "EXPERT_REVIEW_REQUIRED")
_RELATIVE_TIME = re.compile(r"\b(recent(ly)?|latest|last|past|this|current|today|yesterday|now)\b", re.I)


def digest(obj: Any) -> str:
    return record_digest(obj)


_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def derived_id(prefix: str, seed: str) -> str:
    """A stable K5 id (prefix + 26 Crockford base32 characters) derived from a seed: one record per seed."""
    n = int.from_bytes(hashlib.sha256(seed.encode("utf-8")).digest()[:17], "big") >> 6      # 130 bits
    out = "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in range(25, -1, -1))
    if out[0] not in "01234567":                          # a ULID's first character encodes at most 3 bits
        out = "0" + out[1:]
    return f"{prefix}_{out}"


def canon_name(v: Any) -> str | None:
    """Publishers, organisations, origins (reference canon.name): percent-decoded and NFKC-normalised until stable,
    case-folded, only letters and digits kept. Over-merging is the safe direction: merged names count as ONE origin."""
    if v is None or v == "":
        return None
    s = str(v)
    for _ in range(5):
        n = unicodedata.normalize("NFKC", urllib.parse.unquote(s))
        n = "".join(ch for ch in n if unicodedata.category(ch) != "Cf")
        if n == s:
            break
        s = n
    s = "".join(ch for ch in s.casefold() if ch.isalnum())
    return s or None


def url_host(url: Any) -> str:
    """Host of an https URL in plain DNS form, '' when it has none, has user info or a backslash (reference
    kernel.derive_source, rounds 5 and 6)."""
    if not isinstance(url, str) or "\\" in url:
        return ""
    try:
        u = urllib.parse.urlsplit(url)
        host = (u.hostname or "").lower() if u.scheme == "https" and "@" not in u.netloc else ""
    except ValueError:
        return ""
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", host):
        return ""
    return host


def any_host(url: Any) -> str:
    """Lenient host of any URL (any scheme, user info ignored) for independence keys: over-merging is the safe
    direction there, so a source is never made independent because its URL is unusual (reference canon.url_host)."""
    if not isinstance(url, str) or not url.strip():
        return ""
    s = url.strip().replace("\\", "/")
    if "://" not in s:
        s = "//" + s
    try:
        h = urllib.parse.urlsplit(s).hostname or ""
    except ValueError:
        return ""
    return h.rstrip(".").lower()


def _finite(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


# ------------------------------------------------------------------------------------------------ C09.2 plan_check
def plan_check(plan: Mapping) -> list[str]:
    """The six structural rules of C09.2 (P19 App A.1) plus duplicate ids. Empty = the plan shape is valid."""
    E: list[str] = []
    sts = list(plan.get("subtasks") or [])
    ids = [s.get("id") for s in sts]
    for d in sorted({x for x in ids if ids.count(x) > 1}):
        E.append(f"plan_check: duplicate subtask id {d}")
    by = {s.get("id"): s for s in sts}
    for s in sts:
        for d in s.get("depends_on") or []:
            if d not in by:
                E.append(f"plan_check: {s['id']} depends on unknown subtask {d}")
            elif by[d].get("depth", 0) == s.get("depth", 0):
                E.append(f"plan_check: {s['id']} depends on {d} at the same depth {s.get('depth', 0)} (rule 1)")
        if (s.get("depth") or 0) > MAX_PLAN_DEPTH:
            E.append(f"plan_check: {s['id']} depth {s.get('depth')} exceeds {MAX_PLAN_DEPTH}")
        if s.get("type") not in SUBTASK_TYPES:
            E.append(f"plan_check: {s.get('id')} has unknown type {s.get('type')!r}")
    # rule 1: the graph is a DAG
    seen: dict[str, int] = {}

    def visit(n: str) -> bool:
        if seen.get(n) == 1:
            return False
        if seen.get(n) == 2 or n not in by:
            return True
        seen[n] = 1
        ok = all(visit(d) for d in by[n].get("depends_on") or [])
        seen[n] = 2
        return ok
    if not all(visit(i) for i in by):
        E.append("plan_check: the plan graph has a cycle")
    synth = [s for s in sts if s.get("type") == "SYNTHESIS"]
    if len(synth) != 1:
        E.append(f"plan_check: exactly one SYNTHESIS subtask required, found {len(synth)}")
    elif any(synth[0]["id"] in (s.get("depends_on") or []) for s in sts):
        E.append("plan_check: SYNTHESIS must be the last stage: no subtask may depend on it (rule 3)")
    unknowns = set(plan.get("unknowns") or [])
    rubric = {i.get("id") for i in plan.get("persistent_rubric") or []}
    for s in sts:
        if s.get("type") == "SYNTHESIS":
            continue
        addr = s.get("addresses") or []
        if not addr or not set(addr) <= (unknowns | rubric):
            E.append(f"plan_check: {s.get('id')} must name the unknowns or rubric items it addresses (rule 4)")
    tw = str((plan.get("scope") or {}).get("time_window") or "")
    if _RELATIVE_TIME.search(tw):
        E.append(f"plan_check: time window {tw!r} is relative; convert it to an explicit range (rule 5)")
    return E


# ------------------------------------------------------------------------------------------------ SR-09, J05
def subtask_spec_digest(node: Mapping | None) -> str | None:
    """Subtask specification digest (C09.17): question, type and addresses, not depends_on (RV11-J05-d)."""
    return None if node is None else digest({k: node.get(k) for k in ("question", "type", "addresses")})


def subtask_history_key(node: Mapping) -> str:
    """Immutability key of a subtask that has run (RV8-H07-c): question, type, addresses and depends_on."""
    return digest({k: node.get(k) for k in ("question", "type", "addresses", "depends_on")})


def claim_answers(c: Mapping, node: Mapping | None) -> bool:
    return node is not None and any(a.get("subtask_id") == node["id"] and a.get("subtask_digest") == subtask_spec_digest(node)
                                    for a in c.get("answers") or [])


def answered_unknowns(c: Mapping, node: Mapping | None) -> list[str]:
    out: set[str] = set()
    for a in c.get("answers") or []:
        if node is not None and a.get("subtask_id") == node["id"] and a.get("subtask_digest") == subtask_spec_digest(node):
            us = a.get("unknowns")
            addr = node.get("addresses") or []
            if us is None:
                us = addr if len(addr) == 1 else []
            out |= set(us) & set(addr)
    return sorted(out)


def accepted_subtasks(plan: Mapping, ledger: Mapping | None = None, spike_subtasks: Iterable[str] = ()) -> set[str]:
    """Subtasks with committed accepted evidence (CX-7, A15, H07, J05). SPIKE subtasks only through their own
    REPLAYED_CONSISTENT report; the draft.3 boolean form is refused."""
    acc: set[str] = set()
    nodes = {s["id"]: s for s in plan.get("subtasks") or []}
    for c in (ledger or {}).get("claims", []):
        if c.get("status") == "SUPPORTED":
            acc |= {x for x in c.get("subtask_ids", []) if claim_answers(c, nodes.get(x))}
    spikes = {s["id"] for s in plan.get("subtasks") or [] if s.get("type") == "SPIKE"}
    acc -= spikes
    if isinstance(spike_subtasks, bool):
        spike_subtasks = ()
    return acc | (spikes & set(spike_subtasks))


def _dep_ok(d: str, st: Mapping, accepted: set) -> bool:
    ds = st.get(d)
    return ds is not None and (ds["status"] == "WAIVED" and bool(ds.get("waiver"))
                               or ds["status"] == "SUCCEEDED" and d in accepted)


def ready_frontier(plan: Mapping, accepted: Iterable[str] | None = None) -> list[str]:
    """Eq. 3 with draft.3 dependency success: PENDING nodes whose dependencies all have accepted evidence or a waiver."""
    st = {s["id"]: s for s in plan.get("subtasks") or []}
    acc = set(accepted or ())
    return [s["id"] for s in plan.get("subtasks") or []
            if s["status"] == "PENDING" and all(_dep_ok(d, st, acc) for d in s.get("depends_on") or [])]


def derive_outcome(plan: Mapping, ledger: Mapping | None = None, audit_pass: bool | None = None,
                   budget_exhausted: bool = False, source_unavailable: bool = False,
                   required_unknowns: Iterable[str] | None = None) -> str:
    """C09.10 stopping outcome, derived (agents may write only IN_PROGRESS). `required_unknowns` is the controller's
    history of every unknown the plan ever listed (unknowns only grow); default the plan's own list."""
    unknowns = list(required_unknowns) if required_unknowns is not None else list(plan.get("unknowns") or [])
    sts = plan.get("subtasks") or []
    pending = [s for s in sts if s["status"] in ("PENDING", "RUNNING") and s["type"] != "SYNTHESIS"]
    supported: dict[str, bool] = {}
    for c in (ledger or {}).get("claims", []):
        if c.get("status") == "SUPPORTED" and c.get("materiality") == "DECISIVE":
            for st_id in c.get("subtask_ids", []):
                for s_ in sts:
                    if s_["id"] == st_id and s_.get("status") == "SUCCEEDED" and claim_answers(c, s_):
                        for u in answered_unknowns(c, s_):
                            supported[u] = True
    decisive = [c.get("status") for c in (ledger or {}).get("claims", []) if c.get("materiality") == "DECISIVE"]
    eph = plan.get("ephemeral_rubric") or []
    eph_none = bool(eph) and all(i.get("gap_type") == "NONE" for i in eph)
    if source_unavailable:
        return "SOURCE_UNAVAILABLE"
    if plan.get("level") == 3:
        return "EXPERT_REVIEW_REQUIRED"
    if not pending and "CONTESTED" in decisive:        # FR-RS-06, C09.10 (DEV-RS-1)
        return "EXPERT_REVIEW_REQUIRED"
    if not pending and eph_none and unknowns and all(supported.get(u) for u in unknowns) and audit_pass \
            and all(st == "SUPPORTED" for st in decisive):
        return "SUFFICIENT"
    if budget_exhausted:
        return "BUDGET_EXHAUSTED"
    if pending:
        return "IN_PROGRESS"
    return "INCONCLUSIVE"


def derive_level1_outcome(ledger: Mapping | None, node: Mapping | None, *, budget_exhausted: bool = False) -> str:
    """Level 1 outcome (FR-RS-02; C09.10 read for a task without a plan). SUFFICIENT only when the independent check
    left no claim PROPOSED, found none CONTESTED or CONTRADICTED, SUPPORTED every DECISIVE one, and at least one
    SUPPORTED DECISIVE claim answers the task's question as it is now. No ledger, no claim or no question is never
    SUFFICIENT."""
    claims = (ledger or {}).get("claims") or []
    st = [c.get("status") for c in claims]
    if claims and "PROPOSED" not in st:
        decisive = [c for c in claims if c.get("materiality") == "DECISIVE"]
        if any(c.get("status") == "CONTESTED" for c in decisive):
            return "EXPERT_REVIEW_REQUIRED"
        if "CONTESTED" not in st and "CONTRADICTED" not in st and all(c.get("status") == "SUPPORTED" for c in decisive) \
                and any(claim_answers(c, node) for c in decisive):
            return "SUFFICIENT"
    if budget_exhausted:
        return "BUDGET_EXHAUSTED"
    return "IN_PROGRESS" if not claims or "PROPOSED" in st else "INCONCLUSIVE"


def sr09_research_plan(plan: Mapping, ledger: Mapping | None = None, audit_pass: bool | None = None,
                       accepted: Iterable[str] | None = None) -> list[str]:
    E: list[str] = []
    st = {s["id"]: s for s in plan.get("subtasks") or []}
    ev_ok = accepted_subtasks(plan, ledger) if accepted is None else set(accepted)
    last: dict[str, str] = {}
    for r in plan.get("reflections") or []:
        for o in r.get("outcomes") or []:
            last[o["action_id"]] = o["result"]            # the LAST outcome per action decides (G14)
    refl_ok = {a for a, res in last.items() if res in ACCEPTED_REFLECTIONS}
    for ex in plan.get("executions") or []:
        for a in ex.get("action_ids") or []:
            if a not in refl_ok:
                E.append(f"SR-09: action {a} executed without an ACCEPTED reflection outcome")
    for s in plan.get("subtasks") or []:
        if s["status"] in ("RUNNING", "SUCCEEDED", "FAILED"):
            for d in s.get("depends_on") or []:
                ds = st.get(d)
                if not _dep_ok(d, st, ev_ok):
                    why = "has no committed accepted evidence" if ds and ds["status"] == "SUCCEEDED" else f"is {ds and ds['status']}"
                    E.append(f"SR-09: {s['id']} ran although dependency {d} {why}")
        if s["status"] == "WAIVED" and not s.get("waiver"):
            E.append(f"SR-09: {s['id']} WAIVED without waiver")
    ids = [x["id"] for x in plan.get("subtasks") or []]
    for d in sorted({x for x in ids if ids.count(x) > 1}):
        E.append(f"SR-09: duplicate subtask id {d} (RV8-H07-b)")
    if plan.get("outcome") not in (None, "IN_PROGRESS"):
        d = derive_outcome(plan, ledger, audit_pass)
        if plan["outcome"] == "SUFFICIENT" and d != "SUFFICIENT":
            E.append(f"SR-09: SUFFICIENT but derived {d}")
    return E


def plan_history_problems(plan: Mapping, history: Mapping) -> list[str]:
    """Controller history (RV8-H07-c, RV9-H07-b, structural type 3/4): `history` = {"ran": {subtask_id: key},
    "unknowns": [...]}. A subtask that has run cannot be redefined or removed, whatever status the agent writes now;
    unknowns are never removed."""
    nodes = {x["id"]: x for x in plan.get("subtasks") or []}
    E = [f"SR-09: subtask {i} has run and cannot be redefined or removed; add a new subtask instead"
         for i, k in (history.get("ran") or {}).items() if i not in nodes or subtask_history_key(nodes[i]) != k]
    E += [f"SR-09: unknown {u!r} was removed from the plan; unknowns only grow (resolve it with evidence instead)"
          for u in history.get("unknowns") or [] if u not in (plan.get("unknowns") or [])]
    return E


def advance_history(plan: Mapping, history: Mapping) -> dict:
    """The new controller history after `plan` is committed."""
    ran = dict(history.get("ran") or {})
    for x in plan.get("subtasks") or []:
        if x.get("status") in ("RUNNING", "SUCCEEDED") and x["id"] not in ran:
            ran[x["id"]] = subtask_history_key(x)
    unknowns = list(history.get("unknowns") or [])
    unknowns += [u for u in plan.get("unknowns") or [] if u not in unknowns]
    return {"ran": ran, "unknowns": unknowns}


# ------------------------------------------------------------------------------------------------ SR-12 claims
def _passage_keys(p: Mapping, sources: Mapping) -> set:
    s_ = sources[p["source_id"]]
    ident = s_.get("identity") or {}
    ks = {("org", canon_name(s_.get("catalog_org"))), ("host", canon_name(s_.get("url_host") or any_host(ident.get("url")))),
          ("pub", canon_name(ident.get("publisher"))), ("pub", canon_name(ident.get("authors_or_org"))),
          ("origin", canon_name(p.get("checked_origin") or s_.get("origin_experiment")))}
    ks = {(a, b) for a, b in ks if b}
    ks |= {("pub", b) for a, b in ks if a in ("org", "pub")}
    return ks or {("src", p["source_id"])}


def derive_claim(claim: Mapping, sources: Mapping[str, Mapping]) -> dict:
    """SR-12 claim status from the independent check's passage verdicts and the controller-derived sources
    (H03 eligibility allow-list, RV9-H03 independence by shared identity key)."""
    pv = claim.get("passage_verdicts") or []
    sup = [p for p in pv if p["side"] == "SUPPORTING" and p["valid_quote"] and p["entailment"] == "SUPPORTS"]
    con = [p for p in pv if p["side"] == "CONTRADICTING" and p["valid_quote"] and p["entailment"] == "CONTRADICTS"]
    elig = [p for p in sup if p["source_id"] in sources and sources[p["source_id"]].get("quality") in ELIGIBLE_QUALITY]
    groups: list[set] = []
    for p in elig:
        k = _passage_keys(p, sources)
        hit = [g for g in groups if g & k]
        for g in hit:
            groups.remove(g)
            k |= g
        groups.append(k)
    fresh_primary = [p for p in elig if sources[p["source_id"]].get("quality") in QUALITY_PRIMARY
                     and sources[p["source_id"]].get("fresh")]
    if sup and con:
        st = "CONTESTED"
    elif con:
        st = "CONTRADICTED"
    elif not sup or not elig:
        st = "UNSUPPORTED"
    else:
        st = "SUPPORTED"
        if claim.get("materiality") == "DECISIVE":
            if not (len(groups) >= 2 or fresh_primary):
                st = "UNSUPPORTED"
            if (claim.get("applicability") or {}).get("match") in ("MISMATCH", "UNKNOWN"):
                st = "UNSUPPORTED"
            if (claim.get("experimental_strength") or {}).get("grade") == "NONE":
                st = "UNSUPPORTED"
    return {"status": st, "independent_origins": len(groups)}


APPLICABILITY_ORDER = ("MATCH", "PARTIAL", "UNKNOWN", "MISMATCH")          # best to worst


def worst_applicability(verdicts: Iterable[Mapping]) -> str:
    """The applicability of one claim from the verdicts of all its passages, in any order: the worst value any passage
    states; a supporting passage that states none, or an unknown value, counts as UNKNOWN; no passage = UNKNOWN."""
    vals = [v.get("applicability") for v in verdicts
            if v.get("applicability") is not None or (v.get("side") == "SUPPORTING" and v.get("valid_quote")
                                                      and v.get("entailment") == "SUPPORTS")]
    if not vals:
        return "UNKNOWN"
    return max((v if v in APPLICABILITY_ORDER else "UNKNOWN" for v in vals), key=APPLICABILITY_ORDER.index)


def ledger_shape_problems(ledger: Mapping) -> list[str]:
    """Duplicate claim or source ids and passages of unlisted sources: every reader maps ids to one record, so a
    duplicate would be judged by whichever came last."""
    E = []
    for what, key, rows in (("claim", "id", ledger.get("claims")), ("source", "source_id", ledger.get("sources"))):
        ids = [r.get(key) for r in rows or []]
        E += [f"SR-12: duplicate {what} id {d}" for d in sorted({str(x) for x in ids if ids.count(x) > 1})]
    known = {s.get("source_id") for s in ledger.get("sources") or []}
    E += [f"SR-12: {c.get('id')} cites source {p.get('source_id')}, which the ledger does not list"
          for c in ledger.get("claims") or [] for side in ("supporting", "contradicting") for p in c.get(side) or []
          if p.get("source_id") not in known]
    return E


def refile(claim: dict, verdicts: Iterable[Mapping]) -> list[dict]:
    """The verdicts of one claim as the ledger records them. The agent chose the side of each passage, the check decides what
    it says: a valid passage filed as support that contradicts the claim moves to `contradicting`, with its verdict, so the
    claim is derived, shown and kept as contradicted by it. Verdict n of (source, side) is about that key's passage n."""
    queue: dict[tuple, list] = {}
    for v in verdicts:
        queue.setdefault((v["source_id"], v["side"]), []).append({k: v[k] for k in ("source_id", "side", "valid_quote", "entailment")})
    support, against, out = [], list(claim.get("contradicting") or []), []
    for p in claim.get("supporting") or []:
        q = queue.get((p["source_id"], "SUPPORTING"))
        v = q.pop(0) if q else None
        if v is not None and v["valid_quote"] and v["entailment"] == "CONTRADICTS":
            v["side"] = "CONTRADICTING"
            against.append(p)
        else:
            support.append(p)
        if v is not None:
            out.append(v)
    claim["supporting"], claim["contradicting"] = support, against
    # the verdicts of passages already filed as contradicting come first, in the order of `contradicting`
    filed = [v for q in queue.values() for v in q]
    return [v for v in out if v["side"] == "SUPPORTING"] + filed + [v for v in out if v["side"] == "CONTRADICTING"]


def dropped_contradictions(prior: Mapping | None, ledger: Mapping) -> list[str]:
    """Contradicting evidence stays recorded (FR-RS-06): a claim the independent check found CONTESTED or CONTRADICTED
    keeps its id, and every contradicting passage it had, in every later ledger of the task."""
    now = {c.get("id"): c for c in ledger.get("claims") or []}
    key = lambda p: (p.get("source_id"), p.get("quote_digest"))
    E = []
    for c in (prior or {}).get("claims") or []:
        if not c.get("contradicting"):
            continue
        left = {key(p) for p in (now.get(c["id"]) or {}).get("contradicting") or []}
        if any(key(p) not in left for p in c["contradicting"]):
            E.append(f"SR-12: contradicting evidence of claim {c['id']} was dropped; it stays recorded under contradicting")
        elif c.get("materiality") == "DECISIVE" and now[c["id"]].get("materiality") != "DECISIVE":
            E.append(f"SR-12: claim {c['id']} is DECISIVE and has contradicting evidence; its materiality stays")
    return E


def origin_conflicts(verdicts: Iterable[Mapping]) -> list[str]:
    """One source has one checked origin (H03): two values would let the last one decide independence."""
    seen: dict[str, set] = {}
    for v in verdicts:
        if v.get("checked_origin"):
            seen.setdefault(v.get("source_id"), set()).add(canon_name(v["checked_origin"]))
    return [f"SR-12: source {k} has conflicting checked origins" for k, vs in sorted(seen.items()) if len(vs) > 1]


def _passages(ledger: Mapping) -> list[tuple[str, str, str]]:
    return [(c["id"], p["source_id"], side.upper()) for c in ledger.get("claims") or []
            for side in ("supporting", "contradicting") for p in c.get(side) or []]


def verdict_problems(ledger: Mapping, verdicts: Iterable[Mapping]) -> list[str]:
    """Every passage of the ledger has exactly one verdict and no verdict is about anything else (a contradicting
    passage without a verdict would silently stop contradicting)."""
    want = _passages(ledger)
    got = [(v.get("claim_id"), v.get("source_id"), v.get("side")) for v in verdicts]
    E = [f"SR-12: {want.count(k)} passage(s) {k} but {got.count(k)} verdict(s)" for k in sorted(set(want)) if got.count(k) != want.count(k)]
    return E + [f"SR-12: verdict for {k}, which is no passage of the ledger" for k in sorted(set(got) - set(want), key=str)]


def sr12_claims(ledger: Mapping) -> list[str]:
    src = {s["source_id"]: s for s in ledger.get("sources") or []}
    E = []
    for c in ledger.get("claims") or []:
        if c.get("status") == "PROPOSED":
            continue
        d = derive_claim(c, src)
        if c.get("status") != d["status"]:
            E.append(f"SR-12: {c['id']} status {c.get('status')} but derived {d['status']}")
    return E


# ------------------------------------------------------------------------------------------------ SR-13 synthesis audit
def _nt(x: Any) -> str:
    return re.sub(r"[\s.]+", " ", str(x or "").strip().lower()).strip()


def derive_report_audit(report: Mapping, ledger: Mapping) -> dict:
    status = {c["id"]: c.get("status") for c in ledger.get("claims") or []}
    mtr = {c["id"]: c.get("materiality") for c in ledger.get("claims") or []}
    bad: list[str] = []
    for c in report.get("cited_claims") or []:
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
    if ("extraction_report_digest" in report or "report_version_digest" in report) \
            and report.get("extraction_report_digest") != report.get("report_version_digest"):
        bad.append("extraction not bound to this report version")
    if report.get("recommendation") and not any(s.get("kind") == "RECOMMENDATION" and _nt(s.get("text")) == _nt(report["recommendation"])
                                                for s in mat):
        bad.append("no extracted RECOMMENDATION statement states the report's actual recommendation (RV8-H06-a)")
    for s in mat:
        if s.get("kind") == "RECOMMENDATION":
            mc = s.get("matched_claim")
            if s.get("verdict") != "SUPPORTED" or status.get(mc) != "SUPPORTED" or mtr.get(mc) != "DECISIVE":
                bad.append(f"recommendation not backed by a SUPPORTED DECISIVE claim: {s['text'][:40]} -> {mc} "
                           f"{status.get(mc)} {mtr.get(mc)}")
    return {"status": "FAIL" if bad else "PASS", "unsupported": bad}


def sr13_report(report: Mapping, ledger: Mapping) -> list[str]:
    d = derive_report_audit(report, ledger)
    a = report.get("audit")
    return [f"SR-13: audit {a['status']} but derived {d['status']} {d['unsupported']}"] if a and a["status"] != d["status"] else []


def report_version_digest(report: Mapping) -> str:
    """The digest of a report version without the audit's own fields (kernel.report_version_digest)."""
    return digest({k: v for k, v in report.items() if k not in ("extracted_statements", "extraction_report_digest", "audit")})


def report_claims_digest(report: Mapping, ledger: Mapping) -> str:
    """RV9-H06-a: id, statement and materiality of every claim the report cites or its extraction matched."""
    ids = set(report.get("cited_claims") or []) | {x.get("matched_claim") for x in report.get("extracted_statements") or []
                                                   if x.get("matched_claim")}
    return digest(sorted([[c["id"], c.get("statement"), c.get("materiality")] for c in ledger.get("claims") or [] if c["id"] in ids]))


# ------------------------------------------------------------------------------------------------ SR-16 spikes
def numeric_pass(ref: Any, val: Any, mode: str, abs_tol: float = 0.0, rel_tol: float = 0.0) -> bool:
    if not (_finite(ref) and _finite(val) and _finite(abs_tol) and _finite(rel_tol)) or abs_tol < 0 or rel_tol < 0:
        return False
    d = abs(val - ref)
    a, r = d <= abs_tol, d <= rel_tol * abs(ref)
    return {"ABS": a, "REL": r, "ABS_OR_REL": a or r, "ABS_AND_REL": a and r}[mode]


def derive_spike(rep: Mapping, max_rel_tol: float = SPIKE_REL_TOL_MAX) -> str:
    """Replay consistency (RV10-H07-b/c, RV11-J07-b): the replay may only tighten the policy tolerance; every
    claimed metric replayed exactly once and consistent."""
    if not rep.get("replay"):
        return "CLAIMED"
    claimed = {(m.get("name"), m.get("option")): m.get("value") for m in rep.get("metrics") or []}
    rt = rep["replay"].get("rel_tol", max_rel_tol)
    if not _finite(rt) or rt < 0:
        return "REPLAY_FAILED"
    tol = min(max_rel_tol, rt)
    ms = rep["replay"].get("metrics") or []
    keys = [(m.get("name"), m.get("option")) for m in ms]
    ok = bool(claimed) and len(keys) == len(set(keys)) and set(keys) == set(claimed) and all(
        _finite(m.get("value")) and _finite(claimed.get((m.get("name"), m.get("option"))))
        and numeric_pass(claimed[(m["name"], m["option"])], m["value"], "REL", 0, tol) for m in ms)
    return "REPLAYED_CONSISTENT" if ok else "REPLAY_FAILED"


def sr16_spike(rep: Mapping) -> list[str]:
    d = derive_spike(rep)
    return [f"SR-16: status {rep.get('status')} but derived {d}"] if rep.get("status") != d else []


def experiment_digest(rep: Mapping) -> str:
    """Experiment specification without subtask id and claimed metrics (RV10-H07-a: one experiment, one subtask)."""
    return digest({k: rep.get(k) for k in ("hypothesis", "options", "setup", "environment_digest", "commands", "seeds")})


def spike_spec_digest(rep: Mapping) -> str:
    return digest({k: rep.get(k) for k in ("subtask_id", "hypothesis", "options", "setup", "environment_digest", "commands", "seeds")})


# ------------------------------------------------------------------------------------------------ C09.14 G16 resolution
RESOLUTION_APPROVAL = {"EXPERT_REVIEW_REQUIRED": "REVIEW", "INCONCLUSIVE": "RISK_ACCEPTANCE", "BUDGET_EXHAUSTED": "RISK_ACCEPTANCE"}


def resolution(outcome: str, *, audit_pass: bool, approval_kinds_bound: Iterable[str]) -> tuple[bool, str]:
    """Does a required research plan RESOLVE (P05; C09.14 G16 table; FR-RS-11)? `approval_kinds_bound` = kinds of
    GRANTED approvals whose binds hold the plan's CURRENT digest (a plan edited after approval no longer binds)."""
    kinds = set(approval_kinds_bound)
    if outcome == "SUFFICIENT":
        return (True, "") if audit_pass else (False, "SUFFICIENT needs a PASSing final synthesis audit")
    if outcome == "SOURCE_UNAVAILABLE":
        return False, "SOURCE_UNAVAILABLE never resolves; the owner changes scope or supplies the source"
    need = RESOLUTION_APPROVAL.get(outcome)
    if need is None:
        return False, f"research outcome {outcome} is not resolved"
    if need in kinds:
        return True, ""
    return False, f"outcome {outcome} needs a GRANTED {need} approval bound to the plan digest"
