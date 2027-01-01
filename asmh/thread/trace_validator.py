"""Independent trace validator, assurance levels and REQ-2 (S2.5.2, S2.6.5, with S2.7.5; FR-DT-05, FR-DT-06, FR-DT-07;
LLD C18.4, C18.5, C18.6; P16 TraceDev §3.5.1-§3.5.2, Alg. 2; SR-11).

Runs in the verification controller (identity asmh-verification-controller), never in a builder session. Input is a
`Baseline` the controller assembles from authoritative records (approved requirements, the accepted compilation,
the C08 symbol index and coverage at the candidate commit, the diff, controller observations, the release
manifest); proposals are the project's trace links. Everything is deterministic.

Per link (`assess`) the four assurance levels are computed here, never taken from a proposer:

* structural: the triple is allowed by trace-edge-rules.yaml and both endpoints exist at the stated (current)
  versions; an `implements` from a CODE_SYMBOL also needs the symbol at that version with a signature matching the
  interface's; a `tests` edge to a CODE_SYMBOL needs coverage showing the test executing it;
* semantic (edges that require it, phase 2 on): PASS when an independent TRACE_DISCOVERY job found the same link
  (origin INDEPENDENT_DISCOVERY, stored only for the controller) or a human reviewer confirmed it; a calibrated
  judge's NO_MATCH is FAIL and ABSTAIN goes to human review (never valid);
* behavioural (`verifies`): `trace_behaviour.assess`: controller-observed PASS of an obligation of the target's
  behaviour kind, bound to the exact versions and release; otherwise at most STRUCTURAL and a gap item;
* release_bound: endpoints are the versions in the release manifest (when one is given).

Status: a FAIL at a required level -> REJECTED; every required level PASS and evidence present -> VALIDATED;
otherwise PROPOSED (human review or more evidence). A link whose endpoint is no longer current is STALE.

`report` gives the C18.4 findings (orphan requirements, unrealised criteria, unused design elements, unimplemented
interfaces, untested functionality, unjustified changes, invalid edges, criteria without behavioural evidence),
the completeness ratios, blocking findings (orphan MANDATORY requirements, unrealised MANDATORY criteria,
unimplemented in-scope interfaces, unjustified changes in protected paths) and the verdict, as a K5
`trace-validation-report`. `req2` is REQUIREMENTS gate item REQ-2: it passes only on a COMPLETE report for the
candidate's exact commit. Missing links are returned as `feedback` items (the TraceDev loop): targeted work for the
design or implementation role.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import ValidationError, record_digest, thaw
from asmh.thread import trace_behaviour
from asmh.thread.trace import LEVELS, VALIDATOR_ID, edge_rules, required_levels, triple_allowed
from asmh.thread.trace_signature import match as signature_match

VALIDATOR = {"id": VALIDATOR_ID, "kind": "service"}


@dataclass(frozen=True)
class Baseline:
    project_id: str
    source_commit: str
    requirement_set_digest: str
    compilation: Mapping[str, str]                                   # {artifact_id, digest}
    requirements: Mapping[str, Mapping[str, Any]]                    # approved: id -> {version, priority, criteria}
    interfaces: Mapping[str, Mapping[str, Any]]                      # IF id -> {version, signature, in_scope}
    decisions: Sequence[str] = ()                                    # DECISION / ADR element ids
    symbols: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)       # id -> {version, signature, file}
    coverage: Mapping[str, Iterable[str]] = field(default_factory=dict)          # test id -> symbol ids executed
    changed_regions: Sequence[Mapping[str, Any]] = ()                # [{path, lines, commit, symbols}]
    protected_paths: Sequence[str] = ()
    behaviour_kinds: Mapping[str, str] = field(default_factory=dict)  # requirement or criterion id -> kind
    obligations: Mapping[str, Sequence[Mapping[str, Any]]] = field(default_factory=dict)  # crit/req -> [{id, kind}]
    observations: Sequence[Mapping[str, Any]] = ()                    # controller obligation observations
    confirmations: Iterable[tuple[str, str, str]] = ()               # human-confirmed (from id, edge, to id)
    judge: Mapping[tuple[str, str, str], str] = field(default_factory=dict)       # MATCH | NO_MATCH | ABSTAIN
    release: str | None = None
    release_manifest: Mapping[tuple[str, str], str] | None = None    # (type, id) -> version


def _triple(lk: Mapping[str, Any]) -> tuple[str, str, str]:
    return (lk["from"]["id"], lk["edge"], lk["to"]["id"])


def _req_of(node_id: str) -> str:
    return node_id.split(".", 1)[0]


class TraceValidator:
    def __init__(self, baseline: Baseline, current: Callable[[str, str], str | None], *, phase: int):
        self.b, self.current, self.phase = baseline, current, phase

    # ------------------------------------------------------------------------------------------- per link
    def _at_current(self, n: Mapping[str, Any]) -> bool:
        return self.current(n["type"], n["id"]) == str(n["version"])

    def structural(self, lk: Mapping[str, Any]) -> tuple[str, str]:
        f, t = lk["from"], lk["to"]
        if not triple_allowed(f["type"], lk["edge"], t["type"]):
            return "FAIL", f"edge {f['type']} -{lk['edge']}-> {t['type']} is not in trace-edge-rules"
        if not (self._at_current(f) and self._at_current(t)):
            return "FAIL", "an endpoint is not at its current version"
        if lk["edge"] == "implements" and f["type"] == "CODE_SYMBOL" and t["type"] == "INTERFACE":
            s, i = self.b.symbols.get(f["id"]), self.b.interfaces.get(t["id"])
            if s is None or str(s.get("version")) != str(f["version"]):
                return "FAIL", f"symbol {f['id']} does not exist at {f['version']}"
            same = signature_match(i, s) if i is not None else False
            if same is None:                     # nothing comparable: neither proven nor contradicted
                return "NOT_ASSESSED", f"interface {t['id']} states no signature a code symbol can show"
            if not same:
                return "FAIL", f"symbol {f['id']} signature does not match interface {t['id']}"
        elif lk["edge"] == "implements" and lk.get("origin") == "AGENT_PROPOSED":
            # FR-03-3: a commit or a file has no signature to compare, so an agent's word about it proves nothing
            return "NOT_ASSESSED", f"only a code symbol shows that {t['type']} {t['id']} is implemented; {f['type']} {f['id']} is an agent's word"
        if lk["edge"] == "tests" and t["type"] == "CODE_SYMBOL":
            if t["id"] not in set(self.b.coverage.get(f["id"]) or ()):
                return "FAIL", f"coverage does not show {f['id']} executing {t['id']}"
        return "PASS", ""

    def semantic(self, lk: Mapping[str, Any], discovered: set[tuple[str, str, str]]) -> str:
        tr = _triple(lk)
        if tr in discovered or tr in set(self.b.confirmations):
            return "PASS"
        # the calibrated judge of the TRACE_DISCOVERY job (C13.9): MATCH counts, NO_MATCH fails, ABSTAIN -> human
        return {"MATCH": "PASS", "NO_MATCH": "FAIL", "ABSTAIN": "ABSTAIN"}.get(self.b.judge.get(tr), "NOT_ASSESSED")

    def behavioural(self, lk: Mapping[str, Any]) -> dict[str, Any]:
        t = lk["to"]["id"]
        kind = self.b.behaviour_kinds.get(t) or self.b.behaviour_kinds.get(_req_of(t))
        obl = list(self.b.obligations.get(t) or self.b.obligations.get(_req_of(t)) or ())
        versions = {f"{lk['from']['type']}:{lk['from']['id']}": str(lk["from"]["version"]),
                    f"{lk['to']['type']}:{t}": str(lk["to"]["version"])}
        return trace_behaviour.assess(kind, obl, self.b.observations, artifact_versions=versions, release=self.b.release)

    def release_bound(self, lk: Mapping[str, Any]) -> str:
        m = self.b.release_manifest
        if m is None:
            return "NOT_ASSESSED"
        ok = all(m.get((n["type"], n["id"])) == str(n["version"]) for n in (lk["from"], lk["to"]))
        return "PASS" if ok else "FAIL"

    def assess(self, lk: Mapping[str, Any], discovered: set[tuple[str, str, str]] | None = None) -> dict[str, Any]:
        """Assurance, status and reason for one link (the validator's decision; TraceGraph records it)."""
        lk = thaw(lk)
        disc = discovered if discovered is not None else set()
        levels = {lvl: "NOT_ASSESSED" for lvl in LEVELS}
        levels["structural"], why = self.structural(lk)
        if levels["structural"] == "FAIL" and not triple_allowed(lk["from"]["type"], lk["edge"], lk["to"]["type"]):
            return {"link_id": lk["link_id"], "assurance": levels, "status": "REJECTED", "reason": why, "gap": None}
        rule = edge_rules().get(lk["edge"], {})
        need = required_levels(lk["edge"], self.phase)
        assessed = rule.get("validated_requires", [])
        gap = None
        if "semantic" in assessed and self.phase >= 2:
            levels["semantic"] = self.semantic(lk, disc)
        if lk["edge"] == "verifies":
            b = self.behavioural(lk)
            levels["behavioural"], gap = b["behavioural"], b["gap"]
        if "release_bound" in assessed:
            levels["release_bound"] = self.release_bound(lk)
        stale = not (self._at_current(lk["from"]) and self._at_current(lk["to"]))
        if stale:
            status, why = "STALE", "an endpoint is not at its current version"
        elif any(levels[n] == "FAIL" for n in assessed if n in need or n == "structural"):
            status = "REJECTED"
            why = why or "; ".join(f"{n} FAIL" for n in assessed if levels[n] == "FAIL")
        elif all(levels[n] == "PASS" for n in need) and lk.get("evidence"):
            status = "VALIDATED"
        else:
            status = "PROPOSED"
            why = "; ".join(f"{n} {levels[n]}" for n in need if levels[n] != "PASS") or "no evidence"
        return {"link_id": lk["link_id"], "assurance": levels, "status": status, "reason": why, "gap": gap}

    # ------------------------------------------------------------------------------------------- whole graph
    def validate(self, links: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
        links = [thaw(x) for x in links]
        disc = {_triple(x) for x in links if x.get("origin") == "INDEPENDENT_DISCOVERY"
                and (x.get("produced_by") or {}).get("principal", {}).get("id") == VALIDATOR_ID}
        decisions = [self.assess(x, disc) for x in links if x.get("origin") != "INDEPENDENT_DISCOVERY"]
        by_id = {x["link_id"]: x for x in links}
        V = [by_id[d["link_id"]] | {"_assurance": d["assurance"]} for d in decisions if d["status"] == "VALIDATED"]
        return {"decisions": decisions, "findings": self._findings(V, links, decisions), "discovered": disc}

    def _findings(self, V: list[dict], links: list[dict], decisions: list[dict]) -> dict[str, Any]:
        b = self.b
        realises = [x for x in V if x["edge"] == "realises"]
        implements = [x for x in V if x["edge"] == "implements" and x["to"]["type"] == "INTERFACE"]
        tests = [x for x in V if x["edge"] == "tests"]
        verifies = [x for x in V if x["edge"] == "verifies" and x["_assurance"].get("behavioural") == "PASS"]
        realised_targets = {x["to"]["id"] for x in realises}
        realising_ifs: dict[str, set[str]] = {}
        for x in realises:
            realising_ifs.setdefault(x["to"]["id"], set()).add(x["from"]["id"])
        implemented = {x["to"]["id"] for x in implements}
        impl_symbols: dict[str, set[str]] = {}
        for x in implements:
            if x["from"]["type"] not in ("CODE_SYMBOL", "CODE_FILE"):
                continue                               # a commit implements an interface; it is no unit to cover by a test
            impl_symbols.setdefault(x["to"]["id"], set()).add(x["from"]["id"])
        tested_symbols = {x["to"]["id"] for x in tests if x["to"]["type"] in ("CODE_SYMBOL", "CODE_FILE")}
        behavioural = {x["to"]["id"] for x in verifies}

        crits = {c: r for r, d in b.requirements.items() for c in d.get("criteria") or []}
        mandatory = {r for r, d in b.requirements.items() if str(d.get("priority", "MANDATORY")).strip().upper() != "PREFERRED"}

        def realised_req(r: str) -> bool:
            return r in realised_targets or any(c in realised_targets for c in b.requirements[r].get("criteria") or [])
        orphans = sorted(r for r in b.requirements if not realised_req(r))
        unrealised = sorted(c for c in crits
                            if not (any(i in implemented for i in realising_ifs.get(c, ())) and c in behavioural))
        on_path_ifs = {i for c in crits for i in realising_ifs.get(c, ())} | \
            {i for r in b.requirements for i in realising_ifs.get(r, ())}
        design = sorted(set(b.interfaces) | set(b.decisions))
        unused = sorted(e for e in design if e not in on_path_ifs and
                        not any(x["from"]["id"] == e for x in realises))
        unimpl = sorted(i for i, d in b.interfaces.items() if d.get("in_scope", True) and i not in implemented)
        untested = sorted(s for i in on_path_ifs for s in impl_symbols.get(i, ()) if s not in tested_symbols)
        nobeh = sorted(c for c in crits if c not in behavioural)

        produced = {x["from"]["id"]: x["to"]["id"] for x in V if x["edge"] == "produced_by" and x["to"]["type"] == "TASK"}
        task_reqs = {x["from"]["id"] for x in V if x["edge"] == "depends_on" and x["to"]["type"] == "REQUIREMENT"
                     and x["to"]["id"] in b.requirements}
        justified_symbols = {s for i in on_path_ifs for s in impl_symbols.get(i, ())}
        unjustified = []
        for reg in b.changed_regions:
            via_task = produced.get(reg["commit"]) in task_reqs
            via_symbol = any(s in justified_symbols for s in reg.get("symbols") or [])
            if not (via_task or via_symbol):
                unjustified.append({"path": reg["path"], "lines": str(reg.get("lines", "")), "commit": reg["commit"]})
        invalid = [{"link_id": d["link_id"], "reason": d["reason"] or "rejected"} for d in decisions
                   if d["status"] == "REJECTED"]
        protected_unjustified = [u for u in unjustified if any(fnmatch.fnmatchcase(u["path"], g) for g in b.protected_paths)]
        blocking = len([r for r in orphans if r in mandatory]) + \
            len([c for c in unrealised if crits[c] in mandatory]) + len(unimpl) + len(protected_unjustified)

        def ratio(a: int, n: int) -> float:
            return round(a / n, 4) if n else 0.0          # nothing to trace is not a complete trace
        design_with_code = [i for i in on_path_ifs if i in implemented]
        code = sorted({s for i in on_path_ifs for s in impl_symbols.get(i, ())})
        feedback = [{"role": "DESIGN", "item": f"requirement {r} has no realising interface"} for r in orphans] + \
            [{"role": "IMPLEMENTATION", "item": f"interface {i} has no validated implementation"} for i in unimpl] + \
            [{"role": "VERIFICATION_JOB", "item": f"symbol {s} has no test"} for s in untested] + \
            [d["gap"] | {"item": d["link_id"]} for d in decisions if d.get("gap")]
        return {"orphan_requirements": orphans, "unrealised_criteria": unrealised, "unused_design_elements": unused,
                "unimplemented_interfaces": unimpl, "untested_functionality": untested, "unjustified_changes": unjustified,
                "invalid_edges": invalid, "criteria_without_behavioural_evidence": nobeh,
                "completeness": {"requirement_to_design": ratio(len(b.requirements) - len(orphans), len(b.requirements)),
                                 "design_to_code": ratio(len(design_with_code), len(on_path_ifs)),
                                 "code_to_test": ratio(len([s for s in code if s in tested_symbols]), len(code)),
                                 "criterion_to_evidence": ratio(len(crits) - len(nobeh), len(crits))},
                "blocking_findings": blocking, "verdict": "COMPLETE" if blocking == 0 and b.requirements else "INCOMPLETE",
                "feedback": feedback, "counts": {"nodes": len({(n["type"], n["id"]) for x in links for n in (x["from"], x["to"])}),
                                                 "edges": len(links), "validated": len(V), "rejected": len(invalid)}}

    def report(self, result: Mapping[str, Any], *, version: int, created_at: str,
               run_id: str | None = None, task_id: str | None = None) -> dict[str, Any]:
        f = result["findings"]
        pb = {"principal": dict(VALIDATOR)} | ({"run_id": run_id} if run_id else {}) | ({"task_id": task_id} if task_id else {})
        rec = {"artifact_type": "TraceValidationReport", "schema_version": "1.0.0-draft.3",
               "project_id": self.b.project_id, "version": version, "created_at": created_at, "produced_by": pb,
               "baseline": {"source_commit": self.b.source_commit, "requirement_set_digest": self.b.requirement_set_digest,
                            "compilation": dict(self.b.compilation)},
               "checked_by": dict(VALIDATOR), "counts": f["counts"],
               **{k: f[k] for k in ("orphan_requirements", "unrealised_criteria", "unused_design_elements",
                                    "unimplemented_interfaces", "untested_functionality", "unjustified_changes",
                                    "invalid_edges", "completeness", "blocking_findings", "verdict",
                                    "criteria_without_behavioural_evidence")},
               "discovered_links": len(result["discovered"])}
        proposed = {tuple(x) for x in result.get("proposed_triples", ())}
        rec["discovered_not_proposed"] = sorted(f"{a} -{e}-> {c}" for a, e, c in result["discovered"] if (a, e, c) not in proposed)
        from asmh.schemas import k5
        errs = sorted(e.message for e in k5().validator("artifacts/trace-validation-report.schema.json").iter_errors(rec))
        if errs:
            raise ValidationError(f"trace validation report violates K5: {errs[:3]}")
        return rec

    def run(self, links: Iterable[Mapping[str, Any]], *, version: int, created_at: str, **kw: Any) -> dict[str, Any]:
        links = [thaw(x) for x in links]
        res = self.validate(links)
        res["proposed_triples"] = [_triple(x) for x in links if x.get("origin") != "INDEPENDENT_DISCOVERY"]
        res["report"] = self.report(res, version=version, created_at=created_at, **kw)
        return res


def apply(graph: Any, decisions: Iterable[Mapping[str, Any]], *, at: str) -> list[dict[str, Any]]:
    """Record decisions through TraceGraph.validate (B's store, identity asmh-verification-controller). TraceGraph
    computes endpoint currency itself; a structural result below PASS (signature, coverage) is handed over, so a link
    the report rejects is never stored as VALIDATED."""
    out = []
    for d in decisions:
        if d["status"] not in ("VALIDATED", "REJECTED"):
            continue
        assurance = {k: v for k, v in d["assurance"].items() if k != "structural" or v != "PASS"}
        out.append(graph.validate(d["link_id"], by=VALIDATOR, at=at, assurance=assurance,
                                  evidence=[{"method": "PROVENANCE_RECORD", "ref": f"trace-validator {record_digest(dict(d))}"}],
                                  reason=d.get("reason") or ""))
    return out


def req2(report: Mapping[str, Any], *, candidate_commit: str) -> list[str]:
    """REQUIREMENTS gate item REQ-2: reasons to fail (empty = pass)."""
    why = []
    if report.get("artifact_type") != "TraceValidationReport":
        return ["no trace validation report"]
    if report["baseline"]["source_commit"] != candidate_commit:
        why.append("trace validation report is for another commit")
    if (report.get("checked_by") or {}).get("id") != VALIDATOR_ID:
        why.append("trace validation report was not produced by the verification controller")
    if report["verdict"] != "COMPLETE" or report["blocking_findings"]:
        why.append(f"trace {report['verdict']} with {report['blocking_findings']} blocking findings")
    return why
