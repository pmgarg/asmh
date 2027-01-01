"""C10.10, C10.16, C10.19 independent design coverage check (SR-01; FR-AC-06, FR-AC-10, FR-AC-14; S2.4.3, S2.7.1).

`derive_coverage` is the reference kernel's SR-01 (design/baseline/tools/asmh_ref/semantic.derive_coverage), relational
and with JOINT / ALTERNATIVE responsibilities, plus the CR-0018 rule for criteria only CLI commands realise. The design
compiler owns C10.10, so this is the one copy; the design-stage guard (asmh/sched/design_stage.py) imports it.

`coverage_report` is the controller's K5 design-coverage-report. It is computed by the verification controller
identity from the compilation and the APPROVED criteria only; nothing an agent submits is read. The relational lists
that the draft.3 K5 schema has no field for (criterion_test_interface_mismatch, criterion_responsibility_uncovered,
dangling_references, duplicate_ids, interfaces_missing_from_order) still make the verdict INCOMPLETE and are returned
next to the report as `findings`.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from asmh.arch.semantic import derive_flow_compat
from asmh.core.api import RUNTIME_PHASE, ValidationError, record_digest

VERIFICATION_CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
SCHEMA = "artifacts/design-coverage-report.schema.json"
K5_LISTS = ("criteria_without_interface", "criteria_without_test_obligation", "interfaces_without_criterion",
            "interfaces_without_test", "dangling_events", "order_violations", "unresolved_low_confidence",
            "dataflow_unknown", "dataflow_unknown_without_contract_test", "obligations_without_executable_contract")
RELATIONAL_LISTS = ("criterion_test_interface_mismatch", "criterion_responsibility_uncovered", "dangling_references",
                    "duplicate_ids", "interfaces_missing_from_order")
# owner decision 5 of 2026-12-24: END_TO_END is the K5 spelling of the reference kernel's E2E (a divergence of form: one
# level name). E2E stays as an alias so reference replays agree; no other level is admitted.
INTEGRATION_LEVELS = ("CONTRACT", "INTEGRATION", "END_TO_END", "E2E")


def is_tested_command(interface: Mapping[str, Any], *, phase: int = RUNTIME_PHASE) -> bool:
    """Owner decision 3 of 2026-12-24: a command the controller's test host runs in a protected test: a CLI_COMMAND the APPROVED design
    binds to C or C++ (what the phase 2 toolchain sandbox builds; phase 1 refuses such a design) and declares pure, without state
    effects. A command that writes, installs or packages keeps CR-0018's journey. ``phase``: the phase
    the control plane is deployed at; in phase 1 every command keeps that journey (there is no test host)."""
    binding = interface.get("binding") if isinstance(interface.get("binding"), Mapping) else {}
    sem = interface.get("semantics") if isinstance(interface.get("semantics"), Mapping) else {}
    return (phase >= 2 and interface.get("kind") == "CLI_COMMAND" and str(binding.get("language")).lower() in ("c", "cpp")
            and sem.get("pure") is True and sem.get("state_effects") == [])


def cli_only_criteria(comp: Mapping[str, Any], *, phase: int = RUNTIME_PHASE) -> set[str]:
    """CR-0018: the criteria a design compilation realises only by CLI_COMMAND interfaces (packaging, build and install
    scripts the service does not expose). The mandatory product-validation journey observes them; no protected test
    and no build-task verification (T12) can. A criterion of which every command is a :func:`is_tested_command` is not one."""
    kind_of = {i["id"]: i.get("kind") for i in comp.get("interfaces", []) or ()}
    tested = {i["id"] for i in comp.get("interfaces", []) or () if is_tested_command(i, phase=phase)}
    realisers: dict[str, set] = {}
    for i in comp.get("interfaces", []) or ():
        for c in i.get("realises", []) or ():
            realisers.setdefault(c, set()).add(i["id"])
    return {c for c, rs in realisers.items() if rs and all(kind_of.get(r) == "CLI_COMMAND" for r in rs) and not rs <= tested}


def derive_coverage(comp: Mapping[str, Any], approved_criteria: Iterable[str],
                    alternatives_approved: bool = False, *, phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    approved_criteria = list(approved_criteria)
    ifs = comp["interfaces"]
    obls = comp["test_obligations"]
    iid = {i["id"] for i in ifs}
    crit_if = {c for i in ifs for c in i.get("realises", [])}
    crit_t2 = {c for o in obls if o.get("tier") == 2 for c in o.get("criteria", [])}
    if_tested = {i for o in obls for i in o.get("interfaces", [])}
    prod: dict[str, list] = {}
    cons: dict[str, list] = {}
    for i in ifs:
        for e in i.get("produces", []):
            prod.setdefault(e, []).append(i["id"])
        for e in i.get("consumes", []):
            cons.setdefault(e, []).append(i["id"])
    dangling = [{"event": e["name"], "problem": "NO_PRODUCER"} for e in comp.get("events", []) if e["name"] not in prod]
    dangling += [{"event": e["name"], "problem": "NO_CONSUMER"} for e in comp.get("events", [])
                 if e["name"] not in cons and not any(i.get("external_consumer") for i in ifs
                                                      if e["name"] in i.get("produces", []))]
    order = [x for s in comp.get("implementation_order", []) for x in s["interfaces"]]
    pos = {x: n for n, x in enumerate(order)}
    viol = [f"{a}->{b}" for a, b in comp.get("call_edges", []) if a in pos and b in pos and pos[a] < pos[b]]
    flows = [dict(f, compatibility=derive_flow_compat(comp, f)) for f in comp.get("data_flows", [])]
    unknown_flows = [f for f in flows if f["compatibility"] != "COMPATIBLE"]
    unknown = [f"{f['event']}:{f['producer']}->{f['consumer']}" for f in unknown_flows]
    contract_tested = {tuple(sorted(o["interfaces"])) for o in obls if o.get("level") == "CONTRACT"}
    unknown_untested = [u for u, f in zip(unknown, unknown_flows)
                        if tuple(sorted([f["producer"], f["consumer"]])) not in contract_tested]
    no_contract = [o["id"] for o in obls if not o.get("contract") or not o["contract"].get("assertions")]
    realisers: dict[str, set] = {}
    for i in ifs:
        for c in i.get("realises", []):
            realisers.setdefault(c, set()).add(i["id"])
    mismatch = sorted(c for c in approved_criteria if c in realisers and c in crit_t2 and not any(
        o.get("tier") == 2 and c in o.get("criteria", []) and set(o.get("interfaces", [])) & realisers[c] for o in obls))
    decl = {d.get("criterion"): d for d in comp.get("realisation_modes", []) if isinstance(d, dict)}
    t2 = [o for o in obls if o.get("tier") == 2]
    # CR-0018 (owner 2026-12-15 22:17 UTC): a criterion realised only by CLI_COMMAND interfaces (packaging, build and
    # install scripts the service does not expose) is covered by a tier 1 obligation; its controller observation is the
    # mandatory product-validation journey (CR-0017 cli step), never a protected test
    cli_only = cli_only_criteria(comp, phase=phase)

    def _covers(c: str, rs: Iterable[str]) -> bool:
        rs = set(rs)
        return any(c in o.get("criteria", []) and rs <= set(o.get("interfaces", []))
                   and (str(o.get("level", "")).strip().upper() in INTEGRATION_LEVELS
                        or (len(rs) == 1 and set(o.get("interfaces", [])) == rs))
                   for o in (obls if c in cli_only else t2))
    resp_gap: list[str] = []
    for c in sorted(set(approved_criteria) & set(realisers)):
        rs = realisers[c]
        d = decl.get(c) or {}
        if d.get("mode") == "ALTERNATIVE" and alternatives_approved and d.get("selected") and set(d["selected"]) <= rs:
            need = set(d["selected"])
        else:
            need = rs
        if _covers(c, need):
            continue
        resp_gap += [f"{c}:{r}" for r in sorted(need) if not _covers(c, [r])]
    ac = set(approved_criteria)
    dangling_refs = sorted({f"{o['id']}->{x}" for o in obls for x in o.get("interfaces", []) if x not in iid}
                           | {f"{o['id']}->{c}" for o in obls for c in o.get("criteria", [])
                              if approved_criteria and c not in ac}
                           | {f"{i['id']}->{c}" for i in ifs for c in i.get("realises", [])
                              if approved_criteria and c not in ac}
                           | {f"{a}->{b}" for a, b in comp.get("call_edges", []) if a not in iid or b not in iid}
                           | {f"order->{x}" for x in order if x not in iid})
    if_ids = [i["id"] for i in ifs]
    ob_ids = [o["id"] for o in obls]
    dup = sorted({x for x in if_ids if if_ids.count(x) > 1} | {x for x in ob_ids if ob_ids.count(x) > 1}
                 | {x for x in order if order.count(x) > 1})
    missing_order = sorted(iid - set(order)) if ifs else []
    d = {"criteria_without_interface": sorted(ac - crit_if),
         "criteria_without_test_obligation": sorted(c for c in ac - crit_t2 if c not in cli_only
                                                    or not any(c in o.get("criteria", []) for o in obls)),
         "interfaces_without_criterion": sorted(i["id"] for i in ifs if not i.get("realises")),
         "interfaces_without_test": sorted(iid - if_tested),
         "dangling_events": dangling, "order_violations": viol,
         "unresolved_low_confidence": [x["source_id"] for x in comp.get("low_confidence_extractions", [])],
         "dataflow_unknown": unknown, "dataflow_unknown_without_contract_test": unknown_untested,
         "obligations_without_executable_contract": no_contract, "criterion_test_interface_mismatch": mismatch,
         "criterion_responsibility_uncovered": resp_gap, "dangling_references": dangling_refs,
         "duplicate_ids": dup, "interfaces_missing_from_order": missing_order}
    # every key but `verdict` is a finding list (empty when COMPLETE): in-run checks, P07 and rework render them all
    d["verdict"] = "INCOMPLETE" if any(v for v in d.values()) else "COMPLETE"
    return d


def satisfaction(comp: Mapping[str, Any], approved_criteria: Iterable[str], *, phase: int = RUNTIME_PHASE) -> float:
    """SR-25 REQUIREMENT_SATISFACTION: the fraction of approved criteria an alternative's compilation covers with an
    interface (recomputed, never read from the agent)."""
    crit = list(approved_criteria)
    cov = derive_coverage(comp, crit, phase=phase)
    return round(1 - len(cov["criteria_without_interface"]) / max(len(crit), 1), 6)


def coverage_report(comp: Mapping[str, Any], approved_criteria: Iterable[str], *, project_id: str, version: int,
                    compilation_ref: Mapping[str, Any], alternatives_approved: bool = False,
                    now: datetime | None = None, phase: int = RUNTIME_PHASE) -> tuple[dict[str, Any], dict[str, Any]]:
    """The controller's K5 design-coverage-report for `comp` and the relational `findings` the K5 schema has no
    field for. compilation_ref: {artifact_id, digest} of the record checked; the digest must be the digest of
    `comp` (a report always describes exactly the compilation it was computed from)."""
    if compilation_ref.get("digest") != record_digest(dict(comp)):
        raise ValidationError("the coverage report must name the digest of the compilation it checks")
    d = derive_coverage(comp, approved_criteria, alternatives_approved, phase=phase)
    n = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    report = {"artifact_type": "DesignCoverageReport", "schema_version": "1.0.0-draft.3", "project_id": project_id,
              "version": version, "created_at": n.strftime("%Y-%m-%dT%H:%M:%S.") + f"{n.microsecond // 1000:03d}Z",
              "produced_by": {"principal": dict(VERIFICATION_CONTROLLER)},
              "compilation": dict(compilation_ref), "checked_by": dict(VERIFICATION_CONTROLLER),
              **{k: d[k] for k in K5_LISTS}, "verdict": d["verdict"]}
    findings = {k: d[k] for k in RELATIONAL_LISTS}
    return report, findings


def check_submitted_report(report: Mapping[str, Any], comp: Mapping[str, Any], approved_criteria: Iterable[str],
                           alternatives_approved: bool = False, *, phase: int = RUNTIME_PHASE) -> list[str]:
    """SR-01 status-claim check (reference sr01_coverage_report): a submitted report that claims COMPLETE with open
    lists, or whose lists differ from the recomputation, is refused."""
    E: list[str] = []
    lists = [k for k in K5_LISTS if k != "dataflow_unknown"] + list(RELATIONAL_LISTS)
    if report.get("verdict") == "COMPLETE" and any(report.get(k) for k in lists):
        E.append("SR-01: COMPLETE with non-empty " + ", ".join(k for k in lists if report.get(k)))
    d = derive_coverage(comp, approved_criteria, alternatives_approved, phase=phase)
    for k, v in d.items():
        if k in report and report[k] != v:
            E.append(f"SR-01: {k} differs from recomputation")
    return E


__all__ = ["K5_LISTS", "RELATIONAL_LISTS", "VERIFICATION_CONTROLLER", "check_submitted_report", "cli_only_criteria", "coverage_report",
           "derive_coverage", "satisfaction", "is_tested_command"]
