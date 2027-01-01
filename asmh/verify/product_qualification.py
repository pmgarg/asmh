"""Complete-product qualification scope (checkpoint 20 review CP20-02, P0 before qualification; D + EXIT).

Before: EXIT's qualification packet reviewed the latest SUCCEEDED build task's candidate and that task's obligation set,
which in a multi-task product is one slice of it. :func:`product_qualification` gives the qualification what it must
bind instead, from committed state and B's evidence store only:

* ``candidate``: the exact current product: the merge commit (and tree) of the project's latest verified baseline (the
  integration controller's reconciled merge, ``record:verified_baseline``). A prospective merge tree is not a product
  until it is merged and reconciled; no baseline -> no candidate (never the latest task's commit).
* ``obligations``: the complete applicable obligation inventory of that product: every test obligation of the CURRENT
  design compilation that covers an in-scope criterion (all criteria of the APPROVED, non-stale requirements; SR-10,
  same derivation as system verification), each with its covered in-scope criteria, tier and verification route; and the
  CLI-only criteria (CR-0018) whose evidence is the product-validation journey of the integrated tree. In-scope criteria
  nothing covers are a problem (design incomplete).
* ``evidence``: per obligation (and per CLI-only criterion) the signed evidence (one current PASS record for EVERY
  in-scope criterion the obligation covers, filed under that obligation) of the latest system verification OF THAT
  CANDIDATE, each re-read from B's store and kept only while it verifies, is CURRENT (requirements, suite, policy and
  environment in force), names the candidate and PASSED. Revoked, stale, missing or foreign evidence is left out and
  named in ``problems``.
* ``digest``: record_digest of everything above (format, project, candidate, tree, requirement versions, design record
  and content digest, protected suite digest, policy digest, inventory, current evidence ids). Any change of candidate,
  requirement, design, suite, inventory or evidence changes it, so an approval bound to it stops qualifying.
* ``qualifying``: True only with no problems.

Pure reader: it writes nothing and trusts no caller-supplied candidate or evidence.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import AsmhError, record_digest, thaw
from asmh.verify.capabilities import obligation_route
from asmh.verify.methods import methods_problem
from asmh.verify.jobs import CONTROLLER
from asmh.verify.product_loop import criteria_texts
from asmh.verify.system import (BASELINE_RECORD, SYSTEM_RECORD, in_scope_criteria, system_scope,
                               system_versions)
from asmh.verify.test_jobs import _compilation

FORMAT = "asmh-product-qualification/1"


def _baseline(view: Any, project_id: str) -> dict | None:
    base = [thaw(p.data) for p in view.projections(f"record:{BASELINE_RECORD}") if p.data.get("project_id") == project_id]
    return max(base, key=lambda d: d["sequence"]) if base else None


def _system_records(view: Any, project_id: str) -> list[dict]:
    recs = [thaw(p.data) | {"id": p.entity_id} for p in view.projections(f"record:{SYSTEM_RECORD}")
            if p.data.get("project_id") == project_id and p.data.get("by") == CONTROLLER["id"]]
    return sorted(recs, key=lambda d: (d["verified_at"], d["id"]))


def product_qualification(*, evidence_store_of: Callable[[str], Any], protected_store_of: Callable[[str], Any],
                          evidence_status: Callable[..., str], policy_digest_of: Callable[[str], str | None],
                          environment_digest_of: Callable[[], str | None] | None,
                          product_suite_of: Callable[[str], tuple[str, str] | None] | None = None,
                          phase: int = 1, timing: Any = None,
                          confirmed_methods: Callable[[Any, str], list] | None = None) -> Callable[[Any, str], dict]:
    """``fn(view, project_id) -> scope`` (see the module docstring). The ports are the ones A composes for
    ``system_evidence`` (P12), so qualification and system verification judge evidence the same way. `confirmed_methods`:
    the engine's (who signed how each criterion is verified); without it nothing is qualified."""

    def scope(view: Any, project_id: str) -> dict:
        problems: list[str] = []
        base = _baseline(view, project_id)
        candidate, tree = (base.get("commit"), base.get("tree")) if base else (None, None)
        if candidate is None:
            problems.append("no verified baseline: the product has no reconciled merge to qualify")
        criteria, versions = in_scope_criteria(view, project_id)
        if not criteria:
            problems.append("no in-scope criterion (no APPROVED, current requirement)")
        design = current_design_record(view, project_id)
        comp, why = _compilation(design)
        obligations: list[dict] = []
        cli: tuple[str, ...] = ()
        if comp is None:
            problems.append(f"no current design compilation: {why}")
        else:
            sc = system_scope(comp, criteria, phase=phase)
            cli = tuple(sc["cli_criteria"])
            by_id = {o["id"]: o for o in comp.get("test_obligations") or () if isinstance(o, Mapping) and o.get("id")}
            texts = criteria_texts(view, project_id)     # N4-04: routed with the approved criteria texts
            for e in sc["expected"]:
                o = by_id.get(e["id"], {})
                route, rwhy = obligation_route(o, comp, criteria_texts=texts, phase=phase, timing=timing)
                obligations.append({"id": e["id"], "criteria": list(sc["obligation_criteria"].get(e["id"], [])),
                                    "tier": o.get("tier"), "route": route})
                if route is None:
                    problems.append(f"obligation {e['id']} has no verification route: {rwhy}")
            if unsigned := methods_problem(view, project_id, confirmed_methods, phase=phase, timing=timing):
                problems.append(unsigned)
            if sc["uncovered"]:
                problems.append(f"in-scope criteria no test obligation covers: {list(sc['uncovered'])}")
            if not obligations and not cli:
                problems.append("empty obligation inventory (INV-14)")
        store = protected_store_of(project_id)
        suite = store.suite_digest() if store is not None else None
        if suite is None:
            problems.append("no protected test store for the project")
        policy = policy_digest_of(project_id)

        recs = _system_records(view, project_id)
        mine = [r for r in recs if candidate is not None and r.get("candidate") == candidate]
        rec = mine[-1] if mine else None
        if candidate is not None and rec is None:
            problems.append(f"no system verification of the product candidate {candidate}")
        elif rec is not None:
            if recs[-1]["id"] != rec["id"]:
                problems.append(f"the latest system verification {recs[-1]['id']} is of another candidate")
            if rec.get("outcome") != "PASS":
                problems.append(f"system verification {rec['id']} is {rec.get('outcome')}: {rec.get('problems')}")
            if set(criteria) - set(rec.get("criteria") or ()):
                problems.append(f"system verification {rec['id']} does not cover in-scope criteria "
                                f"{sorted(set(criteria) - set(rec.get('criteria') or ()))}")
            if dict(rec.get("requirement_versions") or {}) != dict(versions):
                problems.append(f"system verification {rec['id']} verified other requirement versions")
            if suite is not None and (rec.get("suite") or {}).get("digest") != suite:
                problems.append(f"system verification {rec['id']} ran another protected suite")

        evidence: dict[str, list[str]] = {}
        estore = evidence_store_of(project_id)
        if rec is not None and estore is None:
            problems.append("no evidence store for the project")
        elif rec is not None:
            cur = system_versions(view, project_id, rec, store, policy,
                                  environment_digest_of() if environment_digest_of is not None else None,
                                  product_suite_of(project_id) if product_suite_of is not None else None)
            revoked = estore.revoked_ids()
            # cold review P2-10: every covered criterion needs its own current PASS record, not one good key per
            # obligation; a record must name the obligation it is filed under. E2E-04: a record exists only for a
            # criterion a test exercised, and each obligation needs its own for each of its criteria (DEC28B-01)
            want = [(o["id"], o["id"], set(o["criteria"]), lambda k, oid=o["id"]: k.partition("#")[0] == oid)
                    for o in obligations]
            want += [(f"cli:{c}", None, {c}, lambda k, c=c: k.partition("#")[2] == c) for c in cli]
            for name, oid, need, match in want:
                keys = sorted(k for k in (rec.get("evidence") or {}) if match(k))
                good, covered = [], set()
                for k in keys:
                    eid = rec["evidence"][k]
                    try:
                        e = estore.get(eid)
                    except AsmhError:
                        problems.append(f"{name}: evidence {eid} not found")
                        continue
                    st = evidence_status(e, cur, revoked)
                    crit = ((e.get("subject") or {}).get("requirement") or {}).get("criterion_id")
                    if st != "CURRENT":
                        problems.append(f"{name}: evidence {eid} is {st}")
                    elif e["subject"]["source_commit"] != candidate:
                        problems.append(f"{name}: evidence {eid} names another candidate")
                    elif e["result"]["outcome"] != "PASS":
                        problems.append(f"{name}: evidence {eid} is {e['result']['outcome']}")
                    elif oid is not None and e.get("obligation_id") != oid:
                        problems.append(f"{name}: evidence {eid} is filed under obligation {e.get('obligation_id')}")
                    elif crit not in need:
                        problems.append(f"{name}: evidence {eid} is for criterion {crit}, not one it covers")
                    else:
                        good.append(eid)
                        covered.add(crit)
                if not good:
                    problems.append(f"{name}: no current authenticated PASS evidence for the product candidate")
                evidence[name] = sorted(good)
                if good and need - covered:
                    problems.append(f"{name}: no current authenticated PASS evidence for covered criteria "
                                    f"{sorted(need - covered)}")

        body = {"format": FORMAT, "project_id": project_id, "candidate": candidate, "tree": tree,
                "candidate_digest": rec.get("candidate_digest") if rec else None,
                "requirements": dict(sorted(versions.items())), "criteria": list(criteria),
                "design": ({"id": design.entity_id, "version": design.version,
                            "content_digest": record_digest(comp)} if design is not None and comp is not None else None),
                "protected_suite": suite, "policy_bundle_digest": policy,
                "obligations": obligations, "cli_criteria": list(cli),
                "system_verification": rec["id"] if rec else None, "evidence": evidence}
        return body | {"digest": record_digest(body), "qualifying": not problems, "problems": problems}

    scope.environment_digest_of = environment_digest_of      # Fverify-03 (checkpoint 23 full review)
    return scope


__all__ = ["FORMAT", "product_qualification"]
