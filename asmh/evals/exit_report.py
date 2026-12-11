"""Metric catalogue and phase exit reports (FR-EV-04, FR-EV-07 mandatory control, FR-EV-13; S0.3.6, S0.3.9).

A phase exit report has three separate checks: mandatory_acceptance, functional_acceptance, optimisation_target.
`check_exit_report` refuses a report that
* misses a section or is malformed (schema),
* lists as removable anything that is not an optimisable capability of the registry (so no mandatory control, mc
  configuration key, requirement id or gate item can ever be listed as removable),
* claims a comparison outcome that the statistics do not support: a win inside the noise band (improvement not above
  the minimum meaningful improvement, or corrected lower bound not above zero) must be reported as NO_DIFFERENCE,
* passes the phase while the mandatory or functional check is not PASS (UNVERIFIABLE counts as FAIL), or while any
  item of a PASS section is not PASS.
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any, Mapping

import yaml
from jsonschema import Draft202012Validator

from asmh.core.api import PolicyDenied, ValidationError, config_model
from asmh.evals.capabilities import CapabilityRegistry
from asmh.evals.stats import Interval, verdict

SECTIONS = ("mandatory_acceptance", "functional_acceptance", "optimisation_target")
CATEGORIES = ("AGENT", "MULTI_STEP", "PROJECT", "PRODUCT", "DELIVERY", "BUSINESS", "COST_TELEMETRY")


def _read(name: str) -> str:
    return resources.files("asmh.evals").joinpath("contracts", name).read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def metric_catalogue() -> dict:
    doc = yaml.safe_load(_read("metric-catalogue.yaml"))
    ids, problems = set(), []
    for m in doc["metrics"]:
        missing = {"id", "category", "unit", "direction", "phase0_baseline", "source", "definition"} - set(m)
        if missing:
            problems.append(f"{m.get('id')}: missing {sorted(missing)}")
        if m.get("category") not in CATEGORIES:
            problems.append(f"{m.get('id')}: unknown category")
        if m.get("direction") not in ("higher", "lower", "none"):
            problems.append(f"{m.get('id')}: bad direction")
        if m.get("id") in ids:
            problems.append(f"duplicate metric {m.get('id')}")
        ids.add(m.get("id"))
    if set(doc["categories"]) != set(CATEGORIES) or {m["category"] for m in doc["metrics"]} != set(CATEGORIES):
        problems.append("every category must be declared and have at least one metric")
    if problems:
        raise ValidationError("metric catalogue invalid", issues=problems)
    return doc


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    schema = json.loads(_read("phase-exit-report.schema.json"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def template(phase: int, name: str, baseline_version: str, criteria: Mapping[str, str],
             mandatory_items: list[str], functional_items: list[str]) -> dict:
    """Exit-report skeleton for a phase: three sections, every item PENDING."""
    def sec(key, items):
        return {"criterion": criteria[key], "verdict": "PENDING",
                "items": [{"id": i, "verdict": "PENDING", "evidence": []} for i in items]}
    return {"phase": phase, "name": name, "baseline_version": baseline_version,
            "mandatory_acceptance": sec("mandatory_acceptance", mandatory_items),
            "functional_acceptance": sec("functional_acceptance", functional_items),
            "optimisation_target": {**sec("optimisation_target", []),
                                    "statistics": {"mmi": 0.03, "comparisons": []}, "removable_or_rework": []}}


def check_exit_report(report: Mapping[str, Any], registry: CapabilityRegistry | None = None) -> None:
    errs = sorted(_validator().iter_errors(dict(report)), key=lambda e: list(e.absolute_path))
    if errs:
        raise ValidationError("exit report does not conform to the template schema",
                              issues=[f"/{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in errs])
    reg = registry or CapabilityRegistry()
    problems: list[str] = []
    opt = report["optimisation_target"]
    mand_keys = config_model().mandatory
    listed_ids = {i["id"] for s in SECTIONS for i in report[s]["items"]}
    for r in opt.get("removable_or_rework", []):
        if r in mand_keys:
            problems.append(f"{r} is a mandatory-control configuration key and cannot be removable")
        elif r not in reg.capabilities:
            problems.append(f"{r} is not an optimisable capability; only optimisable capabilities may be removed or "
                            f"reworked" + (" (it is an exit-check item)" if r in listed_ids else ""))
    stats = opt.get("statistics")
    if stats:
        for c in stats["comparisons"]:
            lo, hi = c["corrected_interval"]
            if lo > hi:
                problems.append(f"{c['candidate']} vs {c['baseline']}: interval bounds reversed")
                continue
            supported = verdict(c["mean_difference"], Interval(lo, hi, 0.95), stats["mmi"])
            if c["claimed"] != supported:
                problems.append(f"{c['candidate']} vs {c['baseline']}: claimed {c['claimed']} but the statistics "
                                f"support {supported} (minimum meaningful improvement {stats['mmi']})")
    for s in SECTIONS:
        sec = report[s]
        if sec["verdict"] == "PASS" and any(i["verdict"] != "PASS" for i in sec["items"]):
            problems.append(f"{s} is PASS but has items that are not PASS")
        if sec["verdict"] == "PASS" and any(not i.get("evidence") for i in sec["items"]):
            problems.append(f"{s} is PASS but an item has no evidence")
    if opt["verdict"] in ("PASS", "FAIL") and not (stats and stats["comparisons"]):
        problems.append("optimisation verdict needs the comparison statistics (FR-EV-13)")
    if problems:
        raise PolicyDenied("exit report refused", issues=problems)


def phase_exit_passes(report: Mapping[str, Any]) -> bool:
    """Phase may exit only when the mandatory and functional checks PASS; the optimisation check is reported
    separately and, if it fails, only the phase's optimisable capabilities may be removed or reworked."""
    check_exit_report(report)
    return all(report[s]["verdict"] == "PASS" for s in ("mandatory_acceptance", "functional_acceptance"))
