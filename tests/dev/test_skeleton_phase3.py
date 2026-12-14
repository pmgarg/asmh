"""Phase 3 skeletons refuse every operation (fail closed) and are not wired into the product.

Skeleton workstream S-1 (owner 2026-12-14 16:21 UTC, "skeleton or some working part for other phases"). Phase 3 is not
authorised (governance/plans authorises phases 0-2), so these modules carry typed interfaces only. This test proves:
* every public operation of every skeleton class raises `Unavailable` (503, fail closed) naming its story and phase 3,
  enumerated by introspection so an operation added later cannot silently return;
* no module under asmh/ imports a skeleton, and the packages' public api.py export nothing from them;
* the shapes the skeletons name match the frozen baseline (K5 schema keys resolve and accept the K5 examples; the
  enumerations equal the LLD lists).
"""
from __future__ import annotations

import ast
import inspect
import json
from pathlib import Path

import pytest

from asmh.core.interfaces import Unavailable
from asmh.schemas.registry import k5

from asmh.api import integrations
from asmh.discovery import report, validation_plan
from asmh.knowledge import catalogue, lifecycle

ROOT = Path(__file__).resolve().parents[2]
SKELETON_MODULES = {
    "asmh.api.integrations": integrations,
    "asmh.discovery.report": report,
    "asmh.discovery.validation_plan": validation_plan,
    "asmh.knowledge.catalogue": catalogue,
    "asmh.knowledge.lifecycle": lifecycle,
}
SERVICES = [
    (report.DiscoveryEngine, (), "S3.2.1"),
    (validation_plan.ProductValidationPlanner, (), "S3.3.2"),
    (lifecycle.KnowledgeLifecycle, (), "S3.3.1"),
    (catalogue.OrganisationCatalogue, (), "S3.2.2"),
    (integrations.RepositoryHostAdapter, (None, None), "S3.1.1"),
    (integrations.IssueTrackerAdapter, (None, None), "S3.1.2"),
]


def _operations(cls):
    return [(n, f) for n, f in inspect.getmembers(cls, inspect.isfunction) if not n.startswith("_")]


def _call(bound, func):
    args, kwargs = [], {}
    for p in list(inspect.signature(func).parameters.values())[1:]:
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) or p.default is not p.empty:
            continue
        if p.kind == p.KEYWORD_ONLY:
            kwargs[p.name] = None
        else:
            args.append(None)
    return bound(*args, **kwargs)


@pytest.mark.parametrize("cls,ctor,story", SERVICES, ids=[c.__name__ for c, _, _ in SERVICES])
def test_every_operation_refuses(cls, ctor, story):
    ops = _operations(cls)
    assert ops, f"{cls.__name__} declares no operations"
    obj = cls(*ctor)
    for name, func in ops:
        with pytest.raises(Unavailable) as e:
            _call(getattr(obj, name), func)
        assert e.value.status == 503
        assert e.value.extensions == {"story": story, "phase": 3}, (cls.__name__, name)
        assert "phase 3 is not authorised" in e.value.detail


def test_target_adapters_follow_the_core_protocol_and_refuse_both_calls():
    from asmh.core.api import TargetAdapter
    for cls in (integrations.RepositoryHostAdapter, integrations.IssueTrackerAdapter):
        for name in ("perform", "observe"):
            want = inspect.signature(getattr(TargetAdapter, name))
            assert inspect.signature(getattr(cls, name)) == want, (cls.__name__, name)
        with pytest.raises(Unavailable):
            cls(None, None).observe({"kind": "MERGE"})   # a reconciler never gets ABSENT from a skeleton


def test_skeletons_are_not_wired_into_the_product():
    names = set(SKELETON_MODULES)
    for path in (ROOT / "asmh").rglob("*.py"):
        mod = ".".join(path.relative_to(ROOT).with_suffix("").parts)
        if mod in names:
            continue
        for node in ast.walk(ast.parse(path.read_text(), str(path))):
            if isinstance(node, ast.ImportFrom) and node.module:
                hit = {node.module} | {f"{node.module}.{a.name}" for a in node.names}
            elif isinstance(node, ast.Import):
                hit = {a.name for a in node.names}
            else:
                continue
            assert not hit & names, f"{mod} imports a phase 3 skeleton ({sorted(hit & names)})"


@pytest.mark.parametrize("pkg", ["asmh.discovery.api", "asmh.knowledge.api"])
def test_public_interfaces_stay_empty(pkg):
    assert __import__(pkg, fromlist=["__all__"]).__all__ == []


def test_named_k5_schemas_resolve_and_accept_the_baseline_examples():
    s = k5()
    ex = ROOT / "asmh/schemas/examples"
    for key, example in ((report.REPORT_SCHEMA, "artifacts/discovery-report"),
                         (report.SUBMIT_SCHEMA, "proposals/discovery-report-submit")):
        for name in ("valid-min.json", "valid-full.json"):
            s.validate(key, json.loads((ex / example / name).read_text()))
    assert s.schema(report.REPORT_SCHEMA)["properties"]["feasibility"]["properties"]["technical"]["enum"] == \
        [f.value for f in report.Feasibility]


def test_enumerations_equal_the_lld_lists():
    assert [k.value for k in lifecycle.EntryKind] == ["DECISION", "CONVENTION", "LESSON", "PATTERN", "ANTI_PATTERN",
                                                      "FAILED_APPROACH", "COMPATIBILITY", "DOMAIN_FACT"]
    assert [s.value for s in lifecycle.EntryStatus] == ["PROPOSED", "VERIFIED", "SUPERSEDED", "RETIRED"]
    # The phase 1 memory.propose kinds are the first three (C20 -> C20.1 extends them; CR-P3-3).
    assert k5().schema("proposals/memory-propose.schema.json")["properties"]["entry_kind"]["enum"] == \
        [k.value for k in lifecycle.EntryKind][:3]
    assert "AGENT_OBSERVATION" not in {b.value for b in lifecycle.PromotionBasis}
    assert len(report.STEPS) == 11 and report.STEPS[-1] == "submit"


def test_release_and_ops_packages_are_untouched_by_phase_3_skeletons():
    for pkg in ("release", "ops"):
        files = sorted(p.name for p in (ROOT / "asmh" / pkg).glob("*.py"))
        assert files == ["__init__.py", "api.py"], (pkg, files)
