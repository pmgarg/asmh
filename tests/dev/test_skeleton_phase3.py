"""Shapes of the phase 3 modules against the frozen baseline: K5 schema keys resolve and accept the K5 examples, the enumerations equal
the LLD lists, and the target adapters have the signatures of the core protocol.

Until 2026-12-28 this file also proved that the phase 3 modules refuse everything and that nothing imports them. The owner started phases
3 to 6 that day; what the modules do is proven in test_p3_*.py and test_phase3_*.py."""
from __future__ import annotations

import inspect
import json
from pathlib import Path

from asmh.api import integrations
from asmh.discovery import report, validation_plan
from asmh.knowledge import catalogue, lifecycle
from asmh.schemas.registry import k5

ROOT = Path(__file__).resolve().parents[2]


def test_target_adapters_follow_the_core_protocol():
    from asmh.core.api import TargetAdapter
    for cls in (integrations.RepositoryHostAdapter, integrations.IssueTrackerAdapter):
        for name in ("perform", "observe"):
            want = inspect.signature(getattr(TargetAdapter, name))
            assert inspect.signature(getattr(cls, name)) == want, (cls.__name__, name)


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
    assert catalogue.STORY == "S3.2.2" and validation_plan.STORY == "S3.3.2"
    assert len(report.STEPS) == 11 and report.STEPS[-1] == "submit"
