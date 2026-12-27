"""S2.2.2, S2.2.3, S2.2.4: ADR rule compilation and the ARCHITECTURE gate, ISO/IEC 25010 targets and QLT-1,
interface-and-test-first planning (FR-AC-01 .. FR-AC-04; LLD C10.8, C13.19, C10.10).

Acceptance:
* S2.2.2 (AT-FR-AC-01, AT-FR-AC-02): each accepted ADR with a checkable rule has an executable check in the suite;
  a seeded layering violation fails the gate.
* S2.2.3 (AT-FR-AC-03): the quality gate lists every target with its check result.
* S2.2.4 (AT-FR-AC-04): implementation tasks for a requirement are planned only after its design compilation has a
  COMPLETE coverage report.
"""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from asmh.arch.adr_checks import (adr_problems, architecture_items, check_contract_static, check_layering, compile_checks, run_check,
                                  suite_problems)
from asmh.arch.design_first import plan_refusals, planning_refusals
from asmh.arch.quality import quality_gate, set_before_coding, target_problems
from asmh.core.interfaces import new_id

ADR = {"id": new_id("adr"), "version": 1, "status": "ACCEPTED", "title": "Layered app", "choice": "layers",
       "options": [{"name": "layers", "pros": [], "cons": [], "evidence_claims": ["CLM-1"]},
                   {"name": "flat", "pros": [], "cons": []}], "evidence_refs": [{"id": new_id("rse"), "version": 1}],
       "checks": [{"kind": "LAYERING", "ref": "boundaries/layers"}, {"kind": "CONTRACT_TEST", "ref": "contracts/api"},
                  {"kind": "MIGRATION_TEST", "ref": "migrations/roundtrip"},
                  {"kind": "FITNESS_FUNCTION", "ref": "fitness/p95"}]}
SPECS = {"boundaries/layers": {"layers": [{"name": "api", "modules": ["app.api"]},
                                          {"name": "domain", "modules": ["app.domain"]},
                                          {"name": "data", "modules": ["app.data"]}],
                               "independent": [["app.domain.orders", "app.domain.billing"]]},
         "contracts/api": {"openapi": "openapi.json"},
         "migrations/roundtrip": {"command": [sys.executable, "-c", "raise SystemExit(0)"]},
         "fitness/p95": {"metric": "p95_ms", "max": 200}}
GOOD = {"app/__init__.py": "", "app/api/__init__.py": "", "app/domain/__init__.py": "", "app/data/__init__.py": "",
        "app/api/routes.py": "from app.domain import orders\n",
        "app/domain/orders.py": "from ..data import store\n",
        "app/domain/billing.py": "import json\n",
        "app/data/store.py": "import sqlite3\n",
        "openapi.json": json.dumps({"paths": {"/expenses/{id}/approve": {"post": {}}}})}
COMP = {"interfaces": [{"id": "IF-APPROVE", "kind": "API_OPERATION",
                        "signature": {"method": "post", "path": "/expenses/{id}/approve"}}]}


def runner(argv, spec):
    r = subprocess.run(list(argv), capture_output=True, text=True, timeout=60)
    return {"exit_code": r.returncode, "output": r.stdout[-2000:]}


def results(files, metrics=None):
    checks, probs = compile_checks([ADR], SPECS)
    assert probs == []
    return checks, [run_check(c, files=files, compilation=COMP, runner=runner, metrics=metrics or {"p95_ms": 120})
                    for c in checks]


def test_every_accepted_adr_rule_has_an_executable_check():
    checks, _ = compile_checks([ADR], SPECS)
    assert {c.kind for c in checks} == {"LAYERING", "CONTRACT_TEST", "MIGRATION_TEST", "FITNESS_FUNCTION"}
    assert suite_problems([ADR], checks) == []
    assert suite_problems([ADR], checks[:1])                                     # a missing check is reported
    _, probs = compile_checks([ADR], {k: v for k, v in SPECS.items() if k != "contracts/api"})
    assert probs and "no rule spec" in probs[0]
    assert compile_checks([dict(ADR, status="PROPOSED")], SPECS) == ([], [])     # only accepted ADRs compile
    assert adr_problems(ADR) == []
    assert adr_problems(dict(ADR, choice="other", options=ADR["options"][:1]))


def test_clean_repository_passes_architecture_items():
    _, rs = results(GOOD)
    assert {r["kind"]: r["verdict"] for r in rs} == {"LAYERING": "PASS", "CONTRACT_TEST": "PASS",
                                                     "MIGRATION_TEST": "PASS", "FITNESS_FUNCTION": "PASS"}
    items = architecture_items(rs)
    assert items["ARC-1"]["verdict"] == "PASS" and items["ARC-3"]["score"] == 1.0


def test_seeded_layering_violation_fails_the_gate():
    bad = dict(GOOD, **{"app/data/store.py": "from app.api import routes\n"})            # upward dependency
    _, rs = results(bad)
    lay = next(r for r in rs if r["kind"] == "LAYERING")
    assert lay["verdict"] == "FAIL" and "upward dependency" in lay["evidence"][0]
    assert architecture_items(rs)["ARC-1"]["verdict"] == "FAIL"
    dyn = dict(GOOD, **{"app/domain/orders.py": "import importlib\nimportlib.import_module('app.api.routes')\n"})
    assert check_layering(SPECS["boundaries/layers"], dyn)["verdict"] == "FAIL"          # dynamic import seen
    indep = dict(GOOD, **{"app/domain/billing.py": "from app.domain.orders import x\n"})
    assert check_layering(SPECS["boundaries/layers"], indep)["verdict"] == "FAIL"
    broken = dict(GOOD, **{"app/domain/billing.py": "def (:\n"})
    assert check_layering(SPECS["boundaries/layers"], broken)["verdict"] == "UNVERIFIABLE"


def test_contract_migration_and_fitness_failures():
    no_op = dict(GOOD, **{"openapi.json": json.dumps({"paths": {}})})
    _, rs = results(no_op)
    assert next(r for r in rs if r["kind"] == "CONTRACT_TEST")["verdict"] == "FAIL"
    assert architecture_items(rs)["ARC-1"]["verdict"] == "FAIL"
    spec = dict(SPECS, **{"migrations/roundtrip": {"command": [sys.executable, "-c", "raise SystemExit(3)"]}})
    checks, _ = compile_checks([ADR], spec)
    mig = next(c for c in checks if c.kind == "MIGRATION_TEST")
    assert run_check(mig, runner=runner)["verdict"] == "FAIL"
    assert run_check(mig, runner=None)["verdict"] == "UNVERIFIABLE"                       # never PASS without a run
    _, rs = results(GOOD, metrics={"p95_ms": 450})
    items = architecture_items(rs)
    assert items["ARC-1"]["verdict"] == "PASS" and items["ARC-3"]["verdict"] == "FAIL"
    assert architecture_items(rs, suite_gaps=["ADR x: LAYERING missing"])["ARC-1"]["verdict"] == "FAIL"


# ------------------------------------------------------------------------------------------- S2.2.3
TARGETS = [
    {"id": "NFR-1", "version": 1, "characteristic": "performance efficiency", "metric": "p95_latency", "operator": "<=",
     "value": 200, "unit": "ms", "check": {"kind": "METRIC", "ref": "load/p95"}, "set_at": "2026-12-14T09:00:00.000Z"},
    {"id": "NFR-2", "version": 1, "characteristic": "Reliability", "metric": "availability", "operator": ">=",
     "value": 99.5, "unit": "%", "check": {"kind": "METRIC", "ref": "slo/avail"}, "set_at": "2026-12-14T09:00:00.000Z"},
    {"id": "NFR-3", "version": 1, "characteristic": "usability", "metric": "wcag_violations", "operator": "==",
     "value": 0, "unit": "count", "check": {"kind": "SCAN", "ref": "axe"}, "set_at": "2026-12-14T09:00:00.000Z"},
]
VC = "asmh-verification-controller"


def test_quality_gate_lists_every_target_with_its_result():
    m = {"NFR-1": {"value": 150, "by": VC, "ref": "evd_1"}, "NFR-2": {"value": 99.1, "by": VC, "ref": "evd_2"}}
    g = quality_gate(TARGETS, m)
    assert [r["target"] for r in g["rows"]] == ["NFR-1", "NFR-2", "NFR-3"]
    assert [r["verdict"] for r in g["rows"]] == ["PASS", "FAIL", "UNVERIFIABLE"]
    assert g["verdict"] == "FAIL" and g["characteristics"] == ["INTERACTION_CAPABILITY", "PERFORMANCE_EFFICIENCY", "RELIABILITY"]
    m["NFR-2"]["value"], m["NFR-3"] = 99.9, {"value": 0, "by": VC}
    assert quality_gate(TARGETS, m)["verdict"] == "PASS"
    m["NFR-3"]["by"] = "builder"                                       # a builder-reported number never counts
    assert quality_gate(TARGETS, m)["verdict"] == "FAIL"
    assert quality_gate([], {})["verdict"] == "FAIL"


def test_targets_must_be_measurable_checked_and_set_before_coding():
    assert target_problems(TARGETS[0]) == []
    bad = dict(TARGETS[0], characteristic="speed", value="fast", check={})
    assert len(target_problems(bad)) == 3
    assert set_before_coding(TARGETS, "2026-12-14T10:00:00.000Z") == []
    assert set_before_coding(TARGETS, "2026-12-14T08:00:00.000Z")


# ------------------------------------------------------------------------------------------- S2.2.4
REQ = new_id("req")
C1, C2 = f"{REQ}.AC1", f"{REQ}.AC2"
COMPILER = {"id": "design-agent", "kind": "agent_role"}
COMPILATION = {"produced_by": {"principal": COMPILER}, "requirement_versions": [{"id": REQ, "version": 3}],
               "interfaces": [{"id": "IF-A", "realises": [C1]}, {"id": "IF-B", "realises": [C2]}],
               "test_obligations": [{"id": "TO-A", "criteria": [C1], "interfaces": ["IF-A"]},
                                    {"id": "TO-B", "criteria": [C2], "interfaces": ["IF-B"]}]}
CREF = {"artifact_id": new_id("art"), "digest": "sha256:" + "44" * 32}
COVER = {"artifact_type": "DesignCoverageReport", "compilation": CREF, "verdict": "COMPLETE",
         "checked_by": {"id": VC, "kind": "service"}}
TASK = {"id": new_id("tsk"), "kind": "IMPLEMENTATION", "requirement_refs": [{"id": REQ, "version": 3}],
        "interface_refs": [{"id": "IF-A", "version": 1}]}


def reqs(rid):
    return {"version": 3, "state": "APPROVED", "criteria": [C1, C2]} if rid == REQ else None


def test_implementation_waits_for_interfaces_tests_and_complete_coverage():
    kw = dict(requirements=reqs, compilation=COMPILATION, compilation_ref=CREF, coverage_report=COVER)
    assert planning_refusals(TASK, **kw) == []
    assert planning_refusals(TASK, **(kw | {"coverage_report": None})) == ["no design coverage report"]
    assert planning_refusals(TASK, **(kw | {"coverage_report": dict(COVER, verdict="INCOMPLETE")}))
    assert planning_refusals(TASK, **(kw | {"coverage_report": dict(COVER, checked_by=COMPILER)}))
    other = dict(COVER, compilation={"artifact_id": CREF["artifact_id"], "digest": "sha256:" + "55" * 32})
    assert planning_refusals(TASK, **(kw | {"coverage_report": other}))
    no_test = dict(COMPILATION, test_obligations=COMPILATION["test_obligations"][:1])
    why = planning_refusals(TASK, **(kw | {"compilation": no_test}))
    assert any("no test obligation covers" in w for w in why) and any("IF-B" in w for w in why)
    old = dict(COMPILATION, requirement_versions=[{"id": REQ, "version": 2}])
    assert any("version 2" in w for w in planning_refusals(TASK, **(kw | {"compilation": old})))
    assert planning_refusals(TASK, **(kw | {"compilation": None}))
    assert planning_refusals(dict(TASK, kind="DESIGN"), **(kw | {"compilation": None})) == []
    bad = plan_refusals([TASK, dict(TASK, id="t2", interface_refs=[{"id": "IF-Z", "version": 1}])], **kw)
    assert list(bad) == ["t2"]


@pytest.mark.parametrize("package", [True, False])
@pytest.mark.parametrize("text", ["from shop.ui import views", "import shop.ui as u", "from shop.ui import *", "import shop.ui.fast"])
@pytest.mark.parametrize("rule", [{"layers": [{"name": "ui", "modules": ["shop.ui"]}, {"name": "db", "modules": ["shop.db"]}]},
                                  {"layers": [{"name": "db", "modules": ["shop.db"]}], "forbidden": [{"from": "shop.db", "to": "shop.ui"}]},
                                  {"layers": [{"name": "db", "modules": ["shop.db"]}], "independent": [["shop.db", "shop.ui"]]}])
def test_an_import_is_judged_by_its_own_name(rule, text, package):
    """FR-14-3 (FR-AC-02): with `shop/__init__.py` in the repository `import shop.ui` was judged as an import of `shop`."""
    files = {"shop/ui/views.py": "x = 1\n", "shop/db/store.py": text + "\n", **({"shop/__init__.py": ""} if package else {})}
    assert check_layering(rule, files)["verdict"] == "FAIL"
    assert check_layering(rule, {**files, "shop/db/store.py": "import shop\nimport shop.log\nimport os.path\n", "shop/log.py": ""})["verdict"] == "PASS"


@pytest.mark.parametrize("doc,right", [
    ({"openapi": "3.0.3", "servers": [{"url": "https://x.example/api/v1"}]}, "/api/v1/notes/{id}"), ({"openapi": "3.0.3"}, "/notes/{id}"), ({"swagger": "2.0", "basePath": "/v2"}, "/v2/notes/{id}"),
    ({"openapi": "3.0.3", "servers": [{"url": "https://x.example/{v}", "variables": {"v": {"default": "v3"}}}]}, "/v3/notes/{id}")])
def test_a_contract_check_reads_the_path_of_the_server(doc, right):
    """FR-14-1: the right route was "not in the OpenAPI document"."""
    def verdict(path, item=None):
        return check_contract_static({**doc, "paths": {"/notes/{note_id}": item or {"get": {}}}},
                                     {"interfaces": [{"id": "IF-A", "kind": "API_OPERATION", "signature": {"operation": f"GET {path}"}}]})["verdict"]
    assert verdict(right) == "PASS" and verdict("/api/v9/notes/{id}") == "FAIL"
    assert verdict("/own/notes/{id}", {"servers": [{"url": "/own"}], "get": {}}) == "PASS" == verdict("/own/notes/{id}", {"get": {"servers": [{"url": "/own"}]}})
