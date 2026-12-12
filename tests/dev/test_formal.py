"""S0.5.3 (FR-VR-30) builder tests for the formal-model tooling. The model checking itself (TLC) and the kernel
replay run in the CI job `formal` (tools/run_formal.py, tools/formal_conformance.py); these tests check the wiring."""
import importlib.util
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
FORMAL = ROOT / "asmh/verify/formal"


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"tools/{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


RUN, CONF = load("run_formal"), load("formal_conformance")
CMAP = json.loads((FORMAL / "conformance.json").read_text())


def test_every_model_file_has_its_invariants_and_fault_switch():
    for model, m in RUN.MODELS.items():
        src = (FORMAL / f"{model}.tla").read_text()
        assert f"MODULE {model}" in src and "Fault" in src
        for inv in m["invariants"]:
            assert re.search(rf"^{inv} ==", src, re.M), (model, inv)
        for f in m["faults"]:
            assert f'"{f}"' in src, (model, f)
        assert "asmh_ref" not in src and "kernel.py" not in src      # written from the SRS, not from kernel code


def test_every_injected_fault_is_mapped_to_kernel_cases():
    faults = {f"{mo}/{f}" for mo, m in RUN.MODELS.items() for f in m["faults"]}
    assert set(CMAP["faults"]) == faults
    assert all(CMAP["faults"][f] for f in faults)                     # no fault without a kernel counterpart
    assert set(CMAP["known_open"]) <= {c for cs in CMAP["faults"].values() for c in cs}


def test_conformance_logic_fails_both_ways():
    rows = {c: {"id": c, "pass": True} for cs in CMAP["faults"].values() for c in cs}
    for c in CMAP["known_open"]:
        rows[c] = {"id": c, "bypass": True}
    assert CONF.evaluate(CMAP, rows)[1] == []
    bad = dict(rows, **{"FA-J03-d": {"id": "FA-J03-d", "pass": False}})
    assert any("accepts the fault" in p for p in CONF.evaluate(CMAP, bad)[1])
    fixed = dict(rows, **{c: {"id": c, "bypass": False} for c in CMAP["known_open"]})
    assert any("now rejects" in p for p in CONF.evaluate(CMAP, fixed)[1])
    missing = {k: v for k, v in rows.items() if k != "RX5-04"}
    assert any("not found" in p for p in CONF.evaluate(CMAP, missing)[1])


def test_jar_is_pinned():
    assert re.fullmatch(r"[0-9a-f]{64}", RUN.TLA2TOOLS_SHA256) and RUN.TLA2TOOLS_URL.endswith("v1.7.4/tla2tools.jar")   # stable release, owner card 2026-12-12


def test_revocation_fault_is_modelled_and_mapped_to_kernel_regressions():
    """Review 02 IR15: Approval.tla models revocation between authorisation and execution; the fault that ignores
    revocation is a registered TLC fault and maps to reference-kernel stale-approval regression checks."""
    src = (FORMAL / "Approval.tla").read_text()
    assert re.search(r"^Revoke\(", src, re.M) and '"ignore_revocation"' in src
    assert "ignore_revocation" in RUN.MODELS["Approval"]["faults"]
    cases = CMAP["faults"]["Approval/ignore_revocation"]
    assert cases and set(cases) <= set(CMAP["negative_checks"])
    assert all(CMAP["negative_checks"][c] for c in cases)
