"""S1.4.6: autonomy policy matrix per profile, tighten-only (FR-POL-11; LLD C04.4; K6 section 4; AT-FR-POL-11).
A profile that loosens a base rule is refused at load; decisions cite the matrix entry used."""
from __future__ import annotations

import json

import pytest
import yaml

from asmh.policy.api import (PROFILES, BundleRefused, MatrixRefused, PolicyBundleRegistry, PolicyEngine, check_rows,
                             compile_into, load_matrix)
from asmh.core.store import InMemoryStateStore
from tests.dev.policy_fixtures import ROOT, action_input, copy_base, set_meta, sign

DESIGN = {"principal": "designer-1", "kind": "agent_role", "role": "planner", "run_id": "run_01J00000000000000000000000",
          "task_id": "tsk_01J00000000000000000000000", "task_kind": "DESIGN", "fencing_token": 1}
ROWS = [{"id": "design-no-shell", "task_kind": "DESIGN", "action_type": "tool.call", "risk_class": "LOW",
         "decision": "DENY"},
        {"id": "design-ask-spend", "task_kind": "DESIGN", "action_type": "spend.reserve", "risk_class": "*",
         "decision": "ASK", "required_role": "owner"}]


def write(tmp_path, rows, **top):
    p = tmp_path / "autonomy.yaml"
    p.write_text(yaml.safe_dump({"profile": "test", "version": 1, "rows": rows, **top}))
    return p


def test_web_saas_matrix_loads_and_is_digest_pinned():
    m = load_matrix(PROFILES / "web-saas.autonomy.yaml")
    assert m.profile == "web-saas" and m.version == 1 and {r["decision"] for r in m.rows} <= {"ASK", "DENY"}
    assert m.data()["digest"] == load_matrix(PROFILES / "web-saas.autonomy.yaml").data()["digest"]


@pytest.mark.parametrize("row,why", [
    ({"decision": "ALLOW"}, "loosen"),
    ({"decision": "MODIFY"}, "not ASK or DENY"),
    ({"decision": "ASK"}, "required_role"),
    ({"decision": "ASK", "required_role": "contributor"}, "required_role"),
    ({"decision": "DENY", "required_role": "owner"}, "only meaningful"),
    ({"task_kind": "WRITING"}, "task_kind"),
    ({"action_type": "rm.rf"}, "action_type"),
    ({"risk_class": "EXTREME"}, "risk_class"),
    ({"bypass_floor": True}, "unknown keys"),
    ({"id": ""}, "id missing"),
])
def test_at_fr_pol_11_loosening_or_malformed_rows_refused_at_load(tmp_path, row, why):
    base = {"id": "r1", "task_kind": "*", "action_type": "deploy", "risk_class": "*", "decision": "DENY"}
    with pytest.raises(MatrixRefused) as e:  # AT-FR-POL-11: NEGATIVE loosening-row-refused-at-load
        load_matrix(write(tmp_path, [{**base, **row}]))
    assert why in str(e.value)


def test_duplicate_ids_and_bad_header_refused(tmp_path):
    r = {"id": "a", "task_kind": "*", "action_type": "deploy", "risk_class": "*", "decision": "DENY"}
    assert any("duplicated" in p for p in check_rows([r, dict(r)]))
    with pytest.raises(MatrixRefused):
        load_matrix(write(tmp_path, [r], extra=1))
    p = tmp_path / "v.yaml"
    p.write_text(yaml.safe_dump({"profile": "x", "version": 0, "rows": []}))
    with pytest.raises(MatrixRefused):
        load_matrix(p)


@pytest.fixture
def matrix_registry(policy_trust, policy_keys, tmp_path):
    b = copy_base(tmp_path / "with-matrix")
    compile_into(b, load_matrix(write(tmp_path, ROWS)))
    sign(b, policy_keys)
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(b)
    yield reg
    reg.close()


def test_at_fr_pol_11_decisions_cite_the_matrix_entry(matrix_registry):
    eng = PolicyEngine(matrix_registry, InMemoryStateStore())
    d = eng.decide(action_input("tool.call", "read_file", {"path": "src/a.py"}, subject=DESIGN))
    assert d["decision"] == "DENY" and "autonomy_matrix:design-no-shell" in d["reasons"]  # AT-FR-POL-11: POSITIVE decision-cites-matrix-entry
    d = eng.decide(action_input("spend.reserve", "acct", {"amount_usd": 1}, subject=DESIGN))
    assert d["decision"] == "ASK" and "autonomy_matrix:design-ask-spend" in d["reasons"]
    assert d["ask"] == {"approval_kind": "ASK", "required_role": "owner", "expires_in_s": 86400}
    d = eng.decide(action_input("tool.call", "read_file", {"path": "src/b.py"}))           # IMPLEMENTATION: base
    assert d["decision"] == "ALLOW"


def test_web_saas_matrix_compiles_into_a_loadable_bundle(policy_trust, policy_keys, tmp_path):
    b = copy_base(tmp_path / "ws")
    compile_into(b, load_matrix(PROFILES / "web-saas.autonomy.yaml"))
    sign(b, policy_keys)
    reg = PolicyBundleRegistry(policy_trust)
    try:
        reg.load(b)
        eng = PolicyEngine(reg, InMemoryStateStore())
        d = eng.decide(action_input("dep.add", "r", {"name": "r", "version": "1", "hash": "sha256:" + "c" * 64,
                                                     "registry": "pypi"}, risk="CRITICAL"))
        assert d["decision"] == "DENY" and "autonomy_matrix:impl-dep-add-critical" in d["reasons"]
    finally:
        reg.close()


def test_a_signed_bundle_whose_data_loosens_is_refused_and_the_previous_stays_active(base_registry, policy_keys,
                                                                                    tmp_path):
    active = base_registry.active()[0]
    b = copy_base(tmp_path / "loose")
    data = json.loads((b / "data.json").read_text())
    data["config"]["autonomy"]["rows"] = [{"id": "x", "task_kind": "*", "action_type": "deploy", "risk_class": "*",
                                           "decision": "ALLOW"}]
    (b / "data.json").write_text(json.dumps(data))
    set_meta(b, serial=5)
    sign(b, policy_keys)                                    # validly signed by both humans: still refused
    with pytest.raises(BundleRefused, match="tighten-only"):
        base_registry.load(b)
    assert base_registry.active()[0].digest == active.digest


def test_the_requirement_map_says_partly_met_while_no_row_is_in_force():
    """External review of 2026-12-28 (FR-12-3): the rows of the profile are in force only from a signed bundle that carries them. While the bundle a
    plane starts with has none, FR-POL-11 is not reported as proven."""
    in_force = json.loads((ROOT / "asmh/policy/bundles/base/data.json").read_text())["config"]["autonomy"]["rows"]
    rows = json.loads((ROOT / "candidates/integration/phase1-requirement-map.json").read_text())["rows"]
    (at,) = next(r for r in rows if r["requirement"] == "FR-POL-11")["acceptance_tests"]
    wanted = load_matrix(PROFILES / "web-saas.autonomy.yaml").data()["rows"]
    assert (at["builder_verdict"] == "PROVES") == (in_force == wanted) and (in_force or at["blocked_on"] == "OWNER")
