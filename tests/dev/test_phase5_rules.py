"""Phase 5 trusted rules (batch 2 of skeleton workstream S-2): SR-03, SR-06, SR-20 (asmh.verify.scientific.rules),
SR-19 (asmh.sched.nversion_rules), SR-09, SR-12, SR-13, SR-16 (asmh.research.deep.rules).

Substitution test: the production functions replace their counterparts in the frozen reference kernel
(design/baseline/tools/asmh_ref/semantic.py, read-only executable specification) and the kernel's own counterexample
suites run on top of them: audit AU7-H01, H03, H05, H06, H07 (negative cases and positive controls, kernel paths
included), reviewer CX-5 to CX-8, RX2-A3 and RX4-15 (B15). Every record must pass. Then differential property tests
against the reference for the numeric rules, and direct cases for behaviour the production form changes (RFC 8785
digests, fail-closed unknown numeric mode). These rules are reached at runtime only through gated operations that
refuse below runtime phase 5 (test_phase5_skeleton.py)."""
from __future__ import annotations

import math
import pathlib
import random
import sys

import pytest

from asmh.core.api import record_digest
from asmh.research.deep import rules as RR
from asmh.sched import nversion_rules as NR
from asmh.verify.scientific import rules as VR

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASE = ROOT / "design" / "baseline"
sys.path.insert(0, str(BASE / "tools"))
from asmh_ref import semantic as REF  # noqa: E402  (read-only executable specification)

PORTED = {
    VR: ["numeric_pass", "validate_before_freeze", "sr03_paper_contract", "contract_targets", "derive_replay",
         "sr06_replay", "derive_reverify", "sr20_repair"],
    NR: ["derive_selection", "sr19_selection"],
    RR: ["subtask_spec_digest", "claim_answers", "answered_unknowns", "accepted_subtasks", "ready_frontier",
         "derive_outcome", "sr09_research_plan", "derive_claim", "sr12_claims", "derive_report_audit", "sr13_report",
         "derive_spike", "sr16_spike"],
}


@pytest.fixture
def production_rules(monkeypatch):
    for mod, names in PORTED.items():
        for n in names:
            assert hasattr(REF, n), n
            monkeypatch.setattr(REF, n, getattr(mod, n))
    monkeypatch.setattr(REF, "_dep_ok", RR._dep_ok)


def _run(module_name: str, case_fns: list[str]) -> list[dict]:
    import importlib
    m = importlib.import_module(f"asmh_ref.{module_name}")
    m.R.clear()
    for f in case_fns:
        getattr(m, f)(str(BASE))
    return list(m.R)


SUITES = [
    ("audit7_counterexamples", ["h01", "h03", "h05", "h06", "h07"],
     {"AU7-H01n", "AU7-H01n2", "AU7-H01p", "AU7-H01k", "AU7-H01kp", "AU7-H03n", "AU7-H03n2", "AU7-H03p", "AU7-H05p",
      "AU7-H05n", "AU7-H05n2", "AU7-H05n3", "AU7-H06n", "AU7-H06n2", "AU7-H06n3", "AU7-H06p", "AU7-H07n", "AU7-H07n2",
      "AU7-H07p", "AU7-H07k", "AU7-H07kp", "AU7-H07k2"}),
    ("reviewer_counterexamples", ["cx5", "cx6", "cx7", "cx8"], {"CX-5a", "CX-5b", "CX-5c", "CX-6", "CX-7", "CX-8"}),
    ("reviewer2_counterexamples", ["a3"], {"RX2-A3"}),
    ("reviewer4_counterexamples", ["b15_source_identity"], None),
]


@pytest.mark.parametrize("suite,fns,expected_ids", SUITES, ids=[s[0] for s in SUITES])
def test_reference_counterexamples_pass_on_production_rules(production_rules, suite, fns, expected_ids):
    records = _run(suite, fns)
    assert records, "the suite produced no records"
    if expected_ids is not None:
        assert expected_ids <= {r["id"] for r in records}
    failed = [(r["id"], r["detail"]) for r in records if not r["pass"]]
    assert failed == []


@pytest.mark.parametrize("suite,fns", [(s[0], s[1]) for s in SUITES[:2]], ids=[s[0] for s in SUITES[:2]])
def test_reference_counterexamples_fail_without_the_rules(monkeypatch, suite, fns):
    """Control: with the ported rules replaced by accept-everything stubs, the same rule-level suites find gaps, so the
    substitution test above cannot pass vacuously."""
    monkeypatch.setattr(REF, "validate_before_freeze", lambda pc, *a, **k: {"status": "PASS", "violations": []})
    monkeypatch.setattr(REF, "derive_claim", lambda c, s: {"status": "SUPPORTED", "independent_origins": 2})
    monkeypatch.setattr(REF, "derive_report_audit", lambda r, led: {"status": "PASS", "unsupported": []})
    monkeypatch.setattr(REF, "accepted_subtasks", lambda p, led=None, s=(): {x["id"] for x in p["subtasks"]})
    monkeypatch.setattr(REF, "sr20_repair", lambda *a, **k: [])
    monkeypatch.setattr(REF, "derive_selection",
                        lambda sel, ev=None: (sel["candidates"][0]["candidate_no"], "SELECTED", []))
    monkeypatch.setattr(REF, "contract_targets", lambda c: {})
    records = _run(suite, fns)
    assert sum(not r["pass"] for r in records) >= 2


def test_production_rules_are_the_ones_exercised(production_rules):
    for mod, names in PORTED.items():
        assert all(getattr(REF, n) is getattr(mod, n) for n in names)


# ---------------------------------------------------------------------------------------------- differential properties

_VALUES = [0.0, 1.0, -1.0, 0.5, 1e-9, 1e9, -3.25, math.inf, -math.inf, math.nan, True, None, "1"]


def test_numeric_pass_matches_the_reference():
    rnd = random.Random(20261215)
    for _ in range(4000):
        ref, val, a, r = (rnd.choice(_VALUES) if rnd.random() < 0.3 else rnd.uniform(-10, 10) for _ in range(4))
        mode = rnd.choice(VR.NUMERIC_MODES)
        assert VR.numeric_pass(ref, val, mode, a, r) == REF.numeric_pass(ref, val, mode, a, r), (ref, val, mode, a, r)


def test_numeric_pass_unknown_mode_fails_closed():
    assert VR.numeric_pass(1.0, 1.0, "ANY", 1, 1) is False


def test_spike_replay_matches_the_reference():
    rnd = random.Random(7)
    for _ in range(3000):
        names = rnd.sample(["acc", "loss", "lat"], rnd.randint(0, 3))
        claimed = [{"name": n, "option": "A", "value": rnd.choice([1.0, 2.0, math.nan, 0.0])} for n in names]
        replayed = [dict(m, value=m["value"] * rnd.choice([1.0, 1.05, 1.2]) if isinstance(m["value"], float) else 1.0)
                    for m in claimed if rnd.random() < 0.9]
        if replayed and rnd.random() < 0.1:
            replayed.append(dict(replayed[0]))
        rep = {"metrics": claimed}
        if rnd.random() < 0.9:
            rep["replay"] = {"metrics": replayed}
            if rnd.random() < 0.5:
                rep["replay"]["rel_tol"] = rnd.choice([0.01, 0.06, 0.5, -1, math.inf, None, "x"])
        assert RR.derive_spike(rep) == REF.derive_spike(rep), rep


def test_reverify_closure_matches_the_reference():
    rnd = random.Random(11)
    files = [f"f{i}.py" for i in range(8)]
    for _ in range(1500):
        deps = {f: rnd.sample(files, rnd.randint(0, 3)) for f in files}
        units = {f"U{i}": rnd.sample(files, rnd.randint(1, 2)) for i in range(5)}
        ticket = rnd.sample(files, rnd.randint(0, 3))
        cfg = rnd.random() < 0.1
        assert VR.derive_reverify(ticket, deps, units, cfg) == REF.derive_reverify(ticket, deps, units, cfg)


# ---------------------------------------------------------------------------------------------- production forms

def test_subtask_digest_is_the_rfc8785_record_digest():
    node = {"id": "ST-1", "question": "Which?", "type": "SEARCH", "addresses": ["U1"], "depends_on": ["ST-0"]}
    assert RR.subtask_spec_digest(node) == record_digest({"question": "Which?", "type": "SEARCH", "addresses": ["U1"]})
    assert RR.subtask_spec_digest(dict(node, depends_on=[])) == RR.subtask_spec_digest(node)     # RV11-J05-d
    assert RR.subtask_spec_digest(dict(node, question="Other?")) != RR.subtask_spec_digest(node)


def test_unparsable_source_host_has_no_identity():
    assert RR.url_host("https://[::1") == ""
    assert RR.url_host("https://Example.COM./paper") == "example.com"
    assert RR.canonical_name(" ACME  Labs, Inc. ") == RR.canonical_name("acme%20labs inc")


def test_spike_policy_tolerance_is_only_tightened():
    rep = {"metrics": [{"name": "m", "option": "A", "value": 1.0}],
           "replay": {"metrics": [{"name": "m", "option": "A", "value": 1.09}], "rel_tol": 5.0}}
    assert RR.derive_spike(rep) == "REPLAYED_CONSISTENT"           # 9% within policy 10%; 500% ignored
    rep["replay"]["metrics"][0]["value"] = 1.5
    assert RR.derive_spike(rep) == "REPLAY_FAILED"
    rep["replay"]["rel_tol"] = 0.01
    rep["replay"]["metrics"][0]["value"] = 1.05
    assert RR.derive_spike(rep) == "REPLAY_FAILED"                 # tightened to 1%
