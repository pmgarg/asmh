"""S1.18.3: journeys, the expected-state model, exploration, session verdict and regression checks, compared with the reference
kernel (design/baseline/tools/asmh_ref) on the same act() products: the reference's generative mutants (random store, restart and
view faults, every view kind) and the seeded simulated faults. Equal observations in, equal verdicts, reasons, findings and
defects out. Real-product runs are in test_product_validation_real.py."""
from __future__ import annotations

import copy
import random
import sys
from pathlib import Path

import pytest

from asmh.verify import journeys as J
from tests.dev.kernel_differences import left_out

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import generative_apv as G  # noqa: E402
from asmh_ref import product_validation as RPV  # noqa: E402


def both(make, m):
    """Run the reference session and ours on two fresh, identical products; return both observation sets and verdicts."""
    p1, p2 = make(), make()
    ro = RPV.validate(copy.deepcopy(m), p1.act)
    oo = J.validate(copy.deepcopy(m), p2.act, lifecycle=RPV.run_lifecycle)
    return ro, RPV.derive_product_verdict(ro, m), oo, J.derive_product_verdict(oo, m)


def entity_of(m, where):
    """The entity a finding is about: of the operation, of the control's operation, of the view, or (after a restart) any."""
    ops = {o["name"]: o.get("entity") for o in m["interfaces"]["api"]}
    where = where.removeprefix("view ")
    if where == "restart" or where.startswith("page:"):
        return None
    return ops.get(where) or next((e for n, e in ops.items() if e and e.split("_")[0] in where), None)


def same(ro, rv, oo, ov, m):
    """Equal in everything but one thing, on purpose (V-RE-02): a record a view stops showing when it is changed, or that a view of
    changed records leaves out, is a REMARK about that view (open expenses, an archive) and no finding at the write. So the verdict
    stays, and a finding of the reference that ours lacks has our remark for a view of the same entity."""
    assert ov["verdict"] == rv["verdict"]
    assert oo["phases"] == ro["phases"]
    assert [(j["id"], j["verdict"], j["reason"]) for j in oo["journeys"]] == [(j["id"], j["verdict"], j["reason"]) for j in ro["journeys"]]
    ex_o, ex_r = oo.get("exploration") or {}, ro.get("exploration") or {}
    theirs = {(f["class"], f["where"]) for f in ex_r.get("findings") or []}
    ours = {(f["class"], f["where"]) for f in ex_o.get("findings") or [] if f["mandatory"]}
    remarks = [f["where"] for f in ex_o.get("findings") or [] if not f["mandatory"]]
    about = {entity_of(m, w) for w in remarks}
    missing = theirs - ours
    assert left_out("view_of_some_records", all(w.startswith("view ") for w in remarks) and (remarks or not missing)), (missing, ours)
    assert all(None in about or entity_of(m, w) in about | {None} for _c, w in missing), (missing, remarks)
    # what the reference takes for lost at a write, the check after the restart finds again
    assert all(c == "STATE_LOST_ON_RESTART" and missing for c, _w in ours - theirs), (ours - theirs, missing)
    assert len(ex_o.get("trajectory") or []) >= len(ex_r.get("trajectory") or [])          # ours also asks the store
    assert oo.get("unverified_views") == ro.get("unverified_views")
    if not remarks:
        assert {**ov, "reasons": sorted(ov["reasons"])} == {**rv, "reasons": sorted(rv["reasons"])}
        assert oo.get("unverified_writes") == ro.get("unverified_writes")
        assert sorted((d["class"], str(d.get("where")), d["route"]) for d in J.defects_from(oo)) == \
            sorted((d["class"], str(d.get("where")), d["route"]) for d in RPV.defects_from(ro))
    return bool(missing)


def test_generative_store_faults_match_reference():
    rng = random.Random(20261209)
    cases = [()] + [G.random_mutations(rng) for _ in range(120)]
    verdicts, other = set(), 0
    for muts in cases:
        ro, rv, oo, ov = both(lambda: G.Mutant(G.SPEC, muts), G.manifest())
        other += same(ro, rv, oo, ov, G.manifest())
        verdicts.add(ov["verdict"])
    assert not other                                 # a plain list shows every record (V-TB-01): no lost record is explained away here
    assert verdicts >= {"PASS", "FAIL"}                                    # non-vacuous: the clean product passes, faults fail


def test_generative_view_faults_match_reference():
    rng, other = random.Random(20261210), 0
    for _ in range(120):
        kinds = sorted(rng.sample(G.VIEW_KINDS, rng.randint(1, len(G.VIEW_KINDS))))
        muts = [(rng.choice(G.VIEW_FAULTS), rng.choice(kinds), 0) for _ in range(rng.randint(0, 2))]
        spec = G.view_spec(kinds)
        m = G.view_manifest(spec)
        ro, rv, oo, ov = both(lambda: G.ViewMutant(spec, muts, page_rows="page" in kinds), m)
        other += same(ro, rv, oo, ov, m)
    assert 0 < other < 20                                                  # non-vacuous: some views leave out changed records


SAMPLE_MANIFEST = {
    "profile": {"category": "WEB_APPLICATION", "adapters": ["BROWSER", "API"], "oracles": ["STATE_MODEL"]},
    "dependencies": [{"name": "db", "role": "DATASTORE"}],
    "interfaces": copy.deepcopy(RPV.SAMPLE_PRODUCT["interfaces"]),
    "journeys": [{"id": "J-add", "criteria": ["req_01J00000000000000000000001.AC1"], "mandatory": True,
                  "steps": [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}},
                            {"do": "expect_listed", "op": "list_expenses"}, {"do": "restart"},
                            {"do": "expect_listed", "op": "list_expenses"}, {"do": "expect_stored", "entity": "expense"}]}]}


@pytest.mark.parametrize("faults", [(), ("DEAD_CONTROL:add-expense",), ("FE_BE_MISMATCH:create_expense",), ("NO_PERSIST",),
                                    ("LOST_ON_RESTART",), ("CRASH_ON:create_expense",), ("MOCK_HIDES:db",), ("NO_START",),
                                    ("BROKEN_OP:list_expenses",), ("DEAD_CONTROL:add-expense", "LOST_ON_RESTART")])
def test_seeded_simulated_faults_match_reference(faults):
    ro, rv, oo, ov = both(lambda: RPV.SimProduct(RPV.SAMPLE_PRODUCT, set(faults)), SAMPLE_MANIFEST)
    assert not same(ro, rv, oo, ov, SAMPLE_MANIFEST)
    assert (ov["verdict"] == "PASS") == (faults == ())


def test_regressions_and_exercised_match_reference():
    _, _, bad, _ = both(lambda: RPV.SimProduct(RPV.SAMPLE_PRODUCT, {"DEAD_CONTROL:add-expense"}), SAMPLE_MANIFEST)
    tickets = [dict(d, regression_test=f"RT-{i}") for i, d in enumerate(J.defects_from(bad))]
    tickets += [{"class": "PACKAGING_DIFFERENCE", "where": "packaging", "regression_test": "RT-p"},
                {"class": "START_FAILURE", "where": "startup", "regression_test": "RT-s"}]
    for faults in [(), ("DEAD_CONTROL:add-expense",), ("NO_START",)]:
        _, _, ro, _ = both(lambda: RPV.SimProduct(RPV.SAMPLE_PRODUCT, set(faults)), SAMPLE_MANIFEST)
        for comps in [(), ("packaging",)]:
            assert J.regressions(ro, tickets, comps) == RPV.regressions(ro, tickets, comps)
            for t in tickets:
                assert J.exercised(ro, t, comps) == RPV.exercised(ro, t, comps)
    fixed = both(lambda: RPV.SimProduct(RPV.SAMPLE_PRODUCT, set()), SAMPLE_MANIFEST)[2]
    assert J.regressions(fixed, tickets[:1])[tickets[0]["regression_test"]] == "NOT_RECURRED"


def test_exhausted_exploration_is_unverifiable_never_pass():
    p = RPV.SimProduct(RPV.SAMPLE_PRODUCT, set())
    ex = J.Explorer(p.act, {"pages": ["expenses"], "api": RPV.SAMPLE_PRODUCT["interfaces"]["api"], "examples": {}, "state": None},
                    budget=2).run()
    assert not ex.complete
    obs = {"phases": {x: "PASS" for x in J.PHASES}, "journeys": [], "checks": [],
           "exploration": {"completed": ex.complete, "incomplete": True, "findings": []}}
    assert J.derive_product_verdict(obs, {"journeys": []})["verdict"] == "UNVERIFIABLE"
