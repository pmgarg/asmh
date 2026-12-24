"""S2.8.2 on the composed phase 2 plane (FR-VR-37, K04): the seeded defect "regression after integration" on a real repository.
A branch whose unit checks and protected test pass alone, and a main that was moved by another branch that passes alone, merge
without a textual conflict; the plane's own workers verify the exact merge tree, run its MERGE_CANDIDATE product session in the
sandbox, and refuse the merge. The clean branch from the same base is authorised by the same plane.

What it trusts: the merge tree the plane's integration controller computed on the host, and the session the plane's product
validation stored for exactly that tree. Nothing of the plane is replaced here."""
from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

from tests.dev import test_product_validation as TPV
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_merge_tree_regression import repository  # noqa: E402
from test_product_runtime import SERVICES, needs_grader  # noqa: E402

LIST = b"""import json, os, urllib.request


def test_the_expenses_are_listed_over_http():
    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/api/expenses', timeout=10) as r:
        assert isinstance(json.load(r)['items'], list)
"""


@needs_grader
@pytest.mark.parametrize("branch, action", [("b", "RETURNED_TO_PLANNING"), ("c", "AUTHORISED")])
def test_a_regression_only_the_merge_tree_has_blocks_the_merge(flow, tmp_path, branch, action):  # noqa: F811
    r = repository(tmp_path / "product")
    f = flow(bb_test=LIST, interface={"kind": "API_OPERATION", "signature": {
        "operation": "GET /api/expenses", "event_in": "list.requested", "event_out": "list.done"}},
        product={"repo": r["repo"], "candidate": r[branch], "services": SERVICES,
                 "interfaces": [{"id": "IF-EXPENSES-PAGE", "kind": "UI_VIEW"}], "runs": {
            "service_command": ("sh", "-c", "cd /ws && exec python -m expenses_app.server")}})
    head = f.host.head("main")
    (a,) = f.verify()
    assert head == r["a"] and a["action"] == "T12", a                      # the branch passes alone
    (a,) = f.worker("integration")
    assert a["action"] == "WAITING" and "QA registers" in a["reason"], a            # no manifest: nothing is authorised
    pv, pid = f.plane.product, f.p.prj
    m = copy.deepcopy(TPV.real_manifest())
    for x in m["journeys"] + m["checks"]:
        x["criteria"] = [f.crit]
    reg = pv.registry(pid)
    reg.attest_obligations(m["journeys"] + m["checks"], {"kind": "human", "id": "quinn"})
    reg.register(m, pv.requirements(pid), produced_by=TPV.AGENT)
    (a,) = f.worker("integration")
    tree = r[f"tree_{branch}"]
    s = pv.current_merge_session(pid, tree)
    assert s is not None and s.record["binding"]["artifact"] == tree, a
    assert s.record["comparisons"]["candidate_alone"]["verdict"] == "PASS"          # and alone as a running product too
    assert a["action"] == action, (a, s.record["reasons"])
    mr = f.plane.integration.project_requests()[f.mr]
    assert mr.integration.outcome == "PASS" and f.host.head("main") == head         # every test of the merge tree is green
    if branch == "c":
        assert mr.binding["product_validation"]["session"] == s.id and mr.binding["tree"] == tree
        return
    assert any("K04" in x and "FAIL" in x for x in a["reasons"]) and mr.intent is None, a
    assert {t["class"] for t in (x["record"] for x in f.rows("defect_ticket"))} & {"REGRESSION_AFTER_INTEGRATION"}
