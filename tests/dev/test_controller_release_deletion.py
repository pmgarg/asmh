"""CR-0137 (PROPOSED: counts for no acceptance before the owner approves it). AT-FR-OP-08: of a deletion test counts in the row RELEASE_DATA what the
verification service signed itself at exactly the released commit and nobody revoked (asmh/verify/controller_release_data.py `_OwnEvidence`).

Real: the service, its run of the product's tests and its signature. The row PROBE only opens the evidence, so that no container of staging is needed."""
from __future__ import annotations

import copy
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied
from asmh.release.api import deletion_tested
from asmh.verify.controller_gates import GATES, Found, Gate
from asmh.verify.controller_orders import REVOCATION
from asmh.verify.controller_release_data import _OwnEvidence
from tests.dev.test_controller_gates import gate  # noqa: F401 (fixture)
from tests.dev.test_controller_release_product import release  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ, zone  # noqa: F401 (fixture)


@pytest.fixture
def opened(release, monkeypatch):  # noqa: F811
    def find(session, job, a):
        got = [_OwnEvidence(session, a).verify_evidence(e) for e in a.about["evidence"]]
        seen.append([(v.key_project, v.record) for v in got])
        return Found({"suite_id": "probe", "digest": "sha256:" + "0" * 64}, {}, "", {})
    seen: list = []
    monkeypatch.setitem(GATES, "PROBE", Gate(find, {"evidence": (list, tuple)}, of_task=False))

    def ask(evidence, commit=None, tree=None):
        c = SimpleNamespace(commit=commit or release.commit, tree=tree or release.tree)
        release.gate.ask("PROBE", c, {"evidence": evidence}, other=c.commit, task="")
        return seen[-1]
    return ask


def test_the_services_own_record_of_a_deletion_test_counts_until_it_is_revoked(release, opened, zone):  # noqa: F811
    got = opened(release.evidence)
    assert got and all(p == PRJ == r["project_id"] for p, r in got)
    m = {"project_id": PRJ, "source_commit": release.commit, "source_tree": release.tree}
    tested = deletion_tested([r for _p, r in got], m)
    assert tested(got[0][1]["obligation_id"]) is None and "no evidence" in tested("TO-OTHER")
    altered = copy.deepcopy(release.evidence[0])
    altered["payload"] = altered["payload"][:-8] + "AAAA" + altered["payload"][-4:]
    with pytest.raises(PolicyDenied, match="this service signed"):
        opened([altered])
    zone.controller.ledger(PRJ, {"kind": REVOCATION, "session": "s", "evidence": got[0][1]["id"]})
    with pytest.raises(PolicyDenied, match="nobody revoked"):
        opened(release.evidence)
