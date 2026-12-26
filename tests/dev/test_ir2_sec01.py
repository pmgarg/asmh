"""SEC-01, the part that needs no change request (NFR-PR-02): the retention periods come from the deployment file, per data class and
project, and the reports say which stores no period is applied to yet. Before, the file had no such key and the daily job's success read as
if everything had been covered. Expiry of the state store, artifacts, evidence and logs is NOT implemented here."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, new_id
from asmh.evals import data_protection_ops as O
from asmh.evals import deployment as D
from tests.dev.test_at_production_root import ROOT, Deployment, lifecycle_signer  # noqa: F401 - fixture
from tests.dev.test_ir2_sec07 import composed


def test_the_deployment_file_sets_the_periods_per_class_and_project(tmp_path, lifecycle_signer):  # noqa: F811
    dep, mine, other = Deployment(tmp_path), new_id("prj"), new_id("prj")
    dep.write({**dep.doc, D.RETENTION: {"*": {"PROMPT_TRACE": 5}, mine: {"PROMPT_TRACE": 1, "SPEC": 7}}})
    cp = composed(dep, lifecycle_signer)
    s, day = cp.data_protection.store, 86400.0
    kept = {(p, c): s.get(s.write(p, c, b"synthetic")) for p in (mine, other) for c in ("PROMPT_TRACE", "SPEC")}
    assert {k: round((r.retain_until - r.created_at) / day) for k, r in kept.items()} == {
        (mine, "PROMPT_TRACE"): 1, (mine, "SPEC"): 7, (other, "PROMPT_TRACE"): 5, (other, "SPEC"): 3650}


@pytest.mark.parametrize("bad", [{"*": {"PROMPT_TRACES": 5}}, {"*": {"SPEC": 0}}, {"*": {"SPEC": True}}, {"*": {"SPEC": "9"}}, {"*": {"SECRET": 1}},
                                 {"mine": {"SPEC": 1}}, {"*": 5}, [1]])
def test_a_period_that_means_nothing_refuses_the_deployment(tmp_path, bad, lifecycle_signer):  # noqa: F811
    dep = Deployment(tmp_path)
    dep.write({**dep.doc, D.RETENTION: bad})
    with pytest.raises(PolicyDenied, match="retention_days"):
        composed(dep, lifecycle_signer)


def test_the_reports_name_the_stores_without_retention(tmp_path, lifecycle_signer):  # noqa: F811
    dep = Deployment(tmp_path)
    st = D.compose_data_protection(dep.plane(), dep.config, signer=lifecycle_signer, qualified=True, checkout=ROOT, encryption_status=dep.status)
    assert st.as_report()["retention_not_enforced"] == list(D.NO_RETENTION)
    r = O.run(dep.config, states=dep.enc / "none", checkout=ROOT, encryption_status=dep.status)
    assert r["status"] == "OK" and "evidence" in r["retention_not_enforced"]
