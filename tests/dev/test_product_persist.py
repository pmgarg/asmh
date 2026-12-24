"""S2.8.4, FR-VR-39: from phase 2 the evidence bundle of a product session outlives the call and the process.

TRUST: only the controller's uid writes the store file; the reader compares the bundle with the digest the event log binds. Probes: no
bundle, another process, a bundle altered (alone, or as a whole row), an altered or truncated access log, a store a sandbox or
another user could reach, and an agent as reader or writer. The composed case runs the plane itself."""
import json
import os
import sqlite3

import pytest

from asmh.core.api import NotFound, PolicyDenied, SqliteStateStore, ValidationError
from asmh.sched.integration.plane import verification_plane
from asmh.verify.product_persist import evidence_path, product_evidence_stores
from asmh.verify.product_validation import digest
from asmh.verify.service import CONTROLLER
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_verification_plane import _ports

PRJ = "prj_01J00000000000000000000001"
AGENT = {"kind": "agent_role", "id": "coder"}
BODY = {"session": "pvs-1", "observations": [{"x": 1.0}, {"y": [1, 2]}], "logs": ["ü"]}
D = digest(BODY)


def stores(root, **kw):
    return product_evidence_stores(lambda: "2026-12-12T10:00:00Z", human_roles=lambda i: {"quinn": {"qa"}}.get(i, ()), root=root, **kw)


def edit(root, sql, *a):
    with sqlite3.connect(evidence_path(root, PRJ)) as c:
        c.execute(sql, a)


@pytest.mark.parametrize("durable", [True, False])
def test_a_bundle_is_read_back_by_the_controller_and_a_qa_human_only(tmp_path, durable):
    of = stores(tmp_path / "p" if durable else None)
    s = of(PRJ)
    assert of(PRJ) is s
    with pytest.raises(NotFound):
        s.get(CONTROLLER, "evidence", D, purpose="t")
    for _ in range(2):                                   # a session whose commit failed writes both again
        s.put(CONTROLLER, "evidence", D, BODY, purpose="t")
        s.put(CONTROLLER, "session", "pvs-1", {"session": "pvs-1"}, purpose="t")
    assert s.get({"kind": "human", "id": "quinn"}, "evidence", D, purpose="review") == BODY
    for act in (lambda: s.get(AGENT, "evidence", D, purpose="t"), lambda: s.put(AGENT, "evidence", D, BODY, purpose="t"),
                lambda: s.get({"kind": "human", "id": "quinn2"}, "evidence", D, purpose="t")):
        with pytest.raises(PolicyDenied):
            act()
    assert [r.allowed for r in s.access_log()][-4:] == [True, False, False, False] and s.verify_log() == []


def test_another_process_reads_it_and_sees_the_denied_accesses(tmp_path):
    s = stores(tmp_path / "p")(PRJ)
    s.put(CONTROLLER, "evidence", D, BODY, purpose="t")
    with pytest.raises(PolicyDenied):
        s.get(AGENT, "evidence", D, purpose="t")
    with pytest.raises(ValidationError):
        s.put(CONTROLLER, "evidence", "sha256:" + "0" * 64, BODY, purpose="t")     # not under its own digest
    again = stores(tmp_path / "p")(PRJ)
    assert again.get(CONTROLLER, "evidence", D, purpose="t") == BODY
    assert [r.allowed for r in again.access_log()] == [True, False, True] and again.verify_log() == []


def test_an_altered_store_is_refused(tmp_path):
    root = tmp_path / "p"
    s = stores(root)(PRJ)
    s.put(CONTROLLER, "evidence", D, BODY, purpose="t")
    edit(root, "UPDATE evidence SET body = ?", json.dumps({**BODY, "logs": []}))
    with pytest.raises(PolicyDenied, match="altered"):
        stores(root)(PRJ).get(CONTROLLER, "evidence", D, purpose="t")
    edit(root, "DELETE FROM evidence")
    with pytest.raises(NotFound):
        stores(root)(PRJ).get(CONTROLLER, "evidence", D, purpose="t")
    edit(root, "DELETE FROM access_log WHERE seq = 1")
    with pytest.raises(PolicyDenied, match="access log"):
        stores(root)(PRJ)
    evidence_path(root, PRJ).write_bytes(b"x" * 5000)
    with pytest.raises(PolicyDenied, match="unreadable"):
        stores(root)(PRJ)


def test_a_store_a_sandbox_or_another_user_could_reach_is_refused(tmp_path):
    with pytest.raises(PolicyDenied):
        stores(tmp_path / "work" / "p", sandbox_roots=[tmp_path / "work"])(PRJ)
    stores(tmp_path / "p")(PRJ)
    os.chmod(evidence_path(tmp_path / "p", PRJ), 0o644)
    with pytest.raises(PolicyDenied):
        stores(tmp_path / "p")(PRJ)


@pytest.mark.parametrize("phase, kept", [(1, False), (2, True)])
def test_the_composed_plane_keeps_it_under_its_protected_root_from_phase_2(tmp_path, producer, verifier, phase, kept):  # noqa: F811
    (tmp_path / "ev").mkdir()
    ev, store = IF.Evidence(producer, verifier, tmp_path / "ev"), SqliteStateStore(tmp_path / "p.db")
    p = IF.Platform(store, evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=phase)
    IF.to_requirements(p)
    p.cp.protected_root = tmp_path / "protected"

    pv = verification_plane(p.cp, p.prj, **_ports(p, ev, tmp_path, services_of=lambda pid: {})).product
    pv.service(p.prj).store.put(CONTROLLER, "evidence", D, BODY, purpose="t")
    assert evidence_path(tmp_path / "protected", p.prj).exists() == kept
    if kept:                                                             # the next call, and the next process
        assert pv.service(p.prj).store.get(CONTROLLER, "evidence", D, purpose="t") == BODY
        assert stores(tmp_path / "protected")(p.prj).get(CONTROLLER, "evidence", D, purpose="t") == BODY
    else:
        with pytest.raises(NotFound):
            pv.service(p.prj).store.get(CONTROLLER, "evidence", D, purpose="t")
    store.close()
    ev.close()
