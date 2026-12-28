"""S6.1.5 (AT-FR-OP-05) on the real release path: a project whose product serves is ended by its owner, and nothing of it stays but the archive and
what is kept. Real: the release in production, its data, the archive, the signer's keys, the containers, P16 and P18, the proofs of the ProtectedStore.

STAND-INS, by name: those of tests/dev/release_run.py; `Lifecycle` (the key of the lifecycle manager; its real signature is in the drill of
test_ops_retirement.py, on the plane's own stores); `NoContent` (this small plane keeps no sealed content). The two guards of an intent that no release
asked for are changed as CR-0134 (proposed, not approved) would change them in the core; the test shows that without it the retirement waits."""
from __future__ import annotations

import subprocess
import sys
from types import SimpleNamespace

import pytest

from asmh.core.api import Command, PreconditionFailed, new_id, thaw
from asmh.ops.disposal import PlaneRetirement
from asmh.ops.retirement import RETIREMENT
from asmh.release.model import PRODUCTION
from asmh.release.project_end import ProjectEnd, end_refusal
from asmh.sched.composition import project_binds
from asmh.sched.predicates import ControlPredicates
from asmh.sched.project import ProjectLifecycle, fire_project
from asmh.security.privacy import Kms, ProtectedStore
from tests.dev import release_world as W
from tests.dev import test_drill_copy as D
from tests.dev.k5_fixtures import k5_entity
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.ops_world import OWNER, SVC
from tests.dev.test_ops_joined import Joined
from tests.dev.test_ops_retirement import _open, _seal


class Lifecycle:
    def sign(self, identity, payload, _kind):
        assert identity == "asmh-lifecycle-manager"
        return _seal(payload)


class NoContent:
    def left(self, project, tag):
        return []

    def end(self, project, tag):
        pass


@pytest.fixture
def run(tmp_path, monkeypatch):
    use_phase1_data_profile_for_later_phases(monkeypatch)
    monkeypatch.setattr(W, "PROJECT", new_id("prj"))             # the end takes away everything on this machine that bears the project's name
    monkeypatch.setattr(W, "MANIFEST", D.RUNTIME)
    text = D.SERVER.replace("{failing}", "503").replace("{keep}", "False").replace("{asks}", "False").replace("{journal}", "DELETE").replace(
        "{kind}", "ThreadingHTTPServer")
    zones = W.Zones(tmp_path / "zones", W.Product(tmp_path / "zones"))
    old = zones.product.commit
    zones.product.commit = lambda version: old(version, files={"shop/server.py": text.format(version=version)})
    r = Joined(tmp_path, zones)
    r.engine.effects.update(ProjectLifecycle(r.engine).effects())
    r.engine.guards["retirement_complete"] = ControlPredicates(retirement_evidence=r.ops.retirement_evidence).retirement_complete
    r.ops.retirement.verify = _open
    yield r
    r.target.remove()
    zones.close()


def in_operation(run):
    p = run.read(lambda v: v.projection("project", W.PROJECT))
    data = {**thaw(p.data), "discovery_report_digest": "sha256:" + "d" * 64, "planning_budget": {"tokens": 1000, "cost_usd": 1.0, "wall_seconds": 60}}
    with run.store.transaction() as u:
        run.engine._write_entity(u, Command("project", W.PROJECT, "", 0, SVC, "", W.PROJECT), "project", W.PROJECT, "OPERATIONS",
                                 k5_entity("project", data, "OPERATIONS"), p.version, causation_id=None, note="fixture")


@W.needs_build
def test_a_product_in_operation_is_ended_and_nothing_of_it_stays(run, tmp_path):
    """Proves AT-FR-OP-05 on a real release in production with data of a customer."""
    rid = run.merged("1")
    assert run.go(rid) == "DEPLOYED"
    run.target.ask(PRODUCTION, rid, [{"path": "/notes", "method": "POST", "body": {"text": "of a customer"}}])
    in_operation(run)
    store, holds = ProtectedStore(tmp_path / "data.db", Kms(tmp_path / "kms.db")), []
    store.holds = lambda pid: [{"scope": h} for h in holds]
    signer = Lifecycle()
    end = ProjectEnd(run.engine, W.PROJECT, target=run.target, archives=tmp_path / "archive", repository=run.product.host, file=run.zones.service.file,
                     envelope=run.zones.store.get, evidence=run.evidence, keys=run.zones.keys, holds=lambda pid: list(holds), proofs=store, signer=signer,
                     state=tmp_path / "end")
    target = PlaneRetirement(end, SimpleNamespace(store=store, lifecycle=SimpleNamespace(signer=signer)), NoContent(), lambda p, c: [], _open)

    def look():
        r = run.ops.retire(W.PROJECT, target)
        run.work()
        return r

    asked = run.ops.ask_end(W.PROJECT, "nobody uses it", target=target, binds=run.read(lambda v: project_binds(v, W.PROJECT)))
    with pytest.raises(PreconditionFailed):
        run.ops.begin_retirement(W.PROJECT)
    assert run.production() == [(rid, 100)]                                          # asked is not answered
    run.approvals.grant(asked, OWNER, run.approvals.record(asked)["binds_digest"])
    run.ops.begin_retirement(W.PROJECT)

    r = look()
    assert r.done == ("work", "archive") and "retire-project" in r.waits[0] and run.production(), r  # AT-FR-OP-05: NEGATIVE a-signing-key-that-works-stops-the-retirement
    assert len(list((tmp_path / "archive").glob("*.tar"))) == 1
    subprocess.run([sys.executable, "-m", "asmh.security.signer_deploy", "retire-project", "--state", str(run.zones.signer.state), "--project", W.PROJECT],
                   check=True, capture_output=True)
    look()
    r = look()
    assert "still there" in r.waits[0] and "was refused" in r.waits[0] and run.production() == [(rid, 100)], r      # without CR-0134 it waits
    for name in ("fencing_current", "intent_authorization_current"):
        old = run.engine.guards[name]
        run.engine.guards[name] = lambda ctx, old=old: old(ctx) if str(ctx.entity.data["origin"]).startswith("release:") else (
            (lambda why: (why is None, why or ""))(end_refusal(ctx.view, ctx.entity.data)))
    holds.append("class:CUSTOMER_DATA")
    for _ in range(12):                                              # a refused take-down is asked again after a pause that grows
        if "infrastructure" in (r := look()).done:
            break
    assert "infrastructure" in r.done and "CUSTOMER_DATA is under legal hold" in r.waits[0] and target.left(W.PROJECT, "CUSTOMER_DATA"), r
    assert run.production() == []
    holds.clear()
    r = look()
    assert r.complete and r.waits == (), r  # AT-FR-OP-05: POSITIVE a-real-product-is-ended-with-a-proof-for-its-customers-data
    assert target.left(W.PROJECT, "CUSTOMER_DATA") == [] and end.resources(W.PROJECT) == [] and end.credentials(W.PROJECT) == []
    rec = thaw(run.read(lambda v: v.projection(f"record:{RETIREMENT}", run.ops.retirement.record_id(W.PROJECT))).data)
    assert rec["data_deleted"]["CUSTOMER_DATA"]["outcome"] == "DELETED" and len(rec["data_deleted"]["CUSTOMER_DATA"]["proofs"]) == 1
    fire_project(run.engine, W.PROJECT, "P18", actor=SVC, key=new_id("evt"))
    assert run.read(lambda v: v.projection("project", W.PROJECT)).state == "RETIRED"
    assert run.target._ok("ps", "-aq", "--filter", f"label=asmh.project={W.PROJECT}") == ""
