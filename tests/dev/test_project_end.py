"""S6.1.5 (AT-FR-OP-05), the release side: archive, credentials, infrastructure and the stored data of a product whose project retires."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id, thaw
from asmh.core.transitions import Command
from asmh.release.model import STAGING
from asmh.release.project_end import Credential, ProjectEnd, end_refusal
from asmh.release.targets import ContainerTarget, Revision
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE
from asmh.security.privacy import Kms, ProtectedStore
from tests.dev import release_files as F
from tests.dev import release_world as W
from tests.dev import test_drill_copy as D
from tests.dev.k5_fixtures import k5_entity
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.release_run import MERGER, Run

RETIRED = "RETIRING"


class Signer:
    """STAND-IN for the lifecycle manager's key, whose signature has its own tests."""

    def sign(self, identity, payload, kind):
        assert (identity, kind) == ("asmh-lifecycle-manager", IN_TOTO_PAYLOAD_TYPE)
        return {"payload": json.loads(payload)}


@pytest.fixture(autouse=True)
def _a_project_of_its_own(monkeypatch):
    """The end of a project takes away everything that bears its name on this machine: never what another test runs."""
    monkeypatch.setattr(W, "PROJECT", new_id("prj"))


@pytest.fixture
def proofs(tmp_path):
    return ProtectedStore(tmp_path / "data.db", Kms(tmp_path / "kms.db"))


def project(run, state):
    with run.store.transaction() as u:
        cur = u.projections.get("project", W.PROJECT)
        run.engine._write_entity(u, Command("project", W.PROJECT, "", 0, MERGER, "", W.PROJECT), "project", W.PROJECT, state, k5_entity("project", thaw(cur.data) if cur else {}, state), cur.version if cur else 0,
                                 causation_id=None, note="fixture")


@W.needs_build
def test_a_retiring_project_gives_its_archive_and_loses_its_keys_and_its_place(tmp_path, proofs, monkeypatch):
    """AT-FR-OP-05 on a real release in production."""
    use_phase1_data_profile_for_later_phases(monkeypatch)
    zones = W.Zones(tmp_path / "zones", W.Product(tmp_path / "zones"))
    run = Run(tmp_path, zones)
    try:
        rid = run.merged("1")
        assert run.go(rid) == "DEPLOYED"
        token = ["works"]
        end = ProjectEnd(run.engine, W.PROJECT, target=run.target, archives=tmp_path / "archive", repository=run.product.host, file=zones.service.file,
                         envelope=zones.store.get, evidence=run.evidence, keys=zones.keys, holds=lambda pid: [], proofs=proofs, signer=Signer(),
                         state=tmp_path / "end", credentials=[Credential("host token", lambda: bool(token), token.clear)])
        # the archive: whole, readable without the harness, found by its digest, and nothing else is
        got = end.export(W.PROJECT)
        assert end.archived(W.PROJECT, got["digest"]) and not end.archived(W.PROJECT, "sha256:" + "0" * 64)
        with tarfile.open(got["reference"]) as tar:
            names, index = tar.getnames(), json.loads(tar.extractfile("index.json").read())
            (tmp_path / "r.bundle").write_bytes(tar.extractfile("repository.bundle").read())
        assert set(index["files"]) == set(names) - {"index.json"} and "customer data" in index["left_out"]
        assert {n.rpartition("/")[2].split(".")[0][:20] for n in names if n.startswith("releases/") and n.endswith(".json")} == {"provenance", "sbom", "vulnerabilities"}
        assert any(n.startswith("evidence/evd_") for n in names) and oct(os.stat(got["reference"]).st_mode)[-3:] == "600"
        subprocess.run(["git", "clone", "-q", "-b", "main", str(tmp_path / "r.bundle"), str(tmp_path / "again")], check=True)
        with open(got["reference"], "r+b") as f:
            f.write(b"x")
        assert not end.archived(W.PROJECT, got["digest"])                             # altered
        with monkeypatch.context() as m, pytest.raises(Unavailable, match="would not be complete"):
            m.setattr(end, "envelope", lambda ref: (_ for _ in ()).throw(W_not_found(ref)))
            end.export(W.PROJECT)
        assert len(list((tmp_path / "archive").iterdir())) == 1                       # no half archive

        # credentials: the plane ends what it can, and names who ends the signing keys
        end.revoke(W.PROJECT)
        left = end.credentials(W.PROJECT)
        assert left and all(x.startswith("signing key ") and "retire-project" in x for x in left)
        subprocess.run([sys.executable, "-m", "asmh.security.signer_deploy", "retire-project", "--state", str(zones.signer.state), "--project", W.PROJECT],
                       check=True, capture_output=True)
        assert end.credentials(W.PROJECT) == []
        with monkeypatch.context() as m, pytest.raises(Unavailable, match="not the register in use"):
            m.setattr(end, "keys", lambda: [])
            end.credentials(W.PROJECT)
        broken = ProjectEnd.credentials(SimpleNamespace(**{**vars(end), "_mine": end._mine, "others": (Credential("x", lambda: 1 / 0, None),)}), W.PROJECT)
        assert "nobody could tell" in broken[0]

        # infrastructure: not without the rule of CR-0134, not for a project that goes on, and then all of it
        project(run, "OPERATIONS")
        for _ in range(7):                                                              # asked in rounds 1, 3 and 7, not in each
            end.decommission(W.PROJECT)
            run.work()
        assert [p.state for p in end._intents("PRODUCTION")] == ["ABORTED"] * 3 and run.target.running("PRODUCTION")
        assert any("was refused: project" in r and "is OPERATIONS, not RETIRING" in r for r in end.resources(W.PROJECT))
        for name in ("fencing_current", "intent_authorization_current"):  # what CR-0134 changes in the plane
            old = run.engine.guards[name]
            monkeypatch.setitem(run.engine.guards, name, lambda ctx, old=old: old(ctx) if str(ctx.entity.data["origin"]).startswith("release:") else (
                (lambda why: (why is None, why or ""))(end_refusal(ctx.view, ctx.entity.data))))
        for _ in range(8):
            end.decommission(W.PROJECT)
            run.work()
        assert run.target.running("PRODUCTION")                                        # the project is in operation
        project(run, RETIRED)
        # the first try breaks off before anything is done, the second loses its answer: looking at the target settles both, and the
        # product is taken down once
        real, tries = run.adapters["ROLLBACK"].perform, []

        def breaks_off(intent, *, idempotency_key):
            tries.append(intent["target"].partition("/")[0])
            assert intent["params"]["removes"]                                          # each names what it takes away
            if tries.count(tries[-1]) > 1:
                real(intent, idempotency_key=idempotency_key)
            raise TimeoutError
        monkeypatch.setattr(run.adapters["ROLLBACK"], "perform", breaks_off)
        for _ in range(56):                                                             # after five orders that ended nothing it asks anew in round 32
            end.decommission(W.PROJECT)
            run.work()
            run.reconciler.reconcile_pending()
        carried = [(p.state, {r["observed"] for r in p.data["receipts"] if r["kind"] == "OBSERVATION"}) for p in end._intents("PRODUCTION") if p.data.get("receipts")]
        assert sorted(carried) == [("ABORTED", {"ABSENT"}), ("CONFIRMED", {"PRESENT"})]
        assert sorted(tries) == ["production"] * 2 + ["staging"] * 2
        assert end.resources(W.PROJECT) == [] and end.data_left(W.PROJECT) == []
        assert run.target._ok("ps", "-aq", "--filter", f"label=asmh.project={W.PROJECT}") == ""
        with pytest.raises(ValidationError, match="not of"):
            end.resources("prj_other")
        no_application_runs(run, end, monkeypatch, real)
    finally:
        run.target.remove()
        zones.close()


def no_application_runs(run, end, monkeypatch, real):
    """CR-0134 point 7: containers, networks and files that are left go only through a recorded intent of the project, also when nothing serves."""
    label, name = ("--label", f"asmh.project={W.PROJECT}"), new_id("prj").lower()
    run.target._ok("network", "create", *label, "--label", "asmh.environment=PRODUCTION", "--internal", f"left-{name}")
    run.target._ok("create", *label, "--name", f"left-{name}", run.target.image, "true")          # it names no environment, and is no less the project's
    (run.target.root / "releases" / "x").mkdir(parents=True)
    (run.target.root / "releases" / "x" / "f").write_text("a release file")
    there = {"PRODUCTION": [f"network left-{name}"], "STAGING": [f"container left-{name}", "files releases/x"]}
    assert {e: run.target.left(e) for e in there} == there and not any(run.target.running(e) for e in there)
    asked = {e: len(end._intents(e)) for e in there}
    answers = {"PRODUCTION": "lost", "STAGING": "given"}

    def perform(intent, *, idempotency_key):
        done = real(intent, idempotency_key=idempotency_key)
        if answers[intent["target"].partition("/")[0].upper()] == "lost":
            raise TimeoutError
        return done
    monkeypatch.setattr(run.adapters["ROLLBACK"], "perform", perform)
    for state in ("OPERATIONS", RETIRED):
        project(run, state)
        for _ in range(5):
            end.decommission(W.PROJECT)
            assert {e: run.target.left(e) for e in there} == there or state == RETIRED   # asked for is not done: only the executor touches the place
            run.work()
        if state == "OPERATIONS":
            assert {e: run.target.left(e) for e in there} == there
            assert all({p.state for p in end._intents(e)[asked[e]:]} == {"ABORTED"} for e in there)
            assert any("OPERATIONS, not RETIRING" in r for r in end.resources(W.PROJECT))
    last = {e: end._intents(e)[-1] for e in there}
    assert {e: list(p.data["params"]["removes"]) for e, p in last.items()} == there and not any(p.data["params"]["ends"] for p in last.values())
    # the lost answer: nothing is left, and the step is still not over until the place was looked at
    if last["PRODUCTION"].state != "CONFIRMED":
        assert any("not reconciled yet" in r for r in end.resources(W.PROJECT))
    run.reconciler.reconcile_pending()
    done = {e: end._intents(e)[-1] for e in there}
    assert {p.state for p in done.values()} == {"CONFIRMED"} and end.resources(W.PROJECT) == []
    assert {r["observed"] for r in done["PRODUCTION"].data["receipts"] if r["kind"] == "OBSERVATION"} == {"PRESENT"}


def test_an_order_without_a_reconciled_outcome_keeps_the_infrastructure_step_open():
    """CR-0134 point 7: also when nothing is left, and while it is open no second one is made."""
    end = ProjectEnd(None, "prj_1", target=SimpleNamespace(running=lambda e: (), left=lambda e: ["container x"] if e == STAGING and left else []), archives=Path("."),
                     repository=Path("."), file=None, envelope=None, evidence=None, keys=None, holds=None, proofs=None, signer=None, state=Path("."))
    for state in ("INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH"):
        end._intents = lambda e, state=state: [SimpleNamespace(entity_id="int_1", state=state, data={"params": {"order": 1}})] if e == STAGING else []
        left = False
        assert end.resources("prj_1") == [f"staging/prj_1: intent int_1 is {state}, its outcome is not reconciled yet"]
        left = True
        end.decommission("prj_1")                                # no engine is there to record a second one with


def W_not_found(ref):
    from asmh.core.api import NotFound
    return NotFound(f"{ref} is gone")


def test_only_a_retiring_project_may_take_down_only_its_own_place():
    """CR-0134, the refused cases."""
    good = {"origin": "project:prj_1", "project_id": "prj_1", "kind": "ROLLBACK", "params": {"restores": None, "ends": [], "removes": ["network n"]}, "target": "production/prj_1"}

    def why(state="RETIRING", **changed):
        view = SimpleNamespace(projection=lambda kind, i: SimpleNamespace(state=state) if (kind, i) == ("project", "prj_1") else None)
        return end_refusal(view, {**good, **changed})
    assert why() is None
    for bad in ({"origin": "project:prj_2"}, {"origin": ""}, {"origin": "integration:1"}, {"project_id": "prj_2"}, {"kind": "DEPLOY_FULL"}, {"params": {}},
                {"params": {"restores": "rel_1", "ends": [], "removes": []}}, {"params": {"restores": None}}, {"params": {"restores": None, "ends": [], "removes": "all"}}, {"target": "production/prj_2"}, {"state": "OPERATIONS"}, {"state": "RETIRED"}):
        assert why(**bad), bad


@W.needs_grader
def test_what_the_product_stored_goes_once_with_a_proof_and_never_under_a_hold(tmp_path, proofs, monkeypatch):
    """AT-FR-OP-05: the volume of a stopped product is data; it outlives the infrastructure step."""
    monkeypatch.setattr(W, "SERVER", D.SERVER.replace("{failing}", "503").replace("{keep}", "False").replace("{asks}", "False").replace("{journal}", "DELETE").replace(
        "{kind}", "ThreadingHTTPServer"))
    monkeypatch.setattr(W, "MANIFEST", D.RUNTIME)
    digest, data = F.release_file(tmp_path / "f", "1")
    target = ContainerTarget(tmp_path / "target", W.PROJECT, file={digest: data}.__getitem__)
    holds = ["class:CUSTOMER_DATA"]
    end = ProjectEnd(None, W.PROJECT, target=target, archives=tmp_path, repository=tmp_path, file=None, envelope=None, evidence=None, keys=None,
                     holds=lambda pid: holds, proofs=proofs, signer=Signer(), state=tmp_path / "end")
    theirs = f"asmh-other-{new_id('prj').lower()}"
    mark = ("create", "--label", f"asmh.project={theirs}")
    try:
        target._ok("volume", *mark, theirs)
        target._ok("network", *mark, "--internal", theirs)
        target.apply(STAGING, Revision("k", "rel_1", (digest,), 100))
        target.ask(STAGING, "rel_1", [{"path": "/notes", "method": "POST", "body": {"text": "of a customer"}}])
        with pytest.raises(ValidationError, match="does not name: k"):
            target.retire(STAGING, "end", [], target.left(STAGING))
        target._ok("network", *mark[:2], f"asmh.project={W.PROJECT}", "--internal", f"{theirs}-late")
        late = [n for n in target.left(STAGING) if n.endswith("-late")]
        everything = [n for n in target.left(STAGING) if n not in late]
        target.retire(STAGING, "end", ["k"], [*everything, f"network {theirs}"])
        assert late and target.left(STAGING) == late                                    # an order takes away what it names, and nothing of another project
        target.retire(STAGING, "end", ["k"], everything)
        target.retire(STAGING, "end2", [], late)
        assert target.left(STAGING) == target.left("PRODUCTION") == [] and len(end.data_left(W.PROJECT)) == 1
        for held in (["class:CUSTOMER_DATA"], ["project"], ["matter:7"]):
            holds[:] = held
            with pytest.raises(PolicyDenied, match="legal hold"):
                end.delete_data(W.PROJECT)
        holds[:] = ["class:SOURCE_CODE"]
        with monkeypatch.context() as m, pytest.raises(OSError):
            m.setattr(proofs, "place_proof", lambda *a: (_ for _ in ()).throw(OSError("the signer is away")))
            end.delete_data(W.PROJECT)
        assert target.data_left() == [] and end.data_left(W.PROJECT)                    # gone, and its proof is still owed
        end.delete_data(W.PROJECT)
        end.delete_data(W.PROJECT)
        said = proofs.proofs()
        assert end.data_left(W.PROJECT) == [] and len(said) == 1
        record = said[0]["envelope"]["payload"]["predicate"]["records"][0]
        assert record["record"] == f"content:{W.PROJECT}/CUSTOMER_DATA/product" and record["outcome"] == "DELETED" and len(record["places"]) == 1
        for kind in ("volume", "network"):                                              # what is another project's is still there
            assert target._ok(kind, "ls", "-q", "--filter", f"label=asmh.project={theirs}").split(), kind
    finally:
        target._docker("volume", "rm", theirs)
        target._docker("network", "rm", theirs)
        target.remove()
