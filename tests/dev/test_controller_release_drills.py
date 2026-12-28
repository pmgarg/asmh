"""CR-0137, point 7 (PROPOSED: these tests count for no acceptance before the owner approves it). AT-FR-OP-06 and gate item OPS-3 in the verification
controller's service (S6.2.2; asmh/verify/controller_release_drills.py): the service makes the copy, does the drills and signs them.

Real: the build service and its signer, the containers of the copy, the product and what it stores, the service's code, ledger and signatures. STAND-IN, named because
it counts for no acceptance: the line that a product session of the file leaves in the ledger; how it gets there is test_controller_release.py.
Trusts: the signer's published keys; the control plane's word about the declaration the owner approved, and about alerts, which each signed text names.
Probed: a product that breaks without its store, one that publishes no contact; drills that are absent, revoked, failed, of another file or declaration; a
declaration in another shape; a file that nobody signed; every argument false."""
from __future__ import annotations

import copy
import json
import subprocess
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.evals.reviewers import ssh_register_entry
from asmh.ops.resilience import INTAKE, RECOVERY, RESTORE, checked_declaration, fault_obligation
from asmh.verify.controller_gates import GATES
from asmh.verify.controller_orders import REVOCATION
from tests.dev import release_world as W
from tests.dev import signed_approvals as SA
from tests.dev import test_drill_copy as D
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.release_files import data_statement
from tests.dev.test_controller_release_gates import REQ, zone  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ

RUNTIME = {**D.RUNTIME, "dependencies": [{"name": "store", "kind": "sqlite"}]}
STORE_DOWN = fault_obligation("store")


def declared(*, contact="security@shop.example", without="REFUSES", store=True):
    return checked_declaration({
        "services": [{"name": "shop", "objective": 0.99, "window_days": 28}], "dependencies": [{"name": "store", "critical": True, "without": without, "recovery_s": 60}] * store,
        "drills": {"interval_days": 90, "rto_s": 120, "rpo_s": 60}, "disclosure": {"contact": contact, "policy": "an answer in five days"},
        "runbook": {n: {"seen_by": "the health question", "steps": ["take the release back"]} for n in ("shop", "store")[:1 + store]}})


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """Releases that are really built and signed: a shop that keeps notes (`good`, and `breaks`, which answers 500 without its store), and `rates`, whose
    manifest declares no store and which keeps nothing."""
    at, patch = tmp_path_factory.mktemp("rdr"), pytest.MonkeyPatch()
    use_phase1_data_profile_for_later_phases(patch)
    patch.setattr(W, "PROJECT", PRJ)
    world = W.Zones(at, W.Product(at))
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(at / "owner")], check=True)
    entry, made = ssh_register_entry((at / "owner.pub").read_text().strip(), "owner-1", "OWNER_APPROVER", now="2026-12-01T00:00:00Z"), {}

    def release(world, name, n, server, runtime):
        commit = world.product.commit(name, files={"shop/server.py": server.format(version=name)})
        got = world.service.build(world.product.composition(commit, n), runtime)
        (a,) = got.artifacts
        made[name] = ({"release_id": f"rel_{name}", "project_id": PRJ, "source_commit": got.source_commit, "source_tree": got.source_tree, "changes_data": True,
                       "requirement_versions": [], "artifacts": [{"name": a.name, "digest": a.digest}]}, world.service.file(a.digest), json.loads(world.store.get(a.provenance_ref)))
    try:
        for n, (name, failing) in enumerate((("good", 503), ("breaks", 500)), 1):
            server = D.SERVER
            for k, v in {"failing": failing, "keep": False, "asks": False, "journal": "DELETE", "kind": "ThreadingHTTPServer"}.items():
                server = server.replace("{" + k + "}", str(v))
            release(world, name, n, server, RUNTIME)
        release(world, "rates", 3, D.STATELESS.replace("{keeps}", "pass"), {**W.MANIFEST, **D.NO_STORE, "dependencies": []})
        yield SimpleNamespace(world=world, made=made, run=SimpleNamespace(owner_entry=entry))
    finally:
        patch.undo()
        world.close()


@pytest.fixture
def shop(built, zone):  # noqa: F811
    """`drill(name)`: the row RELEASE_DRILLS; `watched(name)`: OPS-3 of the row RELEASE_PRODUCT."""
    it = SimpleNamespace(built=built, zone=zone, records={})

    def ask(gate, name, about):
        m, before = built.made[name][0], {r["id"] for r in zone.kept.all_evidence()}
        got = zone.publish(gate=gate, commit=m["source_commit"], other=m["source_commit"], tree=m["source_tree"], task="", about=about)
        it.records = {r.get("obligation_id") or r["subject"]["gate_item"]["item"]: r for r in zone.kept.all_evidence() if r["id"] not in before}
        assert {i: r["result"]["outcome"] for i, r in it.records.items()} == got["outcomes"]
        return got["outcomes"]

    def drill(name="good", text=None, **over):
        m, f, p = built.made[name]
        return ask("RELEASE_DRILLS", name, {"admission": data_statement(PRJ), "manifest": m, "file": f, "provenance": p, "declaration": text or declared(), **over})

    def watched(name="good", text=None, alerted=(), **operations):
        m = built.made[name][0]
        zone.controller.ledger(PRJ, {"kind": "PRODUCT", "session": "s", "run": "product-x", "candidate": m["source_commit"], "tree": m["source_tree"], "manifest": "m",
                                     "qa": "QUALIFIED", "environment": "e", "verdict": "PASS", "counts": False, "names": None, "journeys": {"J1": "PASS"}, "result": "r",
                                     "release": m["artifacts"][0]["digest"]})
        return ask("RELEASE_PRODUCT", name, {"manifest": m, "asked": {"OPS-3": record_digest({"n": len(zone.kept.all_evidence())})}, "evidence": [], "review": {}, "defects": [], "risky": [],
                                             "operations": {"declaration": text or declared(), "alerted": list(alerted), **operations}})["OPS-3"]
    it.drill, it.watched, it.said = drill, watched, lambda i: it.records[i]["result"]["details"]
    return it


@W.needs_build
def test_the_service_does_the_drills_of_an_honest_release_and_signs_them(shop):
    """AT-FR-OP-06: the stored data, the whole place, the store and the published contact, each on a new copy of exactly this file."""
    assert shop.watched() == "UNVERIFIABLE" and "has made no drills of this file" in shop.said("OPS-3")
    assert shop.drill() == dict.fromkeys((RESTORE, RECOVERY, INTAKE, STORE_DOWN), "PASS"), shop.records
    m, text, drills = shop.built.made["good"][0], declared(), shop.records
    for ob, r in drills.items():
        assert (r["scope"], r["level"], r["execution_profile"], r["obligation_id"]) == ("STAGING_LEVEL5", 5, "staging", ob)
        assert r["subject"] == {"source_commit": m["source_commit"], "artifact_digests": [m["artifacts"][0]["digest"]]}
        assert r["test_suite"] == {"tier": 2, "suite_id": "asmh-operations-drills", "digest": record_digest(text)} and r["observation"]["channel"] == "CONTROLLER_OBSERVED"
        said = json.loads(r["result"]["details"])                              # as asmh/ops/resilience.py and the release path read it
        assert "by the control plane: the operations declaration" in said["taken"] and said["release"] == "rel_good"
    assert json.loads(drills[STORE_DOWN]["result"]["details"])["without"] == "REFUSES"
    assert all(k in json.loads(drills[RECOVERY]["result"]["details"]) for k in ("rto_s", "rpo_s"))
    assert {r["id"] for r in drills.values()} <= {e["evidence"] for e in shop.zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"}

    assert shop.watched() == "PASS", shop.said("OPS-3")                        # OPS-3, by these drills
    assert record_digest(text) in shop.said("OPS-3") and "by the control plane" in shop.said("OPS-3")
    other = declared(contact="somebody@shop.example")
    assert shop.watched(text=other) == "UNVERIFIABLE" and "under this declaration" in shop.said("OPS-3")
    assert shop.watched("breaks") == "UNVERIFIABLE"                            # drills of another file say nothing of this one
    shop.zone.controller.ledger(PRJ, {"kind": REVOCATION, "evidence": drills[STORE_DOWN]["id"], "authorization": "a", "nonce": "n"})
    assert shop.watched() == "UNVERIFIABLE" and "missing or revoked" in shop.said("OPS-3")


@W.needs_build
def test_a_product_that_breaks_without_its_store_or_publishes_no_contact_fails(shop):
    text = declared(contact="other@shop.example")
    got = shop.drill("breaks", text)
    assert got == {RESTORE: "PASS", RECOVERY: "PASS", INTAKE: "FAIL", STORE_DOWN: "FAIL"}, shop.records
    assert shop.watched("breaks", text) == "UNVERIFIABLE" and "its last drill here is FAIL" in shop.said("OPS-3")
    assert shop.watched("breaks", text, alerted=["store"]) == "UNVERIFIABLE"    # an alert takes no drill's place


@W.needs_build
def test_a_false_declaration_file_or_argument_gets_nothing_signed(shop):
    good, other = shop.built.made["good"], shop.built.made["breaks"]
    broken = copy.deepcopy(good[2])
    broken["signatures"][0]["sig"] = "AAAA" + broken["signatures"][0]["sig"][4:]
    text = declared()
    for over in ({"file": good[1] + b"x"}, {"file": other[1]}, {"provenance": other[2]}, {"provenance": broken}, {"provenance": {}}, {"manifest": {**good[0], "source_tree": "9" * 40}},
                 {"manifest": {**good[0], "release_id": 7}}, {"declaration": {}}, {"declaration": {**text, "runbook": {}}}, {"declaration": {**text, "dependencies": []}},
                 {"declaration": {**text, "drills": {**text["drills"], "rto_s": 10**9}}}, {"declaration": {**text, "note": "x"}}, {"outcome": "PASS"},
                 *({k: 7} for k in GATES["RELEASE_DRILLS"].about)):
        with pytest.raises((PolicyDenied, ValidationError)):
            shop.drill(**over)
    for operations in ({"text": {"services": []}}, {"alerted": [7]}, {"outcome": "PASS"}):
        with pytest.raises(ValidationError):
            shop.watched(**operations)
    assert not shop.zone.kept.all_evidence()


@W.needs_build
def test_only_the_design_that_the_service_approved_can_leave_out_the_restore_drill(shop):
    """AT-FR-OP-06 (CR-0133): the control plane and the manifest say the same each time; what differs is the design that the service holds as approved."""
    text = declared(store=False)

    def approved(day, effects):
        (base,) = SA.design(PRJ, {"TO-ADD": [f"{REQ}.AC1"], "TO-MUL": [f"{REQ}.AC2"]}, {REQ: 1})["interfaces"]
        ops = [{**base, "kind": "API_OPERATION", "signature": {"operation": "GET /rates"}, "semantics": {**base["semantics"], "state_effects": effects}}]
        SA.show(shop.zone.service, SA.requirement(REQ), obligations={"TO-ADD": [f"{REQ}.AC1"], "TO-MUL": [f"{REQ}.AC2"]}, day=day, interfaces=ops)
    got = shop.drill("rates", text)                                            # the design of the fixture says nothing of what is kept
    assert got[RESTORE] == got[RECOVERY] == "ERROR" and "does not say of IF-CALC that it keeps nothing" in shop.said(RESTORE), shop.said(RESTORE)
    approved(1, [])
    got = shop.drill("rates", text)
    assert got == {RESTORE: "PASS", RECOVERY: "PASS", INTAKE: "FAIL"}, {i: shop.said(i) for i in shop.records}      # it publishes no contact
    approved(2, ["the rate of the day is kept"])
    got = shop.drill("rates", text)
    assert got[RESTORE] == "ERROR" and "that it keeps nothing" in shop.said(RESTORE), shop.said(RESTORE)
