"""CR-0137 (PROPOSED: these tests count for no acceptance before the owner approves it). AT-FR-RL-06, AT-FR-VR-37 in the verification controller's service
(S4.2.1; asmh/verify/controller_release_staging.py, asmh/release/staging_look.py): smoke, recovery, OPS-1, OPS-2 and APV-3 are found and signed there.

Real: the build service and its signer, the containers, the way to staging, the service's code, ledger and signatures. STAND-IN, named because it counts for no
acceptance: the line that a product session of the file leaves in the ledger (`session`); how it gets there is test_controller_release.py.
Trusts: the signer's published keys, root's configuration of the way, the deployer's word about what runs there.
Probed: no way, another file on staging before and during the look; a release that does not answer, one that loses what it stored; a rehearsal that is absent, failed, of
another file, revoked; a session of before the look, a failed one, one without a QA signature; every argument false."""
from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id, record_digest
from asmh.release import deploy_order
from asmh.release.api import BuildRecords, Revision, gate_suites, intent_params, level5_suites
from asmh.release.operations import asked_for, sitemap_path
from asmh.release.staging_access import CALLS, StagingDesk
from asmh.release.targets import CANARY_PERCENT
from asmh.security import zones
from asmh.security.api import LiveKeyRegister
from asmh.verify.controller_gates import GATES
from asmh.verify.controller_orders import REVOCATION
from tests.dev import release_world as W
from tests.dev import zone_services as Z
from tests.dev.release_files import data_statement
from tests.dev.test_controller_release_data import RUNTIME, built, staged  # noqa: F401 (fixtures)
from tests.dev.test_controller_release_gates import zone  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ

ITEMS = ("smoke", "recovery", "OPS-1", "OPS-2")


@pytest.fixture
def seen(staged):  # noqa: F811
    """`look(name)`: the row RELEASE_STAGING about a release; `product(name)`: APV-3 of the row RELEASE_PRODUCT; `session`: the stand-in."""
    kept, it = staged.zone.kept, SimpleNamespace(staged=staged, records={})

    def ask(gate, name, about):
        m, before = staged.built.made[name][0], {r["id"] for r in kept.all_evidence()}
        got = staged.zone.publish(gate=gate, commit=m["source_commit"], other=m["source_commit"], tree=m["source_tree"], task="", about=about)
        it.records = {(r["subject"].get("gate_item") or {}).get("item") or r["test_suite"]["suite_id"].removeprefix("asmh-staging/"): r
                      for r in kept.all_evidence() if r["id"] not in before}
        assert {i: r["result"]["outcome"] for i, r in it.records.items()} == got["outcomes"]
        return got["outcomes"]

    def look(name="good", **over):
        m, f, p = staged.built.made[name]
        return ask("RELEASE_STAGING", name, {"admission": data_statement(PRJ), "manifest": m, "file": f, "provenance": p, **over})

    def session(name="good", verdict="PASS", **over):
        m = staged.built.made[name][0]
        staged.zone.controller.ledger(PRJ, {"kind": "PRODUCT", "session": "s", "run": "product-x", "candidate": m["source_commit"], "tree": m["source_tree"], "manifest": "m",
                                            "qa": "QUALIFIED", "environment": "e", "verdict": verdict, "counts": False, "names": None, "journeys": {"J1": verdict}, "result": "r",
                                            "release": m["artifacts"][0]["digest"], **over})

    def product(name="good"):
        m = {**staged.built.made[name][0], "requirement_versions": []}
        return ask("RELEASE_PRODUCT", name, {"manifest": m, "asked": {"APV-3": record_digest({"n": len(kept.all_evidence())})}, "evidence": [], "review": {}, "defects": [], "risky": [], "operations": {}})["APV-3"]
    it.look, it.session, it.product, it.said = look, session, product, lambda i: it.records[i]["result"]["details"]
    return it


def again(s, name):
    """It runs there anew: the same deployment twice would change nothing."""
    m = s.built.made[name][0]
    s.target.clear("STAGING", new_id("int"))
    s.target.apply("STAGING", Revision(new_id("int"), m["release_id"], (m["artifacts"][0]["digest"],), 100))


def every(outcome, **but):
    return {**dict.fromkeys(ITEMS, outcome), **but}


@W.needs_build
def test_the_service_sees_and_signs_an_honest_release_on_staging(seen):
    """AT-FR-RL-06: about exactly this file; what customers stored in production is not touched, and the release runs on staging as before."""
    s = seen.staged
    s.up("good")
    assert s.ask("good")["rollback_rehearsal"] == "PASS"
    assert seen.look() == every("PASS"), {i: seen.said(i) for i in seen.records}
    m = s.built.made["good"][0]
    digest = m["artifacts"][0]["digest"]
    for c in ("smoke", "recovery"):
        r = seen.records[c]
        assert (r["scope"], r["level"], r["execution_profile"], r["subject"]) == ("STAGING_LEVEL5", 5, "staging", {"source_commit": m["source_commit"], "artifact_digests": [digest]})
        assert r["test_suite"]["digest"] == level5_suites()["asmh-staging/" + c] and digest in r["result"]["details"]
    for i in ("OPS-1", "OPS-2"):
        r = seen.records[i]
        assert r["subject"] == {"source_commit": m["source_commit"], "artifact_digests": sorted([digest, record_digest({"git_tree": m["source_tree"]})]),
                                "gate_item": {"gate": "OPERATIONS", "item": i}}
        assert r["test_suite"]["digest"] == gate_suites()["asmh-release-gates/" + i]
    signed = {e["evidence"] for e in s.zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"}
    assert {r["id"] for r in seen.records.values()} <= signed
    assert s.sales() == 3 and [r.release_id for r in s.target.running("STAGING")] == ["rel_good"]


@W.needs_build
def test_the_deployer_reads_what_the_service_really_signs(seen, monkeypatch):
    """CR-0137: the order that the control plane makes of the service's own records passes the deployer's check for production, over the release that serves there;
    and not when one of them fails. SUP-1 and SUP-2 are left out here: they are signed before staging (test_controller_release_gates.py)."""
    s = seen.staged
    s.up("good")
    s.ask("good")
    seen.look()
    seen.session()
    assert seen.product() == "PASS"
    m, _f, provenance = s.built.made["good"]
    m = {**m, "sequence": 2, "composition": "as the plane keeps it"}
    def keys():                                                               # an installation has one signer and one register; here the build service has its own signer
        docs = [json.loads(Path(f).read_text()) for f in (s.built.world.register, json.loads(zones.DEPLOYMENT.read_text())["signer"]["register"])]
        return [k for doc in docs for k in (doc["keys"] if isinstance(doc, dict) else doc)]
    records, key, digest = BuildRecords(W.TRUST, LiveKeyRegister(keys), require_project_keys=True), new_id("int"), m["artifacts"][0]["digest"]
    built = {d["uri"].partition("+")[0]: d["digest"] for d in records.statement(provenance, PRJ)["predicate"]["buildDefinition"]["resolvedDependencies"]}["git"]
    intent = {"kind": "DEPLOY_CANARY", "target": f"production/{PRJ}", "params": {**intent_params(m), "authorisation": 1}, "project_id": PRJ, "idempotency_key": key, "executed_at": time.time()}
    plain = deploy_order.needed
    monkeypatch.setattr(deploy_order, "needed", lambda e, about: tuple(n for n in plain(e, about) if not n.startswith("SUP-")))

    def said():
        order = json.loads(json.dumps(deploy_order.order_of(intent, "EXECUTING", m, "PRODUCTION", s.zone.kept)))
        return deploy_order.refusal(order, project_id=PRJ, environment="PRODUCTION", key=key, release_id="rel_good", digest=digest, percent=CANARY_PERCENT, shares=(CANARY_PERCENT,),
                                    source=built, state=s.target._state("PRODUCTION"), records=records, now=time.time()), len(order["evidence"])
    assert said() == (None, len(plain("PRODUCTION", m)) - 2)
    seen.session(verdict="FAIL")
    assert seen.product() == "FAIL" and said()[0] == "the verification service signed APV-3 as FAIL"


@W.needs_build
def test_the_product_on_staging_hears_only_what_the_release_itself_declares(seen, monkeypatch):
    """CR-0137: smoke and recovery send nothing over the way that the product could learn a protected test, a credential or a key from: each request is
    an address and a body that the runtime manifest inside the release file declares."""
    s, heard, answer = seen.staged, [], StagingDesk._answer
    s.up("good")
    s.ask("good")
    monkeypatch.setattr(StagingDesk, "_answer", lambda self, line: heard.append(json.loads(line)) or answer(self, line))
    assert seen.look() == every("PASS")
    asked = [r for h in heard if h["call"] == "ask" for r in h["requests"]]
    ready, wanted = RUNTIME["readiness"], asked_for(RUNTIME)
    declared = {("GET", ready[k]) for k in ("ready_path", "health_path", "dependencies_path")} | {(w["method"], w["path"]) for w in wanted}
    assert asked and {(r.get("method", "GET"), r["path"]) for r in asked} <= declared | {("GET", sitemap_path(RUNTIME))}, asked
    assert all(set(r) <= {"method", "path", "body", "timeout", "keep"} and r.get("body") in [None, *(w.get("body") for w in wanted)] for r in asked), asked
    assert all(set(h) - {"call", "requests"} <= {"release_id", "release_file"} for h in heard) and "crash" in {h["call"] for h in heard}


@W.needs_build
def test_the_way_back_counts_by_its_newest_rehearsal_of_this_file(seen):
    """OPS-2: none, one of another file, one that failed, one that was revoked."""
    s = seen.staged
    s.up("loses")
    assert seen.look("loses")["OPS-2"] == "UNVERIFIABLE" and seen.said("OPS-2").endswith("rollback_rehearsal is UNVERIFIABLE")
    assert s.ask("loses")["rollback_rehearsal"] == "FAIL"
    assert seen.look("loses") == every("PASS", **{"OPS-2": "FAIL"})
    s.up("good")
    assert seen.look()["OPS-2"] == "UNVERIFIABLE"                              # that of the file before says nothing of this one
    assert s.ask("good")["rollback_rehearsal"] == "PASS"
    gone = s.records["rollback_rehearsal"]["id"]
    assert seen.look()["OPS-2"] == "PASS"
    s.zone.controller.ledger(PRJ, {"kind": REVOCATION, "evidence": gone, "authorization": "a", "nonce": "n"})
    assert seen.look() == every("PASS", **{"OPS-2": "UNVERIFIABLE"})


@W.needs_build
def test_another_file_or_no_answer_gets_no_pass(seen, monkeypatch):
    s = seen.staged
    assert seen.look() == every("UNVERIFIABLE")                                # nothing runs there
    s.up("loses")
    assert seen.look() == every("UNVERIFIABLE") and "exactly the release file" in seen.said("smoke")
    s.deploy("good", "STAGING", 50)                                            # beside the other one
    assert [r.percent for r in s.target.running("STAGING") if r.release_id == "rel_good"] == [50]
    assert seen.look() == every("UNVERIFIABLE")
    again(s, "good")
    honest, asked = CALLS["running"], []

    def exchanged(t):
        asked.append(1)
        got = honest[1](t)
        return got if len(asked) == 1 else ([{**got[0][0], "digests": ["sha256:" + "0" * 64]}], b"")
    with monkeypatch.context() as mp:
        mp.setitem(CALLS, "running", (honest[0], exchanged))
        assert seen.look() == every("UNVERIFIABLE") and len(asked) >= 2
    s.installed(socket=s.way["socket"] + "x")
    assert seen.look() == every("UNVERIFIABLE") and "did not answer" in seen.said("recovery")
    Z.installed(zones.DEPLOYMENT, staging={})
    assert seen.look() == every("UNVERIFIABLE") and "no way to the staging environment" in seen.said("smoke")


@W.needs_build
def test_a_release_that_does_not_come_back_or_does_not_answer_fails(seen, monkeypatch):
    s = seen.staged
    s.up("good")
    with monkeypatch.context() as mp:                                          # its processes are killed and what it stored is gone when it is back
        stored, n = CALLS["stored"], []
        mp.setitem(CALLS, "stored", (stored[0], lambda t, release_file: (n.append(1), stored[1](t, release_file) if len(n) == 1 else (False, b""))[1]))
        got = seen.look()
    assert (got["smoke"], got["recovery"], got["OPS-2"]) == ("PASS", "FAIL", "FAIL"), seen.said("recovery")
    with monkeypatch.context() as mp:
        answers = CALLS["ask"]
        mp.setitem(CALLS, "ask", (answers[0], lambda t, release_id, requests: ({"revision": "x", "percent": 100, "answers": [{"code": 500, "ms": 1.0, "text": ""} for _ in requests]}, b"")))
        got = seen.look()
    assert got["smoke"] == got["OPS-1"] == "FAIL", seen.said("smoke")


@W.needs_build
def test_the_product_on_staging_is_a_session_after_the_file_was_seen_there(seen):
    """APV-3 (AT-FR-VR-37)."""
    s = seen.staged
    s.up("good")
    seen.session()
    assert seen.product() == "UNVERIFIABLE" and "not seen this file healthy" in seen.said("APV-3")
    assert seen.look()["smoke"] == "PASS"
    assert seen.product() == "UNVERIFIABLE" and "of before the file was seen" in seen.said("APV-3")
    seen.session(qa=None)
    assert seen.product() == "UNVERIFIABLE"
    seen.session(verdict="FAIL")
    assert seen.product() == "FAIL"
    seen.session()
    assert seen.product() == "PASS", seen.said("APV-3")
    s.up("loses")
    assert seen.product() == "UNVERIFIABLE" and "exactly the release file" in seen.said("APV-3")
    again(s, "good")
    assert seen.product() == "PASS"
    Z.installed(zones.DEPLOYMENT, staging={})
    assert seen.product() == "UNVERIFIABLE" and "no way to the staging environment" in seen.said("APV-3")


@W.needs_build
def test_every_argument_with_a_false_value(seen):
    s = seen.staged
    s.up("good")
    good, other = s.built.made["good"], s.built.made["loses"]
    for over in ({"file": good[1] + b"x"}, {"file": other[1]}, {"provenance": other[2]}, {"provenance": {}}, {"manifest": {**good[0], "source_tree": "9" * 40}},
                 {"manifest": {**good[0], "project_id": "prj_01J00000000000000000000099"}}, {"outcome": "PASS"}, *({k: 7} for k in GATES["RELEASE_STAGING"].about)):
        with pytest.raises((PolicyDenied, ValidationError)):
            seen.look(**over)
    assert not s.zone.kept.all_evidence()


def test_the_service_says_whether_it_has_a_way(zone):  # noqa: F811
    from asmh.verify.controller_release_staging import way
    for staging, has in (({}, False), ({"prj_other": {"socket": "/s", "uid": 1}}, False), ({PRJ: {"socket": "/s", "uid": 1}}, True)):
        Z.installed(zones.DEPLOYMENT, staging=staging)
        assert way(SimpleNamespace(project=PRJ, service=zone.controller)) is has
    assert json.loads(zones.DEPLOYMENT.read_text())["controller"]["staging"]
