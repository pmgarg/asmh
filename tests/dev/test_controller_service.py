"""Owner decision I of 2026-12-27 (HLD section 8, security architecture section 4): the verification controller's service. That its user
really is another one is tests/dev/test_zones_users.py's.

Trusts: the deployment file, the kernel's word on who is connected, the signer's own log. Probes: a caller that asks for a test's body, that
has its own record or a made-up run signed, that publishes twice or for another suite, that names another project, candidate or environment."""
from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, PolicyDenied, ValidationError, new_id, record_digest
from asmh.security import zones
from asmh.verify import wire
from asmh.verify.api import CONTROLLER, RemotePublisher, RemoteVerifier
from tests.dev import protected_composition as PC
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.policy_fixtures import ensure_tools

PRJ, OPS = new_id("prj"), new_id("prj")
BUNDLE = {"version": "1.0.0", "digest": "sha256:" + "1" * 64}
NOW = "2026-12-27T00:00:00.000Z"


@pytest.fixture
def zone(monkeypatch):
    ensure_tools()
    d = Path(tempfile.mkdtemp(prefix="vc-"))                                  # short: Unix sockets
    path = Z.deployment(d)
    signer, controller = Z.start_signer(path), Z.start_controller(path)
    monkeypatch.setattr(zones, "DEPLOYMENT", path)
    sz = PC.SignerZone(project=PRJ, operations=OPS)
    cz = PC.ControllerZone(project=PRJ, signer=sz, harness_version="0.1.0")
    yield SimpleNamespace(path=path, root=d, signer=signer, controller=controller, sz=sz, cz=cz, service=cz.service)
    for x in (cz, sz, controller, signer):
        x.close()
    shutil.rmtree(d, ignore_errors=True)


def test_the_store_answers_without_a_body(zone):
    store = zone.service.store()
    assert store.suite_digest() == record_digest([]) and store.inventory(CONTROLLER, purpose="test") == []
    for method in ("read_body", "record_of", "criterion_subset", "blackbox_subset", "access_log", "_entry", "vacuity_check", "vacuity_job"):
        assert not hasattr(store, method) or method == "vacuity_job", method
        with pytest.raises(PolicyDenied, match="does not answer"):
            zone.service.ask("store", method=method, args=[CONTROLLER, "t_x"], kwargs={"purpose": "p"})
    with pytest.raises(PolicyDenied, match="controller or the evaluation operator"):
        store.inventory({"id": "someone", "kind": "human"}, purpose="test")


def test_no_call_signs_what_the_caller_sends(zone):
    from tests.dev.test_evidence import record
    with pytest.raises(PolicyDenied, match="signed by the verification controller's service"):
        zone.cz.producer.produce(record(project_id=PRJ))
    ask = dict(requirement_versions={}, suite={"suite_id": "s", "digest": record_digest([])}, attempt_id="a", policy_bundle=BUNDLE, created_at=NOW)
    with pytest.raises(PolicyDenied, match="no such run"):
        zone.service.ask("publish", number="vrun_made_up", **ask)
    for name in ("sign", "produce", "revoke"):
        with pytest.raises(AsmhError, match="no call"):
            zone.service.ask(name)
    with pytest.raises(PolicyDenied, match="holds no signer client"):
        zone.sz.signer.sign(PC.CONTROLLER, b"{}", "application/vnd.in-toto+json")
    with pytest.raises(PolicyDenied, match="another session"):
        PC.ControllerZone(project=PRJ, signer=zone.sz, harness_version="0.1.0")
    assert zone.cz.report()["signatures"]["by_signer"] == 0


def test_only_named_records_cross():
    for raw in (b"[", b'{"$":"record","of":"Path","v":{}}', b'{"$":"record","of":"VerificationPlan","v":{"nope":1}}', b'{"$":"exec","v":1}'):
        with pytest.raises(ValidationError):
            wire.decode(raw)
    v = {"a": (1, b"x"), "$": {"b": [None, 1.5, True]}}
    assert wire.decode(wire.encode(v)) == v


@pytest.fixture
def verified(zone, tmp_path):
    """The two protected tests of test_verify_service admitted, and the same candidate verified by the service."""
    store = zone.service.store()
    for crit, body, oid in ((TVS.C1, TVS.PROT1, "TO-ADD"), (TVS.C2, TVS.PROT2, "TO-MUL")):
        store.admit(CONTROLLER, {**TVS.ptest(crit, body, oid), "project_id": PRJ}, body, critical=False, approved_criteria=[TVS.C1, TVS.C2],
                    obligation={"id": oid, "criteria": [crit], "contract": {"polarity": "POSITIVE"}})
    from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
    pinned = environment_identity(zone.service.executor, DEFAULT_LOCKFILE, lambda: verification_config("0.1.0"))
    verifier = RemoteVerifier(zone.service, store, lambda: pinned)

    def verify(calc=TVS.GOOD, name="a", **kw):
        repo, sha = TVS.make_repo(tmp_path / name, calc)
        return verifier.verify(repo=repo, commit=sha, plan=TVS.plan(project_id=PRJ, **kw), builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v")
    from asmh.thread.api import EvidenceStore
    kept = EvidenceStore(tmp_path / "evidence.sqlite", zone.sz.verifier, project_id=PRJ)
    publisher = RemotePublisher(zone.service, kept, PRJ, lambda: NOW, BUNDLE, "0.1.0")
    suite = {"suite_id": "asmh-protected", "digest": store.suite_digest()}
    return SimpleNamespace(verify=verify, verifier=verifier, publisher=publisher, kept=kept, suite=suite, store=store, pinned=pinned)


def _publish(v, run, **kw):
    return v.publisher.publish(run, **{"requirement_versions": {TVS.REQ: 1}, "suite": v.suite, "attempt_id": new_id("art"), **kw})


def test_a_candidate_is_verified_and_its_evidence_signed_in_the_service(zone, verified):
    run = verified.verify()
    assert run.outcome == "PASS" and {r.obligation_id: r.outcome for r in run.results if r.level == 2} == {"TO-ADD": "PASS", "TO-MUL": "PASS"}, run.results
    ids = _publish(verified, run)
    assert sorted(ids) == ["TO-ADD", "TO-MUL"]
    for eid in ids.values():
        rec = verified.kept.get(eid)
        assert rec["subject"]["source_commit"] == run.candidate.commit and rec["environment_digest"] == record_digest(dict(verified.pinned))
        assert verified.publisher.holds(eid)
    got = zone.cz.report()["signatures"]
    assert (got["by_signer"], got["in_own_sessions"], got["not_by_this_service"], got["not_by_this_trial"]) == (2, 2, 0, 0)
    with pytest.raises(PolicyDenied, match="has its evidence already"):
        _publish(verified, run)


def test_a_failing_test_keeps_its_text_in_the_service(zone, verified):
    run = verified.verify(calc=TVS.GOOD.replace("a * b", "a + b"))
    bad = [r for r in run.results if r.level == 2 and r.outcome == "FAIL"]
    assert run.outcome == "FAIL" and [r.obligation_id for r in bad] == ["TO-MUL"] and all(r.detail.startswith("withheld, sha256:") for r in bad)
    ids = _publish(verified, run)
    assert verified.kept.get(ids["TO-MUL"])["result"]["outcome"] == "FAIL"
    told = [line for line in zone.controller.details.read(PRJ)]
    assert any(r["detail"] for r in told[-1]["results"]) and b"mul" not in (zone.root / "c/log" / f"{PRJ}.verification.sealed.log").read_bytes()


@pytest.mark.parametrize("change, why", [
    ({"suite": {"suite_id": "asmh-protected", "digest": "sha256:" + "0" * 64}}, "not a part of the suite in force"),
    ({"suite": {"suite_id": "asmh-product-validation", "digest": None}}, "no product validation"),
    ({"attempt_id": None}, "belongs to a verification attempt")])
def test_evidence_is_signed_for_what_ran(zone, verified, change, why):
    run = verified.verify()
    if "suite" in change and change["suite"]["digest"] is None:
        change = {"suite": {**change["suite"], "digest": verified.suite["digest"]}}
    with pytest.raises(PolicyDenied, match=why):
        _publish(verified, run, **change)
    verified.store.requirement_changed(CONTROLLER, TVS.REQ, 2)
    with pytest.raises(PolicyDenied, match="is at version 2"):
        _publish(verified, run)
    from dataclasses import replace
    forged = replace(run, outcome="PASS")                                     # what the caller changes is nobody's run
    with pytest.raises(PolicyDenied, match="its own runs only"):
        _publish(verified, forged)
    assert zone.cz.report()["signatures"]["by_signer"] == 0


def test_another_environment_and_a_repository_nobody_can_read(verified, tmp_path):
    run = None
    (tmp_path / "none").mkdir()
    run = verified.verifier.verify(repo=tmp_path / "none", commit="a" * 40, plan=TVS.plan(project_id=PRJ), builder=TVS.BUILDER, candidate_run="run_a",
                                   verifying_run="run_v")
    assert run.outcome == "FAIL" and "is no Git work tree" in run.results[0].detail
    verified.pinned["image_id"] = "sha256:other"
    with pytest.raises(AsmhError, match="another candidate or environment"):
        verified.verify(name="b")


# ---------------------------------------------------------------------------------------------- whole-product sessions (controller_product.py)
CRIT = f"{TVS.REQ}.AC9"
JOURNEY = {"id": "install", "criteria": [CRIT], "mandatory": True,
           "steps": [{"do": "cli", "command": "put"}, {"do": "expect_stored", "file": {"path": "server.py", "contains": "PORT"}}]}
MANIFEST = {"interfaces": {"cli": [{"name": "put", "argv": ["sh", "install.sh"]}]}, "journeys": [JOURNEY], "checks": []}


@pytest.fixture
def product(zone, tmp_path, monkeypatch):
    """The service with a sandbox that says what the test wants; the real one is test_a_whole_trial_is_verified_and_signed_by_the_service's."""
    from asmh.thread.api import EvidenceStore
    from asmh.verify import controller_product as P
    from asmh.verify.api import RegisteredManifest, RemoteProduct
    from asmh.verify.manifest import digest
    said = SimpleNamespace(verdict="PASS", journey="PASS", image="sha256:1", judged=None)

    def ran(candidate, manifest, packaged, replay, *, judge, **kw):
        assert (candidate.root / "calc/__init__.py").exists()
        said.judged = judge({"id": "j"}, [{"seen": 1}]) if judge else None
        return {"journeys": [{"id": j["id"], "verdict": said.journey} for j in manifest["journeys"]]}, {"verdict": said.verdict, "reasons": []}, {}, None, []
    monkeypatch.setattr(P, "run_product", ran)
    monkeypatch.setattr(P, "docker_image_id", lambda tag: said.image)
    kept = EvidenceStore(tmp_path / "evidence.sqlite", zone.sz.verifier, project_id=PRJ)
    repo, alone = TVS.make_repo(tmp_path / "r", TVS.GOOD)
    (repo / "calc/__init__.py").write_text(TVS.GOOD + "\n")
    merge = _commit(repo)
    record = {"project_id": PRJ, "requirements_digest": "sha256:r", "manifest": MANIFEST}
    w = SimpleNamespace(said=said, remote=RemoteProduct(zone.service), repo=repo, alone=alone, merge=merge, record=record, signed=None, kept=kept,
                        publisher=RemotePublisher(zone.service, kept, PRJ, lambda: NOW, BUNDLE, "0.1.0", repo=repo))

    def run(commit, *, replay=False, judge=None):
        return w.remote.run(repo, commit, w.record, w.signed, packaged=False, replay=replay, judge=judge, browser=False)

    def publish(candidate=alone, merged=merge, **kw):
        from asmh.verify.product_validation import digest as env_digest
        facts = {c: zone.service.ask("commit", repository=zone.service.candidate(_pack(repo, c)), commit=c) for c in (candidate, merged)}
        env = zone.service.ask("product_environment", browser=False)
        return w.publisher.publish_journey(**{
            "requirement": {"id": TVS.REQ, "version": 1, "criterion_id": CRIT}, "candidate": candidate, "candidate_digest": facts[candidate]["digest"],
            "suite": {"suite_id": "asmh-product-validation", "digest": digest(w.record)}, "environment_digest": env_digest(env), "obligation_id": "TO-1",
            "logs_digest": "sha256:mine", "details": "what I would like it to say", "attempt_id": new_id("art"), "merged": facts[merged]["tree"],
            "manifest": RegisteredManifest("m", w.record, digest(w.record), "ACTIVE", w.signed), **kw})
    w.run, w.publish = run, publish
    return w


def _commit(repo) -> str:
    import subprocess
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run([*git, "commit", "-qam", "next"], check=True)
    return subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()


def _pack(repo, commit) -> bytes:
    from asmh.verify.controller_client import commit_pack
    return commit_pack(repo, commit, None)


def test_a_criterion_is_signed_for_the_services_own_product_runs(zone, product):
    with pytest.raises(PolicyDenied, match="ran no passing product session of the merge tree.*of the candidate alone"):
        product.publish()
    product.run(product.merge)
    product.run(product.alone, replay=True)                                   # shows how replaced obligations do, nothing else
    with pytest.raises(PolicyDenied, match="ran no passing product session of the candidate alone"):
        product.publish()
    product.run(product.alone)
    attempt = new_id("art")
    rec = product.kept.get(product.publish(attempt_id=attempt))
    assert rec["result"]["outcome"] == "PASS" and "without a QA signature, development only" in rec["result"]["details"]
    assert "what I would like" not in json.dumps(rec) and "sha256:mine" not in json.dumps(rec) and rec["subject"]["source_commit"] == product.alone
    with pytest.raises(PolicyDenied, match="attempt of its own"):
        product.publish(attempt_id=attempt)
    got = zone.cz.report()["signatures"]
    assert (got["by_signer"], got["in_own_sessions"], got["not_by_this_service"]) == (1, 1, 0)


@pytest.mark.parametrize("change, why", [
    (lambda w: setattr(w.said, "journey", "FAIL"), "ran no passing product session"), (lambda w: setattr(w.said, "verdict", "UNVERIFIABLE"), "ran no passing")])
def test_a_later_run_that_does_not_pass_counts(product, change, why):
    for c in (product.merge, product.alone):
        product.run(c)
    change(product)
    product.run(product.merge)
    with pytest.raises(PolicyDenied, match=why):
        product.publish()


def test_product_evidence_names_what_ran(product):
    from asmh.verify.manifest import digest
    for c in (product.merge, product.alone):
        product.run(c)
    for kw, why in (({"suite": {"suite_id": "asmh-protected", "digest": digest(product.record)}}, "not this manifest"),
                    ({"candidate_digest": "sha256:other"}, "digest is another one"), ({"environment_digest": "sha256:other"}, "another environment"),
                    ({"requirement": {"id": TVS.REQ, "version": 1, "criterion_id": "req_other.AC1"}}, "no mandatory journey")):
        with pytest.raises(PolicyDenied, match=why):
            product.publish(**kw)
    product.record = {**product.record, "manifest": {**MANIFEST, "journeys": [{**JOURNEY, "steps": [*JOURNEY["steps"], {"do": "restart"}]}]}}
    with pytest.raises(PolicyDenied, match="ran no passing product session"):   # another manifest than the one that ran
        product.publish()


def test_a_person_judges_and_the_service_asks(product):
    asked = []
    product.run(product.alone, judge=lambda check, seen: asked.append((check, seen)) or {"qualified": False, "review": "r"})
    assert asked == [({"id": "j"}, [{"seen": 1}])] and product.said.judged == {"qualified": False, "review": "r"}


def test_with_a_register_only_a_signed_manifest_runs(zone, product, tmp_path):
    from asmh.verify.api import project_attestation_body, sign_attestation
    from asmh.verify.qa_signers import REGISTER_FORMAT
    from tests.dev import test_cp33_independent_qa as QA
    from tests.dev import test_integration_flow as IF
    path = zone.controller.qa_signers = tmp_path / "qa-signers.json"
    path.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": QA.register().entries}))
    with pytest.raises(PolicyDenied, match="not a signed QA attestation"):
        product.run(product.alone)

    def sign(manifest=MANIFEST, key=None, **packet):
        body = project_attestation_body(manifest, {"project_id": PRJ, "requirements_digest": "sha256:r", **packet}, qa_identity=IF.QA_HUMAN["id"],
                                        key_id=QA.register().entries[0]["key_id"], attested_at="2026-12-27T00:00:00Z", use="DEVELOPMENT")
        return sign_attestation(body, key or IF._qa_key()[0])
    for bad, why in ((sign(project_id=OPS), "another project"), (sign(requirements_digest="sha256:x"), "another set of requirements"),
                     (sign({**MANIFEST, "journeys": [{**JOURNEY, "criteria": []}]}), "another manifest"),
                     ({**sign(), "signature": sign(project_id=OPS)["signature"]}, "does not verify")):
        product.signed = bad
        with pytest.raises(PolicyDenied, match=why):
            product.run(product.alone)
    product.signed = sign()
    product.record["manifest"] = {**MANIFEST, "replacement_decision": {"by": "the registry adds this"}}
    for c in (product.merge, product.alone):
        product.run(c)
    assert "manifest signed by QA for DEVELOPMENT use" in product.kept.get(product.publish())["result"]["details"]
    path.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": QA.register("REVOKED").entries}))
    with pytest.raises(PolicyDenied, match="not an ACTIVE QA key"):            # a key that was revoked since signs no more evidence
        product.publish()
