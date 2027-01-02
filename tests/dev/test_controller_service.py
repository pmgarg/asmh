"""Owner decision I of 2026-12-27 (HLD section 8, security architecture section 4): the verification controller's service. That its user
really is another one is tests/dev/test_zones_users.py's.

Trusts: the deployment file, the kernel's word on who is connected, the signer's own log. Probes: a caller that asks for a test's body, that
has its own record or a made-up run signed, that publishes twice or for another suite, that names another project, candidate or environment."""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, NotFound, PolicyDenied, Unavailable, ValidationError, new_id, record_digest
from asmh.evals.protocol import project_of
from asmh.req.records import spec_binding
from asmh.security import zones
from asmh.verify import wire
from asmh.verify.api import CONTROLLER, RemotePublisher, RemoteVerifier
from asmh.verify.controller_service import FORMS, start_command_problem
from asmh.verify.service import ExecutorUnavailable
from tests.dev import protected_composition as PC
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.policy_fixtures import ensure_tools

PRJ, OPS = project_of(Z.RESERVATION), new_id("prj")
BUNDLE = Z.BUNDLE
OBLIGATIONS = {"TO-ADD": [TVS.C1], "TO-MUL": [TVS.C2]}
TASKS = {TVS.plan().task_id: {"kind": "IMPLEMENTATION", "acceptance_criteria_refs": [TVS.C1, TVS.C2], "depends_on": []}}
NOW = "2026-12-27T00:00:00.000Z"
RUN = new_id("run")                                              # built the candidates of these tests


@pytest.fixture
def zone(monkeypatch):
    ensure_tools()
    d = Path(tempfile.mkdtemp(prefix="vc-"))                                  # short: Unix sockets
    path = Z.deployment(d)
    signer, controller = Z.start_signer(path), Z.start_controller(path)
    monkeypatch.setattr(zones, "DEPLOYMENT", path)
    sz = PC.SignerZone(project=PRJ, operations=OPS)
    cz = PC.ControllerZone(project=PRJ, signer=sz, harness_version="0.1.0", **Z.under_protocol())
    it = SimpleNamespace(path=path, root=d, signer=signer, controller=controller, sz=sz, cz=cz, service=cz.service)
    yield it
    for x in (cz, sz, it.controller, signer):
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
    with pytest.raises(NotFound, match="no such run"):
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
    """What a person approved, the two protected tests of test_verify_service admitted, and the same candidate verified by the service."""
    store = zone.service.store()
    SA.keep_shown(zone.service, SA.requirement(TVS.REQ), obligations=OBLIGATIONS)
    for crit, body, oid in ((TVS.C1, TVS.PROT1, "TO-ADD"), (TVS.C2, TVS.PROT2, "TO-MUL")):
        store.admit(CONTROLLER, {**TVS.ptest(crit, body, oid), "project_id": PRJ}, body)
    zone.service.ask("check_context", run=RUN, task=TVS.plan().task_id, items={"objective": "Add and multiply numbers."})
    from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
    pinned = environment_identity(zone.service.executor, DEFAULT_LOCKFILE, lambda: verification_config("0.1.0"))
    verifier = RemoteVerifier(zone.service, store, lambda: pinned, tasks_of=lambda _project: TASKS)

    def verify(calc=TVS.GOOD, name="a", **kw):
        repo, sha = TVS.make_repo(tmp_path / name, calc)
        return verifier.verify(repo=repo, commit=sha, plan=TVS.plan(project_id=PRJ, **kw), builder=TVS.BUILDER, candidate_run=RUN, verifying_run="run_v")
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


def test_a_run_lost_before_its_evidence_is_an_outage_and_not_a_refusal(zone, verified):
    """V-P1A-03: a restart between run and publication was counted as a refusal of the candidate; the second one ended a correct build."""
    for n in range(2):
        run = verified.verify(name=f"lost{n}")
        zone.controller.close()
        zone.controller = Z.start_controller(zone.path)
        with pytest.raises(ExecutorUnavailable, match="lost this run before its evidence was signed"):
            _publish(verified, run)
    assert zone.cz.report()["signatures"]["by_signer"] == 0
    assert sorted(_publish(verified, verified.verify())) == ["TO-ADD", "TO-MUL"]


def test_a_failing_test_keeps_its_text_in_the_service(zone, verified):
    run = verified.verify(calc=TVS.GOOD.replace("a * b", "a + b"))
    bad = [r for r in run.results if r.level == 2 and r.outcome == "FAIL"]
    assert run.outcome == "FAIL" and [r.obligation_id for r in bad] == ["TO-MUL"] and all(r.detail.startswith("withheld, sha256:") for r in bad)
    ids = _publish(verified, run)
    assert verified.kept.get(ids["TO-MUL"])["result"]["outcome"] == "FAIL"
    told = [line for line in zone.controller.details.read(PRJ)]                   # sealed text is base64: three letters occur in it by chance, a quote never
    assert any(r["detail"] for r in told[-1]["results"]) and b'"detail"' not in (zone.root / "c/log" / f"{PRJ}.verification.sealed.log").read_bytes()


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
    SA.show(zone.service, SA.requirement(TVS.REQ, version=2), obligations=OBLIGATIONS, day=1)
    with pytest.raises(PolicyDenied, match="is at version 2"):
        _publish(verified, run)
    from dataclasses import replace
    forged = replace(run, outcome="PASS")                                     # what the caller changes is nobody's run
    with pytest.raises(PolicyDenied, match="its own runs only"):
        _publish(verified, forged)
    assert zone.cz.report()["signatures"]["by_signer"] == 0


def test_evidence_names_the_version_its_tests_were_made_for(zone, verified):
    """V-YAA-02: with no change announced, the caller's number was compared with itself."""
    run = verified.verify()
    with pytest.raises(PolicyDenied, match="are of its version 1, not 7"):
        _publish(verified, run, requirement_versions={TVS.REQ: 7})
    SA.show(zone.service, SA.requirement(TVS.REQ, version=2), obligations=OBLIGATIONS, day=1)      # approved, and no test reviewed again for it
    with pytest.raises(PolicyDenied, match="are of its version 1, not 2"):
        _publish(verified, run, requirement_versions={TVS.REQ: 2})
    assert zone.cz.report()["signatures"]["by_signer"] == 0


def test_one_attempt_has_the_evidence_of_one_run_also_at_the_same_moment(zone, verified):
    """V-YAA-05: the attempt was looked up in the ledger, whose line comes after the lock."""
    good, bad = verified.verify(), verified.verify(calc=TVS.GOOD.replace("a * b", "a + b"), name="b")
    attempt, gate, said = new_id("art"), threading.Barrier(2), []

    def publish(run):
        gate.wait()
        try:
            said.append(sorted(_publish(verified, run, attempt_id=attempt)))
        except PolicyDenied as e:
            said.append(str(e))
    both = [threading.Thread(target=publish, args=(r,)) for r in (good, bad)]
    [t.start() for t in both], [t.join() for t in both]
    assert sorted(map(type, said), key=str) == [list, str] and "this attempt has evidence of another run" in next(x for x in said if isinstance(x, str))
    assert zone.cz.report()["signatures"]["by_signer"] == 2


FILES = {"server.py", "app/main.py", "pkg/__main__.py", "start.sh", "dist/x.jar", "index.js", "package.json", "docker-entrypoint.sh"}


@pytest.mark.parametrize("argv", [
    ["python", "-I", "/ws/server.py"], ["python3", "server.py", "--port", "8080", "-c", "conf"], ["/usr/bin/python3", "-u", "app/main.py"],
    ["python", "-m", "app.main"], ["python", "-m", "pkg"], ["./start.sh"], ["sh", "start.sh"], ["java", "-jar", "dist/x.jar"],
    ["npm", "start"], ["npm", "run", "serve:web"], ["npm", "start", "--", "--port", "80"], ["env", "PORT=8080", "python", "server.py"],
    ["/usr/bin/env", "python3", "server.py"], ["env", "APP_MODE=x y", "npm", "start"], ["python", "-W", "error", "server.py"],
    ["python", "-X", "utf8", "-u", "server.py"], ["bash", "-e", "start.sh"], ["bash", "-euo", "pipefail", "start.sh"],
    ["node", "--enable-source-maps", "index.js"], ["python", "pkg"], ["env", "NODE_ENV=production", "node", "index.js"],
    ["env", "NODE_ENV=production", "npm", "start"], ["env", "DATABASE_PATH=/ws/x", "STATIC_PATH=s", "PYTHONUNBUFFERED=1", "ENV=prod", "python", "server.py"],
    ["python", "-Wd", "-Xutf8", "server.py"], ["npm", "run", "env:start"], ["ruby", "server.py"], ["python3.12", "/ws/pkg"]])
def test_a_start_command_of_the_candidates_own_program(argv):
    assert start_command_problem(argv, FILES) == ""


@pytest.mark.parametrize("argv", [
    [], ["python", "-I", "-c", "print(1)"], ["python", "-c", "print(1)", "server.py"], ["python", "-Ic", "print(1)", "server.py"],
    ["python", "-m", "http.server"], ["python", "/protected/x.py"], ["python", "../server.py"], ["python"], ["sh", "-c", "python server.py"],
    ["/tmp/evil", "server.py"], ["awk", "BEGIN{}", "server.py"], ["node", "-e", "1", "server.py"], ["env", "-S", "python -c 1", "server.py"],
    ["npm", "run", "env", "--", "node", "-e", "1"], ["npm", "run", "env"], ["env", "npm_config_script_shell=/x", "npm", "start"],
    ["env", "PS4=$(x)", "bash", "-x", "start.sh"], ["python", "-c1", "server.py"], ["npm", "install"], ["npm", "exec", "x"], ["npm", "start", "--node-options=--import=data:text/javascript,1"], ["npm", "run"],
    ["npm", "--prefix", "/x", "start"], ["env", "PORT=1"], ["env", "-i", "python", "server.py"], ["env", "PORT=1", "python", "-c", "1"],
    ["env", "NODE_OPTIONS=--import data:text/javascript,1", "node", "index.js"], ["env", "BASH_ENV=$(x)", "bash", "start.sh"],
    ["env", "PYTHONPATH=/x", "python", "server.py"], ["env", "PATH=/x", "python", "server.py"], ["env", "LD_PRELOAD=/x", "python", "server.py"],
    ["sh", "-s", "start.sh"], ["python", "-W", "server.py"], ["python", "."], ["node", "-r", "/x.js", "index.js"], ["bash", "-ec", "x", "start.sh"],
    ["awk", "-W", "x", "server.py"], ["flock", "/ws/server.py", "python3", "-I", "-c", "1"], ["find", "/ws/server.py", "-exec", "python3", "-c", "1", ";"],
    ["env", "-u", "X", "python", "-c", "1", "server.py"], ["nice", "server.py"], ["setsid", "server.py"], ["xargs", "-I", "server.py", "python"],
    ["awk", "server.py"], ["install", "-S", "server.py", "x"], ["timeout", "server.py", "python", "-c", "1"], ["node", "--require", "server.py", "x"],
    ["script", "server.py", "-qc", "x"], ["npx", "x"], ["env", "A=1", "flock", "server.py", "python", "-c", "1"], ["python", "-i", "server.py"], ["node", "--require=/x.js", "server.py"], ["python", "/ws/../etc/server.py"],
    ["python", "-I", "-m", "app.main"], ["python", "-P", "-m", "pkg"], ["python", "-uI", "-m", "pkg"], ["env", "PYTHONSAFEPATH=1", "python", "-m", "pkg"], ["start.sh"]])
def test_a_start_command_that_brings_another_program_is_refused(argv):
    assert start_command_problem(argv, FILES).endswith(FORMS)


@pytest.mark.parametrize("name", ["python3", "sh", "env", "npm", "serve"])
def test_a_file_with_the_name_of_an_installed_program_is_not_that_program(name):
    """V-SBX-02: a word without a slash is looked up in PATH, whatever lies in the candidate."""
    files = FILES | {name}
    assert start_command_problem([name, "-I", "-c", "print(1)"], files).endswith(FORMS)
    assert [start_command_problem([p, "-I", "-c", "1"], files) for p in (f"./{name}", f"/ws/{name}")] == ["", ""]      # the candidate's own file


def test_what_a_start_command_reads_from_the_candidates_tree():
    assert start_command_problem(["npm", "start"], FILES - {"package.json"}) and start_command_problem(["python", "."], FILES | {"__main__.py"}) == ""


def test_the_plan_starts_the_candidate_and_stays_in_the_sealed_log(zone, verified):
    """V-YAA-01: with an honest test and a wrong candidate, a plan that carried a right program got a signed PASS."""
    server = "import http.server\nhttp.server.HTTPServer(('', 8080), http.server.SimpleHTTPRequestHandler).serve_forever()\n"
    for n, argv in enumerate((("python", "-I", "-c", server), ("python", "-m", "http.server", "8080"), ("python", "-I", "no_such_file.py"))):
        with pytest.raises(PolicyDenied, match="start command .* is refused"):
            verified.verify(name=str(n), service_command=argv)
    assert verified.verify(service_command=("python", "-I", "/ws/calc/__init__.py")).outcome == "PASS"
    assert "/ws/calc/__init__.py" in json.dumps(list(zone.controller.details.read(PRJ))[-1]["plan"])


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
APPROVED = SA.requirement(TVS.REQ, (1, 2, 9))
APPROVED_DIGEST = record_digest([{"id": TVS.REQ, "version": 1, "binding": spec_binding(APPROVED)}])       # as threat_model.requirements_digest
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
    said = SimpleNamespace(verdict="PASS", journey="PASS", image="sha256:1", judged=None, check={"id": "j"}, candidate=None)

    def ran(candidate, manifest, packaged, replay, *, judge, **kw):
        assert (candidate.root / "calc/__init__.py").exists()
        said.candidate, said.judged = candidate, judge(said.check, [{"seen": 1}]) if judge else None
        return {"journeys": [{"id": j["id"], "verdict": said.journey} for j in manifest["journeys"]]}, {"verdict": said.verdict, "reasons": []}, {}, None, []
    monkeypatch.setattr(P, "run_product", ran)
    monkeypatch.setattr(P, "docker_image_id", lambda tag: said.image)
    SA.keep_shown(zone.service, APPROVED, obligations=OBLIGATIONS, cli={"TO-CLI": [CRIT]})
    kept = EvidenceStore(tmp_path / "evidence.sqlite", zone.sz.verifier, project_id=PRJ)
    repo, alone = TVS.make_repo(tmp_path / "r", TVS.GOOD)
    (repo / "calc/__init__.py").write_text(TVS.GOOD + "\n")
    merge = _commit(repo)
    record = {"project_id": PRJ, "requirements_digest": APPROVED_DIGEST, "manifest": MANIFEST}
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
            "suite": {"suite_id": "asmh-product-validation", "digest": digest(w.record)}, "environment_digest": env_digest(env), "obligation_id": "TO-CLI",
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

    def sign(manifest=MANIFEST, key=None, at="2026-12-27T00:00:00Z", **packet):
        body = project_attestation_body(manifest, {"project_id": PRJ, "requirements_digest": APPROVED_DIGEST, **packet}, qa_identity=IF.QA_HUMAN["id"],
                                        key_id=QA.register().entries[0]["key_id"], attested_at=at, use="DEVELOPMENT")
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
    product.signed = sign(at="2026-12-27T06:00:00Z")
    product.run(product.alone)
    newest, product.signed = product.signed, sign()
    with pytest.raises(PolicyDenied, match="QA signed a later one, which replaced it"):                    # superseded: no run and no evidence
        product.run(product.alone)
    with pytest.raises(PolicyDenied, match="QA signed a later one, which replaced it"):
        product.publish()
    product.signed, was = newest, zone.path.read_text()
    Z.installed(zone.path, revocations={"keys": {QA.register().entries[0]["key_id"]: {"reason": "lost"}}, "reservations": {}})
    with pytest.raises(PolicyDenied, match="not an ACTIVE QA key"):            # revoked by the owner on this computer: at once, before the next install
        product.publish()
    zone.path.write_text(was)
    path.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": QA.register("REVOKED").entries}))
    with pytest.raises(PolicyDenied, match="not an ACTIVE QA key"):            # a key that was revoked since signs no more evidence
        product.publish()


# ---------------------------------------------------------------------------------------------- the QA person's checks (controller_acceptance.py)
SECRET = ("SENTINEL", "/add?a=2", '"equals"')


@pytest.fixture
def qa(zone, tmp_path):
    """The owner gave the synthetic suite of test_cp33_independent_qa to the service; its QA key is registered there."""
    from asmh.evals import qa_review as Q
    from asmh.verify import controller_acceptance as A
    from asmh.verify.qa_signers import REGISTER_FORMAT
    from tests.dev import test_cp33_independent_qa as QA
    zone.controller.qa_signers = tmp_path / "qa-signers.json"
    zone.controller.qa_signers.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": QA.register().entries}))
    entry = zones.deployment(zone.path)["controller"]
    f = QA.write_zip(tmp_path / "suite.zip")
    A.give(f, entry)
    suite = Q.load_suite(f)
    packet = {"format": "asmh-qa-packet/1", "project_id": PRJ, "requirements_digest": APPROVED_DIGEST, "criteria": {
        c: {"given": "g", "when": "w", "then": "t"} for c in (TVS.C1, TVS.C2)}, "mandatory_criteria": [TVS.C1, TVS.C2], "cli_only_criteria": [],
        "prohibitions": {}, "design_state": "STATELESS", "interfaces": []}

    def answer(to=None, change=None, **kw):
        a = Q.answer(to or packet, suite, ask=QA.typed("", "1", "2"), **{**QA.signer(), **kw})
        if change:
            change(a)
        g = tmp_path / "decision.json"
        g.write_text(json.dumps(a))
        A.give(g, entry)
        return a

    def take():
        return zone.service.ask("qa_answer", packet=packet, sha256=suite["file_sha256"])
    return SimpleNamespace(suite=suite, packet=packet, answer=answer, take=take, dir=zone.root / "c" / "acceptance")


def test_the_control_plane_gets_the_task_and_never_a_check(zone, qa):
    from asmh.core.api import NotFound
    got = PC.look("acceptance", sha256=qa.suite["file_sha256"])
    assert got == {k: v for k, v in qa.suite.items() if k != "suite"} and got["checks"] == 2 and "SENTINEL-TASK" in got["task"]
    with pytest.raises(NotFound, match="was not given this acceptance suite"):
        PC.look("acceptance", sha256="0" * 64)
    with pytest.raises(PolicyDenied, match="asks for the executor's identity"):
        PC.look("store", method="suite_digest")
    assert qa.take() is None
    whole = qa.answer()
    got = qa.take()
    assert [c["id"] for c in got["manifest"]["checks"]] == [c["id"] for c in whole["manifest"]["checks"]] and len(got["manifest"]["checks"]) == 3
    assert [c["criteria"] for c in got["manifest"]["checks"]] == [c["criteria"] for c in whole["manifest"]["checks"]]
    assert "SENTINEL" in json.dumps(qa.suite) and not [s for s in SECRET if s in json.dumps(got)] and '"expected"' not in json.dumps(got)
    assert qa.take() == got and [p.name.split("-")[0] for p in sorted(qa.dir.iterdir())] == ["suite"]   # an answer that got lost is given again, and no unsealed copy stays
    assert b"a=2" not in b"".join(p.read_bytes() for p in (zone.root / "c" / "qa").iterdir())


@pytest.mark.parametrize("change, why", [
    (lambda a: a["manifest"]["checks"][0]["oracle"].update(expected=201), "independent check a-1.code was changed"),
    (lambda a: a["manifest"]["checks"].pop(0), "independent check a-1.code is missing"),
    (lambda a: a["manifest"].update(resource_budgets={"x": 1}), "another manifest"),
    (lambda a: a["signed"].update(signature=a["signed"]["signature"][::-1]), "does not verify"),
    (lambda a: a.update(manifest={"checks": "SENTINEL"}), "refused")])
def test_a_bad_answer_is_refused_without_repeating_it(qa, change, why):
    qa.answer(change=change)
    with pytest.raises(AsmhError, match=why) as e:
        qa.take()
    assert not [s for s in SECRET if s in str(e.value)] and qa.take() is None and [p.name.split("-")[0] for p in qa.dir.iterdir()] == ["suite"]


def test_an_answer_to_another_packet_is_refused(qa):
    qa.answer(to={**qa.packet, "design_state": "STATEFUL"})
    with pytest.raises(PolicyDenied, match="answers another QA packet"):
        qa.take()


def test_a_product_runs_the_whole_manifest_and_says_only_verdicts(zone, qa, product, monkeypatch):
    from asmh.verify import controller_product as P
    whole = qa.answer()["manifest"]
    got = qa.take()
    ran = []

    def run(candidate, manifest, packaged, replay, **kw):
        ran.append(manifest)
        secret = manifest["checks"][1]
        obs = {"journeys": [], "logs": ["GET /add?a=2&b=3 200"], "checks": [
            {"id": secret["id"], "verdict": "FAIL", "reason": "body.result: expected 5, observed 6", "trace": [{"action": secret["actions"][0]}]}]}
        log = [{"action": {**secret["actions"][0], "timed": True}, "observation": {"code": 200}}, {"action": {"op": "sitemap"}, "observation": {}}]
        return obs, {"verdict": "FAIL", "reasons": ["check a-1.body.result: FAIL body.result: expected 5, observed 6"]}, {}, None, log
    monkeypatch.setattr(P, "run_product", run)
    product.record, product.signed = {**product.record, "manifest": got["manifest"]}, got["signed"]
    obs, verdict, _, _, log = said = product.run(product.alone)
    assert ran == [whole] and verdict["verdict"] == "FAIL" and obs["checks"][0]["verdict"] == "FAIL"
    assert not [s for s in ("a=2", "expected 5", "observed 6") if s in json.dumps(said)] and log[1] == {"action": {"op": "sitemap"}, "observation": {}}
    assert "expected 5, observed 6" in json.dumps(list(zone.controller.details.read(PRJ))[-1])
    lied = json.loads(json.dumps(got["manifest"]))
    lied["checks"][1]["mandatory"] = False                                    # the digest of a check does not hold its flag; the signature does
    product.record["manifest"] = lied
    with pytest.raises(PolicyDenied, match="another manifest"):
        product.run(product.alone)


def test_a_protected_trial_takes_its_suite_from_the_service_only(qa, tmp_path, monkeypatch):
    """The runner's account gets the task and the digests, and is refused while the file still lies with it."""
    from tests.dev import acceptance_run as AR
    home = tmp_path / "private"
    home.mkdir()
    monkeypatch.setenv("ASMH_ACCEPTANCE_DIR", str(home))
    row = {"name": "s", "file": "s.zip", "sha256": qa.suite["file_sha256"], "reservations": ["r"]}
    ask = dict(suites=json.dumps({"format": AR.SUITES_FORMAT, "suites": [row]}).encode(), signers=lambda: None)
    got = AR.acceptance_for("r", **ask)
    assert "suite" not in got["loaded"] and got["loaded"]["digest"] == qa.suite["digest"] and AR.identity_of(got)["checks"] == 2
    channel = AR.channel_of(got, tmp_path / "review", lambda: SimpleNamespace(ask=lambda name, **kw: (name, kw)))
    assert channel.answers("P") == ("qa_answer", {"packet": "P", "sha256": qa.suite["file_sha256"]})
    (home / "s.zip").touch()
    with pytest.raises(AR.AcceptanceRefused, match="still lies with the runner's account"):
        AR.acceptance_for("r", **ask)
    (home / "s.zip").unlink()
    row["sha256"] = "0" * 64
    with pytest.raises(AR.AcceptanceRefused, match="was not given this acceptance suite"):
        AR.acceptance_for("r", **{**ask, "suites": json.dumps({"format": AR.SUITES_FORMAT, "suites": [row]}).encode()})


def test_the_owner_gives_only_a_suite_or_an_answer(zone, tmp_path):
    from asmh.verify import controller_acceptance as A
    entry, bad = zones.deployment(zone.path)["controller"], tmp_path / "x.json"
    for content, why in (('{"format": "asmh-e07-acceptance/1", "checks": []}', "not an acceptance suite"),
                         ('{"format": "asmh-qa-manifest-answer/1", "signed": {"body": {"project_id": "../x"}}}', "names no project")):
        bad.write_text(content)
        with pytest.raises(ValidationError, match=why):
            A.give(bad, entry)
    (tmp_path / "link").symlink_to(bad)
    with pytest.raises(OSError):
        A.give(tmp_path / "link", entry)
    assert list((zone.root / "c" / "acceptance").iterdir()) == []


def test_no_session_opens_on_an_engine_that_keeps_no_limits(zone, monkeypatch):
    """Finding of the four-user tests: the runner's own engine was asked, and candidates run in this service's."""
    monkeypatch.setattr(zones, "_said", lambda *a: (0, "true false true"))
    with pytest.raises(Unavailable, match="does not keep a container's limit of number of processes"):
        PC.look_at_controller()
