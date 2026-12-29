"""S4.2.1: AT-FR-RL-06, whole release runs on the local environment (tests/dev/release_run.py says what is real and what stands in)."""
from __future__ import annotations

import json
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView, bytes_digest, canonical_json, new_id
from asmh.release.facts import ReleaseFacts
from asmh.release.api import Revision
from asmh.release.model import manifest_record
from asmh.release.targets import DeployFailed
from asmh.release.statements import BUILD_IDENTITY, VULNERABILITIES, statement
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE
from asmh.sched import release_machine as M
from tests.dev import release_world as W
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.release_run import Run, stamp


@pytest.fixture(autouse=True)
def _later_phase_machines_use_phase1_data(monkeypatch):
    """The phase profile has no entry for phase 4 yet (tests/dev/later_phase_data.py, CP27-01)."""
    use_phase1_data_profile_for_later_phases(monkeypatch)


@pytest.fixture(scope="module")
def zones(tmp_path_factory):
    at = tmp_path_factory.mktemp("zones")
    z = W.Zones(at, W.Product(at))
    yield z
    z.close()


@pytest.fixture
def run(tmp_path, zones):
    r = Run(tmp_path, zones)
    yield r
    r.target.remove()


@pytest.fixture
def deployed(tmp_path, zones):
    """The same behind the deployer's service."""
    at = Path(tempfile.mkdtemp(prefix="dp-"))
    r = Run(tmp_path, zones, deployer=at)
    yield r
    r.desk.close()
    r.target.remove()
    shutil.rmtree(at)


INCIDENT = new_id("inc")


def production(run):
    return [(r.release_id, r.percent) for r in run.target.running("PRODUCTION")]


def deployments(run, rid):
    with run.store.read() as u:
        found = [p.data for p in ReadView(u).projections("record:deployment") if p.data["release_ref"]["id"] == rid]
    return [(d["environment"], d["rollout"]["stage_percent"], d["rollout"]["state"]) for d in sorted(found, key=lambda d: d["intent_id"])]


@W.needs_build
def test_a_release_reaches_production_and_a_refused_promotion_takes_the_next_one_back(run):
    """AT-FR-RL-06, RV30-CAN-a. The honest run: L01 to L14, DEPLOYED only behind a CONFIRMED DEPLOY_FULL. Then a canary the release decision
    refuses to promote does not stay in production; and operations can take a deployed one back, once per incident."""
    one = run.merged("1")
    assert run.state(one) == "CANDIDATE"
    assert run.go(one) == "DEPLOYED" and run.validated == [one]
    assert run.intents(one) == [("DEPLOY_STAGING", "CONFIRMED"), ("DEPLOY_CANARY", "CONFIRMED"), ("DEPLOY_FULL", "CONFIRMED")]
    assert production(run) == [(one, 100)]
    two = run.merged("2")
    until(run, two, "CANARY")
    run.work()
    assert production(run) == [(one, 95), (two, 5)]
    run.tree_problems = ["a flagged package"]
    assert run.go(two) == "ROLLED_BACK"
    assert run.intents(two)[-1] == ("ROLLBACK", "CONFIRMED") and "DEPLOY_FULL" not in dict(run.intents(two)) and production(run) == [(one, 100)]
    run.tree_problems = []
    facts = ReleaseFacts(run.engine, records=run.zones.records, envelope=run.zones.store.get, watch=run.watch, pipeline=run.pipeline,
                         rescan=run.zones.service.rescan)
    digest, sbom = facts.sbom(one)
    assert bytes_digest(sbom) == digest and [c["name"] for c in json.loads(sbom)["components"]] == ["greeting"]
    assert facts.look(one)["status"] == "HEALTHY" and facts.look(two)["status"] == "UNKNOWN"
    before, scan = datetime.now(timezone.utc) - timedelta(seconds=1), facts.scan(one)
    assert scan["findings"] == () and datetime.fromisoformat(scan["finished_at"].replace("Z", "+00:00")) >= before.replace(microsecond=0) and scan["database_at"]
    assert deployments(run, one) == [("STAGING", 100, "HEALTHY"), ("PRODUCTION", 5, "HEALTHY"), ("PRODUCTION", 100, "HEALTHY")]
    assert deployments(run, two) == [("STAGING", 0, "ROLLED_BACK"), ("PRODUCTION", 0, "ROLLED_BACK")]
    three = run.merged("3")
    assert run.go(three) == "DEPLOYED" and production(run) == [(three, 100)]
    with pytest.raises(PreconditionFailed):
        facts.rollback(three, incident_id=INCIDENT, reason="it answers wrongly")
    run.operations.incidents.append(SimpleNamespace(release_id=three, required_action="ROLLBACK"))
    for _ in range(2):
        facts.rollback(three, incident_id=INCIDENT, reason="it answers wrongly")
        assert run.go(three) == "ROLLED_BACK" and production(run) == [(one, 100)]


@W.needs_build
def test_the_deployer_accepts_what_the_release_machine_orders_and_no_more(deployed):
    """CR-0137 (PROPOSED). The intents of the real release machine, with all they carry, pass the deployer's own check through staging, canary and the whole of
    production, and on the way back; an intent that was carried out before orders nothing."""
    run = deployed
    one = run.merged("1")
    assert run.go(one) == "DEPLOYED" and production(run) == [(one, 100)]
    two = run.merged("2")
    until(run, two, "CANARY")
    run.work()
    assert production(run) == [(one, 95), (two, 5)]
    run.tree_problems = ["a flagged package"]
    assert run.go(two) == "ROLLED_BACK" and run.intents(two)[-1] == ("ROLLBACK", "CONFIRMED") and production(run) == [(one, 100)]
    with run.store.read() as u:
        done = next(i.entity_id for i in ReadView(u).projections("side_effect_intent") if i.data["origin"] == f"release:{one}" and i.data["kind"] == "DEPLOY_FULL")
        digest = manifest_record(ReadView(u), one)["artifacts"][0]["digest"]
    with pytest.raises(PolicyDenied, match="runs now is of another"):                # an intent that was carried out orders nothing more
        run.way.apply("PRODUCTION", Revision(done, one, (digest,), 100))


@W.needs_build
def test_a_release_whose_approval_nobody_signed_waits_and_the_deployer_refuses_it(deployed):
    """CR-0137, AT-FR-RL-06. A yes that was only given in the control plane does not go on, and the wait names what is missing. A control plane that goes on all the same
    is refused by the deployer."""
    run = deployed
    run.withheld.add("RELEASE")
    rid = run.merged("1")
    until(run, rid, "PRODUCTION_APPROVED")
    assert run.pipeline.run(rid) == "PRODUCTION_APPROVED" and "no person's signature approves this RELEASE" in run.pipeline.waiting(rid)
    assert production(run) == [] and "DEPLOY_CANARY" not in dict(run.intents(rid))
    refused, asked = [], run.way.apply

    def told(environment, revision):
        try:
            return asked(environment, revision)
        except PolicyDenied as e:
            refused.append(str(e))
            raise
    run.way.apply = told
    run.machine.unsigned = None                                   # a control plane that was taken over
    until(run, rid, "CANARY")
    run.work()
    assert refused and all("no person's signed approval" in r for r in refused) and production(run) == []


@W.needs_build
def test_nothing_reaches_production_without_staging_evidence_and_a_release_approval(run, monkeypatch):
    """AT-FR-RL-06. Every step waits and says for what; the approval of another manifest does not help."""
    rid = run.merged("1")
    until(run, rid, "STAGING_VERIFYING")
    run.work()
    monkeypatch.setattr(run.pipeline.staging, "controller", lambda *a: [])
    assert run.pipeline.run(rid) == "STAGING_VERIFYING" and "no level 5 record of the check smoke" in run.pipeline.waiting(rid)
    monkeypatch.undo()
    use_phase1_data_profile_for_later_phases(monkeypatch)
    assert run.pipeline.run(rid) == "READY_FOR_PRODUCTION_APPROVAL" and "no RELEASE approval" in run.pipeline.waiting(rid)
    run.approve("RELEASE", rid, approver={"id": "asmh-release-controller", "kind": "service"})
    assert run.pipeline.run(rid) == "PRODUCTION_APPROVED" and "was not decided by a person" in run.pipeline.waiting(rid)
    run.work()
    assert production(run) == [] and dict(run.intents(rid)).keys() == {"DEPLOY_STAGING"}


@W.needs_build
def test_a_release_that_fails_its_staging_checks_or_its_canary_health_goes_back(run):
    """AT-FR-RL-06. The first answers its page with 500 in staging; the second goes down as a canary."""
    one, bad = run.merged("1"), None
    assert run.go(one) == "DEPLOYED"
    bad = run.merged("broken")
    assert run.go(bad) == "ROLLED_BACK" and production(run) == [(one, 100)]
    assert run.target.running("STAGING") == ()                   # nothing is deployed there in its place (CR-0112 point 5)
    assert run.intents(bad) == [("DEPLOY_STAGING", "CONFIRMED"), ("ROLLBACK", "CONFIRMED")]
    three = run.merged("3")
    until(run, three, "CANARY")
    run.work()
    run.target._docker("stop", "-t", "0", next(r["container"] for r in run.target._state("PRODUCTION")["active"] if r["release_id"] == three))
    assert run.go(three) == "ROLLED_BACK" and production(run) == [(one, 100)]


@W.needs_build
def test_a_lost_answer_is_settled_by_looking_and_a_new_finding_ends_the_release(run, monkeypatch):
    """AT-FR-RL-06, FR-RL-03. The executor loses the answer of the staging deployment: the reconciler finds the revision and nothing is
    deployed twice. Then the report grows old: it is made again, and what it finds refuses the file for good."""
    rid = run.merged("1")
    until(run, rid, "DEPLOYING_STAGING")
    real, calls = run.adapters["DEPLOY_STAGING"].perform, []

    def lost(intent, *, idempotency_key):
        calls.append(real(intent, idempotency_key=idempotency_key))
        raise TimeoutError
    monkeypatch.setattr(run.adapters["DEPLOY_STAGING"], "perform", lost)
    run.work()
    assert run.intents(rid) == [("DEPLOY_STAGING", "CONFIRMED")] and len(calls) == 1
    until(run, rid, "PRODUCTION_APPROVED")
    start = datetime.now(timezone.utc)
    run.now = lambda: start + timedelta(hours=13)
    signer, m = run.zones.signer.client(BUILD_IDENTITY), None
    with run.store.read() as u:
        m = manifest_record(ReadView(u), rid)

    def rescan(project, digest):
        finding = {"id": "CVE-2026-1", "package": "greeting", "version": "1", "severity": "HIGH", "fixed_in": ""}
        predicate = {"scanner": {"db": {"version": stamp(start + timedelta(hours=12))[:19] + "Z"}, "result": {"findings": [finding]}},
                     "metadata": {"scanFinishedOn": stamp(start + timedelta(hours=13))[:19] + "Z"}}
        envelope = signer.sign(BUILD_IDENTITY, statement(m["name"], digest, VULNERABILITIES, predicate), IN_TOTO_PAYLOAD_TYPE)
        return run.zones.store.put(canonical_json(envelope), data_class="EVIDENCE_AUDIT")
    monkeypatch.setattr(run.zones.service, "rescan", rescan)
    assert run.pipeline.step(rid) == "FAILED" and production(run) == []


def permissions(run, rid):
    """{kind: (state, what permitted it)} of the release's intents."""
    with run.store.read() as u:
        found = [p for p in ReadView(u).projections("side_effect_intent") if p.data["origin"] == f"release:{rid}"]
    return {p.data["kind"]: (p.state, p.data.get("permission"), p.data["params_digest"]) for p in found}


@W.needs_build
def test_each_deployment_records_what_permits_it_and_a_rollback_to_a_refused_release_does_not_happen(run, monkeypatch):
    """AT-FR-RL-06, AT-FR-OP-01, CR-0112 points 4 and 5. The permission is written by the claim, before the target is called, for exactly these
    parameters. A deployed release fails, and the one before it is refused between the decision to go back and the rollback itself."""
    one, seen, real = run.merged("1"), [], run.adapters["DEPLOY_FULL"].perform
    monkeypatch.setattr(run.adapters["DEPLOY_FULL"], "perform", lambda i, **k: seen.append(permissions(run, i["origin"][8:])["DEPLOY_FULL"]) or real(i, **k))
    assert run.go(one) == "DEPLOYED"
    with run.store.read() as u:
        ids = {p.data["kind"]: p.entity_id for p in ReadView(u).projections("approval")}
    for kind, asked in {"DEPLOY_STAGING": "STAGING_DEPLOY", "DEPLOY_CANARY": "RELEASE", "DEPLOY_FULL": "RELEASE"}.items():
        _state, got, params = permissions(run, one)[kind]
        assert (got["ground"], got["approval_id"], got["params_digest"], got["policy_bundle_digest"]) == ("APPROVAL", ids[asked], params, "sha256:" + "7" * 64)
    assert seen[0][0] == "EXECUTING" and seen[0][1]["ground"] == "APPROVAL"
    two = run.merged("2")
    assert run.go(two) == "DEPLOYED"
    run.operations.incidents.append(SimpleNamespace(release_id=two, required_action="ROLLBACK"))
    ReleaseFacts(run.engine, records=run.zones.records, envelope=run.zones.store.get, watch=run.watch, pipeline=run.pipeline,
                 rescan=run.zones.service.rescan).rollback(two, incident_id=INCIDENT, reason="it answers wrongly")
    run.tree_problems = ["a flagged package"]
    assert run.go(two) == "FAILED" and production(run) == [(two, 100)]
    assert permissions(run, two)["ROLLBACK"][:2] == ("ABORTED", None)


@W.needs_build
@pytest.mark.parametrize("found", ["nothing", "a flagged package", "it does not start"])
@pytest.mark.parametrize("where", ["in process", "through the deployer"])
def test_a_canary_goes_back_and_the_release_that_no_longer_runs_starts_only_by_the_release_decision(request, found, where):
    """AT-FR-RL-06, AT-FR-OP-01, CR-0112 point 5. First the honest case: what runs goes on running in the same container, though a finding is known about it.
    Then its container is gone when the next canary fails: it is deployed again only when it passes the release decision. When it may not or cannot come back,
    the failed canary, which runs all the time, leaves the customers' traffic, nothing is started and the incident escalates."""
    run = request.getfixturevalue("run" if where == "in process" else "deployed")

    def containers():
        return {r["release_id"]: run.target._ok("inspect", "-f", "{{.Id}} {{.State.StartedAt}}", r["container"]) for r in run.target._state("PRODUCTION")["active"]}
    one, two = run.merged("1"), None
    assert run.go(one) == "DEPLOYED"
    kept, two = containers(), run.merged("2")
    until(run, two, "CANARY")
    run.work()
    run.tree_problems = ["a flagged package"]
    assert run.go(two) == "ROLLED_BACK" and containers() == kept and permissions(run, two)["ROLLBACK"][1]["may_start"] is False
    run.tree_problems = []
    three = run.merged("3")
    until(run, three, "CANARY")
    run.work()
    gone = next(r["container"] for r in run.target._state("PRODUCTION")["active"] if r["release_id"] == one)
    run.target._docker("rm", "-f", gone)
    bad = next(r["container"] for r in run.target._state("PRODUCTION")["active"] if r["release_id"] == three)
    if found == "nothing":
        run.target._docker("stop", "-t", "0", bad)
    elif found == "it does not start":                           # refused by what is found about the canary's own tree; the earlier release itself is sound
        real = run.target._ready

        def dead(environment, entry):
            if entry["release_id"] == one:
                raise DeployFailed("the product does not answer /ready")
            return real(environment, entry)
        request.getfixturevalue("monkeypatch").setattr(run.target, "_ready", dead)
        run.target._docker("stop", "-t", "0", bad)
        until(run, three, "ROLLING_BACK")
        run.target._docker("start", bad)
    else:
        run.tree_problems = [found]
        assert run.target._inspect(bad)["Running"] and {r.release_id: r.percent for r in run.target.running("PRODUCTION")}[three] == 5
    end = run.go(three)
    if found == "nothing":
        assert end == "ROLLED_BACK" and production(run) == [(one, 100)] and permissions(run, three)["ROLLBACK"][1]["may_start"] is True
        return
    assert end == "FAILED" and permissions(run, three)["ROLLBACK"][0] == "MISMATCH" and not run.target._inspect(gone)
    assert permissions(run, three)["ROLLBACK"][1]["may_start"] is (found != "a flagged package")
    assert not run.target._inspect(bad) and [(r.release_id, r.digests) for r in run.target.running("PRODUCTION")] == [(one, ())]
    assert [r["percent"] for r in run.target.traffic("PRODUCTION")["revisions"]] == [100]        # the door sends nobody to the failed one any more


@W.needs_build
@pytest.mark.parametrize("change", ["no approval any more", "other parameters"])
def test_a_deployment_without_its_permission_is_never_carried_out(run, monkeypatch, change):
    """AT-FR-RL-06: the guards alone are not enough; the claim itself refuses when it finds nothing to write down."""
    rid = run.merged("1")
    until(run, rid, "DEPLOYING_STAGING")
    if change == "other parameters":
        monkeypatch.setattr(M, "record_digest", lambda _x: "sha256:" + "0" * 64)
    else:
        monkeypatch.setattr(run.machine.cp.approval_guards, "grant_of", lambda *_a: None)
    run.work()
    assert permissions(run, rid)["DEPLOY_STAGING"][:2] == ("ABORTED", None) and not run.target.running("STAGING")


def until(run, rid, state):
    """Steps, with approvals and outside work, until the release has just reached this state."""
    for _ in range(40):
        if run.state(rid) == state:
            return
        now = run.pipeline.step(rid)
        if now == state:
            return
        if now == "PRE_STAGING_CHECKS" and "approval" in (run.pipeline.waiting(rid) or ""):        # over the evidence that is there then: a person signs exactly that
            run.approve("STAGING_DEPLOY", rid)
        if now == "READY_FOR_PRODUCTION_APPROVAL":
            run.approve("RELEASE", rid)
        run.work()
    raise AssertionError(f"{run.state(rid)}: {run.pipeline.waiting(rid)}")
