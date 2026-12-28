"""S4.1.2 and S4.5.2 (FR-RL-03, FR-RL-04, NFR-SE-09): a release that is right in everything is accepted; the same release with ONE thing
changed is refused, and the refusal names that thing. Each case signs again what it changed, so only the check itself can find it."""
import base64
import json
from dataclasses import replace
from datetime import timedelta

import pytest

from asmh.release import deploy_verifier as V
from asmh.release.model import PRODUCTION, STAGING, intent_params
from tests.dev import deploy_case as D


@pytest.fixture(scope="module")
def signers(tmp_path_factory):
    return D.Signers(tmp_path_factory.mktemp("signers"))


def put(path, value):
    """A change of one place of a predicate, a record or the trust record."""
    def change(c):
        at = c
        for k in path[:-1]:
            at = getattr(at, k) if isinstance(k, str) and hasattr(at, k) and not isinstance(at, dict) else at[k]
        if isinstance(at, dict) or isinstance(at, list):
            at[path[-1]] = value
        else:
            setattr(at, path[-1], value)
    return change


def current(**over):
    return lambda c: setattr(c, "current", replace(c.current, **over))


def approve(**over):
    return lambda c: setattr(c, "approval_change", lambda a: a.update(over))


def binds(key, value):
    return lambda c: setattr(c, "approval_change", lambda a: a["binds"].update({key: value}))


def manifest(fn):
    return lambda c: setattr(c, "manifest_change", fn)


def tampered(env):
    body = json.loads(base64.b64decode(env["payload"]))
    body["predicate"]["note"] = "x"
    return dict(env, payload=base64.b64encode(D.canonical_json(body)).decode())


PARAMS = ("prov", "buildDefinition", "externalParameters")
SOURCE = ("prov", "buildDefinition", "resolvedDependencies", 0)
GONE = "sha256:" + "0" * 64
CASES = {
    # name of the case: (the change, the check that must refuse it, the stage it is asked for)
    "tag for a digest": (manifest(lambda m: m["artifacts"][0].update(digest="shop:latest")), "manifest.digest_only", STAGING),
    "tag beside the digest": (manifest(lambda m: m["artifacts"][0].update(tag="latest")), "manifest.digest_only", STAGING),
    "tag in the name": (manifest(lambda m: m["artifacts"][0].update(name="shop:latest")), "manifest.digest_only", STAGING),
    "no artifact": (manifest(lambda m: m.update(artifacts=[])), "manifest.digest_only", STAGING),
    "release of another commit": (lambda c: setattr(c, "release_change", lambda r: r.update(source_commit=D.C1)), "manifest.release", STAGING),
    "release of other files": (lambda c: setattr(c, "release_change", lambda r: r["artifacts"][0].update(digest=GONE)), "manifest.release", STAGING),
    "trust record signed by a stranger": (lambda c: setattr(c, "trust_key", c.s.stranger_key), "trust.project_record", STAGING),
    "trust record of another project": (put(("trust", "project_id"), D.OTHER), "trust.project_record", STAGING),
    "older trust record put back": (put(("trust", "version"), 2), "trust.project_record", STAGING),
    "trust record for another policy": (put(("trust", "trust_policy_digest"), GONE), "trust.project_record", STAGING),
    "trust record without a builder": (put(("trust", "builders"), []), "trust.project_record", STAGING),
    "statement changed after signing": (put(("signed", "prov"), {"after": tampered}), "signature.signer", STAGING),
    "statement without a signature": (put(("signed", "prov"), {"after": lambda e: dict(e, signatures=[])}), "signature.signer", STAGING),
    "signed with another project's key": (put(("signed", "prov"), {"project": D.OTHER}), "signature.signer", STAGING),
    "an SBOM in the provenance's place": (put(("signed", "prov"), {"type": "https://cyclonedx.org/bom"}), "provenance.dsse", STAGING),
    "provenance of another file": (put(("signed", "prov"), {"subject": GONE}), "provenance.subject_digest", STAGING),
    "another builder": (put(("prov", "runDetails", "builder", "id"), "https://elsewhere/builder"), "provenance.builder_id", STAGING),
    "a builder of another signer": (put(("trust", "builders", 0, "signing_identity"), "somebody"), "provenance.builder_id", STAGING),
    "another build type": (put(("prov", "buildDefinition", "buildType"), "x"), "provenance.build_type", STAGING),
    "another repository": (put((*PARAMS, "workflow", "repository"), "https://git.example.test/fork"), "provenance.repository", STAGING),
    "source fetched elsewhere": (put((*SOURCE, "uri"), "git+https://git.example.test/fork@refs/heads/main"), "provenance.repository", STAGING),
    "source of another branch": (put((*SOURCE, "uri"), f"git+{D.REPO}@refs/heads/dev"), "provenance.repository", STAGING),
    "another commit": (put((*SOURCE, "digest", "gitCommit"), D.C1), "provenance.source_commit", STAGING),
    "another tree": (put((*SOURCE, "digest", "gitTree"), D.T1), "provenance.source_commit", STAGING),
    "another workflow": (put((*PARAMS, "workflow", "path"), "other.json"), "provenance.workflow", STAGING),
    "another revision of the workflow": (put((*PARAMS, "workflow", "digest"), GONE), "provenance.workflow", STAGING),
    "one parameter too many": (put((*PARAMS, "debug"), True), "provenance.external_parameters", STAGING),
    "one workflow parameter too many": (put((*PARAMS, "workflow", "ref"), "main"), "provenance.external_parameters", STAGING),
    "another runtime manifest": (manifest(lambda m: m["runtime_manifest"].update(digest=GONE)), "provenance.build_inputs", STAGING),
    "a dependency the release does not name": (lambda c: c.prov["buildDefinition"]["resolvedDependencies"].append(
        {"uri": "pkg:pypi/extra@1", "digest": {"sha256": "1" * 64}}), "provenance.build_inputs", STAGING),
    "builder qualified too low": (put(("trust", "builders", 0, "level"), 1), "provenance.slsa_level", STAGING),
    "no source provenance": (put(("merges",), [(D.BASE, D.C1, D.T1)]), "source.l3_controls", STAGING),
    "a gap in the source provenance": (put(("merges",), [(D.C1, D.C2, D.T2)]), "source.l3_controls", STAGING),
    "source provenance of another tree": (put(("merges",), [(D.BASE, D.C1, D.T1), (D.C1, D.C2, D.T1)]), "source.l3_controls", STAGING),
    "source provenance by somebody else": (put(("merger",), {"id": "somebody", "kind": "service"}), "source.l3_controls", STAGING),
    "source provenance of another repository": (put(("repositories",), {D.C1: "fork"}), "source.l3_controls", STAGING),
    "source provenance without a repository": (put(("repositories",), {D.C1: "", D.C2: ""}), "source.l3_controls", STAGING),
    "history without the accepted baseline": (put(("merges",), [(None, D.C1, D.T1), (D.C1, D.C2, D.T2)]), "source.l3_controls", STAGING),
    "SBOM of another file": (put(("signed", "sbom"), {"subject": GONE}), "sbom.record", STAGING),
    "SBOM of another build": (put(("sbom", "metadata", "properties", 0, "value"), "bld_2"), "sbom.same_build", STAGING),
    "SBOM without a dependency": (put(("sbom", "components"), []), "sbom.dependencies", STAGING),
    "report of another file": (put(("signed", "vuln"), {"subject": GONE}), "vulnerabilities.record", STAGING),
    "report of yesterday": (put(("vuln", "metadata", "scanFinishedOn"), D.iso(D.NOW - timedelta(hours=25))), "vulnerabilities.fresh", STAGING),
    "report over an old database": (put(("vuln", "scanner", "db", "version"), D.iso(D.NOW - timedelta(hours=25))), "vulnerabilities.fresh", STAGING),
    "report from the future": (put(("vuln", "metadata", "scanFinishedOn"), D.iso(D.NOW + timedelta(hours=1))), "vulnerabilities.fresh", STAGING),
    "a HIGH finding": (put(("vuln", "scanner", "result", "findings"), [{"id": "CVE-1", "package": "greeting", "version": "1.0.0", "severity": "HIGH"}]),
                       "vulnerabilities.findings", STAGING),
    "a finding nobody rated": (put(("vuln", "scanner", "result", "findings"), [{"id": "CVE-1", "package": "greeting", "version": "1.0.0", "severity": "UNKNOWN"}]),
                               "vulnerabilities.rated", STAGING),
    "a finding of the rescan": (lambda c: setattr(c, "rescan", dict(c.vuln, scanner={**c.vuln["scanner"], "result": {"findings": [
        {"id": "CVE-1", "package": "greeting", "version": "1.0.0", "severity": "CRITICAL"}]}})), "vulnerabilities.findings", STAGING),
    "a gate that fails": (put(("gate_state", "SECURITY"), "FAIL"), "gate.state", STAGING),
    "a waived gate": (put(("gate_state", "QUALITY"), "WAIVED"), "gate.state", STAGING),
    "a gate nobody evaluated": (lambda c: c.gate_state.pop("COMPLIANCE"), "gate.state", STAGING),
    "not applicable, but it applies": (put(("gate_state", "COMPLIANCE"), "NOT_APPLICABLE"), "gate.state", STAGING),
    "a production gate that is stale": (put(("gate_state", "DATA"), "STALE"), "gate.state", PRODUCTION),
    "evidence of another project": (lambda c: setattr(c, "evidence_signer", c.s.producer()) or c.gate_evidence["SECURITY"].update(
        id="evd_01J00000000000000000000099") or setattr(c, "make_foreign", True), "evidence.signature", STAGING),
    "revoked evidence": (lambda c: c.revoked.append(c.gate_evidence["SECURITY"]["id"]), "evidence.not_revoked", STAGING),
    "evidence that did not pass": (put(("gate_evidence", "SECURITY", "result", "outcome"), "FAIL"), "evidence.outcome", STAGING),
    "evidence of another policy": (current(policy_bundle_digest=GONE), "evidence.current", STAGING),
    "evidence of another test suite": (current(suites={"gates": GONE}), "evidence.current", STAGING),
    "evidence of another environment": (current(environment_digest=GONE), "evidence.current", STAGING),
    "evidence of another requirement version": (lambda c: c.gate_evidence["FUNCTIONALITY"].update(scope="CRITERION", subject={
        **{k: v for k, v in c.gate_evidence["FUNCTIONALITY"]["subject"].items() if k != "gate_item"},
        "requirement": {"id": D.REQ, "version": 1, "criterion_id": D.REQ + ".AC1"}}), "evidence.current", STAGING),
    "evidence of another tree": (lambda c: c.gate_evidence["SECURITY"]["subject"].update(artifact_digests=[D.tree_digest(D.T1)]) or
                                 setattr(c, "current", replace(c.current, artifact_digests=c.current.artifact_digests | {D.tree_digest(D.T1)})),
                                 "evidence.artifact_digests", STAGING),
    "supply chain evidence about the source only": (lambda c: c.gate_evidence["SUPPLY_CHAIN"]["subject"].update(artifact_digests=[D.tree_digest(D.T2)]),
                                                    "evidence.artifact_digests", STAGING),
    "no approval": (put(("approvals",), False), "approval.staging_deploy", STAGING),
    "approval that is stale": (approve(state="STALE"), "approval.staging_deploy", STAGING),
    "approval that is over": (approve(expires_at=D.iso(D.NOW - timedelta(minutes=1))), "approval.staging_deploy", STAGING),
    "approval by a service": (approve(approver={"id": "asmh-eval-operator", "kind": "service"}), "approval.staging_deploy", STAGING),
    "approval of another project": (approve(project_id=D.OTHER), "approval.staging_deploy", STAGING),
    "approval of another manifest": (binds("artifact_digests", [D.FILE]), "approval.staging_deploy", STAGING),
    "approval of older evidence": (binds("evidence_ids", ["evd_01J00000000000000000000001"]), "approval.staging_deploy", STAGING),
    "approval of an older requirement": (binds("requirement_versions", [{"id": D.REQ, "version": 1}]), "approval.release", PRODUCTION),
    "approval whose binding was changed": (approve(binds_digest=GONE), "approval.release", PRODUCTION),
    "no RELEASE approval": (put(("approvals",), False), "approval.release", PRODUCTION),
    "no rollback rehearsal": (lambda c: c.level5.pop("rollback_rehearsal"), "evidence.staging_level5", PRODUCTION),
    "no rehearsed migration": (lambda c: c.level5.pop("migration"), "evidence.staging_level5", PRODUCTION),
    "no restored backup": (lambda c: c.level5.pop("backup_restore"), "evidence.staging_level5", PRODUCTION),
    "no reconciliation": (lambda c: c.level5.pop("reconciliation"), "evidence.staging_level5", PRODUCTION),
    "a smoke test that failed": (put(("level5", "smoke", "result", "outcome"), "FAIL"), "evidence.staging_level5", PRODUCTION),
    "level 5 evidence of another file": (put(("level5", "smoke", "subject", "artifact_digests"), [GONE]), "evidence.staging_level5", PRODUCTION),
    "revoked level 5 evidence": (lambda c: c.revoked.append(c.level5["smoke"]["id"]), "evidence.staging_level5", PRODUCTION),
}


def test_all_match_is_accepted_at_both_stages(tmp_path, signers):
    """AT-FR-RL-03, the one accepted case; every check ran, in the order the matrix covers."""
    c = D.Case(tmp_path, signers).make()
    for stage, own in ((STAGING, V.STAGING_CHECKS), (PRODUCTION, V.PRODUCTION_CHECKS)):
        d = c.ask(stage)
        assert (d.outcome, d.first_failing_check, d.reason, d.digests) == (V.ACCEPT, None, "", (D.FILE,)) and d.checked == (*V.CHECKS, *own)


@pytest.mark.parametrize("name", CASES)
def test_one_changed_field_is_refused_with_its_own_reason(tmp_path, signers, name):
    """AT-FR-RL-03, AT-FR-RL-04, AT-NFR-SE-09 (phase 4)."""
    change, check, stage = CASES[name]
    c = D.Case(tmp_path, signers)
    change(c)
    c.make()
    if getattr(c, "make_foreign", False):                    # the store holds it, but another project's key signed it
        c.evidence.envelope = lambda i, real=c.evidence.envelope: real(i) if i != c.gate_evidence["SECURITY"]["id"] else c.s.producer(D.OTHER).produce(
            dict(c.gate_evidence["SECURITY"], project_id=D.OTHER))
    d = c.ask(stage)
    assert (d.outcome, d.first_failing_check) == (V.REFUSE, check), d
    assert d.reason and check not in d.checked


def test_every_check_has_a_case():
    assert {c for _f, c, _s in CASES.values()} == {*V.CHECKS, *V.STAGING_CHECKS, *V.PRODUCTION_CHECKS}


def test_an_exception_refuses_and_an_unknown_stage_or_release_too(tmp_path, signers):
    c = D.Case(tmp_path, signers).make()
    c.verifier.gates = lambda view, rid: 1 / 0
    d = c.ask(STAGING)
    assert (d.outcome, d.first_failing_check) == (V.REFUSE, "gate.state") and "ZeroDivisionError" in d.reason
    c.make().verifier.evidence = lambda pid: 1 / 0
    assert c.ask(STAGING).outcome == V.REFUSE
    assert c.ask("PRODUCTION2").first_failing_check == "manifest.digest_only"
    del c.prov["runDetails"]["metadata"]
    d = c.make().ask(STAGING)
    assert d.outcome == V.REFUSE and "KeyError" in d.reason


def test_the_autonomy_matrix_can_allow_staging_and_never_production(tmp_path, signers):
    c = D.Case(tmp_path, signers)
    c.approvals, c.staging_allowed = False, lambda view, rid: True
    c.make()
    assert c.ask(STAGING).outcome == V.ACCEPT and c.ask(PRODUCTION).first_failing_check == "approval.release"
    c.staging_allowed = lambda view, rid: "yes"
    assert c.make().ask(STAGING).first_failing_check == "approval.staging_deploy"


def test_a_release_without_stored_data_needs_no_migration_and_an_unstated_change_does(tmp_path, signers):
    for changes, outcome in ((False, V.ACCEPT), (None, V.REFUSE)):
        c = D.Case(tmp_path, signers)
        for check in V.DATA_CHECKS:
            c.level5.pop(check)
        c.manifest_change = lambda m, changes=changes: m.update(changes_data=changes)
        assert c.make().ask(PRODUCTION).outcome == outcome


def test_the_claim_refuses_an_intent_that_names_other_files_and_leaves_a_rollback_alone(tmp_path, signers):
    c = D.Case(tmp_path, signers).make()
    params = intent_params(dict(c.manifest, project_id=D.P))
    for kind in ("DEPLOY_STAGING", "DEPLOY_CANARY", "DEPLOY_FULL"):
        assert c.claim({"kind": kind, "params": params}) is None
    assert "manifest.release" in c.claim({"kind": "DEPLOY_FULL", "params": {**params, "manifest_digest": GONE}})
    assert "manifest.release" in c.claim({"kind": "DEPLOY_FULL", "params": {**params, "artifacts": [{"name": "shop.tar", "digest": GONE}]}})
    assert c.claim({"kind": "DEPLOY_STAGING", "params": {}}) and c.claim({"kind": "DEPLOY_STAGING"})
    assert c.claim({"kind": "ROLLBACK", "params": {}}) is None
    c.now = D.NOW + timedelta(hours=30)
    assert "vulnerabilities.fresh" in c.claim({"kind": "DEPLOY_FULL", "params": params})
