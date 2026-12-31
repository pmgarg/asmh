"""CR-0137 (PROPOSED: these tests count for no acceptance before the owner approves it). AT-FR-RL-03, AT-FR-RL-06: deployments go through the deployer's own
program (S4.2.1; asmh/release/deploy_service.py), which runs a file only with the build service's signature over exactly that file.

Real: the desk and its socket, the build service, its signer and the signed records, the containers of staging and production, their stored data.
The desk runs under this test's own user; that another user is not answered is shown with another uid in the configuration of either side, and with real
users in tests/dev/test_staging_access_users.py.
Trusts: the signer's published keys and root's configuration of both ends. Probed: a file without a signature, with one of another file, of another kind and of
another project's key; altered bytes under a good signature; a file that is absent, cut, too long, in pieces out of order; a call that is not in the table."""
from __future__ import annotations

import base64
import json
import os
import socket
import tempfile
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import NotFound, PolicyDenied, Unavailable, ValidationError
from asmh.release import deploy_service as D
from asmh.release.api import ContainerTarget, DeployDesk, DeployDoor, DeployFailed, Revision
from asmh.release.statements import BUILD_IDENTITY, PROVENANCE, SBOM, BuildRecords, statement
from asmh.security.api import SignerKeyRegister
from asmh.thread.api import EvidenceRejected
from tests.dev.deploy_case import C2, OTHER, P, POLICY, T2, Signers
from tests.dev.deploy_orders import answer, order, orders, owners, permitted, person, proofs, records_of, source_checks, stamp
from tests.dev.owner_signing import owner_key
from tests.dev.release_world import needs_build
from tests.dev.test_controller_release_data import built  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ


def _door(root, project, records, *, file, provenance, order=lambda *_a: {}, uid=None, plane_uid=None):
    root_file = owners()
    target = ContainerTarget(root / "target", project, file=lambda d: b"")
    desk = DeployDesk(target, Path(tempfile.mkdtemp(prefix="dd-")) / "s", plane_uid=os.geteuid() if plane_uid is None else plane_uid, records=records,
                      deployment=lambda: root_file)
    entry = {"socket": str(desk.path), "uid": os.geteuid() if uid is None else uid}
    return SimpleNamespace(desk=desk, target=target, root_file=root_file, door=DeployDoor(project, entry, file=file, provenance=provenance, order=order))


# ------------------------------------------------------------------------------------------------ what is taken, without a container
@pytest.fixture(scope="module")
def signers(tmp_path_factory):
    return Signers(tmp_path_factory.mktemp("signers"))


DATA = b"a release file" * 200_000                               # more than one piece
FILE = D.bytes_digest(DATA)
BUILT = {"buildDefinition": {"resolvedDependencies": [{"uri": "git+https://git.example.test/shop@refs/heads/main", "digest": {"gitCommit": C2, "gitTree": T2}}]}}
MAN = {"release_id": "rel_x", "project_id": P, "source_commit": C2, "source_tree": T2, "changes_data": True, "artifacts": [{"name": "shop.tar", "digest": FILE}]}


@pytest.fixture
def handed(signers, tmp_path):
    """`give(...)`: hands DATA over as the control plane would, with this one thing changed."""
    made = []

    def give(data=DATA, digest=FILE, who=BUILD_IDENTITY, project=P, subject=FILE, kind=PROVENANCE, built=BUILT, **over):
        env = signers.sign(statement("shop.tar", subject, kind, built), who=who, project=project)
        got = _door(tmp_path, P, signers.records, file=lambda _d: data, provenance=lambda _d: env, **over)
        made.append(got.desk)
        got.door._brought(digest)
        return got
    yield give
    for desk in made:
        desk.close()


def test_a_signed_file_is_taken_and_its_bytes_are_the_signed_ones(handed):
    it = handed()
    assert it.desk._file(FILE) == DATA and sorted(p.name for p in it.desk.inbox.iterdir()) == [FILE[7:], FILE[7:] + ".source"]
    assert os.stat(it.desk.inbox).st_mode & 0o077 == 0
    with pytest.raises(NotFound):
        it.desk.apply("STAGING", "int_x", "rel_x", "sha256:" + "0" * 64, 100, {})
    source = it.desk._at(FILE).with_suffix(".source")
    for text in ("", "[]", None):                                             # from what it was built, that no longer can be read
        source.unlink() if text is None else source.write_text(text)
        with pytest.raises(Unavailable):
            it.desk.apply("STAGING", "int_x", "rel_x", FILE, 100, {})


@pytest.mark.parametrize("change, error", [
    ({"subject": "sha256:" + "0" * 64}, PolicyDenied), ({"kind": SBOM}, PolicyDenied), ({"project": OTHER}, EvidenceRejected),
    ({"who": "asmh-verification-controller"}, EvidenceRejected), ({"built": {}}, PolicyDenied)])
def test_a_file_without_the_builds_signature_over_it_is_not_taken(handed, change, error):
    """AT-FR-RL-03: a statement about another file, of another kind, of another project's key, of another service."""
    with pytest.raises((PolicyDenied, ValidationError, Unavailable)) if error is EvidenceRejected else pytest.raises(error):
        handed(**change)


def test_other_bytes_under_a_good_signature_are_not_taken(handed, signers, tmp_path):
    with pytest.raises(ValidationError, match="other bytes"):
        handed(data=DATA + b"!")
    env = signers.sign(statement("shop.tar", FILE, PROVENANCE, BUILT))
    it = _door(tmp_path / "2", P, signers.records, file=lambda _d: DATA, provenance=lambda _d: env)
    try:                                                         # the door is asked past its own check, as a control plane that was taken over could
        piece = lambda at, data: it.door._ask("piece", digest=FILE, at=at, data=base64.b64encode(data).decode())  # noqa: E731
        for wrong in ((DATA[:100],), (DATA[:100], b"other")):
            at = 0
            for data in wrong:
                piece(at, data)
                at += len(data)
            with pytest.raises(ValidationError, match="are not"):
                it.door._ask("handed_over", digest=FILE, provenance=env)
            assert not it.door._ask("has", digest=FILE)
        with pytest.raises(ValidationError, match="0 bytes"):
            piece(5, b"x")
        with pytest.raises(ValidationError, match="base64"):
            it.door._ask("piece", digest=FILE, at=0, data="?")
        with pytest.raises(ValidationError, match="are not"):    # nothing was handed over at all
            it.door._ask("handed_over", digest=FILE, provenance=env)
        for name in ("../../x", FILE[7:], FILE.upper(), FILE + "\n"):
            with pytest.raises(ValidationError):
                it.door._ask("has", digest=name)
            with pytest.raises(ValidationError):
                it.door._ask("runtime", digest=name)
        with pytest.raises(NotFound):
            it.desk.apply("STAGING", "int_x", "rel_x", FILE, 100, {})
    finally:
        it.desk.close()


def test_a_release_file_has_a_limit(handed, monkeypatch):
    monkeypatch.setattr(D.bundle, "MAX_FILE", len(DATA) - 1)
    with pytest.raises(ValidationError, match="at most"):
        handed()


CASES = {   # what is changed -> why it is refused
    "nothing but the build's signature": (lambda o, _s: o.update(evidence=[]), "a build signature alone orders no deployment"),
    "no order at all": (lambda o, _s: o.clear(), "must be handed over"),
    "an intent that does not run": (lambda o, _s: o["intent"].update(state="CONFIRMED"), "another deployment"),
    "an intent of another deployment": (lambda o, _s: o["intent"].update(idempotency_key="int_y"), "another deployment"),
    "an intent of another project": (lambda o, _s: o["intent"].update(project_id=OTHER), "another project"),
    "an old intent": (lambda o, _s: o["intent"].update(executed_at=NOW - 3700), "not within the last hour"),
    "an intent of the future": (lambda o, _s: o["intent"].update(executed_at=NOW + 3700), "not within the last hour"),
    "an intent for staging": (lambda o, _s: o["intent"].update(kind="DEPLOY_STAGING"), "does not order"),
    "an intent for another share": (lambda o, _s: o["intent"].update(kind="DEPLOY_FULL"), "does not order 5 percent"),
    "an intent for nothing known": (lambda o, _s: o["intent"].update(kind="MERGE"), "does not order"),
    "a manifest of another commit": (lambda o, _s: o["manifest"].update(source_commit="9" * 40), "than the build service signed"),
    "a manifest that says less than the intent": (lambda o, _s: o["manifest"].update(changes_data=False), "than the build service signed"),
    "one check missing": (lambda o, _s: o["evidence"].pop(), "is missing"),
    "a check that failed": (lambda o, s: s(o, "recovery", result={"outcome": "FAIL", "details": "x", "logs_digest": "sha256:" + "6" * 64, "gaps": []}), "recovery as FAIL"),
    "an old check": (lambda o, s: s(o, "smoke", created_at=stamp(NOW - 8 * 86400)), "not of the last 7 days"),
    "a check of another file": (lambda o, s: s(o, "smoke", subject={"source_commit": C2, "artifact_digests": ["sha256:" + "1" * 64]}), "something else than this release file"),
    "a check of another commit": (lambda o, s: s(o, "smoke", subject={"source_commit": "9" * 40, "artifact_digests": [FILE]}), "something else than this release file"),
    "a check that another project's key signed": (lambda o, s: s(o, "smoke", by=OTHER), "something else than this release file"),
    "a check with other words under the signature": (lambda o, _s: o["evidence"].append({**o["evidence"].pop(0), "payload": base64.b64encode(b"{}").decode()}), "does not verify"),
    "a rehearsal over another release than serves": (lambda o, s: s(o, "rollback_rehearsal", previous="sha256:" + "2" * 64), "production is served by"),
    "a rehearsal over nothing": (lambda o, s: s(o, "rollback_rehearsal", previous=None), "production is served by")}
NOW, SERVES = 1.8e9, "sha256:" + "3" * 64


@lru_cache(maxsize=None)
def _held(environment, previous):
    return proofs(MAN, environment, previous, created_at=stamp(NOW))


def held(environment, previous=None):
    """The evidence of one release, the same in every case: a signature takes half a second."""
    return dict(_held(environment, previous))


@pytest.fixture
def ordered(handed, signers):
    """`try_(environment, percent, change)`: hands a deployment with its order to the deployer, whose target only says what serves and notes what it is told."""
    it, told = handed(), []
    state = {"active": [{"digest": SERVES, "release_id": "rel_0"}], "keys": {"int_0": {"state": "DONE", "release_id": "rel_0", "digest": SERVES, "percent": 100},
                                                      "int_1": {"state": "DONE", "release_id": "rel_x", "digest": FILE, "percent": 5}}}
    it.desk.clock = lambda: NOW
    it.target._state = lambda _environment: state
    it.target.apply = lambda environment, revision: told.append((environment, revision.release_id, revision.percent)) or {"revision": revision.key}

    def signed_again(o, name, by=P, previous=SERVES, **over):
        """The same evidence, but with this record in the place of the one of that name."""
        rows = held("PRODUCTION", previous)
        rows[name] = {**rows[name], **over}
        o["evidence"] = [signers.producer(by if n == name else P).produce(r if by == P or n != name else {**r, "project_id": OTHER}) for n, r in rows.items()]

    def try_(environment="PRODUCTION", percent=5, change=lambda o, _s: None, release_id="rel_x", digest=FILE, permit=None, late=lambda o, op: None, **how):
        """`change`: of the order, before the person signs; `permit(order, environment, operation)`: what is handed over for them; `late`: of all of it."""
        rev = Revision("int_x", release_id, (digest,), percent)
        o = order(MAN, environment, rev, signers.producer(), records=how.pop("records", held(environment, SERVES)), at=NOW, **how)
        change(o, signed_again)
        if permit is not False and o.get("evidence") is not None:
            op = it.door._ask("asks", environment=environment, key=rev.key)
            o = (permit or (lambda o, e, op: permitted(o, e, op, signers.producer(), at=NOW)))(o, environment, op)
            late(o, op)
        return it.door._ask("apply", environment=environment, key=rev.key, release_id=release_id, digest=digest, percent=percent, order=o)
    yield SimpleNamespace(try_=try_, told=told, state=state, it=it)


def test_a_release_that_is_ordered_and_proven_is_deployed(ordered):
    """CR-0137, the honest cases: staging on SUP-1 and SUP-2, production on all of the checks, and further shares over the same release."""
    for environment, percent in (("STAGING", 100), ("PRODUCTION", 5), ("PRODUCTION", 25), ("PRODUCTION", 100)):
        assert ordered.try_(environment, percent) == {"done": {"revision": "int_x"}}
    ordered.state["active"] = []                                 # nothing serves: the first release, or the one before was taken away
    assert ordered.try_(records=held("PRODUCTION", None))
    assert ordered.told == [("STAGING", "rel_x", 100), ("PRODUCTION", "rel_x", 5), ("PRODUCTION", "rel_x", 25), ("PRODUCTION", "rel_x", 100), ("PRODUCTION", "rel_x", 5)]


@pytest.mark.parametrize("name", CASES)
def test_a_build_signature_alone_is_no_permission_to_deploy(ordered, name):
    """CR-0137: "A build signature alone shall not constitute deployment authorisation; deployment shall remain subject to the current, exact, policy-authorised
    release intent." The file is signed by the build service in every case."""
    change, why = CASES[name]
    with pytest.raises((PolicyDenied, ValidationError), match=why):
        ordered.try_(change=change)
    assert ordered.told == []


def _binds(o, _op):                                             # what the approval binds is changed after the signature
    o["approval"]["binds"]["evidence_ids"].append("evd_01J00000000000000000000099")


def _all_but(o, name):
    return {**{n: r["id"] for n, r in records_of(o).items() if n != name}, **{n: i for n, i in source_checks("PRODUCTION", MAN).items() if n != name}}


APR = "apr_01J00000000000000000000001"
OLD = "sha256:" + "0" * 64                                       # the digest of another policy bundle
PERMITS = {   # what the control plane hands over, and what root's file says -> why the deployer refuses
    "only the word that the intent is EXECUTING": (dict(permit=False), "no person's signed approval"),
    "an approval that nobody signed": (dict(late=lambda o, _op: o["approval"].update(signed={"body": o["approval"]["signed"]["body"], "signature": ""})), "does not count"),
    "an approval of a key that root's register does not know": (dict(key="stranger"), "is not registered"),
    "an approval for another environment": (dict(environment="STAGING"), "another deployment: environment"),
    "an approval of another release": (dict(release="rel_y"), "another deployment: release"),
    "an approval of another file": (dict(file="sha256:" + "0" * 64), "another deployment: file"),
    "an approval of other parameters": (dict(intent="sha256:" + "0" * 64), "another deployment: intent"),
    "an approval of another project": (dict(project=OTHER), "covers|cover|project"),
    "an approval that is over": (dict(at=-7200), "not in force"),
    "an approval for longer than a day": (dict(hours=48), "longer than"),
    "a withdrawal in the place of an approval": (dict(operation="withdraw"), "authorized 'withdraw'"),
    "evidence that the person did not see": (dict(ids=[]), "approved other evidence"),
    "other bindings than were signed": (dict(late=_binds), "another deployment: binds"),
    "an approval under another policy": (dict(policy="sha256:" + "0" * 64), "another policy bundle"),
    "no word of the verification service": (dict(late=lambda o, _op: o.update(standing=None)), "was not handed over or does not verify"),
    "its word on an earlier question": (dict(asked="dpl_" + "0" * 32), "given for something else"),
    "its word on another environment": (dict(answered="STAGING"), "given for something else"),
    "a person who reviewed the change": (dict(reviewers=["quinn", "Olivia-Owner "]), "may not approve this release"),
    "a person who asked for the approval": (dict(reviewers=["human:olivia-owner"]), "may not approve this release"),
    "a person whose signed review the verification service holds": (dict(reviewed=["OLIVIA-OWNER"]), "may not approve this release"),
    "an approval that does not say who reviewed": (dict(reviewers_text="quinn;olivia-owner "), "another deployment: reviewers"),
    "its word that a check of the source failed since": (dict(newest=lambda o: {**_all_but(o, "FUN-1"), "FUN-1": {"id": source_checks("PRODUCTION", MAN)["FUN-1"], "outcome": "FAIL"}}), "FUN-1 of this file is FAIL"),
    "its word that a check of the source is missing": (dict(newest=lambda o: _all_but(o, "REQ-1")), "holds no REQ-1 of this file"),
    "its word that a check of the source was made again": (dict(newest=lambda o: {**_all_but(o, "ARC-1"), "ARC-1": "evd_01J00000000000000000000099"}), "ARC-1 .* is not what the person approved"),
    "a check of the source that is too old": (dict(newest=lambda o: {**_all_but(o, "QLT-1"), "QLT-1": {"id": source_checks("PRODUCTION", MAN)["QLT-1"], "at": stamp(NOW - 8 * 86400)}}), "QLT-1 .* not of the last 7 days"),
    "an optional check that the approval rests on was revoked": (dict(ids="more", said={"evd_01J00000000000000000000077": "REVOKED"}), "evd_01J00000000000000000000077 REVOKED"),
    "an optional check that the approval rests on was replaced": (dict(ids="more", said={"evd_01J00000000000000000000077": "REPLACED"}), "evd_01J00000000000000000000077 REPLACED"),
    "a record that the service never signed": (dict(ids="more"), "evd_01J00000000000000000000077 UNKNOWN"),
    "bound evidence withdrawn on this computer": (dict(gone=("evidence", lambda o: source_checks("PRODUCTION", MAN)["SEC-2"])), "the evidence evd_.* was withdrawn"),
    "a mandatory PASS of the source under an older policy": (dict(newest=lambda o: {**_all_but(o, "SEC-1"), "SEC-1": {"id": source_checks("PRODUCTION", MAN)["SEC-1"], "policy": OLD}}), "newest SEC-1 .* was signed under the policy bundle sha256:0"),
    "a mandatory PASS that names no policy": (dict(newest=lambda o: {**_all_but(o, "QLT-1"), "QLT-1": {"id": source_checks("PRODUCTION", MAN)["QLT-1"], "policy": ""}}), "newest QLT-1 .* that nobody names"),
    "an optional check that the approval rests on is of an older policy": (dict(ids="more", said={"evd_01J00000000000000000000077": "OTHER_POLICY"}), "evd_01J00000000000000000000077 OTHER_POLICY"),
    "its word that a newer record exists": (dict(newest=lambda o: {**_all_but(o, "smoke"), "smoke": "evd_01J00000000000000000000099"}), "newest smoke .* is not what the person approved"),
    "its word that a record was revoked": (dict(newest=lambda o: _all_but(o, "SUP-2")), "holds no SUP-2"),
    "an approval withdrawn on this computer": (dict(gone=("approvals", lambda o: APR)), "was withdrawn"),
    "evidence withdrawn on this computer": (dict(gone=("evidence", lambda o: records_of(o)["SUP-1"]["id"])), "the evidence evd_.* was withdrawn"),
    "the person's key revoked on this computer": (dict(gone=("keys", lambda o: owner_key()[0]["key_id"])), "REVOKED|revoked|ACTIVE"),
    "a file of root that cannot be read": (dict(gone=("broken", lambda o: "x")), "withdrawals in the deployment file cannot be read")}


@pytest.mark.parametrize("name", PERMITS)
def test_at_fr_rl_06_the_deployer_itself_checks_the_persons_approval_and_that_nothing_was_taken_back(ordered, signers, name):
    """CR-0137, the reviewer's P1: "the deployer shall independently authenticate the current policy-authorised release intent, including any required human approval ...
    A control-plane assertion that an intent is EXECUTING shall not constitute deployment authorisation." In every case the control plane's own words are all in order."""
    how, why = PERMITS[name]
    how, root = dict(how), ordered.it.root_file
    late, gone, project, signed_for = how.pop("late", None), how.pop("gone", None), how.pop("project", None), how.pop("environment", None)
    asked, answered, newest = how.pop("asked", None), how.pop("answered", None), how.pop("newest", None)
    reviewed, text, said = how.pop("reviewed", ()), how.pop("reviewers_text", None), how.pop("said", None)
    if text is not None:
        how |= {"reviewers": [], "target_reviewers": text}
    if how.get("key"):
        how["key"] = owner_key("mallory")
    how["at"] = NOW + how.get("at", 0)

    def permit(o, environment, op):
        about = o if project is None else {**o, "manifest": {**o["manifest"], "project_id": project}}
        if how.get("ids") == "more":
            how["ids"] = sorted([*(r["id"] for r in records_of(o).values()), *source_checks("PRODUCTION", MAN).values(), "evd_01J00000000000000000000077"])
        if gone is not None:
            what, of = gone
            if what == "keys":
                root["revocations"] = {"keys": {of(o): {"at": stamp(NOW), "reason": "x"}}, "reservations": {}}
            else:
                root["withdrawn"][what] = {of(o): {"at": stamp(NOW), "reason": "x"}}
        return {**o, "approval": person(about, signed_for or environment, **how),
                "standing": answer(o, answered or environment, asked or op, signers.producer(), newest=None if newest is None else newest(o), at=NOW, reviewers=reviewed, evidence_said=said)}
    with pytest.raises((PolicyDenied, ValidationError), match=why):
        ordered.try_(permit=False if how.pop("permit", True) is False else permit, late=late or (lambda o, op: None))
    assert ordered.told == []


def test_at_fr_rl_06_an_approval_serves_no_second_time_after_what_it_allowed_was_taken_back(ordered, signers):
    """Replay: the person's 24 hours are not over, but the release was taken back. A step further of the same deployment needs no second signature."""
    given = []

    def once(o, environment, op):
        given.append(given[0] if given else person(o, environment, at=NOW))
        ids = given[0]["binds"]["evidence_ids"]
        return {**o, "approval": given[0], "standing": answer(o, environment, op, signers.producer(), at=NOW)} if {r["id"] for r in records_of(o).values()} <= set(ids) else pytest.fail("other evidence")
    mine = held("PRODUCTION", SERVES)
    for percent in (5, 25):
        assert ordered.try_(percent=percent, permit=once, records=mine)
    ordered.it.target.fail = lambda *a: None
    ordered.it.door.fail("PRODUCTION", "int_x", "taken back")
    with pytest.raises(PolicyDenied, match="taken back"):
        ordered.try_(permit=once, records=mine)
    assert ordered.try_(records=mine) and len(ordered.told) == 3                # a new signature is a new yes


def test_a_question_of_the_deployer_is_good_for_one_deployment(ordered, signers):
    """The number under which the verification service answered is used up with the deployment, also when it was refused."""
    first = []
    keep = lambda o, op: first.append(o["standing"])  # noqa: E731
    mine = held("PRODUCTION", SERVES)
    assert ordered.try_(late=keep, records=mine)
    with pytest.raises(PolicyDenied, match="given for something else"):
        ordered.try_(late=lambda o, op: o.update(standing=first[0]), records=mine)


def test_a_list_of_used_approvals_that_cannot_be_read_deploys_nothing(ordered):
    file = ordered.it.desk.inbox / D.PERMITS
    assert ordered.try_() and json.loads(file.read_text())["PRODUCTION"]
    for text in ("", "[]", "{", '{"PRODUCTION": {"a": "USED"}}'):
        file.write_text(text)
        with pytest.raises(Unavailable):
            ordered.try_()
    assert len(ordered.told) == 1


def test_what_is_enough_for_staging_is_not_enough_for_production(ordered):
    with pytest.raises(PolicyDenied, match="signed APV-3 of this file is missing"):
        ordered.try_(records=held("STAGING"))


MINE = {"id": "evd_01J00000000000000000000099"}


def _first(o, name, **over):
    """The answer in which the newest record of this one check is another."""
    said = _said(o)["newest"]
    return {**said, name: {**said[name], **over}} if over else {n: v for n, v in said.items() if n != name}


def answer_of(o):
    return o["standing"]


def _said(o):
    """All that the verification service's answer says."""
    return json.loads(json.loads(base64.b64decode(answer_of(o)["payload"]))["predicate"]["result"]["details"])


BACK = {   # what is wrong with the authorisation of a way back -> why the deployer starts nothing. In every case the control plane says may_start, and the file served here whole
    "only may_start and what served here once": (dict(kept=False), "none is kept"),
    "no answer of the verification service": (dict(late=lambda o, _op: o.update(standing=None)), "was not handed over or does not verify"),
    "an answer to an earlier question": (dict(asked="dpl_" + "0" * 32), "given for something else"),
    "an answer about another environment": (dict(answered="STAGING"), "given for something else"),
    "an answer under another policy": (dict(policy_bundle={"version": "2", "digest": "sha256:" + "0" * 64}), "under the approved policy bundle"),
    "what ran under the approval was taken back": (dict(spent=True), "was taken back"),
    "the approval withdrawn on this computer": (dict(gone=("approvals", APR)), "was withdrawn"),
    "evidence of the source withdrawn on this computer": (dict(gone=("evidence", "SEC-1")), "the evidence evd_.* was withdrawn"),
    "the person's key revoked since": (dict(gone=("keys", None)), "REVOKED|revoked|ACTIVE"),
    "a person who reviewed the change": (dict(reviewers=["Olivia-Owner "]), "may not approve this release"),
    "a mandatory PASS under an older policy": (dict(newest=lambda o: _first(o, "SEC-1", policy=OLD)), "newest SEC-1 .* was signed under the policy bundle sha256:0"),
    "a check that was approved and replaced is of an older policy": (dict(said=("SUP-2", "OTHER_POLICY"), newest=lambda o: _first(o, "SUP-2", **MINE)), "OTHER_POLICY"),
    "a mandatory check that is not there": (dict(newest=lambda o: _first(o, "SEC-2")), "holds no SEC-2"),
    "a check made again that failed": (dict(newest=lambda o: _first(o, "REQ-2", **MINE, outcome="FAIL")), "newest REQ-2 of this file is FAIL"),
    "a check that is open now": (dict(newest=lambda o: _first(o, "SEC-1", **MINE, outcome="UNVERIFIABLE")), "SEC-1 of this file is UNVERIFIABLE"),
    "a revoked record that a newer one hides": (dict(said=("SUP-2", "REVOKED"), newest=lambda o: _first(o, "SUP-2", **MINE)), "does not stand any more: evd_.* REVOKED"),
    "a record that the service does not know": (dict(said=("QLT-1", "UNKNOWN")), "UNKNOWN")}


@pytest.fixture
def back(ordered, signers):
    """`try_(...)`: the release serves everybody under a person's approval; later the way back to it is ordered."""
    mine = held("PRODUCTION", SERVES)
    ids = {**{n: r["id"] for n, r in mine.items()}, **source_checks("PRODUCTION", MAN)}
    ordered.state["keys"]["int_1"]["percent"] = 100

    def try_(kept=True, late=lambda o, op: None, asked=None, answered=None, spent=False, gone=None, reviewers=(), newest=None, said=None, change=lambda o, _s: None, **over):
        root, ordered.it.desk.clock = ordered.it.root_file, lambda: NOW
        if kept:
            assert ordered.try_(percent=100, records=mine)
            ordered.told.clear()
        if spent:
            ordered.it.desk.taken_back("PRODUCTION", key="int_1")
        if gone:
            what, of = gone
            if what == "keys":
                root["revocations"] = {"keys": {owner_key()[0]["key_id"]: {"at": stamp(NOW), "reason": "x"}}, "reservations": {}}
            else:
                root["withdrawn"][what] = {ids.get(of, of): {"at": stamp(NOW), "reason": "x"}}
        ordered.it.desk.clock = lambda: NOW + 40 * 86400         # the person's hours and the seven days of the evidence are long over

        def permit(o, environment, op):
            about = {**o, "evidence": [signers.producer().produce(r) for r in mine.values()]}
            how = {"evidence_said": {ids[said[0]]: said[1]}} if said else {}
            full = {**o, "standing": answer(about, answered or environment, asked or op, signers.producer(), reviewers=reviewers, at=NOW, **how, **over)}
            return full if newest is None else {**o, "standing": answer(about, environment, op, signers.producer(), newest=newest(full), at=NOW, evidence_said=_said(full)["evidence"])}
        return ordered.try_(percent=100, kind="ROLLBACK", permit=permit, late=late, change=lambda o, s: (o["intent"].update(executed_at=NOW + 40 * 86400), change(o, s)))
    return SimpleNamespace(try_=try_, ordered=ordered, ids=ids)


@pytest.mark.parametrize("name", BACK)
def test_a_way_back_that_starts_a_release_needs_an_authorisation_that_holds_now(back, name):
    """CR-0137, the reviewer's P1 of the fourth package: "any rollback that starts, restarts or redeploys a release shall require authenticated current authorisation ...
    A control-plane assertion of may_start shall not establish that authorisation." """
    how, why = BACK[name]
    with pytest.raises((PolicyDenied, ValidationError), match=why):
        back.try_(**how)
    assert back.ordered.told == []


@pytest.mark.parametrize("how", [{}, {"newest": lambda o: _first(o, "SUP-2", **MINE), "said": ("SUP-2", "REPLACED")}], ids=["as it was", "a check made again since"])
def test_an_authorised_way_back_needs_no_fresh_yes(back, how):
    """The honest case: weeks later, without a person, under the approval that this deployer used and kept, and a fresh answer that all of it stands."""
    assert back.try_(**how) and back.ordered.told == [("PRODUCTION", "rel_x", 100)]


def test_the_way_back_leads_only_to_what_served_there_whole(back):
    """And never to a release that had 5 percent; nor on an intent that only takes away, names another place or release, or does not run."""
    for change in (lambda o, _s: o["intent"].pop("permission"), lambda o, _s: o["intent"]["permission"].update(may_start=False), lambda o, _s: o["intent"].update(target="staging/x"),
                   lambda o, _s: o["intent"]["params"].update(restores="rel_0"), lambda o, _s: o["intent"].update(state="ABORTED")):
        with pytest.raises(PolicyDenied):
            back.try_(change=change)
    back.ordered.state["keys"]["int_1"]["percent"] = 5
    with pytest.raises(PolicyDenied, match="has served this environment whole, and this one has not"):
        back.try_()
    assert back.ordered.told == []


def test_what_was_taken_back_spends_its_own_approval_and_no_other(ordered):
    """The way back to the release before it rests on that one's approval, so only the failed one's is used up; also when nobody can say whose it was."""
    file = ordered.it.desk.inbox / D.PERMITS
    row = lambda rid: {"was": "USED", "at": NOW, "approval": {}, "manifest": {"release_id": rid}}  # noqa: E731
    was = lambda: {a: k["was"] for a, k in json.loads(file.read_text())["PRODUCTION"].items()}  # noqa: E731
    desk, state = ordered.it.desk, ordered.state
    state["active"] = [{"digest": SERVES, "release_id": "rel_0"}, {"digest": FILE, "release_id": "rel_x"}]
    everyone = {"a": row("rel_older"), "b": row("rel_0"), "c": row("rel_x")}
    for call, spent in ((lambda: desk.taken_back("PRODUCTION", stays="rel_0"), "c"), (lambda: desk.taken_back("PRODUCTION", key="int_1"), "c"), (lambda: desk.taken_back("PRODUCTION"), "bc"),
                        (lambda: desk.taken_back("PRODUCTION", key="int_9"), "abc")):
        file.parent.mkdir(exist_ok=True)
        file.write_text(json.dumps({"PRODUCTION": everyone, "STAGING": {"a": row("rel_x")}}))
        call()
        assert was() == {a: "SPENT" if a in spent else "USED" for a in "abc"} and json.loads(file.read_text())["STAGING"]["a"]["was"] == "USED"
    state.update(active=[state["active"][0]], leaving=[state["active"][1]])                   # a removal that was broken off: the release is on its way out
    file.write_text(json.dumps({"PRODUCTION": everyone}))
    desk.taken_back("PRODUCTION", stays="rel_0")
    assert was()["c"] == "SPENT"


@pytest.mark.parametrize("call", ["keep", "take_away", "fail", "clear", "retire"])
def test_an_approval_is_used_up_before_anything_is_taken_away(ordered, call):
    """A crash right after the removal leaves no approval of the failed release in force."""
    ordered.state["active"] = [{"digest": FILE, "release_id": "rel_x"}]
    ordered.state["active"], serving = [{"digest": SERVES, "release_id": "rel_0"}], ordered.state["active"]
    assert ordered.try_()
    ordered.state["active"] = serving
    seen = []
    setattr(ordered.it.target, call, lambda *a: seen.append(ordered.it.desk._permits()) or (_ for _ in ()).throw(Unavailable("the engine is gone")))
    args = {"keep": ("rel_0", SERVES), "take_away": ("rel_0", "x"), "fail": ("x",), "clear": (), "retire": ([], [])}[call]
    with pytest.raises(Unavailable):
        getattr(ordered.it.door, call)("PRODUCTION", "int_1", *args)
    assert [k["was"] for k in seen[0]["PRODUCTION"].values()] == ["SPENT"]


def test_nobody_else_is_answered_and_nobody_else_is_believed(handed):
    with pytest.raises(PolicyDenied, match="asks nothing"):
        handed(plane_uid=os.geteuid() + 1)
    with pytest.raises(PolicyDenied, match="not the deployer"):
        handed(uid=os.geteuid() + 1)


def test_the_desk_has_no_other_call(handed):
    """Neither the customers' data nor a command of the engine can be asked for; arguments of another form are refused."""
    it = handed()
    for call, args in (("export", {"environment": "PRODUCTION"}), ("stored", {}), ("load", {}), ("remove", {}), ("apply", {"environment": "STAGING"}), ("has", {"digest": 1}),
                       ("running", {"environment": "STAGING", "x": 1}), ("_file", {"digest": FILE})):
        with pytest.raises(ValidationError):
            it.door._ask(call, **args)
    for environment in ("staging", "../x", ""):
        with pytest.raises(ValidationError, match="no environment"):
            it.door.running(environment)
    with pytest.raises(ValidationError, match="1 to 100"):
        it.door._ask("apply", environment="STAGING", key="k", release_id="r", digest=FILE, percent=0, order={})
    with socket.socket(socket.AF_UNIX) as s:                     # a line that is no call
        s.connect(str(it.desk.path))
        s.sendall(b"[]\n")
        assert b"nothing else" in s.recv(4096)
    it.desk.close()
    with pytest.raises(Unavailable):
        it.door.running("STAGING")


# ------------------------------------------------------------------------------------------------ with real releases and containers
@needs_build
def test_a_release_goes_through_the_deployers_program_to_production_and_the_project_ends(built, tmp_path):  # noqa: F811
    """AT-FR-RL-06. Canary, full deployment, a release that would lose the customers' data, the way back, the end."""
    files = {m["artifacts"][0]["digest"]: (f, p) for m, f, p in built.made.values()}
    (tmp_path / "signers").mkdir()
    signers = Signers(tmp_path / "signers")                      # a second signer, for the evidence
    signers.ring.ensure(PRJ, "asmh-verification-controller")
    both = SimpleNamespace(statement=built.world.records.statement, verify_evidence=BuildRecords(
        POLICY, SignerKeyRegister.from_records(signers.ring.records()), require_project_keys=True).verify_evidence)
    it = _door(tmp_path, PRJ, both, file=lambda d: files[d][0], provenance=lambda d: files[d][1],
               order=orders({m["artifacts"][0]["digest"]: m for m, _f, _p in built.made.values()}, signers.producer(PRJ), lambda: it.door))
    door, of = it.door, {n: m["artifacts"][0]["digest"] for n, (m, _f, _p) in built.made.items()}

    def rev(name, key, percent=100):
        return Revision(key, f"rel_{name}", (of[name],), percent)
    try:
        door.apply("PRODUCTION", rev("first", "int_1"))
        assert [(r.key, r.digests, r.percent) for r in door.running("PRODUCTION")] == [("int_1", (of["first"],), 100)]
        assert door.ask("PRODUCTION", "rel_first", [{"path": "/add"}] * 3)["answers"][2]["code"] == 200
        door.apply("STAGING", rev("good", "int_s"))
        door.apply("PRODUCTION", rev("good", "int_2", 5))
        assert {(r.release_id, r.percent) for r in door.running("PRODUCTION")} == {("rel_first", 95), ("rel_good", 5)}
        assert {r["key"] for r in door.traffic("PRODUCTION")["revisions"]} == {"int_1", "int_2"} and door.runtime(of["good"])["startup"]
        door.fail("PRODUCTION", "int_2", "taken back")
        with pytest.raises(DeployFailed, match="left behind"):   # it stores under another name
            door.apply("PRODUCTION", rev("moved", "int_3"))
        assert door.outcome("PRODUCTION", "int_3")["state"] == "FAILED" and door.outcome("PRODUCTION", "int_9") is None
        assert [r.release_id for r in door.running("PRODUCTION")] == ["rel_first"]
        with pytest.raises(ValidationError, match="does not name"):
            door.retire("PRODUCTION", "int_c", [], door.left("PRODUCTION"))
        assert any(x.startswith("files inbox/") for x in door.left("STAGING")) and door.data_left()
        for environment in ("STAGING", "PRODUCTION"):
            door.retire(environment, f"int_{environment}", [r.key for r in door.running(environment)], door.left(environment))
        door.delete_data()
        assert door.left("STAGING") == door.left("PRODUCTION") == [] and door.data_left() == []
    finally:
        it.desk.close()
        it.target.remove()


def test_a_refusal_that_comes_before_the_question_was_read_is_still_heard(tmp_path, monkeypatch):
    """AT-FR-RL-06: the program refuses a foreign user without reading a word and hangs up, often before the caller has written. The caller hears "no", which
    ends the call, and not "did not answer", which would be asked again."""
    from asmh.release import staging_access as A
    from asmh.security.api import call_refusal
    path = Path(tempfile.mkdtemp(prefix="dr-")) / "s"
    said, real = {"answer": b""}, A._uid

    def hung_up(sock):                                          # the other end has answered and is gone when the caller begins to write
        conn, _ = server.accept()
        with conn:
            conn.sendall(said["answer"])
        return real(sock)
    monkeypatch.setattr(A, "_uid", hung_up)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(path))
        server.listen(2)
        door = A.StagingDoor({"socket": str(path), "uid": os.geteuid()})
        with pytest.raises(Unavailable, match="did not answer"):
            door._call("running", environment="STAGING")
        said["answer"] = json.dumps({"refused": call_refusal(PolicyDenied("user 7 asks nothing of staging here"))}).encode() + b"\n"
        with pytest.raises(PolicyDenied, match="asks nothing"):
            door._call("running", environment="STAGING")
