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
from tests.dev.deploy_orders import order, orders, proofs, stamp
from tests.dev.release_world import needs_build
from tests.dev.test_controller_release_data import built  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ


def _door(root, project, records, *, file, provenance, order=lambda *_a: {}, uid=None, plane_uid=None):
    target = ContainerTarget(root / "target", project, file=lambda d: b"")
    desk = DeployDesk(target, Path(tempfile.mkdtemp(prefix="dd-")) / "s", plane_uid=os.geteuid() if plane_uid is None else plane_uid, records=records)
    entry = {"socket": str(desk.path), "uid": os.geteuid() if uid is None else uid}
    return SimpleNamespace(desk=desk, target=target, door=DeployDoor(project, entry, file=file, provenance=provenance, order=order))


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
    "a check with other words under the signature": (lambda o, _s: o["evidence"][0].update(payload=base64.b64encode(b"{}").decode()), "does not verify"),
    "a rehearsal over another release than serves": (lambda o, s: s(o, "rollback_rehearsal", previous="sha256:" + "2" * 64), "production is served by"),
    "a rehearsal over nothing": (lambda o, s: s(o, "rollback_rehearsal", previous=None), "production is served by")}
NOW, SERVES = 1.8e9, "sha256:" + "3" * 64


@pytest.fixture
def ordered(handed, signers):
    """`try_(environment, percent, change)`: hands a deployment with its order to the deployer, whose target only says what serves and notes what it is told."""
    it, told = handed(), []
    state = {"active": [{"digest": SERVES}], "keys": {"int_0": {"state": "DONE", "release_id": "rel_0", "digest": SERVES, "percent": 100},
                                                      "int_1": {"state": "DONE", "release_id": "rel_x", "digest": FILE, "percent": 5}}}
    it.desk.clock = lambda: NOW
    it.target._state = lambda _environment: state
    it.target.apply = lambda environment, revision: told.append((environment, revision.release_id, revision.percent)) or {"revision": revision.key}

    def signed_again(o, name, by=P, previous=SERVES, **over):
        """The same evidence, but with this record in the place of the one of that name."""
        held = {**proofs(MAN, "PRODUCTION", previous, created_at=stamp(NOW)), }
        held[name] = {**held[name], **over}
        o["evidence"] = [signers.producer(by if n == name else P).produce(r if by == P or n != name else {**r, "project_id": OTHER}) for n, r in held.items()]

    def try_(environment="PRODUCTION", percent=5, change=lambda o, _s: None, release_id="rel_x", digest=FILE, **how):
        rev = Revision("int_x", release_id, (digest,), percent)
        o = order(MAN, environment, rev, signers.producer(), records=how.pop("records", proofs(MAN, environment, SERVES, created_at=stamp(NOW))), at=NOW, **how)
        change(o, signed_again)
        return it.door._ask("apply", environment=environment, key=rev.key, release_id=release_id, digest=digest, percent=percent, order=o)
    yield SimpleNamespace(try_=try_, told=told, state=state, it=it)


def test_a_release_that_is_ordered_and_proven_is_deployed(ordered):
    """CR-0137, the honest cases: staging on SUP-1 and SUP-2, production on all of the checks, and further shares over the same release."""
    for environment, percent in (("STAGING", 100), ("PRODUCTION", 5), ("PRODUCTION", 25), ("PRODUCTION", 100)):
        assert ordered.try_(environment, percent) == {"done": {"revision": "int_x"}}
    ordered.state["active"] = []                                 # nothing serves: the first release, or the one before was taken away
    assert ordered.try_(records=proofs(MAN, "PRODUCTION", None, created_at=stamp(NOW)))
    assert ordered.told == [("STAGING", "rel_x", 100), ("PRODUCTION", "rel_x", 5), ("PRODUCTION", "rel_x", 25), ("PRODUCTION", "rel_x", 100), ("PRODUCTION", "rel_x", 5)]


@pytest.mark.parametrize("name", CASES)
def test_a_build_signature_alone_is_no_permission_to_deploy(ordered, name):
    """CR-0137: "A build signature alone shall not constitute deployment authorisation; deployment shall remain subject to the current, exact, policy-authorised
    release intent." The file is signed by the build service in every case."""
    change, why = CASES[name]
    with pytest.raises((PolicyDenied, ValidationError), match=why):
        ordered.try_(change=change)
    assert ordered.told == []


def test_what_is_enough_for_staging_is_not_enough_for_production(ordered):
    with pytest.raises(PolicyDenied, match="signed APV-3 of this file is missing"):
        ordered.try_(records=proofs(MAN, "STAGING", created_at=stamp(NOW)))


def test_the_way_back_leads_only_to_what_served_there_whole(ordered):
    """It needs no evidence, because it must work when nothing else does; a release that had 5 percent and was taken back is no way back."""
    with pytest.raises(PolicyDenied, match="has served this environment whole, and this one has not"):
        ordered.try_(percent=100, kind="ROLLBACK")
    ordered.state["keys"]["int_1"]["percent"] = 100
    assert ordered.try_(percent=100, kind="ROLLBACK")
    for change in (lambda o, _s: o["intent"].pop("permission"), lambda o, _s: o["intent"]["permission"].update(may_start=False), lambda o, _s: o["intent"].update(target="staging/x"), lambda o, _s: o["intent"]["params"].update(restores="rel_0"), lambda o, _s: o["intent"].update(state="ABORTED")):
        with pytest.raises(PolicyDenied):
            ordered.try_(percent=100, kind="ROLLBACK", change=change)
    assert len(ordered.told) == 1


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
