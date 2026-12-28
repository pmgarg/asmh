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
from asmh.release.staging_access import ABOUT, COPY
from asmh.release.statements import BUILD_IDENTITY, PROVENANCE, SBOM, statement
from asmh.thread.api import EvidenceRejected
from tests.dev.deploy_case import OTHER, P, Signers
from tests.dev.release_world import needs_build
from tests.dev.test_controller_release_data import built  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ


def _door(root, project, records, *, file, provenance, uid=None, plane_uid=None):
    target = ContainerTarget(root / "target", project, file=lambda d: b"")
    desk = DeployDesk(target, Path(tempfile.mkdtemp(prefix="dd-")) / "s", plane_uid=os.geteuid() if plane_uid is None else plane_uid, records=records)
    entry = {"socket": str(desk.path), "uid": os.geteuid() if uid is None else uid}
    return SimpleNamespace(desk=desk, target=target, door=DeployDoor(project, entry, file=file, provenance=provenance))


# ------------------------------------------------------------------------------------------------ what is taken, without a container
@pytest.fixture(scope="module")
def signers(tmp_path_factory):
    return Signers(tmp_path_factory.mktemp("signers"))


DATA = b"a release file" * 200_000                               # more than one piece
FILE = D.bytes_digest(DATA)


@pytest.fixture
def handed(signers, tmp_path):
    """`give(...)`: hands DATA over as the control plane would, with this one thing changed."""
    made = []

    def give(data=DATA, digest=FILE, who=BUILD_IDENTITY, project=P, subject=FILE, kind=PROVENANCE, **over):
        env = signers.sign(statement("shop.tar", subject, kind, {}), who=who, project=project)
        got = _door(tmp_path, P, signers.records, file=lambda _d: data, provenance=lambda _d: env, **over)
        made.append(got.desk)
        got.door._brought(digest)
        return got
    yield give
    for desk in made:
        desk.close()


def test_a_signed_file_is_taken_and_its_bytes_are_the_signed_ones(handed):
    it = handed()
    assert it.desk._file(FILE) == DATA and [p.name for p in it.desk.inbox.iterdir()] == [FILE[7:]]
    assert os.stat(it.desk.inbox).st_mode & 0o077 == 0
    with pytest.raises(NotFound):
        it.desk.apply("STAGING", "int_x", "rel_x", "sha256:" + "0" * 64, 100)


@pytest.mark.parametrize("change, error", [
    ({"subject": "sha256:" + "0" * 64}, PolicyDenied), ({"kind": SBOM}, PolicyDenied), ({"project": OTHER}, EvidenceRejected),
    ({"who": "asmh-verification-controller"}, EvidenceRejected)])
def test_a_file_without_the_builds_signature_over_it_is_not_taken(handed, change, error):
    """AT-FR-RL-03: a statement about another file, of another kind, of another project's key, of another service."""
    with pytest.raises((PolicyDenied, ValidationError, Unavailable)) if error is EvidenceRejected else pytest.raises(error):
        handed(**change)


def test_other_bytes_under_a_good_signature_are_not_taken(handed, signers, tmp_path):
    with pytest.raises(ValidationError, match="other bytes"):
        handed(data=DATA + b"!")
    env = signers.sign(statement("shop.tar", FILE, PROVENANCE, {}))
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
            it.desk.apply("STAGING", "int_x", "rel_x", FILE, 100)
    finally:
        it.desk.close()


def test_a_release_file_has_a_limit(handed, monkeypatch):
    monkeypatch.setattr(D.bundle, "MAX_FILE", len(DATA) - 1)
    with pytest.raises(ValidationError, match="at most"):
        handed()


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
        it.door._ask("apply", environment="STAGING", key="k", release_id="r", digest=FILE, percent=0)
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
    """AT-FR-RL-06. Canary, full deployment, a release that would lose the customers' data, the way back, the copy beside staging, the end."""
    files = {m["artifacts"][0]["digest"]: (f, p) for m, f, p in built.made.values()}
    it = _door(tmp_path, PRJ, built.world.records, file=lambda d: files[d][0], provenance=lambda d: files[d][1])
    door, of = it.door, {n: m["artifacts"][0]["digest"] for n, (m, _f, _p) in built.made.items()}

    def rev(name, key, percent=100):
        return Revision(key, f"rel_{name}", (of[name],), percent)
    try:
        door.apply("PRODUCTION", rev("first", "int_1"))
        assert [(r.key, r.digests, r.percent) for r in door.running("PRODUCTION")] == [("int_1", (of["first"],), 100)]
        assert door.ask("PRODUCTION", "rel_first", [{"path": "/add"}] * 3)["answers"][2]["code"] == 200
        about = door.lay_down(of["good"])
        assert (about["for"], about["serving"], about["stored"]) == (of["good"], of["first"], True)
        door.apply("STAGING", rev("good", "int_s"))
        door.take_away()
        assert not [p for p in (it.target.root / "staging/backups").iterdir() if p.name in (ABOUT, COPY)]
        door.apply("PRODUCTION", rev("good", "int_2", 5))
        assert {(r.release_id, r.percent) for r in door.running("PRODUCTION")} == {("rel_first", 95), ("rel_good", 5)}
        assert {r["key"] for r in door.traffic("PRODUCTION")["revisions"]} == {"int_1", "int_2"} and door.runtime(of["good"])["startup"]
        with pytest.raises(DeployFailed, match="left behind"):   # it stores under another name
            door.apply("PRODUCTION", rev("moved", "int_3"))
        assert door.outcome("PRODUCTION", "int_3")["state"] == "FAILED" and door.outcome("PRODUCTION", "int_9") is None
        door.fail("PRODUCTION", "int_2", "taken back")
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
