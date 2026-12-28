"""DEC28B-03 for phase 4: where the verification controller is a service of its own, the control plane signs no evidence of a release in its place.
Until that service computes and signs it, every place that would sign refuses by name, before it does anything, and the release waits."""
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from asmh.release.api import ReleaseJudge, ReleasePipeline, StagingController, Unsigned, signer
from asmh.sched import release_path
from asmh.sched.release_gates import ReleaseGates
from asmh.sched.release_path import ReleasePath
from asmh.verify.api import RemotePublisher

PID, WHY = "prj_01J00000000000000000000001", "OPEN: the verification service"
MAN = {"project_id": PID, "source_commit": "c", "source_tree": "t", "artifacts": [{"digest": "sha256:a"}], "changes_data": False}


class Untouched:
    """Whatever the caller tries before it knows who signs is a fault of this test."""

    def __getattr__(self, name):
        raise AssertionError(f"{name} was used before anybody could sign")


def on_a_protected_plane():
    """The publisher that the plane really composes with the service (asmh/sched/integration/plane.py)."""
    return RemotePublisher(Untouched(), Untouched(), PID, lambda: "2026-12-28T10:00:00.000Z", lambda: {"version": 1, "digest": "sha256:p"}, "1")


def test_the_plane_has_no_signing_session_beside_the_service():
    assert on_a_protected_plane().producer is None
    with pytest.raises(Unsigned, match=WHY):
        signer(None)
    assert signer(own := object()) is own


def gates():
    it = object.__new__(ReleaseGates)
    it.cp = SimpleNamespace(store=SimpleNamespace(read=nullcontext))
    it._manifest = lambda *_a: MAN
    it._ports = lambda _pid: {"publisher": on_a_protected_plane(), "environment": SimpleNamespace(current_digest=lambda: "sha256:e")}
    it.measure = it.validate = it.ask_review = it.judge = lambda *_a: pytest.fail("work was done that nobody can sign")
    return it


def judge():
    return ReleaseJudge(producer=None, owner=None, records=None, policy={}, dependency_policy={}, profile="", environment=lambda: "sha256:e",
                        policy_bundle={}, clock=lambda: datetime.now(timezone.utc))


def drilled(monkeypatch):
    path = object.__new__(ReleasePath)
    declared = SimpleNamespace(in_force=lambda *_a: {"digest": "sha256:d"})
    path.project_id, path.producer, path._manifest_of, path.store = PID, None, lambda _r: MAN, SimpleNamespace(all_evidence=lambda: [])
    path.cp = SimpleNamespace(store=SimpleNamespace(read=nullcontext), operations=SimpleNamespace(resilience=declared, run_drills=Untouched()))
    path.copy = lambda: pytest.fail("a copy was made that nobody can sign for")
    monkeypatch.setattr(release_path, "ReadView", lambda _u: None)
    return path._drill("r")


@pytest.mark.parametrize("place", [
    lambda mp: (mp.setattr("asmh.sched.release_gates.ReadView", lambda _u: SimpleNamespace(projection=lambda *_a: None)), gates().evaluate("r")),
    lambda mp: StagingController(Untouched(), producer=None, policy_bundle={}, clock=Untouched()).run(MAN, b"x"),
    lambda mp: judge()._signed(MAN, "SUP-1", "PASS", "", "i"), drilled], ids=["gate items", "level 5", "the release's own gates", "drills"])
def test_every_place_that_signs_for_a_release_refuses_by_name(monkeypatch, place):
    with pytest.raises(Unsigned, match=WHY):
        place(monkeypatch)


def test_nothing_is_composed_and_the_owner_is_told_once(monkeypatch):
    monkeypatch.setattr(release_path, "ReadView", lambda _u: SimpleNamespace(projection=lambda *_a: SimpleNamespace(state="RELEASE")))
    monkeypatch.setattr(release_path, "releases", lambda *_a: [])
    path, said, out = object.__new__(ReleasePath), [], []
    path.project_id, path.producer, path._refused, path.newest, path.pipeline = PID, None, ("", 0), lambda _view: None, Untouched()
    path.cp = SimpleNamespace(store=SimpleNamespace(read=nullcontext), release_machine=Untouched(),
                              waits=SimpleNamespace(escalate=lambda *a, **_k: said.append(a[2]), settle=lambda *_a: None))
    assert [path._compose(out) for _ in range(5)] == [None] * 5
    assert len(said) == 1 and WHY in said[0] and all(WHY in row["reason"] for row in out)


def test_a_release_that_exists_already_waits_with_the_reason(monkeypatch):
    """A plane that got its service later: the step changes nothing, ends no turn with an error, and says for what it waits."""
    monkeypatch.setattr("asmh.release.pipeline.record_deployments", lambda *_a: None)
    it = object.__new__(ReleasePipeline)
    it.engine, it.clock, it._why, it._release = None, lambda: None, {}, lambda _r: SimpleNamespace(state="PRE_STAGING_CHECKS")

    def step(_r):
        signer(None)
    it._step = step
    assert it.run("r") == "PRE_STAGING_CHECKS" and WHY in it.waiting("r")


@pytest.mark.parametrize("service", [None, object()], ids=["the controller in this process", "a service of its own"])
def test_a_session_handed_to_the_path_signs_nothing_beside_the_service(monkeypatch, service):
    """The way around: whoever composes the path hands it a signing session although the controller is a service of its own."""
    given, session = [], object()
    for name in ("StagingController", "ReleaseJudge"):
        monkeypatch.setattr(release_path, name, lambda *_a, producer, **_k: given.append(producer) or MagicMock())
    cp = MagicMock(verification_service=service)
    path = ReleasePath(cp, PID, build=MagicMock(), records=MagicMock(), envelope=MagicMock(), trust={}, licences=({}, "P"), owner=MagicMock(), target=MagicMock(),
                       producer=session, runtime=MagicMock())
    assert [*given, path.producer] == [session if service is None else None] * 3
