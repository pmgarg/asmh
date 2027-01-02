"""RUN-11 (FR-RQ-10, FR-IN-03, K4): accepting a request is one transaction. Before, a stop after its first write left the request
ACCEPTED and the project in INTAKE: every later accept was 409 and the same text had to be submitted again."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import Conflict, PreconditionFailed
from tests.dev.test_api_cli import env, new_project  # noqa: F401


def _state(env, pid, rid):
    with env.store.read() as u:
        project = u.projections.get("project", pid)
        return project.state, u.projections.get("record:project_request", rid).data["status"], project.data.get("request_ref")


def _accept(env, pid, rid, **kw):
    return env.run("t-owner", "requests", "accept", pid, rid, "--body", "{}", **kw)


@pytest.fixture
def asked(env):
    pid = new_project(env)
    return pid, env.run("t-owner", "requests", "submit", pid, "--body", json.dumps({"text": "approve expenses"}))[1]["id"]


def _stop_at(monkeypatch, env, entity_type, exc):
    """The write of an entity of this type raises (a crash, a version conflict)."""
    write = env.eng._write_entity

    def failing(u, cmd, etype, *a, **k):
        if etype == entity_type:
            raise exc
        return write(u, cmd, etype, *a, **k)
    monkeypatch.setattr(env.eng, "_write_entity", failing)


@pytest.mark.parametrize("n", ["project", "task"], ids=["at-the-project-data", "in-P01-at-its-discovery-task"])
def test_a_stop_part_way_leaves_nothing_and_the_owner_accepts_again(env, asked, monkeypatch, n):
    pid, rid = asked
    with monkeypatch.context() as m:
        _stop_at(m, env, n, Conflict("stand-in for a crash or a version conflict"))
        assert _accept(env, pid, rid)[0] != 0
    assert _state(env, pid, rid) == ("INTAKE", "SUBMITTED", None)
    code, project = _accept(env, pid, rid)
    assert code == 0 and project["lifecycle_state"] == "DISCOVERY" and project["request_ref"]["artifact_id"] == rid
    assert _state(env, pid, rid)[1] == "ACCEPTED"


def test_a_refused_start_keeps_the_request_open(env, asked, monkeypatch):
    pid, rid = asked
    with monkeypatch.context() as m:
        def refused(ctx):
            raise PreconditionFailed("stand-in for a refused P01")
        m.setitem(env.eng.guards, "request_accepted", refused)
        assert _accept(env, pid, rid)[0] != 0
    assert _state(env, pid, rid) == ("INTAKE", "SUBMITTED", None)
    assert _accept(env, pid, rid)[0] == 0


def test_an_accepted_request_is_still_accepted_only_once(env, asked):
    pid, rid = asked
    assert _accept(env, pid, rid, key="key-12345678")[1] == _accept(env, pid, rid, key="key-12345678")[1]   # replayed
    assert _accept(env, pid, rid)[0] != 0                                                                     # a new accept: 409
    assert _state(env, pid, rid)[:2] == ("DISCOVERY", "ACCEPTED")
