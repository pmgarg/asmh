"""S3.1.1, S3.1.2: who carries out a MERGE and a TICKET of a project on the plane, and what decides the other writes on the host (CR-0120).
Small stand-ins for the plane; the whole way is walked by test_p36_path.py."""
from __future__ import annotations

import re
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

import asmh
from asmh.api.api import pull_request_id
from asmh.core.api import Conflict, PolicyDenied, Unavailable, ValidationError
from asmh.sched.code_host import HostedMerge, Tickets, authorisation
from asmh.sched.composition import ControlPlane

PID, TASK = "prj_1", "tsk_1"


class Target:
    def __init__(self, name, project_id=PID):
        self.name, self.adopted, self.authorise, self.project_id = name, 0, None, project_id

    def perform(self, intent, *, idempotency_key):
        return {"by": self.name}

    def observe(self, intent):
        return self.name, {}

    def adopt(self):
        self.adopted += 1


def store(*pulls):
    return NS(read=lambda: nullcontext(NS(projections=NS(get=lambda kind, i: i if i in pulls else None, list=lambda kind: []))))


def test_a_merge_goes_to_the_projects_own_host_and_is_looked_for_where_it_was_made():
    """AT-FR-IN-01: a project without a host, and a merge from before the host was there, stay with the controller's repository."""
    intent = {"project_id": PID, "params": {"task": TASK}}
    hosts = {PID: Target("host")}
    merge = HostedMerge(Target("local"), hosts, store(pull_request_id(PID, TASK)))
    assert merge.perform(intent, idempotency_key="k") == {"by": "host"} and merge.observe(intent)[0] == "host"
    assert merge.perform({"project_id": "prj_2"}, idempotency_key="k") == {"by": "local"} and merge.observe({"project_id": "prj_2"})[0] == "local"
    assert HostedMerge(Target("local"), hosts, store()).observe(intent)[0] == "local"


def test_a_comment_goes_only_to_the_tracker_of_its_own_project():
    """AT-FR-IN-02"""
    t = Tickets({PID: Target("tracker")}, {})
    assert t.perform({"project_id": PID}, idempotency_key="k") == {"by": "tracker"}
    for ask in (lambda i: t.perform(i, idempotency_key="k"), t.observe):
        with pytest.raises(Unavailable, match="no issue tracker"):
            ask({"project_id": "prj_2"})


@pytest.mark.parametrize("operation", ["push", "pull_request.open", "pull_request.update"])
def test_a_push_and_a_pull_request_go_only_to_the_host_of_their_own_project(operation):
    """AT-FR-IN-01, CR-0120"""
    t, intent = Tickets({PID: Target("tracker")}, {PID: Target("host")}), {"project_id": PID, "params": {"operation": operation}}
    assert t.perform(intent, idempotency_key="k") == {"by": "host"} and t.observe(intent)[0] == "host"
    with pytest.raises(Unavailable, match="no repository host"):
        t.perform({**intent, "project_id": "prj_2"}, idempotency_key="k")


def plane(decision="ALLOW", known=True, phase=3):
    asked = []
    engine = NS(decide=lambda q: asked.append(q) or {"decision": decision, "reasons": ["because"]})
    return NS(policy_engine=engine, store=store(), repository_hosts={}, engine=NS(enabled_phase=phase), asked=asked,
              _project_decision_part=lambda view, pid: {"project_id": pid} if known else None)


def test_a_push_is_decided_by_the_policy_as_the_integration_controller():
    """AT-FR-IN-01, CR-0120: every answer but ALLOW stops the write, so do a missing policy and an unknown project."""
    cp = plane()
    authorisation(cp, PID)("api.call", "repo", {"branch": "b"})
    assert cp.asked[0]["subject"]["principal"] == "asmh-integration-controller" and cp.asked[0]["project_id"] == PID
    for decision in ("DENY", "ASK"):
        with pytest.raises(PolicyDenied, match=decision):
            authorisation(plane(decision), PID)("api.call", "repo", {})
    with pytest.raises(PolicyDenied, match="unknown"):
        authorisation(plane(known=False), PID)("api.call", "repo", {})
    none = plane()
    none.policy_engine = None
    with pytest.raises(PolicyDenied, match="no policy engine"):
        authorisation(none, PID)("api.call", "repo", {})


def test_a_host_is_composed_once_with_the_planes_policy_and_its_first_copy():
    """AT-FR-IN-01: whatever authorisation the adapter was made with is replaced; below phase 3 there is no host."""
    cp, host = plane("DENY"), Target("host")
    host.authorise = lambda *a: None
    ControlPlane.compose_repository_host(cp, PID, host)
    assert cp.repository_hosts == {PID: host} and host.adopted == 1
    with pytest.raises(PolicyDenied):
        host.authorise("api.call", "repo", {})
    with pytest.raises(Conflict):
        ControlPlane.compose_repository_host(cp, PID, Target("other"))
    with pytest.raises(ValidationError, match="belongs to project prj_2"):
        ControlPlane.compose_repository_host(plane(), PID, Target("host", "prj_2"))
    early = plane(phase=2)
    with pytest.raises(ValidationError, match="phase 3"):
        ControlPlane.compose_repository_host(early, PID, Target("host"))
    assert early.repository_hosts == {}


def test_only_the_adapters_of_the_control_plane_know_the_hosts_credential():
    """CR-0120, NFR-SE-03: nothing that starts, feeds or configures an agent can reach the App's key or its token. That no secret of the
    harness is in a live agent's sandbox is test_at_secrets.py."""
    root = Path(asmh.__file__).parent
    know = {f.relative_to(root).as_posix() for f in root.rglob("*.py") if re.search(r"\bAppTokens\b|\bgithub_rest\b|\bRestClient\b", f.read_text())}
    assert know == {"api/api.py", "api/github_rest.py", "api/integrations.py"}
