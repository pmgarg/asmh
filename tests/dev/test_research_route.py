"""Workstream B's research composition (phase 2 w3 ask): the research egress route under the real research broker,
the research_experiment plan check composed into the real C19 sandbox manager, and the run -> profile port.
The network double is a local HTTP server reached through the transport's connect port (the destination checks are
the real ones); the engine, broker, sandbox manager, plan and C09 check are the real ones."""
from __future__ import annotations

import socket
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, TransitionEngine, Unavailable, ValidationError, new_id
from asmh.research.api import ExperimentPlan, ResearchBroker, SourceCatalog, check_experiment_plan
from asmh.security.api import (RESEARCH_EXPERIMENT_PROFILE, ResearchEgress, SandboxManager, experiment_plan_check,
                               run_profile_of)
from asmh.security.roles import plan_vm
from asmh.security.run_effects import CHECKED_PROFILES
from tests.dev.k5_fixtures import k5_run, k5_task

PRJ = new_id("prj")
ACT = {"id": "t", "kind": "service"}
PUBLIC = "93.184.216.34"


# ------------------------------------------------------------------ research egress route
class _Site(BaseHTTPRequestHandler):
    hits: list = []

    def do_GET(self):  # noqa: N802
        type(self).hits.append((self.path, dict(self.headers)))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://docs.example.org/ok")
            self.end_headers()
            return
        body = b"y" * 5000 if self.path == "/big" else b"serializable isolation prevents write skew"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def site():
    _Site.hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def egress(site, resolve=lambda h, p: [PUBLIC], **kw):
    connected = []

    def connect(addr, port):
        connected.append((addr, port))
        return socket.create_connection(site.server_address, 5)
    e = ResearchEgress(["example.org"], resolve=resolve, connect=connect, tls=lambda s, h: s, **kw)
    e.connected = connected
    return e


def test_an_allow_listed_https_source_is_fetched_from_the_checked_address(site):
    e = egress(site)
    status, ctype, body = e("https://docs.example.org/page?q=1")
    assert (status, body) == (200, b"serializable isolation prevents write skew") and ctype.startswith("text/plain")
    assert e.connected == [(PUBLIC, 443)]
    path, headers = _Site.hits[0]
    assert path == "/page?q=1" and headers["Host"] == "docs.example.org"
    assert not {"Cookie", "Authorization", "Proxy-Authorization"} & set(headers)
    assert e.trail[-1]["decision"] == "ALLOWED" and e.trail[-1]["status"] == 200


@pytest.mark.parametrize("url", ["http://docs.example.org/", "https://user:pw@docs.example.org/",
                                 "https://docs.example.org:8443/", "https://example.org.evil.net/",
                                 "https://notexample.org/", "https://169.254.169.254/latest/meta-data/",
                                 "https://10.0.0.1/", "file:///etc/passwd", "ftp://example.org/"])
def test_anything_but_an_allow_listed_https_host_on_443_is_refused_before_connecting(site, url):
    e = egress(site)
    with pytest.raises(PolicyDenied):
        e(url)
    assert e.connected == [] and _Site.hits == [] and e.trail[-1]["decision"] == "REFUSED"


@pytest.mark.parametrize("addrs", [["10.0.0.7"], ["127.0.0.1"], ["169.254.169.254"], [PUBLIC, "192.168.1.1"],
                                   ["::1"], []])
def test_a_name_resolving_to_a_private_metadata_or_no_address_is_refused(site, addrs):
    e = egress(site, resolve=lambda h, p: addrs)
    with pytest.raises(PolicyDenied):
        e("https://docs.example.org/")
    assert e.connected == []


def test_a_redirect_is_returned_as_is_and_never_followed(site):
    e = egress(site)
    status, _ctype, body = e("https://docs.example.org/redirect")
    assert status == 302 and body == b"" and [p for p, _ in _Site.hits] == ["/redirect"]


def test_the_body_read_is_capped(site):
    e = egress(site, max_bytes=100)
    _s, _c, body = e("https://docs.example.org/big")
    assert len(body) == 101                     # one byte over the cap, so the broker refuses it


@pytest.mark.parametrize("bad", [["10.0.0.1"], ["metadata.google.internal"], ["localhost"], ["corp.internal"],
                                 ["example.org:8443"], []])
def test_allow_list_entries_must_be_plain_public_dns_names(bad):
    with pytest.raises(ValidationError):
        ResearchEgress(bad)


def test_the_research_broker_over_the_egress_route(site):
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    cat = SourceCatalog.from_mapping({"Example": {"quality": "PRIMARY_OFFICIAL", "domains": ["example.org"]}})
    broker = ResearchBroker(eng, egress(site), cat)
    src = broker.fetch(project_id=PRJ, task_id=new_id("tsk"), run_id=new_id("run"), url="https://docs.example.org/a")
    assert "write skew" in src.text
    with pytest.raises(Unavailable, match="redirects are not followed"):
        broker.fetch(project_id=PRJ, task_id=new_id("tsk"), run_id=new_id("run"),
                     url="https://docs.example.org/redirect")
    with pytest.raises(Unavailable):            # the broker allows it, the route still refuses an internal address
        ResearchBroker(eng, egress(site, resolve=lambda h, p: ["10.1.2.3"]), cat).fetch(
            project_id=PRJ, task_id=new_id("tsk"), run_id=new_id("run"), url="https://docs.example.org/a")


# ------------------------------------------------------------------ research_experiment plan check + run profile
class Backend:
    def __init__(self):
        self.created = []

    def host_paths(self, run_id, profile):
        from asmh.security.sandbox import profile as prof
        return {m["store"]: f"/srv/asmh/runs/{run_id}/{m['store']}.ext4" for m in prof(profile)["mounts"]}

    def create(self, run_id, plan):
        self.created.append((run_id, plan))
        return {"vm": f"fc-{run_id}"}

    def destroy(self, run_id, *, reason):
        pass


def world(role=RESEARCH_EXPERIMENT_PROFILE):
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    tid, rid = new_id("tsk"), new_id("run")
    eng.create("task", tid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_task(kind="RESEARCH", role="research"))
    eng.create("execution_run", rid, project_id=PRJ, actor=ACT, idempotency_key="k", data=k5_run(tid, profile=role))
    return eng, rid, tid


def OWN_STORE(run_id):            # the K1 workspace of a profile without a workspace mount (CR-0014 item 2)
    return {"ref": "context_bundle", "mode": "ro"}


def manager(eng, be, budgets):
    check = experiment_plan_check(check_experiment_plan, ExperimentPlan, budgets.get)
    return SandboxManager(eng, be, workspace_of=OWN_STORE, profile_checks={RESEARCH_EXPERIMENT_PROFILE: check})


def test_research_experiment_is_never_launched_without_its_plan_check():
    assert RESEARCH_EXPERIMENT_PROFILE in CHECKED_PROFILES
    eng, rid, _ = world()
    be = Backend()
    with pytest.raises(PolicyDenied, match="needs its plan check"):
        SandboxManager(eng, be, workspace_of=OWN_STORE).create(rid)
    assert be.created == [] and run_profile_of(eng)(rid) is None


def test_a_checked_experiment_plan_with_its_own_budget_is_launched_and_is_the_runs_profile():
    eng, rid, _ = world()
    be = Backend()
    manager(eng, be, {rid: (2.0, False)}).create(rid)
    (_, plan), = be.created
    assert plan.role == RESEARCH_EXPERIMENT_PROFILE
    assert {d["drive_id"]: d["is_read_only"] for d in plan.drives} == {
        "scratch_workspace": False, "product_snapshot": True, "dataset_registry": True, "context_bundle": True}
    port = run_profile_of(eng)
    assert port(rid) == RESEARCH_EXPERIMENT_PROFILE
    assert port(type("Run", (), {"run_id": rid})()) == RESEARCH_EXPERIMENT_PROFILE
    SandboxManager(eng, be).destroy(rid, reason="done")
    assert port(rid) is None                    # a destroyed sandbox is not what the run is now


@pytest.mark.parametrize("budget, why", [(None, "no experiment budget"), ((0.0, False), "separate positive"),
                                         ((3.0, True), "separate positive"), ((-1.0, False), "separate positive")])
def test_an_experiment_without_a_separate_positive_budget_is_refused(budget, why):
    eng, rid, _ = world()
    be = Backend()
    with pytest.raises(PolicyDenied, match=why):
        manager(eng, be, {} if budget is None else {rid: budget}).create(rid)
    assert be.created == [] and run_profile_of(eng)(rid) is None


def test_the_check_refuses_a_plan_that_drifts_from_the_profile():
    eng, rid, tid = world()
    check = experiment_plan_check(check_experiment_plan, ExperimentPlan, lambda r: (1.0, False))
    paths = Backend().host_paths(rid, RESEARCH_EXPERIMENT_PROFILE)
    plan = plan_vm(RESEARCH_EXPERIMENT_PROFILE, paths)
    assert check(rid, tid, plan) == []
    rw_product = replace(plan, drives=tuple(
        {**d, "is_read_only": False} if d["drive_id"] == "product_snapshot" else d for d in plan.drives))
    assert any("product_snapshot mounted rw" in p for p in check(rid, tid, rw_product))
    signer = replace(plan, routes=(*plan.routes, "signer"))
    assert any("not in the profile" in p for p in check(rid, tid, signer))
    open_net = replace(plan, network="egress_proxy")
    assert any("network" in p for p in check(rid, tid, open_net))
    assert check(rid, None, plan) and check(rid, tid, plan_vm("builder", Backend().host_paths(rid, "builder")))


def test_other_profiles_are_unchanged_and_a_foreign_sandbox_record_is_not_a_profile():
    eng, rid, _ = world("research")
    be = Backend()
    SandboxManager(eng, be, workspace_of=lambda r: {"ref": "context_bundle", "mode": "ro"}).create(rid)
    assert be.created and run_profile_of(eng)(rid) == "research"
    eng2, rid2, _ = world()
    eng2.put_record("sandbox", rid2, {"run_id": rid2, "status": "ACTIVE", "profile": RESEARCH_EXPERIMENT_PROFILE},
                    project_id=PRJ, actor={"id": "someone-else", "kind": "service"}, idempotency_key="forged")
    assert run_profile_of(eng2)(rid2) is None
    assert run_profile_of(eng2)(None) is None and run_profile_of(eng2)(new_id("run")) is None
