"""CR-0137 (PROPOSED: these tests count for no acceptance before the owner approves it). AT-FR-RL-06, AT-FR-RL-07, AT-FR-OP-08 in the verification controller's
service (S4.2.2; asmh/verify/controller_release_data.py, asmh/release/staging_access.py, asmh/release/staging_data.py): the data checks of staging are
seen and signed there, over a way that leads to staging alone.

Real: the build service and its signer, the containers of staging and production, the products and their stored data, the service's own code and signatures.
The zones and the way to staging run under this test's own user; that another user is not answered is shown with another uid in the configuration.
Trusts: the signer's published keys, root's configuration of both ends of the way and of the persons who may sign.
Probed: another file on staging than the verified one, before and during the run; a request that names production; no answer, a cut one, one of another user;
a data statement that is absent, altered, of another project, phase, key or signer, or revoked since; a product that keeps no test data; a migration that loses records; a file nobody signed; every argument false."""
from __future__ import annotations

import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, record_digest
from asmh.evals.reviewers import ssh_register_entry
from asmh.release.api import DATA_CHECKS, ContainerTarget, Revision, StagingDesk, StagingDoor, data_inputs, level5_suites
from asmh.release import cleanup, rehearsal_data, staging, stored_data
from asmh.release.staging_access import CALLS
from asmh.security import zones
from asmh.verify.controller_gates import GATES
from tests.dev import release_world as W
from tests.dev import zone_services as Z
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.owner_signing import owner_key
from tests.dev.release_files import SELLS, STORE, STORING, data_statement
from tests.dev.test_controller_release_gates import zone  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ

RUNTIME = SELLS
MOVED = {**RUNTIME, "environment": {"store": {**RUNTIME["environment"]["store"], "path": STORE.replace("shop.db", "new.db")}}}
SALES = [{"name": "sales", "table": "sale", "derived_from": [], "fields": {c: {"personal": False} for c in ("id", "amount", "note")}}]
ALL = ("rollback_rehearsal", *DATA_CHECKS)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """Releases of a storing shop, each really built and signed: {name: (manifest, file, provenance)}."""
    at, patch = tmp_path_factory.mktemp("rd"), pytest.MonkeyPatch()
    use_phase1_data_profile_for_later_phases(patch)
    patch.setattr(W, "PROJECT", PRJ)
    world = W.Zones(at, W.Product(at))
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(at / "owner")], check=True)
    entry = ssh_register_entry((at / "owner.pub").read_text().strip(), "owner-1", "OWNER_APPROVER", now="2026-12-01T00:00:00Z")
    made = {}

    def make(version, migrate="SELECT 1", runtime=RUNTIME, name="shop.db", before=""):
        server = STORING.replace("shop.db", name).format(version=version, migrate=migrate).replace("class H(", before + "class H(")
        commit = world.product.commit(version, files={"shop/server.py": server})
        got = world.service.build(world.product.composition(commit, len(made) + 1), runtime)
        (a,) = got.artifacts
        made[version] = ({"release_id": f"rel_{version}", "project_id": PRJ, "source_commit": got.source_commit, "source_tree": got.source_tree, "changes_data": True,
                          "artifacts": [{"name": a.name, "digest": a.digest}]}, world.service.file(a.digest), json.loads(world.store.get(a.provenance_ref)))
    try:
        make("first")
        make("good", "ALTER TABLE sale ADD COLUMN note TEXT")
        make("loses", "DELETE FROM sale WHERE id = 2")
        make("moved", runtime=MOVED, name="new.db")
        make("tells", before='seen = [r[0] for r in db().execute("SELECT amount FROM sale")]\nif seen: raise SystemExit(f"cannot read the sales of {seen}")\n')
        yield SimpleNamespace(world=world, made=made, run=SimpleNamespace(owner_entry=entry))
    finally:
        patch.undo()
        world.close()


@pytest.fixture
def staged(built, zone, tmp_path):  # noqa: F811
    """`first` serves production with three sales. `up(name)`: it runs on staging; `ask(name)`: the service is asked."""
    files = {m["artifacts"][0]["digest"]: f for m, f, _p in built.made.values()}
    target = ContainerTarget(tmp_path / "target", PRJ, file=files.__getitem__)
    sockets = Path(tempfile.mkdtemp(prefix="sd-"))
    desk = StagingDesk(target, sockets / "d.sock", controller_uid=os.geteuid())
    way = {"socket": str(sockets / "d.sock"), "uid": os.geteuid()}

    def installed(**entry):
        Z.installed(zones.DEPLOYMENT, staging={PRJ: {**way, **entry}})

    def deploy(name, where, percent=100):
        m = built.made[name][0]
        target.apply(where, Revision(f"int_{name}_{where}", m["release_id"], (m["artifacts"][0]["digest"],), percent))

    def up(name):
        deploy(name, "STAGING")

    def about(name, before="first", **over):
        (m, f, p) = built.made[name]
        old = {} if before is None else dict(zip(("manifest", "file", "provenance"), built.made[before]))
        return {"admission": data_statement(PRJ), "manifest": m, "file": f, "provenance": p, "previous": old, "datasets": SALES, "evidence": [], **over}

    def ask(name, before="first", **over):
        m, kept = built.made[name][0], {r["id"] for r in zone.kept.all_evidence()}
        got = zone.publish(gate="RELEASE_DATA", commit=m["source_commit"], other=m["source_commit"], tree=m["source_tree"], task="", about=about(name, before, **over))
        it.records = {(r["subject"].get("gate_item") or {}).get("item") or r["test_suite"]["suite_id"].removeprefix("asmh-staging/"): r
                      for r in zone.kept.all_evidence() if r["id"] not in kept}
        assert {i: r["result"]["outcome"] for i, r in it.records.items()} == got["outcomes"]
        return got["outcomes"]
    def of(name):
        m = built.made[name][0]
        return {"commit": m["source_commit"], "other": m["source_commit"], "tree": m["source_tree"]}
    it = SimpleNamespace(of=of, target=target, desk=desk, way=way, installed=installed, up=up, deploy=deploy, ask=ask, about=about, records={}, built=built, zone=zone,
                         said=lambda i: it.records[i]["result"]["details"], sales=lambda: stored_data.rows(
                             target.export("PRODUCTION", RUNTIME), image=target.image)["sale"])
    installed()
    deploy("first", "PRODUCTION")
    target.ask("PRODUCTION", "rel_first", [{"path": "/add"}] * 3)
    yield it
    desk.close()
    target.remove()


def every(outcome):
    return dict.fromkeys((*ALL, "DAT-1"), outcome)


@W.needs_build
def test_the_service_sees_and_signs_the_data_checks_of_an_honest_release(staged):
    """AT-FR-RL-06, AT-FR-RL-07, AT-FR-OP-08: five records of level 5 and DAT-1, about exactly this file, over the test data that the serving release made there."""
    staged.up("good")
    assert staged.ask("good") == every("PASS"), {i: staged.said(i) for i in staged.records}
    m = staged.built.made["good"][0]
    digest = m["artifacts"][0]["digest"]
    for c in ALL:
        r = staged.records[c]
        assert (r["scope"], r["level"], r["execution_profile"], r["subject"]) == ("STAGING_LEVEL5", 5, "staging", {"source_commit": m["source_commit"], "artifact_digests": [digest]})
        assert r["test_suite"]["digest"] == level5_suites()["asmh-staging/" + c]
        assert f"over test data that is SYNTHETIC_FIXTURE by the owner's data statement {record_digest(data_statement(PRJ))}" in r["result"]["details"] and "by the control plane: 1 data sets" in r["result"]["details"]
    dat = staged.records["DAT-1"]
    assert dat["subject"] == {"source_commit": m["source_commit"], "artifact_digests": sorted([digest, record_digest({"git_tree": m["source_tree"]})]),
                              "gate_item": {"gate": "DATA", "item": "DAT-1"}}
    assert '"rows_before":5' in staged.said("reconciliation") and '"previous":"rel_first"' in staged.said("rollback_rehearsal")
    whole = data_inputs(m, staged.built.made["first"][0]["artifacts"][0]["digest"], SALES, [], data_statement(PRJ))
    assert all(r["result"]["details"].startswith(whole + " ") for r in staged.records.values())      # the control plane finds its answer again by this
    signed = {e["evidence"] for e in staged.zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"}
    assert {r["id"] for r in staged.records.values()} <= signed
    assert staged.sales() == 3 and [r.release_id for r in staged.target.running("STAGING")] == ["rel_good"]
    assert not left_of_rehearsals()


def left_of_rehearsals(pid=None):
    """What is on this computer of the environments that rehearsals of this process, or of that one, made."""
    owner, at = f"p{pid or os.getpid():x}s", Path(tempfile.gettempdir())
    names = subprocess.run(["docker", "ps", "-a", "--filter", "label=asmh.owner", "--format", '{{.Names}} {{.Label "asmh.owner"}}'], capture_output=True, text=True, check=True).stdout
    return [*(x for x in names.splitlines() if x.split()[1].startswith(owner)), *(p.name for p in at.iterdir() if p.name.startswith(cleanup.FOLDERS) and "-" + owner in p.name)]


@W.needs_build
def test_a_migration_that_loses_records_is_signed_as_a_failure(staged):
    """AT-FR-RL-07: the serving release stored three sales and the new one drops one when it starts."""
    staged.up("loses")
    got = staged.ask("loses")
    assert (got["reconciliation"], got["rollback_rehearsal"], got["DAT-1"]) == ("FAIL", "FAIL", "FAIL") and "1 rows missing" in staged.said("reconciliation")
    assert staged.sales() == 3
    honest = staged.built.made["loses"][0]
    got = staged.ask("loses", manifest={**honest, "changes_data": False})       # and it does not help to say that it changes nothing
    assert got == {"rollback_rehearsal": "FAIL"}


@W.needs_build
def test_no_record_of_a_customer_comes_into_the_service_or_its_evidence(staged, monkeypatch):
    """CR-0137: "No customer or personal data shall enter the harness, verification sandbox, evidence store or model context." Production holds a sale of
    4242, which no test data has. The release `tells` dies with all that it finds stored on its lips: only test data is there to be found. And the answers of
    production to the control plane carry a code and a time, never the customer's words."""
    staged.up("tells")
    staged.target.ask("PRODUCTION", "rel_first", [{"path": "/add/4242"}])
    words, gone = [], ContainerTarget.remove

    def heard(self):
        words.extend(f.read_text() for f in self.root.glob("*/last-words.log"))
        gone(self)
    monkeypatch.setattr(ContainerTarget, "remove", heard)
    assert staged.ask("tells")["rollback_rehearsal"] == "FAIL"
    assert "cannot read the sales of [7, 7, 7, 7, 7]" in " ".join(words) and "4242" not in " ".join(words) + json.dumps(list(staged.records.values())) and staged.sales() == 4
    (a,) = staged.target.ask("PRODUCTION", "rel_first", [{"path": "/count"}])["answers"]
    assert a["code"] == 200 and set(a) == {"code", "ms"}


@W.needs_build
def test_without_the_owners_data_statement_nothing_runs_and_nothing_is_signed(staged, monkeypatch):
    """CR-0137: "migration and recovery rehearsals shall use only admitted public or synthetic production-representative data." """
    staged.up("good")
    monkeypatch.setattr(rehearsal_data, "fill", lambda *a, **kw: pytest.fail("test data was stored without a statement"))
    good, other = data_statement(PRJ), "prj_01J00000000000000000000099"
    stranger = owner_key("sam-stranger")
    altered = {**good, "body": {**good["body"], "provenance": "PUBLIC"}}
    old = data_statement(PRJ, phase=1)
    for name, st in (("absent", {}), ("altered", altered), ("unsigned", {"body": good["body"]}), ("of another project", data_statement(other)), ("of an older phase", old),
                     ("of a stranger", data_statement(PRJ, key=stranger))):
        for row in ("RELEASE_DATA", "RELEASE_STAGING"):
            about = {"admission": st} if row == "RELEASE_DATA" else None
            with pytest.raises(PolicyDenied):
                staged.ask("good", **about) if about else staged.zone.publish(gate=row, task="", about={
                    k: v for k, v in staged.about("good", admission=st).items() if k in GATES[row].about}, **staged.of("good"))
            assert not staged.zone.kept.all_evidence(), name
    with pytest.raises(PolicyDenied):                                          # the profile has no word for data of customers, so nobody can sign for it
        data_statement(PRJ, provenance="CUSTOMER_DATA")
    path = zones.DEPLOYMENT
    doc = json.loads(path.read_text())
    for e in doc["controller"]["reviewers"]:
        if e["identity"] == owner_key()[0]["identity"]:
            e["status"] = "REVOKED"
    path.write_text(json.dumps(doc))
    with pytest.raises(PolicyDenied):                                          # a key that the owner revoked since
        staged.ask("good")
    assert not staged.zone.kept.all_evidence()


@W.needs_build
def test_a_release_that_keeps_its_data_in_another_file_fails(staged):
    """It starts, answers and is healthy, but the customers' records would lie in a file that it never opens."""
    staged.up("moved")
    assert staged.ask("moved") == {**every("UNVERIFIABLE"), "rollback_rehearsal": "FAIL"} and "left behind" in staged.said("rollback_rehearsal")


@W.needs_build
def test_another_file_on_staging_than_the_verified_one_gets_no_pass(staged, monkeypatch):
    """Before the run, and when it is exchanged while the run goes on."""
    staged.up("good")
    staged.deploy("loses", "STAGING")
    assert staged.ask("good") == every("UNVERIFIABLE") and "does not run exactly the release file" in staged.said("DAT-1") + staged.said("migration")
    staged.deploy("good", "STAGING", 50)                                       # half of the traffic is not the release either
    assert staged.ask("good") == every("UNVERIFIABLE")
    honest, asked = CALLS["running"], []

    def exchanged(t):
        asked.append(1)
        got = honest[1](t)
        return got if len(asked) == 1 else ([{**got[0][0], "digests": ["sha256:" + "0" * 64]}], b"")
    staged.target.clear("STAGING", "int_away")
    staged.deploy("moved", "STAGING")
    staged.target.clear("STAGING", "int_away_2")
    m = staged.built.made["good"][0]
    staged.target.apply("STAGING", Revision("int_again", m["release_id"], (m["artifacts"][0]["digest"],), 100))
    monkeypatch.setitem(CALLS, "running", (honest[0], exchanged))
    assert staged.ask("good") == every("UNVERIFIABLE") and len(asked) == 2


def raw(way, line: bytes) -> dict:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(way["socket"])
        s.sendall(line)
        with s.makefile("rb") as f:
            return json.loads(f.readline())


@W.needs_build
def test_no_request_reaches_production_or_deploys_anything(staged):
    """The way has no word for an environment, and none for a deployment. Production answers as before, and nothing there was restarted."""
    staged.up("good")
    door, before = StagingDoor(staged.way), staged.target.running("PRODUCTION")
    assert set(CALLS) == {"running", "traffic", "ask", "restarts", "crash", "stored"}
    rid = "rel_first"                                                          # what serves production, asked for by its own name
    for line in ({"call": "running", "environment": "PRODUCTION"}, {"call": "crash", "release_id": rid, "environment": "PRODUCTION"},
                 {"call": "ask", "release_id": rid, "requests": [], "environment": "PRODUCTION"}, {"call": "apply"}, {"call": "load"}, {"call": "clear"}, {"call": "_route"},
                 {"call": ["running"]}, {"call": "crash", "release_id": 7}, {"call": "stored", "release_file": staged.built.made["first"][0]["artifacts"][0]["digest"]}, {}, []):
        assert raw(staged.way, json.dumps(line).encode() + b"\n")["refused"]["error"] == "ValidationError", line
    assert "refused" in raw(staged.way, b"not json\n")
    with pytest.raises(Unavailable, match="does not run on staging"):          # an error, never an empty answer
        door.ask("STAGING", rid, [{"path": "/add"}])
    assert "refused" in raw(staged.way, json.dumps({"call": "crash", "release_id": rid}).encode() + b"\n")
    for call in (lambda: door.running("PRODUCTION"), lambda: door.ask("PRODUCTION", rid, []), lambda: door.crash("PRODUCTION", rid), lambda: door.traffic("PRODUCTION"),
                 lambda: door.restarts("PRODUCTION", rid), lambda: door.export("PRODUCTION", RUNTIME)):
        with pytest.raises(PolicyDenied, match="to staging and to nothing else"):
            call()
    assert staged.target.running("PRODUCTION") == before and staged.target.restarts("PRODUCTION", rid) == 0 and staged.sales() == 3


@W.needs_build
def test_nothing_of_the_controller_goes_over_the_way(staged, monkeypatch, tmp_path):
    """Every byte that the deployer hears during the checks of an honest release: one question without an argument. No protected test, no credential,
    no key, no data set and no evidence. The staging of another project, to which the service has a way as well, hears nothing."""
    heard, answer, other = [], StagingDesk._answer, "prj_01J00000000000000000000099"
    monkeypatch.setattr(StagingDesk, "_answer", lambda self, line: heard.append((self.target.project_id, line)) or answer(self, line))
    beside = StagingDesk(ContainerTarget(tmp_path / "beside", other, file={}.__getitem__), staged.way["socket"] + "2", controller_uid=os.geteuid())
    try:
        Z.installed(zones.DEPLOYMENT, staging={other: {**staged.way, "socket": staged.way["socket"] + "2"}, PRJ: staged.way})
        staged.up("good")
        assert staged.ask("good") == every("PASS")
    finally:
        beside.close()
    assert {(who, json.dumps(json.loads(line))) for who, line in heard} == {(PRJ, '{"call": "running"}')}


@W.needs_build
def test_an_answer_that_is_missing_gets_no_pass(staged):
    """No way configured, nobody there, an answer of another user, a cut answer, a caller who is not the controller."""
    staged.up("good")
    Z.installed(zones.DEPLOYMENT, staging={})
    assert staged.ask("good") == every("UNVERIFIABLE") and "no way to the staging environment" in staged.said("migration")
    staged.installed(socket=staged.way["socket"] + "x")
    assert staged.ask("good") == every("UNVERIFIABLE") and "did not answer" in staged.said("migration")
    staged.installed(uid=os.geteuid() + 1)
    assert staged.ask("good") == every("UNVERIFIABLE") and "answers for staging, not the deployer" in staged.said("migration")
    staged.installed()
    staged.desk.controller_uid += 1
    assert staged.ask("good") == every("UNVERIFIABLE") and "asks nothing of staging here" in staged.said("migration")
    staged.desk.controller_uid -= 1


def test_a_cut_or_senseless_answer_is_none(tmp_path):
    """Any program may stand at the socket's path: what it says is held to its form, and to its length."""
    for answer in (b"", b"{", b"[]\n", b'{"said": 1}\n', b'{"said": 1, "size": -1}\n', b'{"said": 1, "size": true}\n', b'{"said": {}, "size": 9}\nabc', b'{"said": 7, "size": 0}\n'):
        with tempfile.TemporaryDirectory(prefix="sd-") as d, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.bind(d + "/s")
            s.listen(1)

            def serve(answer=answer):
                conn, _ = s.accept()
                with conn:
                    conn.recv(4096)
                    conn.sendall(answer)
            t = threading.Thread(target=serve)
            t.start()
            with pytest.raises(Unavailable):
                StagingDoor({"socket": d + "/s", "uid": os.geteuid()}).running()
            t.join()


def test_the_way_is_a_program_of_the_deployers_user(tmp_path):
    """It refuses to run as the controller's own user, and once it runs it answers no other user than the controller."""
    with tempfile.TemporaryDirectory(prefix="sd-") as d:
        config = tmp_path / "way.json"
        said = {"project_id": PRJ, "root": str(tmp_path / "target"), "socket": d + "/s", "controller_uid": os.geteuid()}
        config.write_text(json.dumps(said))
        command = [sys.executable, "-m", "asmh.release.staging_access", "--config", str(config)]
        r = subprocess.run(command, capture_output=True, text=True, timeout=60)
        assert r.returncode and "never under the verification controller's" in r.stderr
        config.write_text(json.dumps({**said, "controller_uid": os.geteuid() + 1}))
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as p:
            try:
                assert json.loads(p.stdout.readline())["ready"] == "StagingDesk"
                assert raw({"socket": d + "/s"}, b'{"call": "running"}\n')["refused"]["error"] == "PolicyDenied"
            finally:
                p.terminate()
        assert p.returncode == 0 and not os.path.exists(d + "/s")


KILLED = """
import json, os, signal, sys, threading
from pathlib import Path
from asmh.release import cleanup, rehearsal_data, staging
from tests.dev import release_world as W
from tests.dev.release_files import release_file
made = [release_file(Path(sys.argv[1]) / v, v, stores=True) for v in ("1", "2")]
m = [{"release_id": f"rel_{n}", "project_id": W.PROJECT, "source_commit": "1" * 40, "source_tree": "2" * 40, "changes_data": True, "artifacts": [{"name": "s", "digest": d}]}
     for n, (d, _f) in enumerate(made)]
real = rehearsal_data.fill
def fill(*a, **kw):
    print(real(*a, **kw), flush=True)                 # test data is stored now
    threading.Event().wait()
rehearsal_data.fill = fill
from types import SimpleNamespace
c = staging.StagingController(SimpleNamespace(image=staging.targets.RUNNER_IMAGE), producer=None, policy_bundle={}, clock=str, admitted=lambda: "test data")
c._rehearsal_of(m[1], made[1][1], (m[0], made[0][1]), {})
"""


@W.needs_build
def test_the_data_of_a_rehearsal_does_not_outlive_it_also_after_a_kill(tmp_path, monkeypatch):
    """CR-0137: "Temporary rehearsal data shall have bounded retention and verified cleanup, including following interruption or process termination." """
    with subprocess.Popen([sys.executable, "-c", KILLED, str(tmp_path)], stdout=subprocess.PIPE, text=True) as p:
        assert p.stdout.readline().strip() == str(rehearsal_data.ROUNDS)
        assert len(left_of_rehearsals(p.pid)) == 3                     # its folder, its door and the product
        cleanup.killed_ones()                                                  # while it lives nobody takes them from it
        assert len(left_of_rehearsals(p.pid)) == 3
        p.kill()
    gone = cleanup.killed_ones()
    assert {g.partition(" ")[0] for g in gone} == {"container", "volume", "network", "folder"} and not left_of_rehearsals(p.pid)
    monkeypatch.setenv("DOCKER_HOST", "unix:///nowhere")                       # an engine that does not say what lies in it
    monkeypatch.setitem(cleanup._ENV, "DOCKER_HOST", "unix:///nowhere")
    with pytest.raises(Unavailable, match="does not say what killed processes left"):
        cleanup.killed_ones()


@W.needs_build
def test_a_rehearsal_has_a_limited_time_and_its_end_is_looked_up(staged, monkeypatch):
    staged.up("good")
    monkeypatch.setattr(staging, "REHEARSAL_LIMIT_S", 6)
    real = rehearsal_data.fill
    monkeypatch.setattr(rehearsal_data, "fill", lambda *a, **kw: (real(*a, **kw), time.sleep(8))[0])
    assert staged.ask("good") == every("UNVERIFIABLE") and "not done within 6 s" in staged.said("rollback_rehearsal") and not left_of_rehearsals()
    monkeypatch.setattr(staging, "REHEARSAL_LIMIT_S", 1800)
    monkeypatch.setattr(rehearsal_data, "fill", real)
    monkeypatch.setattr(ContainerTarget, "here", lambda self: ["volume left-over"])
    assert staged.ask("good")["rollback_rehearsal"] == "UNVERIFIABLE" and "not removed whole: volume left-over" in staged.said("rollback_rehearsal")


def test_what_an_ended_check_left_is_owed_until_it_is_gone(monkeypatch):
    """The same process goes on: its next check, or the service's own look, removes what the first try did not, and nothing runs before that."""
    class Place:
        tries, there, closed = 0, ["volume v"], False

        def remove(self):
            self.tries += 1
            if self.tries == 1:
                raise Unavailable("the container engine did not answer")
            if self.tries == 3:
                self.there = []

        def here(self):
            return self.there
    monkeypatch.setattr(cleanup, "sweep_engine", lambda *a, **kw: [])
    place = Place()
    with pytest.raises(Unavailable, match="did not answer"), cleanup.gone_after(place, 60):
        pass
    with pytest.raises(cleanup.NotKept, match="volume v"):
        cleanup.killed_ones()                                                  # it says that it removed it, and it is still there
    cleanup.killed_ones()
    cleanup.killed_ones()
    assert place.tries == 3 and not place.there                                # and then it is forgotten


@W.needs_build
def test_a_file_that_the_build_service_did_not_sign_gets_nothing_signed(staged):
    """And every argument of the row with a false value; a result that the caller sends along."""
    staged.up("good")
    good, first, loses = (staged.built.made[n] for n in ("good", "first", "loses"))
    old = {"manifest": first[0], "file": first[1], "provenance": first[2]}
    broken = copy.deepcopy(good[2])
    broken["signatures"][0]["sig"] = "AAAA" + broken["signatures"][0]["sig"][4:]
    for over in ({"file": good[1] + b"x"}, {"provenance": loses[2]}, {"provenance": broken}, {"provenance": {}}, {"previous": {**old, "file": first[1] + b"x"}},
                 {"previous": {**old, "provenance": good[2]}}, {"previous": {**old, "manifest": {**first[0], "source_commit": "9" * 40}}}, {"previous": {"manifest": first[0]}},
                 {"previous": {**old, "manifest": {**first[0], "project_id": "prj_01J00000000000000000000099"}}}, {"manifest": {**good[0], "changes_data": None}},
                 {"manifest": {**good[0], "release_id": 7}}, {"outcome": "PASS"}, *({k: 7} for k in GATES["RELEASE_DATA"].about)):
        with pytest.raises((PolicyDenied, ValidationError)):
            staged.ask("good", **over)
    assert not staged.zone.kept.all_evidence()


@W.needs_build
def test_personal_data_needs_a_deletion_test_that_this_service_saw(staged):
    """AT-FR-OP-08: a column nobody stated, and a deletion test whose evidence is absent or signed by somebody else."""
    staged.up("good")
    fields = SALES[0]["fields"]
    assert staged.ask("good", datasets=[]) == {**every("PASS"), "privacy": "FAIL", "DAT-1": "FAIL"}
    rules = {"personal": True, "classification": "PERSONAL", "minimisation": "the buyer's own words", "retention_days": 30, "deletion_test": "TO-DEL"}
    sales = [{**SALES[0], "fields": {**fields, "note": rules}}]
    got = staged.ask("good", datasets=sales)
    assert (got["privacy"], got["DAT-1"], got["migration"]) == ("FAIL", "FAIL", "PASS") and "no evidence that its deletion test" in staged.said("privacy")
    got = staged.ask("good", datasets=sales, evidence=[staged.built.made["good"][2]])
    assert (got["privacy"], got["DAT-1"]) == ("UNVERIFIABLE", "UNVERIFIABLE") and "this service signed" in staged.said("privacy")
