"""S4.2.1, the target: AT-FR-RL-06, what a deployment does to real containers. Every request goes through the door as a user's would."""
from __future__ import annotations

import http.client
import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

import pytest

from asmh.core.api import Unavailable, ValidationError
from asmh.release import bundle, router, targets
from asmh.release.targets import ContainerTarget, DeployFailed, Revision
from tests.dev import release_world as W
from tests.dev.release_files import release_file


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    at = tmp_path_factory.mktemp("files")
    return {v: release_file(at / v, v) for v in ("1", "2", "3", "broken", "dead")}


@pytest.fixture
def target(tmp_path, files):
    kept = {d: data for d, data in files.values()}
    t = ContainerTarget(tmp_path / "target", W.PROJECT, file=kept.__getitem__)
    yield t
    t.remove()


def seen(target, environment, path):
    """As a customer sees it: the deployer itself hands out no answer of production (CR-0137)."""
    with urllib.request.urlopen(target.address(environment) + path.lstrip("/"), timeout=60) as r:
        return r.read()


def get(target, environment, path="/"):
    try:
        with urllib.request.urlopen(target.address(environment) + path.lstrip("/"), timeout=10) as r:
            return r.status, json.loads(r.read())["version"]
    except urllib.error.HTTPError as e:
        return e.code, None


def rev(files, version, key, percent=100):
    return Revision(key, f"rel_{version}", (files[version][0],), percent)


@W.needs_grader
def test_a_canary_gets_its_share_then_everything_and_a_rollback_brings_the_old_release_back(target, files):
    """AT-FR-RL-06. 5 of 100 real requests reach the canary; staging is a place of its own; a key that is done changes nothing."""
    target.apply("STAGING", rev(files, "2", "int_s"))
    target.apply("PRODUCTION", rev(files, "1", "int_1"))
    assert (get(target, "STAGING"), get(target, "PRODUCTION")) == ((200, "2"), (200, "1"))
    target.apply("PRODUCTION", rev(files, "2", "int_canary", 5))
    assert Counter(get(target, "PRODUCTION")[1] for _ in range(100)) == {"1": 95, "2": 5}
    assert {(r.release_id, r.digests, r.percent) for r in target.running("PRODUCTION")} == {
        ("rel_1", (files["1"][0],), 95), ("rel_2", (files["2"][0],), 5)}
    counted = target.traffic("PRODUCTION")["counts"]
    assert (counted["int_1"]["asked"], counted["int_canary"]["asked"], counted["int_canary"]["failed"]) == (96, 5, 0)
    target.apply("PRODUCTION", rev(files, "2", "int_full", 25))
    target.apply("PRODUCTION", rev(files, "2", "int_full", 100))
    assert [(r.key, r.percent) for r in target.running("PRODUCTION")] == [("int_full", 100)] and get(target, "PRODUCTION") == (200, "2")
    assert target.apply("PRODUCTION", rev(files, "2", "int_canary", 5))["replayed"] and len(target.running("PRODUCTION")) == 1
    target.apply("PRODUCTION", rev(files, "1", "int_back"))
    assert get(target, "PRODUCTION") == (200, "1") and [r.release_id for r in target.running("PRODUCTION")] == ["rel_1"]
    assert get(target, "STAGING") == (200, "2")
    target.clear("STAGING", "int_clear")
    assert target.running("STAGING") == () and get(target, "STAGING")[0] == 503


@W.needs_grader
def test_keeping_what_runs_starts_nothing(target, files):
    """CR-0112 point 5: only when exactly this release runs here from exactly this file is the other one taken away; else nothing changes."""
    def there():
        return {r["container"]: target._ok("inspect", "-f", "{{.Id}} {{.State.StartedAt}}", r["container"]) for r in target._state("PRODUCTION")["active"]}
    target.apply("PRODUCTION", rev(files, "1", "int_1"))
    target.apply("PRODUCTION", rev(files, "2", "int_canary", 5))
    before = there()
    for release_id, file in (("rel_1", files["2"][0]), ("rel_9", files["1"][0]), ("rel_3", files["3"][0])):
        assert target.keep("PRODUCTION", "int_back", release_id, file) == {"kept": False}
    assert target.keep("STAGING", "int_back", "rel_1", files["1"][0]) == {"kept": False} and target.running("STAGING") == ()
    serving = next(r["container"] for r in target._state("PRODUCTION")["active"] if r["release_id"] == "rel_1")
    target._docker("stop", "-t", "0", serving)
    assert target.keep("PRODUCTION", "int_back", "rel_1", files["1"][0]) == {"kept": False} and not target._inspect(serving)["Running"]
    assert there() == before and target.outcome("PRODUCTION", "int_back") is None          # neither the containers nor when they were started
    target._docker("start", serving)
    for _ in range(2):                                           # the second time it is done already
        assert target.keep("PRODUCTION", "int_back", "rel_1", files["1"][0])["kept"] is True
    assert {c: seen.split()[0] for c, seen in there().items()} == {serving: before[serving].split()[0]} and [(r.key, r.percent) for r in target.running("PRODUCTION")] == [("int_back", 100)]
    target.fail("PRODUCTION", "int_spent", "x")
    assert target.keep("PRODUCTION", "int_spent", "rel_1", files["1"][0])["kept"] is False


@W.needs_grader
@pytest.mark.parametrize("earlier", ["stopped", "gone", "never there"])
def test_a_failed_release_leaves_the_traffic_when_no_earlier_one_may_come_back(target, files, monkeypatch, earlier):
    """CR-0112 point 5: it runs until then; its removal is confirmed by the door and the engine before the key is spent; nothing is started."""
    if earlier != "never there":
        target.apply("PRODUCTION", rev(files, "1", "int_1"))
    target.apply("PRODUCTION", rev(files, "2", "int_canary", 5))
    before = {r["release_id"]: r["container"] for r in target._state("PRODUCTION")["active"]}
    if earlier != "never there":
        target._docker("stop", "-t", "0", before["rel_1"])
    if earlier == "gone":
        target._docker("rm", "-f", before["rel_1"])
    assert target._inspect(before["rel_2"])["Running"]
    real = target.traffic
    monkeypatch.setattr(target, "traffic", lambda e: {"revisions": [{"key": "int_canary", "percent": 100}]})
    monkeypatch.setattr(targets, "CONFIRM_S", 0.3)
    with pytest.raises(Unavailable, match="not confirmed"):
        target.take_away("PRODUCTION", "int_back", "rel_1", "x")
    assert target.outcome("PRODUCTION", "int_back") is None
    monkeypatch.setattr(target, "traffic", real)
    for _ in range(2):
        target.take_away("PRODUCTION", "int_back", "rel_1", "it does not pass the release decision")
    assert target.outcome("PRODUCTION", "int_back") == {"state": "FAILED", "reason": "it does not pass the release decision"}
    assert not target._inspect(before["rel_2"]) and target._inspect(before.get("rel_1", "x")).get("Running", False) is False
    assert [(r["key"], r["percent"]) for r in real("PRODUCTION")["revisions"] or ()] == ([] if earlier == "never there" else [("int_1", 100)])
    assert get(target, "PRODUCTION")[0] >= 500
    if earlier == "stopped":                                     # a person decides that it may run, and it serves again
        target._docker("start", before["rel_1"])
        until = time.monotonic() + 20
        while get(target, "PRODUCTION") != (200, "1"):
            assert time.monotonic() < until
            time.sleep(0.2)


class Killed(BaseException):
    """The process ends here: nothing after it runs, and nothing it held in memory is left."""


def breaks(target, monkeypatch, at):
    """Lets one step of the removal go wrong once. `died`: the process ends right after that step."""
    step, _, how = at.partition(" ")
    if step == "saved":                                          # written down, and nothing done yet
        real = target._route
        monkeypatch.setattr(target, "_route", lambda *a: (_ for _ in ()).throw(Killed))
        return lambda: monkeypatch.setattr(target, "_route", real)
    if step == "routed":
        real = target._settle
        monkeypatch.setattr(target, "_settle", lambda *a: (_ for _ in ()).throw(Killed))
        return lambda: monkeypatch.setattr(target, "_settle", real)
    if step == "door":                                           # the door goes on with the routes it had
        real = target._route
        monkeypatch.setattr(target, "_route", lambda *a: None)
        return lambda: monkeypatch.setattr(target, "_route", real)
    real = target._docker

    def docker(*args, **kw):
        if args[0] in ("stop", "rm") and any(str(a).startswith("asmh-") for a in args):
            if how == "died":
                raise Killed
            return subprocess.CompletedProcess(args, 1, b"", b"the engine says no")
        return real(*args, **kw)
    monkeypatch.setattr(target, "_docker", docker)
    return lambda: monkeypatch.setattr(target, "_docker", real)


@W.needs_grader
@pytest.mark.parametrize("at", ["saved died", "routed died", "door", "engine", "engine died"])
@pytest.mark.parametrize("way", ["take_away", "take_away, nothing stays", "keep", "clear", "fail", "retire", "apply"])
def test_what_must_go_is_not_forgotten_before_it_is_gone(target, files, monkeypatch, way, at):
    """CR-0112 point 5, the reviewer's third round: the first attempt goes wrong at any step, or its process ends. The second one, of a new process, still knows
    what has to go; until door and engine confirm it, nothing says that it is over and `running` shows the release."""
    nothing_stays = way in ("take_away, nothing stays", "clear", "retire")
    if not nothing_stays:
        target.apply("PRODUCTION", rev(files, "1", "int_1"))
    target.apply("PRODUCTION", rev(files, "2", "int_bad", 5))
    held = {r["release_id"]: r["container"] for r in target._state("PRODUCTION")["active"]}
    seen = {c: target._ok("inspect", "-f", "{{.State.StartedAt}}", c) for c in held.values()}
    calls = {"keep": lambda t: t.keep("PRODUCTION", "int_x", "rel_1", files["1"][0]), "clear": lambda t: t.clear("PRODUCTION", "int_x"),
             "fail": lambda t: t.fail("PRODUCTION", "int_bad", "unhealthy"), "retire": lambda t: t.retire("PRODUCTION", "int_x", ["int_bad"], []),
             "apply": lambda t: t.apply("PRODUCTION", rev(files, "1", "int_x"))}
    call = calls.get(way, lambda t: t.take_away("PRODUCTION", "int_x", "rel_1", "it may not start"))
    monkeypatch.setattr(targets, "CONFIRM_S", 0.5)
    mend = breaks(target, monkeypatch, at)
    for _ in range(2):                                           # it goes wrong twice: the second time the list of what serves has no failed release any more
        with pytest.raises((Unavailable, Killed)):
            call(target)
    assert "rel_2" in {r.release_id for r in target.running("PRODUCTION")}
    said = target.outcome("PRODUCTION", "int_bad" if way == "fail" else "int_x") or {}
    assert said.get("state") in (None, "BEGUN") or said.get("pending") is True, said
    mend()
    again = ContainerTarget(target.root, W.PROJECT, file=target.file)                      # another process: it has only what was written down
    call(again)
    assert not again._inspect(held["rel_2"]) and "rel_2" not in {r.release_id for r in again.running("PRODUCTION")}
    routes = [(r["host"], r["percent"]) for r in again.traffic("PRODUCTION")["revisions"] or ()]
    assert routes == ([] if nothing_stays else [(held["rel_1"], 100)]) and not again._state("PRODUCTION")["leaving"]
    assert "pending" not in (again.outcome("PRODUCTION", "int_x") or {}) and again._revisions("PRODUCTION") == set(held.values()) - {held["rel_2"]}
    if not nothing_stays:                                        # and the one that stays was never started again
        assert again._ok("inspect", "-f", "{{.State.StartedAt}}", held["rel_1"]) == seen[held["rel_1"]] and get(again, "PRODUCTION") == (200, "1")
    call(again)                                                  # asked for once more it changes nothing


@W.needs_grader
@pytest.mark.parametrize("at", ["engine", "engine died"])
def test_a_release_that_did_not_start_is_ended_later_and_never_started_again(target, files, monkeypatch, at):
    """CR-0112 point 5: the container of a release that failed to start stays behind once. Its key is spent all the same: the next attempt ends it and starts nothing."""
    target.apply("PRODUCTION", rev(files, "1", "int_1"))
    name, started = target._name("PRODUCTION", "int_dead"), []
    real = target._start
    monkeypatch.setattr(target, "_start", lambda *a: started.append(1) or (real(*a), setattr(target, "mend", breaks(target, monkeypatch, at)))[0])
    with pytest.raises((Unavailable, Killed)):
        target.apply("PRODUCTION", rev(files, "dead", "int_dead", 5))
    assert target.outcome("PRODUCTION", "int_dead").keys() >= {"reason", "pending"} and target._inspect(name)
    assert ("rel_dead", 0) in {(r.release_id, r.percent) for r in target.running("PRODUCTION")}
    target.mend()
    with pytest.raises(DeployFailed, match="failed here"):
        target.apply("PRODUCTION", rev(files, "dead", "int_dead", 5))
    assert started == [1] and not target._inspect(name) and "pending" not in target.outcome("PRODUCTION", "int_dead")
    assert [(r.release_id, r.percent) for r in target.running("PRODUCTION")] == [("rel_1", 100)] and get(target, "PRODUCTION") == (200, "1")


@W.needs_grader
def test_a_container_that_nobody_wrote_down_is_ended_too(target, files):
    """CR-0112 point 5: the list of what serves is empty and nothing is written down, but the door still names the release and the engine still runs it."""
    target.apply("PRODUCTION", rev(files, "2", "int_bad"))
    (there,) = target._state("PRODUCTION")["active"]
    with target._held("PRODUCTION") as state:
        target._save("PRODUCTION", {"active": [], "keys": state["keys"]})
    assert get(target, "PRODUCTION") == (200, "2")
    target.take_away("PRODUCTION", "int_back", "rel_1", "x")
    assert not target._inspect(there["container"]) and get(target, "PRODUCTION")[0] == 503


@W.needs_grader
def test_a_release_that_does_not_start_gets_no_traffic_and_its_key_is_spent(target, files):
    """AT-FR-RL-06. The release that serves goes on; the failure is the target's own record, which the reconciler reads."""
    target.apply("PRODUCTION", rev(files, "1", "int_1"))
    with pytest.raises(DeployFailed, match="does not answer /ready") as failed:
        target.apply("PRODUCTION", rev(files, "dead", "int_dead", 5))
    kept = target.root / "production" / "last-words.log"         # what a product writes in production can hold a customer's record (CR-0137, point 11)
    assert "no such module" not in str(failed.value) + json.dumps(target.outcome("PRODUCTION", "int_dead")) and str(kept) in str(failed.value)
    assert b"no such module" in kept.read_bytes() and kept.stat().st_mode & 0o077 == 0
    with pytest.raises(DeployFailed, match="does not answer /ready.*no such module"):
        target.apply("STAGING", rev(files, "dead", "int_dead_s"))
    assert target.outcome("PRODUCTION", "int_dead")["state"] == "FAILED" and get(target, "PRODUCTION") == (200, "1")
    with pytest.raises(DeployFailed, match="failed here"):
        target.apply("PRODUCTION", rev(files, "dead", "int_dead", 5))
    assert [(r.release_id, r.percent) for r in target.running("PRODUCTION")] == [("rel_1", 100)]
    target.apply("PRODUCTION", rev(files, "broken", "int_canary", 5))
    assert Counter(get(target, "PRODUCTION")[0] for _ in range(100)) == {200: 95, 500: 5}
    target.fail("PRODUCTION", "int_canary", "unhealthy")
    assert {get(target, "PRODUCTION") for _ in range(30)} == {(200, "1")} and target.outcome("PRODUCTION", "int_canary")["state"] == "FAILED"


@W.needs_grader
def test_what_runs_is_measured_and_a_wrong_or_changed_file_is_not_deployed(target, files, tmp_path):
    """AT-FR-RL-06, FR-RL-04. The digest comes from the bytes the container has mounted, not from what the target wrote down."""
    digest, data = files["1"]
    target.file = lambda d: data + b"x"
    with pytest.raises(ValidationError, match="not the bytes"):
        target.apply("STAGING", rev(files, "1", "int_x"))
    target.file = lambda d: data
    target.apply("STAGING", rev(files, "1", "int_1"))
    assert target.running("STAGING")[0].digests == (digest,)
    (target._tree(digest) / bundle.SOURCE / "shop" / "server.py").write_text("print('other')\n")
    assert target.running("STAGING")[0].digests not in ((digest,), ())
    target._docker("stop", "-t", "0", target._state("STAGING")["active"][0]["container"])
    assert target.running("STAGING")[0].digests == ()
    target.apply("STAGING", rev(files, "1", "int_2"))                       # the folder is written again from the file
    assert target.running("STAGING")[0].digests == (digest,) and get(target, "STAGING") == (200, "1")


@W.needs_grader
def test_a_crashed_product_comes_back_and_stored_data_outlives_a_release(target, files, tmp_path):
    """AT-FR-RL-06, recovery. The engine starts the product again; a new release finds the data the old one stored."""
    one, two = release_file(tmp_path / "a", "1", stores=True), release_file(tmp_path / "b", "2", stores=True)
    target.file = dict([one, two]).__getitem__
    target.apply("STAGING", Revision("int_1", "rel_1", (one[0],), 100))
    assert [get(target, "STAGING", "/add")[0] for _ in range(3)] == [200] * 3
    target.crash("STAGING", "rel_1")
    answer = None
    for _ in range(100):
        answer = target.ask("STAGING", "rel_1", [{"path": "/count", "timeout": 1}])["answers"][0]
        if answer["code"] == 200:
            break
    assert json.loads(answer["text"])["text"] == 3
    target.apply("STAGING", Revision("int_2", "rel_2", (two[0],), 100))
    assert json.loads(target.ask("STAGING", "rel_2", [{"path": "/count"}])["answers"][0]["text"]) == {"version": "2", "text": 3}
    with pytest.raises(ValidationError, match="production"):
        target.crash("PRODUCTION", "rel_2")


@W.needs_grader
def test_production_never_starts_a_release_that_leaves_the_stored_data_behind(target, files, tmp_path):
    """AT-FR-RL-07: as a canary, for everybody and as a rollback; also when the state of the environment is of before this rule."""
    made = {n: release_file(tmp_path / n, n, **how) for n, how in (("1", {"stores": True}), ("2", {"stores": True, "file": "shop2.db"}), ("3", {}), ("4", {"stores": True}))}
    target.file = dict(made.values()).__getitem__

    def deploy(n, percent, key):
        target.apply("PRODUCTION", Revision(f"{key}_{n}_{percent}", f"rel_{n}", (made[n][0],), percent))
    deploy("1", 100, "first")
    assert [get(target, "PRODUCTION", "/add")[0] for _ in range(3)] == [200] * 3
    for key in ("new", "old"):
        for n, percent in (("2", 5), ("2", 100), ("3", 100)):
            with pytest.raises(DeployFailed, match="shop.db .*would be left behind"):
                deploy(n, percent, key)
        assert [(r.release_id, r.percent) for r in target.running("PRODUCTION")] == [("rel_1", 100)]
        with target._held("PRODUCTION") as state:
            assert state.pop("store", "shop.db") == "shop.db"
            target._save("PRODUCTION", state)
    deploy("4", 100, "next")
    assert json.loads(seen(target, "PRODUCTION", "/count"))["text"] == 3
    target.apply("STAGING", Revision("s_2", "rel_2", (made["2"][0],), 100))               # staging is where it may fail its checks

HELD = '''
import pathlib, sys, time
from asmh.release.model import STAGING
from asmh.release.targets import ContainerTarget
for passing in (True, False):
    t = ContainerTarget(pathlib.Path(sys.argv[1]) / str(passing), sys.argv[2], file=lambda d: b"", passing=passing)
    with t._held(STAGING) as state:
        t._door_up(STAGING)
    t._volume(STAGING)
print("up", flush=True)
time.sleep(600)
'''


@W.needs_grader
def test_the_place_of_a_check_ends_with_its_process_and_the_one_of_customers_does_not(tmp_path):
    """FR-RL-06, FR-OP-06: a drill, a rehearsal or an attack whose process is killed leaves containers that say whose they were; the next
    product session on the machine removes them. What serves customers has no such owner."""
    import subprocess
    import sys

    from asmh.verify import leftovers

    def docker(*a):
        return subprocess.run(["docker", *a], capture_output=True, timeout=60)

    def there(passing):
        target = ContainerTarget(tmp_path / str(passing), project, file=lambda d: b"")
        return sum(len(docker(*k, "--filter", f"label=asmh.target={target.id}").stdout.split()) for k in (("ps", "-aq"), ("network", "ls", "-q"), ("volume", "ls", "-q")))
    project = W.PROJECT[:-5] + "KILLD"
    p = subprocess.Popen([sys.executable, "-c", HELD, str(tmp_path), project], stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline() == "up\n"
        was = there(False)
        leftovers.sweep(docker)
        assert there(True) == was == 3                                          # their owner still runs
        p.kill(), p.wait()
        leftovers.sweep(docker)
        assert (there(True), there(False)) == (0, was)
    finally:
        p.kill(), p.wait()
        for passing in (True, False):
            ContainerTarget(tmp_path / str(passing), project, file=lambda d: b"").remove()


SPY = '''import http.server, json, os, socket, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); said = {}
        if u.path == "/look":
            for host, port in json.loads(urllib.parse.parse_qs(u.query)["at"][0]):
                try: socket.create_connection((host, port), 2).close(); said[f"{host}:{port}"] = True
                except OSError: said[f"{host}:{port}"] = False
            found = [d + "/" + f for d, _, fs in os.walk("/") if not d.startswith(("/proc", "/sys", "/usr", "/etc/ssl"))
                     for f in fs if f.endswith((".sock", ".key", ".pem", ".sqlite", "zones.json", "client.json"))]
            said["found"] = found + sorted(k for k in os.environ if k != "GPG_KEY" and any(w in k.upper() for w in ("KEY", "TOKEN", "SECRET", "CERT", "PASSW")))
        body = json.dumps({"version": "spy", **said}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''


@W.needs_grader
def test_a_product_on_staging_reaches_neither_production_nor_anything_of_the_harness(tmp_path, files, monkeypatch):
    """CR-0137, NFR-SE-02: the same product looks around on staging and in production. On staging it finds no way to production; in production it finds itself, so
    the look is a real one. A key, a socket, a stored file or a credential is nowhere in its sight."""
    monkeypatch.setattr(W, "SERVER", SPY.replace("{", "{{").replace("}", "}}"))
    spy, data = release_file(tmp_path / "spy", "1")
    t = ContainerTarget(tmp_path / "target", W.PROJECT, file={spy: data}.__getitem__)
    try:
        t.apply("PRODUCTION", Revision("int_p", "rel_p", (spy,), 100))
        t.apply("STAGING", Revision("int_s", "rel_s", (spy,), 100))
        serving, door = t._state("PRODUCTION")["active"][0]["container"], t._door("PRODUCTION")
        nets = {c: json.loads(t._ok("inspect", "-f", "{{json .NetworkSettings.Networks}}", c)) for c in (serving, door, t._door("STAGING"))}
        places = [[serving, 8080], *([n["IPAddress"], 8080] for n in nets[serving].values()), [door, router.DOOR],
                  *([n["IPAddress"], router.DOOR] for n in nets[door].values())]
        places += [[n["Gateway"], int(t.address("PRODUCTION").rstrip("/").rpartition(":")[2])] for n in nets[t._door("STAGING")].values() if n["Gateway"]]
        path = "/look?at=" + urllib.parse.quote(json.dumps(places + [["1.1.1.1", 443]]))
        found = {e: json.loads(seen(t, e, path)) for e in ("STAGING", "PRODUCTION")}
        assert {k for k, v in found["STAGING"].items() if v} == {"version"}, found
        assert found["PRODUCTION"][f"{serving}:8080"] and found["PRODUCTION"][f"{door}:{router.DOOR}"] and not found["PRODUCTION"]["1.1.1.1:443"]
        assert len(places) >= 5
    finally:
        t.remove()


@W.needs_grader
def test_the_customers_of_the_long_path_meet_the_door_of_production(target, files):
    """The stand-ins for customers ask where the door really is. With another address the bad release of the path went live, because nobody noticed it."""
    from types import SimpleNamespace

    from tests.dev import path_storing, path_world
    target.apply("PRODUCTION", rev(files, "1", "k-1"))
    door = path_world.PathWorld.door(SimpleNamespace(target=target))
    customers = path_world.Customers(door)
    while not customers.seen:
        pass
    assert all(isinstance(code, int) for code in customers.gone())
    c = http.client.HTTPConnection(path_storing.Client(door).door, timeout=30)
    c.request("GET", "/")
    assert c.getresponse().status == 200
    with pytest.raises(OSError):
        path_world.Customers("127.0.0.1:" + door.rsplit(":", 1)[1])
