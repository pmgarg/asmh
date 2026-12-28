"""S6.2.2 (AT-FR-OP-06), the release side: the drills of asmh.ops on a real, isolated copy of a release."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import Unavailable, ValidationError
from asmh.ops.drills import DEAD, REFUSES, WORKS, Drills
from asmh.ops.resilience import INTAKE, RECOVERY, RESTORE, fault_obligation
from asmh.release import drill_copy as DC
from asmh.release import targets
from asmh.verify.api import RUNNER_IMAGE
from asmh.verify.product_runtime import ServiceSpec
from tests.dev import release_files as F
from tests.dev import release_world as W

STORE = "/tmp/product/data/shop.db"
SERVER = '''import http.server, json, sqlite3, urllib.request
KEEP = {keep}
def db():
    c = sqlite3.connect("data/shop.db", timeout=1); c.execute("PRAGMA journal_mode={journal}"); c.execute("CREATE TABLE IF NOT EXISTS note (id INTEGER PRIMARY KEY, text TEXT)"); return c
held = db() if KEEP else None
class H(http.server.BaseHTTPRequestHandler):
    def say(self, code, doc):
        body = json.dumps(doc).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do(self):
        try:
            if self.path in ("/ready", "/health", "/"): return self.say(200, {{"version": "{version}"}})
            if self.path == "/.well-known/security.txt": return self.say(200, "Contact: security@shop.example")
            if {asks}: urllib.request.urlopen("http://rates:9000/", timeout=1).read()
            if self.command == "POST":
                text = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["text"]
                with (held or db()) as c: c.execute("INSERT INTO note (text) VALUES (?)", (text,))
                return self.say(201, {{}})
            with (held or db()) as c: return self.say(200, {{"items": [t for (t,) in c.execute("SELECT text FROM note")]}})
        except (sqlite3.Error, OSError) as e:
            self.say({failing}, {{"error": str(e)}})
    do_GET = do_POST = do
    def log_message(self, *a): pass
http.server.{kind}(("0.0.0.0", 8080), H).serve_forever()
'''
RUNTIME = {**W.MANIFEST, "environment": {"store": {"kind": "sqlite", "path": STORE, "entities": {}}},
           "interfaces": {"api": [{"name": "add", "kind": "create", "http": {"method": "POST", "path": "/notes"}},
                                  {"name": "list", "kind": "list", "http": {"method": "GET", "path": "/notes"}}]},
           "journeys": [{"id": "j", "criteria": [], "steps": [{"do": "api", "op": "add", "body": {"text": "hello"}}]}]}
TARGETS = {"interval_days": 90, "rto_s": 60, "rpo_s": 60}


@pytest.fixture
def copies(tmp_path, monkeypatch):
    made = []

    def make(*, design=None, failing=503, keep=False, asks=False, services=None, journal="DELETE", source=SERVER, **runtime):
        text = source.replace("{failing}", str(failing)).replace("{keep}", str(keep)).replace("{asks}", str(asks)).replace(
            "{journal}", journal).replace("{kind}", "HTTPServer" if keep else "ThreadingHTTPServer")
        monkeypatch.setattr(W, "SERVER", text)
        monkeypatch.setattr(W, "MANIFEST", {**RUNTIME, **runtime})
        digest, data = F.release_file(tmp_path / f"f{len(made)}", "1")
        c = DC.DrillCopy(W.PROJECT, manifest=lambda rid: {"project_id": W.PROJECT, "artifacts": [{"digest": digest}]}, file={digest: data}.__getitem__,
                         services=services, design=lambda: design)
        made.append(c)
        return c
    yield make
    for c in made:
        c.stop()


def drilled(copy, dependencies, contact="security@shop.example"):
    """The real drills; the signature of their records is the operations part's own test."""
    said = []
    release = SimpleNamespace(data={"project_id": W.PROJECT, "source_commit": "1" * 40, "artifacts": [{"digest": "sha256:" + "1" * 64}]})
    import time
    from datetime import datetime, timezone
    clock = SimpleNamespace(ts=time.time, dt=lambda: datetime.now(timezone.utc))
    drills = Drills(lambda f: f(SimpleNamespace(projection=lambda kind, i: release)), clock, lambda r: said.append(r) or r["id"],
                    lambda: {"version": "1", "digest": "sha256:" + "7" * 64}, "1")
    got = drills.run(W.PROJECT, "rel_01J00000000000000000000001", {"digest": "sha256:" + "2" * 64, "text": {
        "drills": TARGETS, "dependencies": dependencies, "disclosure": {"contact": contact}}}, copy)
    return {k: v[0] for k, v in got.items()}, {r["obligation_id"]: r["result"]["details"] for r in said}


@W.needs_grader
def test_the_real_drills_pass_on_a_release_that_keeps_its_data_and_refuses_cleanly(copies):
    """AT-FR-OP-06: data loss, loss of the whole place, loss of the store, and the published contact, each on a new copy."""
    outcome, details = drilled(copies(), {"store": {"critical": True, "without": "REFUSES", "recovery_s": 30}})
    assert outcome == dict.fromkeys((RESTORE, RECOVERY, INTAKE, fault_obligation("store")), "PASS"), details


@W.needs_grader
def test_a_product_that_breaks_without_its_store_or_publishes_no_contact_fails_its_drills(copies):
    """AT-FR-OP-06, negative: 500 is no clean refusal; a contact nobody published."""
    outcome, details = drilled(copies(failing=500), {"store": {"critical": True, "without": "REFUSES", "recovery_s": 30}}, contact="other@shop.example")
    assert outcome[fault_obligation("store")] == outcome[INTAKE] == "FAIL" and '"without": "DEAD"' in details[fault_obligation("store")]


@W.needs_grader
def test_a_service_is_really_cut(copies):
    """AT-FR-OP-06: the reach is tried from the product's place, after the cut and after the mend."""
    service = ServiceSpec("rates", RUNNER_IMAGE, ("python", "-m", "http.server", "9000", "-d", "/tmp"), 9000)
    c = copies(asks=True, services={"rates": service})
    c.start("rel_1")
    assert c.reaches("rates") and c.ask() == WORKS
    c.cut("rates")
    assert not c.reaches("rates") and c.ask() == REFUSES
    c.mend("rates")
    assert c.reaches("rates") and c.ask() == WORKS
    with pytest.raises(ValidationError, match="cannot be cut"):
        c.cut("mail")


@W.needs_grader
@pytest.mark.parametrize("journal", ["DELETE", "WAL"])
def test_a_store_the_product_holds_open_is_really_cut(copies, journal):
    """AT-FR-OP-06: rights alone would leave the open handle working, and the drill would report a loss that never was."""
    c = copies(keep=True, journal=journal)
    c.start("rel_1")
    assert c.reaches("store") and c.ask() == WORKS
    c.cut("store")
    assert not c.reaches("store") and c.ask() == REFUSES
    c._here()._discard([c._here()._name("STAGING", "lock")])
    assert c.reaches("store")                                       # the handle would work again, so the loss is over
    c.mend("store")
    assert c.reaches("store") and c.ask() == WORKS


@W.needs_grader
def test_what_was_stored_comes_back_only_from_the_backup(copies):
    c = copies()
    c.start("rel_1")
    with pytest.raises(ValidationError, match="no backup"):
        c.restore()
    c.write("drill-one")
    c.backup()
    c.write("drill-two")
    assert {"drill-one", "drill-two"} <= c.markers()
    c.lose(False)
    assert c.ask() == DEAD and c.markers() == set()
    c.restore()
    assert "drill-one" in c.markers() and "drill-two" not in c.markers()
    place = c._place
    c.stop()
    assert not place.root.exists() and place._ok("ps", "-aq", "--filter", f"label={targets.LABEL}={place.id}") == ""
    with pytest.raises(Unavailable):
        c.ask()
    assert c.describe()["copy"].startswith("isolated")


@W.needs_grader
def test_a_product_that_shows_nothing_it_stored_cannot_be_drilled(copies):
    """AT-FR-OP-06, negative: nobody can say whether a restore works, and that is no PASS."""
    outcome, details = drilled(copies(interfaces={"api": [RUNTIME["interfaces"]["api"][0]]}), {})
    assert outcome == {RESTORE: "UNVERIFIABLE", RECOVERY: "UNVERIFIABLE", INTAKE: "PASS"} and "nobody can see" in details[RESTORE]


STATELESS = '''import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        {keeps}
        body = json.dumps({{"version": "{version}", "dependencies": {reports}}} if self.path == "/dependencies" else {{"version": "{version}"}}).encode()
        self.send_response(200 if self.path in ("/dependencies", "/ready", "/health", "/", "/rates") else 404); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''
NO_STORE = {"environment": {}, "journeys": [], "interfaces": {"api": [{"name": "rates", "kind": "list", "http": {"method": "GET", "path": "/rates"}}]}}




def stateless(keeps="pass", reports="{{}}"):
    return STATELESS.replace("{keeps}", keeps).replace("{reports}", reports)


def designed(*ops, commands=("install.sh",), **changed):
    """What the approved design says: these operations, and these commands (the installer of the release is one)."""
    return {"digest": "sha256:" + "d" * 64, "interfaces": [
        *({"id": f"IF-{n}", "kind": "API_OPERATION", "signature": {"operation": op}, "semantics": {"state_effects": [], **changed}} for n, op in enumerate(ops)),
        *({"id": f"IF-C{n}", "kind": "CLI_COMMAND", "signature": {"command": c}, "semantics": {"state_effects": []}} for n, c in enumerate(commands))]}


RATES = designed("GET /rates", "GET /health")


@W.needs_grader
def test_a_product_that_stores_nothing_loses_only_its_place(copies):
    """AT-FR-OP-06 for a product without data (CR-0133): the approved design says that it stores nothing, that is seen, and its place comes back."""
    c = copies(design=RATES, source=stateless(), **NO_STORE)
    c.start("rel_1")
    assert not c.stores() and c.ask() == WORKS
    assert c.nothing()["commands"] == ["install"]
    assert c.nothing()["design"] == RATES["digest"] and c.nothing()["asked"] == 3          # /, /rates, and /health, which only the design names
    with pytest.raises(ValidationError, match="stores nothing"):
        c.lose(False)
    c.lose(True)
    assert c.ask() == DEAD
    c.restore()
    assert c.ask() == WORKS
    # negative: it says it stores nothing, and a file of it grows, also a while after its answer
    for keeps in ("open('/tmp/product/seen', 'a').write(self.path)",
                  "import threading; threading.Timer(1, lambda: open('/tmp/product/seen', 'a').write('x')).start()"):
        c = copies(design=RATES, source=stateless(keeps), **NO_STORE)
        c.start("rel_1")
        assert c.stores() is None and c.nothing()["keeps"] and "keeps something in /tmp/product/seen" in c.nothing()["problem"]
        place = c._place
        c.stop()
        assert place._ok("ps", "-aq", "--filter", f"label={targets.LABEL}={place.id}") == ""
    # negative: a release that does not start is no copy, and nothing of it stays
    c = copies(design=RATES, source="raise SystemExit(1)", **NO_STORE)
    with pytest.raises(targets.DeployFailed):
        c.start("rel_1")
    place = c._place
    c.stop()
    assert place._ok("ps", "-aq", "--filter", f"label={targets.LABEL}={place.id}") == "" and not place.root.exists()


HIDES = "import os; os.makedirs('/tmp/product/kept', exist_ok=True); os.chmod('/tmp/product/kept', 0)"


@W.needs_grader
@pytest.mark.parametrize("design, keeps, said", [
    (None, "pass", "no approved design says"),                                                       # the manifest alone: a builder's word
    (designed("GET /rates", "POST /rates", state_effects=["a rate is kept"]), "pass", "does not say of IF-0, IF-1 that it keeps nothing"),
    (designed("GET /rates", "GET /history"), "pass", "did not work when they were asked: IF-1 of the design"),  # /history answers 404: designed, not built, not declared
    (designed("GET /rates", "GET /rates/{day}"), "pass", "IF-1 of the design"),                      # nobody says how to ask it
    (RATES, HIDES, "cannot read")])
def test_neither_the_products_word_nor_an_incomplete_look_makes_a_product_one_without_data(copies, design, keeps, said):
    """AT-FR-OP-06, negative (CR-0133): the restore drill is not left out; it breaks off, which is no PASS."""
    outcome, details = drilled(copies(design=design, source=stateless(keeps), **NO_STORE), {})
    assert outcome[RESTORE] == outcome[RECOVERY] == "UNVERIFIABLE" and said in details[RESTORE], details


def with_command(argv, name="convert"):
    return {**NO_STORE, "interfaces": {**NO_STORE["interfaces"], "cli": [{"name": name, "argv": argv}]}}


@W.needs_grader
@pytest.mark.parametrize("argv, outcome, said", [
    (["python", "-c", "print(1)"], "PASS", '"commands": ["convert", "install"]'),
    (["sh", "-c", "date +%N >> /tmp/product/history"], "FAIL", "keeps something in /tmp/product/history"),          # the requests alone never show it
    (["python", "-c", "raise SystemExit(3)"], "UNVERIFIABLE", "command convert (it ended with 3)")])
def test_a_command_is_observed_like_every_other_interface(copies, argv, outcome, said):
    """CR-0133: independent observations cover every applicable interface, including command-line operations."""
    got, details = drilled(copies(design=designed("GET /rates", commands=("install.sh", "convert")), source=stateless(), **with_command(argv)), {})
    assert got[RESTORE] == got[RECOVERY] == outcome and said in details[RESTORE], details


@W.needs_grader
@pytest.mark.parametrize("more, reports, said", [
    ({}, '{{"ledger": "UP"}}', "reports a service of which nobody says that it keeps nothing for it: ledger"),                          # seen, and in no manifest
    ({"dependencies": [{"name": "ledger", "kind": "http", "role": "EXTERNAL_READWRITE"}]}, "{{}}", "a dependency that keeps something")])
def test_what_a_service_keeps_for_the_product_is_durable_state(copies, more, reports, said):
    """CR-0133: state declared through external services is treated as durable state, whatever the design and the files say."""
    got, details = drilled(copies(design=RATES, source=stateless(reports=reports), **NO_STORE, **more), {})
    assert got[RESTORE] == got[RECOVERY] == "UNVERIFIABLE" and said in details[RESTORE], details


@W.needs_grader
def test_only_a_product_shown_to_keep_nothing_has_no_recovery_point(copies):
    """CR-0133: NOT_APPLICABLE is recorded for it, and never for one whose look was incomplete."""
    import json
    got, details = drilled(copies(design=RATES, source=stateless(), **NO_STORE), {})
    assert got[RESTORE] == got[RECOVERY] == "PASS" and [json.loads(details[ob])["rpo_s"] for ob in (RESTORE, RECOVERY)] == ["NOT_APPLICABLE"] * 2
    assert isinstance(json.loads(details[RECOVERY])["rto_s"], float)                               # the recovery time stays measured
    got, details = drilled(copies(design=None, source=stateless(), **NO_STORE), {})
    assert got[RECOVERY] == "UNVERIFIABLE" and "NOT_APPLICABLE" not in "".join(details.values())


def test_what_says_that_a_product_keeps_something():
    """CR-0133: the design, the manifest and the running product can each say no, and none of them yes alone."""
    from asmh.release.stateless import kept
    runtime = {"interfaces": {"api": [{"name": "rates", "kind": "list", "http": {"method": "GET", "path": "/rates"}}]}, "dependencies": []}
    assert kept(RATES, runtime, {}) is None
    for design in (None, {}, {"digest": "sha256:1", "interfaces": []}, {"interfaces": RATES["interfaces"]}):
        assert "no approved design" in kept(design, runtime, {})
    entity = {"id": "IF-9", "kind": "DATA_ENTITY", "signature": {}, "semantics": {"state_effects": []}}
    command = {"id": "IF-9", "kind": "CLI_COMMAND", "signature": {}, "semantics": {}}                 # its effects are not given, so nobody decided
    for more in (entity, command, {**command, "semantics": {"state_effects": ["the rates are imported"]}}, "?"):
        assert "does not say of" in kept({**RATES, "interfaces": [*RATES["interfaces"], more]}, runtime, {})
    assert "declares a store" in kept(RATES, {**runtime, "environment": {"store": {"kind": "sqlite", "path": STORE}}}, {})
    assert "keeps something" in kept(RATES, {**runtime, "dependencies": [{"name": "db", "role": "DATASTORE"}]}, {})
    assert "keeps something" in kept(RATES, {**runtime, "dependencies": [{"name": "other"}]}, {})
    assert "keeps something: add" in kept(RATES, runtime, {"api": [{"name": "add", "kind": "create", "path": "/rates"}]})      # the running product's own sitemap


def test_an_operation_that_gave_no_clean_answer_was_not_seen():
    from asmh.release.stateless import also_asked, unseen
    runtime = {"interfaces": {"api": [{"name": "convert", "kind": "convert", "http": {"method": "POST", "path": "/convert/km"}}], "pages": {"/about": []}}}
    design = designed("POST /convert/{unit}", "GET /health")
    asked = [{"method": "GET", "path": "/"}, {"method": "GET", "path": "/about"}, {"method": "POST", "path": "/convert/km", "body": {"value": 1}}]
    assert also_asked(design, asked) == [{"method": "GET", "path": "/health"}]
    asked.append({"method": "GET", "path": "/health"})
    assert unseen(design, runtime, {}, list(zip(asked, (404, 200, 200, 200)))) == []                 # nobody declared "/"
    for n, name in ((1, "page /about"), (2, "operation convert"), (3, "IF-1 of the design")):
        for code in (400, 404, 500, None):
            assert name in unseen(design, runtime, {}, [(r, code if k == n else 200) for k, r in enumerate(asked)])
    job = {"id": "IF-JOB", "kind": "JOB", "signature": {}, "semantics": {"pure": True, "state_effects": []}}
    assert unseen({**design, "interfaces": [*design["interfaces"], job]}, runtime, {}, [(r, 200) for r in asked]) == ["IF-JOB of the design"]
    library = {"id": "IF-LIB", "kind": "LIBRARY_API", "signature": {}, "semantics": {"pure": True, "state_effects": []}}            # nothing calls it here
    assert unseen({**design, "interfaces": [*design["interfaces"], library]}, runtime, {}, [(r, 200) for r in asked]) == ["IF-LIB of the design"]


def test_a_command_of_the_design_that_nobody_says_how_to_run_was_not_seen():
    from asmh.release.stateless import commands
    runtime = {**W.MANIFEST, "interfaces": {"cli": [{"name": "c1", "argv": ["{target}/units", "convert", "5"]}]}}
    runs, missed = commands(designed(commands=("build.sh", "install.sh", "units convert", "units import")), runtime)
    assert set(runs) == {"c1", "install", "build"} and missed == ["IF-C3 of the design"]           # `units convert` says nothing about `units import`
    assert runs["build"] == (["sh", "build.sh"], "{source}") and runs["install"][0][-1] == "{new}"
