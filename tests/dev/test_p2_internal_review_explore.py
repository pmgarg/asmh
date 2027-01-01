"""Phase 2 exploration on CORRECT products that are not the sample product (FR-VR-34, FR-VR-38): forms with many fields, pages with
any name, paged lists, answers that are meant to change. Each class has its negative side: a real leak is still refused, real data
loss and real nondeterminism are still found. The products are small programs behind the same ``act()`` contract; the Docker tests
run the repository's sample product and a real C++ command."""
from __future__ import annotations

import copy
import itertools
import json
import shutil
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore, ValidationError
from asmh.verify import journeys as J
from asmh.verify import explorer_job as X
from asmh.verify.explorer_job import ExplorationJob, input_problems, job_inputs
from asmh.verify.native_explorer import NativeExploration, native_inputs, with_design
from asmh.verify.phase2_product import Phase2Product
from asmh.verify.regression_scenarios import _Entry, native_scenario, replay, replay_native, scenario_from_ticket
from asmh.verify.service import freeze
from tests.dev import test_cli_product as CLI
from tests.dev import test_integration_controller as TIC
from tests.dev import test_p2_product_defects as PD
from tests.dev import test_product_validation as TPV
from tests.dev.test_integration_worker import job, worker
from tests.dev.test_product_runtime import needs_grader
from asmh.verify.protected_store import CONTROLLER

sys.path.insert(0, str(Path(__file__).resolve().parent))

V1 = "1" * 40
NAMES = ("store", "tests", "code", "state", "journey", "examples", "defects", "source", "context", "check")


@pytest.fixture
def sq(tmp_path):
    s = SqliteStateStore(tmp_path / "p.db")
    yield s
    s.close()


def renamed(x, old, new):
    return json.loads(json.dumps(x).replace(f'"{old}"', f'"{new}"'))


class Notes:
    """A correct product: one form (page "notes"), a create and a list operation, a durable store. ``strict``: odd text is refused.
    ``page``: how many records the list shows, the oldest or the newest. ``drop`` / ``volatile``: the two real defects of a store."""

    def __init__(self, fields, strict=False, page=None, newest=False, db=True, one=False, drop=lambda body: False, volatile=False):
        self.fields, self.strict, self.page, self.newest, self.has_db, self.one = list(fields), strict, page, newest, db, one
        self.drop, self.volatile, self.rows, self.n, self.seen = drop, volatile, {}, 0, []
        ops = [{"name": "create_note", "kind": "create", "entity": "note", "required": self.fields},
               {"name": "list_notes", "kind": "list", "entity": "note", "required": []}]
        if one:
            ops.append({"name": "get_note", "kind": "get", "entity": "note", "required": ["id"],
                        "http": {"method": "GET", "path": "/notes/{id}"}})
        self.surfaces = {"pages": {"notes": ["add"]}, "page_views": {"notes": "note"}, "channels": ["API", "BROWSER"], "api": ops}

    def shown(self):
        ids = sorted(self.rows, reverse=self.newest)
        return ids if self.page is None else ids[:self.page]

    def act(self, a):
        self.seen.append(a)
        op, b = a["op"], a.get("body") or {}
        if op == "sitemap":
            return {"api": [], "pages": []}
        if op == "restart" and self.volatile:
            self.rows = {}
        if op == "page":
            return {"status": "PASS", "controls": [{"id": "add", "op": "create_note", "fields": self.fields}], "rows": self.shown()}
        if op == "db":
            return {"status": "PASS", "rows": sorted(self.rows), "records": copy.deepcopy(self.rows)} if self.has_db else \
                {"status": "FAIL", "error": "no readable durable store declared for this entity"}
        if op == "click":
            r = self.act({"op": "api", "name": "create_note", "body": b})
            return {"status": r["status"], "network": [{"op": "create_note", "code": r["code"]}], "response": r}
        if op != "api":
            return {"status": "PASS"}
        if a["name"] == "get_note":
            r = self.rows.get(b.get("id"))
            return {"code": 404, "error": "no such note"} if r is None else {"code": 200, "record": dict(r, id=b["id"])}
        if a["name"] == "list_notes":
            return {"status": "PASS", "code": 200, "items": self.shown(), "records": {i: dict(self.rows[i], id=i) for i in self.shown()}}
        v = [str(b.get(f) or "").strip() for f in self.fields]
        if not all(v) or self.strict and any(len(x) > 200 or not x.isascii() or "<" in x or x == "null" for x in v):
            return {"status": "FAIL", "code": 400}
        self.n += 1
        if not self.drop(b):
            self.rows[f"{self.n:04d}"] = dict(b)
        return {"status": "PASS", "code": 201, "id": f"{self.n:04d}"}

    def explore(self, **kw):
        return ExplorationJob(self.act, self.surfaces, **kw).run()


FIELDS = ("name", "email", "phone", "street", "city", "country", "note", "company", "title", "website", "job", "tag")


def session(store, monkeypatch, *, spec=TPV.RPV.SAMPLE_PRODUCT, manifest=TPV.SIM_MANIFEST, act=None):
    """One session of the composed phase 2 service on the simulated product (``act``: wraps the product's own)."""
    def run(snapshot, m, packaged, extend=None):
        p = TPV.RPV.SimProduct(spec, set(), packaged=packaged)
        do = p.act if act is None else act(p.act)
        obs = J.validate(m, do)
        if extend is not None:
            extend(obs, do, m)
        return obs, J.derive_product_verdict(obs, m), TPV.SEP, "art:v1", []
    monkeypatch.setattr(PD, "sim", lambda *a, **k: run)
    p = PD.world(store)
    return PD.service(p, {}, manifest=manifest).validate(TPV.Snap(V1), "INCREMENT", PD.REQV, environment=PD.ENV)


# ------------------------------------------------------------------ P2B-02: a page name is the product's word, not an input field
@pytest.mark.parametrize("page", NAMES)
def test_a_page_may_have_any_name(page):
    s = job_inputs(renamed(TPV.SIM_MANIFEST, "expenses", page))
    s["page_views"] = {page: "expense"}
    assert page in s["pages"] and input_problems(s) == []
    r = ExplorationJob(TPV.RPV.SimProduct(TPV.RPV.SAMPLE_PRODUCT, set()).act, s).run()
    assert r["profile"] == "product_explorer"


def test_a_product_with_a_page_called_store_passes_its_session(sq, monkeypatch):
    s = session(sq, monkeypatch, spec=renamed(TPV.RPV.SAMPLE_PRODUCT, "expenses", "store"),
                manifest=renamed(TPV.SIM_MANIFEST, "expenses", "store"))
    assert s.verdict == "PASS", s.record["reasons"]


@pytest.mark.parametrize("leak", [
    {"pages": {"store": {"expected": ["add"]}}}, {"pages": {"store": [{"id": "add", "expected": 3}]}}, {"pages": {"store": "add"}},
    {"pages": ["store"]}, {"page_views": {"store": {"entity": "x", "examples": []}}}, {"page_views": {"store": ["code"]}},
    {"page_views": [{"tests": []}]}, {"tests": {}}, {"code": "x"}, {"store": {}},
    {"api": [{"name": "o", "required": [{"expected": 1}]}]}, {"api": [{"name": "o", "http": {"path": "/", "source": "x"}}]},
    {"api": [{"name": "o", "defects": []}]}, {"api": [{"name": "o", "kind": {"code": "def f(): ..."}}]}])
def test_a_real_leak_is_still_refused(leak):
    s = {"pages": {}, "page_views": {}, "api": [], "channels": ["API"], **leak}
    assert input_problems(s)
    with pytest.raises(ValidationError):
        ExplorationJob(lambda a: {}, s)


def test_a_refused_job_input_is_an_unverifiable_session_with_its_reason(sq, monkeypatch):
    from asmh.verify import phase2_product
    monkeypatch.setattr(phase2_product, "job_inputs", lambda m: dict(job_inputs(m), tests=[]))
    s = session(sq, monkeypatch)
    assert s.verdict == "UNVERIFIABLE" and any("job input refused" in r and "tests" in r for r in s.record["reasons"]), s.record["reasons"]


class Faulty:
    """A product validation that fails for one candidate and says "no manifest yet" for the others."""
    def __init__(self, bad, error):
        self.bad, self.error, self.asked = bad, error, []

    def runtime_interfaces(self, pid):
        return ["UI_VIEW"]

    def manifest_ready(self, pid):
        return True, ""

    def validate_merge_tree(self, pid, host, *, tree, target_revision, candidate, again=False):
        self.asked.append(candidate)
        if candidate == self.bad:
            raise self.error
        from asmh.core.api import Unavailable
        raise Unavailable("the environment is not known")


@needs_grader
@pytest.mark.parametrize("error", [ValidationError("job input refused"), RuntimeError("a fault nobody foresaw"),
                                   OSError("no space left on device")])
def test_one_merge_requests_error_does_not_take_the_turn_of_the_later_ones(tmp_path, monkeypatch, error):
    w = TIC.World(tmp_path)
    reqs = []
    for n, change in (("a", TIC.A), ("b", TIC.B)):
        t = TIC.task()
        c = w.repo.commit(n, change)
        reqs.append((w.request(t, c, n), c))
        w.facts.ok(t, c)
    reqs.sort()                                                                            # the order the worker drives them in
    wk = worker(w, job_of=job)
    wk.product = Faulty(reqs[0][1], error)
    if not isinstance(error, OSError):
        out = wk.work(TIC.PRJ)
        assert [a["action"] for a in out] == ["WAITING", "WAITING"] and str(error) in out[0]["reason"], out
        assert wk._counted(out[0])                                                         # the wait bound asks the owner in the end
    else:
        with pytest.raises(OSError, match="no space left on device"):                       # an outage stays one, after everybody's turn
            wk.work(TIC.PRJ)
    assert wk.product.asked == [c for _mr, c in reqs]


# ------------------------------------------------------------------ P2B-01: the budget follows the planned work
@pytest.mark.parametrize("strict", [True, False])
@pytest.mark.parametrize("n", [1, 2, 8, 12])
def test_a_correct_product_with_a_normal_form_completes(n, strict):
    p = Notes(FIELDS[:n], strict)
    r = p.explore()
    assert r["findings"] == [] and r["complete"] and r["incomplete"] == "", (r["incomplete"], r["findings"])
    assert r["adaptive_actions"] <= r["adaptive_planned"] == r["adaptive_budget"]
    assert sum(a["op"] == "restart" for a in p.seen) <= 6                       # one a surface, not one a write: restarts cost seconds
    given = {json.dumps(a["body"], sort_keys=True) for a in p.seen if a["op"] == "click" and a.get("body")}
    assert {json.dumps(b, sort_keys=True) for b in X.boundary_bodies(list(FIELDS[:n]))} <= given          # and nothing is left out


def test_a_large_product_completes_too():
    """Ten forms with eight fields each and their operations: about a thousand inputs."""
    class Many:
        parts = {f"p{i}": Notes(FIELDS[:8]) for i in range(10)}

        def act(self, a):
            for k in ("page", "control", "name"):
                if str(a.get(k) or "").partition("-")[0] in self.parts:
                    p, _, rest = a[k].partition("-")
                    o = copy.deepcopy(self.parts[p].act(dict(a, **{k: rest})))
                    for c in o.get("controls") or []:
                        c.update(id=f"{p}-{c['id']}", op=f"{p}-{c['op']}")
                    return o
            return self.parts[a["entity"].partition("-")[0]].act(dict(a, entity="note")) if a["op"] == "db" else \
                {"api": [], "pages": []} if a["op"] == "sitemap" else {"status": "PASS"}
    m, s = Many(), {"pages": {}, "page_views": {}, "channels": ["API", "BROWSER"], "api": []}
    for k, p in m.parts.items():
        s["pages"][f"{k}-notes"], s["page_views"][f"{k}-notes"] = [f"{k}-add"], f"{k}-note"
        s["api"] += [dict(o, name=f"{k}-{o['name']}", entity=f"{k}-note") for o in p.surfaces["api"]]
    r = ExplorationJob(m.act, s).run()
    assert r["complete"] and not r["incomplete"] and r["findings"] == [], (r["incomplete"], r["findings"][:2])


def test_a_spent_budget_is_named_with_the_planned_and_spent_actions(monkeypatch):
    r = Notes(FIELDS[:8]).explore(budget=60)
    assert not r["complete"] and f"{r['adaptive_actions']} of {r['adaptive_planned']} planned actions done" in r["incomplete"], r["incomplete"]
    monkeypatch.setattr(X, "ADAPTIVE_MAX_ACTIONS", 30)                         # the hard cap holds, whatever is planned
    r = Notes(FIELDS[:8]).explore()
    assert r["adaptive_actions"] == 30 and "30 allowed" in r["incomplete"] and not r["complete"]


def test_a_session_whose_budget_is_spent_says_so(sq, monkeypatch):
    monkeypatch.setattr(X, "ADAPTIVE_MAX_ACTIONS", 5)
    s = session(sq, monkeypatch)
    assert s.verdict == "UNVERIFIABLE" and any("5 of" in r and "planned actions" in r and "5 allowed" in r for r in s.record["reasons"])
    assert "exploration: MISSING" not in s.record["reasons"]


def test_a_surface_that_keeps_crashing_does_not_cost_a_start_per_input():
    class Crashing(Notes):
        def act(self, a):
            return {"status": "DOWN", "crash": True} if a["op"] == "click" and (a.get("body") or {}).get("email") != "synthetic-email" \
                and a.get("body") else super().act(a)
    p = Crashing(FIELDS[:8])
    r = p.explore()
    assert "CRASH" in {f["class"] for f in r["findings"]} and sum(a["op"] == "start" for a in p.seen) <= X.MAX_CRASHES + 2


@pytest.mark.parametrize("many", [
    {"cli": [{"name": f"c{i}"} for i in range(30)], "library": [], "channels": ["CLI"]},
    {"cli": [], "library": [{"name": f"f{i}", "params": ["string", "double", "int64"]} for i in range(30)], "channels": ["TEST_HOST"]}])
def test_a_native_product_with_many_commands_or_functions_completes(many):
    ok = lambda a: {"status": "PASS", "exit_code": 0, "stdout_digest": "d", "outcome": "RETURNED", "result": 1}  # noqa: E731
    r = NativeExploration(ok, many).run()
    assert r["complete"] and r["incomplete"] == "" and r["actions"] == r["planned_actions"] > 600
    r = NativeExploration(ok, many, budget=100).run()
    assert not r["complete"] and f"100 of {r['planned_actions']} planned actions done" in r["incomplete"]


def real(tmp, extra=(), page=0, volatile=False):
    """The repository's sample product with more text fields in its form, and with a list of the newest ``page`` records."""
    repo = tmp / "repo"
    shutil.copytree(TPV.SAMPLE / "repo", repo)
    m, extra = TPV.real_manifest(), list(extra)

    def sub(f, *pairs):
        t = (repo / f).read_text()
        for a, b in pairs:
            assert a in t, (f, a)
            t = t.replace(a, b)
        (repo / f).write_text(t)
    if extra:
        names = ["amount", "payer", *extra]
        sub("expenses_app/logic.py", ('"required": ["amount", "payer"]', '"required": ' + json.dumps(names)),
            ('        return "payer is required"\n', '        return "payer is required"\n    if any(not isinstance(body.get(k), str) or not '
             f'body[k].strip() for k in {extra!r}):\n        return "a field is required"\n'),
            ('body["payer"].strip())', f'body["payer"].strip(), {{k: body[k].strip() for k in {extra!r}}})'))
        sub("expenses_app/store.py",
            ("status TEXT NOT NULL DEFAULT 'SUBMITTED')", "status TEXT NOT NULL DEFAULT 'SUBMITTED'" + "".join(f", {k} TEXT" for k in extra) + ")"),
            ("def create(self, amount: float, payer: str)", "def create(self, amount: float, payer: str, more: dict)"),
            ('(amount, payer) VALUES (?, ?)", (amount, payer)',
             f'(amount, payer, {", ".join(extra)}) VALUES (?, ?{", ?" * len(extra)})", (amount, payer, *more.values())'),
            ('"payer": payer, "status": "SUBMITTED"}', '"payer": payer, "status": "SUBMITTED", **more}'),
            ("SELECT id, amount, payer, status FROM", f"SELECT id, amount, payer, status, {', '.join(extra)} FROM"),
            ('"status": s} for i, a, p, s in rows', f'"status": s, **dict(zip({extra!r}, x))}} for i, a, p, s, *x in rows'))
        sub("expenses_app/templates/index.html",
            ('<input name="payer">', '<input name="payer">' + "".join(f' <input name="{k}">' for k in extra)))
        m["interfaces"]["api"][0]["required"] = names
        m["journeys"][0]["steps"][0]["body"].update({k: "x" for k in extra})
    if page:
        sub("expenses_app/store.py", ("FROM expense ORDER BY id", f"FROM expense ORDER BY id DESC LIMIT {page}"))
    if volatile:
        f, old, new = TPV.UI_SEEDED["state_lost_on_restart"]
        sub(f, (old, new))
    for c in (("init", "-q"), ("add", "-A"), ("-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "x")):
        TPV.git(repo, *c)
    return freeze(repo, TPV.git(repo, "rev-parse", "HEAD"), tmp / "snap"), m


def real_session(tmp, monkeypatch, **kw):
    """(session, its evidence bundle) of the real sandbox and browser with the phase 2 part; no scenario record store."""
    snap, m = real(tmp, **kw)
    monkeypatch.setattr(TPV, "real_manifest", lambda: m)
    s, p2 = TPV.real_service(), Phase2Product(None, TPV.CLOCK)
    p2.withdrawn, p2._replays, p2.propose = (lambda pid: []), (lambda *a: {}), (lambda *a: [])
    s.phase2 = p2
    r = s.validate(snap, "INCREMENT", TPV.REQV, environment=TPV.ENV)
    return r, s.store.get(CONTROLLER, "evidence", r.record["evidence_digest"], purpose="t")


@needs_grader
def test_the_real_product_with_a_form_of_eight_fields_passes(tmp_path, monkeypatch):
    s, ev = real_session(tmp_path, monkeypatch, extra=("category", "note", "city", "street", "company", "title"))
    assert s.verdict == "PASS", s.record["reasons"]
    assert ev["exploration"]["job"]["incomplete"] == "" and ev["exploration"]["job"]["actions"] > 90


# ------------------------------------------------------------------ P2B-03: a list is not the store
def classes(r):
    return {(f["class"], f["where"]) for f in r["findings"]}


PAGED = [dict(page=n, newest=new, **v) for n in (1, 3, 10, 20) for new in (True, False)
         for v in ({}, {"db": False}, {"db": False, "one": True})]


@pytest.mark.parametrize("kw", PAGED, ids=lambda k: "-".join(f"{a}{b}" for a, b in k.items()))
def test_a_correct_product_with_a_paged_list_has_no_finding(kw):
    """With a readable store, with an operation that reads one record, and with neither: a full page proves nothing."""
    r = Notes(FIELDS[:4], **kw).explore()
    assert r["findings"] == [] and r["complete"], (classes(r), r["incomplete"])


@pytest.mark.parametrize("kw", [{}, {"db": False}, {"db": False, "one": True}, {"page": 10, "newest": True}, {"page": 10},
                                {"page": 3, "db": False, "one": True}, {"page": 10, "newest": True, "db": False}],
                         ids=lambda k: "-".join(f"{a}{b}" for a, b in k.items()) or "plain")
def test_a_store_that_forgets_at_restart_is_found_paged_or_not(kw):
    r = Notes(FIELDS[:4], volatile=True, **kw).explore()
    assert "STATE_LOST_ON_RESTART" in {c for c, _w in classes(r)}, r["unconfirmed"]
    f = next(f for f in r["findings"] if f["class"] == "STATE_LOST_ON_RESTART")
    ops = [s["action"]["op"] for s in f["reproduction"]]
    assert "restart" in ops and {"click", "api"} & set(ops[:ops.index("restart")]) and len(ops) <= X.MAX_STEPS


@pytest.mark.parametrize("kw", [{}, {"db": False}, {"db": False, "one": True}, {"page": 10, "newest": True}, {"page": 10},
                                {"page": 10, "db": False, "one": True}],
                         ids=lambda k: "-".join(f"{a}{b}" for a, b in k.items()) or "plain")
def test_a_record_that_is_acknowledged_and_never_written_is_found_paged_or_not(kw):
    """Only a name with a character outside ASCII is dropped, so the sweep cannot see it."""
    p = Notes(FIELDS[:4], drop=lambda b: not str(b.get("name")).isascii(), **kw)
    r = p.explore()
    assert {("NOT_PERSISTED", "add"), ("NOT_PERSISTED", "create_note")} <= classes(r), r["unconfirmed"]
    f = next(f for f in r["findings"] if f["class"] == "NOT_PERSISTED" and f["where"] == "add")
    assert any(not str((s["action"].get("body") or {}).get("name", "")).isascii() for s in f["reproduction"])


LIST = {"op": "api", "name": "list_notes"}


class Leaving(Notes):
    """Stores every record; its list and page leave out the ones whose name has a character outside ASCII."""

    def shown(self):
        return [i for i in super().shown() if str(self.rows[i].get("name")).isascii()]


@pytest.mark.parametrize("kw", [{}, {"db": False, "one": True}], ids=["store", "own-answer"])
def test_a_record_that_is_stored_and_never_listed_is_a_finding(kw):
    """The record is not lost, so the two loss oracles say nothing; the list disagrees with the store, or with the record's own page."""
    r = Leaving(FIELDS[:4], **kw).explore()
    assert "VIEW_MISMATCH" in {c for c, _w in classes(r)}, r["unconfirmed"]
    assert not {"NOT_PERSISTED", "STATE_LOST_ON_RESTART"} & {c for c, _w in classes(r)}


ONE = lambda i: ({"op": "api", "name": "get_note", "body": {"id": i}}, {"code": 200, "record": {"id": i}})  # noqa: E731


@pytest.mark.parametrize("steps, want", [
    ([ONE("3"), (LIST, {"code": 200, "items": []})], True), ([(LIST, {"code": 200, "items": []}), ONE("3")], True),
    ([ONE("3"), (LIST, {"code": 200, "items": ["3"]})], False), ([ONE("3"), (LIST, {"code": 200, "items": ["1", "2"]})], False),
    ([ONE("3"), ({"op": "restart"}, {"status": "PASS"}), (LIST, {"code": 200, "items": []})], False)])
def test_a_record_with_an_answer_of_its_own_is_missed_only_in_a_whole_list(steps, want):
    found, _ = X.confirm([{"class": "VIEW_MISMATCH", "where": "x"}], view_log(*steps), Notes(["name"], one=True).surfaces)
    assert bool(found) is want


@pytest.mark.parametrize("step, where, want", [
    ((LIST, {"code": 200, "items": ["1", "2"], "twice": ["2"]}), LIST["name"], True), ((LIST, {"code": 200, "items": ["1", "2"]}), LIST["name"], False),
    ((LIST, {"code": 200, "items": ["1", "2"], "twice": ["2"]}), "notes", False),
    (({"op": "page", "page": "notes"}, {"status": "PASS", "rows": ["1", "2"], "twice": ["1"]}), "notes", True)])
def test_a_view_that_shows_a_record_twice_confirms_the_finding_alone(step, where, want):
    """FR-06-3, phase 2's half: without it the job's own finding was dropped, and the replay of its ticket said "not recurred"."""
    rec = view_log(step)
    found, dropped = X.confirm([{"class": "VIEW_MISMATCH", "where": where}], rec, Notes(["name"]).surfaces)
    assert (bool(found), bool(dropped)) == (want, not want)


def view_log(*steps):
    rec = X.Recorder(lambda a: a.pop("obs"))
    for a, obs in steps:
        rec.act({**a, "obs": obs}, "t")
        del rec.entries[-1]["action"]["obs"]
    rec.head = X.GENESIS
    for e in rec.entries:
        e["prev"] = rec.head
        e["digest"] = rec.head = X._digest({k: v for k, v in e.items() if k != "digest"})
    return rec


DB, PAGE = {"op": "db", "entity": "note"}, {"op": "page", "page": "notes"}
OPEN = ({"op": "page", "page": "notes"}, {"status": "PASS", "controls": [{"id": "add", "op": "create_note", "fields": ["name"]}], "rows": ["1", "2"]})
items = lambda *i: {"code": 200, "items": list(i)}  # noqa: E731
rows = lambda *i: {"status": "PASS", "rows": list(i)}  # noqa: E731


@pytest.mark.parametrize("cls, where, steps, want", [
    # a click that adds a record beyond the page changes nothing that the page shows
    ("CONTROL_NO_EFFECT", "add", [OPEN, (LIST, items("1", "2")), ("click", "3"), (LIST, items("1", "2")), (DB, rows("1", "2", "3"))], False),
    ("CONTROL_NO_EFFECT", "add", [OPEN, (LIST, items("1", "2")), ("click", "3"), (LIST, items("1", "2")), (DB, rows("1", "2"))], True),
    # an older record that moves into the page was always there; one that no write made and the store did not hold is unexpected
    ("UNEXPECTED_STATE", "x", [(DB, rows("1", "2", "3")), (LIST, items("2", "3")), (LIST, items("1", "3"))], False),
    ("UNEXPECTED_STATE", "x", [(DB, rows("1", "2")), (LIST, items("1", "2")), (LIST, items("1", "2", "9"))], True),
    # two views with pages of different size agree; a record that the store does not hold, or an empty list, does not
    ("VIEW_MISMATCH", "x", [(LIST, items("1", "2", "3")), OPEN, (DB, rows("1", "2", "3", "4"))], False),
    ("VIEW_MISMATCH", "x", [(LIST, items("1", "2", "3")), (DB, rows("1", "2"))], True),
    ("VIEW_MISMATCH", "x", [(DB, rows("1", "2")), (LIST, items())], True)])
def test_every_oracle_reads_a_list_as_a_page_until_it_is_shown_to_be_more(cls, where, steps, want):
    click = lambda i: ({"op": "click", "control": "add", "body": {"name": "n"}}, {"status": "PASS", "network": [{"code": 201}], "response": {"code": 201, "id": i}})  # noqa: E731,E501
    rec = view_log(*[click(s[1]) if s[0] == "click" else s for s in steps])
    assert rec.chain_problems() == []
    found, _ = X.confirm([{"class": cls, "where": where}], rec, Notes(["name"]).surfaces)
    assert bool(found) is want


def session_explorer(p, records=12):
    """The exploration of a validation session (asmh.verify.journeys.validate) after journeys that made ``records`` records."""
    ops, model = p.surfaces["api"], J.ShadowModel(p.surfaces["api"], pages=["notes"], page_views={"notes": "note"})
    model.baseline(p.act)
    for i in range(records):
        body = {f: f"{f} {i}" for f in p.fields}
        model.apply("create_note", body, p.act({"op": "api", "name": "create_note", "body": body}))
    return J.Explorer(p.act, {"pages": ["notes"], "api": ops, "state": model}).run()


@pytest.mark.parametrize("newest", [True, False])
@pytest.mark.parametrize("page", [5, 10])
def test_the_sessions_own_exploration_reads_a_full_list_as_a_page(page, newest):
    """The same fault in Explorer._check, whose findings are the session's verdict: more records than the list shows were "not persisted"."""
    x = session_explorer(Notes(FIELDS[:2], page=page, newest=newest))
    assert x.findings == [] and x.complete and x.verified_writes == x.write_ops == {"create_note"}


class Hiding(Notes):
    """The store is right; the list and the page never show the oldest record."""

    def shown(self):
        return sorted(self.rows)[1:]


class LateHiding(Notes):
    """The list shows everything until there are 13 records, then ten."""

    def shown(self):
        return sorted(self.rows) if len(self.rows) < 13 else sorted(self.rows)[-10:]


@pytest.mark.parametrize("make, cls", [
    (lambda: Notes(FIELDS[:2], page=10, volatile=True), "STATE_LOST_ON_RESTART"),
    (lambda: Notes(FIELDS[:2], page=10, drop=lambda b: str(b["name"]).startswith("synthetic")), "NOT_PERSISTED"),     # nor in the store
    (lambda: Hiding(FIELDS[:2]), "NOT_PERSISTED"), (lambda: LateHiding(FIELDS[:2]), "NOT_PERSISTED"),
    (lambda: Notes(FIELDS[:2], page=0), "NOT_PERSISTED"), (lambda: Notes(FIELDS[:2], page=3), "NOT_PERSISTED"),
    (lambda: Notes(FIELDS[:2], page=10, db=False), "NOT_PERSISTED")],
    ids=["lost-at-restart", "never-stored", "one-hidden", "shorter-than-before", "empty", "too-short-for-a-page", "no-store-to-ask"])
def test_what_is_no_page_is_still_a_finding_of_the_session(make, cls):
    assert cls in {f["class"] for f in session_explorer(make()).findings}


def scenario(p, cls, where):
    f = next(f for f in p.explore()["findings"] if (f["class"], f["where"]) == (cls, where))
    return scenario_from_ticket({**f, "regression_test": "RT-1", "defect_key": "k"})


def test_a_replay_tells_a_paged_list_from_a_lost_record():
    odd = lambda b: not str(b.get("name")).isascii()  # noqa: E731
    lost = scenario(Notes(FIELDS[:2], page=3, volatile=True), "STATE_LOST_ON_RESTART", "add")
    dropped = scenario(Notes(FIELDS[:2], page=3, drop=odd), "NOT_PERSISTED", "add")

    def full(**kw):                                                                       # the new build's page is full of older records
        p = Notes(FIELDS[:2], page=3, **kw)
        p.rows, p.n = {f"{i:04d}": {"name": "old", "email": "o"} for i in range(1, 6)}, 5
        return p
    run = lambda sc, p: replay(sc, p.act, p.surfaces)["outcome"]  # noqa: E731
    assert run(lost, full()) == "NOT_RECURRED" and run(lost, full(volatile=True)) == "RECURRED"
    assert run(dropped, full()) == "NOT_RECURRED" and run(dropped, full(drop=odd)) == "RECURRED"
    assert run(lost, full(db=False, one=True)) == "NOT_RECURRED" and run(dropped, full(db=False, one=True, drop=odd)) == "RECURRED"
    assert run(lost, full(db=False)) == "NOT_CHECKED" and run(dropped, full(db=False, drop=odd)) == "NOT_CHECKED"     # nobody can tell


class Orders:
    """Orders with ids the server makes (``ids``: this build's form of them); ``bad`` answers an amendment with a negative amount."""
    def __init__(self, ids, bad, creates=True):
        self.ids, self.bad, self.creates, self.rows = ids, bad, creates, {}
        self.surfaces = {"pages": {}, "page_views": {}, "channels": ["API"], "api": [
            {"name": "amend_order", "kind": "update", "entity": "order", "required": ["id", "amount"],
             "http": {"method": "POST", "path": "/orders/{id}"}}] + creates * [
            {"name": "create_order", "kind": "create", "entity": "order", "required": ["amount"], "http": {"method": "POST", "path": "/orders"}}]}

    def act(self, a):
        b = a.get("body") or {}
        if a["op"] != "api":
            return {"status": "PASS"}
        if a["name"] == "create_order":
            i = self.ids(len(self.rows) + 1)
            self.rows[i] = dict(b)
            return {"code": 201, "id": i}
        return {"code": 404 if b.get("id") not in self.rows else self.bad if b.get("amount") == -1 else 200}


OLD = lambda n: str(n + 16)  # noqa: E731
NEW = lambda n: f"order-{n:08x}"  # noqa: E731


@pytest.mark.parametrize("maker_recorded", [True, False])
@pytest.mark.parametrize("bad, want", [(500, "RECURRED"), (400, "NOT_RECURRED")])
def test_a_replay_uses_the_id_this_build_gives_the_record(maker_recorded, bad, want):
    amend = {"action": {"op": "api", "name": "amend_order", "body": {"id": "17", "amount": -1}}, "observation": {"code": 500}}
    make = {"action": {"op": "api", "name": "create_order", "body": {"amount": 12.5}}, "observation": {"code": 201, "id": "17"}}
    sc = scenario_from_ticket({"class": "SERVER_ERROR", "where": "amend_order", "regression_test": "RT-1", "defect_key": "k",
                               "reproduction": [make, amend] if maker_recorded else [amend]})
    for ids in (OLD, NEW):
        p = Orders(ids, bad)
        assert replay(sc, p.act, p.surfaces)["outcome"] == want


def test_an_id_that_cannot_be_translated_is_not_checked_and_a_made_up_one_is_an_answer():
    step = lambda i: {"action": {"op": "api", "name": "amend_order", "body": {"id": i, "amount": -1}}}  # noqa: E731
    sc = lambda i: scenario_from_ticket({"class": "SERVER_ERROR", "where": "amend_order", "regression_test": "RT-1",  # noqa: E731
                                         "defect_key": "k", "reproduction": [step(i)]})
    p = Orders(NEW, 500, creates=False)
    assert replay(sc("17"), p.act, p.surfaces)["outcome"] == "NOT_CHECKED"               # 404: it says nothing about the amount
    assert replay(sc("synthetic-id"), p.act, p.surfaces)["outcome"] == "NOT_RECURRED"    # an id nobody made: 404 is the right answer


def test_the_reproduction_keeps_the_write_that_made_the_record():
    p = Orders(OLD, 500)
    rec = X.Recorder(p.act)
    rec.act({"op": "api", "name": "create_order", "body": {"amount": 12.5}}, "t")
    for _ in range(20):
        rec.act({"op": "api", "name": "create_order", "body": {"amount": 1}}, "t")
    rec.act({"op": "restart"}, "t")
    rec.act({"op": "api", "name": "amend_order", "body": {"id": "17", "amount": -1}}, "t")
    (f,), _ = X.confirm([{"class": "SERVER_ERROR", "where": "amend_order"}], rec, p.surfaces)
    assert [s["action"].get("name") for s in f["reproduction"]] == ["create_order", None, "amend_order"]
    assert f["reproduction"][0]["observation"]["id"] == "17"


@needs_grader
@pytest.mark.parametrize("volatile", [False, True])
def test_the_real_product_with_a_list_of_the_newest_ten(tmp_path, monkeypatch, volatile):
    s, ev = real_session(tmp_path, monkeypatch, page=10, volatile=volatile)
    found = {f["class"] for f in ev["exploration"]["findings"]}
    if volatile:
        assert s.verdict == "FAIL" and "STATE_LOST_ON_RESTART" in found, s.record["reasons"]
    else:
        assert s.verdict == "PASS" and found == set(), s.record["reasons"]


# ------------------------------------------------------------------ P2B-04: only what the design calls deterministic must repeat itself
def command(name, pure=True, effects=(), **sig):
    return {"id": f"IF-{name}", "kind": "CLI_COMMAND", "name": name, "signature": sig,
            "semantics": {"pure": pure, "state_effects": list(effects)}}


def cli_manifest(*names):
    m = CLI.manifest()
    m["interfaces"]["cli"] = [{"name": n, "argv": ["{target}/numstat", n]} for n in names]
    return m


def changing(where=("token",)):
    """A command-line product whose commands ``where`` give another answer each time."""
    n = itertools.count()
    return lambda a: {"status": "PASS", "exit_code": 0, "signal": 0, "timed_out": False, "crash": False, "stderr": "",
                      "stdout_digest": f"sha256:{next(n) if a.get('command') in where else 0}"}


@pytest.mark.parametrize("design, finding", [
    (None, False), ([], False), ([command("token", pure=False)], False), ([command("token", effects=["ledger"])], False),
    ([command("stats")], False), ([command("token")], True), ([command("Random token", command="token --length N")], True),
    ([command("token"), command("token", pure=False)], False)])
def test_a_changing_answer_is_a_finding_only_where_the_design_says_pure(design, finding):
    inputs = native_inputs(with_design(cli_manifest("token", "numstat"), design))
    r = NativeExploration(changing(), inputs).run()
    got = {(f["class"], f["where"]) for f in r["findings"]}
    assert got == ({("NONDETERMINISTIC", "cli:token")} if finding else set()) and r["complete"]
    told = [u for u in r["unconfirmed"] if u["where"] == "cli:token"] if not finding else []
    assert finding or told and all("information" in u["reason"] and len(u["at"]) == 2 for u in told)      # recorded, not hidden


@pytest.mark.parametrize("usage, held", [
    ("numstat stats", True), ("numstat stats FILE", True), ("numstat stats --json", True), ("./numstat stats [FILE]", True), ("numstat token", False),
    ("numstat", False), ("stats FILE", False)])
def test_a_command_is_recognised_by_the_words_the_design_and_the_manifest_run_it_with(usage, held):
    m = CLI.manifest()
    m["interfaces"]["cli"] = [{"name": "summary-cmd", "argv": ["{target}/numstat", "stats"]}]
    r = NativeExploration(changing(("summary-cmd",)), native_inputs(with_design(m, [command("Statistics", command=usage)]))).run()
    assert bool(r["findings"]) is held
    m["interfaces"]["cli"][0]["argv"] = ["python3", "{target}/numstat.py", "stats"]
    assert native_inputs(with_design(m, [command("Statistics", command=usage)]))["cli"][0]["deterministic"] is held


def test_the_manifest_may_say_it_and_library_functions_follow_the_same_rule():
    m = cli_manifest("token")
    m["interfaces"]["cli"][0]["deterministic"] = True
    assert native_inputs(with_design(m, None))["cli"] == [{"name": "token", "deterministic": True}]
    lib = {"profile": {"adapters": ["TEST_HOST"]}, "interfaces": {"library": {"functions": [
        {"name": n, "symbol": f"num::{n}", "params": []} for n in ("mean", "now", "sample")]}}}
    pure = {"kind": "LIBRARY_API", "name": "statistics", "signature": {"symbols": ["num::mean", "num::median"]},
            "semantics": {"pure": True, "state_effects": []}}
    clock = {"kind": "LIBRARY_API", "name": "clock now", "signature": {}, "semantics": {"pure": False}}
    inputs = native_inputs(with_design(lib, [pure, clock]))
    assert {f["name"]: f["deterministic"] for f in inputs["library"]} == {"mean": True, "now": False, "sample": False}
    n = itertools.count()
    r = NativeExploration(lambda a: {"status": "PASS", "outcome": "RETURNED", "result": next(n)}, inputs).run()
    assert {f["where"] for f in r["findings"]} == {"call:mean"} and "deterministic" not in lib["interfaces"]["library"]["functions"][0]


def native_service(act):
    """The CLI product's service in phase 2 over a scripted sandbox: every phase and check passes, the job runs on ``act``."""
    s, p2 = CLI.service(), Phase2Product(None, CLI.CLOCK)
    p2.withdrawn = lambda pid: []

    def run(snapshot, m, packaged, extend=None):
        obs = {"phases": {p: "PASS" for p in J.PHASES}, "journeys": [], "checks": [
            {"id": c["id"], "criteria": c["criteria"], "oracle": c["oracle"]["type"], "verdict": "PASS", "trace": [], "reason": ""}
            for c in m["checks"]],
               "exploration": {"completed": True, "incomplete": False, "budget": 0, "actions": 0, "trajectory": [], "findings": []}}
        extend(obs, act, m)
        return obs, J.derive_product_verdict(obs, m), {}, "art", []
    s.runner, s.phase2 = run, p2
    suite = p2.suite(CLI.PROJECT)
    p2.suite = lambda pid: suite
    p2.propose = lambda pid, tickets: [suite.entries.setdefault(t["regression_test"], _Entry(native_scenario(t), dict(t))) for t in tickets]
    return s


def test_a_session_reads_the_design_and_a_ticket_ends_with_the_rule_it_rests_on():
    s = native_service(changing(("numstat",)))
    pure, free = (replace(CLI.REQV, approved_interfaces=(command("numstat", pure=p),)) for p in (True, False))
    v1 = s.validate(TPV.Snap("1" * 40), "INCREMENT", pure, environment=CLI.ENV)
    assert v1.verdict == "FAIL" and any("NONDETERMINISTIC at cli:numstat" in r for r in v1.record["reasons"]), v1.record["reasons"]
    again = s.validate(TPV.Snap("2" * 40), "INCREMENT", pure, environment=CLI.ENV)
    assert again.verdict == "FAIL"                                                       # the rule stands, so does the defect
    v2 = s.validate(TPV.Snap("3" * 40), "INCREMENT", free, environment=CLI.ENV)          # the approved design no longer states it
    assert v2.verdict == "PASS" and v2.record["defect_tickets"] == [], v2.record["reasons"]
    s.phase2.suite(CLI.PROJECT).entries[s.tickets[v1.record["defect_tickets"][0]].record["regression_test"]].status = "ADMITTED"
    s.phase2.protected_store_of = lambda pid: None
    kept = s.validate(TPV.Snap("4" * 40), "INCREMENT", free, environment=CLI.ENV)
    assert kept.verdict == "FAIL"                                                        # what a person admitted, a person ends


def crash_ticket(**a):
    return native_scenario({"class": "CRASH", "where": "cli:stats", "regression_test": "RT-1", "defect_key": "k", "reproduction": [
        {"action": {"op": "cli", "command": "stats", "args": [], "stdin": "nan", **a}}]})


def answering(fn):
    def act(a):
        code, err = fn(a)
        return {"status": "DOWN" if code < 0 else "PASS" if code == 0 else "FAIL", "exit_code": code, "signal": max(-code, 0), "crash": code < 0,
                "timed_out": False, "stdout_digest": f"sha256:{code}", "stderr": err}
    return act


@pytest.mark.parametrize("fn, want", [
    (lambda a: (-11, "") if a["stdin"] == "nan" else (0, ""), "RECURRED"),
    (lambda a: (3, "not a number") if a["stdin"] in ("nan", "abc") else (0, ""), "NOT_RECURRED"),        # the repair: a refusal
    (lambda a: (3, f"not a number: {a['stdin']}"), "NOT_RECURRED"),                                      # it reads its input
    (lambda a: (0, ""), "NOT_RECURRED"),
    (lambda a: (2, "usage: numstat summary|token"), "NOT_CHECKED")])                                    # the command has another name now
def test_a_usage_error_of_a_renamed_command_is_not_checked(fn, want):
    assert replay_native(crash_ticket(), answering(fn))["outcome"] == want


@CLI.needs_cxx
@pytest.mark.parametrize("pure", [False, True])
def test_a_real_token_command(tmp_path, monkeypatch, pure):
    main = (CLI.SAMPLE / "src/main.cpp").read_text()
    sig = next(x for x in main.splitlines() if x.startswith("int main("))
    monkeypatch.setitem(CLI.SEEDED, "token", ("src/main.cpp", sig, "#include <random>\n#include <cstring>\n" + sig + "\n  if (argc > 1 && "
                        "!std::strcmp(argv[1], \"token\")) { std::random_device r; std::cout << r() << r() << \"\\n\"; return 0; }\n"))
    m = CLI.manifest()
    m["interfaces"]["cli"].append({"name": "token", "argv": ["{target}/numstat", "token"]})
    monkeypatch.setattr(CLI, "manifest", lambda: copy.deepcopy(m))
    s, p2 = CLI.service(), Phase2Product(None, CLI.CLOCK)
    p2.withdrawn, p2._replays, p2.propose = (lambda pid: []), (lambda *a: {}), (lambda *a: [])
    s.phase2, s.runner = p2, None
    r = s.validate(CLI.snapshot(tmp_path, "token"), "INCREMENT", replace(CLI.REQV, approved_interfaces=(command("numstat"), command("token", pure=pure))),
                   environment=CLI.ENV)
    assert r.verdict == ("FAIL" if pure else "PASS"), r.record["reasons"]
    assert not pure or any("NONDETERMINISTIC at cli:token" in x for x in r.record["reasons"])
