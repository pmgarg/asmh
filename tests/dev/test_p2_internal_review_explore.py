"""Phase 2 exploration on CORRECT products that are not the sample product (FR-VR-34, FR-VR-38): forms with many fields, pages with
any name, paged lists, answers that are meant to change. Each class has its negative side: a real leak is still refused, real data
loss and real nondeterminism are still found. The products are small programs behind the same ``act()`` contract; the Docker tests
run the repository's sample product and a real C++ command."""
from __future__ import annotations

import copy
import json
import shutil
import sys
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore, ValidationError
from asmh.verify import journeys as J
from asmh.verify import explorer_job as X
from asmh.verify.explorer_job import ExplorationJob, input_problems, job_inputs
from asmh.verify.native_explorer import NativeExploration
from asmh.verify.phase2_product import Phase2Product
from asmh.verify.service import freeze
from tests.dev import test_integration_controller as TIC
from tests.dev import test_p2_product_defects as PD
from tests.dev import test_product_validation as TPV
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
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

    def validate_merge_tree(self, pid, host, *, tree, target_revision, candidate):
        self.asked.append(candidate)
        if candidate == self.bad:
            raise self.error
        from asmh.core.api import Unavailable
        raise Unavailable("the environment is not known")


@pytest.mark.parametrize("error", [ValidationError("job input refused"), RuntimeError("the sandbox died")])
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
    passed = type("IV", (), {"outcome": "PASS", "run_outcome": "PASS", "record": {"tree": "t", "target_revision": w.repo.host.head("main")}})
    for mr, _c in reqs:                                       # both merge trees are verified: only the product session is left
        w.ctl.requests[mr].integration = passed()
    if isinstance(error, ValidationError):
        out = wk.work(TIC.PRJ)
        assert [a["action"] for a in out] == ["WAITING", "WAITING"] and "job input refused" in out[0]["reason"], out
        assert wk._counted(out[0])                                                         # the wait bound asks the owner in the end
    else:
        with pytest.raises(RuntimeError, match="the sandbox died"):                       # an outage stays one, after everybody's turn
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
