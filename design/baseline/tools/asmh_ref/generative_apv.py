"""Generative, differential test of the product-validation oracles (structural, 9 Dec 2026; root cause of review rounds 17 to 20).

Instead of a hand-written seeded defect per review finding, random FAULTY products are generated from a generic vocabulary of store
mutations that is NOT the explorer's finding taxonomy: on the n-th write of an operation drop the cached row, drop the durable row,
drop or alter a field, wipe the entity's other rows, or ignore an edit; on restart clear one entity's cache or durable store; on list
hide the oldest row or show a record's original values. For each product a full validation session runs (journeys and explorer, sharing
the expected-state model). Its actions are then REPLAYED on the correct product (same specification, no mutation).

Property (total since round 21): whenever ANY answer the session received differs from the correct product's answer to the same action,
the session must not PASS. The test also reports how many generated faults were visible at all
(non-vacuity) and that the correct product passes (no false alarm).
"""
import copy, random
from . import product_validation as PV

SPEC = {"interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}, {"id": "edit-expense", "api": "update_expense"}],
                                 "groups": [{"id": "add-group", "api": "create_group"}]},
                       "api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"], "needs": "db"},
                               {"name": "update_expense", "kind": "update", "entity": "expense", "required": ["id", "amount"], "needs": "db"},
                               {"name": "list_expenses", "kind": "list", "entity": "expense"},
                               {"name": "create_group", "kind": "create", "entity": "group", "required": ["name"], "needs": "db"},
                               {"name": "list_groups", "kind": "list", "entity": "group"}]},
        "dependencies": [{"name": "db"}]}

WRITE_EFFECTS = ("drop_cache", "drop_store", "drop_field", "alter_field", "keep_last", "ignore_edit")
RESTART_EFFECTS = ("clear_cache", "clear_store")
LIST_EFFECTS = ("hide_oldest", "show_original")


class Mutant(PV.SimProduct):
    """Correct semantics when `muts` is empty: create, update (merge into an existing row), list from the cache, restart reloads the cache
    from the durable store. Mutations are applied on top (ground truth only; validators see act())."""
    def __init__(self, spec, muts=()):
        super().__init__(spec, set()); self._muts = list(muts); self._nw = {}; self._orig = {}

    def act(self, a):
        if a.get("op") == "restart" and self._up:
            self._cache = copy.deepcopy(self._store)
            for kind, ent, *_ in self._muts:
                if kind == "clear_cache": self._cache.pop(ent, None)
                if kind == "clear_store": self._store.pop(ent, None); self._cache.pop(ent, None)
            return {"status": "PASS"}
        return super().act(a)

    def _api(self, name, body, from_ui):
        op = next((o for o in self._m["interfaces"]["api"] if o["name"] == name), None)
        if op is None: return {"code": 404}
        ent = op.get("entity"); body = body if isinstance(body, dict) else {}
        if op["kind"] in ("create", "update"):
            if any(f not in body for f in op.get("required", [])): return {"code": 422, "error": "validation"}
            n = self._nw[name] = self._nw.get(name, 0) + 1
            if op["kind"] == "create":
                self._seq += 1; rid = f"{ent}-{self._seq}"; row = dict(body, id=rid)
                self._orig.setdefault(ent, {})[rid] = copy.deepcopy(row)
                for st in (self._cache, self._store): st.setdefault(ent, {})[rid] = copy.deepcopy(row)
                resp = {"code": 201, "id": rid}
            else:
                rid = body["id"]; resp = {"code": 200}
                if not any(k == "ignore_edit" and e == ent and nn == n for k, e, nn, *_ in self._muts):
                    for st in (self._cache, self._store):
                        if rid in st.get(ent, {}): st[ent][rid].update({k: v for k, v in body.items() if k != "id"})
            for kind, e, nn, *p in self._muts:
                if e != ent or nn != n or kind not in WRITE_EFFECTS: continue
                if kind == "drop_cache": self._cache.get(ent, {}).pop(rid, None)
                if kind == "drop_store": self._store.get(ent, {}).pop(rid, None)
                if kind in ("drop_field", "alter_field"):
                    f = p[0] if p else "amount"
                    for st in (self._cache, self._store):
                        row = st.get(ent, {}).get(rid)
                        if row is not None and f in row:
                            if kind == "drop_field": row.pop(f)
                            else: row[f] = "altered"
                if kind == "keep_last":
                    for st in (self._cache, self._store):
                        st[ent] = {k: v for k, v in st.get(ent, {}).items() if k == rid}
            return resp
        if op["kind"] == "list":
            rows = copy.deepcopy(self._cache.get(ent, {}))
            for kind, e, *_ in self._muts:
                if e != ent: continue
                if kind == "hide_oldest" and len(rows) > 1: rows.pop(sorted(rows, key=lambda k: int(k.rsplit("-", 1)[1]))[0])
                if kind == "show_original": rows = {k: copy.deepcopy(self._orig.get(ent, {}).get(k, v)) for k, v in rows.items()}
            return {"code": 200, "items": sorted(rows), "records": rows}
        return {"code": 200}


def manifest():
    steps = [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}}, {"do": "expect_listed", "op": "list_expenses"},
             {"do": "restart"}, {"do": "expect_listed", "op": "list_expenses"}, {"do": "expect_stored", "entity": "expense"}]
    gsteps = [{"do": "api", "op": "create_group", "body": {"name": "trip"}}, {"do": "expect_listed", "op": "list_groups"}]
    return {"profile": {"category": "WEB_APPLICATION", "adapters": ["BROWSER", "API"], "oracles": ["STATE_MODEL"]}, "dependencies": [{"name": "db", "role": "DATASTORE"}], "interfaces": copy.deepcopy(SPEC["interfaces"]),
            "journeys": [{"id": "J-1", "criteria": [], "mandatory": True, "steps": steps}, {"id": "J-2", "criteria": [], "mandatory": True, "steps": steps},
                         {"id": "J-g", "criteria": [], "mandatory": True, "steps": gsteps}]}


def random_mutations(rng):
    out = []
    for _ in range(rng.randint(1, 3)):
        kind = rng.choice(WRITE_EFFECTS + RESTART_EFFECTS + LIST_EFFECTS); ent = rng.choice(["expense", "group"])
        if kind in WRITE_EFFECTS: out.append((kind, ent, rng.randint(1, 4), rng.choice(["amount", "payer", "name"])))
        else: out.append((kind, ent, 0))
    return out


def session(muts):
    m = manifest(); p = Mutant(SPEC, muts); log = []
    def act(a):
        o = p.act(a); log.append((copy.deepcopy(a), copy.deepcopy(o))); return o
    obs = PV.validate(m, act); v = PV.derive_product_verdict(obs, m)
    return v, log


def _read(a): return a.get("op") == "db" or (a.get("op") == "api" and str(a.get("name", "")).startswith("list_"))


def differs(log):
    """Replay the session's actions on the correct product; True when ANY answer (except the log text) differs. Round 21 (RV21-APV-e):
    before, only list and store reads were compared, so the property shared the oracle's view vocabulary."""
    ref = Mutant(SPEC, ())
    for a, o in log:
        r = ref.act(copy.deepcopy(a))
        if a.get("op") != "logs" and o != r: return True
    return False


def run(n=150, seed=20261209):
    rng = random.Random(seed); bad = []; visible = 0
    clean, _ = session(())
    for i in range(n):
        muts = random_mutations(rng); v, log = session(muts)
        d = differs(log); visible += d
        if d and v["verdict"] == "PASS": bad.append({"mutations": muts, "verdict": v})
    return {"samples": n, "visible": visible, "unsound": bad, "clean_verdict": clean["verdict"], "clean_reasons": clean["reasons"][:3]}


# ------------------------------------------------------------------------------------------------ round 21: every view kind, total property
# Review round 21 (RV21-APV-e): the generator above shared the oracle's blind spot (only list views and the store) and its property was
# conditional on list reads. This generator draws each product's views from EVERY view kind the product can show (list, search, detail,
# rendered page table), injects faults into any of them, and its property covers EVERY observation of the session: whenever any answer
# differs from the correct product's answer to the same action, the session must not PASS.
VIEW_KINDS = ("list", "search", "get", "page")
VIEW_FAULTS = ("empty", "hide_oldest", "alter", "phantom", "stale")


class ViewMutant(Mutant):
    def __init__(self, spec, muts=(), page_rows=False):
        super().__init__(spec, muts); self._page_rows = page_rows

    def _vf(self, view):
        return [k for k, v, *_ in self._muts if v == view and k in VIEW_FAULTS]

    def _shape(self, view, rows, ent):
        rows = copy.deepcopy(rows)
        for k in self._vf(view):
            if k == "empty": rows = {}
            if k == "hide_oldest" and rows: rows.pop(sorted(rows, key=lambda x: int(x.rsplit("-", 1)[1]))[0])
            if k == "alter" and rows: r = sorted(rows)[-1]; rows[r] = dict(rows[r], amount="altered") if isinstance(rows[r], dict) else rows[r]
            if k == "phantom": rows[f"{ent}-999"] = {"id": f"{ent}-999", "amount": 1}
            if k == "stale": rows = {x: copy.deepcopy(self._orig.get(ent, {}).get(x, v)) for x, v in rows.items()}
        return rows

    def act(self, a):
        o = super().act(a)
        if a.get("op") == "page" and o.get("status") == "PASS" and self._page_rows:
            o = dict(o, rows=sorted(self._shape("page", self._cache.get("expense", {}), "expense")))
        return o

    def _api(self, name, body, from_ui):
        op = next((o for o in self._m["interfaces"]["api"] if o["name"] == name), None)
        if op is not None and op["kind"] in ("search", "get"):
            ent = op["entity"]; rows = self._shape(name, self._cache.get(ent, {}), ent)
            if op["kind"] == "search": return {"code": 200, "items": sorted(rows), "records": rows}
            rid = (body or {}).get("id") if isinstance(body, dict) else None
            return {"code": 200, "record": copy.deepcopy(rows[rid])} if rid in rows else {"code": 404}
        if op is not None and op["kind"] == "list":
            o = super()._api(name, body, from_ui); rows = self._shape(name, o.get("records") or {}, op["entity"])
            return {"code": 200, "items": sorted(rows), "records": rows}
        return super()._api(name, body, from_ui)


def view_spec(kinds):
    api = [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"], "needs": "db"},
           {"name": "update_expense", "kind": "update", "entity": "expense", "required": ["id", "amount"], "needs": "db"}]
    names = {"list": "list_expenses", "search": "search_expenses", "get": "get_expense"}
    for k in kinds:
        if k in names: api.append({"name": names[k], "kind": k, "entity": "expense", **({"required": ["id"]} if k == "get" else {})})
    return {"interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}, {"id": "edit-expense", "api": "update_expense"}]}, "api": api},
            "dependencies": [{"name": "db"}]}


def view_manifest(spec):
    full = next((o["name"] for o in spec["interfaces"]["api"] if o["kind"] in ("list", "search")), None)
    chk = ([{"do": "expect_listed", "op": full}] if full else []) + [{"do": "expect_stored", "entity": "expense"}]
    steps = [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}}] + chk + [{"do": "restart"}] + chk
    return {"profile": {"category": "WEB_APPLICATION", "adapters": ["BROWSER", "API"], "oracles": ["STATE_MODEL"]}, "dependencies": [{"name": "db", "role": "DATASTORE"}], "interfaces": copy.deepcopy(spec["interfaces"]),
            "journeys": [{"id": "J-1", "criteria": [], "mandatory": True, "steps": steps}]}


def view_session(kinds, muts):
    spec = view_spec(kinds); m = view_manifest(spec); p = ViewMutant(spec, muts, page_rows="page" in kinds); log = []
    def act(a):
        o = p.act(a); log.append((copy.deepcopy(a), copy.deepcopy(o))); return o
    obs = PV.validate(m, act); return PV.derive_product_verdict(obs, m), log, spec


def differs_any(log, spec, kinds):
    """Replay EVERY action on the correct product; True when any answer (except the log text) differs."""
    ref = ViewMutant(spec, (), page_rows="page" in kinds)
    for a, o in log:
        r = ref.act(copy.deepcopy(a))
        if a.get("op") != "logs" and o != r: return True
    return False


def run_views(n=200, seed=20261210):
    rng = random.Random(seed); bad = []; visible = 0; clean = {}
    for kinds in (("list",), ("search",), ("get",), ("list", "get", "page"), ("search", "get", "page")):
        v, _, _ = view_session(kinds, ()); clean[",".join(kinds)] = v["verdict"]
    for i in range(n):
        kinds = tuple(k for k in VIEW_KINDS if rng.random() < 0.6) or ("get",)
        views = [{"list": "list_expenses", "search": "search_expenses", "get": "get_expense", "page": "page"}[k] for k in kinds]
        muts = [(rng.choice(VIEW_FAULTS), rng.choice(views), 0) for _ in range(rng.randint(1, 2))]
        if rng.random() < 0.3: muts.append((rng.choice(WRITE_EFFECTS), "expense", rng.randint(1, 4), rng.choice(["amount", "payer"])))
        v, log, spec = view_session(kinds, muts)
        d = differs_any(log, spec, kinds); visible += d
        if d and v["verdict"] == "PASS": bad.append({"views": kinds, "mutations": muts, "verdict": v["verdict"]})
    return {"samples": n, "visible": visible, "unsound": bad, "clean": clean}
