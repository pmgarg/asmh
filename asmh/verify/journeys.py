"""User journeys, the expected-state model, exploration and the session verdict (S1.18.3; FR-VR-33 to FR-VR-35, FR-VR-38; LLD C13.23).

Everything here runs over the adapter contract ``act(action) -> observation`` and nothing else, so the same code validates the
reference kernel's simulated product (the differential tests compare both, fault by fault) and the real product in the
:class:`~asmh.verify.product_runtime.ProductSandbox`.

* :class:`ShadowModel` is the SESSION-wide expected state of a record-keeping product (STATE_MODEL oracle): every successful write
  updates it, and every view of the entity (lists, searches, detail reads, rendered pages and, after a restart, the durable store) is
  compared with the WHOLE model; a view it cannot compare is recorded as unverified (session UNVERIFIABLE).
* :func:`run_journeys` runs the manifest's requirement-derived journeys through the product's own interfaces.
* :class:`Explorer` is the deterministic exploratory job: it discovers surfaces from the running product, exercises every
  operation and control with synthetic data and invalid input, and reports findings by generic oracles only (crash, server error,
  failed observation, dead control, interface mismatch, not persisted, state lost on restart, unexpected state, view mismatch).
  It never receives protected tests, expected values, seeded-defect lists, source code or the coding agent's context.
* :func:`derive_product_verdict`, :func:`defects_from`, :func:`exercised` and :func:`regressions` decide the session and the
  defect-ticket regression checks.

Semantics follow ``design/baseline/tools/asmh_ref/product_validation.py``.
"""
from __future__ import annotations

import copy
import json
from contextlib import contextmanager
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import same_json
from asmh.verify import oracles as OR
from asmh.verify.manifest import PURE_KINDS, file_expectation, has_restart_check, needs_restart_check
from asmh.verify.partial_views import ShownSoFar, entity_of_controls, narrowed_lists

PHASES = ("BUILD", "INSTALL", "START", "READY", "HEALTH", "DEPENDENCIES")
READ_KINDS = ("list", "get", "read", "search", "health")
VIEW_KINDS = ("list", "search", "get", "read")
LIST_ANSWER_KEYS = ("code", "items", "records", "error", "twice")
RECORD_ANSWER_KEYS = ("code", "record", "error", "id")
PAGE_PROTOCOL_KEYS = ("status", "controls", "error", "twice", "shown_again")
TWICE = "shown more than once"
UNIQUENESS = "record_uniqueness"       # the family of the question whether a doubling breaks an approved criterion (asmh.verify.judged_review)
SHOWS_TWICE = " shows a record more than once. "
NO_STORE = "no database at the store path of the manifest"
EFFECTS = {"create": "create", "update": "merge", "patch": "merge", "put": "merge", "edit": "merge", "upsert": "upsert",
           "delete": "delete", "remove": "delete"}
DEFECT_ROUTES = {
    "START_FAILURE": "IMPLEMENTATION_REPAIR", "CRASH": "IMPLEMENTATION_REPAIR", "CHECK_FAILED": "IMPLEMENTATION_REPAIR",
    "OBSERVATION_FAILED": "IMPLEMENTATION_REPAIR", "SERVER_ERROR": "IMPLEMENTATION_REPAIR", "UNEXPECTED_STATE": "IMPLEMENTATION_REPAIR",
    "VIEW_MISMATCH": "IMPLEMENTATION_REPAIR", "CONTROL_NO_EFFECT": "IMPLEMENTATION_REPAIR", "NOT_PERSISTED": "IMPLEMENTATION_REPAIR",
    "STATE_LOST_ON_RESTART": "ARCHITECTURE_REDESIGN", "INTERFACE_MISMATCH": "ARCHITECTURE_REDESIGN",
    "DEPENDENCY_UNREACHABLE": "ARCHITECTURE_REDESIGN", "PACKAGING_DIFFERENCE": "IMPLEMENTATION_REPAIR",
    "JOURNEY_FAILED": "IMPLEMENTATION_REPAIR", "REGRESSION_AFTER_INTEGRATION": "IMPLEMENTATION_REPAIR",
    "EXPECTATION_UNCLEAR": "REQUIREMENT_CLARIFICATION", "UNKNOWN_TECHNOLOGY_BEHAVIOUR": "RESEARCH",
}
EXPLORE_ACTIONS_PER_SURFACE = 12      # threshold site: action allowance per discovered page or control
MAX_MORE = 12                         # bodies tried to get one more record (more_bodies)
MAX_SEARCH = 200                      # actions spent on finding the record one refused operation is allowed on (Explorer._search)
MAX_FURTHER = 600                     # actions spent on the other values of one operation (Explorer._further); what is left is named, never cut
MIN_PAGE = 5                          # a list that leaves records out is taken for one page only when it shows this many
EXPLORE_MAX_ACTIONS = 5000            # hard cap; exhausting it makes the exploration INCOMPLETE (UNVERIFIABLE), never PASS


def effect_of(op) -> str | None:
    """read, pure, create, merge, upsert, delete, or None (unclassified: never verified). ``pure``: a computation on no
    entity (manifest.PURE_KINDS, e.g. calculate) stores nothing, the same rule as manifest.is_write_op (run 34: with the
    STATE_MODEL oracle a QA install journey brings, GET /add of kind calculate was "unclassified" and the session
    UNVERIFIABLE). It is not a write; unlike a read it may refuse input it needs (its QA checks decide its answers)."""
    if not isinstance(op, dict):
        return None
    k = op.get("kind")
    if k in PURE_KINDS and not op.get("entity"):
        return "pure"
    if k in READ_KINDS:
        return "read"
    e = EFFECTS.get(k)
    return e if e and op.get("entity") else None


def values_kept(body, record) -> bool:
    """Every submitted field is read back with the same value (JSON equality, so 1 and true differ)."""
    if not isinstance(record, dict) or not isinstance(body or {}, dict):
        return False
    try:        # a non-finite number is not JSON: never "kept" (registers STR-13)
        return all(k in record and json.dumps(record[k], sort_keys=True, allow_nan=False) == json.dumps(v, sort_keys=True, allow_nan=False)
                   for k, v in (body or {}).items())
    except ValueError:
        return False


def state_model_applies(manifest) -> bool:
    return "STATE_MODEL" in (((manifest or {}).get("profile") or {}).get("oracles") or [])


def synth(field):
    f = str(field).lower()
    return 12.5 if any(k in f for k in ("amount", "price", "qty", "quantity", "total", "count")) else f"synthetic-{f}"


def synth_alt(field):
    f = str(field).lower()
    return 37.5 if any(k in f for k in ("amount", "price", "qty", "quantity", "total", "count")) else f"synthetic-{f}-edited"


def more_bodies(body, examples=(), n=2) -> list[dict]:
    """Bodies for the `n`-th record like the one `body` made: the same again, the examples, then with one field after another changed (a name
    may have to be unique, another field may be one of a few values), then with all of them changed."""
    def other(v):
        return f"{v}-{n}" if isinstance(v, str) else v + n - 1 if isinstance(v, (int, float)) and not isinstance(v, bool) else v
    b = dict(body or {})
    return [b, *(copy.deepcopy(x) for x in examples if isinstance(x, dict) and x != b), *({**b, f: other(v)} for f, v in b.items()),
            {f: other(v) for f, v in b.items()}][:MAX_MORE]


def _controls(manifest) -> dict:
    pages = ((manifest or {}).get("interfaces") or {}).get("pages") or {}
    return {c.get("id"): c.get("api") for p in pages.values() for c in (p or []) if isinstance(c, dict)}


def refused(r) -> bool:
    """The product answered, and said that this request is not allowed (4xx)."""
    return 400 <= (r.get("code") or 0) < 500


def journey_examples(manifest) -> dict:
    """Example bodies per operation from the manifest's journeys (untrusted: examples only add inputs, never evidence). Those of an operation
    on a stored record come without the record's id: the exploration has records of its own."""
    ctl, out = _controls(manifest), {}
    ops = {o.get("name"): o for o in ((manifest or {}).get("interfaces") or {}).get("api") or [] if isinstance(o, dict)}
    for j in (manifest or {}).get("journeys") or []:
        for st in j.get("steps") or []:
            if not isinstance(st, dict) or not isinstance(st.get("body"), dict):
                continue
            op = st.get("op") if st.get("do") == "api" else ctl.get(st.get("control")) if st.get("do") == "ui" else None
            if op and ("id" not in st["body"] or effect_of(ops.get(op)) in ("merge", "delete")):
                out.setdefault(op, []).append({k: copy.deepcopy(v) for k, v in st["body"].items() if k != "id"})
    return out


def journey_restart_steps(manifest) -> list[tuple]:
    """(operation, body) of each step a mandatory journey takes before a restart followed by an expected-state check."""
    ctl, out = _controls(manifest), []
    for j in (manifest or {}).get("journeys") or []:
        if not j.get("mandatory", True):
            continue
        st = [x for x in j.get("steps") or [] if isinstance(x, dict)]
        for i, x in enumerate(st):
            if x.get("do") != "restart" or not any(y.get("do") in ("expect_listed", "expect_stored") for y in st[i + 1:]):
                continue
            for y in st[:i]:
                op = y.get("op") if y.get("do") == "api" else ctl.get(y.get("control")) if y.get("do") == "ui" else None
                if op:
                    out.append((op, y.get("body")))
    return out


def journey_restart_ops(manifest) -> set:
    """Operations a mandatory journey exercises before a restart followed by an expected-state check."""
    return {op for op, _body in journey_restart_steps(manifest)}


def values_key(body) -> str:
    """The values of a call without the record's id, in one spelling."""
    return json.dumps({k: v for k, v in (body or {}).items() if k != "id"} if isinstance(body, dict) else {}, sort_keys=True, default=str)


def operation_named(manifest, ops: Mapping) -> Callable[[Mapping], str | None]:
    """action -> the name of the operation it uses: directly, by a control, or by its address. None: none that is known."""
    ctl = _controls(manifest)
    by_path = {(str(o["http"].get("method") or "POST").upper(), o["http"].get("path")): n for n, o in ops.items() if isinstance(o.get("http"), dict)}

    def name(a: Mapping) -> str | None:
        return ctl.get(a.get("control")) if a.get("op") == "click" else a["name"] if a.get("name") is not None \
            else by_path.get((str(a.get("method") or "GET").upper(), a.get("path")))
    return name


def check_writes(manifest, ops: Mapping) -> set:
    """The effects of the actions of QA's checks that may write ("create", "merge", "upsert", "delete"; None: it may be any of them)."""
    named, out = operation_named(manifest, ops), set()
    for c in (manifest or {}).get("checks") or []:
        for a in (c.get("actions") if isinstance(c, dict) else None) or []:
            a = a if isinstance(a, dict) else {}
            kind, method = a.get("op"), str(a.get("method") or "GET").upper()
            if kind in ("page", "restart") or kind == "api" and a.get("name") is None and method in ("GET", "HEAD", "OPTIONS"):
                continue
            out.add(effect_of(ops.get(named(a))))
    return out - {"read", "pure"}


def _accepted(o: Any) -> dict:
    """The answer of a write that the product took, {}: it did not, or nobody can say."""
    r = Explorer._sent(o) if isinstance(o, dict) else {}
    return r if 200 <= (r.get("code") or 0) < 300 else {}


def watched(act: Callable[[dict], dict], manifest, model: "ShadowModel", sent: list) -> Callable[[dict], dict]:
    """``act`` for QA's checks: the model looks before a record is changed and hears of every write that was accepted. ``sent`` gets each
    action with its answer."""
    named = operation_named(manifest, model.ops)

    def f(a: dict) -> dict:
        op = named(a) if a.get("op") in ("api", "click") else None
        model.look(act, op)
        o = act(a)
        sent.append((dict(a), o))
        if r := _accepted(o):
            model.note(op, a.get("body"), r)
        return o
    return f


def merged_operations(approved, reported) -> dict:
    """The operations by name: the APPROVED manifest's, plus those only the running product's sitemap reports (VER-01). The
    sitemap is the candidate's own answer: it may ADD an operation to verify, never redefine an approved one."""
    named = [[o for o in ops or [] if isinstance(o, dict) and o.get("name")] for ops in (reported, approved)]
    return {o["name"]: o for ops in named for o in ops}


def redefined_operations(approved, reported) -> list[tuple[str, str]]:
    """(name, what differs) of each approved operation the sitemap states another kind, entity or required fields for."""
    out, own = [], merged_operations(approved, ())
    for n, o in sorted(merged_operations((), reported).items()):
        said = {k: o[k] for k in ("kind", "entity", "required") if n in own and o.get(k) is not None}
        diff = {k: v for k, v in said.items() if (sorted(map(str, v)) != sorted(map(str, own[n].get(k) or ()))
                                                  if isinstance(v, list) else not same_json(v, own[n].get(k)))}
        if diff:
            out.append((n, f"the sitemap states {diff}, the approved manifest { {k: own[n].get(k) for k in diff} }"))
    return out


class ShadowModel:
    def __init__(self, ops, pages=(), page_views=None, transforms=None, approved=None):
        self.ops = {o["name"]: o for o in ops if isinstance(o, dict) and o.get("name")}
        # intended normalisation comes from the APPROVED manifest's operations only, never from the running product
        self.transforms = {n: dict(o.get("transform") or {}) for n, o in self.ops.items()} if transforms is None else dict(transforms)
        self.pages = sorted(set(pages or ()))
        self.page_views = dict(page_views or {})
        self.state: dict = {}
        self.dirty_since_restart: set = set()
        self.unverified: set = set()
        self.failed_reads: set = set()
        self.twice: list = []                      # what the last reads showed more than once
        self.no_store = None                       # the store's path, when the last look found no file there
        self.again: dict = {}                      # page -> {record: how often it is shown}, where only a person can say if that is meant
        self.taken: dict[str, set] = {}                         # operation -> the values (values_key) the product took on a record known here
        # what each view showed: some views show only some records (V-RE-02), where the approved operations declare it (V-XD-01)
        self.shown = ShownSoFar(approved=self.ops.values() if approved is None else approved)
        self.checks_made: set = set()              # (entity, record) that QA's checks made, and that they changed
        self.checks_changed: set = set()

    def views_of(self, ent):
        out = []
        for n, o in sorted(self.ops.items()):
            if o.get("entity") != ent or o.get("kind") not in READ_KINDS:
                continue
            if o.get("kind") in VIEW_KINDS:
                out.append(n)
            else:
                self.unverified.add((n, f"read kind {o.get('kind')!r} has no projection of the expected state"))
        return out

    def _full_views(self, ent):
        narrow = narrowed_lists(self.ops.values())
        return [n for n in self.views_of(ent) if n not in narrow
                if self.ops[n].get("kind") == "list" or (self.ops[n].get("kind") == "search" and not self.ops[n].get("required"))]

    def entities(self):
        return sorted({o.get("entity") for o in self.ops.values() if o.get("entity")})

    def _ans(self, view, o, allowed):
        extra = sorted(k for k in o if k not in allowed) if isinstance(o, dict) else ["<not an object>"]
        if extra:
            self.unverified.add((view, f"answer part(s) {extra} not compared with the expected state"))

    def read_view(self, do, view, ent):
        o = do({"op": "api", "name": view}) if view != "db" else do({"op": "db", "entity": ent})
        self.no_store = o.get("path") if view == "db" and isinstance(o, dict) and o.get("error") == OR.NO_DATABASE else None
        if self.no_store is not None:
            return {}                              # no fault before the first write; :meth:`diff` says so where records are expected
        if not isinstance(o, dict) or o.get("status") in ("DOWN", "FAIL") or (o.get("code") or 200) >= 400:
            self.failed_reads.add(view)
            return {}
        if view != "db":
            self._ans(view, o, LIST_ANSWER_KEYS)
            self.twice += shown_twice(view, o)
        rec = o.get("records")
        if not isinstance(rec, dict):
            rec = {i: None for i in (o.get("items") if view != "db" else o.get("rows")) or []}
        return rec

    def snapshot(self, do) -> dict:
        """{entity: its records as its first full view, or else the store, shows them now}, without an entity that could not be read."""
        kept, out = (set(self.failed_reads), list(self.twice)), {}
        for ent in self.entities():
            view = (self._full_views(ent) or ["db"])[0]
            self.failed_reads = set()
            got = self.read_view(do, view, ent)
            if not self.failed_reads:
                out[ent] = {k: {f: x for f, x in v.items() if f != "id"} if isinstance(v, dict) else {} for k, v in got.items()}
        self.failed_reads, self.twice = kept
        return out

    def look(self, do, name) -> None:
        """Before the operation ``name`` changes a record: what the lists and pages of its entity show now. A view that shows only some
        records leaves the changed one out afterwards; only a view that was seen to show it before is known to do so on purpose."""
        op = self.ops.get(name)
        if effect_of(op) not in ("merge", "upsert"):
            return
        ent, kept = op.get("entity"), (set(self.failed_reads), list(self.twice), self.no_store, set(self.unverified))
        for v in self.views_of(ent):
            if self.ops[v].get("kind") == "list":
                self.failed_reads = set()
                got = self.read_view(do, v, ent)
                if not self.failed_reads:
                    self.shown.show(ent, v, got)
        for p in self.pages:
            o = do({"op": "page", "page": p})
            if isinstance(o, dict) and self.page_entity(p, o.get("controls")) == ent:
                self.shown.show(ent, f"page:{p}", [i for k, x in o.items() if k not in PAGE_PROTOCOL_KEYS and isinstance(x, (list, dict))
                                                   for i in x if isinstance(i, str)])
        self.failed_reads, self.twice, self.no_store, self.unverified = kept

    def note(self, name, body, resp) -> None:
        """An accepted write of one of QA's checks. The expected state itself is taken over at their end (:meth:`adopt`, :meth:`hear`)."""
        op, body = self.ops.get(name), body if isinstance(body, dict) else {}
        eff, ent, rid = effect_of(op), (op or {}).get("entity"), resp.get("id") or body.get("id")
        if eff not in ("create", "merge", "upsert", "delete") or rid is None:
            return
        known = rid in self.state.get(ent, {}) or (ent, rid) in self.checks_made
        if eff == "delete":
            self.checks_made.discard((ent, rid))
            self.checks_changed.discard((ent, rid))
        elif known and eff != "create":
            self.shown.change(ent, rid, body, name)
            self.checks_changed.add((ent, rid))
        elif not known and eff != "merge":
            self.shown.make(ent, rid)
            self.checks_made.add((ent, rid))

    def adopt(self, before: Mapping, after: Mapping, writes: set) -> None:
        """V-F1-5: what the product's records became between two snapshots while QA's checks wrote (``writes``: their effects) belongs to
        the expected state. Only that: a record that was lost or wrong before the checks is in neither snapshot and stays a fault, and a
        check that only creates explains no lost and no changed record."""
        for ent in before.keys() & after.keys():
            old, new, st = before[ent], after[ent], self.state.setdefault(ent, {})
            for rid in new.keys() - old.keys():
                st.setdefault(rid, copy.deepcopy(new[rid]))
            if writes - {"create"}:
                for rid in new.keys() & old.keys() & st.keys():
                    st[rid].update({f: copy.deepcopy(x) for f, x in new[rid].items() if f not in old[rid] or old[rid][f] != x})
            if writes & {"delete", None}:
                for rid in old.keys() - new.keys():
                    if (ent, rid) not in self.checks_changed:      # a changed one may be left out on purpose, and a lost one is a fault
                        st.pop(rid, None)

    def hear(self, manifest, sent, do) -> None:
        """The checks' accepted writes (``sent``: action and answer) by a known operation, in their order, as :meth:`apply` takes a journey's: a
        record that a check made itself and closed is in no list now, and still belongs to the expected state. What a check wrote in another
        way is in :meth:`adopt` alone: where that may have deleted a record, only one that the store still holds is added."""
        named, unknown = operation_named(manifest, self.ops), False
        for a, o in sent:
            if not (r := _accepted(o)) or a.get("op") not in ("api", "click"):
                continue
            op = self.ops.get(named(a))
            if (op or {}).get("entity"):
                self.apply(named(a), a.get("body"), r, told=True)
            unknown |= effect_of(op) is None and (a["op"] == "click" or a.get("name") is not None
                                                  or str(a.get("method") or "GET").upper() not in ("GET", "HEAD", "OPTIONS"))
        for ent in {e for e, _rid in self.checks_made} if unknown else ():
            kept, held = (set(self.failed_reads), self.no_store), self.read_view(do, "db", ent)
            self.failed_reads, self.no_store = kept
            for rid in [r for e, r in self.checks_made if e == ent and r not in held]:
                self.state.get(ent, {}).pop(rid, None)

    def baseline(self, do):
        for ent in self.entities():
            if ent in self.state:
                continue
            views = self._full_views(ent) or ["db"]
            self.state[ent] = {k: (copy.deepcopy(v) if isinstance(v, dict) else {}) for k, v in self.read_view(do, views[0], ent).items()}
            for v in self.state[ent].values():
                v.pop("id", None)

    def apply(self, name, body, resp, told=False):
        """``told``: the views heard of this write when it was made (:meth:`note`)."""
        op = self.ops.get(name)
        eff = effect_of(op)
        if eff in (None, "read", "pure"):
            return None
        ent = op["entity"]
        st = self.state.setdefault(ent, {})
        b = {k: v for k, v in (body or {}).items() if k != "id"} if isinstance(body, dict) else {}
        for f, ops in (self.transforms.get(name) or {}).items():
            if f in b:
                try:
                    b[f] = OR.normalise(b[f], ops)
                except OR.Unverifiable:
                    self.unverified.add((name, f"unknown normaliser for {f}"))
        rid = (resp or {}).get("id") or ((body or {}).get("id") if isinstance(body, dict) else None)
        if eff == "create" or (eff == "upsert" and rid not in st):
            if not (resp or {}).get("id") and eff == "create":
                return "NO_ID"
            st[rid] = dict(b)
            if not told:
                self.shown.make(ent, rid)
        elif eff in ("merge", "upsert"):
            if rid in st:
                st[rid].update(b)
                self.taken.setdefault(name, set()).add(values_key(body))
                if not told:
                    self.shown.change(ent, rid, body, name)
        elif eff == "delete":
            st.pop(rid, None)
        self.dirty_since_restart.add(ent)
        return rid

    def page_entity(self, page, controls):
        if page in self.page_views:
            return self.page_views[page]
        return entity_of_controls(controls, {n: o.get("entity") for n, o in self.ops.items()})

    def _cmp_set(self, v, exp, got, out, exact=True):
        for rid, vals in exp.items():
            if rid not in got:
                out.append((v, rid, "missing"))
            elif got[rid] is not None and not values_kept(vals, got[rid]):
                out.append((v, rid, "values differ"))
            elif got[rid] is None and vals and v != "db" and not v.startswith("page:"):
                out.append((v, rid, "values not observable"))
        if exact:
            for rid in got:
                if rid not in exp:
                    out.append((v, rid, "unexpected record"))

    def diff(self, do, ent, durable=False):
        out = []
        self.twice = []
        exp = self.state.get(ent, {})
        full, narrow = self._full_views(ent), narrowed_lists(self.ops.values())
        for v in self.views_of(ent):
            k = self.ops[v].get("kind")
            if v in full or v in narrow:
                self._cmp_set(v, exp, self.read_view(do, v, ent), out)
            elif k == "search":
                for rid, vals in sorted(exp.items()):
                    q = {f: vals.get(f) for f in self.ops[v].get("required") or []}
                    if any(x is None for x in q.values()):
                        self.unverified.add((v, f"no query values for record {rid}"))
                        continue
                    o = do({"op": "api", "name": v, "body": q})
                    self._ans(v, o, LIST_ANSWER_KEYS)
                    self.twice += shown_twice(v, o)
                    got = o.get("records") if isinstance(o.get("records"), dict) else {i: None for i in o.get("items") or []}
                    self._cmp_set(v, {rid: vals}, got, out, exact=False)
            else:
                for rid, vals in sorted(exp.items()):
                    o = do({"op": "api", "name": v, "body": {"id": rid}})
                    self._ans(v, o, RECORD_ANSWER_KEYS)
                    if (o.get("code") or 0) == 404:
                        out.append((v, rid, "missing"))
                        continue
                    r = o.get("record")
                    if not isinstance(r, dict):
                        if (o.get("code") or 0) >= 400:
                            out.append((v, rid, "missing"))
                        else:
                            self.unverified.add((v, "detail answer without a record"))
                        continue
                    if str(r.get("id", rid)) != str(rid) or not values_kept(vals, r):
                        out.append((v, rid, "values differ"))
        for p in self.pages:
            o = do({"op": "page", "page": p})
            shown = {k: x for k, x in o.items() if k not in PAGE_PROTOCOL_KEYS} if isinstance(o, dict) else {}
            if not shown:
                continue
            pe = self.page_entity(p, o.get("controls"))
            if pe is None:
                self.unverified.add((f"page:{p}", f"page displays {sorted(shown)} and its entity is not known (declare interfaces.page_views)"))
                continue
            if pe != ent:
                continue
            self.twice += shown_twice(f"page:{p}", o)
            if o.get("shown_again"):
                self.again.setdefault(p, {}).update(o["shown_again"])
            for k, x in shown.items():
                if isinstance(x, list) and all(isinstance(i, str) for i in x):
                    self._cmp_set(f"page:{p}", exp, {i: None for i in x}, out)
                elif isinstance(x, dict) and all(isinstance(r, dict) for r in x.values()):
                    self._cmp_set(f"page:{p}", exp, x, out)
                else:
                    self.unverified.add((f"page:{p}", f"displayed part {k!r} is not a list of record ids or a map of records"))
        if durable or not full:
            stored = self.read_view(do, "db", ent)
            if self.no_store is not None and exp:
                out.append(("db", self.no_store, NO_STORE))
            else:
                self._cmp_set("db", exp, stored, out)
        out += [(v, None, "observation failed") for v in sorted(self.failed_reads)]
        self.failed_reads = set()
        return out + list(dict.fromkeys(self.twice))


def run_journeys(act: Callable[[dict], dict], manifest: Mapping, model: ShadowModel | None = None, names: Iterable[str] | None = None) -> list[dict]:
    """The manifest's journeys through the product's own interfaces; the model is SESSION-wide. ``names``: as in OR.run_checks."""
    ctl_op, known = _controls(manifest), None if names is None else OR.known_names(manifest, names)
    if model is not None:
        model.baseline(act)
    out = []
    for j in manifest.get("journeys", []):
        trace, ok, why, obs_j, unv = [], True, "", [], False
        for st in j.get("steps", []):
            d = st["do"]
            if model is not None and d in ("ui", "api"):
                model.look(act, st.get("op") if d == "api" else ctl_op.get(st.get("control")))
            if d == "ui":
                o = act({"op": "click", "control": st["control"], "body": st.get("body")})
                trace.append(("click", st["control"], o.get("status")))
            elif d == "api":
                o = act({"op": "api", "name": st["op"], "body": st.get("body")})
                trace.append(("api", st["op"], o.get("code")))
            elif d == "restart":
                o = act({"op": "restart"})
                trace.append(("restart", o.get("status")))
            elif d == "cli":                                      # CR-0017 part 1: a declared command, product sandbox
                o = act({"op": "cli", "name": st.get("command")})
                trace.append(("cli", st.get("command"), o.get("exit")))
            elif d in ("expect_listed", "expect_stored", "check"):
                o = {}
            elif d == "observe":
                o = act(dict(st.get("action") or {}))
                trace.append(("observe", (st.get("action") or {}).get("op"), o.get("code") or o.get("status")))
            else:
                o = {"status": "FAIL"}
            resp = o.get("response") or o
            if d in ("ui", "api"):
                if o.get("status") == "DOWN" or (resp.get("code") or 0) >= 400 or (d == "ui" and not o.get("network") and not o.get("ui")):
                    ok, why = False, f"step {d} {st.get('control') or st.get('op')}: {resp.get('code') or o.get('status')} network={o.get('network')}"
                    break
                name = st.get("op") if d == "api" else ctl_op.get(st.get("control"))
                obs_j.append({"action": {"op": d, "name": name}, "observation": resp, "t_ms": o.get("t_ms"),
                              "latency_ms": o.get("latency_ms"), "unauthenticated": False})
                if model is not None and model.apply(name, st.get("body"), resp) == "NO_ID":
                    ok, why = False, f"step {d} {name}: a create returned no id"
                    break
            elif d == "restart":
                if o.get("status") != "PASS":
                    ok, why = False, "restart failed"
                    break
            elif d == "cli":
                if o.get("status") != "PASS":
                    said = " ".join(str(o.get("tail") or "").split())[-300:]     # run 34: say why, not only the code
                    ok, why = False, (f"step cli {st.get('command')}: {o.get('error') or 'exit ' + str(o.get('exit'))}"
                                      + (f" ({said})" if said else ""))
                    break
            elif d == "expect_listed":
                if model is None:
                    ok, why, unv = False, "expect_listed needs the STATE_MODEL oracle (product profile)", True
                    break
                ent = (model.ops.get(st.get("op")) or {}).get("entity")
                if not ent:
                    ok, why = False, f"expect_listed {st.get('op')}: not a list operation of a known entity"
                    break
                diff = [x for x in model.diff(act, ent) if x[0] == st["op"] and not (x[2] == "missing" and model.shown.declares(ent, x[0], x[1]))]
                trace.append(("list", st["op"], len(diff)))
                if diff:
                    ok, why = False, f"view {st['op']} differs from the expected state: {diff[:3]}"
                    break
            elif d == "observe":
                obs_j.append({"action": st.get("action"), "observation": o, "t_ms": o.get("t_ms"), "latency_ms": o.get("latency_ms"),
                              "unauthenticated": bool((st.get("action") or {}).get("unauthenticated"))})
            elif d == "check":
                v, w = OR.decide(st.get("oracle"), obs_j, known)
                trace.append(("check", (st.get("oracle") or {}).get("type"), v))
                if v != "PASS":
                    ok, why, unv = False, f"check {(st.get('oracle') or {}).get('type')}: {v} {w}", unv or v == "UNVERIFIABLE"
                    break
            elif d == "expect_stored":
                if model is None:
                    ok, why, unv = False, "expect_stored needs the STATE_MODEL oracle (product profile)", True
                    break
                f = file_expectation(st)
                if f is not None:                                 # CR-0017 part 1: installer state under the install target
                    q = {"op": "file", "path": f.get("path")}
                    if f.get("contains") is not None:
                        q["contains"] = f["contains"]
                    o = act(q)
                    trace.append(("file", f.get("path"), o.get("status")))
                    if o.get("status") != "PASS":
                        ok, why = False, f"expect_stored file {f.get('path')}: {o.get('error') or o.get('status')}"
                        break
                    if f.get("digest") is not None and o.get("digest") != f["digest"]:
                        ok, why = False, f"expect_stored file {f.get('path')}: content digest {o.get('digest')} != {f['digest']}"
                        break
                    if f.get("contains") is not None and o.get("contains") is not True:
                        ok, why = False, f"expect_stored file {f.get('path')}: the required content is missing"
                        break
                    continue
                diff = [x for x in model.diff(act, st.get("entity"), durable=True) if x[0] == "db"]
                trace.append(("db", st.get("entity"), len(diff)))
                if diff:
                    ok, why = False, f"durable store differs from the expected state: {diff[:3]}"
                    break
            else:
                ok, why = False, f"unknown step {d}"
                break
        out.append({"id": j["id"], "mandatory": j.get("mandatory", True), "criteria": list(j.get("criteria", [])),
                    "verdict": "PASS" if ok else ("UNVERIFIABLE" if unv else "FAIL"), "reason": why, "trace": trace,
                    **({} if j.get("mandatory", True) else {"mandatory": False})})
    return out


def shown_twice(view, answer) -> list[tuple]:
    """FR-06-3: the records that a list, a search or a page shows more than once, as the adapter found them (``twice``), as differences from the
    expected state. The records themselves reach the model by id, where a second one can no longer be seen."""
    return [(view, str(r), TWICE) for r in (answer.get("twice") if isinstance(answer, dict) else None) or []]


class _Exhausted(Exception):
    pass


class Explorer:
    """Deterministic exploratory job over act() with generic oracles only (see module docstring)."""

    def __init__(self, act, surfaces, budget=None):
        self.act, self.surfaces, self.budget = act, surfaces, budget
        self.trajectory, self.findings = [], []
        self.questions: list[dict] = []                         # {page, its remark}: only a person can say whether that is meant
        self.complete = self.exhausted = False
        self.refused: list = []                                 # operations the product refused on every record and after every step tried
        self.untried: dict[str, list] = {}                      # operation -> the values named for it that the product took on no record
        self.named: dict[tuple, dict] = {}                      # (operation, values_key) -> those of its values that the manifest names
        self._further_at: dict[str, tuple] = {}                 # operation -> its action, entity, record, values left, histories they were tried after
        self._own_budget = budget is None                       # the allowance is worked out here (_run), nobody set one
        self.used = 0
        self.write_ops, self.verified_writes, self.unclassified = set(), set(), set()
        self._sizes: dict[str, tuple[set, set]] = {}            # list view -> how many records it showed: all it should, or fewer
        self._wents: dict[str, str] = {}                        # write -> its entity
        self._made = 1                                          # how often one more record was asked for: names that must be unique go on
        self._makers: dict[str, tuple] = {}                     # entity -> the action, its operation and the body that made a record of it
        self._clicks: dict[int, tuple] = {}                     # index in _later -> the finding of the control whose write it was
        self._steps: dict[tuple, list] = {}                     # (entity, record) -> its accepted changes: the action, its operation, its values
        self._later: list[tuple] = []                           # what a view that never showed an unchanged record leaves out: judged at the end

    def _do(self, a):
        if self.budget is not None and self.used >= self.budget:
            self.exhausted = True
            raise _Exhausted()
        self.used += 1
        o = self.act(a)
        self.trajectory.append({"action": a, "observation": {k: v for k, v in o.items() if k != "lines"}})
        return o

    def _find(self, cls, where, repro, detail="", mandatory=True):
        same = next((f for f in self.findings if f["class"] == cls and f["where"] == where), None)
        if same is not None and (same["mandatory"] or not mandatory):
            return                                              # one finding per class and place
        if same is not None:
            self.findings.remove(same)                          # a failure is never hidden behind a remark (V-PA-01)
        self.findings.append({"class": cls, "where": where, "reproduction": copy.deepcopy(repro), "mandatory": mandatory,
                              "detail": str(detail)[:500]})

    def run(self):
        try:
            self._run()
            self.complete = not self.exhausted
        except _Exhausted:
            self.complete = False
        self._judge_later()
        for page, n in sorted(self.M.again.items()):
            self._find("VIEW_MISMATCH", f"records shown more than once on {page}", [
                {"record": r, "times": k, "question": f"{r} is shown {k} times on {page}: intended?"} for r, k in sorted(n.items())[:20]],
                "a question for the person who reviews the product", mandatory=False)
            self.questions.append({"page": page, "finding": self.findings[-1]})
        return self

    def _subject(self, name, ent, examples):
        """The record operation `name` is tried on: one no change took out of a list or page, or nobody would see what this change does to
        them (V-ZE-01). A new one is made when there is none, as long as the product accepts one of :func:`more_bodies`. An operation that puts
        records back is tried on one that is out."""
        shown, ids = self.M.shown, self.M.state.get(ent) or {}
        shown.know(self.M.ops.values())

        def seen(rid):
            return shown.showing(ent, rid), str(rid)

        def fit():
            out = {r for r in ids if shown.out(ent, r)}
            return max((out if name in shown.returns else ()) or ids.keys() - out, key=seen, default=None)
        if ids and fit() is None:
            self._another(ent, examples)
        return fit() if fit() is not None else max(ids, key=seen, default=None)

    def _another(self, ent, examples):
        """The id of one more record, made as the first one was; None where the product takes none of :func:`more_bodies`."""
        action, maker, body = self._makers.get(ent) or (None, None, None)
        self._made += 1
        for b in more_bodies(body, examples.get(maker) or (), self._made) if maker else ():
            r = self._sent(self._do({**action, "body": b}))
            if (r.get("code") or 500) < 300 and (rid := self.M.apply(maker, b, r)) not in (None, "NO_ID"):
                self._check(ent, maker)
                if rid in (self.M.state.get(ent) or {}):
                    return rid
        return None

    @staticmethod
    def _sent(o):
        """The answer of the operation, sent directly or by a control ({}: the control sent nothing)."""
        return o.get("response") or {} if "network" in o or "response" in o else o

    def _applied(self, action, name, ent, body, r):
        """The accepted write in the expected state, and noted as a step of its record."""
        t = self.M.apply(name, body, r)
        rid = (body or {}).get("id") if isinstance(body, dict) else None
        if ent and rid is not None and effect_of(self.M.ops.get(name)) in ("merge", "upsert", None):
            self._steps.setdefault((ent, str(rid)), []).append((action, name, {k: v for k, v in body.items() if k != "id"}))
        return t

    def _values(self, name, fields, examples):
        """Bodies (without the id) an operation on a stored record is tried with: first made up values, then the values its declaration names and
        the examples. None is cut: what the product takes on no record is named in the reasons (V-OBB-01)."""
        base = {f: synth_alt(f) for f in fields if f != "id"}
        said = [*self.M.shown.declared.get(name, ()), *self.M.shown.returns.get(name, ())]
        more = [{**base, **{f: v[min(n, len(v) - 1)] for f, v in w.items()}} for _view, w in said if w for n in range(max(map(len, w.values())))]
        more += [dict(b) for b in examples.get(name) or () if isinstance(b, dict)]
        out: dict[str, dict] = {}
        for b in [base, *more]:
            out.setdefault(values_key(b), b)
        for b in out.values():                                  # for the reasons: without the made up ones, unless there are no others
            self.named[name, values_key(b)] = {f: v for f, v in b.items() if f != "id" and (f not in base or v != base[f])} or b
        return list(out.values())

    @contextmanager
    def _beside(self):
        """What is done here takes nothing away from the rest of the exploration, unless somebody set its budget."""
        start = self.used
        try:
            yield
        finally:
            if self._own_budget:
                self.budget = min(self.budget + self.used - start, EXPLORE_MAX_ACTIONS)

    def _way(self, ent, rid):
        """The accepted changes of the record, in their order."""
        return tuple(json.dumps(s[1:], sort_keys=True, default=str) for s in self._steps.get((ent, str(rid)), ()))

    def _routes(self, ent, rids):
        """Ways to take a new record on: as each of these records went, then all steps the product took so far in turn, and with one left out."""
        walks = sorted({self._way(ent, r): [*self._steps[(ent, str(r))]] for r in rids if self._way(ent, r)}.items(), key=lambda x: (len(x[0]), x[0]))
        every = list({json.dumps(s[1:], sort_keys=True, default=str): s for (e, _r), said in self._steps.items() if e == ent for s in said}.values())
        return [w for _k, w in walks] + [every] + [[s for s in every if s is not x] for x in every if len(every) > 2]

    def _step(self, ent, rid, step):
        """An accepted change of another record, on this one. False: not allowed here."""
        action, name, v = step
        r = self._sent(self._do({**action, "body": {**v, "id": rid}}))
        if (r.get("code") or 500) >= 300:
            return False
        self._applied(action, name, ent, {**v, "id": rid}, r)
        self._check(ent, name)
        return True

    def _try(self, action, name, ent, fields, examples):
        """One operation on a stored record, on the first record the product allows it on (V-XDD-01): the one it is seen best on
        (:meth:`_subject`), and when the product refuses it there, :meth:`_search`. Returns the observation and the body sent."""
        values, first = self._values(name, fields, examples), self._subject(name, ent, examples)
        o, body = {}, {**values[0], "id": first} if first is not None else {f: synth(f) for f in fields}
        with self._beside():
            for v in values if first is not None else ({},):
                body = {**v, "id": first} if first is not None else body
                o = self._do({**action, "body": body})
                if not refused(self._sent(o)):
                    return o, body
        return (self._search(action, name, ent, values, first, examples) if first is not None and ent else None) or (o, body)

    def _further(self, name):
        """One operation may take a record through several states ({"state": "paid"}, then "sent", then "done"; V-RBB-02), and through others on
        another branch: after the value the product accepted, each other one the manifest names is tried on the same record, again after every
        one it accepts, and each accepted one is compared. What is left is tried on new records, from the start and after each step the product
        took so far (V-OBB-01). A value accepted nowhere is told (``untried``). False: a value lost the record or broke the product."""
        action, ent, rid, left, tried = self._further_at[name]
        start = self.used

        def spent():
            return self.used - start > MAX_FURTHER

        def on(rid):
            """The values left, on this record as it is now and after each one it takes."""
            while left and rid in (self.M.state.get(ent) or {}) and self._way(ent, rid) not in tried:
                for v in left:
                    said = {**v, "id": rid}
                    o = self._sent(self._do({**action, "body": said}))
                    if o.get("status") == "DOWN" or (o.get("code") or 500) >= 500:
                        self._find("SERVER_ERROR", name, self.trajectory[-1:])
                        if o.get("status") == "DOWN":
                            self._do({"op": "start"})
                        return False
                    if (o.get("code") or 500) < 300:
                        break
                else:
                    tried.add(self._way(ent, rid))
                    return True
                left.remove(v)
                self._applied(action, name, ent, said, o)
                if not self._check(ent, name):
                    return False
            return True
        try:
            with self._beside():
                if not on(rid):
                    return False
                found = True
                while left and found and not spent():
                    found = False
                    for route in [[], *self._routes(ent, sorted({r for e, r in self._steps if e == ent}))]:
                        ways = [tuple(json.dumps(s[1:], sort_keys=True, default=str) for s in route[:n]) for n in range(len(route) + 1)]
                        if spent() or not left or all(w in tried for w in ways):
                            continue
                        rid, before = self._another(ent, self.surfaces.get("examples") or {}), len(left)
                        if rid is None:
                            return True
                        for step in [None, *route]:
                            if spent() or len(left) < before or step is not None and not self._step(ent, rid, step):
                                continue
                            if not on(rid):
                                return False
                        found = found or len(left) < before
            return True
        finally:
            self.untried[name] = left

    def _search(self, action, name, ent, values, first, examples):
        """A step may be allowed only after another one (pay after approve, reopen after close): the operation is tried on the records earlier
        steps changed, then on new records after each step another record took, then after all steps the product took so far, in turn and with one
        of them left out. What a view no longer shows of such a record stays unjudged there. None: refused wherever it was tried."""
        start = self.used

        def attempt(rid):
            for v in values:
                o = self._do({**action, "body": {**v, "id": rid}})
                if not refused(self._sent(o)):
                    return o, {**v, "id": rid}
            return None

        def spent():
            return self.used - start > MAX_SEARCH
        with self._beside():
            tried = {self._way(ent, first)}
            known = sorted((r for r in self.M.state.get(ent) or {} if r != first),
                           key=lambda r: (len(self.M.shown.out(ent, r)), len(self._way(ent, r)), str(r)))
            for rid in known:                                       # one record per history; of older ones, whose history nobody knows, a few
                old = self.M.shown.old(ent, rid) and len([t for t in tried if t and t[0] == "old"]) < 3
                mark = ("old", str(rid)) if old else self._way(ent, rid)
                if mark in tried or spent():
                    continue
                tried.add(mark)
                if (found := attempt(rid)) is not None:
                    return found
            for route in self._routes(ent, known + [first]):
                rid = None if spent() else self._another(ent, examples)
                if rid is None:
                    return None
                for step in route:
                    if spent() or not self._step(ent, rid, step):
                        continue
                    if self._way(ent, rid) not in tried:
                        tried.add(self._way(ent, rid))
                        if (found := attempt(rid)) is not None:
                            return found
            return None

    def _check(self, ent, where, cls_missing="NOT_PERSISTED", durable=False):
        d = self.M.diff(self._do, ent, durable=durable)
        for view in dict.fromkeys(x[0] for x in d if x[2] == TWICE):              # a wrong view; what was written is stored all the same
            self._find("VIEW_MISMATCH", view.removeprefix("page:"), self.trajectory[-4:], [x for x in d if x[0] == view and x[2] == TWICE][:3])
        for x in d:
            if x[2] == NO_STORE:                                                  # the store named in the manifest, not data the product lost
                self._find("OBSERVATION_FAILED", where, self.trajectory[-4:], [x])
        whole = not any(x[2] == NO_STORE for x in d)
        d = self._explained(ent, where, [x for x in d if x[2] not in (TWICE, NO_STORE)], durable)
        if not d and not whole:
            return False
        if not d:
            return True
        failed = [x for x in d if x[2] == "observation failed"]
        if failed:
            self._find("OBSERVATION_FAILED", where, self.trajectory[-4:], failed[:3])
        d = [x for x in d if x[2] != "observation failed"]
        if not d:
            return False
        base = set(self.M._full_views(ent)) | {"db"}
        core = [x for x in d if x[0] in base]
        extra = [x for x in core if x[2] == "unexpected record"]
        miss = [x for x in core if x[2] != "unexpected record"]
        if miss:
            self._find(cls_missing, where, self.trajectory[-4:], self._said(ent, miss))
        if extra:
            self._find("UNEXPECTED_STATE", where, self.trajectory[-4:], extra[:3])
        if not core:
            self._find("VIEW_MISMATCH", where, self.trajectory[-4:], self._said(ent, d))
        for v, rid, why in core:
            if why == "unexpected record":
                self.M.state.setdefault(ent, {})[rid] = {}
            elif v != "db":
                self.M.state.get(ent, {}).pop(rid, None)
        return False

    def _said(self, ent, d):
        """The differences, and first what the approved interface would have to declare for them to be right (V-XD-01)."""
        return next((f"{why}. {d[:3]}" for v, rid, what in d if what == "missing" and (why := self.M.shown.undeclared(ent, v, rid))), d[:3])

    def _explained(self, ent, where, d, durable):
        """`d` without the records a view leaves out for a reason (V-RE-02, asmh.verify.partial_views; :meth:`_beyond_pages`). What only
        the rest of the exploration can explain is put aside for :meth:`_judge_later`."""
        shown, narrow = self.M.shown, narrowed_lists(self.M.ops.values())
        shown.know(self.M.ops.values())
        failed = {x[0] for x in d if x[2] == "observation failed"}
        exp, short = self.M.state.get(ent, {}), {}
        for v, rid, why in d:
            if why == "missing":
                short.setdefault(v, set()).add(rid)
        views = [v for v in [*self.M.views_of(ent), *(f"page:{p}" for p in self.M.pages)] if v not in failed]
        lists = [v for v in views if v.startswith("page:") or self.M.ops[v].get("kind") == "list"]
        rest = self._beyond_pages(ent, d)
        later, pages = [], self._pages_of(ent)
        listed = [v for v in lists if not v.startswith("page:") or v in pages]
        gone = [x for x in rest if x[2] == "missing" and x[0] in lists]
        if gone:
            full = {*self.M._full_views(ent), *(v for v in views if v not in lists and self.M.ops[v].get("kind") != "search")}
            o = self._do({"op": "db", "entity": ent})
            rows = (o.get("records") if isinstance(o.get("records"), dict) else o.get("rows")) or ()
            held = {x[1] for x in gone if x[1] in rows or any(v not in failed and x[1] not in short.get(v, ()) for v in full - {x[0]})}
            for x in [x for x in gone if x[1] in held]:
                if x[0] in narrow or shown.left(ent, x[0], x[1], any(v != x[0] and x[1] not in short.get(v, ()) for v in listed)):
                    if not shown.declares(ent, x[0], x[1]):            # what the approved interface says needs no remark
                        self._find("VIEW_MISMATCH", f"view {x[0]}", self.trajectory[-4:], f"it shows only some records: {x[1]} is left out "
                                   + ("(its name says so)" if x[0] in narrow else "since it was changed"), mandatory=False)
                    rest.remove(x)
                elif shown.old(ent, x[1]) or (x[0].startswith("page:") and not shown.seen_unchanged(ent, x[0])):
                    later.append(x)
        if any(x[2] == "unexpected record" and x[0] == "db" and shown.old(ent, x[1]) for x in rest) and (full := self.M._full_views(ent)):
            later += [x for x in rest if x[2] == "unexpected record" and x[0] == "db" and shown.old(ent, x[1])]
            for x in later:                                    # the store has older records than the list the exploration started from
                self.M.state.setdefault(ent, {}).setdefault(x[1], {})
                short.setdefault(full[0], set()).add(x[1])
        for x in later:
            rest.remove(x)
            self._later.append((ent, where, x, shown.changed(ent, x[1]), copy.deepcopy(self.trajectory[-4:]), durable))
        for v in lists:
            shown.show(ent, v, [i for i in exp if i not in short.get(v, ())] if v in short or not v.startswith("page:") or v in pages
                       else ())
        return rest

    def _pages_of(self, ent):
        """The pages known to show the entity (a page of something else has no difference to report, and shows nothing of it)."""
        out = set()
        for e in reversed(self.trajectory):
            a, o = e["action"], e["observation"]
            if a.get("op") == "page" and self.M.page_entity(a.get("page"), o.get("controls")) == ent:
                out.add(f"page:{a.get('page')}")
        return out

    def _judge_later(self):
        """What the exploration showed until its end explains a record that was left out, or it is the finding it was."""
        for n, (ent, where, (v, rid, why), changed, repro, durable) in enumerate(self._later):
            full = self.M._full_views(ent)
            if self.M.shown.explains(ent, full[0] if v == "db" and full else v, rid, changed):
                self._find("VIEW_MISMATCH", f"view {full[0] if v == 'db' else v}", repro, f"it shows only some records: {rid} is left out",
                           mandatory=False)
                continue
            core = v == "db" or v in full
            self._find("UNEXPECTED_STATE" if why != "missing" else "VIEW_MISMATCH" if not core else
                       "STATE_LOST_ON_RESTART" if durable else "NOT_PERSISTED", where, repro, [(v, rid, why)])
            if n in self._clicks:
                self._find(self._clicks[n][0], where, repro, self._clicks[n][1])
            self.verified_writes -= {w for w, e in self._wents.items() if e == ent} if durable else {where}

    def _beyond_pages(self, ent, d):
        """`d` without the records a list or a page does not show although the product has them: a list may be one page (the rule of
        asmh.verify.explorer_job). A page that leaves records out is full, so it always shows the same number, MIN_PAGE or more; the
        durable store says that the product has them (the check after a restart needs it too). Anything else is still a finding, as in
        the reference: in a shorter list a hidden record is a lost one, which nobody would find if it were taken for a page."""
        lists = [v for v in {*self.M._full_views(ent), *(f"page:{p}" for p in self.M.pages)} if (v, None, "observation failed") not in d]
        short: dict[str, list] = {v: [x[1] for x in d if x[0] == v and x[2] == "missing"] for v in lists}
        for v in lists:
            n = len(self.M.state.get(ent, {})) - len(short[v]) + sum(x[0] == v and x[2] == "unexpected record" for x in d)
            if v.startswith("page:") and not short[v]:
                continue                                       # nothing is missing, or it is a page of something else
            self._sizes.setdefault(v, (set(), set()))[bool(short[v])].add(n)
        full = {v for v in lists if short[v] and len(self._sizes[v][1]) == 1
                and min(self._sizes[v][1]) >= max(MIN_PAGE, *self._sizes[v][0], 0)}
        if not full:
            return d
        o = self._do({"op": "db", "entity": ent})
        rows = o.get("records") if isinstance(o.get("records"), dict) else o.get("rows")
        return [x for x in d if not (x[0] in full and x[2] == "missing" and x[1] in (rows or ()))]

    def _restart_check(self, wrote_by):
        self._do({"op": "restart"})
        for ent in self.M.entities():
            if not self._check(ent, wrote_by.get(ent, "restart"), "STATE_LOST_ON_RESTART", durable=True):
                self.verified_writes -= {n for n, e in self._wents.items() if e == ent}

    def _run(self):
        sm = self._do({"op": "sitemap"})
        apis = merged_operations(self.surfaces.get("api"), sm.get("api"))
        for name, why in redefined_operations(self.surfaces.get("api"), sm.get("api")):
            # reported, not a failure by itself: every check below holds the product to the approved definition
            self._find("INTERFACE_MISMATCH", f"sitemap:{name}", self.trajectory[-1:], why, mandatory=False)
        self.stateful = isinstance(self.surfaces.get("state"), ShadowModel)
        self.M = self.surfaces.get("state") if self.stateful else ShadowModel(list(apis.values()), approved=self.surfaces.get("api") or ())
        self.M.ops.update(apis)
        self.M.pages = sorted(set(self.M.pages) | set(sm.get("pages") or []) | set(self.surfaces.get("pages") or []))
        lists = sorted(n for n, o in apis.items() if o.get("kind") == "list")
        served = sorted(set(sm.get("pages") or []))
        declared_only = sorted(set(self.surfaces.get("pages", [])) - set(served))
        if self.budget is None:
            self.budget = min(EXPLORE_ACTIONS_PER_SURFACE * (len(served) + len(declared_only) + len(apis) + 1) * (len(lists) + 3) + 80,
                              EXPLORE_MAX_ACTIONS)
        if self.stateful:
            self.M.baseline(self._do)
            for ent in self.M.entities():
                self._check(ent, "restart", "STATE_LOST_ON_RESTART", durable=True)
        ex_bodies = self.surfaces.get("examples") or {}
        self._wents, wrote_by = {}, {}
        order = {"read": 0, "pure": 0, "create": 1, "upsert": 1, "merge": 2, "delete": 3, None: 4}
        # what puts a record back comes after what takes it out
        turn, waiting, moved = sorted(apis, key=lambda n: (order[effect_of(apis[n])], n in self.M.shown.returns, n)), [], False
        seen: set = set()
        while turn or (waiting and moved):                    # what was refused has another turn once a step after it was accepted
            if not turn:
                turn, waiting, moved = waiting, [], False
            name = turn.pop(0)
            again = name in seen
            seen.add(name)
            o = apis[name]
            req, eff, ent = list(o.get("required") or []), effect_of(o), o.get("entity")
            if eff not in ("read", "pure") and self.stateful:
                self.write_ops.add(name)
            if eff is None and self.stateful:
                self.unclassified.add(name)
            r, body, bad = {}, None, False
            on_record = eff in ("merge", "delete") or (eff is None and "id" in req)
            if on_record:
                r, body = self._try({"op": "api", "name": name}, name, ent, req, ex_bodies)
                cands = [body]
                if refused(r):
                    waiting.append(name)
            else:
                cands = [{f: synth(f) for f in req}] + [b for b in ex_bodies.get(name, []) if isinstance(b, dict)]
            for b in cands:
                if not on_record:
                    r, body = self._do({"op": "api", "name": name, "body": b}), b
                if r.get("status") == "DOWN" or (r.get("code") or 0) >= 500:
                    self._find("SERVER_ERROR", name, self.trajectory[-1:])
                    if r.get("status") == "DOWN":
                        self._do({"op": "start"})
                    bad = True
                    break
                if (r.get("code") or 0) < 400:
                    break
            if not bad and eff == "read" and (r.get("code") or 0) >= 400 and not o.get("required"):
                self._find("OBSERVATION_FAILED", name, self.trajectory[-1:], f"read answered {r.get('code')}")
            if not bad and on_record and (r.get("code") or 500) < 300:
                moved = True
            if self.stateful and not bad and eff is None and on_record and (r.get("code") or 500) < 300:
                self._applied({"op": "api", "name": name}, name, ent, body, r)
            if self.stateful and not bad and eff not in (None, "read") and (r.get("code") or 0) < 300:
                t = self._applied({"op": "api", "name": name}, name, ent, body, r)
                if t == "NO_ID":
                    self._find("NOT_PERSISTED", name, self.trajectory[-1:], "create returned no id")
                elif t is not None:
                    self._wents[name] = ent
                    wrote_by[ent] = name
                    if eff in ("create", "upsert"):
                        self._makers.setdefault(ent, ({"op": "api", "name": name}, name, copy.deepcopy(body)))
                    if eff == "merge" and on_record:
                        self._further_at[name] = ({"op": "api", "name": name}, ent, (body or {}).get("id"),
                                                  [v for v in self._values(name, req, ex_bodies)[1:] if values_key(v) != values_key(body)], set())
                    if self._check(ent, name) and (name not in self._further_at or self._further(name)):
                        self.verified_writes.add(name)
            if eff != "read" and not bad and not again:
                e = self._do({"op": "api", "name": name, "body": {}})
                if e.get("status") == "DOWN" or (e.get("code") or 0) >= 500:
                    self._find("SERVER_ERROR", name + " (invalid input)", self.trajectory[-1:])
                    if e.get("status") == "DOWN":
                        self._do({"op": "start"})
                elif self.stateful and (e.get("code") or 0) < 300 and eff not in (None, "read", "pure"):
                    if self.M.apply(name, {}, e) not in (None, "NO_ID"):
                        self._check(ent, name)
        for name in sorted(n for n, left in self.untried.items() if left):     # once more: steps tried later may lead there
            if not self._further(name):
                self.verified_writes.discard(name)
        self.refused = sorted(waiting)
        self.M.shown.refused = set(waiting)
        if self.stateful and self._wents:
            self._restart_check(wrote_by)
        for page in served + declared_only:
            o = self._do({"op": "page", "page": page})
            if o.get("status") == "DOWN":
                self._find("CRASH", page, self.trajectory[-3:])
                return
            for c in o.get("controls", []):
                op = apis.get(c.get("op")) or {}
                eff, ent = effect_of(op), op.get("entity")
                fields = list(c.get("fields", []))
                body = {f: synth(f) for f in fields}
                snap = {lv: sorted(self.M.read_view(self._do, lv, None)) for lv in lists} if self.stateful else {}
                if "id" in fields and ent and self.M.state.get(ent):
                    r, body = self._try({"op": "click", "control": c["id"]}, c.get("op"), ent, fields, ex_bodies)
                else:
                    r = self._do({"op": "click", "control": c["id"], "body": body})
                if r.get("status") == "DOWN" or (r.get("response") or {}).get("code") == 502 and \
                        "crash" in json.dumps(self._do({"op": "probe", "what": "health"})).lower():
                    self._find("CRASH", c["id"], self.trajectory[-4:])
                    self._do({"op": "start"})
                    continue
                if self._do({"op": "probe", "what": "health"}).get("status") != "PASS":
                    self._find("CRASH", c["id"], self.trajectory[-4:])
                    self._do({"op": "start"})
                    continue
                if not r.get("network"):
                    if not r.get("ui"):
                        self._find("CONTROL_NO_EFFECT", c["id"], self.trajectory[-2:], "no request and no UI change")
                    continue
                code = (r.get("response") or {}).get("code") or 0
                if 400 <= code < 500:
                    self._find("INTERFACE_MISMATCH", c["id"], self.trajectory[-2:])
                    continue
                if code >= 500:
                    self._find("SERVER_ERROR", c["id"], self.trajectory[-2:])
                    continue
                if eff in (None, "read", "pure") or not self.stateful:
                    if fields and eff is None and self.stateful:
                        self.unclassified.add(c.get("op") or c["id"])
                    continue
                t, aside = self._applied({"op": "click", "control": c["id"]}, c.get("op"), ent, body, r.get("response") or {}), len(self._later)
                kept = t != "NO_ID" and self._check(ent, c["id"])
                if not kept or len(self._later) > aside:
                    after = {lv: sorted(self.M.read_view(self._do, lv, None)) for lv in lists}
                    said = ("CONTROL_NO_EFFECT", "request had no visible effect") if t == "NO_ID" or after == snap else \
                        ("NOT_PERSISTED", "views differ from the expected state")
                    if not kept:
                        self._find(said[0], c["id"], self.trajectory[-3:], said[1])
                        continue
                    self._clicks.update({k: said for k in range(aside, len(self._later))})     # judged with what was put aside
                self._wents[c["id"]] = ent
                wrote_by[ent] = c["id"]
                if eff in ("create", "upsert"):
                    self._makers.setdefault(ent, ({"op": "click", "control": c["id"]}, c.get("op"), body))
                e = self._do({"op": "click", "control": c["id"], "body": {}})
                if e.get("status") == "DOWN" or ((e.get("response") or {}).get("code") or 0) >= 500:
                    self._find("SERVER_ERROR", c["id"] + " (invalid input)", self.trajectory[-1:])
                elif ((e.get("response") or {}).get("code") or 0) < 300 and \
                        self.M.apply(c.get("op"), {}, e.get("response") or {}) not in (None, "NO_ID"):
                    self._check(ent, c["id"])
        if self.stateful and any(k not in apis for k in self._wents):
            self._restart_check(wrote_by)


def replay(manifest: Mapping, act: Callable[[dict], dict], names: Iterable[str] | None = None, timing: Callable | None = None) -> dict:
    """Only the lifecycle and the listed journeys and checks: the replay of replaced obligations (VER-04). No judge: what a person has to
    judge is UNVERIFIABLE here."""
    from asmh.verify.product_runtime import run_lifecycle
    ph = run_lifecycle(act, manifest)
    if ph.get("START") != "PASS":
        return {"phases": ph, "journeys": [], "checks": []}
    return {"phases": ph, "journeys": run_journeys(act, manifest, names=names), "checks": OR.run_checks(act, manifest, names=names, timing=timing)}


def validate(manifest: Mapping, act: Callable[[dict], dict], judge=None, lifecycle=None, names: Iterable[str] | None = None,
             timing: Callable | None = None) -> dict:
    """One validation session over act(): lifecycle, journeys, checks and exploration, sharing ONE expected-state model. ``names``: the words of the
    approved criteria (OR.words_of); ``timing``: what judges a PERFORMANCE check (OR.run_checks)."""
    from asmh.verify.product_runtime import run_lifecycle
    ph = (lifecycle or run_lifecycle)(act, manifest)
    obs = {"phases": ph, "journeys": [], "exploration": None}
    if ph.get("START") == "PASS":
        sm = act({"op": "sitemap"})
        approved = list(manifest["interfaces"].get("api", []))
        model = ShadowModel(merged_operations(approved, sm.get("api")).values(),
                            pages=set(manifest["interfaces"].get("pages", {})) | set(sm.get("pages") or []),
                            page_views=manifest["interfaces"].get("page_views"),
                            transforms={o["name"]: dict(o.get("transform") or {}) for o in approved if isinstance(o, dict) and o.get("name")},
                            approved=approved) \
            if state_model_applies(manifest) else None
        obs["journeys"] = run_journeys(act, manifest, model, names)
        writes = check_writes(manifest, model.ops) if model is not None else set()
        before = model.snapshot(act) if writes else {}
        sent: list[tuple[dict, Any]] = []
        obs["checks"] = OR.run_checks(watched(act, manifest, model, sent) if writes else act, manifest, judge, names, timing)
        if writes:
            model.adopt(before, model.snapshot(act), writes)
            model.hear(manifest, sent, act)
        if ph.get("HEALTH") == "PASS":
            act({"op": "restart"})
        ex = Explorer(act, {"pages": sorted(manifest["interfaces"].get("pages", {})), "api": manifest["interfaces"].get("api", []),
                            "examples": journey_examples(manifest), "state": model}).run()
        obs["state_model"] = model is not None
        rep_deps = act({"op": "probe", "what": "dependencies"}).get("dependencies") or []
        obs["persistence_check_declared"] = has_restart_check(manifest) or not needs_restart_check(manifest, sm, rep_deps)
        obs["unverified_writes"] = sorted((set(ex.write_ops) - set(ex.verified_writes) - journey_restart_ops(manifest)) | set(ex.unclassified))
        shown = {op: {values_key(b) for o, b in journey_restart_steps(manifest) if o == op} | (model.taken.get(op) or set() if model else set())
                 for op in ex.untried}
        if left := {op: kept for op, vs in sorted(ex.untried.items()) if (kept := [ex.named.get((op, values_key(v)), v) for v in vs
                                                                              if values_key(v) not in shown[op]])}:
            obs["untried_values"] = left
        if stuck := sorted(set(ex.refused) & set(obs["unverified_writes"])):
            obs["refused_writes"] = stuck
        obs["unverified_views"] = sorted(f"{v}: {why}" for v, why in model.unverified) if model is not None else []
        obs["open_questions"] = uniqueness_questions(ex.questions, set(manifest["interfaces"].get("pages", {})), judge)
        obs["exploration"] = {"completed": ex.complete or bool(_failing(ex.findings)), "incomplete": not ex.complete, "budget": ex.budget,
                              "actions": ex.used, "trajectory": ex.trajectory, "findings": ex.findings}
    obs["logs"] = act({"op": "logs"}).get("lines", [])
    return obs


OTHER_PAGES = "another page of the product"            # the product's own sitemap names it, not the approved design


def _told(page: str, said: Mapping) -> tuple[str, str, str | None]:
    """(verdict, reason, the approval it waits for) of the judge's answer about one page, read from the person's items only."""
    criteria, check = said.get("criteria"), said.get("check") if isinstance(said.get("check"), Mapping) else {}
    items = (check.get("oracle") or {}).get("checklist") or []
    if not criteria or len(items) != len(criteria) or not all(i.get("critical") is True and str(i.get("item")).startswith(page + SHOWS_TWICE) for i in items):
        return "UNVERIFIABLE", str(said.get("reason") or "no review is composed here that knows the approved criteria and asks a person"), None
    verdict, why = OR.judged_verdict(check["oracle"], said.get("answer"))
    return verdict, why, OR.awaiting_review_of(said.get("answer")) if verdict == "UNVERIFIABLE" else None


def uniqueness_questions(asked: list[dict], pages: set, judge) -> list[dict]:
    """DEC28-C1 (FR-06-3): the pages that show a record more than once, where an approved mandatory criterion is about uniqueness and nobody has
    decided yet: {page, criteria, reason, awaiting_review}; each keeps the session from PASS. The judge port, which stands beside the approved
    criteria, says which criteria that are, and what a person decided for exactly this candidate, page and criteria: {criteria, check, answer}, `check` the JUDGED check that the person answered. A person who says that
    the criterion is broken makes the remark a failure at that page; one who says it is kept leaves the remark."""
    out, told = [], {}
    for q in asked:
        page = q["page"] if q["page"] in pages else OTHER_PAGES      # stable from run to run: a page of the product may be named by a new id
        if page not in told:
            told[page] = judge({"id": f"{UNIQUENESS}:{page}", "mandatory": True, "criteria": [], "actions": [],
                                "oracle": {"type": "JUDGED", "family": UNIQUENESS, "checklist": [{"item": page, "critical": True}]}}, []) if judge else None
        said = told[page] if isinstance(told[page], Mapping) else {}
        if said.get("criteria") == []:                                 # no approved mandatory criterion is about uniqueness
            continue
        verdict, why, waits = _told(page, said)
        if verdict == "FAIL":
            q["finding"].update(mandatory=True, where=q["page"], detail=why[:300])
        elif verdict != "PASS":
            out.append({"page": page, "criteria": list(said.get("criteria") or ()), "reason": why[:600], **({OR.AWAITING_REVIEW: waits} if waits else {})})
    return [q for i, q in enumerate(out) if q not in out[:i]]


def _failing(findings) -> list:
    """The findings that fail the product by themselves. Only these excuse an exploration that did not get to its end: a remark
    (a sitemap that contradicts the approved interface) is no reason to believe the rest (V-PA-01)."""
    return [f for f in findings or [] if f.get("mandatory", True)]


def derive_product_verdict(obs, manifest) -> dict:
    """PASS only when every lifecycle phase PASSED, every mandatory journey and check ran and PASSED, the exploration completed with
    no mandatory finding and nothing is unverified; a definite failure is FAIL; anything missing or not run is UNVERIFIABLE. What is
    definite is read from the verdicts, never from the text of a reason, which holds names and values of the product (FR-06-2)."""
    reasons, definite = [], False
    ph = (obs or {}).get("phases") or {}
    for p in PHASES:
        if ph.get(p) != "PASS":
            reasons.append(f"phase {p}: {ph.get(p, 'MISSING')}")
            definite |= ph.get(p, "MISSING") not in OR.UNDECIDED
    js = {j.get("id"): j for j in (obs or {}).get("journeys") or [] if isinstance(j, dict)}
    for j in manifest.get("journeys", []):
        if j.get("mandatory", True):
            r = js.get(j["id"])
            if r is None:
                reasons.append(f"journey {j['id']}: MISSING")
            elif r.get("verdict") != "PASS":
                definite |= r.get("verdict") not in OR.UNDECIDED
                reasons.append(f"journey {j['id']}: {'NOT_RUN (UNVERIFIABLE)' if r.get('verdict') == 'UNVERIFIABLE' else r.get('verdict')} {r.get('reason', '')}")
    for c in (obs or {}).get("checks") or []:
        if c.get("mandatory", True) and c.get("verdict") != "PASS":
            definite |= c.get("verdict") not in OR.UNDECIDED
            reasons.append(f"check {c.get('id')}: {'NOT_RUN (UNVERIFIABLE)' if c.get('verdict') == 'UNVERIFIABLE' else c.get('verdict')} {c.get('reason', '')}")
    cj = {c.get("id") for c in (obs or {}).get("checks") or []}
    for c in manifest.get("checks") or []:
        if c.get("mandatory", True) and c.get("id") not in cj and (obs or {}).get("phases", {}).get("START") == "PASS":
            reasons.append(f"check {c.get('id')}: MISSING")
    if (obs or {}).get("unverified_writes"):
        reasons.append(f"write verification: NOT_RUN for operation(s) {obs['unverified_writes']} (effect unclassified, or neither the "
                       "explorer nor a journey restart-checked them)"
                       + (f"; the product refused {obs['refused_writes']} on every record and after every step the exploration tried. Way on: when it "
                          "takes only certain values, QA adds a NEW journey with \"mandatory\": false that uses the operation with each of them, "
                          "whatever id it names (the exploration takes these bodies as examples for its own records; a journey that is there "
                          "already cannot be changed). Else a mandatory journey verifies it that brings a record there, uses the operation, restarts "
                          "and expects the record listed; that one needs an id it can know"
                          if obs.get("refused_writes") else ""))
    for op, vs in ((obs or {}).get("untried_values") or {}).items():
        # readers cut a reason at 300 characters and more: the operation, one value and the way on stand before that (V-QBC-03)
        said = [", ".join(f"{f}={json.dumps(x, sort_keys=True, default=str)[:40]}" for f, x in v.items()) for v in vs]
        reasons.append(f"write verification: NOT_RUN for operation {op} with {said[0][:90]}{f' and {len(vs) - 1} more' if len(vs) > 1 else ''}: no "
                       "record took it. Way on: QA adds a NEW journey, \"mandatory\": false, that uses it with every value a record needs first "
                       "(an old journey cannot be changed). Or a new mandatory journey that brings a record there, uses the operation with the "
                       "value, restarts and expects the record listed. The runtime manifest names these values; one that the product never takes "
                       "is named wrongly" + (f". All of them: {'; '.join(said)[:600]}" if len(vs) > 1 else ""))
    if (obs or {}).get("unverified_views"):
        reasons.append(f"view verification: NOT_RUN for {obs['unverified_views'][:5]} (a view the expected-state model cannot compare)")
    if (obs or {}).get("persistence_check_declared") is False:
        reasons.append("persistence across restart: NOT_RUN (the running product stores data and no journey checks it)")
    ex = (obs or {}).get("exploration")
    if not isinstance(ex, dict) or not ex.get("completed"):
        reasons.append("exploration: MISSING")
    elif ex.get("incomplete") and not _failing(ex.get("findings")):
        reasons.append("exploration: NOT_RUN to completion (action budget exhausted)")
    else:
        for f in ex.get("findings") or []:
            if f.get("mandatory", True):
                definite = True
                reasons.append(f"exploration finding {f.get('class')} at {f.get('where')}")
    waiting = []
    for q in (obs or {}).get("open_questions") or []:                  # DEC28-C1: never PASS over it, and no failure either
        reasons.append(f"records shown more than once on {q['page']}: NOT_RUN (UNVERIFIABLE) criteria {q['criteria']}: {q['reason']}")
        waiting += reasons[-1:] if q.get(OR.AWAITING_REVIEW) else []
    pending = OR.pending_review_reasons((obs or {}).get("checks"), reasons) + waiting
    # cp30 (V06): the reasons that only wait on a requested human review (compare_sessions: not a regression); named only
    # when there are any, so a verdict without a pending review is exactly the reference kernel's
    return {"verdict": "PASS" if not reasons else ("FAIL" if definite else "UNVERIFIABLE"), "reasons": reasons,
            **({OR.AWAITING_REVIEW: pending} if pending else {})}


def route_defect(cls) -> str:
    return DEFECT_ROUTES.get(cls, "REQUIREMENT_CLARIFICATION" if cls is None else "IMPLEMENTATION_REPAIR")


def defects_from(obs) -> list[dict]:
    out = []
    ph = obs.get("phases") or {}
    if ph.get("START") == "FAIL":
        out.append({"class": "START_FAILURE", "where": "startup", "reproduction": [{"op": "build"}, {"op": "install"}, {"op": "start"}]})
    if ph.get("DEPENDENCIES") == "FAIL":
        out.append({"class": "DEPENDENCY_UNREACHABLE", "where": "dependencies", "reproduction": [{"op": "probe", "what": "dependency"}]})
    for j in obs.get("journeys") or []:
        if j["verdict"] != "PASS":
            out.append({"class": "JOURNEY_FAILED", "where": j["id"], "reproduction": j["trace"], "criteria": j.get("criteria", []),
                        "mandatory": j.get("mandatory", True)})
    for c in obs.get("checks") or []:
        if c["verdict"] == "FAIL":
            out.append({"class": "CHECK_FAILED", "where": c["id"], "reproduction": c["trace"], "criteria": c.get("criteria", []),
                        "mandatory": c.get("mandatory", True)})
    for f in (obs.get("exploration") or {}).get("findings") or []:
        out.append(dict(f))
    for d in out:
        d["route"] = route_defect(d["class"])
    return out


def exercised(obs, ticket, comparisons=()) -> bool:
    """Did this session re-run the check that found the ticket's defect? A missing check is never 'fixed'."""
    cls, where = ticket.get("class"), str(ticket.get("where") or "")
    ph, ex = obs.get("phases") or {}, obs.get("exploration") or {}
    life = all(ph.get(p) == "PASS" for p in PHASES)
    if cls == "JOURNEY_FAILED":
        return life and any(j.get("id") == where for j in obs.get("journeys") or [])
    if cls == "CHECK_FAILED":
        return life and any(c.get("id") == where and c.get("verdict") in ("PASS", "FAIL") for c in obs.get("checks") or [])
    if cls in ("START_FAILURE", "DEPENDENCY_UNREACHABLE"):
        return all(p in ph for p in PHASES)
    if cls in ("PACKAGING_DIFFERENCE", "REGRESSION_AFTER_INTEGRATION"):
        return life and where in set(comparisons)
    target = where.replace(" (invalid input)", "")
    done = life and bool(ex.get("completed")) and not ex.get("incomplete")
    if target == "restart" or target.startswith("sitemap:"):
        op = target.partition(":")[0]
        return done and any(t["action"].get("op") == op for t in ex.get("trajectory") or [])
    acted = any(target in (t["action"].get("control"), t["action"].get("page"), t["action"].get("name") if t["action"].get("op") == "api" else None)
                for t in ex.get("trajectory") or [])
    return done and acted


def regressions(obs, tickets, comparisons=()) -> dict:
    found = {(d["class"], d.get("where")) for d in defects_from(obs)}
    return {t["regression_test"]: ("RECURRED" if (t["class"], t.get("where")) in found else
                                   "NOT_RECURRED" if exercised(obs, t, comparisons) else "NOT_CHECKED") for t in tickets}
