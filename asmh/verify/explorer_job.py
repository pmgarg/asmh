"""The ``product_explorer`` verification job (S2.8.1; FR-VR-34, FR-VR-35; LLD C13.23 "Exploratory job inputs and oracles", C13.24
item 3 "Adaptive exploration stays agentic ... findings are hypotheses until an oracle confirms them on recorded observations").

The verification controller creates this job like the semantic judge; it is a VERIFICATION_JOB profile, not a permanent agent.

* **Inputs** (:func:`job_inputs`, :func:`input_problems`): only the declared interaction surfaces (pages, page views, API
  operations with their kind, entity, required fields and HTTP binding) and an ``act(action) -> observation`` adapter. Journeys,
  checks, expected values, examples, seeded-defect lists, protected tests, source code and the coding agent's context are refused
  by name anywhere in the input, so they can never reach a policy or a model prompt. A page is named by the product, so a page
  name is never read as such a field; what a page holds is closed instead: control ids, and for a page view an entity name.
* **Recording** (:class:`Recorder`): only the controller calls the product adapter. Every action and observation is appended to a
  hash-chained trajectory with the stage that asked for it; the job receives copies, never the adapter.
* **Exploration** (:class:`ExplorationJob`): stage ``sweep`` is the deterministic systematic exploration of phase 1
  (:class:`asmh.verify.journeys.Explorer`, every API operation and control with synthetic and invalid input, write, read back,
  restart, read again). Stage ``adaptive`` asks a policy for the next action from what has been observed so far: the deterministic
  :class:`FrontierPolicy` (follow-ups to observed writes, boundary inputs on observed controls and operations) or the model-driven
  :class:`ModelPolicy`. Owner principle 1/5: the deterministic sweep runs first and the model only chooses actions on top of it.
  A proposed action outside the public operations of the profile's adapters, or naming a surface that was never declared or
  observed, is refused and counted; it never reaches the product.
* **Confirmation** (:func:`confirm`): every finding the job reports is a HYPOTHESIS. The controller re-derives it from the recorded
  trajectory with the generic oracle of its class (crash, server error, control without observable effect, interface mismatch,
  not persisted, state lost on restart, observation failed, unexpected state, view mismatch). Only a confirmed hypothesis becomes a
  finding, with the evidence indices and the reproduction steps taken from the recording; the rest are kept as UNCONFIRMED and
  never become defects.
* **Lists** are not stores: a correct product may show one page. A record that a list does not show was lost only when a view known
  to be complete lacks it too: the durable store's, or the operation that reads that one record. The controller asks one of them
  about every such record, before a restart and at the end (:func:`ask_complete_views`). Where the product has neither, only a list
  that was seen longer, or an empty one, is no page (:meth:`_Index.whole`); everything else about it stays UNCONFIRMED.
* **Completeness**: the budget follows the planned work (every boundary input of every surface and its follow-ups), so a correct
  product of any normal size completes. A plan above the hard cap or the caller's budget, or a model policy that ran out of its call
  or cost budget before the frontier was empty, makes the exploration INCOMPLETE: ``incomplete`` is then the reason, with the planned
  and spent actions, else empty. The session treats it as UNVERIFIABLE, never PASS.
* **Cost** (owner principles 2, 3, 7, 8, 9, 11): the model sees a bounded summary (surfaces, coverage counts, the last few
  observations), the instructions are a cacheable prefix, calls and cost are capped, every call's token usage is recorded, and two
  calls in a row without a usable action switch the job to the deterministic policy instead of retrying.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol

from asmh.core.api import ValidationError, canonical_json
from asmh.verify.jcs_values import encode
from asmh.verify.journeys import (EXPLORE_MAX_ACTIONS, Explorer, ShadowModel, effect_of, shown_twice,
                                  route_defect, synth, values_kept)
from asmh.verify.oracles import PUBLIC_OPS
from asmh.verify.partial_views import PUTS, TAKES, ShownSoFar, narrowed_lists

PROFILE = "product_explorer"
GENESIS = "sha256:" + "0" * 64
# what a job's input may contain; anything else (journeys, checks, expected values, examples, test or defect material, source,
# agent context) is refused by name at any depth
INPUT_KEYS = frozenset({"pages", "page_views", "api", "channels"})
FORBIDDEN_KEYS = frozenset({"journeys", "journey", "checks", "check", "expected", "expect", "oracle", "oracles", "examples",
                            "example", "seeded", "seeded_defects", "defects", "defect", "faults", "fault", "protected",
                            "protected_tests", "tests", "test", "source", "sources", "code", "context", "agent_context",
                            "trajectory", "transcript", "criteria", "state", "store"})
NAMED_BY_PRODUCT = ("pages", "page_views")        # their keys are page names, not input fields
NAMED_IN_AN_OPERATION = (TAKES, PUTS)             # the names under their ``when`` are fields of the product (V-OBB-03), not input fields
API_KEYS = frozenset({"name", "kind", "entity", "required", "http", *NAMED_IN_AN_OPERATION})
HTTP_KEYS = frozenset({"method", "path", "list_field", "id_field", "record_field"})
CONFIRMABLE = ("CRASH", "SERVER_ERROR", "CONTROL_NO_EFFECT", "INTERFACE_MISMATCH", "NOT_PERSISTED", "STATE_LOST_ON_RESTART",
               "OBSERVATION_FAILED", "UNEXPECTED_STATE", "VIEW_MISMATCH")
ADAPTIVE_ACTIONS_PER_SURFACE = 24      # threshold site: allowance per observed control or operation of a policy that states no plan
ADAPTIVE_MAX_ACTIONS = 4000            # hard cap of the adaptive stage, whatever is planned
READ_EVERY = 4                         # accepted writes of a round between two readings of the entity's lists
MAX_CRASHES = 3                        # crashes of one surface after which the rest of its round is dropped
LIST_KINDS = ("list", "search")


def _digest(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(encode(obj))).hexdigest()


# ---------------------------------------------------------------------------------------------------------------- inputs
def input_problems(surfaces: Any) -> list[str]:
    """Why ``surfaces`` is not an admissible job input (empty list: admissible)."""
    out: list[str] = []
    if not isinstance(surfaces, Mapping):
        return ["surfaces must be a mapping"]
    for k in surfaces:
        if k not in INPUT_KEYS:
            out.append(f"input key {k!r} is not a declared interaction surface")

    def walk(v, path):
        if isinstance(v, Mapping):
            for k, x in v.items():
                if str(k).lower() in FORBIDDEN_KEYS:
                    out.append(f"{path}.{k}: forbidden input for the exploratory job")
                walk(x, f"{path}.{k}")
        elif isinstance(v, (list, tuple)):
            for i, x in enumerate(v):
                walk(x, f"{path}[{i}]")

    def without_own_names(o):
        """The operation, and of each view it declares everything but the fields under ``when``."""
        if not isinstance(o, Mapping):
            return o
        return {k: [{a: b for a, b in w.items() if a != "when"} if isinstance(w, Mapping) else w for w in v]
                if k in NAMED_IN_AN_OPERATION and isinstance(v, (list, tuple)) else v for k, v in o.items()}
    walk({k: [without_own_names(o) for o in v] if k == "api" and isinstance(v, (list, tuple)) else v
          for k, v in surfaces.items() if k not in NAMED_BY_PRODUCT}, "surfaces")
    for i, o in enumerate(surfaces.get("api") or []):
        if not isinstance(o, Mapping) or not isinstance(o.get("name"), str):
            out.append(f"surfaces.api[{i}]: operation without a name")
            continue
        extra = set(o) - API_KEYS
        if extra:
            out.append(f"surfaces.api[{i}]: undeclared keys {sorted(extra)}")
        if not _names(o.get("required") or []):
            out.append(f"surfaces.api[{i}].required must be a list of field names")
        if isinstance(o.get("http"), Mapping) and set(o["http"]) - HTTP_KEYS:
            out.append(f"surfaces.api[{i}].http: undeclared keys {sorted(set(o['http']) - HTTP_KEYS)}")
    pages, views = surfaces.get("pages") or {}, surfaces.get("page_views") or {}
    if not isinstance(pages, Mapping) or not _names(pages) or not all(_names(c) and not isinstance(c, Mapping) for c in pages.values()):
        out.append("surfaces.pages must map a page to its control ids")
    if not isinstance(views, Mapping) or not _names(views) or not _names(list(views.values())):
        out.append("surfaces.page_views must map a page to the entity it shows")
    return out


def _names(v) -> bool:
    return isinstance(v, (list, tuple, Mapping)) and all(isinstance(x, str) for x in v)


def job_inputs(manifest: Mapping) -> dict:
    """The declared interaction surfaces of an (untrusted) runtime manifest, and nothing else: page names with their control ids,
    page views, API operations (name, kind, entity, required fields, HTTP binding) and the profile's adapter channels."""
    itf = manifest.get("interfaces") if isinstance(manifest.get("interfaces"), Mapping) else {}
    pages = {}
    for p, ctl in (itf.get("pages") or {}).items():
        pages[str(p)] = sorted(str(c["id"]) for c in ctl or [] if isinstance(c, Mapping) and c.get("id"))
    api = []
    for o in itf.get("api") or []:
        if not isinstance(o, Mapping) or not isinstance(o.get("name"), str):
            continue
        x = {k: copy.deepcopy(o[k]) for k in ("name", "kind", "entity") if o.get(k) is not None}
        x["required"] = [str(f) for f in o.get("required") or []]
        x.update({k: copy.deepcopy(o[k]) for k in NAMED_IN_AN_OPERATION if o.get(k) is not None})
        if isinstance(o.get("http"), Mapping):
            x["http"] = {k: o["http"][k] for k in HTTP_KEYS if k in o["http"]}
        api.append(x)
    prof = manifest.get("profile") if isinstance(manifest.get("profile"), Mapping) else {}
    return {"pages": pages, "page_views": {str(k): str(v) for k, v in (itf.get("page_views") or {}).items()},
            "api": api, "channels": sorted(str(c) for c in prof.get("adapters") or [])}


def allowed_ops(channels: Iterable[str]) -> frozenset:
    """Public operations a policy may propose: the profile's adapter channels (P01 App. A.2) plus discovery (sitemap)."""
    ops = {"sitemap"}
    for c in channels:
        ops |= set(PUBLIC_OPS.get(c, ()))
    return frozenset(ops)


# ---------------------------------------------------------------------------------------------------------------- recording
class Recorder:
    """The controller's hash-chained record of every action and observation of one exploration."""

    def __init__(self, act: Callable[[dict], dict]):
        self._act = act
        self.entries: list[dict] = []
        self.times: list[int] = []                   # when each one was answered (seconds since 1970); no part of the chain
        self.head = GENESIS

    def act(self, action: Mapping, stage: str) -> dict:
        obs = self._act(dict(action))
        e = {"i": len(self.entries), "stage": stage, "action": copy.deepcopy(dict(action)),
             "observation": {k: copy.deepcopy(v) for k, v in (obs or {}).items() if k != "lines"}, "prev": self.head}
        e["digest"] = _digest({k: v for k, v in e.items() if k != "digest"})
        self.head = e["digest"]
        self.entries.append(e)
        self.times.append(int(time.time()))
        return copy.deepcopy(e["observation"])

    def chain_problems(self) -> list[str]:
        prev, out = GENESIS, []
        for i, e in enumerate(self.entries):
            if e.get("i") != i or e.get("prev") != prev or e.get("digest") != _digest({k: v for k, v in e.items() if k != "digest"}):
                out.append(f"trajectory entry {i} broken")
            prev = e.get("digest")
        return out


# ---------------------------------------------------------------------------------------------------------------- confirmation
def _down(o: Mapping) -> bool:
    return o.get("status") == "DOWN" or bool(o.get("crash"))


def _code(o: Mapping) -> int:
    c = o.get("code")
    if c is None and isinstance(o.get("response"), Mapping):
        c = o["response"].get("code")
    return int(c) if isinstance(c, int) else 0


def _ack_id(o: Mapping) -> str | None:
    if _code(o) and _code(o) < 300:
        i = o.get("id") if o.get("id") is not None else (o.get("response") or {}).get("id")
        return None if i is None else str(i)
    return None


class _Index:
    """Entity facts of the surfaces, used to read the recorded trajectory."""

    def __init__(self, surfaces: Mapping, log: list[dict]):
        self.approved = [o for o in surfaces.get("api") or [] if isinstance(o, Mapping) and o.get("name")]
        self.api = {o["name"]: o for o in surfaces.get("api") or [] if isinstance(o, Mapping) and o.get("name")}
        for e in log:                                         # served operations are a floor, not a limit
            if e["action"].get("op") == "sitemap":
                for o in e["observation"].get("api") or []:
                    if isinstance(o, Mapping) and o.get("name"):
                        self.api.setdefault(o["name"], o)
        self.control_op: dict[str, str] = {}
        for e in log:
            if e["action"].get("op") == "page":
                for c in e["observation"].get("controls") or []:
                    if isinstance(c, Mapping) and c.get("id") and c.get("op"):
                        self.control_op.setdefault(str(c["id"]), str(c["op"]))
        self.page_views = dict(surfaces.get("page_views") or {})
        self.log = log
        # an operation without a body is a question only where the interface says so (V-YB-01): clear_all sends nothing and changes everything
        self.asks = {n for n, o in self.api.items() if effect_of(o) in ("read", "pure")}
        self._reads: dict[int, tuple] = {}
        self.longest: dict[str, int] = {}
        for e in log:
            _, view, ids = self.read_view(e)
            if view:
                self.longest[view] = max(len(ids), self.longest.get(view, 0))

    def whole(self, view: str, shown: int) -> bool:
        """Whether a view that shows ``shown`` records cannot be one page of more: the store itself, a view that was longer at
        another time, or an empty list. (A page that never showed a record says nothing about records.)"""
        return view == "db" or shown < self.longest.get(view, 0) or (shown == 0 and not view.startswith("page:"))

    def reader(self, ent: str) -> str | None:
        """The operation that reads one record of the entity by its id alone."""
        return next((n for n, o in sorted(self.api.items()) if o.get("entity") == ent and o.get("kind") in ("get", "read")
                     and set(o.get("required") or ()) <= {"id"}
                     and ("id" in (o.get("required") or ()) or "{id}" in str((o.get("http") or {}).get("path")))), None)

    def holds(self, e: Mapping, ent: str, rid: str) -> bool | None:
        """What a view that is known to be complete says about one record: it is there, it is not, or None (not such an answer)."""
        a, o = e["action"], e["observation"]
        if a.get("op") == "db":
            ids = self.read_view(e)[2] if a.get("entity") == ent else None
            return None if ids is None else rid in ids
        if a.get("op") == "api" and a.get("name") == self.reader(ent) and str((a.get("body") or {}).get("id")) == rid:
            return False if _code(o) in (404, 410) else True if 200 <= _code(o) < 300 and isinstance(o.get("record"), Mapping) else None
        return None

    def made(self, e: Mapping) -> tuple[str, str] | None:
        """(entity, id) of the record an accepted write created."""
        ent, eff = self.write_entity(e)
        rid = _ack_id(e["observation"])
        return (ent, rid) if eff in ("create", "upsert") and rid is not None else None

    def removed(self, e: Mapping) -> bool:
        """A delete the product did not refuse: from here on a record may be gone for a good reason (its own, or a cascade)."""
        return self.write_entity(e)[1] == "delete" and not _code(e["observation"]) >= 400

    def changed(self, e: Mapping) -> str | None:
        """The id of the record an accepted write changed (it neither made nor removed it)."""
        rid = (e["action"].get("body") or {}).get("id")
        return str(rid) if self.write_entity(e)[1] in ("merge", "upsert") and rid is not None and 200 <= _code(e["observation"]) < 300 else None

    def showed(self) -> ShownSoFar:
        """What every view showed until the end of the log, and whether the record had been changed by then."""
        out = ShownSoFar(self.api.values(), self.approved)
        taken: set[str | None] = set()
        refused: set[str | None] = set()
        for e in self.log:
            if self.write_entity(e)[0]:
                (taken if 200 <= _code(e["observation"]) < 300 else refused).add(self.operation(e))
            if (rid := self.changed(e)) is not None:
                out.change(self.write_entity(e)[0], rid, e["action"].get("body"), self.operation(e))
            if (made := self.made(e)) is not None:
                out.make(*made)
            ent, view, ids = self.read_view(e)
            if view:
                out.show(ent, view, ids)
            one, rid = self.api.get(e["action"].get("name")) or {}, str((e["action"].get("body") or {}).get("id"))
            if e["action"].get("op") == "api" and one.get("entity") and self.holds(e, one["entity"], rid):
                out.hold(one["entity"], one["name"], [rid])
        out.refused = {str(n) for n in refused - taken}
        return out

    def undeclared(self) -> str:
        """What the approved interface would have to declare for the records that left a view at a change (V-XD-01; "": none did)."""
        end = self.showed()
        return next((f"{why}. " for (ent, view), rids in sorted(end._gone.items()) if view != "db" for r in sorted(rids)
                     if not end.left(ent, view, r) and (why := end.undeclared(ent, view, r))), "")

    def operation(self, e: Mapping) -> str | None:
        """The operation an action asked for, by its own surface or by a control of a page."""
        a = e["action"]
        return a.get("name") if a.get("op") == "api" else self.control_op.get(str(a.get("control"))) if a.get("op") == "click" else None

    def write_entity(self, e: Mapping) -> tuple[str | None, str | None]:
        """(entity, effect) of a write action, or (None, None)."""
        name = self.operation(e)
        o = self.api.get(name) if name else None
        eff = effect_of(o) if o else None
        return ((o or {}).get("entity"), eff) if eff not in (None, "read") else (None, None)

    def gives_input(self, action: Mapping) -> bool:
        return gives_input(action) or action.get("op") == "api" and action.get("name") not in self.asks

    def read_view(self, e: Mapping) -> tuple[str | None, str | None, set | None]:
        """(entity, view, ids) of a successful read observation, or (None, None, None)."""
        if e["i"] not in self._reads:
            self._reads[e["i"]] = self._read(e)
        return self._reads[e["i"]]

    def _read(self, e: Mapping) -> tuple[str | None, str | None, set | None]:
        a, o = e["action"], e["observation"]
        if a.get("op") == "api" and a.get("name") in self.api and self.api[a["name"]].get("kind") in LIST_KINDS \
                and isinstance(o.get("items"), list) and not a.get("body"):
            return self.api[a["name"]].get("entity"), a["name"], {str(x) for x in o["items"]}
        if a.get("op") == "db" and o.get("status") == "PASS" and isinstance(o.get("rows"), list):
            return a.get("entity"), "db", {str(x) for x in o["rows"]}
        if a.get("op") == "page" and o.get("status") == "PASS" and a.get("page") in self.page_views:
            return self.page_views[a["page"]], f"page:{a['page']}", {str(x) for x in o.get("rows") or []}
        return None, None, None


def _target(a: Mapping) -> str | None:
    return {"api": a.get("name"), "click": a.get("control"), "page": a.get("page")}.get(a.get("op"))


def _lost(cls: str, e: Mapping, ix: _Index) -> list[int] | None:
    """Entries that show the record written at ``e`` was never stored (NOT_PERSISTED) or is gone after a restart
    (STATE_LOST_ON_RESTART); None when a page that ends before it explains everything that was seen."""
    ent, rid = ix.made(e)
    later = ix.log[e["i"] + 1:]
    asked = any(ix.holds(q, ent, rid) is not None for q in later)
    restarted = hidden = None
    for q in later:
        a = q["action"]
        if a.get("op") == "restart" and not _down(q["observation"]):
            restarted = q["i"]
            continue
        if ix.removed(q) or (ix.write_entity(q)[0] == ent and a.get("op") == "click" and (a.get("body") or {}).get("id") == rid):
            return None
        there = ix.holds(q, ent, rid)
        if there and cls == "NOT_PERSISTED":
            return None
        qe, view, ids = ix.read_view(q)
        if there is None and qe == ent and view != "db" and rid not in ids:
            if restarted is None and hidden is None:
                hidden = q["i"]
            if not asked and ix.whole(view, len(ids)) and not _shown(ix, ent, rid, restarted if restarted is not None else e["i"]):
                there = False
        if there is False and cls == "NOT_PERSISTED" and (restarted is None or hidden is not None):
            return [e["i"], q["i"]] if restarted is None else [e["i"], hidden, q["i"]]
        if there is False and cls == "STATE_LOST_ON_RESTART" and restarted is not None:
            return [e["i"], restarted, q["i"]]
    return None


def still_there(cls: str, e: Mapping, ix: _Index) -> bool:
    """Whether any view showed the record made at ``e`` again: afterwards, or after a later restart (STATE_LOST_ON_RESTART)."""
    (ent, rid), start = ix.made(e), e["i"]
    if cls == "STATE_LOST_ON_RESTART":
        start = next((q["i"] for q in reversed(ix.log) if q["action"].get("op") == "restart"), -1)
    return start >= e["i"] and any(ix.holds(q, ent, rid) or (ix.read_view(q)[0] == ent and rid in ix.read_view(q)[2])
                                   for q in ix.log[start + 1:])


def _same_after(eff: str, e: Mapping, before: Mapping, after: Mapping, ix: _Index) -> bool:
    """Whether a view that shows the same records before and after an accepted write shows that the write did nothing."""
    body, old = e["action"].get("body") or {}, before["observation"].get("records")
    if eff in ("create", "upsert"):                            # a full page looks the same too: the new record itself must be missing
        return ix.made(e) is None or _lost("NOT_PERSISTED", e, ix) is not None
    rid = str(body.get("id"))
    if eff == "delete":
        return rid in ix.read_view(after)[2]
    if not isinstance(old, Mapping):                           # ids alone never change on an update
        return False
    kept = {k: v for k, v in body.items() if k != "id"}
    return rid in old and old == after["observation"].get("records") and not values_kept(kept, old[rid])


def _shown(ix: _Index, ent: str, rid: str, after: int) -> bool:
    """Whether any view shows the record between entry ``after`` and the next restart."""
    for q in ix.log[after + 1:]:
        if q["action"].get("op") == "restart":
            return False
        qe, _view, ids = ix.read_view(q)
        if qe == ent and rid in ids:
            return True
    return False


MAX_ASKED = 25                         # records one round of questions asks a single-record operation about


def ask_complete_views(rec: Recorder, surfaces: Mapping, stage: str, every: bool = False) -> None:
    """The controller asks a complete view about every acknowledged record that a list did not show since it was last asked
    (``every``: about each one not asked about yet): the durable store, else the operation that reads one record. Neither: nothing
    is asked, and nothing can be said."""
    ix = _Index(surfaces, rec.entries)
    acked: dict[str, dict[str, None]] = {}
    open_: dict[str, dict[str, None]] = {}
    for e in rec.entries:
        if ix.removed(e):
            acked, open_ = {}, {}
        elif m := ix.made(e):
            acked.setdefault(m[0], {})[m[1]] = None
            open_.setdefault(m[0], {}).update({m[1]: None} if every else {})
        ent = e["action"].get("entity") if e["action"].get("op") == "db" else (ix.api.get(e["action"].get("name")) or {}).get("entity")
        for rid in [r for r in open_.get(ent, ()) if ix.holds(e, ent, r) is not None]:
            del open_[ent][rid]
        ent, view, ids = ix.read_view(e)
        if ent and view != "db":
            open_.setdefault(ent, {}).update({r: None for r in acked.get(ent, ()) if r not in ids})
    for ent, rids in sorted((k, v) for k, v in open_.items() if v):
        if rec.act({"op": "db", "entity": ent}, stage).get("status") != "PASS" and (op := ix.reader(ent)):
            for rid in list(rids)[-MAX_ASKED:]:
                rec.act({"op": "api", "name": op, "body": {"id": rid}}, stage)


def plain_name(where: str) -> str:
    return re.sub(r" \(invalid input\)$", "", str(where))


def _evidence(cls: str, where: str, log: list[dict], ix: _Index) -> list[int] | None:
    """Indices of recorded entries on which the generic oracle of ``cls`` confirms a defect at ``where``; None if it does not."""
    return next(_evidences(cls, where, log, ix), None)


def _evidences(cls: str, where: str, log: list[dict], ix: _Index) -> Iterator[list[int]]:
    """Every set of recorded entries that confirms it, one after the other."""
    w = plain_name(where)
    acts = [e for e in log if _target(e["action"]) == w]
    nxt = {e["i"]: log[e["i"] + 1] if e["i"] + 1 < len(log) else None for e in log}
    if cls == "SERVER_ERROR":
        for e in acts:
            if _down(e["observation"]) or _code(e["observation"]) >= 500 or \
                    any((n.get("code") or 0) >= 500 for n in e["observation"].get("network") or [] if isinstance(n, Mapping)):
                yield [e["i"]]
    if cls == "CRASH":
        for e in acts:
            n = nxt[e["i"]]
            if _down(e["observation"]):
                yield [e["i"]]
            if n and n["action"].get("op") == "probe" and n["action"].get("what") == "health" and n["observation"].get("status") != "PASS":
                yield [e["i"], n["i"]]
    if cls == "INTERFACE_MISMATCH":
        for e in acts:
            o, b = e["observation"], e["action"].get("body")
            if e["action"].get("op") == "click" and isinstance(b, Mapping) and b and all(v not in ("", None) for v in b.values()) \
                    and 400 <= _code(o) < 500 and o.get("network"):
                yield [e["i"]]
    if cls == "OBSERVATION_FAILED":
        for e in acts:
            op = ix.api.get(e["action"].get("name")) or {}     # a write that refuses an empty body answers as it should
            if (effect_of(op) == "read" and not op.get("required") and 400 <= _code(e["observation"]) and not e["action"].get("body")) or \
                    (e["action"].get("op") == "page" and e["observation"].get("status") == "FAIL"):
                yield [e["i"]]
    if cls == "CONTROL_NO_EFFECT":
        for e in acts:
            o = e["observation"]
            if e["action"].get("op") != "click" or _down(o):
                continue
            if not o.get("network") and not o.get("ui") and "no such control" not in str(o.get("error") or ""):
                yield [e["i"]]
            ent, eff = ix.write_entity(e)
            if ent and _code(o) and _code(o) < 300:
                before = after = None
                for p in reversed(log[:e["i"]]):
                    pe, pv, ids = ix.read_view(p)
                    if pe == ent and pv != "db":
                        before = (p, pv, ids)
                        break
                if before:
                    for q in log[e["i"] + 1:]:
                        if ix.write_entity(q)[0] == ent or q["action"].get("op") == "restart":
                            break
                        qe, qv, ids = ix.read_view(q)
                        if qe == ent and qv == before[1]:
                            after = (q, ids)
                            break
                if before and after and before[2] == after[1] and _same_after(eff, e, before[0], after[0], ix):
                    yield [before[0]["i"], e["i"], after[0]["i"]]
    if cls in ("NOT_PERSISTED", "STATE_LOST_ON_RESTART"):
        for e in reversed(log):                                # the last such record: the shortest reproduction
            if ix.made(e) and (w in ("restart", _target(e["action"])) or ix.write_entity(e)[0] == w) and (ev := _lost(cls, e, ix)):
                yield ev
    if cls == "NOT_PERSISTED":
        for e in acts:
            ent, eff = ix.write_entity(e)
            o = e["observation"]
            if eff == "create" and _code(o) and _code(o) < 300 and _ack_id(o) is None and e["action"].get("body"):
                yield [e["i"]]
    if cls == "VIEW_MISMATCH":                                 # FR-06-3: one view that shows a record twice proves it alone
        yield from ([e["i"]] for e in acts if shown_twice(w, e["observation"]))
    if cls in ("UNEXPECTED_STATE", "VIEW_MISMATCH"):
        acked: dict[str, set] = {}
        known: dict[str, set] = {}                             # every record any view showed
        listed: dict[str, dict] = {}                           # entity -> view -> how many records it showed last
        last: dict[str, tuple] = {}
        narrow, views, end = narrowed_lists(ix.api.values()), ShownSoFar(ix.api.values(), ix.approved), ix.showed()

        def odd(ent: str, view: str, missing: set) -> set:
            """The records whose absence from the view nothing explains (V-RE-02, asmh.verify.partial_views)."""
            return set() if view in narrow else {r for r in missing if not views.left(ent, view, r, end)
                                                      and not end.explains(ent, view, r, views.changed(ent, r))}
        single: dict[str, dict] = {}                           # entity -> record its own read operation showed since the last write -> entry
        for e in log:
            ent, eff = ix.write_entity(e)
            if (rid := ix.changed(e)) is not None:
                views.change(ent, rid, e["action"].get("body"), ix.operation(e))
            if (made := ix.made(e)) is not None:
                views.make(*made)
            if ent and _ack_id(e["observation"]):
                acked.setdefault(ent, set()).add(_ack_id(e["observation"]))
            if ent or e["action"].get("op") in ("restart", "start"):
                last.clear()
                single.clear()
                continue
            qe, qv, ids = ix.read_view(e)
            if qe is None:
                a = e["action"]
                one, rid = (ix.api.get(a.get("name")) or {}).get("entity"), str((a.get("body") or {}).get("id"))
                if cls == "VIEW_MISMATCH" and a.get("op") == "api" and one and ix.holds(e, one, rid):
                    single.setdefault(one, {})[rid] = e["i"]
                    if one in last and odd(one, last[one][1], {rid} - last[one][2]) and ix.whole(last[one][1], len(last[one][2])):
                        yield [last[one][0], e["i"]]
                continue
            if cls == "VIEW_MISMATCH" and (gone := sorted(odd(qe, qv, set(single.get(qe, ())) - ids))) and ix.whole(qv, len(ids)):
                yield [single[qe][gone[0]], e["i"]]
            if qv == "db":                                     # older records a list of some records did not show
                ids_new = {r for r in ids if not (end.old(qe, r) and any(end.explains(qe, v, r, views.changed(qe, r)) for v in listed.get(qe, ())))}
            else:
                ids_new = ids
            new, before = ids_new - known.setdefault(qe, set()) - acked.get(qe, set()), listed.setdefault(qe, {})
            # an older record that moves into a page is not unexpected: some view must have shown everything before
            if cls == "UNEXPECTED_STATE" and new and any(ix.whole(v, n) for v, n in before.items()):
                yield [e["i"]]
            if cls == "VIEW_MISMATCH" and qe in last and last[qe][1] != qv:
                pi, pv, seen = last[qe]
                if (odd(qe, qv, seen - ids) and ix.whole(qv, len(ids))) or (odd(qe, pv, ids - seen) and ix.whole(pv, len(seen))):
                    yield [pi, e["i"]]
            views.show(qe, qv, ids)
            known[qe] |= ids
            before[qv] = len(ids)
            last[qe] = (e["i"], qv, ids)


def every_observation(cls: str, where: str, log: list[dict], surfaces: Mapping, times: Iterable[int] = ()) -> list[list[dict]]:
    """CR-0077: the recorded steps of EVERY time the oracle of ``cls`` confirms a defect at ``where``. A finding holds one of them; whoever
    decides about the finding decides about all, so none may stay unseen behind the first. Each step says which ids in its input the product had
    given before (``given``) and from when to when the exploration had run (``at``)."""
    ix, w = _Index(surfaces, log), plain_name(where)
    out = []
    for ev in _evidences(cls, where, log, ix) if cls in CONFIRMABLE else ():
        if w.startswith("view ") and w[5:] not in {ix.read_view(log[i])[1] for i in ev}:
            continue                                            # another view: a finding of its own
        write = None if ix.gives_input(log[max(ev)]["action"]) else max((e["i"] for e in log[:max(ev)] if ix.gives_input(e["action"])), default=None)
        out.append([{"i": i, "action": copy.deepcopy(log[i]["action"]), "observation": copy.deepcopy(log[i]["observation"]),
                     "given": sorted(sent & gave) if (sent := _texts(log[i]["action"])) and (gave := _given(log[:i], sent)) else [],
                     **({"at": [times[0], times[i]]} if len(times) > i else {})}
                    for i in sorted({*ev, *([] if write is None else [write])}) if log[i]["action"].get("op") != "probe"])
    return out


def _texts(v: Any) -> set[str]:
    """Every value and key in ``v``, as text."""
    if isinstance(v, Mapping):
        return {str(k) for k in v} | {t for x in v.values() for t in _texts(x)}
    if isinstance(v, (list, tuple)):
        return {t for x in v for t in _texts(x)}
    return set() if v is None or isinstance(v, bool) else {str(v)}


def _given(log: list[dict], sent: set[str]) -> set[str]:
    from asmh.verify.regression_scenarios import _made_ids
    return {i for e in log for i in _made_ids(e["observation"]) if i in sent}


def gives_input(action: Mapping) -> bool:
    """Whether a step could change the product or hands it something, other than asking a view. What an operation does is known to :class:`_Index`."""
    return action.get("op") in ("click", "restart") or bool(action.get("op") == "api" and action.get("body"))


MAX_STEPS = 12                         # recorded steps of one reproduction


def confirm(hypotheses: Iterable[Mapping], recorder: Recorder, surfaces: Mapping) -> tuple[list[dict], list[dict]]:
    """Controller-side confirmation of the job's hypotheses on the RECORDED trajectory. Returns (findings, unconfirmed)."""
    if recorder.chain_problems():
        return [], [dict(h, reason="trajectory chain broken") for h in hypotheses]
    log = recorder.entries
    ix = _Index(surfaces, log)
    found, unconfirmed, seen = [], [], set()
    for h in hypotheses:
        cls, where = h.get("class"), str(h.get("where") or "")
        if (cls, where) in seen:
            continue
        seen.add((cls, where))
        ev = _evidence(cls, where, log, ix) if cls in CONFIRMABLE else None
        if ev is None:
            unconfirmed.append({"class": cls, "where": where, "source": h.get("source"),
                                "reason": "no oracle confirms it on the recorded observations"})
            continue
        lo = min(ev)
        start = max((e["i"] for e in log[:lo + 1] if e["action"].get("op") in ("start", "restart")), default=0)
        # the evidence always, and the write that made the record it acts on
        ids = {str((log[i]["action"].get("body") or {}).get("id")) for i in ev}
        must = {*ev, *(max((e["i"] for e in log[:lo] if (ix.made(e) or (None, None))[1] == r), default=lo) for r in ids)}
        hint = ix.undeclared() if cls in ("NOT_PERSISTED", "VIEW_MISMATCH") and str(h.get("detail") or "").find("takes_out_of") < 0 else ""
        steps = [e for e in log if (start <= e["i"] <= max(ev) or e["i"] in must) and e["action"].get("op") not in ("probe", "logs", "sitemap")]
        steps = sorted(sorted(steps, key=lambda e: (e["i"] in must, e["i"]))[-MAX_STEPS:], key=lambda e: e["i"])
        found.append({"class": cls, "where": where, "mandatory": True, "route": route_defect(cls), "source": h.get("source"),
                      "evidence": [{"i": i, "digest": log[i]["digest"]} for i in sorted(set(ev))],
                      "reproduction": [{"i": e["i"], "action": copy.deepcopy(e["action"]),
                                        "observation": copy.deepcopy(e["observation"])} for e in steps],
                      "detail": (hint + str(h.get("detail") or ""))[:500],
                      # of a request without an answer, the health probe after it included: what the network said (the steps leave probes out)
                      **({"unanswered": quiet} if (quiet := [{"i": i, **log[i]["observation"]["unanswered"]} for i in sorted(set(ev))
                                                             if log[i]["observation"].get("unanswered")]) else {})})
    return found, unconfirmed


# ---------------------------------------------------------------------------------------------------------------- policies
@dataclass
class JobView:
    """What a policy sees: the surfaces, coverage so far and the recent observations (copies)."""
    surfaces: Mapping
    allowed: frozenset
    controls: dict                       # control id -> {"page", "fields", "op"} as observed on rendered pages
    ops: dict                            # operation name -> declared or served description
    coverage: dict                       # target -> number of actions so far
    recent: list                         # last few {"action", "observation"} (truncated)
    acked: dict                          # entity -> ids the product acknowledged
    remaining: int


class Policy(Protocol):
    def next_action(self, view: JobView) -> dict | None: ...
    def hypotheses(self) -> list[dict]: ...


BOUNDARY = {
    "number": [0, -1, 1e12, "12.5abc"],
    "text": ["", " ", "x" * 2048, "名前-é-‮", "<b>&'\"", "null"],
}


def _is_number_field(f: str) -> bool:
    return synth(f) == 12.5


def boundary_bodies(fields: list[str]) -> list[dict]:
    """One body per boundary value of each field, the other fields valid (deterministic order)."""
    out = []
    for f in fields:
        for v in BOUNDARY["number" if _is_number_field(f) else "text"]:
            out.append({g: (v if g == f else synth(g)) for g in fields})
    return out


class FrontierPolicy:
    """Deterministic observation-driven policy, one round per observed control and create operation, in the order they are discovered:
    its boundary inputs, the lists of its entity after every ``READ_EVERY`` accepted ones, and, when it acknowledged a record, every
    view, a restart and every view again. So the work grows with the fields of the product, and the restarts with its surfaces only.
    ``planned`` is the most this can take for the rounds known so far; the job's budget follows it. A surface that went down
    ``MAX_CRASHES`` times has shown its defect: the rest of its round is dropped."""

    def __init__(self):
        self._rounds: list[list[dict]] = []
        self._inputs: list[dict] = []                         # of the round that runs now
        self._follow: list[dict] = []
        self._written = 0                                     # writes the product acknowledged in this round
        self._crashes = 0
        self._hyp: list[dict] = []
        self._seen: set = set()
        self.planned = 0

    def hypotheses(self) -> list[dict]:
        return list(self._hyp)

    @staticmethod
    def _lists(view: JobView, entity: str | None = None) -> list[dict]:
        return [{"op": "api", "name": n} for n, o in sorted(view.ops.items())
                if o.get("kind") in LIST_KINDS and entity in (None, o.get("entity"))]

    def _settle(self, view: JobView) -> list[dict]:
        reads = self._lists(view) + [{"op": "page", "page": p} for p in sorted(view.surfaces.get("page_views") or {})]
        return [a for a in [*reads, {"op": "restart"}, *reads] if a["op"] in view.allowed]

    def _expand(self, view: JobView) -> None:
        new = [(("click", c), {"op": "click", "control": c}, list(d.get("fields") or []), d.get("op"))
               for c, d in sorted(view.controls.items())]
        new += [(("api", n), {"op": "api", "name": n}, list(o.get("required") or []), n)
                for n, o in sorted(view.ops.items()) if effect_of(o) in ("create", "upsert")]
        for key, action, fields, op in new:
            if key in self._seen or key[0] not in view.allowed:
                continue
            self._seen.add(key)
            inputs = [{**action, "body": b} for b in boundary_bodies(fields)]
            if inputs:
                self._rounds.append(inputs)
                self.planned += len(inputs) + len(self._settle(view)) + \
                    len(inputs) // READ_EVERY * len(self._lists(view, _entity(view, op)))

    def observe(self, view: JobView, action: Mapping, obs: Mapping) -> None:
        tgt = _target(action) or action.get("op")
        if _down(obs) or _code(obs) >= 500:
            self._hyp.append({"class": "CRASH" if _down(obs) else "SERVER_ERROR", "where": tgt, "source": "adaptive"})
        self._crashes += _down(obs)
        if self._crashes >= MAX_CRASHES:
            self._inputs = []
        if _ack_id(obs) is not None and action.get("op") in ("api", "click"):
            self._written += 1
            if self._written % READ_EVERY == 0 and "api" in view.allowed:
                op = action.get("name") if action.get("op") == "api" else (view.controls.get(action.get("control")) or {}).get("op")
                self._follow += self._lists(view, _entity(view, op))
            self._hyp.append({"class": "NOT_PERSISTED", "where": tgt, "source": "adaptive"})
            self._hyp.append({"class": "STATE_LOST_ON_RESTART", "where": tgt, "source": "adaptive"})
            self._hyp.append({"class": "VIEW_MISMATCH", "where": tgt, "source": "adaptive"})       # stored, but a view leaves it out

    def next_action(self, view: JobView) -> dict | None:
        self._expand(view)
        while True:
            if self._follow:
                return self._follow.pop(0)
            if self._inputs:
                return self._inputs.pop(0)
            if self._written:
                self._written, self._follow = 0, self._settle(view)
            elif self._rounds:
                self._crashes, self._inputs = 0, self._rounds.pop(0)
            else:
                return None


def _entity(view: JobView, op: str | None) -> str:
    return str((view.ops.get(op) or {}).get("entity"))


@dataclass
class ModelUsage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0
    invalid_outputs: int = 0
    refused_actions: int = 0
    fell_back: bool = False
    exhausted: bool = False

    def as_record(self) -> dict:
        return dict(self.__dict__)


SYSTEM_PROMPT = (
    "You are the exploratory validation job of a verification controller. You test a RUNNING product only through its public "
    "interface. You do not know the expected behaviour, the tests, the source or any list of defects. Propose the next actions "
    "that are most likely to reveal a crash, a server error (5xx), a control with no observable effect, an interface mismatch "
    "(the page's own form rejected with 4xx), data not persisted, state lost on restart, or invalid input not rejected cleanly. "
    "Prefer surfaces with little coverage and sequences the observations suggest (write, read back, restart, read again). "
    "Answer with ONE JSON object and nothing else: {\"actions\": [ACTION, ...], \"hypotheses\": [{\"class\": CLASS, \"where\": "
    "TARGET, \"why\": TEXT}], \"stop\": BOOLEAN}. ACTION is one of {\"op\": \"page\", \"page\": NAME}, {\"op\": \"click\", "
    "\"control\": ID, \"body\": {FIELD: VALUE}}, {\"op\": \"api\", \"name\": OPERATION, \"body\": {FIELD: VALUE}}, "
    "{\"op\": \"restart\"}, {\"op\": \"sitemap\"}. Use only ops listed as allowed and only names listed in the surfaces. "
    "At most 8 actions per answer. Set stop to true when nothing useful is left to try.")
MODEL_MAX_ACTIONS_PER_CALL = 8
MODEL_RECENT = 6
MODEL_OBS_CHARS = 240


def _short(v, n=MODEL_OBS_CHARS) -> str:
    s = json.dumps(v, sort_keys=True, default=str)
    return s if len(s) <= n else s[:n] + "..."


def model_prompt(view: JobView) -> str:
    """The bounded user message for one model call (no source, tests, expectations or defect lists exist in a JobView)."""
    surf = {"allowed_ops": sorted(view.allowed),
            "pages": sorted(set(view.surfaces.get("pages") or {}) | {c["page"] for c in view.controls.values() if c.get("page")}),
            "controls": {k: {"page": v.get("page"), "fields": v.get("fields")} for k, v in sorted(view.controls.items())},
            "operations": {k: {"kind": v.get("kind"), "required": v.get("required") or []} for k, v in sorted(view.ops.items())}}
    recent = [{"action": r["action"], "observation": _short(r["observation"])} for r in view.recent[-MODEL_RECENT:]]
    return json.dumps({"surfaces": surf, "coverage": dict(sorted(view.coverage.items())), "acknowledged_ids":
                       {k: sorted(v)[-5:] for k, v in view.acked.items()}, "recent": recent,
                       "remaining_actions": view.remaining}, sort_keys=True)


def _scalar_body(b) -> bool:
    return isinstance(b, Mapping) and len(b) <= 20 and all(isinstance(k, str) and (v is None or isinstance(v, (str, int, float, bool)))
                                                         and len(str(v)) <= 4096 for k, v in b.items())


def action_problems(a: Any, view: JobView) -> list[str]:
    """Why a proposed action may not reach the product (empty: it may)."""
    if not isinstance(a, Mapping):
        return ["action is not an object"]
    op = a.get("op")
    if op not in view.allowed:
        return [f"op {op!r} is not a public operation of this profile"]
    if set(a) - {"op", "page", "control", "name", "body"}:
        return [f"unknown action keys {sorted(set(a) - {'op', 'page', 'control', 'name', 'body'})}"]
    if op == "page" and a.get("page") not in set(view.surfaces.get("pages") or {}) | {c.get("page") for c in view.controls.values()}:
        return [f"page {a.get('page')!r} was neither declared nor observed"]
    if op == "click" and a.get("control") not in view.controls:
        return [f"control {a.get('control')!r} was not observed on a rendered page"]
    if op == "api" and a.get("name") not in view.ops:
        return [f"operation {a.get('name')!r} was neither declared nor served"]
    if "body" in a and not _scalar_body(a["body"]):
        return ["body must be a small object of scalar values"]
    return []


class ModelPolicy:
    """Model-driven policy over a Messages-API gateway: ``gateway(path, headers, body_bytes) -> (status, content_type, bytes)``,
    the contract of :class:`asmh.security.api.ModelGateway.handle`, which enforces the egress pin and the spend reservation.
    The policy caps its own calls, refuses invalid proposals, records token usage, and after two calls in a row without a usable
    action falls back to the deterministic policy (no unlimited retries)."""

    def __init__(self, gateway: Callable[[str, Mapping[str, str], bytes], tuple[int, str, bytes]], *, model: str,
                 max_calls: int = 12, max_tokens: int = 700, fallback: FrontierPolicy | None = None):
        self.gateway, self.model, self.max_calls, self.max_tokens = gateway, model, max_calls, max_tokens
        self.usage = ModelUsage()
        self.fallback = fallback or FrontierPolicy()
        self._queue: list[dict] = []
        self._hyp: list[dict] = []
        self._empty_in_row = 0
        self._stopped = False

    @property
    def planned(self) -> int:
        """The most actions its calls can propose, and the deterministic plan once it fell back to that."""
        return self.max_calls * MODEL_MAX_ACTIONS_PER_CALL + self.fallback.planned

    def hypotheses(self) -> list[dict]:
        return self._hyp + self.fallback.hypotheses()

    def observe(self, view: JobView, action: Mapping, obs: Mapping) -> None:
        self.fallback.observe(view, action, obs)               # deterministic hypotheses from observations are kept either way

    def _call(self, view: JobView) -> dict | None:
        body = {"model": self.model, "max_tokens": self.max_tokens,
                "system": [{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
                "messages": [{"role": "user", "content": model_prompt(view)}]}
        self.usage.calls += 1
        status, _ctype, raw = self.gateway("/v1/messages", {"content-type": "application/json"}, json.dumps(body).encode())
        try:
            resp = json.loads(raw.decode() if isinstance(raw, (bytes, bytearray)) else raw)
        except (ValueError, UnicodeDecodeError):
            resp = {}
        u = resp.get("usage") if isinstance(resp, dict) else None
        if isinstance(u, dict):
            for k in ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"):
                if isinstance(u.get(k), int):
                    setattr(self.usage, k, getattr(self.usage, k) + u[k])
        if status == 429 or (isinstance(resp, dict) and (resp.get("error") or {}).get("type") == "budget_exhausted"):
            self.usage.exhausted = True
            return None
        if status != 200:
            return None
        text = "".join(b.get("text", "") for b in resp.get("content") or [] if isinstance(b, dict) and b.get("type") == "text")
        m = re.search(r"\{.*\}", text, re.S)
        try:
            out = json.loads(m.group(0)) if m else None
        except ValueError:
            out = None
        return out if isinstance(out, dict) else None

    def next_action(self, view: JobView) -> dict | None:
        while not self._queue and not self._stopped and not self.usage.fell_back:
            if self.usage.calls >= self.max_calls:
                self.usage.exhausted = True
                self._stopped = True
                break
            out = self._call(view)
            if self.usage.exhausted:
                self._stopped = True
                break
            acts = []
            if out is None:
                self.usage.invalid_outputs += 1
            else:
                for a in (out.get("actions") or [])[:MODEL_MAX_ACTIONS_PER_CALL]:
                    if action_problems(a, view):
                        self.usage.refused_actions += 1
                    else:
                        acts.append({k: copy.deepcopy(a[k]) for k in ("op", "page", "control", "name", "body") if k in a})
                for h in out.get("hypotheses") or []:
                    if isinstance(h, Mapping) and h.get("class") in CONFIRMABLE and isinstance(h.get("where"), str):
                        self._hyp.append({"class": h["class"], "where": h["where"], "source": "model",
                                          "detail": str(h.get("why") or "")[:300]})
                if out.get("stop") is True and not acts:
                    self._stopped = True
                    break
            if acts:
                self._empty_in_row = 0
                self._queue.extend(acts)
            else:
                self._empty_in_row += 1
                if self._empty_in_row >= 2:
                    self.usage.fell_back = True
        if self._queue:
            return self._queue.pop(0)
        if self.usage.fell_back:
            return self.fallback.next_action(view)
        return None


# ---------------------------------------------------------------------------------------------------------------- the job
@dataclass
class ExplorationJob:
    """One ``product_explorer`` job over a controller recorder. ``run()`` returns the exploration record."""
    act: Callable[[dict], dict]
    surfaces: Mapping
    budget: int | None = None
    policy: Any = None
    state_model: bool = True
    recorder: Recorder = field(init=False)

    def __post_init__(self):
        probs = input_problems(self.surfaces)
        if probs:
            raise ValidationError(f"{PROFILE} job input refused: {probs[:5]}")
        self.surfaces = copy.deepcopy(dict(self.surfaces))
        self.recorder = Recorder(self.act)
        self.policy = self.policy if self.policy is not None else FrontierPolicy()
        self._read, self._controls = 0, {}
        self._ops = {o["name"]: o for o in self.surfaces.get("api") or []}

    def _view(self, controls, ops, coverage, acked, remaining) -> JobView:
        recent = [{"action": e["action"], "observation": e["observation"]} for e in self.recorder.entries[-MODEL_RECENT:]]
        return JobView(copy.deepcopy(self.surfaces), allowed_ops(self.surfaces.get("channels") or ()), copy.deepcopy(controls),
                       copy.deepcopy(ops), dict(coverage), copy.deepcopy(recent), copy.deepcopy(acked), remaining)

    def _observed(self):
        """(controls, operations) the declared surfaces and the recording show so far."""
        for e in self.recorder.entries[self._read:]:
            a, o = e["action"], e["observation"]
            if a.get("op") == "page":
                for c in o.get("controls") or []:
                    if isinstance(c, Mapping) and c.get("id"):
                        self._controls.setdefault(str(c["id"]), {"page": a.get("page"), "fields": list(c.get("fields") or []),
                                                                 "op": c.get("op")})
            if a.get("op") == "sitemap":
                for x in o.get("api") or []:
                    if isinstance(x, Mapping) and x.get("name"):
                        self._ops.setdefault(x["name"], {k: x[k] for k in API_KEYS if k in x})
        self._read = len(self.recorder.entries)
        return self._controls, self._ops

    def _cap(self, sweep_used: int) -> tuple[int, int]:
        """(planned, allowed) adaptive actions: what the policy plans for the surfaces known so far, within the hard cap, the
        exploration's own cap and a budget the caller set for the whole job."""
        planned = getattr(self.policy, "planned", None)
        if planned is None:
            planned = ADAPTIVE_ACTIONS_PER_SURFACE * (len(self._controls) + len(self._ops) + 1)
        total = EXPLORE_MAX_ACTIONS if self.budget is None else min(EXPLORE_MAX_ACTIONS, self.budget)
        return planned, min(planned, ADAPTIVE_MAX_ACTIONS, max(total - sweep_used, 0))

    def run(self) -> dict:
        rec = self.recorder
        api = list(self.surfaces.get("api") or [])
        state = ShadowModel(api, pages=set(self.surfaces.get("pages") or {}), page_views=self.surfaces.get("page_views")) \
            if self.state_model else None
        sweep = Explorer(lambda a: rec.act(a, "sweep"),
                         {"pages": sorted(self.surfaces.get("pages") or {}), "api": api, **({"state": state} if state else {})},
                         None).run()
        hyps = [dict(f, source="sweep") for f in sweep.findings]
        ask_complete_views(rec, self.surfaces, "confirm")
        coverage: dict[str, int] = {}
        acked: dict[str, set] = {}
        ix_ops = {o["name"]: o for o in api}
        used, exhausted, refused = 0, False, 0
        self._observed()
        planned, cap = self._cap(sweep.used)
        while True:
            controls, ops = self._observed()
            ix_ops.update(ops)
            view = self._view(controls, ops, coverage, {k: sorted(v) for k, v in acked.items()}, cap - used)
            a = self.policy.next_action(view)
            planned, cap = self._cap(sweep.used)
            if a is None:
                break
            if used >= cap:
                exhausted = True
                break
            if action_problems(a, view):
                refused += 1
                continue
            if a.get("op") == "restart":                       # what a list did not show until now was written before this restart
                ask_complete_views(rec, self.surfaces, "confirm")
            obs = rec.act(a, "adaptive")
            used += 1
            tgt = _target(a) or a.get("op")
            coverage[tgt] = coverage.get(tgt, 0) + 1
            if a.get("op") in ("click", "api"):
                hp = rec.act({"op": "probe", "what": "health"}, "adaptive")
                if hp.get("status") != "PASS" or _down(obs):
                    self.policy.observe(view, a, dict(obs, status="DOWN"))
                    rec.act({"op": "start"}, "adaptive")
                    continue
            rid = _ack_id(obs)
            if rid is not None:
                name = a.get("name") if a.get("op") == "api" else (controls.get(a.get("control")) or {}).get("op")
                ent = (ix_ops.get(name) or {}).get("entity")
                if ent:
                    acked.setdefault(ent, set()).add(rid)
            self.policy.observe(view, a, obs)
        ask_complete_views(rec, self.surfaces, "confirm")
        hyps += self.policy.hypotheses()
        findings, unconfirmed = confirm(hyps, rec, self.surfaces)
        usage = self.policy.usage.as_record() if isinstance(getattr(self.policy, "usage", None), ModelUsage) else None
        why = []
        if not sweep.complete:
            why.append(f"the systematic sweep spent its budget of {sweep.budget} actions")
        if exhausted:
            why.append(f"the adaptive stage spent its budget: {used} of {planned} planned actions done, {cap} allowed")
        if usage and usage["exhausted"] and not usage["fell_back"]:
            why.append(f"the model policy spent its call or cost budget after {usage['calls']} calls")
        return {"profile": PROFILE, "inputs_digest": _digest(self.surfaces), "complete": not why or bool(findings),
                "incomplete": "; ".join(why), "actions": len(rec.entries), "sweep_actions": sweep.used, "adaptive_actions": used,
                "adaptive_budget": cap, "adaptive_planned": planned, "refused_actions": refused, "trajectory_digest": rec.head,
                "findings": findings, "unconfirmed": unconfirmed, "model_usage": usage}
