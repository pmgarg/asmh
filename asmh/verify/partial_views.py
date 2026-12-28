"""Views that show only some records of an entity on purpose (V-RE-02): open expenses, overdue invoices, an archive.

What the approved interface says decides (V-XD-01, V-XD-02): the operation that takes a record out of a view names the view,
``interfaces.api[].takes_out_of`` in the runtime manifest that QA registers: ``["list_expenses", "page:expenses"]``, or, where only some
values do it, ``{"view": "list_expenses", "when": {"status": ["CLOSED"]}}``. ``puts_back_into`` (the same form, may be left out) names the views
an operation brings a record back into. The running product cannot say it of itself. The same rule holds
for both explorers (asmh.verify.journeys, asmh.verify.explorer_job). A record a view leaves out is explained, never a fault, when

* an accepted change since the view showed it is declared to take it out of this view, and no later one is declared to put it back or set the
  field of its ``when`` to another value (CLOSED, then OPEN);
* the view is a second list whose name narrows another list of the same entity (``list_overdue_invoices`` beside ``list_invoices``): the
  other one still has to show it;
* the interface says nothing about one of these changes, the view is no plain list (``list_expenses``), and another list or page still
  shows the record;
* every new record the view ever showed had been changed before it appeared there, and this one was not (an archive);
* the record is older than the exploration, and the view was seen to drop another one when that was changed.

A record that leaves its only list with nothing declared is a fault, whatever the change is called: a product that loses a record when somebody
tags it looks exactly like one that closes it. The finding says what the interface would have to declare (:meth:`ShownSoFar.undeclared`), and
:func:`declaration_problems` asks for the declaration when the manifest is registered, before anything is built on it.

Each change is tried on a record that no earlier change took out of a view (:meth:`ShownSoFar.out`), and one that puts records back on a record
that is out: on a record that is out already nobody would see what tagging it does. (Where the product lets the exploration make no further
record, the change is tried on one that is out, and its effect on that view stays unseen.) That an operation should bring a record back is known only
where it is declared; ``takes_out_of: []`` says that the operation itself takes nothing out.

The record must still be held by the product: by its store or by another view. A record nobody holds is lost, a new record that a
view of unchanged records leaves out is a mismatch, and values and records nobody expects are judged in every view."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

CHANGING_KINDS = ("update", "patch", "put", "edit", "upsert")       # the operations that change a stored record (journeys.EFFECTS)
TAKES, PUTS = "takes_out_of", "puts_back_into"
_PLAIN = frozenset("list lists get all show fetch find read view browse index every the of by api".split())


def _spelled(name: Any) -> set[str]:
    return {w.lower() for w in re.split(r"[^A-Za-z0-9]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name or ""))) if w}


def _words(name: Any) -> frozenset[str]:
    """The words of a name in one spelling: ``listOverdueInvoices`` and ``list-overdue-invoice`` are {overdue, invoice}."""
    out = _spelled(name)
    return frozenset(re.sub(r"(?:ies|y)$", "y", w) if w.endswith("ies") else w[:-1] if w.endswith("s") and not w.endswith("ss") else w
                     for w in out - _PLAIN)


def narrowed_lists(ops: Iterable[Mapping[str, Any]]) -> set[str]:
    """The list operations whose name says more than that of another list of the same entity: they show some of its records."""
    lists = [(str(o["name"]), o.get("entity"), _words(o["name"]) - _words(o.get("entity")))
             for o in ops if isinstance(o, Mapping) and o.get("name") and o.get("entity") and o.get("kind") == "list"]
    return {n for n, ent, words in lists if any(e == ent and other < words for m, e, other in lists if m != n)}


def plain_lists(ops: Iterable[Mapping[str, Any]]) -> set[str]:
    """The list operations whose name says nothing but their entity: they show every record, whatever its values are."""
    return {str(o["name"]) for o in ops if isinstance(o, Mapping) and o.get("name") and o.get("entity") and o.get("kind") == "list"
            and not _words(o["name"]) - _words(o["entity"])}


def takes_out_of(op: Mapping[str, Any], member: str = TAKES) -> list[tuple[str, Mapping[str, Any]]]:
    """(view, values that do it; none: every call) of one approved operation. What is not well formed declares nothing."""
    out: list[tuple[str, Mapping[str, Any]]] = []
    for x in op.get(member) or () if isinstance(op.get(member), (list, tuple)) else ():
        if isinstance(x, str):
            out.append((x, {}))
        elif isinstance(x, Mapping) and isinstance(x.get("view"), str) and isinstance(x.get("when"), Mapping) and x["when"] \
                and all(isinstance(v, (list, tuple)) and v for v in x["when"].values()):
            out.append((x["view"], x["when"]))
    return out


def entity_of_controls(controls: Any, entities: Mapping[str, Any]) -> str | None:
    """The one entity the controls of a page work on. ``entities``: operation -> entity. A control names its operation ``op`` when a product serves
    it and ``api`` in a manifest."""
    found = {entities.get(str(c.get("op") or c.get("api"))) for c in controls or () if isinstance(c, Mapping)} - {None}
    return next(iter(found)) if len(found) == 1 else None


def operations_of(interfaces: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [o for o in interfaces.get("api") or () if isinstance(o, Mapping) and isinstance(o.get("name"), str) and o["name"]]


def views_by_entity(interfaces: Mapping[str, Any]) -> dict[str, list[str]]:
    """The lists and pages of the interface that show an entity. A page's is the one ``page_views`` names, or what its controls work on, as the
    exploration reads it of the running page (asmh.verify.journeys.ShadowModel.page_entity)."""
    entities = {o["name"]: o["entity"] for o in operations_of(interfaces) if isinstance(o.get("entity"), str) and o["entity"]}
    out: dict[str, list[str]] = {}
    for o in operations_of(interfaces):
        if o.get("kind") == "list" and o["name"] in entities:
            out.setdefault(entities[o["name"]], []).append(o["name"])
    said = interfaces.get("page_views") if isinstance(interfaces.get("page_views"), Mapping) else {}
    pages = interfaces.get("pages") if isinstance(interfaces.get("pages"), Mapping) else {}
    for page in sorted({*map(str, said), *map(str, pages)}):
        ent = said[page] if page in said else entity_of_controls(pages.get(page), entities)
        if isinstance(ent, str):
            out.setdefault(ent, []).append(f"page:{page}")
    return {e: sorted(v) for e, v in out.items()}


def _problems_of(o: Mapping[str, Any], member: str, own: list[str]) -> list[str]:
    said, read = o[member], takes_out_of(o, member)
    if not isinstance(said, (list, tuple)) or len(read) != len(said):
        return [f"operation {o['name']}: {member} is a list of views, each a name or {{\"view\": name, \"when\": {{field: [values]}}}}"]
    unknown = sorted({v for v, _when in read} - set(own))
    return [f"operation {o['name']}: {member} names {unknown}, which show no {o.get('entity')} (they are {own}; interfaces.page_views says what a "
            "page shows)"] if unknown else []


def declaration_problems(interfaces: Mapping[str, Any]) -> list[str]:
    """What the interface leaves open about its lists and pages. Asked of every operation that changes a record some list or page shows."""
    views, out = views_by_entity(interfaces), []
    for o in operations_of(interfaces):
        own = views.get(o["entity"], []) if isinstance(o.get("entity"), str) else []
        if o.get(TAKES) is not None:
            out += _problems_of(o, TAKES, own)
        elif own and o.get("kind") in CHANGING_KINDS:
            out.append(f"operation {o['name']} changes a record of {o['entity']}: say which of {own} no longer show the record afterwards, in "
                       f"{TAKES} ([]: it takes the record out of none), and in {PUTS} which it brings a record back into, if that is what it is for")
        if o.get(PUTS) is not None:
            out += _problems_of(o, PUTS, own)
    return out


def views_in_words(interfaces: Mapping[str, Any]) -> dict[str, list[str]]:
    """{list or page of the interface: what is declared of the records it leaves out, one sentence each}, for the person who signs it. A view
    nothing is declared of has no sentence here: it shows every record it ever showed."""
    def when(w: Mapping[str, Any]) -> str:
        return " when " + " and ".join(f"{f} is {' or '.join(sorted(map(str, vs)))}" for f, vs in sorted(w.items())) if w else ""
    out: dict[str, list[str]] = {v: [] for views in views_by_entity(interfaces).values() for v in views}
    for o in operations_of(interfaces):
        for v, w in takes_out_of(o):
            out.setdefault(v, []).append(f"after {o['name']}{when(w)}, {v} may leave out the {o.get('entity')}, and that is no fault")
        for v, w in takes_out_of(o, PUTS):
            out.setdefault(v, []).append(f"after {o['name']}{when(w)}, {v} must show the {o.get('entity')} again")
    return {v: sorted(set(said)) for v, said in sorted(out.items())}


class ShownSoFar:
    """What each view of an entity showed, and which records were made or changed while somebody watched. A record nobody saw being made
    is older than the watching: what happened to it before is not known."""

    def __init__(self, ops: Iterable[Mapping[str, Any]] = (), approved: Iterable[Mapping[str, Any]] = ()) -> None:
        """``approved``: the operations of the approved interface. Only what these declare counts, never what the product says of itself."""
        self.know(ops)
        approved = [o for o in approved if isinstance(o, Mapping) and o.get("name")]
        self.declared = {str(o["name"]): takes_out_of(o) for o in approved if o.get(TAKES) is not None}
        self.returns = {str(o["name"]): puts for o in approved if (puts := takes_out_of(o, PUTS))}
        self.refused: set[str] = set()                                # operations the product allowed on no record of this exploration
        self._made: dict[str, set[str]] = {}
        self._changes: dict[tuple[str, str], list[tuple[str, dict[str, str]]]] = {}      # (entity, record) -> per change: the operation and its values
        self._shown: dict[tuple[str, str], dict[str, int]] = {}       # (entity, view) -> record -> its changes when last shown
        self._gone: dict[tuple[str, str], set[str]] = {}              # (entity, view) -> records it stopped showing at a change
        self._now: dict[tuple[str, str], set[str]] = {}               # (entity, view) -> what it showed when it was read last

    def know(self, ops: Iterable[Mapping[str, Any]]) -> None:
        """The operations known by now (an exploration finds more of them)."""
        ops = [o for o in ops if isinstance(o, Mapping)]
        self.plain, self.lists = plain_lists(ops), {str(o.get("name")) for o in ops if o.get("kind") == "list"}

    def make(self, ent: str, rid: Any) -> None:
        self._made.setdefault(ent, set()).add(str(rid))

    def change(self, ent: str, rid: Any, body: Any, op: Any = None) -> None:
        """An accepted change of the record by the operation named ``op``, asked for with ``body``."""
        values = {str(k): str(v) for k, v in body.items() if k != "id"} if isinstance(body, Mapping) else {}
        self._changes.setdefault((ent, str(rid)), []).append((str(op or ""), values))

    def _taken_out(self, view: str, since: Iterable[tuple[str, Mapping[str, str]]]) -> bool:
        """Whether the approved interface says that the record is out of the view after these changes, in their order."""
        why: list[Mapping[str, set[str]]] = []                        # what took it out and still does: {} or the values of a `when`
        for op, values in since:
            def named(said: Iterable[tuple[str, Mapping[str, Any]]]) -> list[dict[str, set[str]]]:
                whens = [{str(f): {str(x) for x in wanted} for f, wanted in when.items()} for v, when in said if v == view]
                return [w for w in whens if all(values.get(f) in wanted for f, wanted in w.items())]                # noqa: B023  (used at once)
            why = [] if named(self.returns.get(op, ())) else [w for w in why if all(f not in values or values[f] in wanted for f, wanted in w.items())]
            why += named(self.declared.get(op, ()))
        return bool(why)

    def changed(self, ent: str, rid: Any) -> bool:
        return (ent, str(rid)) in self._changes

    def old(self, ent: str, rid: Any) -> bool:
        return str(rid) not in self._made.get(ent, ())

    def show(self, ent: str, view: str, ids: Iterable[Any]) -> None:
        seen, now = self._shown.setdefault((ent, view), {}), {str(i) for i in ids}
        self._gone.setdefault((ent, view), set()).update(r for r in seen.keys() - now if self._since(ent, view, r))
        self._now[(ent, view)] = now
        self.hold(ent, view, now)

    def hold(self, ent: str, view: str, ids: Iterable[Any]) -> None:
        """The view showed these records; it says nothing about any other (an operation that reads one record)."""
        self._shown.setdefault((ent, view), {}).update({str(i): len(self._changes.get((ent, str(i)), ())) for i in ids})

    def _since(self, ent: str, view: str, rid: Any) -> list[tuple[str, dict[str, str]]]:
        """The changes of the record since the view showed it last ([]: none, or the view never showed it)."""
        n = self._shown.get((ent, view), {}).get(str(rid))
        return [] if n is None else self._changes.get((ent, str(rid)), [])[n:]

    def declares(self, ent: str, view: str, rid: Any) -> bool:
        """Whether the approved interface itself says that the record is out of the view now: after the changes since the view showed it last, or
        after all of them where nobody looked in between (a journey or a check that makes a record and closes it)."""
        return self._taken_out(view, self._changes.get((ent, str(rid)), [])[self._shown.get((ent, view), {}).get(str(rid), 0):])

    def left(self, ent: str, view: str, rid: Any, elsewhere: "bool | ShownSoFar | None" = None) -> bool:
        """The view showed the record until a change that explains why it shows it no longer. ``elsewhere``: whether another list or page
        shows the record since then, or who knows it (default: this record of what was shown)."""
        since = self._since(ent, view, rid)
        if self.declares(ent, view, rid):
            return True
        if not since or view in self.plain or all(op in self.declared for op, _values in since):
            return False
        if isinstance(elsewhere, bool):
            return elsewhere
        n = self._shown[(ent, view)][str(rid)]
        return any(e == ent and v != view and (v in self.lists or v.startswith("page:")) and seen.get(str(rid), -1) > n
                   for (e, v), seen in (elsewhere or self)._shown.items())

    def undeclared(self, ent: str, view: str, rid: Any) -> str:
        """What the interface would have to say for this record's absence to be right ("": the view did not stop showing it at a change)."""
        since = self._since(ent, view, rid)
        ops = list(dict.fromkeys(op for op, _values in since if op))
        if self._taken_out(view, since):
            return f"{view} stopped showing {rid} after {', '.join(ops)}, as the approved interface declares, but no store and no other view was seen to " \
                   "hold it since then: the record is lost, or the product offers no way to see that it is kept"
        return f"{view} stopped showing {rid} after {', '.join(ops)}. If that is meant, the approved interface has to declare it: takes_out_of " \
               f"[\"{view}\"] at {' or '.join(ops)} in the runtime manifest" if ops else ""

    def out(self, ent: str, rid: Any) -> set[str]:
        """The lists and pages that showed the record and stopped at a change of it."""
        return {v for (e, v), seen in self._shown.items() if e == ent and (v in self.lists or v.startswith("page:"))
                and str(rid) in self._gone.get((ent, v), ()) and seen[str(rid)] < len(self._changes.get((ent, str(rid)), ()))}

    def showing(self, ent: str, rid: Any) -> int:
        """How many lists and pages showed the record when they were read last."""
        return sum(str(rid) in ids for (e, _v), ids in self._now.items() if e == ent)

    def seen_unchanged(self, ent: str, view: str) -> bool:
        """The view showed a new record nobody had changed: it is no view of changed records only."""
        return any(not c and not self.old(ent, r) for r, c in self._shown.get((ent, view), {}).items())

    def explains(self, ent: str, view: str, rid: Any, changed: bool) -> bool:
        """Whether what the view showed until now explains that it leaves the record out, which was ``changed`` by then or not. Of a record from
        before this exploration nobody here knows the steps: where the approved interface lets an operation take records out of the view that the
        product allowed here on no record (``refused``), nobody saw whether that is why it is missing."""
        may = self.old(ent, rid) and any(v == view for op in self.refused for v, _when in self.declared.get(op, ()))
        only_changed = any(self._shown.get((ent, view), {}).values()) and not self.seen_unchanged(ent, view)
        drops = self.old(ent, rid) and any(self.left(ent, view, r) for r in self._gone.get((ent, view), ()))
        return self.left(ent, view, rid) or may or drops or (not changed and only_changed)


__all__ = ["ShownSoFar", "declaration_problems", "entity_of_controls", "narrowed_lists", "plain_lists", "takes_out_of", "views_by_entity",
           "views_in_words"]
