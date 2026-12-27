"""Views that show only some records of an entity on purpose (V-RE-02): open expenses, overdue invoices, an archive.

What the approved interface says decides (V-XD-01, V-XD-02): the operation that takes a record out of a view names the view,
``interfaces.api[].takes_out_of`` in the runtime manifest that QA registers: ``["list_expenses", "page:expenses"]``, or, where only some
values do it, ``{"view": "list_expenses", "when": {"status": ["CLOSED"]}}``. The running product cannot say it of itself. The same rule holds
for both explorers (asmh.verify.journeys, asmh.verify.explorer_job). A record a view leaves out is explained, never a fault, when

* an accepted change since the view showed it is declared to take it out of this view;
* the view is a second list whose name narrows another list of the same entity (``list_overdue_invoices`` beside ``list_invoices``): the
  other one still has to show it;
* the interface says nothing about one of these changes, the view is no plain list (``list_expenses``), and another list or page still
  shows the record;
* every new record the view ever showed had been changed before it appeared there, and this one was not (an archive);
* the record is older than the exploration, and the view was seen to drop another one when that was changed.

A record that leaves its only list with nothing declared is a fault, whatever the change is called: a product that loses a record when somebody
tags it looks exactly like one that closes it. The finding says what the interface would have to declare (:meth:`ShownSoFar.undeclared`), and
:func:`declaration_problems` asks for the declaration when the manifest is registered, before anything is built on it.

The record must still be held by the product: by its store or by another view. A record nobody holds is lost, a new record that a
view of unchanged records leaves out is a mismatch, and values and records nobody expects are judged in every view."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

CHANGING_KINDS = ("update", "patch", "put", "edit", "upsert")       # the operations that change a stored record (journeys.EFFECTS)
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


def takes_out_of(op: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    """(view, values that do it; none: every call) of one approved operation. What is not well formed declares nothing."""
    out: list[tuple[str, Mapping[str, Any]]] = []
    for x in op.get("takes_out_of") or () if isinstance(op.get("takes_out_of"), (list, tuple)) else ():
        if isinstance(x, str):
            out.append((x, {}))
        elif isinstance(x, Mapping) and isinstance(x.get("view"), str) and isinstance(x.get("when"), Mapping) and x["when"] \
                and all(isinstance(v, (list, tuple)) and v for v in x["when"].values()):
            out.append((x["view"], x["when"]))
    return out


def declaration_problems(interfaces: Mapping[str, Any]) -> list[str]:
    """What the interface leaves open about its lists and pages. Asked of every operation that changes a record some list or page shows."""
    ops = [o for o in interfaces.get("api") or () if isinstance(o, Mapping) and o.get("name")]
    views: dict[Any, list[str]] = {}
    for o in ops:
        if o.get("kind") == "list" and o.get("entity"):
            views.setdefault(o["entity"], []).append(str(o["name"]))
    for page, ent in (interfaces.get("page_views") or {}).items():
        views.setdefault(ent, []).append(f"page:{page}")
    out = []
    for o in ops:
        said, own = o.get("takes_out_of"), sorted(views.get(o.get("entity"), ()))
        if said is None:
            if own and o.get("kind") in CHANGING_KINDS:
                out.append(f"operation {o['name']} changes a record of {o['entity']}: say which of {own} no longer show the record afterwards, in "
                           "takes_out_of ([]: they all still show it)")
            continue
        read = takes_out_of(o)
        if not isinstance(said, (list, tuple)) or len(read) != len(said):
            out.append(f"operation {o['name']}: takes_out_of is a list of views, each a name or {{\"view\": name, \"when\": {{field: [values]}}}}")
        elif unknown := sorted({v for v, _when in read} - set(own)):
            out.append(f"operation {o['name']}: takes_out_of names {unknown}, which show no {o.get('entity')} (they are {own})")
    return out


class ShownSoFar:
    """What each view of an entity showed, and which records were made or changed while somebody watched. A record nobody saw being made
    is older than the watching: what happened to it before is not known."""

    def __init__(self, ops: Iterable[Mapping[str, Any]] = (), approved: Iterable[Mapping[str, Any]] = ()) -> None:
        """``approved``: the operations of the approved interface. Only what these declare counts, never what the product says of itself."""
        self.know(ops)
        self.declared = {str(o["name"]): takes_out_of(o) for o in approved
                         if isinstance(o, Mapping) and o.get("name") and o.get("takes_out_of") is not None}
        self._made: dict[str, set[str]] = {}
        self._changes: dict[tuple[str, str], list[tuple[str, dict[str, str]]]] = {}      # (entity, record) -> per change: the operation and its values
        self._shown: dict[tuple[str, str], dict[str, int]] = {}       # (entity, view) -> record -> its changes when last shown
        self._gone: dict[tuple[str, str], set[str]] = {}              # (entity, view) -> records it stopped showing at a change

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

    def _taken_out(self, view: str, op: str, values: Mapping[str, str]) -> bool:
        """Whether the approved interface says that this change takes the record out of the view."""
        return any(v == view and all(values.get(str(f)) in {str(x) for x in wanted} for f, wanted in when.items())
                   for v, when in self.declared.get(op, ()))

    def changed(self, ent: str, rid: Any) -> bool:
        return (ent, str(rid)) in self._changes

    def old(self, ent: str, rid: Any) -> bool:
        return str(rid) not in self._made.get(ent, ())

    def show(self, ent: str, view: str, ids: Iterable[Any]) -> None:
        seen, now = self._shown.setdefault((ent, view), {}), {str(i) for i in ids}
        self._gone.setdefault((ent, view), set()).update(r for r in seen.keys() - now if self._since(ent, view, r))
        self.hold(ent, view, now)

    def hold(self, ent: str, view: str, ids: Iterable[Any]) -> None:
        """The view showed these records; it says nothing about any other (an operation that reads one record)."""
        self._shown.setdefault((ent, view), {}).update({str(i): len(self._changes.get((ent, str(i)), ())) for i in ids})

    def _since(self, ent: str, view: str, rid: Any) -> list[tuple[str, dict[str, str]]]:
        """The changes of the record since the view showed it last ([]: none, or the view never showed it)."""
        n = self._shown.get((ent, view), {}).get(str(rid))
        return [] if n is None else self._changes.get((ent, str(rid)), [])[n:]

    def left(self, ent: str, view: str, rid: Any, elsewhere: "bool | ShownSoFar | None" = None) -> bool:
        """The view showed the record until a change that explains why it shows it no longer. ``elsewhere``: whether another list or page
        shows the record since then, or who knows it (default: this record of what was shown)."""
        since = self._since(ent, view, rid)
        if any(self._taken_out(view, *c) for c in since):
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
        ops = list(dict.fromkeys(op for op, _values in self._since(ent, view, rid) if op))
        return f"{view} stopped showing {rid} after {', '.join(ops)}. If that is meant, the approved interface has to declare it: takes_out_of " \
               f"[\"{view}\"] at {' or '.join(ops)} in the runtime manifest" if ops else ""

    def seen_unchanged(self, ent: str, view: str) -> bool:
        """The view showed a new record nobody had changed: it is no view of changed records only."""
        return any(not c and not self.old(ent, r) for r, c in self._shown.get((ent, view), {}).items())

    def explains(self, ent: str, view: str, rid: Any, changed: bool) -> bool:
        """Whether what the view showed until now explains that it leaves the record out, which was ``changed`` by then or not."""
        only_changed = any(self._shown.get((ent, view), {}).values()) and not self.seen_unchanged(ent, view)
        drops = self.old(ent, rid) and any(self.left(ent, view, r) for r in self._gone.get((ent, view), ()))
        return self.left(ent, view, rid) or drops or (not changed and only_changed)


__all__ = ["ShownSoFar", "declaration_problems", "narrowed_lists", "plain_lists", "takes_out_of"]
