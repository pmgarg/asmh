"""Views that show only some records of an entity on purpose (V-RE-02): open expenses, overdue invoices, an archive.

A manifest has no word for such a view, so what the product showed decides, and the same rule holds for both explorers
(asmh.verify.journeys, asmh.verify.explorer_job). A record a view leaves out is explained, never a fault, when

* the view is a second list whose name narrows another list of the same entity (``list_overdue_invoices`` beside ``list_invoices``);
* the view showed the record until an accepted change of the record's state: one that took no value but the id (a page of open expenses
  after ``settle_expense``), a state (``set_status``), or only values that no record of the entity is made with, by an operation that is
  not named as an edit (``close_expense`` with a reason, V-VA-03);
* the view showed the record until an edit of its own values while another view still shows it. A plain list (``list_expenses``) that drops
  an edited record, and an edit after which no view shows it, are faults (V-TB-01);
* every new record the view ever showed had been changed before it appeared there, and this one was not (an archive);
* the record is older than the exploration, and the view was seen to drop another one when that was changed.

The record must still be held by the product: by its store or by another view. A record nobody holds is lost, a new record that a
view of unchanged records leaves out is a mismatch, and values and records nobody expects are judged in every view."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

# a value that says in which state a record is
_STATE = re.compile(r"(?:^|_|(?<=[a-z]))(?i:status|state|stage|phase|open|closed|done|completed?|finished|archived?|active|enabled|disabled|paid|settled|resolved|approved|"
                    r"rejected|cancell?ed|deleted|hidden|visible|published)(?:$|_|(?=[A-Z]))")
_EDITS = frozenset("edit update change modify set rename correct adjust revise amend patch put replace save write fix move".split())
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


def made_with(ops: Iterable[Mapping[str, Any]]) -> dict[str, set[str]]:
    """The values a record of each entity is made with (what its create operations require): to change one of them is an edit."""
    out: dict[str, set[str]] = {}
    for o in ops:
        if isinstance(o, Mapping) and o.get("entity") and o.get("kind") == "create":
            out.setdefault(str(o["entity"]), set()).update(str(f) for f in o.get("required") or ())
    return out


class ShownSoFar:
    """What each view of an entity showed, and which records were made or changed while somebody watched. A record nobody saw being made
    is older than the watching: what happened to it before is not known."""

    def __init__(self, ops: Iterable[Mapping[str, Any]] = ()) -> None:
        self.know(ops)
        self._made: dict[str, set[str]] = {}
        self._changes: dict[tuple[str, str], list[tuple[str, frozenset[str]]]] = {}      # (entity, record) -> per change: the operation, the values it took beside the id
        self._shown: dict[tuple[str, str], dict[str, int]] = {}       # (entity, view) -> record -> its changes when last shown
        self._gone: dict[tuple[str, str], set[str]] = {}              # (entity, view) -> records it stopped showing at a change

    def know(self, ops: Iterable[Mapping[str, Any]]) -> None:
        """The operations known by now (an exploration finds more of them)."""
        ops = list(ops)
        self.plain, self._made_with = plain_lists(ops), made_with(ops)

    def make(self, ent: str, rid: Any) -> None:
        self._made.setdefault(ent, set()).add(str(rid))

    def change(self, ent: str, rid: Any, body: Any, op: Any = None) -> None:
        """An accepted change of the record by the operation named ``op``, asked for with ``body``."""
        values = frozenset(str(k) for k in body if k != "id") if isinstance(body, Mapping) else frozenset()
        self._changes.setdefault((ent, str(rid)), []).append((str(op or ""), values))

    def _of_state(self, ent: str, op: str, values: frozenset[str]) -> bool:
        """Whether this change is one of the record's state, and not an edit of its values."""
        return not values or any(_STATE.search(v) for v in values) or bool(op) and not values & self._made_with.get(ent, set()) \
            and not _spelled(op) & _EDITS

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

    def _since(self, ent: str, view: str, rid: Any) -> list[tuple[str, frozenset[str]]]:
        """The changes of the record since the view showed it last ([]: none, or the view never showed it)."""
        n = self._shown.get((ent, view), {}).get(str(rid))
        return [] if n is None else self._changes.get((ent, str(rid)), [])[n:]

    def left(self, ent: str, view: str, rid: Any, elsewhere: "bool | ShownSoFar | None" = None) -> bool:
        """The view showed the record until a change that explains why it shows it no longer. ``elsewhere``: whether another view shows
        the record since then, or who knows it (default: this record of what was shown)."""
        since = self._since(ent, view, rid)
        if not since or any(self._of_state(ent, *c) for c in since):
            return bool(since)
        if view in self.plain:
            return False
        if isinstance(elsewhere, bool):
            return elsewhere
        n = self._shown[(ent, view)][str(rid)]
        return any(e == ent and v not in (view, "db") and seen.get(str(rid), -1) > n for (e, v), seen in (elsewhere or self)._shown.items())

    def seen_unchanged(self, ent: str, view: str) -> bool:
        """The view showed a new record nobody had changed: it is no view of changed records only."""
        return any(not c and not self.old(ent, r) for r, c in self._shown.get((ent, view), {}).items())

    def explains(self, ent: str, view: str, rid: Any, changed: bool) -> bool:
        """Whether what the view showed until now explains that it leaves the record out, which was ``changed`` by then or not."""
        only_changed = any(self._shown.get((ent, view), {}).values()) and not self.seen_unchanged(ent, view)
        drops = self.old(ent, rid) and any(self.left(ent, view, r) for r in self._gone.get((ent, view), ()))
        return self.left(ent, view, rid) or drops or (not changed and only_changed)


__all__ = ["ShownSoFar", "made_with", "narrowed_lists", "plain_lists"]
