"""Views that show only some records of an entity on purpose (V-RE-02): open expenses, overdue invoices, an archive.

A manifest has no word for such a view, so what the product showed decides, and the same rule holds for both explorers
(asmh.verify.journeys, asmh.verify.explorer_job). A record a view leaves out is explained, never a fault, when

* the view is a second list whose name narrows another list of the same entity (``list_overdue_invoices`` beside ``list_invoices``);
* the view showed the record until an accepted change of that record (a page of open expenses after ``settle_expense``);
* every new record the view ever showed had been changed before it appeared there, and this one was not (an archive);
* the record is older than the exploration, and the view was seen to drop another one when that was changed.

The record must still be held by the product: by its store or by another view. A record nobody holds is lost, a new record that a
view of unchanged records leaves out is a mismatch, and values and records nobody expects are judged in every view."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

_PLAIN = frozenset("list lists get all show fetch find read view browse index every the of by api".split())


def _words(name: Any) -> frozenset[str]:
    """The words of a name in one spelling: ``listOverdueInvoices`` and ``list-overdue-invoice`` are {overdue, invoice}."""
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name or ""))
    out = {w.lower() for w in re.split(r"[^A-Za-z0-9]+", text) if w}
    return frozenset(re.sub(r"(?:ies|y)$", "y", w) if w.endswith("ies") else w[:-1] if w.endswith("s") and not w.endswith("ss") else w
                     for w in out - _PLAIN)


def narrowed_lists(ops: Iterable[Mapping[str, Any]]) -> set[str]:
    """The list operations whose name says more than that of another list of the same entity: they show some of its records."""
    lists = [(str(o["name"]), o.get("entity"), _words(o["name"]) - _words(o.get("entity")))
             for o in ops if isinstance(o, Mapping) and o.get("name") and o.get("entity") and o.get("kind") == "list"]
    return {n for n, ent, words in lists if any(e == ent and other < words for m, e, other in lists if m != n)}


class ShownSoFar:
    """What each view of an entity showed, and which records were made or changed while somebody watched. A record nobody saw being made
    is older than the watching: what happened to it before is not known."""

    def __init__(self) -> None:
        self._made: dict[str, set[str]] = {}
        self._changed: dict[str, set[str]] = {}
        self._shown: dict[tuple[str, str], dict[str, bool]] = {}      # (entity, view) -> record -> was it changed when last shown
        self._drops: set[tuple[str, str]] = set()                     # views that stopped showing a record when it was changed

    def make(self, ent: str, rid: Any) -> None:
        self._made.setdefault(ent, set()).add(str(rid))

    def change(self, ent: str, rid: Any) -> None:
        self._changed.setdefault(ent, set()).add(str(rid))

    def changed(self, ent: str, rid: Any) -> bool:
        return str(rid) in self._changed.get(ent, ())

    def old(self, ent: str, rid: Any) -> bool:
        return str(rid) not in self._made.get(ent, ())

    def show(self, ent: str, view: str, ids: Iterable[Any]) -> None:
        seen, now = self._shown.setdefault((ent, view), {}), {str(i) for i in ids}
        if any(self.left(ent, view, r) for r in seen.keys() - now):
            self._drops.add((ent, view))
        seen.update({i: self.changed(ent, i) for i in now})

    def left(self, ent: str, view: str, rid: Any) -> bool:
        """The view showed the record as it was before a change, and not since."""
        return self._shown.get((ent, view), {}).get(str(rid)) is False and self.changed(ent, rid)

    def seen_unchanged(self, ent: str, view: str) -> bool:
        """The view showed a new record nobody had changed: it is no view of changed records only."""
        return any(not c and not self.old(ent, r) for r, c in self._shown.get((ent, view), {}).items())

    def explains(self, ent: str, view: str, rid: Any, changed: bool) -> bool:
        """Whether what the view showed until now explains that it leaves the record out, which was ``changed`` by then or not."""
        only_changed = any(self._shown.get((ent, view), {}).values()) and not self.seen_unchanged(ent, view)
        return self.left(ent, view, rid) or (self.old(ent, rid) and (ent, view) in self._drops) or (not changed and only_changed)


__all__ = ["ShownSoFar", "narrowed_lists"]
