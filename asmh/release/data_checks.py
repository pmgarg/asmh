"""S4.2.2 and S4.5.3: the data sets of a product, what they derive from, and what personal data in them needs (FR-RL-07, FR-OP-08; LLD C16.8).

* A person (owner, reviewer or QA) states each data set (`DatasetBook.declare`): the table it is or how it is made, what it derives from, and for
  EVERY field whether it holds personal data; if it does, its classification, why no less would do, how long it is kept, and the test
  obligation that shows its deletion.
* The lineage is in the digital thread: a data set is an ARTIFACT node, `built_from` each of its sources. `derived_datasets` asks the thread.
* `privacy_refusal` is the verification controller's check of a release that changes stored data. The tables and columns are the ones it
  measured in the store after the migration, so a field nobody stated is found; a statement is never the source of what exists.

Trusted: the plane's records of what a person stated (their writer is checked, not a field in them) and signed evidence of the deletion
tests. Whether a field that a person states to hold no personal data really holds none, no program here can say."""
from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ReadView, ValidationError, quotas, record_digest, thaw
from asmh.release.model import tree_digest
from asmh.thread.api import Node, TraceGraph, derived_id, trace_builder

DATASET = "product_dataset"                    # record:product_dataset
ROLES = frozenset({"owner", "reviewer", "qa"})
CLASSES = ("PERSONAL", "SENSITIVE")            # sensitive: health, belief, biometric and the like
MAX_DAYS = 36_500
_PERSONAL = frozenset({"personal", "classification", "minimisation", "retention_days", "deletion_test"})


def dataset_id(project_id: str, name: str) -> str:
    return derived_id("art", f"dataset:{project_id}:{name}")


def field_problem(name: str, f: Any) -> str | None:
    """Why this statement about a field is not complete."""
    if not isinstance(f, Mapping) or not isinstance(f.get("personal"), bool):
        return f"{name}: nobody states whether it holds personal data"
    if not f["personal"]:
        return None if set(f) == {"personal"} else f"{name}: rules for personal data on a field that is stated to hold none"
    days = f.get("retention_days")
    missing = [k for k, ok in (("classification", f.get("classification") in CLASSES), ("minimisation", _text(f.get("minimisation"))),
                               ("retention_days", type(days) is int and 0 < days <= MAX_DAYS), ("deletion_test", _text(f.get("deletion_test")))) if not ok]
    return f"{name}: personal data without {', '.join(missing)}" if missing else None if set(f) == _PERSONAL else f"{name}: unknown rules {sorted(set(f) - _PERSONAL)}"


def _text(v: Any) -> bool:
    return isinstance(v, str) and 0 < len(v.strip()) <= 1000


def privacy_refusal(columns: Mapping[str, Iterable[str]], datasets: Sequence[Mapping[str, Any]], tested: Callable[[str], str | None]) -> str | None:
    """`columns`: {table: columns} as measured. `tested(obligation)`: why its deletion test is not shown for this release, or None."""
    by_table: dict[str, list[Mapping[str, Any]]] = {}
    for d in datasets:
        if d.get("table"):
            by_table.setdefault(d["table"], []).append(d)
    why = []
    for table, cols in sorted(columns.items()):
        mine = by_table.get(table, [])
        if len(mine) != 1:
            why.append(f"table {table}: {'nobody stated what it holds' if not mine else 'more than one data set is stated to be it'}")
            continue
        why += [f"{table}.{c}: nobody stated whether it holds personal data" for c in cols if c not in mine[0]["fields"]]
    for d in datasets:
        for name, f in d["fields"].items():
            said = field_problem(f"{d['name']}.{name}", f)
            if said is None and f["personal"] and (not_shown := tested(f["deletion_test"])):
                said = f"{d['name']}.{name}: {not_shown}"
            why += [said] if said else []
    return "; ".join(why[:10]) + (f" and {len(why) - 10} more" if len(why) > 10 else "") if why else None


def deletion_tested(records: Iterable[Mapping[str, Any]], manifest: Mapping[str, Any]) -> Callable[[str], str | None]:
    """For `privacy_refusal`: the latest verified evidence of the obligation about the source of this release decides."""
    source = {tree_digest(manifest["source_tree"]), manifest.get("source_digest")}
    held = [r for r in records if r["project_id"] == manifest["project_id"] and
            (r["subject"]["source_commit"] == manifest["source_commit"] or source & set(r["subject"]["artifact_digests"]))]

    def why(obligation: str) -> str | None:
        last = max((r for r in held if r.get("obligation_id") == obligation), key=lambda r: (r["created_at"], r["id"]), default=None)
        if last is None:
            return f"no evidence that its deletion test {obligation} ran on this release"
        return None if last["result"]["outcome"] == "PASS" else f"its deletion test {obligation} is {last['result']['outcome']}"
    return why


class DatasetBook:
    """`human_roles(person)`: the roles the directory knows of them. `clock()`: the time now as text."""

    def __init__(self, engine: Any, *, human_roles: Callable[[str], Iterable[str]], clock: Callable[[], str]):
        self.engine, self.human_roles, self.clock = engine, human_roles, clock

    @quotas.one_act
    def declare(self, project_id: str, *, name: str, fields: Mapping[str, Mapping[str, Any]], actor: Mapping[str, str], source_commit: str,
                table: str | None = None, made_by: str = "", derived_from: Sequence[str] = ()) -> str:
        """States a data set, or states it anew; its id. `table`: the table of the product's store it is; None: a derived set, and `made_by`
        says what makes it. A source must be stated before what derives from it, so no set derives from itself."""
        if actor.get("kind") != "human" or not ROLES & set(quotas.roles_for(self.human_roles, project_id)(str(actor.get("id")))):
            raise PolicyDenied("a person with the owner, reviewer or QA role states what a data set holds")
        sources = sorted(set(derived_from))
        if not _text(name) or not isinstance(fields, Mapping) or not fields or not (table is None or _text(table)) or (table is None and not (_text(made_by) and sources)):
            raise ValidationError("a data set needs a name, its fields, and its table or its sources and what makes it")
        if bad := [p for n, f in fields.items() if (p := field_problem(n, f))]:
            raise ValidationError("; ".join(bad[:10]))
        with self.engine.store.read() as u:
            view = ReadView(u)
            known = {d["name"]: d for d in datasets(view, project_id, self._may)}
            old = view.projection(f"record:{DATASET}", dataset_id(project_id, name))
        if missing := [s for s in sources if s not in known]:
            raise ValidationError(f"{name} derives from {missing}, which nobody stated")
        up, todo = set[str](), list(sources)
        while todo:
            s = todo.pop()
            if s not in up:
                up.add(s)
                todo += known[s]["derived_from"]
        if name in up:
            raise ValidationError(f"{name} would derive from itself")
        data = {"name": name, "table": table, "made_by": made_by, "derived_from": sources, "fields": thaw(dict(fields)), "source_commit": source_commit}
        version = old.version if old else 0
        self.engine.put_record(DATASET, dataset_id(project_id, name), data, project_id=project_id, actor=dict(actor),
                               idempotency_key=f"dataset:{version + 1}:{record_digest(data)}", expected_version=version)
        self._link(project_id, actor)
        return dataset_id(project_id, name)

    def _link(self, project_id: str, actor: Mapping[str, str]) -> None:
        """One `built_from` link for each set and each source, between the versions of now; a new statement makes the older links stale."""
        graph = self.graph(project_id)
        with self.engine.store.read() as u:
            view = ReadView(u)
            found = {d["name"]: d for d in datasets(view, project_id, self._may)}
            links = []
            for d in found.values():
                for s in d["derived_from"]:
                    ends = [("ARTIFACT", dataset_id(project_id, n), dataset_version(view, dataset_id(project_id, n))) for n in (d["name"], s)]
                    links.append(trace_builder.link(project_id, "built_from", *ends, origin="HUMAN", at=self.clock(), commit=d["source_commit"],
                                                    digest=record_digest(d), evidence=[{"method": "PROVENANCE_RECORD", "ref": ends[0][1]}], by=dict(actor)))
            links = [lk for lk in links if view.projection("record:trace_link", lk["link_id"]) is None]
        for lk in links:
            graph.propose(lk, actor=dict(actor), idempotency_key=lk["link_id"])

    def graph(self, project_id: str) -> TraceGraph:
        def current(view: Any, _project: str) -> Callable[[str, str], str | None]:
            return lambda kind, i: dataset_version(view, i) if kind == "ARTIFACT" else None
        return TraceGraph.of_project(self.engine, current, project_id)

    def derived_datasets(self, project_id: str, name: str) -> tuple[str, ...]:
        """Every data set that derives from this one, at any distance, by the links of the digital thread that hold now."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            version = dataset_version(view, dataset_id(project_id, name))
            names = {dataset_id(project_id, d["name"]): d["name"] for d in datasets(view, project_id, self._may)}
        if version is None or dataset_id(project_id, name) not in names:
            raise ValidationError(f"nobody stated the data set {name}")
        got = self.graph(project_id).upstream(project_id, Node("ARTIFACT", dataset_id(project_id, name), version), edges=("built_from",))
        return tuple(sorted(names[n.id] for n in got if n.id in names))

    def stated(self, view: Any, project_id: str) -> list[dict[str, Any]]:
        """For the staging checks: what persons who may state it say now."""
        return datasets(view, project_id, self._may)

    def _may(self, actor: Mapping[str, Any]) -> bool:
        """Whether what the person stated counts, for reading it: a statement is asked for the present role when it is made (`declare`), and
        what an owner stated stays when another owns the project (P7-IR07)."""
        held = getattr(self.human_roles, "held", self.human_roles)
        return actor.get("kind") == "human" and bool(ROLES & set(held(str(actor.get("id")))))


def datasets(view: Any, project_id: str, may: Callable[[Mapping[str, Any]], bool]) -> list[dict[str, Any]]:
    """The data sets of the project whose present statement was written by somebody who may."""
    out = []
    for p in view.projections(f"record:{DATASET}"):
        if p.data.get("project_id") == project_id:
            writers = [dict(e.envelope["actor"]) for e in view.record_provenance(f"record:{DATASET}", p.entity_id)]
            if writers and may(writers[-1]):
                out.append(thaw(p.data))
    return sorted(out, key=lambda d: d["name"])


def dataset_version(view: Any, node_id: str) -> str | None:
    """For the plane's resolver of trace nodes: the version of an ARTIFACT node that is a data set."""
    p = view.projection(f"record:{DATASET}", node_id)
    return None if p is None else str(p.version)


__all__ = ["DATASET", "DatasetBook", "dataset_id", "dataset_version", "datasets", "deletion_tested", "field_problem", "privacy_refusal"]
