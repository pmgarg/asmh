"""What the plane keeps past its retention period (NFR-PR-02; SEC-01).

The lifecycle job deletes expired records of the ProtectedStore, whose every record has its own key. The plane's content lies in
other stores too, sealed under ONE key per project: the state store's event payloads, artifacts, evidence, protected tests and
logs. Destroying that key deletes the whole project, so none of them can delete one expired record today; a data key per
class and period needs a change of the store format (change request). Until then the job must not report success for them:
`overdue` lists, per store, project and class, how many records are past their period, and the job fails while there are any.

Read here: the clear part of each store only (project, class, time), never content. A record under a legal hold is kept
on purpose and not listed, nor is a project whose key was shredded (its content is gone). Times: an event's own; an
evidence record's from its id; a file's last change for artifacts, protected tests and logs, whose records carry none
(what is appended to a file later can only make it look younger, so a listed file is certainly overdue)."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

_CROCKFORD = {c: i for i, c in enumerate("0123456789ABCDEFGHJKMNPQRSTVWXYZ")}


def _id_time(record_id: str) -> float:
    """The creation time a K5 id (`xyz_` + ULID) carries, in epoch seconds."""
    n = 0
    for c in record_id.split("_", 1)[-1][:10]:
        n = n * 32 + _CROCKFORD[c]
    return n / 1000


def _rows(path: Path, sql: str) -> list[tuple]:
    with closing(sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True)) as c:
        return c.execute(sql).fetchall()


def _state(path: Any) -> Iterator[tuple[str, str, float]]:
    from asmh.security.restore import event_ts
    for project, tag, ts in _rows(Path(path), "SELECT project_id, json_extract(payload, '$.data_class'), ts FROM events"):
        if tag is not None:                              # an untagged event is from before the protection: another problem
            yield project, tag, event_ts(ts)


def _evidence(root: Path) -> Iterator[tuple[str, str, float]]:
    for f in root.glob("prj_*.sqlite"):
        for (rid,) in _rows(f, "SELECT evidence_id FROM evidence WHERE kind='EVIDENCE'"):
            yield f.stem, "EVIDENCE_AUDIT", _id_time(rid)


def _artifacts(root: Path) -> Iterator[tuple[str, str, float]]:
    for tag in root.glob("prj_*/??/*.class"):
        obj = tag.with_suffix("")
        if obj.is_file():
            yield tag.parents[1].name, tag.read_text().strip(), obj.stat().st_mtime


def _files(root: Path, data_class: str) -> Iterator[tuple[str, str, float]]:
    """Files named by, or under a directory named by, their project."""
    for f in root.rglob("*"):
        project = next((p for part in f.relative_to(root).parts for p in [part[:30]] if part.startswith("prj_")), None)
        if project is not None and f.is_file() and not f.is_symlink():
            yield project, data_class, f.stat().st_mtime


def _run_archives(root: Path, owner: str) -> Iterator[tuple[str, str, float]]:
    """Archived runs name no project and hold only synthetic data (a protected plane writes none): test data of `owner`."""
    for f in root.rglob("*"):
        if f.is_file() and not f.is_symlink():
            yield owner, "TEST_DATA", f.stat().st_mtime


def overdue(stores: Mapping[str, Any], *, days: Callable[[str, str], int], now: float,
            gone: Callable[[str], bool], held: Callable[[str, str], bool], operations_project: str) -> list[dict[str, Any]]:
    """`stores`: state (a file), evidence, artifacts, protected tests, logs, run archive (directories); None or absent = not
    composed. `operations_project` answers for the run archives."""
    read = {"state": _state, "evidence": lambda p: _evidence(Path(p)), "artifacts": lambda p: _artifacts(Path(p)),
            "protected tests": lambda p: _files(Path(p), "TEST_DATA"), "logs": lambda p: _files(Path(p), "EVIDENCE_AUDIT"),
            "run archive": lambda p: _run_archives(Path(p), operations_project)}
    found: dict[tuple[str, str, str], list[float]] = {}
    for name, where in stores.items():
        if where is None or not Path(where).exists():
            continue
        for project, tag, at in read[name](where):
            if at + days(project, tag) * 86400 <= now:
                found.setdefault((name, project, tag), []).append(at)
    return [{"store": s, "project_id": p, "data_class": c, "records": len(at), "oldest": min(at), "days": days(p, c)}
            for (s, p, c), at in sorted(found.items()) if not gone(p) and not held(p, c)]


class RetentionIncomplete(RuntimeError):
    """Records past their retention period that no store can delete yet (the lifecycle job is recorded FAILED)."""


__all__ = ["RetentionIncomplete", "overdue"]
