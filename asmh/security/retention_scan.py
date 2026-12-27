"""What the plane's stores hold, by project, data class and retention scope, and what of it is past its period (NFR-PR-02; SEC-01).

The lifecycle job deletes expired records of the ProtectedStore, whose every record has its own key. The plane's content lies in
other stores too: the state store, artifacts, evidence, protected tests and logs. Each value there is sealed under the key of
one scope (asmh.security.project_crypto), and asmh.sched.content_expiry ends a scope when its period is over. `items` lists what a
scope holds (for the proof of deletion); `overdue` lists what is past its period and still there. After the job ran that is only
what no scope covers, and the job fails while there is any: content sealed before there were scopes, which only the deletion of
the whole project ends, and archived runs.

`in_use_beyond` lists what is older than its period and kept because its project is in use: the project's specification and audit trail.

Read here: the clear part of each store only (project, class, scope, time, ids), never content. A period starts with the scope
(`scope_begins`): the project's last event for its lasting state (`in_use`), the start of the day of writing for the rest. For
content without a scope: the project's last event for its state; an evidence record's id; a file's last change for the
rest (what is appended to a file later can only make it look younger, so a listed file is certainly overdue)."""
from __future__ import annotations

import base64
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, NamedTuple

from asmh.core.api import line_log, listing
from asmh.security.project_crypto import ProjectCipher, is_sealed, is_sealed_bytes, scope_begins

_CROCKFORD = {c: i for i, c in enumerate("0123456789ABCDEFGHJKMNPQRSTVWXYZ")}
# events that the plane's upkeep writes into a project: they do not mean that the project is in use
UPKEEP = ("record:deletion_proof", "record:maintenance_job")


class Item(NamedTuple):
    store: str
    project: str
    data_class: str
    scope: str | None                  # None: sealed without a scope, or not sealed
    at: float | None                   # when it was written (None: not known, the project's last event counts)
    ident: str


def _id_time(record_id: str) -> float:
    """The creation time a K5 id (`xyz_` + ULID) carries, in epoch seconds."""
    n = 0
    for c in record_id.split("_", 1)[-1][:10]:
        n = n * 32 + _CROCKFORD[c]
    return n / 1000


def _rows(path: Path, sql: str, params: tuple = ()) -> list[tuple]:
    with closing(sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True)) as c:
        return c.execute(sql, params).fetchall()


def last_events(path: Any) -> dict[str, float]:
    """The time of every project's last event that is more than upkeep."""
    from asmh.security.restore import event_ts
    return {p: event_ts(ts) for p, ts in _rows(Path(path), "SELECT project_id, MAX(ts) FROM events WHERE subject_type NOT IN "
                                                           f"({', '.join('?' * len(UPKEEP))}) GROUP BY project_id", UPKEEP)}


def _scope(sealed: Any) -> str | None:
    if is_sealed(sealed):
        sealed = base64.b64decode(sealed["blob"][:1024])
    return ProjectCipher.header(sealed).get("scope") if is_sealed_bytes(sealed) else None


def _state(path: Path) -> Iterator[Item]:
    from asmh.security.restore import event_ts
    for eid, project, payload, ts in _rows(path, "SELECT id, project_id, payload, ts FROM events ORDER BY seq"):
        p = json.loads(payload)
        if p.get("data_class") is not None:              # an untagged event is from before the protection: another problem
            yield Item("state", project, p["data_class"], _scope(p.get("sealed")), event_ts(ts), eid)


def _evidence(root: Path) -> Iterator[Item]:
    for f in listing.entries(root, "prj_*.sqlite"):
        for rid, kind, eid, envelope in _rows(f, "SELECT record_id, kind, evidence_id, envelope FROM evidence ORDER BY seq"):
            scope = _scope(json.loads(envelope))
            if scope is not None or kind == "EVIDENCE":
                yield Item("evidence", f.stem, "EVIDENCE_AUDIT" if scope is None else scope.split("/")[0], scope, _id_time(eid), rid)


def _artifacts(root: Path) -> Iterator[Item]:
    for tag in listing.entries(root, "prj_*", "??", "*.class"):
        obj = tag.with_suffix("")
        try:
            with open(obj, "rb") as f:
                head, at = f.read(1024), os.fstat(f.fileno()).st_mtime
        except FileNotFoundError:                        # deleted; also just now, by the job of another trial
            continue
        yield Item("artifacts", tag.parents[1].name, tag.read_text().strip(), _scope(head), at, f"sha256:{obj.name}")


def _protected_tests(root: Path) -> Iterator[Item]:
    from asmh.verify.api import stored_content
    for f in listing.entries(root, "prj_*.protected-tests.sqlite"):
        project = f.name.split(".", 1)[0]
        yield from sorted({Item("protected tests", project, "TEST_DATA", _scope(v), None, h) for h, v in stored_content(f)},
                          key=str)


def _logs(root: Path) -> Iterator[Item]:
    for f in listing.entries(root, "prj_*.sealed.log"):
        for n, line in enumerate(line_log.written_lines(f.read_bytes())):
            scope = _scope(base64.b64decode(line[:1024]))
            yield Item("logs", f.name.split(".", 1)[0], "EVIDENCE_AUDIT" if scope is None else scope.split("/")[0], scope,
                       f.stat().st_mtime, f"{f.name}:{n}")


def _run_archives(root: Path, owner: str) -> Iterator[Item]:
    """Archived runs name no project and hold only synthetic data (a protected plane writes none): test data of `owner`."""
    for d, _dirs, names in os.walk(root, onerror=listing.unread):
        for f in (Path(d) / n for n in names if not (Path(d) / n).is_symlink()):
            yield Item("run archive", owner, "TEST_DATA", None, f.stat().st_mtime, f.relative_to(root).as_posix())


def items(stores: Mapping[str, Any], *, operations_project: str) -> Iterator[Item]:
    """`stores`: state (a file), evidence, artifacts, protected tests, logs, run archive (directories); None or absent = not
    composed. `operations_project` answers for the run archives."""
    read = {"state": _state, "evidence": _evidence, "artifacts": _artifacts, "protected tests": _protected_tests, "logs": _logs,
            "run archive": lambda p: _run_archives(p, operations_project)}
    for name, where in stores.items():
        if where is not None and Path(where).exists():
            yield from read[name](Path(where))


def in_use(found: Iterable[Item], last: Mapping[str, float]) -> Callable[[str, str, str | None], float | None]:
    """(project, class, scope) -> until when that part of a project's state was in use: the project's last event, or a later event of
    its own (the upkeep's, which keeps nothing else)."""
    own: dict[tuple[str, str, str | None], float] = {}
    for x in found:
        if x.store == "state" and x.at is not None:
            key = (x.project, x.data_class, x.scope)
            own[key] = max(own.get(key, x.at), x.at)
    return lambda project, tag, scope: max((t for t in (last.get(project), own.get((project, tag, scope))) if t is not None), default=None)


def overdue(found: Iterable[Item], *, days: Callable[[str, str], int], now: float, last: Mapping[str, float],
            kept: Callable[[str, str, str | None], bool]) -> list[dict[str, Any]]:
    """What is past its period, per store, project, class and whether a scope covers it. `last`: `last_events`. `kept(project, data
    class, scope)`: not to be listed: under a legal hold, deleted already, or another plane's."""
    out: dict[tuple[str, str, str, bool], list[float]] = {}
    found = list(found)
    used = in_use(found, last)
    for x in found:
        state = used(x.project, x.data_class, x.scope)
        begin = scope_begins(x.scope, state) if x.scope is not None else state if x.store == "state" or x.at is None else x.at
        if begin is not None and begin + days(x.project, x.data_class) * 86400 <= now and not kept(x.project, x.data_class, x.scope):
            out.setdefault((x.store, x.project, x.data_class, x.scope is not None), []).append(begin)
    return [{"store": s, "project_id": p, "data_class": c, "records": len(at), "oldest": min(at), "days": days(p, c), "scoped": scoped}
            for (s, p, c, scoped), at in sorted(out.items())]


def in_use_beyond(found: Iterable[Item], *, days: Callable[[str, str], int], now: float, last: Mapping[str, float],
                  gone: Callable[[str, str | None], bool]) -> list[dict[str, Any]]:
    """What of a project's lasting state was written longer ago than its period and is kept because the project is in use, per project and
    class: V-UB-01, reported and never a failure. `gone(project, scope)`: deleted already, or another plane's."""
    found = list(found)
    used, out = in_use(found, last), {}
    for x in found:
        if x.store == "state" and x.at is not None and (x.scope or "").partition("/")[2].startswith("state-") and not gone(x.project, x.scope):
            until, period = used(x.project, x.data_class, x.scope), days(x.project, x.data_class) * 86400
            if x.at + period <= now < (until or 0) + period:
                out.setdefault((x.project, x.data_class), []).append(x.at)
    return [{"project_id": p, "data_class": c, "records": len(at), "oldest": min(at), "days": days(p, c)} for (p, c), at in sorted(out.items())]


class RetentionIncomplete(RuntimeError):
    """Content past its retention period that is still there (the lifecycle job is recorded FAILED)."""


__all__ = ["Item", "RetentionIncomplete", "in_use", "in_use_beyond", "items", "last_events", "overdue"]
