"""The end of what the verification controller's service keeps of a project (NFR-PR-02, NFR-PR-03; LLD C19.4; owner decision I).

The protected tests, what they printed and the QA person's manifests lie here, sealed under the service's own keys. The control plane, which
runs the daily `data_lifecycle` job, knows the projects' periods and legal holds; it sees what is here (:func:`holdings`: ids, classes and
scopes, no content) and asks for a scope to end (:func:`end_scope`). The service decides:

* by its own clock, and not at all while the kernel does not vouch for that clock. What it wrote while the kernel did not counts from the first
  look with a right clock (V-ZB-03);
* never before the period of the class is over. Where the deployment names one (`controller.retention_days` in zones.json, root's file), the
  longer of it and the project's counts, and :func:`holdings` says it, so the job does not ask before. Where it names none, a project's period
  that is shorter than the default is refused by name: nobody has decided that. What the ledger says has ended was over then.

It destroys the scope's key, deletes the tests, writes both to its ledger and returns a receipt, which the plane keeps with its proof of deletion.
A crash in between is finished at the next question or session. What stays: ids, digests, the ledger, and log lines that nothing opens.

What it takes from the control plane: that no legal hold is on the scope. The holds are in the plane's own log; the ledger says that the plane asked."""
from __future__ import annotations

import os
import stat
from collections import Counter
from contextlib import contextmanager
from typing import Any, Iterator, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, record_digest
from asmh.security import api as S
from asmh.verify.controller_bodies import drop_packet, packet_files
from asmh.verify.controller_orders import ordered_status
from asmh.verify.protected_persist import retire_store, store_path

INTENT, DONE = "RETENTION_INTENT", "RETENTION"
LOGS = ("details", "qa")
SERVICE = "verification controller"                  # how the control plane names these stores


def periods_problem(entry: Mapping[str, Any]) -> str | None:
    days = entry.get("retention_days", {})
    if isinstance(days, dict) and all(k in S.DEFAULT_RETENTION_DAYS and type(v) is int and v > 0 for k, v in days.items()):
        return None
    return "controller.retention_days names data classes and a whole number of days for each"


def _items(service: Any, project: str) -> list[Any]:
    out = []
    for name, root in (("protected tests", service.stores), *(("logs", getattr(service, log).root) for log in LOGS)):
        out += [x._replace(store=f"{SERVICE}: {x.store}") for x in S.content_items({name: root}, operations_project="") if x.project == project]
    packet = packet_files(service, project)
    if packet:                                                       # unsealed, of tests of every scope: it goes with the first that ends
        at = min(p.lstat().st_mtime for p in packet)
        scopes = sorted(s for s in service.kms.scopes(project) if S.scope_class(s) == "TEST_DATA") or [service.cipher.day_scope("TEST_DATA", project)]
        out += [S.ContentItem(f"{SERVICE}: packet of the test review", project, "TEST_DATA", s, at, p.name) for s in scopes for p in packet]
    return out


def _records(service: Any, project: str) -> dict[str, dict[str, Any]]:
    """scope -> its latest entry in the ledger."""
    return {e["scope"]: e for e in service.entries(project) if e["kind"] in (INTENT, DONE)}


def withhold(service: Any, project: str, scope: str, lists: Mapping[str, Mapping[str, str]]) -> None:
    for store in ("cipher", *LOGS):
        cipher = service.cipher if store == "cipher" else getattr(service, store).cipher
        cipher.expire(project, scope, lists.get(store))


def prepare(service: Any, project: str) -> None:
    """Before anything of the project is read: what the ledger says has ended is withheld, and a deletion that a crash stopped is finished."""
    for scope, e in _records(service, project).items():
        withhold(service, project, scope, e["lists"])
        if e["kind"] == INTENT:
            finish(service, project, scope, e)


def intent(service: Any, project: str, scope: str, days: int) -> dict[str, Any]:
    """The entry in the ledger, written before anything of the scope is destroyed: what it holds."""
    items = [x for x in _items(service, project) if x.scope == scope]
    lists: dict[str, dict[str, str]] = {log: {} for log in LOGS}
    for log in LOGS:
        mine = [x.ident for x in items if x.ident.startswith(f"{getattr(service, log).path(project).name}:")]
        if mine:
            lists[log]["logs"] = S.list_digest(mine)
    entry = {"kind": INTENT, "scope": scope, "days": days, "records": dict(sorted(Counter(x.store for x in items).items())), "lists": lists,
             "list_digest": S.list_digest(f"{x.store}/{x.ident}" for x in items)}
    service.ledger(project, entry)
    return entry


def finish(service: Any, project: str, scope: str, intent: Mapping[str, Any]) -> dict[str, Any]:
    if S.scope_class(scope) == "TEST_DATA":
        drop_packet(service, project)
    destroyed = service.kms.destroy_scope(project, scope)
    emptied = S.scope_class(scope) == "TEST_DATA" and retire_store(store_path(service.stores, project), scope)
    left = service.kms.scope_copies(project, scope)
    if left:
        raise Unavailable(f"the key of {scope} is still in {', '.join(left)}")
    done = {"project": project, "scope": scope, "records": intent["records"], "list_digest": intent["list_digest"], "lists": intent["lists"],
            "days": intent["days"], "destroyed": destroyed, "emptied": bool(emptied)}
    service.ledger(project, {"kind": DONE, **done})
    return done


@contextmanager
def _alone(session: Any, project: str) -> Iterator[None]:
    """Nobody works with the project's tests meanwhile: no other session, no job of this one."""
    service = session.service
    if getattr(session, "project", None) is not None:
        with session.idle():
            yield
        return
    with service.holding(project, "retention"):
        yield


def _project(session: Any, project: Any) -> str:
    if not isinstance(project, str) or not S.PROJECT_ID.fullmatch(project) or getattr(session, "project", None) not in (None, project):
        raise PolicyDenied("a session ends and lists what is kept of its own project only")
    return project


def holdings(session: Any, *, project: str) -> dict[str, Any]:
    """What is kept of the project, without content: {"items": [store, class, scope, time, id], "keys": the scopes whose key is here,
    "undated": scope -> from when its period counts, "periods": scope -> the days that the deployment names for its class, "status": REVOKED or
    SHREDDED when the owner ordered that here, else None}."""
    service, project = session.service, _project(session, project)
    service.entries(project)                                         # refuses when a file of the project is gone: "nothing kept" would be wrong
    keys = sorted(service.kms.scopes(project))
    named = {s: service.retention_days[s.split("/")[0]] for s in keys if s.split("/")[0] in service.retention_days}
    return {"items": [[x.store, x.data_class, x.scope, x.at, x.ident] for x in _items(service, project)],
            "keys": keys, "undated": _undated(service, project), "periods": named, "status": ordered_status(service, project)}


def _undated(service: Any, project: str) -> dict[str, float | None]:
    return {scope: since for (p, scope), since in service.kms.undated().items() if p == project}


def end_scope(session: Any, *, project: str, scope: str, days: int, ask: bool = False) -> dict[str, Any]:
    """The receipt for a scope that has ended here (module doc). Safe to repeat: the second answer is the first one. `ask`: only whether it
    would end now, refused as the end itself is; nothing changes (V-WCC-03: asked before the trial's own key is destroyed)."""
    service, project = session.service, _project(session, project)
    if type(days) is not int or days < 1:
        raise ValidationError("a retention period is a whole number of days")
    try:
        cls, at = S.scope_class(scope), S.scope_due(scope, days)
        default = S.DEFAULT_RETENTION_DAYS[cls]
    except (KeyError, ValueError, IndexError, AttributeError, TypeError):
        raise ValidationError("not a scope of this service (a data class and a day)") from None
    if at is None:
        raise ValidationError("this service keeps nothing for as long as a project goes on")
    with _alone(session, project):
        old = _records(service, project).get(scope)
        if old is not None:
            days = old["days"]
        elif cls not in service.retention_days and days < default:
            raise PolicyDenied(f"OWNER: {cls} is kept for {default} days here, not {days}: set controller.retention_days in the deployment file "
                               f"(tools/setup_zones.md)")
        else:
            days = max(days, service.retention_days.get(cls, days))
        at = S.scope_due(scope, days)
        if old is None or old["kind"] == INTENT or service.kms.scope_copies(project, scope):
            why = service.clock_check()
            if why is not None:
                raise Unavailable(why)
            undated = _undated(service, project)
            if scope in undated:
                at = S.undated_due(undated[scope], days)
            if at is None or at > service.clock():
                raise PolicyDenied(f"the retention period of {scope} is not over by the clock of the verification controller's service: "
                                   f"it is kept for {days} days")
            if ask:
                return {"project": project, "scope": scope, "over": True}
            if old is None:
                old = intent(service, project, scope, days)
            withhold(service, project, scope, old["lists"])
            old = finish(service, project, scope, old)
            if hasattr(session, "reload"):
                session.reload()
    receipt = {k: old[k] for k in ("scope", "records", "list_digest", "days", "destroyed", "emptied")}
    return {"project": project, **receipt, "digest": record_digest({"project": project, **receipt})}


def master_key(entry: Mapping[str, Any]) -> bytes | None:
    """The wrapping key of the deployment's `controller.seal_key_file`, which lies on the custody volume: without it a copy of the data volume
    opens none of the service's keys. None: no file is named (a development service)."""
    path = entry.get("seal_key_file")
    if path is None:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise PolicyDenied(f"OWNER: {path} is not a file of the verification controller's user alone (tools/setup_zones.md)")
            key = f.read(33)
    except OSError as e:
        raise Unavailable(f"OWNER: the verification controller's key {path} cannot be read ({type(e).__name__}): is the custody volume open? "
                          "(tools/setup_zones.md)") from None
    if len(key) != 32:
        raise Unavailable(f"OWNER: {path} is not a key of 32 bytes: put your copy of it back (tools/setup_zones.md)")
    return key


CALLS = {"holdings": holdings, "end_scope": end_scope}

__all__ = ["CALLS", "end_scope", "finish", "holdings", "intent", "master_key", "periods_problem", "prepare", "withhold"]
