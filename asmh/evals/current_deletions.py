"""What was deleted, shredded or revoked since a backup was made, applied before anything of it comes back (NFR-PR-02, NFR-PR-03; owner
choice G; DEC28-05).

A backup away from the computer holds the content keys as they were. Every way back from it (`asmh.evals.key_recovery`,
`asmh.evals.service_backup`) asks here first:

* **known**: the key records of this computer (the KMS file, the custodian's copies) say which keys were destroyed and which projects were
  shredded or revoked. They count only when they name the very backup: such records are younger than it, whatever a clock says.
* **stated**: after a loss of all of them the backup itself cannot say it. Then the owner says what they ordered since (`--since-backup`), or
  nothing is restored.
* **end_periods**: what came to the end of its retention period meanwhile, by this computer's synchronised clock, unless a legal hold is on it.

What is left out has no key afterwards: the restored copy of it opens with nothing. The backup is not changed, so a restoration that left out
too much is done again with other words.

Trust anchors: the KMS file and the custodian's copies, which the runner's user writes; that user could hide a deletion from the owner, not
undo it for itself. ABSENT, EMPTY: refused without the owner's words. OLDER COPY: it does not name the backup, the same. ALTERED: a custodian's
copy does not open and is not counted. ALTERNATE PATH: only the places that the data-protection file names."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, NamedTuple

from asmh.core.api import PolicyDenied, SqliteStateStore, ValidationError, thaw, workdirs
from asmh.security import api as S

WORDS = {"deleted": "you ordered its crypto-shred", "revoked": "you revoked its keys", "held": "a legal hold of yours is on it",
         "expired": "no legal hold is on it, so what is past its period goes"}
NONE = "none"


def clock_check() -> str | None:
    return S.clock_problem()


class Records(NamedTuple):
    destroyed: frozenset[str] = frozenset()                  # the records of the KMS whose key was destroyed
    shredded: frozenset[str] = frozenset()                   # projects
    revoked: frozenset[str] = frozenset()
    held: frozenset[str] = frozenset()                       # only the owner's words: a hold is in the log of a trial
    expired: frozenset[str] = frozenset()
    source: str = "the key records of this computer"

    def plain(self) -> dict[str, Any]:
        return {k: v if isinstance(v, str) else sorted(v) for k, v in self._asdict().items()}

    @classmethod
    def of(cls, plain: Mapping[str, Any]) -> "Records":
        return cls(**{k: v if isinstance(v, str) else frozenset(v) for k, v in plain.items()})


def stated(words: Iterable[str]) -> Records | None:
    """The owner's words, each `none` or `<what>:<project>`; None: they said nothing."""
    words = list(words)
    if not words:
        return None
    named: dict[str, set[str]] = {k: set() for k in WORDS}
    for w in words:
        what, _, project = w.partition(":")
        if w != NONE and (what not in WORDS or not S.PROJECT_ID.fullmatch(project)):
            raise ValidationError(f"--since-backup is {NONE} or one of {', '.join(f'{k}:PROJECT ({v})' for k, v in WORDS.items())}; not {w!r}")
        if w != NONE:
            named[what].add(project)
    if NONE in words and len(words) > 1:
        raise ValidationError(f"--since-backup {NONE} says that nothing was ordered: leave out the others, or it")
    if named["held"] & (named["deleted"] | named["expired"]):
        raise ValidationError("a project under a legal hold is neither deleted nor ended")
    return Records(shredded=frozenset(named["deleted"]), revoked=frozenset(named["revoked"]), held=frozenset(named["held"]),
                   expired=frozenset(named["expired"]), source="the owner's words")


def known(doc: Mapping[str, Any], keys: tuple[bytes, bytes], backup: str | None = None) -> Records | None:
    """What the key records of this computer say. `backup`: its name (away_backup.name_of); None when they do not know it. `keys`: (custodian key,
    wrapping key)."""
    said: list[Mapping[str, Any]] = []
    custody = Path(doc["kms_custody_root"])
    if custody.is_dir():
        said += [body for _name, body in S.KmsCustody(custody, keys[0], master=keys[1]).bodies()][::-1]                # the oldest first
    live = Path(doc["data_root"]) / "kms.sqlite"
    if live.is_file():
        with workdirs.held("records") as d:
            S.copy_database(live, d / "kms.sqlite")
            said.append(S.Kms.records_in(d / "kms.sqlite"))
    if not said or backup is not None and not any(backup == row[0] for body in said for row in body.get("away_copy", ())):
        return None
    status: dict[str, str] = {}
    for body in said:
        for project, st, *_ in body.get("project_key", ()):
            status[project] = "SHREDDED" if status.get(project) == "SHREDDED" else st
    return Records(destroyed=frozenset(e[0] for body in said for e in body.get("dek_destroyed", ())),
                   shredded=frozenset(p for p, st in status.items() if st == "SHREDDED"), revoked=frozenset(p for p, st in status.items() if st == "REVOKED"))


def required(doc: Mapping[str, Any], keys: tuple[bytes, bytes], backup: str, since: Iterable[str] = ()) -> Records:
    """`known`, and what the owner says besides; else what the owner says; else nothing is restored."""
    here, said = known(doc, keys, backup), stated(since)
    if here is None and said is None:
        raise PolicyDenied(f"nothing was restored: the key records of this computer are gone or older than {backup}, so nobody but you knows what was "
                           f"deleted since. Say it with --since-backup, once for each: " + ", ".join(f"{k}:PROJECT ({v})" for k, v in WORDS.items())
                           + f", or --since-backup {NONE} (tools/restore.md)")
    if here is None or said is None:
        return here or said                                              # type: ignore[return-value]
    return here._replace(shredded=here.shredded | said.shredded, revoked=here.revoked | said.revoked, held=said.held, expired=said.expired,
                         source=f"{here.source} and {said.source}")


def leave_out(custody_root: Path, keys: tuple[bytes, bytes], records: Records) -> list[str]:
    """Take from the unpacked copies of the custodian what may not come back; the names of what they held of it."""
    custody = S.KmsCustody(custody_root, keys[0], master=keys[1])
    out = custody.leave_out(records.destroyed, records.shredded, records.revoked)
    left = {e[0] for _n, body in custody.bodies() for e in body["dek"] if e[0] in records.destroyed or e[1] in records.shredded}
    if left:
        raise PolicyDenied(f"{len(left)} keys that were destroyed are still in the unpacked copies: nothing was restored")
    return out


def _holds(dest: Path, cipher: Any) -> dict[str, set[str]]:
    """project -> the scopes of its legal holds, by the restored log."""
    state = SqliteStateStore(dest / "state.db", verify_on_open=False)
    state.content_cipher = cipher
    out: dict[str, set[str]] = {}
    try:
        with state.read() as u:
            for _seq, d in sorted((p.last_seq, thaw(p.data)) for p in u.projections.list("record:legal_hold")):
                (set.add if d["operation"] == "place" else set.discard)(out.setdefault(d["subject_project"], set()), d["scope"])
    finally:
        state.close()
    return out


def end_periods(dest: Path, cipher: Any, *, days: Mapping[tuple[str, str], int], now: float, held: frozenset[str] = frozenset()) -> dict[str, list[str]]:
    """Destroy, in the restored KMS file, the key of all that is past its period; nothing under a legal hold (a hold on one item keeps the
    whole scope it lies in; one whose item is not found keeps the project)."""
    kms, holds = cipher.kms, _holds(dest, cipher)
    store = S.ProtectedStore(dest / "data" / "protected.sqlite", kms, clock=lambda: now, retention_days=dict(days))
    where: dict[tuple[str, str], set[str]] = {}
    trees = dest / "trees"
    if any(":" not in h and h != "project" for hs in holds.values() for h in hs):
        for x in S.content_items({"state": dest / "state.db", "evidence": trees / "evidence", "artifacts": trees / "artifacts",
                                  "protected tests": trees / "protected_tests"}, operations_project=""):
            where.setdefault((x.project, x.ident), set()).add(str(x.scope))
    ended, kept = [], []

    def hold(project: str, record: str, data_class: str) -> bool:
        if project in held:
            return True
        for h in {*holds.get(project, ()), *(h["scope"] for h in store.holds(project))}:
            if h in ("project", f"class:{data_class}", record):
                return True
            if not h.startswith("class:") and record in where.get((project, h), {record}):
                return True
        return False
    undated = kms.undated()
    for project, scope in sorted(kms.every_scope()):
        cls = S.scope_class(scope)
        period = store.period(project, cls)
        at = S.undated_due(undated[(project, scope)], period) if (project, scope) in undated else S.scope_due(scope, period)
        if at is not None and at <= now:
            if hold(project, scope, cls):
                kept.append(f"{scope} of {project}")
            else:
                kms.destroy_scope(project, scope)
                ended.append(f"{scope} of {project}")
    for record, project in store.past_period():
        if hold(project, record, store.get(record).data_class):
            kept.append(f"{record} of {project}")
        else:
            kms.destroy(record)
            ended.append(f"{record} of {project}")
    return {"ended": ended, "kept_by_a_legal_hold": kept}


def now() -> float:
    """The time by which a period is over: this computer's, and only while the kernel vouches for it."""
    why = clock_check()
    if why is not None:
        raise PolicyDenied(f"nothing was restored, because nobody can say what is past its retention period: {why}")
    return datetime.now(timezone.utc).timestamp()


__all__ = ["Records", "end_periods", "known", "leave_out", "now", "required", "stated"]
