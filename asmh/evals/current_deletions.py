"""What was deleted, shredded, revoked or put under a legal hold until now, applied before anything of a backup comes back (NFR-PR-02,
NFR-PR-03; owner choice G; DEC28-05; CR-0086 clauses 10, 16 and 17).

A backup away from the computer holds the content keys as they were. Every way back from it (`asmh.evals.key_recovery`,
`asmh.evals.service_backup`) and from a backup on the volume (`asmh.evals.standing_maintenance`) asks :func:`established` first. The present state
comes from one of two places that the runner's user cannot write:

* **the records of the verification controller's service** (asmh/verify/controller_records.py): its own user keeps them, it verified the owner's
  signature on each order and hold itself, and their head on the other volume tells an older copy from the last one. They count for a
  backup only when they were there, whole, before it was made, and, for one away from the computer, when they name it;
* **the owner's signed reconciliation** (:func:`reconciled`): after a loss of these records, or whenever they do not count, the owner signs on a
  computer of their own what they ordered: for this one backup, by its digest, for at most RECONCILED_S.

With neither nothing is restored. That the runner's key records (the KMS file, the custodian's copies) name the backup shows nothing: an older copy
of them does too. What they say is left out as well (:func:`known`), since that can only take away.

* **end_periods**: what came to the end of its retention period meanwhile, by this computer's synchronised clock, unless a legal hold is on it.

What is left out has no key afterwards: the restored copy of it opens with nothing. The backup is not changed, so a restoration that left out
too much is done again with another statement.

Trust anchors: the service's user and its key on the custody volume; the owners in root's /etc/asmh/zones.json, else the owner's register on the protected
governance ref. ABSENT, EMPTY: refused without the statement. OLDER COPY: the head names more lines, or the backup is not in it, the same. ALTERED:
a digest or a signature that does not verify. ALTERNATE PATH: only the places that root's file names. What nothing here can see: the
whole computer put back from an image that is younger than the backup; then the owner gives the statement on their own (tools/restore.md)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, NamedTuple

from asmh.core.api import PolicyDenied, SqliteStateStore, Unavailable, ValidationError, thaw, workdirs
from asmh.security import api as S

NONE = "none"
STATED: Mapping[str, str] = {"backup": "sha256 digest of the backup", "deleted": "projects you ordered to be crypto-shredded, or none",
                             "revoked": "projects whose keys you revoked, or none", "held": "projects under a legal hold of yours, or none"}
RECONCILED_S = 24 * 3600.0
CHECKPOINT, STATEMENT, OWN = "independent records", "the owner's signed reconciliation", "the key records of this computer only"


def clock_check() -> str | None:
    return S.clock_problem()


class Of(NamedTuple):
    """The backup that is to come back. `name`: of one away from the computer (away_backup.name_of), None for one on the volume."""
    digest: str
    made_at: float
    name: str | None = None


class Records(NamedTuple):
    destroyed: frozenset[str] = frozenset()                  # the records of the KMS whose key was destroyed
    ended_there: frozenset[str] = frozenset()                # of these, the ones the verification controller's service destroyed among its own
    shredded: frozenset[str] = frozenset()                   # projects
    revoked: frozenset[str] = frozenset()
    held: frozenset[str] = frozenset()                       # "PROJECT SCOPE" of a legal hold; the restored log may know more
    released: frozenset[str] = frozenset()                   # the same, no longer held whatever the restored log says
    source: str = OWN

    def plain(self) -> dict[str, Any]:
        return {k: v if isinstance(v, str) else sorted(v) for k, v in self._asdict().items()}

    @classmethod
    def of(cls, plain: Mapping[str, Any]) -> "Records":
        return cls(**{k: v if isinstance(v, str) else frozenset(v) for k, v in plain.items()})

    def also(self, o: "Records") -> "Records":
        """Both: what either says is gone is gone; what the second says of a hold wins over a release in the first."""
        return Records(self.destroyed | o.destroyed, self.ended_there | o.ended_there, self.shredded | o.shredded, self.revoked | o.revoked,
                       self.held | o.held, (self.released | o.released) - self.held - o.held, " and ".join(x for x in (self.source, o.source) if x))


# ------------------------------------------------------------------------------------------------ the independent records
def independent() -> dict[str, Any] | None:
    """What the verification controller's service keeps (controller_records.fold), read by a process of its user; None: no services are set up.
    Asked as root, before the owner's command becomes the runner's user."""
    from asmh.evals import service_backup
    zoned = service_backup.zones()
    if zoned is None:
        return None

    def look(out: Any) -> None:
        from asmh.verify.api import deletion_records_of
        out.write(json.dumps(deletion_records_of(zoned["controller"], clock=now, clock_check=lambda: None).said()).encode())
    try:
        with service_backup.as_user(service_backup._user(zoned, "controller"), look) as f:
            return dict(json.loads(f.read()))
    except Unavailable as e:                                          # gone with its volume, or not whole
        return {"since": None, "orders": {}, "ended": {}, "away": {}, "holds": [], "current": str(e)}


def not_covered(there: Mapping[str, Any] | None, of: Of) -> str:
    """Why the independent records do not show what happened since the backup was made; "" when they do."""
    if there is None:
        return "no verification controller's service is set up here, whose records would show it"
    if there["current"]:
        return f"the records of the verification controller's service are not established as the last ones: {there['current']}"
    if there["since"] is None or of.made_at < there["since"]:
        return "the records of the verification controller's service begin after this backup was made"
    if of.name is not None and of.name not in there["away"]:
        return f"the records of the verification controller's service do not name {of.name}: they are older than it"
    return ""


def _from(there: Mapping[str, Any]) -> Records:
    from asmh.verify.api import ENDED_BY_SERVICE
    return Records(destroyed=frozenset(there["ended"]), ended_there=frozenset(r for r, by in there["ended"].items() if by == ENDED_BY_SERVICE),
                   shredded=frozenset(p for p, st in there["orders"].items() if st == "SHREDDED"),
                   revoked=frozenset(p for p, st in there["orders"].items() if st == "REVOKED"),
                   held=frozenset(f"{h[0]} {h[1]}" for h in there["holds"] if h[2]), released=frozenset(f"{h[0]} {h[1]}" for h in there["holds"] if not h[2]),
                   source=CHECKPOINT)


# ------------------------------------------------------------------------------------------------ the owner's statement
def _projects(name: str, text: Any) -> frozenset[str]:
    names = [] if text == NONE else str(text).split(",")
    if not all(S.PROJECT_ID.fullmatch(p) for p in names):
        raise ValidationError(f"{name}= is {NONE}, or the project ids with a comma between them and nothing else; not {str(text)[:80]!r}")
    return frozenset(names)


def statement_target(said: Mapping[str, str]) -> dict[str, str]:
    """What the owner signs (tools/reviewer_cli.py): every one of STATED, each with a clear value."""
    if set(said) != set(STATED):
        raise ValidationError("a reconciliation names the targets " + ", ".join(f"{n}=<{what}>" for n, what in STATED.items()))
    digest = said["backup"].removeprefix("sha256:")
    if len(digest) != 64 or not set(digest) <= set("0123456789abcdef"):
        raise ValidationError("backup= is the sha256 digest of the backup file: 64 characters of 0-9 and a-f")
    named = {n: _projects(n, said[n]) for n in ("deleted", "revoked", "held")}
    if named["held"] & named["deleted"]:
        raise ValidationError("a project under a legal hold is not deleted")
    return {"backup": f"sha256:{digest}", **{n: said[n] for n in named}}


def owners(trust_of: Any = None) -> Any:
    """Whose signature counts: the owners in root's deployment file; where there is none, `trust_of()`, the register on the protected ref."""
    from asmh.evals import service_backup
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    zoned = service_backup.zones()
    if zoned is not None:
        return ReviewerTrust(ReviewerRegister([dict(e) for e in zoned["controller"].get("owners") or ()]))
    if trust_of is None:
        raise PolicyDenied("the owner's signature cannot be checked: neither the services nor a register of the owner's keys are there")
    return trust_of()


def reconciled(envelope: Mapping[str, Any], trust: Any, *, project: str, of: Of, at: float) -> Records:
    """What the owner signed for exactly this backup, at most RECONCILED_S ago and after the backup was made."""
    from asmh.policy.api import KEY_RECOVERY, verify_attestation
    said = verify_attestation(envelope, trust, capability=KEY_RECOVERY, project=project, now=datetime.fromtimestamp(at, timezone.utc), operation="reconcile")
    target = statement_target({k: v for k, v in said.items() if k not in ("granted_at", "decided_by")})
    if target["backup"] != of.digest:
        raise PolicyDenied(f"the owner's reconciliation is for another backup than this one ({of.digest})")
    if not max(int(of.made_at), at - RECONCILED_S) <= said["granted_at"] <= at:
        raise PolicyDenied("the owner's reconciliation was signed before the backup was made or more than 24 hours ago: sign it anew")
    return Records(shredded=_projects("deleted", target["deleted"]), revoked=_projects("revoked", target["revoked"]),
                   held=frozenset(f"{p} project" for p in _projects("held", target["held"])), source=STATEMENT)


def statement_file(path: Any) -> dict[str, Any] | None:
    if path is None:
        return None
    try:
        doc = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ValidationError(f"{path} is not the signed file of tools/reviewer_cli.py ({type(e).__name__})") from None
    if not isinstance(doc, dict):
        raise ValidationError(f"{path} is not the signed file of tools/reviewer_cli.py")
    return doc


# ------------------------------------------------------------------------------------------------ both
def known(doc: Mapping[str, Any], keys: tuple[bytes, bytes]) -> Records:
    """What the key records of this computer say, whatever their age: enough to leave something out, never to say that nothing else was deleted.
    `keys`: (custodian key, wrapping key)."""
    said: list[Mapping[str, Any]] = []
    custody = Path(doc["kms_custody_root"])
    if custody.is_dir():
        said += [body for _name, body in S.KmsCustody(custody, keys[0], master=keys[1]).bodies()][::-1]                # the oldest first
    live = Path(doc["data_root"]) / "kms.sqlite"
    if live.is_file():
        with workdirs.held("records") as d:
            S.copy_database(live, d / "kms.sqlite")
            said.append(S.Kms.records_in(d / "kms.sqlite"))
    status: dict[str, str] = {}
    for body in said:
        for project, st, *_ in body.get("project_key", ()):
            status[project] = "SHREDDED" if status.get(project) == "SHREDDED" else st
    return Records(destroyed=frozenset(e[0] for body in said for e in body.get("dek_destroyed", ())),
                   shredded=frozenset(p for p, st in status.items() if st == "SHREDDED"), revoked=frozenset(p for p, st in status.items() if st == "REVOKED"),
                   source="")


def established(doc: Mapping[str, Any], here: Records, of: Of, *, there: Mapping[str, Any] | None, statement: Mapping[str, Any] | None = None,
                trust_of: Any = None, try_out: bool = False) -> Records:
    """The present state of deletions, revocations and holds for the backup `of`, or PolicyDenied: nothing is restored. `here`: :func:`known`;
    `there`: :func:`independent`. `try_out`: what is restored is deleted again and nobody works with it; where no services are set up it may go by `here`
    alone, and its result says so and counts for no deployment that has them (key_recovery.recovery_problems)."""
    from asmh.evals.deployment import OPERATIONS_PROJECT
    why, project = not_covered(there, of), doc[OPERATIONS_PROJECT]
    out = here
    if there is not None:                                              # also what does not cover the backup: it can only take away, or keep a hold
        out = out.also(_from(there)._replace(released=frozenset() if why else _from(there).released, source="" if why else CHECKPOINT))
    if statement is not None:
        return out.also(reconciled(statement, owners(trust_of), project=project, of=of, at=now()))
    if not why:
        return out
    if try_out and there is None:
        return out._replace(source=OWN)
    raise PolicyDenied(f"nothing was restored: {why}. So only you can say what was deleted, revoked or put under a legal hold until now. Sign it on your own "
                       "computer and give the file with --reconciliation FILE:\n  python tools/reviewer_cli.py owner-operation --capability KEY_RECOVERY "
                       f"--operation reconcile --project {project} --target backup={of.digest} --target deleted=none --target revoked=none --target held=none "
                       "--ref restore --credential-file KEY --out reconciliation.signed.json\n(instead of none: the project ids, with a comma between them; tools/restore.md)")


def digest_of(manifest: Path) -> str:
    """Of a backup on the volume: its manifest, which names the digest of every file in it."""
    return "sha256:" + hashlib.sha256(manifest.read_bytes()).hexdigest()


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


def end_periods(dest: Path, cipher: Any, *, days: Mapping[tuple[str, str], int], now: float,
                records: Records = Records()) -> dict[str, list[str]]:
    """Destroy, in the restored KMS file, the key of all that is past its period; nothing under a legal hold (a hold on one item keeps the
    whole scope it lies in; one whose item is not found keeps the project)."""
    kms, holds = cipher.kms, _holds(dest, cipher)
    released = {tuple(x.split(" ", 1)) for x in records.released}
    for project, scope in (x.split(" ", 1) for x in records.held):
        holds.setdefault(project, set()).add(scope)
    store = S.ProtectedStore(dest / "data" / "protected.sqlite", kms, clock=lambda: now, retention_days=dict(days))
    where: dict[tuple[str, str], set[str]] = {}
    trees = dest / "trees"
    if any(":" not in h and h != "project" for hs in holds.values() for h in hs):
        for x in S.content_items({"state": dest / "state.db", "evidence": trees / "evidence", "artifacts": trees / "artifacts",
                                  "protected tests": trees / "protected_tests"}, operations_project=""):
            where.setdefault((x.project, x.ident), set()).add(str(x.scope))
    ended, kept = [], []

    def hold(project: str, record: str, data_class: str) -> bool:
        for h in {*holds.get(project, ()), *(h["scope"] for h in store.holds(project))}:
            if (project, h) in released:
                continue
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


__all__ = ["CHECKPOINT", "OWN", "Of", "Records", "STATED", "STATEMENT", "digest_of", "end_periods", "established", "independent", "known", "leave_out",
           "not_covered", "now", "owners", "reconciled", "statement_file", "statement_target"]
