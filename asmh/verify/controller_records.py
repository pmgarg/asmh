"""Which content was deleted, revoked or put under a legal hold, kept where the control plane cannot write (NFR-PR-02, NFR-PR-03; DEC28-05;
CR-0086 clause 16). A restoration from a backup takes the current state from here (asmh.evals.current_deletions), never from the key records of the
runner's user: those can be an older copy that agrees with itself and names the right backup.

One log of this service, `records.jsonl`, which only grows. Its lines:

* START: from here on every line is there. Written when the log is new, and again whenever it is not the one that was written last;
* ORDER: the owner's signed order to revoke, reinstate or shred, verified by asmh/verify/controller_orders.py before it is written;
* HOLD: a legal hold that the owner signed, placed or released, verified here;
* ENDED: a key that is destroyed next, here (`by` service) or by the control plane (`by` plane). It is written BEFORE the key is destroyed, and
  when it cannot be written nothing is destroyed;
* AWAY, GONE: a backup away from the computer, noted before its first byte, and its end by the owner's signed attestation, verified here.

How a copy of this log is told from the log: `deletion-records.head` beside the service's key says how many lines there are and their digest,
under a code (HMAC) of that key. It lies on the custody volume, the log on the data volume. The older copy has fewer lines than the head says.

Trust anchors: the user of this service, whose files these are; the owners in root's deployment file; `controller.seal_key_file`. ABSENT, EMPTY,
OLDER COPY: START, and no backup from before it counts as covered. ALTERED: refused by name. ALTERNATE PATH: only the two files. What it cannot show: both
volumes put back together from one image of the computer; and a deletion that the control plane did and never told. After an image the owner
signs what they ordered (tools/restore.md); an order of theirs comes here with their signature, or its operation is reported as not done."""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, canonical_json, line_log, record_digest
from asmh.security import api as S

FILE, HEAD = "records.jsonl", "deletion-records.head"
START, ORDER, HOLD, ENDED, AWAY, GONE = "START", "ORDER", "HOLD", "ENDED", "AWAY", "GONE"
SERVICE, PLANE = "service", "plane"
WAY = "move it and its .count away; the service then begins a new one, and backups from before that need the owner's signed statement (tools/restore.md)"


def _digest(lines: list[bytes]) -> str:
    return hashlib.sha256(b"".join(x + b"\n" for x in lines)).hexdigest()


class DeletionRecords:
    """`head`: the file on the other volume; None (a development service without a key file): nothing vouches for the log, and `read` says so.
    `clock`, `clock_check`: the service's."""

    def __init__(self, state: Path, head: Path | None, key: bytes | None, *, clock: Callable[[], float], clock_check: Callable[[], str | None]):
        self.path, self.head, self.key = Path(state) / FILE, head, key
        self.clock, self.clock_check = clock, clock_check
        self.log = line_log.CountedLines(self.path)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """Alone among the threads and processes that write here: the service, and the owner's command that makes a backup."""
        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _lines(self) -> list[bytes]:
        try:
            return self.log.read()
        except line_log.LostLines as e:
            raise Unavailable(f"OWNER: the records of what was deleted are not whole: {e.detail}. Look at {self.path}, then {WAY}") from None

    def _mac(self, said: Mapping[str, Any]) -> str:
        return hmac.digest(self.key or b"", b"asmh deletion records head\0" + canonical_json(said), "sha256").hex()

    def _behind(self, lines: list[bytes]) -> str:
        """Why these lines are not the ones that were written last; "" when they are (one more than the head: a crash between the two)."""
        if self.head is None or self.key is None:
            return "no key on another volume vouches for them"
        try:
            doc = json.loads(self.head.read_bytes())
            said = {"lines": doc["lines"], "sha256": doc["sha256"]}
            if type(said["lines"]) is not int or not hmac.compare_digest(self._mac(said), str(doc["mac"])):
                return f"{self.head} is not of this service"
        except FileNotFoundError:
            return "they begin anew" if not lines else f"{self.head} is gone"
        except (ValueError, KeyError, TypeError):
            return f"{self.head} cannot be read"
        n = said["lines"]
        return "" if n <= len(lines) <= n + 1 and _digest(lines[:n]) == said["sha256"] else \
            f"they are another copy than the last one: {len(lines)} lines, and {n} were written"

    def _say(self, lines: list[bytes]) -> None:
        if self.head is None:
            return
        said = {"lines": len(lines), "sha256": _digest(lines)}
        half = self.head.with_name(self.head.name + ".tmp")
        with os.fdopen(os.open(half, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb") as f:
            f.write(json.dumps({**said, "mac": self._mac(said)}).encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(half, self.head)

    def _add(self, lines: list[bytes], entry: Mapping[str, Any]) -> list[bytes]:
        line = json.dumps(dict(entry), sort_keys=True).encode()
        self.log.append(line)
        lines = [*lines, line]
        self._say(lines)
        return lines

    def _whole(self) -> list[bytes]:
        """The lines, after a START where one is due. Under the lock."""
        lines = self._lines()
        why = self._behind(lines)
        time_ok = self.clock_check() is None
        if self.head is None and lines:
            return lines
        last = next((e for e in map(json.loads, reversed(lines)) if e["kind"] == START), None)
        if why or last is None or last["at"] is None and time_ok:
            return self._add(lines, {"kind": START, "at": self.clock() if time_ok else None, "why": why or "the clock can be believed now"})
        return lines

    def begin(self) -> None:
        with self._locked():
            self._whole()

    def add(self, entry: Mapping[str, Any], unless: Callable[[dict[str, Any]], bool] = lambda _folded: False) -> None:
        """Returns when the line and the head are on the disk. `unless` (what the log says now): it is there already."""
        with self._locked():
            lines = self._whole()
            if not unless(fold([json.loads(x) for x in lines])):
                self._add(lines, {"at": self.clock(), **entry})

    def folded(self) -> dict[str, Any]:
        with self._locked():
            return fold([json.loads(x) for x in self._whole()])

    def said(self) -> dict[str, Any]:
        """As `folded`, and nothing is written: for the owner's command, which looks beside the service. `current`: "" or why these may not be all."""
        with self._locked():
            lines = self._lines()
            return {**fold([json.loads(x) for x in lines]), "current": self._behind(lines)}


def fold(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """What the lines say together: `since` (every line after that time is there; None: nobody can say from when), `orders` project -> status, `holds` [project, scope, held,
    signed at, authorization], `ended` key record -> by whom, `away` backup -> [made at, gone]."""
    since: float | None = None
    orders: dict[str, str] = {}
    holds: dict[tuple[str, str], dict[str, Any]] = {}
    ended: dict[str, str] = {}
    away: dict[str, list[Any]] = {}
    for e in entries:
        kind = e["kind"]
        if kind == START:
            since = e["at"]
        elif kind == ORDER:
            orders[e["project"]] = e["status"]
        elif kind == HOLD:
            holds[(e["project"], e["scope"])] = e
        elif kind == ENDED:
            ended[e["record"]] = SERVICE if SERVICE in (e["by"], ended.get(e["record"])) else PLANE
        elif kind == AWAY:
            away.setdefault(e["name"], [e["made_at"], None])
        elif kind == GONE:
            for n in e["names"]:
                away[n][1] = e["authorization"]
    return {"since": since, "orders": orders, "ended": ended, "away": away,
            "holds": [[p, s, e["operation"] == "place", e["granted_at"], e["authorization"]] for (p, s), e in sorted(holds.items())]}


def of(entry: Mapping[str, Any], *, clock: Callable[[], float], clock_check: Callable[[], str | None]) -> DeletionRecords:
    """The records of the deployment's "controller"."""
    from asmh.verify.controller_retention import master_key
    path = entry.get("seal_key_file")
    return DeletionRecords(Path(entry["state"]), None if path is None else Path(path).with_name(HEAD), master_key(entry), clock=clock, clock_check=clock_check)


def note_backup_away(records: DeletionRecords, name: str, made_at: float) -> None:
    """For the owner's command, before the first byte of the backup is written."""
    records.add({"kind": AWAY, "name": name, "made_at": made_at}, unless=lambda f: name in f["away"])


# ------------------------------------------------------------------------------------------------ the calls
def _text(*values: Any) -> None:
    if not all(isinstance(v, str) and 0 < len(v) <= 400 for v in values):
        raise ValidationError("the records name what they are about in short texts")


def deletion_records(session: Any) -> dict[str, Any]:
    """`fold`: ids, scopes and times only."""
    return session.service.records.folded()


def record_end(session: Any, *, record: str) -> bool:
    """The control plane destroys this key next. Its own content only: a key of this service ends by `end_scope` or the owner's order."""
    _text(record)
    session.service.records.add({"kind": ENDED, "record": record, "by": PLANE}, unless=lambda f: record in f["ended"])
    return True


def legal_hold(session: Any, *, project: str, operation: str, scope: str, reason: str, plane: str, envelope: Mapping[str, Any],
               verified_at: float | None = None) -> bool:
    """The owner's signed hold or release, verified here. The same one again changes nothing; one that was signed before the last one on this
    scope is refused. `verified_at`: when the control plane verified it."""
    from asmh.policy.api import envelope_digest, owner_operation_authorizer
    from asmh.verify.controller_orders import owners_trust
    service = session.service
    _text(project, operation, scope, reason, plane)
    if not isinstance(envelope, Mapping):
        raise ValidationError("a legal hold comes with the owner's signed operation")
    digest = envelope_digest(envelope)
    last = next((h for h in service.records.folded()["holds"] if h[:2] == [project, scope]), None)
    if last is not None and last[4] == digest and last[2] == (operation == "place"):
        return True
    grant = owner_operation_authorizer(owners_trust(service), clock=lambda: datetime.fromtimestamp(service.clock(), timezone.utc))(envelope, {
        "capability": "LEGAL_HOLD", "operation": operation, "project": project, "target": {"plane": plane, "scope": scope, "reason": reason},
        **({} if verified_at is None else {"decided_at": verified_at})})

    def older(f: Mapping[str, Any]) -> bool:
        if any(h[:2] == [project, scope] and h[3] >= grant["granted_at"] for h in f["holds"]):
            raise PolicyDenied("the owner signed this legal hold or release before the last one on the same scope: a new one is needed")
        return False
    service.records.add({"kind": HOLD, "project": project, "scope": scope, "operation": operation, "granted_at": grant["granted_at"],
                         "authorization": digest, "by": grant["decided_by"]}, unless=older)
    return True


def backups_gone(session: Any, *, project: str, envelope: Mapping[str, Any], demonstration: Mapping[str, Any]) -> list[str]:
    """The owner attested, with the demonstration of a recovery, that every backup from before the demonstrated one is destroyed: which are gone now."""
    from asmh.policy.api import KEY_RECOVERY, envelope_digest, verify_attestation
    from asmh.verify.controller_orders import owners_trust
    service = session.service
    if not isinstance(envelope, Mapping) or not isinstance(demonstration, Mapping):
        raise ValidationError("the owner's attestation and the demonstration that it names")
    said = verify_attestation(envelope, owners_trust(service), capability=KEY_RECOVERY, project=project, now=datetime.fromtimestamp(service.clock(), timezone.utc))
    try:
        made_at = float(demonstration["away"]["made_at"])
        if said["demonstration"] != record_digest(dict(demonstration)) or said["older_backups"] != "destroyed" or said["granted_at"] < demonstration["at"]:
            raise PolicyDenied("the owner's attestation does not say that the older backups are destroyed, or is of another demonstration")
    except (KeyError, TypeError, ValueError):
        raise ValidationError("no demonstration of a recovery") from None
    gone = sorted(n for n, (at, how) in service.records.folded()["away"].items() if how is None and at < made_at)
    if gone:
        service.records.add({"kind": GONE, "names": gone, "authorization": envelope_digest(envelope)})
    return gone


CALLS = {"deletion_records": deletion_records, "record_end": record_end, "legal_hold": legal_hold, "backups_gone": backups_gone}

__all__ = ["AWAY", "CALLS", "DeletionRecords", "ENDED", "ORDER", "SERVICE", "fold", "note_backup_away", "of"]
