"""The backup of what the three services keep (NFR-PR-07; owner choice A of 27 December 2026; tools/setup_zones.md).

The verification controller, the signer and the broker run under users of their own, and the runner's user can read nothing of theirs. So
their part of the owner's backup away from the computer (asmh.evals.away_backup) is made by the owner's command while it is root:

* `take` reads each service's files as that service's user, in a process of that user, so root opens nothing in their directories. It is
  sealed with a key of its own, derived from the custodian key, before it is given to the rest of the command, which runs as the runner's
  user and never sees more than the sealed part. The files are of one moment: when something changed meanwhile, all is read again.
* `try_out` puts that part into a directory of root's own and opens it with the services' own code: ledgers, protected tests, logs, books. It
  makes the new signing keys as `put_back` does, signs with each and checks the signature.
* `put_back` restores it, each file as its service's user, and only where the service has nothing. It never replaces what is there.

Both take from the controller's part what was deleted, shredded or revoked since the backup (`records`, asmh.evals.current_deletions), before
anything opens it and before the service may start on it (DEC28-05).

In it (KEPT): the controller's protected tests, their outcomes, QA manifests, ledger, keys and `seal.key`; the signer's log, its register and
the list of retired projects; the broker's books. NOT in it, on purpose: the private signing keys, which never leave the signer (contract K3
section 2, A-VER-10) and are made new by `put_back`; the provider's key, which the owner makes new; certificates, images, working files (LEFT).
A name that is in neither list is reported, never passed over.

What it cannot know: what happened after the backup. `put_back` therefore asks for the money spent since, and takes key revocations from the
register's public copy where that is still there. What was deleted, revoked or held since comes from the service's own records where they are still
there, else from the owner's signed reconciliation (asmh.evals.current_deletions). Their other orders that are younger must be given again (tools/setup_zones.md)."""
from __future__ import annotations

import io
import json
import os
import pwd
import shutil
import signal
import socket
import sqlite3
import stat
import tarfile
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator, Mapping
from urllib.parse import quote

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError, canonical_json, workdirs
from asmh.evals.away_backup import PIECE, Opener, Sealer, day, part_of
from asmh.evals import current_deletions
from asmh.evals.current_deletions import Records
from asmh.security import api as S

SEAL_KEY = "controller-key"
KEPT: Mapping[str, tuple[str, ...]] = {
    "controller": ("kms/kms.sqlite", "records.jsonl", "records.jsonl.count", "ledger", "stores", "log", "qa", "acceptance"),
    "signer": ("keys/keyring.json", "keys/retired-projects.json", "signature-log.jsonl", "signature-log.jsonl.count", "key-log.jsonl"),
    "broker": ("spend.json", "calls.jsonl")}
LEFT: Mapping[str, frozenset[str]] = {
    "controller": frozenset({"ca", "work", "tmp", "review", "docker", "vm", "images", "seal.key", "deletion-records.head", ".docker", ".config", ".cache", ".local"}),
    "signer": frozenset({"ca", "kms", "tmp", ".cache", ".sigstore", ".config"}),
    "broker": frozenset({"ca", "tmp", "provider-key", ".cache", ".config"})}
UNITS = (*KEPT, SEAL_KEY)
MANIFEST, FORMAT = "services.json", "asmh-services-backup/1"
TRIES, PAUSE_S = 5, 1.0
_WHAT = "services"                          # names the key: the outer seal does not open this part


# ------------------------------------------------------------------------------------------------ as a service's user
def _user(zoned: Mapping[str, Any], unit: str) -> pwd.struct_passwd:
    name = zoned["controller" if unit == SEAL_KEY else unit]["user"]
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        raise PolicyDenied(f"there is no user {name}: tools/setup_zones.py install makes it") from None
    if os.geteuid() not in (0, user.pw_uid):
        raise PolicyDenied(f"what {name} keeps can be read by that user alone: run this command with sudo (tools/restore.md)")
    return user


def _home(zoned: Mapping[str, Any], unit: str) -> Path:
    return Path(zoned["controller"]["seal_key_file"]).parent if unit == SEAL_KEY else Path(zoned[unit]["state"])


def _kept(zoned: Mapping[str, Any], unit: str) -> tuple[str, ...]:
    return (Path(zoned["controller"]["seal_key_file"]).name,) if unit == SEAL_KEY else KEPT[unit]


@contextmanager
def as_user(user: pwd.struct_passwd, work: Callable[[BinaryIO], None]) -> Iterator[BinaryIO]:
    """What `work` writes, from a process of `user`. Whatever that process refuses or fails with is raised here."""
    out, into = os.pipe()
    err, tell = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.close(out), os.close(err)
            if os.geteuid() != user.pw_uid:
                os.initgroups(user.pw_name, user.pw_gid)
                os.setresgid(user.pw_gid, user.pw_gid, user.pw_gid)
                os.setresuid(user.pw_uid, user.pw_uid, user.pw_uid)
            os.umask(0o077)
            with os.fdopen(into, "wb") as f:
                work(f)
            code = 0
        except BaseException as e:  # noqa: BLE001 - told to the parent; this process ends here in any case
            os.write(tell, json.dumps([type(e).__name__, str(e)[:2000]]).encode())
        finally:
            os._exit(code)
    os.close(into), os.close(tell)
    here: BaseException | None = None
    with os.fdopen(out, "rb") as f, os.fdopen(err, "rb") as said:
        try:
            yield f
        except Exception as e:  # noqa: BLE001 - an answer that breaks off: that process knows why
            here = e
        except BaseException:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            raise
        while f.read(PIECE):
            pass
        why = said.read()
    _, status = os.waitpid(pid, 0)
    if here is not None and not why and not status:
        raise here
    if why or status:
        kind, text = json.loads(why) if why else ("", f"the process ended with {status}")
        raise {"_Busy": _Busy, "PolicyDenied": PolicyDenied, "ValidationError": ValidationError}.get(kind, Unavailable)(
            text if kind in ("_Busy", "PolicyDenied", "ValidationError", "Unavailable") else f"{user.pw_name}: {kind}: {text}")


class _Busy(Unavailable):
    pass


def _walk(home: Path, names: tuple[str, ...]) -> Iterator[tuple[str, os.stat_result]]:
    """The regular files of `names` under `home`. A file being written (a dot in front, `.tmp`) is not one yet; anything that is no file is refused."""
    for name in names:
        p = home / name
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(st.st_mode):
            yield from _walk(home, tuple(f"{name}/{n}" for n in sorted(os.listdir(p)) if not n.startswith(".") and not n.endswith(".tmp")))
        elif stat.S_ISREG(st.st_mode):
            yield name, st
        else:
            raise PolicyDenied(f"{p} is neither a file nor a directory")


def _facts(home: Path, names: tuple[str, ...]) -> dict[str, list[int]]:
    out = {n: [st.st_size, st.st_mtime_ns, st.st_ino] for n, st in _walk(home, names) if not n.endswith("-shm")}
    if any(n.endswith("-journal") for n in out):
        raise _Busy("a service is writing")
    return out


def _unknown(home: Path, unit: str) -> list[str]:
    if unit == SEAL_KEY:
        return []
    tops = {n.split("/")[0] for n in KEPT[unit]} | LEFT[unit]
    keys = {"keyring.json", "retired-projects.json", "published-to"} if unit == "signer" else None
    beside = [n for n in os.listdir(home) if n not in tops and not n.endswith(".tmp") and not (unit == "controller" and n.startswith("tmp"))]
    if keys is not None and (home / "keys").is_dir():
        beside += [f"keys/{n}" for n in os.listdir(home / "keys") if n not in keys and not n.startswith((".", "prj_")) and not n.endswith(".tmp")]
    return sorted(beside)


def _look(home: Path, unit: str, names: tuple[str, ...], out: BinaryIO) -> None:
    there = os.path.lexists(home)
    out.write(json.dumps({"facts": _facts(home, names) if there else {}, "unknown": _unknown(home, unit) if there else [],
                          "half": os.path.lexists(home / S.RESTORING)}).encode())


def _asked(zoned: Mapping[str, Any], unit: str) -> dict[str, Any]:
    home, names = _home(zoned, unit), _kept(zoned, unit)
    _own(home, _user(zoned, unit))
    with as_user(_user(zoned, unit), lambda out: _look(home, unit, names, out)) as f:
        return json.loads(f.read())


def _copy(home: Path, unit: str, names: tuple[str, ...], out: BinaryIO) -> None:
    """The files as a tar stream; a database as one consistent file, what its write-ahead log holds included."""
    with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for name, _st in _walk(home, names):
            if name.endswith(("-wal", "-shm")):
                continue
            info = tarfile.TarInfo(f"{unit}/{name}")
            info.mode = 0o600
            if name.endswith(".sqlite"):
                try:
                    with closing(sqlite3.connect(f"file:{quote(os.fspath(home / name))}?mode=ro", uri=True, timeout=5)) as c, \
                            closing(sqlite3.connect(":memory:")) as m:
                        c.backup(m)
                        raw = m.serialize()
                except sqlite3.OperationalError as e:
                    raise _Busy(f"{home / name}: {e}") from None
                info.size = len(raw)
                tar.addfile(info, io.BytesIO(raw))
                continue
            with os.fdopen(os.open(home / name, os.O_RDONLY | os.O_NOFOLLOW), "rb") as f:
                info.size = os.fstat(f.fileno()).st_size
                tar.addfile(info, f)


# ------------------------------------------------------------------------------------------------ make
def _place(zoned: Mapping[str, Any]) -> Path:
    """Root's own ground on an encrypted volume: the top of the data volume, where nobody can move what is root's."""
    return Path(zoned["controller"]["state"]).parent


def take(zoned: Mapping[str, Any], custodian: bytes, *, project: str, now: datetime, pause_s: float = PAUSE_S) -> tuple[BinaryIO, dict[str, Any]]:
    """(the sealed part, open at its beginning, a file without a name; what is in it)."""
    why = ""
    for n in range(TRIES):
        if n:
            time.sleep(pause_s)
        f = tempfile.TemporaryFile(dir=_place(zoned))
        try:
            before = {u: _asked(zoned, u) for u in UNITS}
            half = [u for u in UNITS if before[u]["half"]]
            if half:
                raise PolicyDenied(f"a restoration of {', '.join(half)} was cut off: finish it first (restore-services)")
            said = {"format": FORMAT, "operations_project": project, "made_at": now.timestamp(),
                    "files": {u: len([x for x in before[u]["facts"] if not x.endswith("-wal")]) for u in UNITS},
                    "not_in_it": {u: before[u]["unknown"] for u in UNITS if before[u]["unknown"]}}
            if before[SEAL_KEY]["facts"] == {}:
                raise Unavailable(f"OWNER: {zoned['controller']['seal_key_file']} is not there: is the custody volume open? Without it the backup "
                                  "would not open the protected tests")
            sealer = Sealer(f, custodian, {"operations_project": project, "made_at": now.timestamp()}, what=_WHAT)
            with tarfile.open(fileobj=sealer, mode="w|", format=tarfile.PAX_FORMAT) as tar:                  # type: ignore[arg-type]
                raw = canonical_json(said)
                info = tarfile.TarInfo(MANIFEST)
                info.size = len(raw)
                tar.addfile(info, io.BytesIO(raw))
                for unit in UNITS:
                    home, names = _home(zoned, unit), _kept(zoned, unit)
                    with as_user(_user(zoned, unit), lambda out, h=home, u=unit, k=names: _copy(h, u, k, out)) as stream, \
                            tarfile.open(fileobj=stream, mode="r|") as part:
                        for member in part:
                            tar.addfile(member, part.extractfile(member))
            sealer.close()
            if {u: _asked(zoned, u)["facts"] for u in UNITS} == {u: before[u]["facts"] for u in UNITS}:
                f.seek(0)
                return f, said
            why = "their files changed while they were read"
        except _Busy as e:
            why = str(e)
        except BaseException:
            f.close()
            raise
        f.close()
    raise Unavailable(f"the services are at work ({why}): nothing was written. Run the command again when no trial and no daily job runs")


# ------------------------------------------------------------------------------------------------ read
@contextmanager
def _opened(away: str | os.PathLike, custodian: bytes, *, project: str, place: Path) -> Iterator[tuple[BinaryIO, dict[str, Any]]]:
    """(the sealed part of the file `away`, what it says of itself). Both seals were verified to their ends."""
    with tempfile.TemporaryFile(dir=place) as f:
        if not part_of(away, custodian, f, project=project):
            raise PolicyDenied("this backup away from the computer holds nothing of the three services: it was made before they were set up")
        said = None
        for member, src in _members(f, custodian):
            if member.name == MANIFEST:
                said = json.loads(src.read())
        if not isinstance(said, dict) or said.get("format") != FORMAT:
            raise PolicyDenied("the services' part of the backup does not say what it is")
        yield f, said


def _members(f: BinaryIO, custodian: bytes) -> Iterator[tuple[tarfile.TarInfo, BinaryIO]]:
    f.seek(0)
    src = Opener(f, custodian, what=_WHAT)
    with tarfile.open(fileobj=src, mode="r|") as tar:                                                       # type: ignore[arg-type]
        for member in tar:
            got = tar.extractfile(member)
            if got is None or member.name.startswith("/") or ".." in member.name.split("/"):
                raise PolicyDenied(f"the services' part of the backup holds {member.name!r}, which is no file of theirs")
            yield member, got
    while src.read(PIECE):
        pass


def _write(f: BinaryIO, custodian: bytes, unit: str, home: Path, name_of: Callable[[str], str] = lambda n: n) -> int:
    """Every file of `unit` new, under `home`, for this process's user alone."""
    n = 0
    for member, src in _members(f, custodian):
        of, _, name = member.name.partition("/")
        if of != unit:
            continue
        p = home / name_of(name)
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as to:
            shutil.copyfileobj(src, to, PIECE)
            to.flush()
            os.fsync(to.fileno())
        n += 1
    return n


def try_out(zoned: Mapping[str, Any], custodian: bytes, away: str | os.PathLike, *, project: str,
            records: Records = Records(), days: Mapping[tuple[str, str], int] | None = None, encryption_status: Callable[..., Any] | None = None) -> dict[str, Any]:
    """What came back of each service from the file `away` alone, counted by opening it with the services' own code (module doc)."""
    from asmh.verify.api import kept_tests
    at = current_deletions.now()
    _user(zoned, "controller")
    place = _place(zoned)
    _require_encrypted({"the services' part of the backup": place}, encryption_status)
    with _opened(away, custodian, project=project, place=place) as (f, said):
        with workdirs.held_after_sweep("services-recovery", dir=place) as work:
            for unit in UNITS:
                (work / unit).mkdir(mode=0o700)
                if _write(f, custodian, unit, work / unit, (lambda _n: "seal.key") if unit == SEAL_KEY else (lambda n: n)) != said["files"][unit]:
                    raise PolicyDenied(f"the backup does not hold all files of {unit} that it names")
            try:
                ended = _end(zoned, work / "controller", work / SEAL_KEY / "seal.key", records, days or {}, at) if said["files"]["controller"] else {}
                records_of_signer = S.kept_records(work / "signer")
                _tools(zoned)
                return {"controller": {**kept_tests(work / "controller", work / SEAL_KEY / "seal.key"), "left_out": ended},
                        "signer": {**records_of_signer, **S.new_keys_sign(work / "signer", Path(zoned["signer"]["register"]))}, "broker": S.kept_books(work / "broker")}
            except (AsmhError, OSError, ValueError, KeyError, TypeError, sqlite3.Error) as e:
                raise PolicyDenied(f"what the backup holds of the three services does not open: {type(e).__name__}: {e}") from e


def _end(zoned: Mapping[str, Any], state: Path, seal_key: Path, records: Records, days: Mapping[tuple[str, str], int], at: float) -> dict[str, Any]:
    from asmh.verify.api import end_restored
    return end_restored(state, seal_key, records=records.plain(), days=days, named=zoned["controller"].get("retention_days") or {}, now=at)


def _tools(zoned: Mapping[str, Any]) -> None:
    tools = Path(zoned["python"]).parents[2] / "bin"
    if tools.is_dir():
        os.environ["ASMH_TOOL_CACHE"] = os.fspath(tools)


def _require_encrypted(places: Mapping[str, Path], encryption_status: Callable[..., Any] | None) -> None:
    bad = S.unencrypted_paths(places, status=encryption_status)
    if bad:
        raise PolicyDenied("nothing was written: " + "; ".join(bad))


# ------------------------------------------------------------------------------------------------ put back
def put_back(zoned: Mapping[str, Any], custodian: bytes, away: str | os.PathLike, *, project: str, spent_since: float | None,
             records: Records = Records(), days: Mapping[tuple[str, str], int] | None = None, encryption_status: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Every service that has nothing gets its files from the backup; what is there stays. All that can be refused is refused before the first
    write. A restoration that is cut off is begun again by the next call, and until then the service does not start (S.RESTORING)."""
    for unit in KEPT:
        if _answers(zoned[unit]["socket"]):
            raise PolicyDenied(f"the {unit} runs: stop the services first (sudo python3 /opt/asmh-zones/src/tools/setup_zones.py stop)")
    homes, at = {u: _home(zoned, u) for u in UNITS}, current_deletions.now()
    _require_encrypted({f"the directory of the {u}": h.parent for u, h in homes.items()}, encryption_status)
    with _opened(away, custodian, project=project, place=_place(zoned)) as (f, said):
        there = {u: _asked(zoned, u) for u in UNITS}
        todo = [u for u in UNITS if there[u]["half"] or not there[u]["facts"]]
        if SEAL_KEY not in todo and "controller" in todo:                   # `install` made a new one; nothing is sealed with it
            todo.append(SEAL_KEY)
        if "broker" in todo and said["files"]["broker"] and (spent_since is None or not 0 <= spent_since < 1e6):
            raise ValidationError(f"the broker's books in the backup are of {day(said["made_at"])}: give what the provider's console shows as spent since then, "
                                  "in USD, with --spent-since N (0 for nothing), or the broker would let that be spent once more")
        out: dict[str, Any] = {"backup made": day(said["made_at"]), "there and not touched": [u for u in UNITS if u not in todo]}
        for unit in sorted(todo, key=[SEAL_KEY, *KEPT].index):
            user = _user(zoned, unit)
            _directory(homes[unit], user)
            with as_user(user, lambda to, u=unit: to.write(json.dumps(_restore(
                    f, custodian, u, homes[u], zoned, spent_since, said, records, days or {}, at)).encode())) as got:
                out[unit] = json.loads(got.read())
    return out


def _answers(path: str) -> bool:
    with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as s:
        try:
            s.connect(path)
            return True
        except OSError:
            return False


def _directory(home: Path, user: pwd.struct_passwd) -> None:
    """The service's own directory. The runner's user may write beside it, so what lies there already must be the service's."""
    try:
        os.mkdir(home, 0o700)
        if os.geteuid() == 0:
            os.chown(home, user.pw_uid, user.pw_gid, follow_symlinks=False)
    except FileExistsError:
        pass
    _own(home, user)


def _own(home: Path, user: pwd.struct_passwd) -> None:
    try:
        st = os.lstat(home)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != user.pw_uid:
        raise PolicyDenied(f"{home} is there and is not a directory of {user.pw_name}: look at it, then move it away")


def _restore(f: BinaryIO, custodian: bytes, unit: str, home: Path, zoned: Mapping[str, Any], spent_since: float | None,
             said: Mapping[str, Any], records: Records, days: Mapping[tuple[str, str], int], at: float) -> dict[str, Any]:
    mark = home / S.RESTORING
    mark.touch(mode=0o600)
    for name in _kept(zoned, unit):                                         # of an attempt that was cut off, or `install`'s new key
        p = home / name
        shutil.rmtree(p) if p.is_dir() and not p.is_symlink() else p.unlink(missing_ok=True)
        for beside in ("-wal", "-shm", "-journal"):
            p.with_name(p.name + beside).unlink(missing_ok=True)
    place = home / "restored.tmp" if unit == "controller" else home                     # so that nothing of it can be opened before `_end`
    if place != home:
        shutil.rmtree(place, ignore_errors=True)
        place.mkdir(mode=0o700)
    out: dict[str, Any] = {"files": _write(f, custodian, unit, place)}
    if out["files"] != said["files"][unit]:
        raise PolicyDenied(f"the backup does not hold all files of {unit} that it names")
    if unit == "signer":
        _tools(zoned)
        out.update(S.keys_after_a_loss(home, Path(zoned["signer"]["register"])))
    if unit == "broker" and out["files"]:
        out["spent_since"] = S.spent_by_hand(home, f"since-the-backup-of-{int(said['made_at'])}", spent_since or 0.0)
    if unit == "controller" and out["files"]:
        out["left_out"] = _end(zoned, place, Path(zoned["controller"]["seal_key_file"]), records, days, at)
    if place != home:
        for name in KEPT[unit]:
            if (place / name).exists():
                (home / name).parent.mkdir(mode=0o700, exist_ok=True)
                os.replace(place / name, home / name)
        shutil.rmtree(place)
    mark.unlink()
    return out


def zones() -> dict[str, Any] | None:
    """The deployment of the services on this computer, or None when none was set up."""
    return S.deployment(S.DEPLOYMENT) if S.DEPLOYMENT.exists() else None


__all__ = ["as_user", "put_back", "take", "try_out", "zones"]
