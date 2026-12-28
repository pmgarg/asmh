"""The owner's backup away from the computer (owner choice A of 27 December 2026: "Independent data backups exist").

The daily backups lie on the data volume, and both volumes are files on one disk: who loses the disk loses all of it. `make` writes one
file for a drive that the owner takes away: the newest backup of every trial, the events shipped after it, and the KMS copies of the
custodian. It is sealed with a key derived from the custodian key, so it opens with the owner's recovery copy of the keys and not without
it, and it holds no readable project key either (asmh.security.wrapping). `unpack` is the way back, and `asmh.evals.key_recovery.demonstrate`
shows with exactly these two things, this file and the recovery copy, that state, evidence and artifacts come back.

Retention (owner choice G, DEC28-05): the file holds content keys, and a deletion on the computer cannot reach it. So the KMS notes its name
before the first byte is written (`Kms.away_copies`), and no proof of a later deletion is signed until the owner signed that this file and
every copy of it is destroyed (`older_backups` in asmh.evals.key_recovery). `make` removes the older ones of this deployment in the same
directory, but it cannot know whether another copy of them exists. Every way back applies the current deletion records before
anything is restored (asmh.evals.current_deletions). It counts for MAX_AGE_S only.

Trust anchors: the custodian key (a file altered in any place, cut short or reordered does not open: every piece is sealed with its
number, and the last one says that it is the last). An OLDER file opens, and its date, which is sealed with it, says how old it is."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Iterator, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, canonical_json, listing, workdirs
from asmh.security.api import dated_ahead

FORMAT = "asmh-away-backup/1"
NAME = "asmh-away-backup-"
MAX_AGE_S = 7 * 86400.0                     # the KMS backup window (ControlPlane.compose_data_protection kms_backup_window_s)
PIECE = 1 << 20
BACKUPS, CUSTODY = "backups", "kms"         # the two directories in it
SERVICES = "services.bin"                   # what the three services keep, sealed once more (asmh.evals.service_backup)


def _key(custodian: bytes, salt: bytes, what: str = "") -> AESGCM:
    """`what`: names a sealed part within the file, which has a key of its own."""
    return AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=f"asmh-away-backup-v1{what and ':' + what}".encode()).derive(custodian))


def _nonce(n: int, last: bool) -> bytes:
    return n.to_bytes(11, "big") + (b"\1" if last else b"\0")          # the key is new for every file, so a counter is a nonce


class Sealer:
    """A file to write to; what is written lands in `out` sealed, piece by piece."""

    def __init__(self, out: BinaryIO, custodian: bytes, header: Mapping[str, Any], what: str = ""):
        salt = os.urandom(32)
        self.head = canonical_json({**header, "format": FORMAT, "salt": salt.hex()})
        self.out, self.key, self.n, self.left = out, _key(custodian, salt, what), 0, bytearray()
        out.write(self.head + b"\n")

    def write(self, data: bytes) -> int:
        self.left += data
        while len(self.left) > PIECE:                                    # never the last one: that is written by close()
            self._piece(bytes(self.left[:PIECE]), False)
            del self.left[:PIECE]
        return len(data)

    def _piece(self, plain: bytes, last: bool) -> None:
        self.out.write(self.key.encrypt(_nonce(self.n, last), plain, self.head))
        self.n += 1

    def close(self) -> None:
        self._piece(bytes(self.left), True)


class Opener:
    """A file to read from: the pieces of a sealed one, each verified before a byte of it is given out."""

    def __init__(self, src: BinaryIO, custodian: bytes, what: str = ""):
        self.head = header(src)
        self.src, self.key = src, _key(custodian, bytes.fromhex(self.head["salt"]), what)
        self.aad, self.buf, self.pieces = canonical_json(self.head), b"", self._pieces()

    def _pieces(self) -> Iterator[bytes]:
        n, now = 0, self.src.read(PIECE + 16)
        while True:
            then = self.src.read(PIECE + 16)
            try:
                yield self.key.decrypt(_nonce(n, not then), now, self.aad)
            except (InvalidTag, ValueError):
                raise PolicyDenied("the backup away from the computer does not open: it is of other keys, was altered or is not whole") from None
            if not then:
                return
            n, now = n + 1, then

    def read(self, size: int) -> bytes:
        while len(self.buf) < size:
            piece = next(self.pieces, None)
            if piece is None:
                break
            self.buf += piece
        out, self.buf = self.buf[:size], self.buf[size:]
        return out


def header(src: BinaryIO) -> dict[str, Any]:
    """The readable first line. It is not believed before a piece opened, which is sealed with it."""
    try:
        doc = json.loads(src.readline(4096))
        ok = doc["format"] == FORMAT and len(bytes.fromhex(doc["salt"])) == 32 and isinstance(doc["made_at"], (int, float)) \
            and isinstance(doc["operations_project"], str)
    except (KeyError, TypeError, ValueError):
        ok = False
    if not ok:
        raise ValidationError(f"not a {FORMAT} file")
    return doc


def name_of(made_at: float) -> str:
    """What a file is called when it is made, and in the key records for good, whatever the owner calls it later."""
    return f"{NAME}{datetime.fromtimestamp(made_at, timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.bin"


def _newest(backups: list[dict[str, Any]]) -> list[str]:
    """The newest backup of every log. `backups` lists each log's oldest first (standing_maintenance.backups)."""
    return sorted({b["log"]: b["backup"] for b in backups if "damaged" not in b}.values())


def make(doc: Mapping[str, Any], to: str | os.PathLike, custodian: bytes, *, backups: list[dict[str, Any]], now: datetime,
         services: BinaryIO | None = None) -> dict[str, Any]:
    """The new file in the directory `to`, whole or not at all; the older ones of this deployment there are then removed. `services`: the
    sealed part of the three services (asmh.evals.service_backup.take)."""
    from asmh.evals.deployment import OPERATIONS_PROJECT
    from asmh.security.api import copy_database
    to, root, custody = Path(to), Path(doc["backups_root"]), Path(doc["kms_custody_root"])
    names = _newest(backups)
    if not names:
        raise PolicyDenied("there is no backup to copy yet: let one trial without provider calls run on this deployment first")
    Path(doc["drills_root"]).mkdir(mode=0o700, parents=True, exist_ok=True)
    path = to / name_of(now.timestamp())
    if path.exists():
        raise ValidationError(f"{path} exists: nothing was written")
    tmp = to / f".{path.name}.tmp"
    head = {"operations_project": doc[OPERATIONS_PROJECT], "made_at": now.timestamp()}
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            sealer = Sealer(f, custodian, head)
            with tarfile.open(fileobj=sealer, mode="w|", format=tarfile.PAX_FORMAT) as tar:         # type: ignore[arg-type]
                for name in names:
                    tar.add(root / name, arcname=f"{BACKUPS}/{name}")
                with workdirs.held_after_sweep("away", dir=doc["drills_root"]) as d:                            # a copy as of one moment
                    for src in listing.entries(root / "shipped", "*.sqlite"):
                        copy_database(src, Path(d) / src.name)
                        tar.add(Path(d) / src.name, arcname=f"{BACKUPS}/shipped/{src.name}")
                if services is not None:
                    info = tarfile.TarInfo(SERVICES)
                    info.size, info.mode = services.seek(0, os.SEEK_END), 0o600
                    services.seek(0)
                    tar.addfile(info, services)
                for src in listing.entries(custody, "kms-custody-*.bin"):                           # last: every key of the above is in it
                    tar.add(src, arcname=f"{CUSTODY}/{src.name}")
            sealer.close()
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except FileNotFoundError as e:
        raise Unavailable(f"the daily job replaced a backup or a key copy meanwhile ({e.filename}): nothing was written, run the command again") from e
    finally:
        tmp.unlink(missing_ok=True)
    return {"written": os.fspath(path), "sha256": digest(path), "backup made": day(head["made_at"]), "backups": names,
            "removed": _remove_older(to, path, doc[OPERATIONS_PROJECT])}


def _remove_older(where: Path, new: Path, project: str) -> list[str]:
    out = []
    for old in listing.entries(where, f"{NAME}*.bin"):
        if old == new:
            continue
        with open(old, "rb") as f:
            try:
                mine = header(f)["operations_project"] == project
            except ValidationError:                       # not one of ours: never touched
                continue
        if mine:
            old.unlink()
            out.append(old.name)
    return out


def digest(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while piece := f.read(PIECE):
            h.update(piece)
    return "sha256:" + h.hexdigest()


def unpack(path: str | os.PathLike, dest: str | os.PathLike, custodian: bytes, *, project: str) -> dict[str, Any]:
    """The file's two directories into the empty directory `dest` (on an encrypted volume; the caller's to check). Its header. The services'
    part is left out: only `asmh.evals.service_backup` opens it."""
    dest = Path(dest)
    try:
        with open(path, "rb") as f:
            src = Opener(f, custodian)
            if src.head["operations_project"] != project:
                raise PolicyDenied(f"the backup is of another deployment ({src.head['operations_project']})")
            with tarfile.open(fileobj=src, mode="r|") as tar:                                       # type: ignore[arg-type]
                tar.extractall(dest, members=(m for m in tar if m.name != SERVICES), filter="data")
            while src.read(PIECE):                                       # to its end: a file cut short after the archive is refused too
                pass
    except (tarfile.TarError, EOFError) as e:
        shutil.rmtree(dest, ignore_errors=True)
        raise PolicyDenied(f"the backup away from the computer is not whole: {e}") from None
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return src.head


def part_of(path: str | os.PathLike, custodian: bytes, to: BinaryIO, *, project: str) -> bool:
    """Copy the services' part, still sealed, from the file into `to`. False: there is none. The file was then verified to its end."""
    found = False
    try:
        with open(path, "rb") as f:
            src = Opener(f, custodian)
            if src.head["operations_project"] != project:
                raise PolicyDenied(f"the backup is of another deployment ({src.head['operations_project']})")
            with tarfile.open(fileobj=src, mode="r|") as tar:                                       # type: ignore[arg-type]
                for member in tar:
                    if member.name == SERVICES and (part := tar.extractfile(member)) is not None:
                        shutil.copyfileobj(part, to, PIECE)
                        found = True
            while src.read(PIECE):
                pass
    except (tarfile.TarError, EOFError) as e:
        raise PolicyDenied(f"the backup away from the computer is not whole: {e}") from None
    return found


def day(at: float) -> str:
    """A time that a file keeps as a number, for the person who reads a command's answer."""
    return datetime.fromtimestamp(at).astimezone().isoformat(timespec="minutes")


def age_problem(made_at: float, now: datetime, max_age_s: float = MAX_AGE_S) -> str | None:
    ahead = dated_ahead(made_at, now.timestamp())
    if now.timestamp() - made_at <= max_age_s and not ahead:
        return None
    at = datetime.fromtimestamp(made_at, timezone.utc).strftime("%Y-%m-%d")
    if ahead:
        return f"the backup away from the computer is dated {at}, which has not come yet, so its age is not known"
    return f"the backup away from the computer is from {at} and counts for {max_age_s / 86400:.0f} days"


__all__ = ["MAX_AGE_S", "age_problem", "day", "digest", "header", "make", "name_of", "part_of", "unpack"]
