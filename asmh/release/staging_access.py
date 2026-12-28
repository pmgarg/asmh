"""CR-0137 (PROPOSED, not approved: nothing here counts for an acceptance before the owner's yes): the one way from the verification controller to staging.

`StagingDesk` is a small program beside the deployment target, under the deployer's user, for the staging environment of ONE project. It answers the calls of
`CALLS` and no other. The environment is in no call: it is a constant of this file, so a request cannot name production. It has no call that deploys,
loads, removes or changes a release. `StagingDoor` is the controller's side. It has the methods by which asmh.release asks a target, for staging only.

    python -m asmh.release.staging_access --config FILE        {"project_id", "root", "socket", "controller_uid", "image"?}

`lay_down` is the deployment's part, BEFORE a release is started on staging: it puts a copy of production's stored data beside staging (never into the store
that the release uses, because the release would change it at its start). The controller rehearses the change of the data on that copy.

Trusted, and who can write it: who calls and who answers is the kernel's word about the other end of the socket, against the uid in the configuration of either
side (root writes both). Which file runs is measured by the target in the folder that the running container has mounted. Whoever has the target's
container engine or its folder can falsify all of it: that is the deployer, and in a protected installation it must not be the control plane.
That a laid down copy is production's, and of when, is the deployer's word; the controller's record says so."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError, bytes_digest, documents
from asmh.release import stored_data
from asmh.release.model import PRODUCTION, STAGING
from asmh.release.targets import ContainerTarget, Revision, replace_file
from asmh.security.api import call_raised, call_refusal

MAX_LINE, MAX_BODY = 4 << 20, stored_data.MAX_STORE
CALL_S, AT_ONCE = 900, 4
COPY, ABOUT = "of-production.sqlite", "of-production.json"      # in the folder of backups: what ends the project's stored data ends them too


# ------------------------------------------------------------------------------------------------ the deployment's part
def lay_down(target: ContainerTarget, release_file: str, *, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> dict[str, Any]:
    """The copy for the check of `release_file` (its digest), which must not run on staging yet. {for, serving, stored, digest, at}."""
    if any(release_file in r.digests for r in target.running(STAGING)):
        raise ValidationError("the copy is laid down before the release starts on staging")
    now = target.running(PRODUCTION)
    if len(now) > 1 or any(len(r.digests) != 1 for r in now):
        raise Unavailable("no single whole release serves production now, so no copy of its data is taken")
    serving = now[0].digests[0] if now else None
    data = None if serving is None else target.export(PRODUCTION, target.runtime(serving))
    at = _folder(target)
    take_away(target)
    at.mkdir(mode=0o700, parents=True, exist_ok=True)
    about = {"for": release_file, "serving": serving, "stored": data is not None, "digest": None if data is None else bytes_digest(data),
             "at": clock().isoformat()}
    if data is not None:
        with open(os.open(at / COPY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data)
    replace_file(at / ABOUT, about)                              # last: a copy that is not described is none
    return about


def take_away(target: ContainerTarget) -> None:
    """After the checks: the copy holds what production's customers stored."""
    for name in (ABOUT, COPY):
        (_folder(target) / name).unlink(missing_ok=True)


def _folder(target: ContainerTarget) -> Path:
    return target.root / STAGING.lower() / "backups"


def _uid(conn: socket.socket) -> int:
    """The user at the other end, as the kernel knows it."""
    return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1]


# ------------------------------------------------------------------------------------------------ beside the target
def _running(t: ContainerTarget) -> tuple[Any, bytes]:
    return [{"key": r.key, "release_id": r.release_id, "digests": list(r.digests), "percent": r.percent} for r in t.running(STAGING)], b""


def _handed(t: ContainerTarget) -> tuple[Any, bytes]:
    if not (_folder(t) / ABOUT).is_file():
        return None, b""
    about = documents.read(_folder(t) / ABOUT, "the description of the copy of production's data", refuse=Unavailable)
    return about, (_folder(t) / COPY).read_bytes() if about.get("stored") else b""


def _crash(t: ContainerTarget, release_id: str) -> tuple[Any, bytes]:
    t.crash(STAGING, release_id)
    return None, b""


def _stored(t: ContainerTarget, release_file: str) -> tuple[Any, bytes]:
    if not any(release_file in r.digests for r in t.running(STAGING)):
        raise ValidationError("this release file does not run on staging")
    data = t.export(STAGING, t.runtime(release_file))
    return data is not None, data or b""


# name -> (its arguments by type, what it does). The whole of what the controller can do on staging
CALLS: dict[str, tuple[dict[str, type], Callable[..., tuple[Any, bytes]]]] = {
    "running": ({}, _running),
    "traffic": ({}, lambda t: (t.traffic(STAGING), b"")),
    "ask": ({"release_id": str, "requests": list}, lambda t, release_id, requests: (t.ask(STAGING, release_id, requests), b"")),
    "restarts": ({"release_id": str}, lambda t, release_id: (t.restarts(STAGING, release_id), b"")),
    "crash": ({"release_id": str}, _crash),                      # its processes die; the engine starts them again
    "stored": ({"release_file": str}, _stored),
    "handed": ({}, _handed)}


class StagingDesk:
    """`target`: the deployment target of the one project; `controller_uid`: the only user that is answered."""

    def __init__(self, target: ContainerTarget, path: str | os.PathLike, *, controller_uid: int):
        self.target, self.path, self.controller_uid = target, Path(path), controller_uid
        self.path.unlink(missing_ok=True)
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.path))
        os.chmod(self.path, 0o666)                               # who may ask is decided by the kernel's word, below
        self._sock.listen(8)
        self._slots, self._closed = threading.BoundedSemaphore(AT_ONCE), threading.Event()
        threading.Thread(target=self._serve, name="asmh-staging-desk", daemon=True).start()

    def _serve(self) -> None:
        while not self._closed.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                self._closed.wait(0.2)
                continue
            self._slots.acquire()
            threading.Thread(target=self._one, args=(conn,), name="asmh-staging-call", daemon=True).start()

    def _one(self, conn: socket.socket) -> None:
        try:
            with conn, conn.makefile("rb") as f:
                conn.settimeout(30)
                try:
                    if (uid := _uid(conn)) != self.controller_uid:
                        raise PolicyDenied(f"user {uid} asks nothing of staging here")
                    said, body = self._answer(f.readline(MAX_LINE))
                    if len(body) > MAX_BODY:
                        raise Unavailable("the stored data is too large to be handed over")
                    head = {"said": said, "size": len(body)}
                except AsmhError as e:
                    head, body = {"refused": call_refusal(e)}, b""
                except Exception as e:  # noqa: BLE001 - this call only; the next one is answered
                    head, body = {"refused": call_refusal(Unavailable(f"staging could not be asked: {type(e).__name__}"))}, b""
                conn.settimeout(CALL_S)
                conn.sendall(json.dumps(head).encode() + b"\n" + body)
        except OSError:
            return                                               # the caller broke off
        finally:
            self._slots.release()

    def _answer(self, line: bytes) -> tuple[Any, bytes]:
        try:
            doc = json.loads(line) if line.endswith(b"\n") else None
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or not isinstance(doc.get("call"), str) or doc["call"] not in CALLS:
            raise ValidationError(f"staging answers {', '.join(sorted(CALLS))} and nothing else")
        shape, act = CALLS[doc.pop("call")]
        if set(doc) != set(shape) or not all(type(doc[k]) is t for k, t in shape.items()):
            raise ValidationError(f"this call takes exactly {sorted(shape)}")
        return act(self.target, **doc)

    def close(self) -> None:
        self._closed.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()
        self.path.unlink(missing_ok=True)


# ------------------------------------------------------------------------------------------------ the controller's side
class StagingDoor:
    """`entry`: {"socket", "uid"} of the project in the controller's own configuration. `runtimes`: {release file: its runtime manifest}, which the
    controller read in the files that it verified itself."""

    def __init__(self, entry: Mapping[str, Any], *, runtimes: Mapping[str, Mapping[str, Any]] | None = None):
        if set(entry) != {"socket", "uid"} or not isinstance(entry["socket"], str) or type(entry["uid"]) is not int:
            raise ValidationError("the way to staging is configured as the path of its socket and the uid of its owner")
        self.entry, self.runtimes = dict(entry), dict(runtimes or {})

    def _call(self, name: str, **args: Any) -> tuple[Any, bytes]:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(CALL_S)
                s.connect(self.entry["socket"])
                if (uid := _uid(s)) != self.entry["uid"]:
                    raise PolicyDenied(f"user {uid} answers for staging, not the deployer {self.entry['uid']}")
                try:
                    s.sendall(json.dumps({"call": name, **args}).encode() + b"\n")
                except ConnectionError:
                    pass                                     # it refused this user before the question was read: the refusal is the answer
                with s.makefile("rb") as f:
                    line = f.readline(MAX_LINE * 8)
                    head = json.loads(line) if line.endswith(b"\n") else None
                    if isinstance(head, dict) and isinstance(head.get("refused"), dict):
                        raise call_raised(head["refused"])
                    if not isinstance(head, dict) or set(head) != {"said", "size"} or type(head["size"]) is not int or not 0 <= head["size"] <= MAX_BODY:
                        raise Unavailable(f"staging did not answer the call {name}")
                    body = f.read(head["size"])
        except (OSError, ValueError) as e:
            raise Unavailable(f"staging did not answer the call {name}: {type(e).__name__}") from None
        if len(body) != head["size"]:
            raise Unavailable(f"the answer to the call {name} was cut off")
        return head["said"], body

    # -- as a target is asked (asmh.release.health, staging), for staging alone
    def running(self, environment: str = STAGING) -> tuple[Revision, ...]:
        self._only(environment)
        try:
            return tuple(Revision(str(r["key"]), str(r["release_id"]), tuple(str(d) for d in r["digests"]), int(r["percent"])) for r in self._call("running")[0])
        except (TypeError, KeyError, ValueError):
            raise Unavailable("staging does not say what runs there") from None

    def ask(self, environment: str, release_id: str, requests: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        self._only(environment)
        got = self._call("ask", release_id=release_id, requests=[dict(r) for r in requests])[0]
        if not isinstance(got, dict) or got.get("revision") is None or len(got.get("answers") or ()) != len(requests):
            raise Unavailable(f"{release_id} does not run on staging, or did not answer every question")
        return got

    def traffic(self, environment: str) -> dict[str, Any]:
        self._only(environment)
        return self._call("traffic")[0]

    def restarts(self, environment: str, release_id: str) -> int:
        self._only(environment)
        return self._call("restarts", release_id=release_id)[0]

    def crash(self, environment: str, release_id: str) -> None:
        self._only(environment)
        self._call("crash", release_id=release_id)

    def export(self, environment: str, runtime: Mapping[str, Any]) -> bytes | None:
        """What the release that runs on staging stored there."""
        self._only(environment)
        file = next((d for d, r in self.runtimes.items() if dict(r) == dict(runtime)), None)
        if file is None:
            raise ValidationError("stored data is asked for by a release file that the controller verified")
        there, data = self._call("stored", release_file=file)
        return data if there is True else None

    def runtime(self, release_file: str) -> Mapping[str, Any]:
        return self.runtimes[release_file]

    def handed(self) -> tuple[dict[str, Any], bytes | None]:
        """What the deployment laid down: (its description, the copy or None where production stores nothing)."""
        about, data = self._call("handed")
        if about is None:
            raise Unavailable("the deployment laid down no copy of production's data")
        if not isinstance(about, dict) or set(about) != {"for", "serving", "stored", "digest", "at"} or type(about["stored"]) is not bool:
            raise Unavailable("the copy of production's data is not described")
        if about["stored"] is not (about["digest"] is not None) or about["stored"] and about["digest"] != bytes_digest(data) or not about["stored"] and data:
            raise Unavailable("the copy of production's data is not the one that was laid down")
        return about, data if about["stored"] else None

    @staticmethod
    def _only(environment: str) -> None:
        if environment != STAGING:
            raise PolicyDenied("the verification controller has a way to staging and to nothing else (CR-0137)")


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ASMH: what the verification controller may ask of the staging environment of one project")
    ap.add_argument("--config", type=Path, required=True)
    said = documents.read(ap.parse_args(argv).config, "the configuration of the way to staging")
    if said["controller_uid"] == os.geteuid():
        raise PolicyDenied("the way to staging runs under the deployer's user, never under the verification controller's")

    def no_file(digest: str) -> bytes:
        raise PolicyDenied("nothing is deployed over this way")
    target = ContainerTarget(Path(said["root"]), said["project_id"], file=no_file, **({"image": said["image"]} if said.get("image") else {}))
    desk = StagingDesk(target, said["socket"], controller_uid=said["controller_uid"])
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    print(json.dumps({"ready": "StagingDesk", "pid": os.getpid()}), flush=True)
    stop.wait()
    desk.close()
    return 0


__all__ = ["CALLS", "StagingDesk", "StagingDoor", "lay_down", "take_away"]

if __name__ == "__main__":
    raise SystemExit(main())
