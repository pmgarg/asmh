"""CR-0137 (PROPOSED, not approved: nothing here counts for an acceptance before the owner's yes): deployments under the deployer's own user (S4.2.1).

`DeployDesk` is a small program under the deployer's user, for the target of ONE project. It alone holds the container engine of staging and production. It
answers the calls of `CALLS` to the control plane's user and to nobody else. `DeployDoor` is the control plane's side: a DeployTarget for the release path,
the health watch and the end of the project.

    python -m asmh.release.deploy_service --config FILE        {"project_id", "root", "socket", "plane_uid", "register", "deployment", "image"?}

What the deployer checks itself: a file is taken only with the build service's signature over exactly this file, made with this project's key
(`DeployDesk.handed_over`), and that is no permission to deploy it: it runs only on the release intent that is executed now, with the signed evidence of the
verification service that this environment needs (asmh.release.deploy_order), with a person's signature over exactly this deployment, and while neither that approval nor
that evidence was withdrawn or replaced (asmh.release.deploy_permit). No call says what a check of a release came to, starts a container of the caller's choice, or gives out what customers stored.

Trusted, and who can write it: who calls and who answers is the kernel's word about the other end of the socket, against the uid in the configuration of either
side (root writes both). The public keys of the build service and the verification service are the signer's published register (the signer writes it). Whose
approval counts, and what was withdrawn, is root's file of the zones. The control plane's word permits no deployment; whoever takes it over can still start the
automatic way back to a release that served here whole."""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import signal
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import NotFound, PolicyDenied, Unavailable, ValidationError, bounded, bytes_digest, documents
from asmh.release import bundle, deploy_order
from asmh.release import staging_access as SA
from asmh.release.deploy_permit import Permits
from asmh.policy.api import envelope_digest
from asmh.release.statements import PROVENANCE, BuildRecords, subject_digests
from asmh.release.targets import CANARY_PERCENT, FULL_STAGES, ContainerTarget, DeployFailed, Revision, replace_file
from asmh.security.api import TRUST_FILE, LiveKeyRegister, deployment, verified_trust_policy
from asmh.thread.api import register_file

PIECE = 2 << 20                                # of a release file, in one call: a line of the desk has at most 4 MiB
SHARES = {"DEPLOY_STAGING": (100,), "DEPLOY_CANARY": (CANARY_PERCENT,), "DEPLOY_FULL": FULL_STAGES}
PERMITS = "permits.json"                       # in that folder: {environment: {digest of a signed approval: USED or SPENT}}
INBOX = "inbox"                                # under the target's folder, so that the end of the project ends it too
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


# ------------------------------------------------------------------------------------------------ beside the target
class DeployDesk(SA.StagingDesk):
    """`records`: BuildRecords over the signer's published keys; `plane_uid`: the only user that is answered; `deployment()`: root's file of the zones as it is now."""

    def __init__(self, target: ContainerTarget, path: str | os.PathLike, *, plane_uid: int, records: BuildRecords,
                 deployment: Callable[[], Mapping[str, Any]], clock: Callable[[], float] = time.time):
        self.records, self.clock, self._taking = records, clock, threading.Lock()
        self.permits = Permits(target.project_id, deployment, records, clock=lambda: self.clock())
        self.inbox = target.root / INBOX
        target.file = self._file
        super().__init__(target, path, controller_uid=plane_uid)

    def _answer(self, line: bytes) -> tuple[Any, bytes]:
        try:
            doc = json.loads(line) if line.endswith(b"\n") else None
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or not isinstance(doc.get("call"), str) or doc["call"] not in CALLS:
            raise ValidationError(f"the deployer answers {', '.join(sorted(CALLS))} and nothing else")
        shape, act = CALLS[doc.pop("call")]
        if set(doc) != set(shape) or not all(type(doc[k]) is t for k, t in shape.items()):
            raise ValidationError(f"this call takes exactly {sorted(shape)}")
        return act(self, **doc), b""

    # -- a release file: in pieces, and it is one only when the build service signed exactly these bytes
    def _at(self, digest: str) -> Path:
        if not DIGEST.match(digest):
            raise ValidationError("a release file is named by its sha256")
        return self.inbox / digest[7:]

    def _file(self, digest: str) -> bytes:
        try:
            return self._at(digest).read_bytes()
        except FileNotFoundError:
            raise NotFound(f"the release file {digest} was not handed to the deployer") from None

    def piece(self, digest: str, at: int, data: str) -> None:
        part = self._at(digest).with_suffix(".part")
        try:
            raw = base64.b64decode(data, validate=True)
        except ValueError:
            raise ValidationError("a piece of a release file is base64") from None
        with self._taking:
            self.inbox.mkdir(mode=0o700, exist_ok=True)
            if at == 0:                                          # one file is taken at a time: what an earlier hand-over left goes
                for old in self.inbox.glob("*.part"):
                    old.unlink()
            size = part.stat().st_size if part.exists() else 0
            if at != size or size + len(raw) > bundle.MAX_FILE:
                raise ValidationError(f"this piece begins at {at}; {size} bytes of the file are here and it has at most {bundle.MAX_FILE}")
            with open(part, "ab") as f:
                f.write(raw)

    def handed_over(self, digest: str, provenance: dict[str, Any]) -> None:
        file = self._at(digest)
        part = file.with_suffix(".part")
        st = self.records.statement(provenance, self.target.project_id)
        if st["predicateType"] != PROVENANCE or subject_digests(st) != [digest]:
            raise PolicyDenied(f"the build service's statement is not the provenance of {digest}")
        try:
            built = {str(d["uri"]).partition("+")[0]: d["digest"] for d in st["predicate"]["buildDefinition"]["resolvedDependencies"]}["git"]
            source = {k: str(built[k]) for k in ("gitCommit", "gitTree")}
        except (KeyError, TypeError, AttributeError):
            raise PolicyDenied("the build service's statement does not say from which commit and tree the file was built") from None
        with self._taking:
            if not part.is_file() or "sha256:" + bounded.sha256(part).hexdigest() != digest:
                part.unlink(missing_ok=True)
                raise ValidationError(f"the bytes that were handed over are not {digest}")
            replace_file(file.with_suffix(".source"), source)
            os.replace(part, file)

    def apply(self, environment: str, key: str, release_id: str, digest: str, percent: int, order: dict[str, Any]) -> dict[str, Any]:
        if not 0 < percent <= 100:
            raise ValidationError("a revision has 1 to 100 percent")
        self._file(digest)                                       # only what was handed over with its signature, also where its folder is still here
        source = documents.read(self._at(digest).with_suffix(".source"), "from what this release file was built", refuse=Unavailable)
        intent = order.get("intent")
        why = deploy_order.refusal(order, project_id=self.target.project_id, environment=environment, key=key, release_id=release_id, digest=digest, percent=percent,
                                   shares=SHARES.get(str(intent.get("kind")) if isinstance(intent, dict) else "", ()), source=source,
                                   state=self.target._state(environment), records=self.records, now=self.clock())
        if why is not None:
            raise PolicyDenied(f"the deployer refuses {release_id} for {environment}: {why}")
        kept = self._permits()
        mine = kept.get(environment, {})
        if intent["kind"] == "ROLLBACK":
            why = self.permits.restored(order, environment=environment, key=key, digest=digest, kept=mine.values())
        else:
            why = self.permits.refusal(order, environment=environment, key=key, spent=[a for a, k in mine.items() if k["was"] == "SPENT"])
        if why is not None:
            raise PolicyDenied(f"the deployer refuses {release_id} for {environment}: {why}")
        if intent["kind"] == "ROLLBACK":
            self.taken_back(environment, stays=release_id)
        else:                                                    # kept before anything runs under it: the way back to this file rests on it (Permits.restored)
            signed = envelope_digest(order["approval"]["signed"])
            replace_file(self.inbox / PERMITS, {**kept, environment: {**{a: k for a, k in mine.items() if a != signed}, signed: {
                "was": "USED", "at": self.clock(), "approval": order["approval"], "manifest": order["manifest"]}}})
        try:
            return {"done": self.target.apply(environment, Revision(key, release_id, (digest,), percent))}
        except DeployFailed as e:
            return {"failed": e.detail}

    def _permits(self) -> dict[str, dict[str, dict[str, Any]]]:
        file = self.inbox / PERMITS
        kept = documents.read(file, "the approvals that were used here", refuse=Unavailable) if file.exists() else {}
        if not all(isinstance(e, dict) and all(isinstance(k, dict) and set(k) == {"was", "at", "approval", "manifest"} for k in e.values()) for e in kept.values()):
            raise Unavailable("the approvals that were used here cannot be read")
        return kept

    def taken_back(self, environment: str, *, stays: str | None = None, key: str | None = None) -> None:
        """What runs here beside the release `stays`, or the release of `key` alone, is taken back: an approval under which it ran permits nothing any more, though its
        hours are not over, neither a deployment nor a way back. Written before anything is taken away, so that no crash in between leaves it in force."""
        state, kept = self.target._state(environment), self._permits()
        if key is None:
            gone = {r.get("release_id") for r in (*state["active"], *state.get("leaving", ()))} - {stays}
        else:
            gone = {(state["keys"].get(key) or {}).get("release_id")}
        if mine := kept.get(environment):                        # of a key that nobody knows here: every one
            replace_file(self.inbox / PERMITS, {**kept, environment: {
                a: {**k, "was": "SPENT"} if gone == {None} or k["manifest"]["release_id"] in gone else k for a, k in mine.items()}})

    def clear(self, environment: str, key: str) -> dict[str, Any]:
        self.taken_back(environment)
        return self.target.clear(environment, key)

    def keep(self, environment: str, key: str, release_id: str, digest: str) -> dict[str, Any]:
        self.taken_back(environment, stays=release_id)           # a way back was ordered, whether or not this release is found running
        return self.target.keep(environment, key, release_id, digest)

    def fail(self, environment: str, key: str, reason: str) -> None:
        self.taken_back(environment, key=key)
        self.target.fail(environment, key, reason)

    def take_away(self, environment: str, key: str, stays: str, reason: str) -> None:
        self.taken_back(environment, stays=stays)
        self.target.take_away(environment, key, stays, reason)

    def retire(self, environment: str, key: str, ends: list[Any], removes: list[Any]) -> dict[str, Any]:
        self.taken_back(environment)
        return self.target.retire(environment, key, ends, removes)

    def running(self, environment: str) -> list[dict[str, Any]]:
        return [{"key": r.key, "release_id": r.release_id, "digests": list(r.digests), "percent": r.percent} for r in self.target.running(environment)]


def _nothing(act: Callable[..., Any]) -> Callable[..., None]:
    def call(*a: Any, **kw: Any) -> None:
        act(*a, **kw)
    return call


# name -> (its arguments by type, what it does). The whole of what the control plane can do here
CALLS: dict[str, tuple[dict[str, type], Callable[..., Any]]] = {
    "has": ({"digest": str}, lambda d, digest: d._at(digest).is_file()),
    "piece": ({"digest": str, "at": int, "data": str}, DeployDesk.piece),
    "handed_over": ({"digest": str, "provenance": dict}, DeployDesk.handed_over),
    "apply": ({"environment": str, "key": str, "release_id": str, "digest": str, "percent": int, "order": dict}, DeployDesk.apply),
    "asks": ({"environment": str, "key": str}, lambda d, environment, key: d.permits.asks(environment, key)),
    "clear": ({"environment": str, "key": str}, DeployDesk.clear),
    "keep": ({"environment": str, "key": str, "release_id": str, "digest": str}, DeployDesk.keep),
    "fail": ({"environment": str, "key": str, "reason": str}, DeployDesk.fail),
    "take_away": ({"environment": str, "key": str, "stays": str, "reason": str}, DeployDesk.take_away),
    "outcome": ({"environment": str, "key": str}, lambda d, environment, key: d.target.outcome(environment, key)),
    "running": ({"environment": str}, DeployDesk.running),
    "ask": ({"environment": str, "release_id": str, "requests": list},
            lambda d, environment, release_id, requests: d.target.ask(environment, release_id, requests)),
    "traffic": ({"environment": str}, lambda d, environment: d.target.traffic(environment)),
    "runtime": ({"digest": str}, lambda d, digest: d.target.runtime(digest) if DIGEST.match(digest) else _no_digest()),
    "address": ({"environment": str}, lambda d, environment: d.target.address(environment)),
    "identity": ({}, lambda d: d.target.identity()),
    # the end of the project
    "left": ({"environment": str}, lambda d, environment: d.target.left(environment)),
    "data_left": ({}, lambda d: d.target.data_left()),
    "retire": ({"environment": str, "key": str, "ends": list, "removes": list},
               DeployDesk.retire),
    "delete_data": ({}, lambda d: d.target.delete_data())}


def _no_digest() -> None:
    raise ValidationError("a release file is named by its sha256")


# ------------------------------------------------------------------------------------------------ the control plane's side
class DeployDoor:
    """`entry`: {"socket", "uid"} of the project in the deployment file. `file(digest)` and `provenance(digest)`: the bytes of a release file and the build
    service's signed statement about it, from the plane's stores; `order(environment, revision, operation)`: what orders this deployment (deploy_order.order_of), with the
    verification service's answer to the deployer's question `operation`."""

    def __init__(self, project_id: str, entry: Mapping[str, Any], *, file: Callable[[str], bytes], provenance: Callable[[str], Mapping[str, Any]],
                 order: Callable[[str, Revision, str], Mapping[str, Any]]):
        self.project_id, self.file, self.provenance, self.order = project_id, file, provenance, order
        self._way = SA.StagingDoor(entry)

    def _ask(self, call: str, **args: Any) -> Any:
        return self._way._call(call, **args)[0]

    def _brought(self, digest: str) -> None:
        if self._ask("has", digest=digest):
            return
        data = self.file(digest)
        if bytes_digest(data) != digest:
            raise ValidationError(f"the plane's store has other bytes for {digest}")
        for at in range(0, len(data), PIECE):
            self._ask("piece", digest=digest, at=at, data=base64.b64encode(data[at:at + PIECE]).decode())
        self._ask("handed_over", digest=digest, provenance=dict(self.provenance(digest)))

    def apply(self, environment: str, revision: Revision) -> dict[str, Any]:
        if len(revision.digests) != 1:
            raise ValidationError("a revision runs exactly one release file")
        self._brought(revision.digests[0])
        said = self._ask("apply", environment=environment, key=revision.key, release_id=revision.release_id, digest=revision.digests[0], percent=revision.percent,
                         order=dict(self.order(environment, revision, self._ask("asks", environment=environment, key=revision.key))))
        if isinstance(said, dict) and isinstance(said.get("failed"), str):
            raise DeployFailed(said["failed"])
        if not isinstance(said, dict) or not isinstance(said.get("done"), dict):
            raise Unavailable("the deployer does not say what became of the deployment")
        return said["done"]

    def keep(self, environment: str, key: str, release_id: str, digest: str) -> dict[str, Any]:
        return self._ask("keep", environment=environment, key=key, release_id=release_id, digest=digest)

    def clear(self, environment: str, key: str) -> dict[str, Any]:
        return self._ask("clear", environment=environment, key=key)

    def fail(self, environment: str, key: str, reason: str) -> None:
        self._ask("fail", environment=environment, key=key, reason=reason)

    def take_away(self, environment: str, key: str, stays: str, reason: str) -> None:
        self._ask("take_away", environment=environment, key=key, stays=stays, reason=reason)

    def outcome(self, environment: str, key: str) -> dict[str, Any] | None:
        return self._ask("outcome", environment=environment, key=key)

    def running(self, environment: str) -> tuple[Revision, ...]:
        try:
            return tuple(Revision(str(r["key"]), str(r["release_id"]), tuple(str(x) for x in r["digests"]), int(r["percent"])) for r in self._ask("running", environment=environment))
        except (TypeError, KeyError, ValueError):
            raise Unavailable(f"the deployer does not say what runs in {environment}") from None

    def ask(self, environment: str, release_id: str, requests: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        return self._ask("ask", environment=environment, release_id=release_id, requests=[dict(r) for r in requests])

    def traffic(self, environment: str) -> dict[str, Any]:
        return self._ask("traffic", environment=environment)

    def runtime(self, release_file: str) -> dict[str, Any]:
        return self._ask("runtime", digest=release_file)

    def address(self, environment: str) -> str:
        return self._ask("address", environment=environment)

    def identity(self) -> dict[str, str]:
        return self._ask("identity")

    def left(self, environment: str) -> list[str]:
        return self._ask("left", environment=environment)

    def data_left(self) -> list[str]:
        return self._ask("data_left")

    def retire(self, environment: str, key: str, ends: Sequence[str], removes: Sequence[str]) -> dict[str, Any]:
        return self._ask("retire", environment=environment, key=key, ends=list(ends), removes=list(removes))

    def delete_data(self) -> None:
        self._ask("delete_data")


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ASMH: the deployments of one project, under the deployer's user")
    ap.add_argument("--config", type=Path, required=True)
    said = documents.read(ap.parse_args(argv).config, "the configuration of the deployer")
    if said["plane_uid"] == os.geteuid():
        raise PolicyDenied("deployments run under the deployer's user, never under the control plane's")
    target = ContainerTarget(Path(said["root"]), said["project_id"], file=lambda d: b"", **({"image": said["image"]} if said.get("image") else {}))
    records = BuildRecords(verified_trust_policy(documents.read(TRUST_FILE, "the trust policy")), LiveKeyRegister(register_file(Path(said["register"]))),
                           require_project_keys=True)
    desk = DeployDesk(target, said["socket"], plane_uid=said["plane_uid"], records=records, deployment=lambda: deployment(said["deployment"]))
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    print(json.dumps({"ready": "DeployDesk", "pid": os.getpid()}), flush=True)
    stop.wait()
    desk.close()
    return 0


__all__ = ["CALLS", "DeployDesk", "DeployDoor"]

if __name__ == "__main__":
    raise SystemExit(main())
