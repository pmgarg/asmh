"""Signer, broker and verification controller for tests, with keys and a provider stand-in made here: the services' own code under the test's own user, so
nothing here shows the separation of users (tests/dev/test_zones_users.py does)."""
from __future__ import annotations

import json
import os
import pwd
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from asmh.security import zones
from asmh.security.broker_zone import BrokerService
from asmh.security.signer_deploy import SignerSessions, deployed_keys
from asmh.verify.controller_service import ControllerService
from tests.dev.owner_signing import owner_key
from tests.dev.protected_composition import TRUST_FILE

PRICE = {"input_per_mtok": 2.0, "output_per_mtok": 10.0}
MODEL = "claude-test-1"


def owners() -> list[dict]:
    return [owner_key()[0]]


RESERVATION, COMMIT = "reservation:zone-tests", "c" * 40            # what the stand-in deployment has installed, and the test owner signs for
BUNDLE = {"version": "1.0.0", "digest": "sha256:" + "e" * 64}


def signed_for(*reservations: str, usd: float = 100.0, model: str = MODEL, policy: str = BUNDLE["digest"], commit: str = COMMIT, **kw: Any) -> dict:
    """The test owner's signed review of the packaged evaluation protocol for these reservations; `usd`: above the broker's own limits."""
    from tests.dev.test_owner_protocol import TREE, paid, protocol_record, scope_of
    return protocol_record(scope=[scope_of(paid(r, usd, model=model), policy_digest=policy, candidate={"commit": commit, "tree": TREE})
                                  for r in reservations], **kw)


def under_protocol(reservation: str = RESERVATION, **kw: Any) -> dict:
    """What :class:`tests.dev.protected_composition.ControllerZone` takes for a trial that the test owner signed for."""
    return {"reservation": reservation, "protocol_review": signed_for(reservation, **kw)}


def deployment(root: Path, **broker: Any) -> Path:
    """`root` must be short: it holds the services' sockets."""
    me = pwd.getpwuid(os.geteuid()).pw_name
    for d in ("s", "b", "c"):
        (root / d).mkdir(mode=0o700, parents=True, exist_ok=True)
    key = root / "b" / "provider-key"
    key.touch(mode=0o600)
    key.write_text("test-provider-key-0123456789")
    seal = root / "seal.key"
    if not seal.exists():
        seal.touch(mode=0o600)
        seal.write_bytes(os.urandom(32))
    path = root / "zones.json"
    path.write_text(json.dumps({
        "format": zones.FORMAT, "runner_uid": os.geteuid(), "code": str(zones.SOURCE), "python": "/usr/bin/python3",
        "signer": {"user": me, "state": str(root / "s"), "socket": str(root / "s.sock"), "register": str(root / "register.json")},
        "controller": {"user": me, "state": str(root / "c"), "socket": str(root / "c.sock"), "artefacts": None, "rootfs": None,
                       "qa_signers": None, "seal_key_file": str(seal), "owners": owners(), "reviewers": owners(), "commit": COMMIT,
                       "reviewers_as_of": datetime.now(timezone.utc).isoformat()},
        "broker": {"user": me, "state": str(root / "b"), "socket": str(root / "b.sock"), "key_file": str(key),
                   "upstream_host": "api.anthropic.com", "max_run_usd": 5.0, "total_usd": 8.0, "prices": {MODEL: PRICE}, "owners": owners(), "commit": COMMIT, **broker}}))
    return path


def with_key_files(path: Path, doc: dict) -> Path:
    """The deployment `path`, whose signer also holds the two wrapping keys of the data-protection file `doc`."""
    from asmh.evals.key_recovery import KEY_FILES
    zoned = zones.deployment(path)
    zoned["signer"]["key_files"] = {n: str(doc[n]) for n in KEY_FILES}
    path.write_text(json.dumps(zoned))
    return path


def installed(path: Path, **controller: Any) -> None:
    """Root's file as it is changed on the computer while the services run: these entries of the controller, or `revocations`."""
    doc = json.loads(path.read_text())
    if "revocations" in controller:
        doc["revocations"] = {"keys": {}, "reservations": {}, **controller.pop("revocations")}
    doc["controller"].update(controller)
    path.write_text(json.dumps(doc))


def start_signer(path: Path) -> SignerSessions:
    mine = zones.deployment(path)["signer"]
    return SignerSessions(Path(mine["state"]), json.loads(TRUST_FILE.read_text()), uid=os.geteuid(), controller_uid=os.geteuid(),
                          socket_path=Path(mine["socket"]), register=Path(mine["register"]), keys=deployed_keys(mine))


def start_broker(path: Path, provider: Any) -> BrokerService:
    return BrokerService(zones.deployment(path)["broker"], uid=os.geteuid(), now=lambda: zones.deployment(path), transport=provider)


def start_controller(path: Path, executor: Any = None) -> ControllerService:
    from asmh.verify.api import DockerExecutor
    doc = zones.deployment(path)
    return ControllerService(doc["controller"], uid=os.geteuid(), executor=executor or DockerExecutor(),
                             now=lambda: zones.deployment(path), key_register=doc["signer"]["register"],
                             open_signer=lambda project: zones.ServiceSession("signer", {"project": project, "lifecycle": []}, doc=doc))
