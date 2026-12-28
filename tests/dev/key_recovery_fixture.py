"""The keys and the owner's key recovery of a synthetic deployment (SEC-09). `attest` writes the demonstration without having done
it, for the tests of everything else; what a real one takes is in test_sec09_key_recovery.py."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from asmh.evals import deployment as D
from asmh.evals import key_recovery as KR

EARLIER = datetime(2026, 12, 1, tzinfo=timezone.utc)         # before every clock of the tests


SAID = {"kept": "synthetic", "backup_kept": "synthetic", "custody_passphrase": KR.OWN_PASSPHRASE, "older_backups": KR.DESTROYED}


def key_service(doc: dict, status, projects=None):
    """The port to the service that holds `doc`'s key files, in this process: what asmh-signer serves (tools/setup_zones.md). Every
    project, unless `projects` names those of the session."""
    from asmh.security.api import RemoteWrappingKeys, keys_of_files, wrapping_service

    class Every(frozenset):
        def __contains__(self, _p):
            return True
    handle = wrapping_service(keys_of_files({n: doc[n] for n in KR.KEY_FILES}, master=D.MASTER_KEY_FILE, custodian=D.KEY_FILE, status=status))
    keys = RemoteWrappingKeys(lambda name, body: handle(name, body, projects=Every() if projects is None else frozenset(projects)))
    if os.geteuid():                                  # that service has a user of its own; where the tests are not root, these files are theirs
        said = keys.facts
        keys.facts = lambda: {**(got := said()), "keys": {n: {**f, "uid": f["uid"] + 1} for n, f in got["keys"].items()}}
    if projects is None:
        keys.serves = lambda _project: True
    return keys


def new_key(path: Path) -> Path:
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(os.urandom(D.CUSTODIAN_KEY_BYTES))
    return path


def sign(config: Path, ops: str, target: dict, *, at: datetime = EARLIER, key=None, decided_by="olivia-owner", **override) -> dict:
    """The owner's attestation with the test owner key, beside `config`."""
    from asmh.core.api import canonical_json
    from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope
    from tests.dev.test_approvals import owner_key
    pred = {"capability": "KEY_RECOVERY", "operation": "attest", "projects": [ops], "decided_by": decided_by, "decision_ref": "test",
            "nonce": "n", "granted_at": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": at.replace(hour=23).strftime("%Y-%m-%dT%H:%M:%SZ"), "target": target, **override}
    env = sign_envelope(canonical_json({"_type": "https://in-toto.io/Statement/v1", "subject": [], "predicate": pred,
                                        "predicateType": "urn:asmh:predicate:owner-authorization:v1"}),
                        IN_TOTO_PAYLOAD_TYPE, [key or owner_key()])
    (config.parent / KR.ATTESTATION_FILE).write_text(json.dumps(env))
    return env


def attest(config: Path, doc: dict) -> None:
    demo = {"format": KR.DEMONSTRATION_FORMAT, "operations_project": doc[D.OPERATIONS_PROJECT], "keys": KR._fingerprints(doc),
            "copy": "sha256:synthetic", "at": EARLIER.timestamp(), "events": 1, "evidence": 1,
            "deletions_applied": {}, "away": {"sha256": "sha256:synthetic", "made_at": EARLIER.timestamp()}}
    (config.parent / KR.DEMONSTRATION_FILE).write_text(json.dumps(demo))
    ops, target = KR.attestation_target(config.parent / KR.DEMONSTRATION_FILE, SAID)
    sign(config, ops, target)
