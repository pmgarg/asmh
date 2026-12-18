"""The production verification composition of the deployed signer (re-review CP16-05, LLD C19.3, K3 §12, FR-VR-10).

`project_evidence_path` gives the two halves a project's verification controller uses:

* an `EvidenceProducer` whose signer is the deployed signer zone (`RemoteSigner`: mTLS with the controller's client
  certificate, which names its identity and authorised projects; the zone signs with that project's own key), and
* the project's `EvidenceStore`, whose verifier reads the zone's published key register live (`LiveKeyRegister`), so
  a rotation's new key verifies at once, retired keys keep verifying what they signed, and a revoked key verifies
  nothing; a key of another project, or a key bound to no project, is refused (EvidenceVerifier, project binding).

The composition root (asmh.sched.composition) passes the producer to D's signed-evidence publisher and the store to
`evidence_store_of`. Nothing here holds a private key."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.api import LiveKeyRegister, RemoteSigner
from asmh.thread.evidence import EvidenceProducer, EvidenceVerifier
from asmh.thread.stores import EvidenceStore


def register_file(path: str | os.PathLike) -> Any:
    """`records()` over the signer zone's published key register (its keyring.json, copied or mounted read-only)."""
    p = Path(path)

    def records() -> list[dict[str, Any]]:
        data = json.loads(p.read_text())
        if not isinstance(data, list):
            raise ValidationError(f"{p}: the key register is a list of key records")
        return data
    return records


def project_evidence_path(project_id: str, *, address: tuple[str, int], server_name: str,
                          client_dir: str | os.PathLike, identity: str, key_register: str | os.PathLike,
                          store_path: str | os.PathLike, trust_policy: Mapping[str, Any],
                          cipher: Any, security_approvers: Iterable[str] = ()
                          ) -> tuple[EvidenceProducer, EvidenceStore]:
    """`cipher` (cp23 B1): the plane's per-project content cipher (ControlPlane data protection's `cipher`); with
    it the evidence store seals every envelope under the project's key.

    Checkpoint 23 fix Fpolicy-06: `cipher` has no default (a forgotten argument was a plaintext store nobody scanned);
    only an explicit `cipher=None` (development, synthetic data) builds an unsealed store. With a composed cipher the
    store must lie under the plane's evidence root, where data_protection_problems() scans every row."""
    if cipher is not None:
        _require_in_evidence_root(cipher, store_path)
    records = register_file(key_register)
    signer = RemoteSigner(tuple(address), client_dir=Path(client_dir), server_name=server_name, identity=identity,
                          project_id=project_id, register=records)
    verifier = EvidenceVerifier(trust_policy, LiveKeyRegister(records), security_approvers=security_approvers,
                                require_project_keys=True)
    return EvidenceProducer(signer), EvidenceStore(store_path, verifier, project_id=project_id, cipher=cipher)


def _require_in_evidence_root(cipher: Any, store_path: str | os.PathLike) -> None:
    roots = getattr(cipher, "roots", None)
    if roots is None:                     # a cipher outside a composed plane (contract tests): nothing to bind to
        return
    root = roots.get("evidence")
    if root is None:
        raise PolicyDenied("no evidence root in the plane's data-protection boundary: the evidence store would not "
                           "be checked (ControlPlane.compose_data_protection(evidence_root=...))")
    real, base = os.path.realpath(store_path), os.path.realpath(root)
    if os.path.commonpath([real, base]) != base:
        raise PolicyDenied(f"evidence store {os.fspath(store_path)} is outside the plane's evidence root {root}: "
                           f"data_protection_problems() would never check it (NFR-PR-04)")


CLIENT_FORMAT = "asmh-signer-client/1"


def evidence_path_from_client(project_id: str, client_dir: str | os.PathLike, *, store_path: str | os.PathLike,
                              trust_policy: Mapping[str, Any], cipher: Any,
                              key_register: str | os.PathLike | None = None, security_approvers: Iterable[str] = ()
                              ) -> tuple[EvidenceProducer, EvidenceStore]:
    """Deployment entry point: the verification controller's host has the client directory the signer zone issued
    (`clients/<identity>/`: ca.pem, cert.pem, key.pem, client.json). `key_register` overrides client.json's path
    when the register is mounted or copied elsewhere on this host. Refuses a project the certificate was not issued
    for (the signer would refuse it too) and a client config of another format."""
    d = Path(client_dir)
    cfg = json.loads((d / "client.json").read_text())
    if not isinstance(cfg, dict) or cfg.get("format") != CLIENT_FORMAT:
        raise ValidationError(f"{d}/client.json is not a {CLIENT_FORMAT} signer client config")
    if project_id not in (cfg.get("projects") or []):
        raise ValidationError(f"the signer client {cfg.get('identity')} is not issued for project {project_id}")
    return project_evidence_path(project_id, address=tuple(cfg["address"]), server_name=cfg["server_name"],
                                 client_dir=d, identity=cfg["identity"],
                                 key_register=key_register or cfg["key_register"], store_path=store_path,
                                 trust_policy=trust_policy, security_approvers=security_approvers, cipher=cipher)
