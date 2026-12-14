"""The signer zone as a deployed service (review 15: "demonstrate the actual signer/KMS deployment and authenticated
signing path"; S1.5.6, FR-RL-05, NFR-SE-08; LLD C19.3; trust-zones.yaml services.signer and services.kms).

  python -m asmh.security.signer_deploy serve --state DIR --trust-policy FILE [--host 127.0.0.1] [--port 0]
         [--peer UID=IDENTITY ...] [--client IDENTITY ...]

One long-running process is the signer zone:

* **KMS.** It opens the zone's KMS (`asmh.security.privacy.Kms`, a 0600 SQLite file under `--state/kms`, in a 0700
  directory). It asks for key passwords only as the `signer` identity (`SignerKms`). Each accepted signing identity
  has a cosign key pair under `--state/keys/<identity>`. The private key is encrypted with a password that only the
  KMS releases, and the password is fetched per signature, never stored. Keys are made on first start and loaded
  afterwards. A copied key directory is useless without the KMS.
* **mTLS endpoint.** On `--host:--port` (TLS 1.3, client certificate required) it runs a CA that lives only in this
  process. On every start the CA issues the server certificate and one client certificate per `--client` identity,
  into `--state/clients/<identity>/` (0700). The operator installs that directory on the identity's service host.
  The CA issues certificates only to accepted signing identities.
* **Unix socket.** `--state/sock/signer.sock`, in a 0700 directory. The caller is the kernel's peer uid, mapped by
  `--peer`.
* **Readiness.** Once both endpoints listen, it writes `--state/ready.json`: address, socket path, public keys and
  their digests, CA certificate digest, pid. It serves until SIGTERM or SIGINT, and every signature is logged to
  `--state/signature-log.jsonl`.

Never in this process: an owner, security-approver, QA or reviewer key (those are human keys held by people). Only the
service identities of trust-zones.yaml `services.signer.accepts_identities` have keys here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sys
import threading
from dataclasses import asdict
from pathlib import Path
from typing import Any, Mapping, Sequence

from asmh.core.api import ValidationError
from asmh.security.privacy import Kms
from asmh.security.signer import SigningService, accepted_identities
from asmh.security.signer_server import (SignerCa, SignerKms, SignerServer, SignerTlsServer, load_key,
                                         provision_keys)


def _private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p


class SignerDeployment:
    def __init__(self, state: Path, trust_policy: Mapping[str, Any], *, host: str = "127.0.0.1", port: int = 0,
                 peers: Mapping[int, str] | None = None, clients: Sequence[str] = ()):
        self.state = _private_dir(Path(state))
        bad = sorted(set(clients) - accepted_identities())
        if bad:
            raise ValidationError(f"client certificates are issued only to signing identities, not {bad}")
        kms = SignerKms(Kms(_private_dir(self.state / "kms") / "kms.sqlite"), "signer")
        keys_dir = _private_dir(self.state / "keys")
        missing = sorted(i for i in accepted_identities() if not (keys_dir / i / "cosign.key").exists())
        provision_keys(keys_dir, kms, missing)
        self.keys = {i: load_key(keys_dir / i, i, kms) for i in sorted(accepted_identities())}
        self._log_lock = threading.Lock()
        self.service = SigningService(self.keys, trust_policy=trust_policy, on_log=self._log)
        ca = SignerCa(_private_dir(self.state / "ca"))
        server_cert, server_key = ca.issue("signer-server", server_host=host)
        self.tls = SignerTlsServer(self.service, host, port, ca_pem=ca.ca_pem, cert=server_cert, key=server_key)
        self.clients = {}
        for ident in sorted(set(clients)):
            cert, key = ca.issue(f"client-{ident}", identity=ident)
            d = _private_dir(self.state / "clients" / ident)
            for src, dst in ((ca.ca_pem, "ca.pem"), (cert, "cert.pem"), (key, "key.pem")):
                (d / dst).write_bytes(src.read_bytes())
                os.chmod(d / dst, 0o600)
                if src != ca.ca_pem:
                    src.unlink()
            self.clients[ident] = str(d)
        self.unix = SignerServer(self.service, _private_dir(self.state / "sock") / "signer.sock", dict(peers or {}))
        self.ready = {
            "pid": os.getpid(), "address": list(self.tls.address), "server_name": host,
            "socket": str(self.state / "sock" / "signer.sock"), "clients": self.clients,
            "ca_sha256": "sha256:" + hashlib.sha256(ca.ca_pem.read_bytes()).hexdigest(),
            "public_keys": {i: k.public_key_pem for i, k in self.keys.items()},
            "public_key_sha256": {i: "sha256:" + hashlib.sha256(k.public_key_pem.encode()).hexdigest()
                                  for i, k in self.keys.items()}}
        tmp = self.state / "ready.json.tmp"
        tmp.write_text(json.dumps(self.ready, indent=1, sort_keys=True))
        tmp.replace(self.state / "ready.json")

    def _log(self, entry: Any) -> None:
        with self._log_lock, open(self.state / "signature-log.jsonl", "a") as f:
            f.write(json.dumps(asdict(entry), sort_keys=True, default=str) + "\n")

    def close(self) -> None:
        self.tls.close()
        self.unix.close()


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ASMH signer zone (KMS-held keys, mTLS and Unix-socket endpoints)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--state", type=Path, required=True)
    s.add_argument("--trust-policy", type=Path, required=True)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=0)
    s.add_argument("--peer", action="append", default=[], help="UID=IDENTITY for the Unix socket")
    s.add_argument("--client", action="append", default=[], help="identity to issue an mTLS client certificate to")
    a = ap.parse_args(argv)
    peers = {}
    for p in a.peer:
        uid, _, ident = p.partition("=")
        peers[int(uid)] = ident
    dep = SignerDeployment(a.state, json.loads(a.trust_policy.read_text()), host=a.host, port=a.port, peers=peers,
                           clients=a.client)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    print(json.dumps({"ready": str(a.state / "ready.json"), "address": dep.ready["address"]}), flush=True)
    stop.wait()
    dep.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
