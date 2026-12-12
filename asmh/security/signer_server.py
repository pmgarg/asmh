"""Signing service endpoint with KMS-protected keys, unreachable from sandboxes (S1.5.6; FR-RL-05; LLD C19.3;
trust-zones.yaml services.signer / services.kms).

* Keys: every accepted identity's cosign private key is encrypted at rest with a password that only the KMS releases,
  and the KMS releases it only to the `signer` identity (trust-zones services.kms.accepts_identities). A copied key
  file is useless without the KMS. The password is fetched per signature (`CosignKeySigner.password` is a callable)
  and never stored by this process.
* Endpoint: a Unix-domain socket in a directory closed to group and others. The caller's identity is the kernel's
  peer credential (SO_PEERCRED uid) mapped to a service identity; nothing the caller sends can name or change its
  identity, and the endpoint accepts no bearer tokens (run tokens cannot be issued for the signer audience at all:
  `WorkloadIdentityIssuer` refuses audiences that do not accept run identities). Unmapped callers are refused and
  the refusal is logged by the signing service.
* Network: the signer and the KMS are `blocked` for every Z4 role profile; tools/role_sandbox.py proves it from inside
  each role microVM on the KVM runner (both a guest-side connect and a host-side accept counter).
"""
from __future__ import annotations

import base64
import json
import os
import socket
import stat
import struct
import threading
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError
from asmh.security.dsse import CosignKeySigner, generate_key_pair
from asmh.security.signer import SigningService, accepted_identities

KMS_PROJECT = "zone:Z2:signer"
MAX_REQUEST = 4 * 1024 * 1024


def _kms_callers() -> frozenset[str]:
    from asmh.security.sandbox import trust_zones
    return frozenset(trust_zones()["services"]["kms"]["accepts_identities"])


class SignerKms:
    """The signer's view of the KMS: only the `signer` identity may obtain key passwords."""

    def __init__(self, kms: Any, caller: str):
        if caller not in _kms_callers():
            raise PolicyDenied(f"the KMS does not accept identity {caller!r}")
        self._kms = kms

    def key_password(self, identity: str, *, create: bool = False) -> str:
        if identity not in accepted_identities():
            raise PolicyDenied(f"no signing key for identity {identity!r}")
        record = f"signer-key:{identity}"
        k = self._kms.data_key(KMS_PROJECT, record)
        if k is None:
            if not create:
                raise Unavailable(f"the KMS holds no key password for {identity}")
            k = self._kms.new_data_key(KMS_PROJECT, record)
        return k.hex()


def provision_keys(directory: Path, kms: SignerKms, identities: Iterable[str]) -> dict[str, CosignKeySigner]:
    """New cosign key pairs whose private keys are encrypted with KMS-held passwords (signer zone only)."""
    out = {}
    for i in sorted(set(identities)):
        d = Path(directory) / i
        if d.exists():
            raise ValidationError(f"a key for {i} already exists in {d}: load it instead")
        out[i] = generate_key_pair(d, kms.key_password(i, create=True))
        out[i] = load_key(d, i, kms)
    return out


def load_key(directory: Path, identity: str, kms: SignerKms) -> CosignKeySigner:
    d = Path(directory)
    return CosignKeySigner(d / "cosign.key", (d / "cosign.pub").read_text("ascii"),
                           lambda: kms.key_password(identity))


def _peer_uid(conn: socket.socket) -> int:
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1]


def _closed_dir(path: Path) -> None:
    st = path.stat()
    if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o007:
        raise PolicyDenied(f"signer socket directory {path} must be a directory closed to others (mode {st.st_mode:o})")


class SignerServer:
    """One request per connection: {"payload_type": str, "payload_b64": str} -> {"envelope": ...} | {"error": ...}."""

    def __init__(self, service: SigningService, socket_path: str | os.PathLike, peers: Mapping[int, str], *,
                 on_request: Callable[[int, str], None] | None = None):
        self.service, self.path, self.peers = service, Path(socket_path), dict(peers)
        _closed_dir(self.path.parent)
        if self.path.exists():
            raise ValidationError(f"{self.path} exists")
        self._on_request = on_request
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.path))
        os.chmod(self.path, 0o660)
        self._sock.listen(16)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="asmh-signer", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            with conn:
                try:
                    reply = self._handle(conn)
                except (ValidationError, PolicyDenied, Unavailable) as e:
                    reply = {"error": type(e).__name__, "detail": str(e)}
                try:
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                except OSError:
                    pass

    def _handle(self, conn: socket.socket) -> dict[str, Any]:
        uid = _peer_uid(conn)
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_REQUEST:
                raise ValidationError("request too large")
        try:
            req = json.loads(buf)
        except ValueError as e:
            raise ValidationError("request is not JSON") from e
        if not isinstance(req, dict) or set(req) != {"payload_type", "payload_b64"}:
            raise ValidationError("a signing request carries exactly payload_type and payload_b64; the caller's "
                                  "identity comes from the connection, never from the request")
        try:
            payload = base64.b64decode(req["payload_b64"], validate=True)
        except (ValueError, TypeError) as e:
            raise ValidationError("payload_b64 is not base64") from e
        requester = self.peers.get(uid, f"uid:{uid}")
        if self._on_request is not None:
            self._on_request(uid, requester)
        return {"envelope": self.service.sign(requester, payload, str(req["payload_type"]))}

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()
        self._thread.join(timeout=5)
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


def sign_via_socket(socket_path: str | os.PathLike, payload: bytes, payload_type: str, *,
                    extra: Mapping[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
    """Client: returns the DSSE envelope or raises the refusal the signer reported."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(socket_path))
        s.sendall(json.dumps({"payload_type": payload_type, "payload_b64": base64.b64encode(payload).decode(),
                              **(extra or {})}).encode() + b"\n")
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    reply = json.loads(buf)
    if "envelope" in reply:
        return reply["envelope"]
    err = {"PolicyDenied": PolicyDenied, "ValidationError": ValidationError}.get(reply.get("error"), Unavailable)
    raise err(reply.get("detail", "signer refused"))
