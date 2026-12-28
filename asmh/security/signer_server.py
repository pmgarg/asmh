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
* mTLS endpoint (review 14 D7; NFR-SE-08): `SignerTlsServer`, TLS 1.3 only, a client certificate from the signer
  zone's CA (`SignerCa`, which issues client certificates only to the accepted signing identities) is required, and
  the requester is the single `spiffe://asmh/<identity>` SAN URI of the verified certificate.
* Network: the signer and the KMS are `blocked` for every Z4 role profile; tools/role_sandbox.py proves it from inside
  each role microVM on the KVM runner (both a guest-side connect and a host-side accept counter).
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import logging
import os
import socket
import stat
import struct
import threading
import time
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


MAX_CONNECTIONS = 16                    # served at once; more wait in the listen queue
CONNECTION_S = 30.0                     # for a whole request, handshake included, however slowly it arrives
_LOG = logging.getLogger("asmh.security.signer")


class _Endpoint:
    """The accept loop both endpoints share (EV2-03). Each connection has a thread and a deadline of its own, so a client that
    says nothing, breaks off or sends anything unexpected ends its own connection and never the endpoint. Requests are read
    side by side and signed one after the other, as before."""

    def _start(self, name: str) -> None:
        self._stop, self._sign = threading.Event(), threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._thread = threading.Thread(target=self._serve, name=name, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            self._slots.acquire()
            try:
                conn, _ = self._sock.accept()
                threading.Thread(target=self._connection, args=(conn,), name="asmh-signer-request", daemon=True).start()
            except Exception as e:                 # noqa: BLE001 - e.g. no file descriptor left: the endpoint stays up
                self._slots.release()
                if self._stop.is_set() or self._sock.fileno() < 0:
                    return
                _LOG.warning("the signer could not accept a connection: %s", type(e).__name__)
                self._stop.wait(0.2)

    def _connection(self, raw: socket.socket) -> None:
        deadline = time.monotonic() + CONNECTION_S
        try:
            with raw:
                raw.settimeout(CONNECTION_S)
                conn = self._open(raw)
                if conn is None:
                    return
                with conn:
                    try:
                        reply = self._handle(conn, deadline)
                    except (ValidationError, PolicyDenied, Unavailable) as e:
                        reply = {"error": type(e).__name__, "detail": str(e)}
                    except (OSError, EOFError) as e:
                        _LOG.info("a signing connection ended before its request was read: %s", type(e).__name__)
                        return
                    except Exception as e:         # noqa: BLE001 - nothing signed; logged; the endpoint goes on
                        _LOG.error("a signing request failed: %s", type(e).__name__, exc_info=True)
                        reply = {"error": "Unavailable", "detail": "the signer failed on this request; nothing was signed"}
                    conn.settimeout(CONNECTION_S)
                    conn.sendall(json.dumps(reply).encode() + b"\n")
        except Exception as e:                     # noqa: BLE001 - this connection only
            _LOG.info("a signing connection ended early: %s", type(e).__name__)
        finally:
            self._slots.release()

    def _open(self, raw: socket.socket) -> Any:
        return raw

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()
        self._thread.join(timeout=5)


class SignerServer(_Endpoint):
    """One request per connection: {"payload_type": str, "payload_b64": str} -> {"envelope": ...} | {"error": ...}."""

    def __init__(self, service: SigningService, socket_path: str | os.PathLike, peers: Mapping[int, str], *,
                 on_request: Callable[[int, str], None] | None = None):
        self.service, self.path, self.peers = service, Path(socket_path), dict(peers)
        _closed_dir(self.path.parent)
        self._on_request = on_request
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        folder = os.open(self.path.parent, os.O_RDONLY)
        try:
            fcntl.flock(folder, fcntl.LOCK_EX)                       # two that start side by side: the second finds the first's socket served
            if os.path.lexists(self.path):
                self._take_leftover()
            self._sock.bind(str(self.path))
            os.chmod(self.path, 0o660)
            self._sock.listen(16)
        finally:
            os.close(folder)
        self._start("asmh-signer")

    def _take_leftover(self) -> None:
        """FR-11-6: the socket of a signer that was killed stays in its directory. Nobody answers there, so it is taken away."""
        if stat.S_ISSOCK(os.lstat(self.path).st_mode):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.settimeout(5)
                try:
                    probe.connect(str(self.path))
                except ConnectionRefusedError:
                    self.path.unlink()
                    return
                except OSError:                                      # e.g. its queue is full: somebody is there
                    pass
        raise ValidationError(f"{self.path} exists")

    def _handle(self, conn: socket.socket, deadline: float) -> dict[str, Any]:
        uid = _peer_uid(conn)
        scoped = _project_scoped(self.service)
        payload, payload_type, project = _read_request(conn, project=scoped, deadline=deadline)
        who = self.peers.get(uid)
        requester = getattr(who, "identity", who) or f"uid:{uid}"
        if self._on_request is not None:
            self._on_request(uid, requester)
        if scoped:                 # re-review CP16-05: the uid maps to a principal (identity + authorised projects)
            if who is None or not hasattr(who, "projects"):
                raise PolicyDenied(f"uid {uid} is not a signing principal")
            with self._sign:
                return {"envelope": self.service.sign_for(who, payload, payload_type, project)}
        with self._sign:
            return {"envelope": self.service.sign(requester, payload, payload_type)}

    def close(self) -> None:
        super().close()
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass


def _project_scoped(service: Any) -> bool:
    return callable(getattr(service, "sign_for", None))


def _read_request(conn: Any, *, project: bool = False, deadline: float | None = None) -> tuple[bytes, str, str | None]:
    buf = b""
    while not buf.endswith(b"\n"):
        if deadline is not None:                  # of the whole request: a byte now and then does not extend it
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("the request did not arrive in time")
            conn.settimeout(left)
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
    want = {"payload_type", "payload_b64"} | ({"project_id"} if project else set())
    if not isinstance(req, dict) or set(req) != want:
        raise ValidationError(f"a signing request carries exactly {sorted(want)}; the caller's identity comes "
                              "from the connection, and so do its authorised projects, never from the request")
    try:
        payload = base64.b64decode(req["payload_b64"], validate=True)
    except (ValueError, TypeError) as e:
        raise ValidationError("payload_b64 is not base64") from e
    return payload, str(req["payload_type"]), (str(req["project_id"]) if project else None)


def _envelope(answer: bytes) -> dict[str, Any]:
    """The envelope in the signer's answer, or the refusal it reported; no whole answer is Unavailable, never a refusal."""
    try:
        reply = json.loads(answer)
    except ValueError:
        raise Unavailable("the signer ended the connection without an answer") from None
    if "envelope" in reply:
        return reply["envelope"]
    err = {"PolicyDenied": PolicyDenied, "ValidationError": ValidationError}.get(reply.get("error"), Unavailable)
    raise err(reply.get("detail", "signer refused"))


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
    return _envelope(buf)


# ------------------------------------------------------------------------------------------ mTLS endpoint (review 14)
SPIFFE_PREFIX = "spiffe://asmh/"
PROJECT_SAN_PREFIX = "urn:asmh:project:"


class SignerCa:
    """The signer zone's private certificate authority for its mTLS endpoint (NFR-SE-08, FR-RL-05): it issues the
    signer's server certificate and one client certificate per accepted signing identity, naming the identity only in
    a SAN URI `spiffe://asmh/<identity>`. Its key never leaves the signer zone. The broker's service has a CA of its own for the identities
    the broker accepts (`clients`; asmh/security/broker_zone.py).

    Its own certificate counts for `days`: longer than any process that makes one runs (the key ends with the process). The ones it
    issues count for 7 days, so a service that runs longer issues its own again for every session (V-XA-01)."""

    def __init__(self, directory: Path, *, clients: Iterable[str] | None = None, days: int = 3650):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import datetime as dt
        self.dir, self.clients = Path(directory), accepted_identities() if clients is None else frozenset(clients)
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self._x509, self._hashes, self._ser, self._ec, self._oid, self._dt = x509, hashes, serialization, ec, NameOID, dt
        self._key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "asmh-signer-ca")])
        self._cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                      .public_key(self._key.public_key()).serial_number(x509.random_serial_number())
                      .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
                      .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                      .sign(self._key, hashes.SHA256()))
        self.ca_pem = self.dir / "ca.pem"
        self.ca_pem.write_bytes(self._cert.public_bytes(serialization.Encoding.PEM))

    def issue(self, name: str, *, server_host: str | None = None, identity: str | None = None,
              projects: Iterable[str] = ()) -> tuple[Path, Path]:
        x509, ser, dt = self._x509, self._ser, self._dt
        if identity is not None and identity not in self.clients:
            raise PolicyDenied(f"the signer CA issues client certificates only to signing identities, not {identity!r}")
        projects = sorted(set(projects))
        if projects and identity is None:
            raise ValidationError("project scopes are issued only with a signing identity")
        key = self._ec.generate_private_key(self._ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        sans: list[Any] = []
        usage = []
        if server_host:
            import ipaddress
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(server_host)))
            except ValueError:
                sans.append(x509.DNSName(server_host))
            usage.append(x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)
        if identity:
            sans.append(x509.UniformResourceIdentifier(SPIFFE_PREFIX + identity))
            sans += [x509.UniformResourceIdentifier(PROJECT_SAN_PREFIX + p) for p in projects]
            usage.append(x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(self._oid.COMMON_NAME, name)]))
                .issuer_name(self._cert.subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
                .not_valid_after(now + dt.timedelta(days=7))
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.ExtendedKeyUsage(usage), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(self._key, self._hashes.SHA256()))
        cp, kp = self.dir / f"{name}.pem", self.dir / f"{name}.key"
        cp.write_bytes(cert.public_bytes(ser.Encoding.PEM))
        kp.write_bytes(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        os.chmod(kp, 0o600)
        return cp, kp

    def credential(self, name: str, *, identity: str, projects: Iterable[str] = ()) -> tuple[dict[str, str], str]:
        """A client certificate for one session, as text, and its fingerprint; nothing of its key stays here."""
        cp, kp = self.issue(name, identity=identity, projects=projects)
        try:
            cert, key = cp.read_text("ascii"), kp.read_text("ascii")
        finally:
            cp.unlink()
            kp.unlink()
        return {"cert": cert, "key": key}, fingerprint(self._x509.load_pem_x509_certificate(cert.encode()).public_bytes(
            self._ser.Encoding.DER))


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def _peer_uris(tls_sock: Any) -> list[str]:
    from cryptography import x509
    der = tls_sock.getpeercert(binary_form=True)
    if not der:
        return []
    cert = x509.load_der_x509_certificate(der)
    try:
        return cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value \
            .get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        return []


def _peer_identity(tls_sock: Any) -> str | None:
    """The one accepted identity named by the verified client certificate's SAN URI, or None."""
    ids = [u[len(SPIFFE_PREFIX):] for u in _peer_uris(tls_sock) if u.startswith(SPIFFE_PREFIX)]
    return ids[0] if len(ids) == 1 else None


def _peer_projects(tls_sock: Any) -> frozenset[str]:
    """Re-review CP16-05: the projects the signer CA authorised this certificate for (SAN URIs)."""
    return frozenset(u[len(PROJECT_SAN_PREFIX):] for u in _peer_uris(tls_sock) if u.startswith(PROJECT_SAN_PREFIX))


class SignerTlsServer(_Endpoint):
    """The signer over mTLS (NFR-SE-08: "accept signature requests only from the verification-controller,
    build-service and lifecycle-manager identities over mTLS"): TLS 1.3 only, a client certificate from the signer
    CA is required, and the requester is the identity in that certificate. As on the socket endpoint, nothing in the
    request can name or change the identity, and the signing service refuses identities it does not accept."""

    def __init__(self, service: SigningService, host: str, port: int, *, ca_pem: Path, cert: Path, key: Path,
                 on_request: Callable[[str | None], None] | None = None, live: Callable[[str], str | None] | None = None):
        """`live`: the open session that the certificate with this fingerprint belongs to, None when it has ended; without it every
        certificate of the CA counts."""
        import ssl
        self.service, self._on_request, self._live = service, on_request, live
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(ca_pem))
        ctx.load_cert_chain(str(cert), str(key))
        self._ctx = ctx
        self._sock = socket.create_server((host, port))
        self.renew = ctx.load_cert_chain                           # (cert, key): for the connections from now on
        self.address = self._sock.getsockname()[:2]
        self._start("asmh-signer-tls")

    def _open(self, raw: socket.socket) -> Any:
        try:
            return self._ctx.wrap_socket(raw, server_side=True)
        except OSError:                             # no client certificate, wrong CA, TLS < 1.3, nothing sent: no request is read
            if self._on_request is not None:
                self._on_request(None)
            return None

    def _handle(self, conn: Any, deadline: float) -> dict[str, Any]:
        scoped = _project_scoped(self.service)
        payload, ptype, project = _read_request(conn, project=scoped, deadline=deadline)
        who = _peer_identity(conn)
        if self._on_request is not None:
            self._on_request(who)
        if who is None:
            raise PolicyDenied("client certificate names no single signing identity")
        session = self._live(fingerprint(conn.getpeercert(binary_form=True))) if self._live is not None else None
        if self._live is not None and session is None:
            raise PolicyDenied("the session of this client certificate has ended")
        if scoped:
            from asmh.security.project_signer import Principal
            principal = Principal(who, _peer_projects(conn), session)
            with self._sign:
                return {"envelope": self.service.sign_for(principal, payload, ptype, project)}
        with self._sign:
            return {"envelope": self.service.sign(who, payload, ptype)}


def sign_via_mtls(address: tuple[str, int], payload: bytes, payload_type: str, *, ca_pem: Path | None = None, cert: Path | None = None,
                  key: Path | None = None, server_name: str, extra: Mapping[str, Any] | None = None,
                  timeout: float = 30.0, context: Any = None) -> dict[str, Any]:
    """Client: TLS 1.3 with the caller's certificate, verifying the signer's certificate against the signer CA; from files, or with a
    session's `context` (asmh.security.zones.Credential)."""
    import ssl
    ctx = context
    if ctx is None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=str(ca_pem))
        ctx.load_cert_chain(str(cert), str(key))
    with socket.create_connection(address, timeout=timeout) as raw, \
            ctx.wrap_socket(raw, server_hostname=server_name) as s:
        s.sendall(json.dumps({"payload_type": payload_type, "payload_b64": base64.b64encode(payload).decode(),
                              **(extra or {})}).encode() + b"\n")
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return _envelope(buf)
