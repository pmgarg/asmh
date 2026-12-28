"""The signer zone as a deployed service (review 15: "demonstrate the actual signer/KMS deployment and authenticated
signing path"; re-review CP16-05: project-scoped keys; S1.5.6, FR-RL-05, NFR-SE-08; LLD C19.3; trust-zones.yaml
services.signer and services.kms).

  python -m asmh.security.signer_deploy serve --state DIR --trust-policy FILE [--host 127.0.0.1] [--port 0]
         [--peer UID=IDENTITY@PROJECT[,PROJECT] ...] [--client IDENTITY@PROJECT[,PROJECT] ...] [--until-stdin-closes]
  python -m asmh.security.signer_deploy sessions [--deployment /etc/asmh/zones.json] --trust-policy FILE
  python -m asmh.security.signer_deploy rotate --state DIR --project P --identity I
  python -m asmh.security.signer_deploy revoke-key --state DIR --project P --identity I --version N --reason TEXT
  python -m asmh.security.signer_deploy retire-project --state DIR --project P

One long-running process is the signer zone:

* **KMS.** It opens the zone's KMS (`asmh.security.privacy.Kms`, a 0600 SQLite file under `--state/kms`, in a 0700
  directory). It asks for key passwords only as the `signer` identity.
* **Project keys (LLD C19.3).** `ProjectKeyring` (asmh/security/project_signer.py) keeps one cosign key per
  (project, signing identity) under `--state/keys/<project>/<identity>/v<n>`. Each private key is encrypted with a
  password that only the KMS releases, wrapped under that project's key-encryption key. The keys of every authorised
  (identity, project) are made at start if missing. `rotate`, `revoke-key` and `retire-project` change the keyring
  while the server runs, since every signature reads the current ACTIVE key. `keyring.json` is the public register.
* **Principals.** A caller is one signing identity plus the projects it is authorised for. On mTLS, both come from
  the client certificate: the CA writes `spiffe://asmh/<identity>` and one `urn:asmh:project:<id>` SAN URI per
  authorised project. On the Unix socket, they come from the `--peer` uid mapping. A request names only the project
  it is for, which must be one of the principal's.
* **mTLS endpoint.** On `--host:--port` (TLS 1.3, client certificate required) it runs a CA that lives only in this
  process. On every start the CA issues the server certificate and one client certificate per `--client` scope,
  into `--state/clients/<identity>/` (0700). The operator installs that directory on the identity's service host.
* **Unix socket.** `--state/sock/signer.sock`, in a 0700 directory.
* **Readiness.** Once both endpoints listen, it writes `--state/ready.json`: address, socket path, the key register,
  the CA certificate digest and the pid. It serves until SIGTERM or SIGINT, and every signature (with its project)
  is logged to `--state/signature-log.jsonl`. With `--until-stdin-closes` it also ends when its standard input closes: a
  service that starts the zone for itself holds the other end, so the zone never outlives it, not even when it is killed.

`sessions` is the zone as a system service of its own user (:class:`SignerSessions`; asmh/security/zones.py): no client certificate is
written to a file; the one permitted user opens a session per trial and gets certificates that count while it is open.

Never in this process: an owner, security-approver, QA or reviewer key (those are human keys held by people). Only the
service identities of trust-zones.yaml `services.signer.accepts_identities` have keys here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Mapping, Sequence

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, documents, line_log
from asmh.security.privacy import LIFECYCLE, Kms
from asmh.security.project_signer import (Principal, ProjectKeyring, ProjectKms, ProjectSigningService, RemoteSigner, parse_scope,
                                          project_principal, retire_project_keys)
from asmh.security.signer import accepted_identities
from asmh.security.signer_server import SignerCa, SignerServer, SignerTlsServer


CONTROLLER = "asmh-verification-controller"
BUILDER = "asmh-build-service"
CLIENT_FORMAT = "asmh-signer-client/1"   # clients/<identity>/client.json: what the service host needs besides the cert


def keyring(state: Path) -> ProjectKeyring:
    """The zone's project keyring (KMS opened as the `signer` identity). The KMS file is made with the first key only: beside keys that it
    locked a missing one is a loss, and a new one would lead to new signing keys in the place of the old ones (V-ZF-01)."""
    state = _private_dir(Path(state))
    file = _private_dir(state / "kms") / "kms.sqlite"
    if any((state / "keys").glob("prj_*")) and not (file.is_file() and file.stat().st_size):
        raise Unavailable(f"OWNER: {file}, which opens the signing keys, is gone or empty, but there are keys: put it back from a backup "
                          "(tools/setup_zones.md says what to do without one); nothing is signed and no key is made until then")
    kms = ProjectKms(Kms(file), "signer")
    return ProjectKeyring(_private_dir(state / "keys"), kms)


def kept_records(state: Path) -> dict[str, int]:
    """What a copy of the signer's records holds; refused when a part of it cannot be read or does not belong to the rest."""
    log, register = line_log.CountedLines(state / "signature-log.jsonl"), state / "keys" / "keyring.json"
    lines = [json.loads(line) for line in log.read()]
    keys = documents.read(register, "the key register", shape=list, refuse=Unavailable) if register.exists() else []
    if keys:
        documents.read(state / "keys" / "retired-projects.json", "the list of retired projects", shape=list, refuse=Unavailable)
        if not log.count.exists():
            raise Unavailable("keys are registered, but there is no signature log")
    return {"signatures": sum(e["result"] == "SIGNED" for e in lines), "keys": len(keys)}


def keys_after_a_loss(state: Path, published: Path) -> dict[str, Any]:
    """The records of the signer are back from a backup, its private keys are not: they are in none (A-VER-10). Every key that was in use is
    replaced by a new one, as the operator's `rotate` does it, so what the old one signed still verifies. `published`: the register's copy that
    everybody reads. It is on another volume and renewed with every change, so where it is there it knows younger keys and revocations."""
    state = _private_dir(Path(state))
    ring = ProjectKeyring(_private_dir(state / "keys"), ProjectKms(Kms(_private_dir(state / "kms") / "kms.sqlite"), "signer"))
    if not ring.register_path.exists():
        return {"new_keys": 0}
    newer = documents.read(published, "OWNER: the public copy of the key register (move it away to go on without it)", shape=list, refuse=Unavailable) if published.exists() else []
    with ring._locked() as entries:
        at = {(e["project_id"], e["identity"], e["version"]): n for n, e in enumerate(entries)}
        for e in newer:
            n = at.get((e["project_id"], e["identity"], e["version"]))
            if n is None:
                entries.append(e)
            elif entries[n]["keyid"] != e["keyid"]:
                raise Unavailable(f"OWNER: {published} names another key {e['version']} of {e['identity']} in {e['project_id']} than the backup: "
                                  "it is of another signer; look at it and move it away")
            elif entries[n]["status"] == "ACTIVE" or e["status"] == "REVOKED":
                entries[n] = e
        active = sorted({(e["project_id"], e["identity"]) for e in entries if e["status"] == "ACTIVE"})
    made = [ring.rotate(*who) for who in active if not ring.retired(who[0])]
    return {"new_keys": len(made), "register's public copy": "used" if newer else "not there"}


def new_keys_sign(state: Path, published: Path) -> dict[str, int]:
    """The try-out of `keys_after_a_loss` on a copy of the records (DEC28-05): a new key for each that was in use, a signature with every new one that verifies
    under the register, and the public half of every old one still there."""
    from asmh.security.dsse import sign_envelope, verify_envelope
    from asmh.security.signer import SignerKeyRegister
    before = {e["keyid"] for e in documents.read(state / "keys" / "keyring.json", "the key register", shape=list, refuse=Unavailable)} \
        if (state / "keys" / "keyring.json").exists() else set()
    made = keys_after_a_loss(state, published)
    if not made["new_keys"]:
        return {"new_keys": 0, "signed_and_verified": 0}
    ring = keyring(state)
    records = ring.records()
    if not before <= {e["keyid"] for e in records}:
        raise Unavailable("the register lost the public half of an older key")
    keys, signed = SignerKeyRegister.from_records(records).keys(), 0
    for e in records:
        if e["status"] == "ACTIVE":
            key, _entry = ring.active(e["project_id"], e["identity"])
            signed += e["keyid"] in verify_envelope(sign_envelope(b"{}", "application/vnd.asmh.recovery-demonstration+json", [key]), keys).keyids
    if signed != made["new_keys"]:
        raise Unavailable(f"{made['new_keys']} new signing keys were made and {signed} of them signed")
    return {"new_keys": made["new_keys"], "signed_and_verified": signed}


def _private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p


class SignerDeployment:
    def __init__(self, state: Path, trust_policy: Mapping[str, Any], *, host: str = "127.0.0.1", port: int = 0,
                 peers: Mapping[int, str] | None = None, clients: Sequence[str] = ()):
        self.state = _private_dir(Path(state))
        scopes: dict[str, set[str]] = {}
        for c in clients:
            ident, projects = parse_scope(c) if "@" in c else (c, [])
            if ident not in accepted_identities():
                raise ValidationError(f"client certificates are issued only to signing identities, not {[ident]}")
            if not projects:
                raise ValidationError(f"client {ident}: name the projects it signs for (IDENTITY@PROJECT[,PROJECT])")
            scopes.setdefault(ident, set()).update(projects)
        principals: dict[int, Principal] = {}
        for uid, text in (peers or {}).items():
            ident, projects = parse_scope(text)
            principals[int(uid)] = project_principal(ident, projects)
        self.keyring = keyring(self.state)
        # first start of a (project, identity): its key is made here. After a revocation or a retirement nothing is
        # made: the server starts, refuses those requests (no_active_key) and lists them in ready.json (CP17-04)
        self.without_key: list[str] = []
        pairs = {(pid, ident) for ident, projects in scopes.items() for pid in projects}
        pairs |= {(pid, pr.identity) for pr in principals.values() for pid in pr.projects}
        for pid, ident in sorted(pairs):
            try:
                self.keyring.ensure(pid, ident)
            except Unavailable:
                self.without_key.append(f"{ident}@{pid}")
        self._log_lock = threading.Lock()
        self.service = ProjectSigningService(self.keyring, trust_policy=trust_policy, on_log=self._log)
        ca = SignerCa(_private_dir(self.state / "ca"))
        server_cert, server_key = ca.issue("signer-server", server_host=host)
        self.tls = SignerTlsServer(self.service, host, port, ca_pem=ca.ca_pem, cert=server_cert, key=server_key)
        self.clients = {}
        for ident, projects in sorted(scopes.items()):
            project_principal(ident, projects)
            cert, key = ca.issue(f"client-{ident}", identity=ident, projects=projects)
            d = _private_dir(self.state / "clients" / ident)
            for src, dst in ((ca.ca_pem, "ca.pem"), (cert, "cert.pem"), (key, "key.pem")):
                (d / dst).write_bytes(src.read_bytes())
                os.chmod(d / dst, 0o600)
                if src != ca.ca_pem:
                    src.unlink()
            cfg = {"format": CLIENT_FORMAT, "identity": ident, "projects": sorted(projects),
                   "address": list(self.tls.address), "server_name": host,
                   "key_register": str(self.keyring.register_path)}
            (d / "client.json").write_text(json.dumps(cfg, indent=1, sort_keys=True))
            os.chmod(d / "client.json", 0o600)
            self.clients[ident] = str(d)
        self.unix = SignerServer(self.service, _private_dir(self.state / "sock") / "signer.sock", principals)
        self.ready = {
            "pid": os.getpid(), "address": list(self.tls.address), "server_name": host,
            "socket": str(self.state / "sock" / "signer.sock"), "clients": self.clients,
            "scopes": {i: sorted(p) for i, p in sorted(scopes.items())},
            "ca_sha256": "sha256:" + hashlib.sha256(ca.ca_pem.read_bytes()).hexdigest(),
            "key_register": str(self.keyring.register_path), "keys": self.keyring.records(),
            "without_active_key": self.without_key}
        tmp = self.state / "ready.json.tmp"
        tmp.write_text(json.dumps(self.ready, indent=1, sort_keys=True))
        tmp.replace(self.state / "ready.json")

    def _log(self, entry: Any) -> None:
        with self._log_lock, open(self.state / "signature-log.jsonl", "a") as f:
            f.write(json.dumps(asdict(entry), sort_keys=True, default=str) + "\n")

    def close(self) -> None:
        self.tls.close()
        self.unix.close()


class _SessionSigning(ProjectSigningService):
    """`held`: the session that signs as an identity for a project now, if any; nobody else does meanwhile."""

    def __init__(self, *a: Any, held: Any, **kw: Any):
        super().__init__(*a, **kw)
        self._held = held

    def sign_for(self, principal: Principal, payload: bytes, payload_type: str, project_id: str) -> dict[str, Any]:
        if self._held((project_id, principal.identity)) not in (None, principal.session):
            self._record(principal.identity, "REFUSED", "held_by_a_trial", payload_type, payload, None, project_id, principal.session)
            raise PolicyDenied(f"another session signs as {principal.identity} for {project_id} now: nobody else does until it ends")
        return super().sign_for(principal, payload, payload_type, project_id)


class SignerSessions:
    """The signer zone for sessions of two permitted users, which the kernel names: {"project": P or null, "lifecycle": [projects]}.

    * The runner's user (`uid`) is the lifecycle manager for the named projects (deletion proofs), a trial also for its own project P.
    * That session also has the two wrapping keys of data protection at work for its projects, where the deployment gives them to this service
      (`keys`; asmh/security/wrapping.py): :func:`session_keys` is the caller's port, and no wrapping key leaves this process (owner choice A).
      Who asked for which project's key is in `key-log.jsonl`.
    * The verification controller's user (`controller_uid`) is the controller for its project P, and nothing else ("lifecycle" empty). The
      runner's user gets no certificate of the controller, whatever it asks (HLD section 8; owner decision I of 2026-12-27).
    * The build service's user (`builder_uid`, only where the owner made that account: CR-0130, proposed) asks {"build": P} and signs as the build
      service for P, and nothing else. Nobody else gets that certificate, and where there is no such account nobody gets one here.

    A project has one session of each kind at a time; while it is open nobody else has anything signed for that project as the same
    identity, whoever opened a session first (V-XA-04). Every signature is logged with its project and session, and a session's `status` gives the project's
    signatures by session and key since the first one. A trial knows the sessions that were its own, so it sees every signature it did not
    ask for, over all its generations, and an answer that got lost or a service that was started again changes nothing (V-XA-02, 03)."""

    def __init__(self, state: Path, trust_policy: Mapping[str, Any], *, uid: int, controller_uid: int, socket_path: Path, register: Path,
                 extra_code: Mapping[str, Path] | None = None, host: str = "127.0.0.1", keys: Any = None, builder_uid: int | None = None):
        from asmh.security.wrapping import service as wrapping_service
        from asmh.security.zone_calls import CallServer
        from asmh.security.zones import SessionDesk, code_facts, own_state
        self.state, self.register, self.host, self._extra = own_state(state), Path(register), host, dict(extra_code or {})
        self.keyring = keyring(self.state)
        self.keyring.publish(self.register)
        self._lock, self._renewing, self._log_path = threading.Lock(), threading.Lock(), self.state / "signature-log.jsonl"
        self._log_lines = line_log.CountedLines(self._log_path)
        self._held: dict[tuple[str, str], str] = {}                  # (project, identity) -> the session that signs for it
        self._live: dict[str, str] = {}                              # fingerprint of a client certificate -> its session
        self._scope: dict[str, frozenset[str]] = {}                  # a session of the runner's user -> its projects
        self._signed: dict[str, dict[str, dict[str, int]]] = {}      # project -> session -> "identity@keyid" -> signatures
        self._read_log()
        self._code = code_facts(self._extra)                         # of what was loaded, not of what lies there later (V-XA-09)
        service = _SessionSigning(self.keyring, trust_policy=trust_policy, on_log=self._log, held=self._held.get)
        self.ca = SignerCa(_private_dir(self.state / "ca"))
        cert, key = self.ca.issue("signer-server", server_host=host)
        self.tls = SignerTlsServer(service, host, 0, ca_pem=self.ca.ca_pem, cert=cert, key=key, live=self._live.get)
        self._wrapping = wrapping_service(keys) if keys is not None else None
        self._keys = CallServer(self.ca, self._key_call, host=host, name="signer-keys") if keys is not None else None
        self._uid, self._controller_uid, self._builder_uid = uid, controller_uid, builder_uid
        self.desk = SessionDesk(socket_path, uids={uid, controller_uid} | ({builder_uid} - {None}), open_=self._open)

    def _count(self, entry: Mapping[str, Any]) -> None:
        if entry["result"] == "SIGNED":
            mine = self._signed.setdefault(entry["project_id"], {}).setdefault(str(entry.get("session")), {})
            who = f"{entry['requester']}@{entry['keyid']}"
            mine[who] = mine.get(who, 0) + 1

    def _read_log(self) -> None:
        """A last line without its end was cut by a crash (V-XA-10). Its signature was never handed out, since a line is on the disk
        first; it is taken off. Any other line that cannot be read, or one that is missing (V-YCC-05), stops the service: the operator looks at it."""
        try:
            lines = self._log_lines.read()
        except line_log.LostLines as e:
            raise Unavailable(f"OWNER: the signature log cannot be counted: {e.detail}. Put log and count back from a backup "
                              "(tools/setup_zones.md says what to do without one); nothing is signed until then") from None
        except OSError as e:
            raise Unavailable(f"OWNER: the signature log {self._log_path} is there but cannot be read ({type(e).__name__})") from None
        if not self._log_lines.count.exists():
            if self.keyring.records():
                raise Unavailable(f"OWNER: the signature log {self._log_path} or the count beside it is gone but keys are registered, so nobody can say "
                                  "what was signed: put both back from a backup (tools/setup_zones.md says what to do without one)")
            self._log_lines.begin()                                  # from the first start on: later its absence is a loss
        for n, line in enumerate(lines, 1):
            try:
                self._count(json.loads(line))
            except (ValueError, KeyError, TypeError) as e:
                raise Unavailable(f"line {n} of the signature log {self._log_path} cannot be read ({type(e).__name__}): the signer does "
                                  "not start on a log that it cannot count") from None
        if self._signed and not self.keyring.records():              # V-XBB-05: a signature came after its key
            raise Unavailable(f"OWNER: the signature log {self._log_path} names signatures, but {self.keyring.dir} holds no key: put that folder "
                              "back from a backup (tools/setup_zones.md says what to do without one); no key is made until then")

    def _log(self, entry: Any) -> None:
        doc = asdict(entry)
        with self._lock:                                             # no half line in the middle, and no signature without its line
            self._log_lines.append(json.dumps(doc, sort_keys=True, default=str).encode())
            self._count(doc)

    def _key_call(self, fingerprint: str, name: str, body: bytes) -> bytes:
        from asmh.security.wrapping import project_of, summary
        session = self._live.get(fingerprint)
        projects, name = self._scope.get(session or ""), name.replace("_", "-")
        out, answer = "REFUSED", None
        try:
            if projects is None:
                raise PolicyDenied("the wrapping keys work for an open session of the runner's user only")
            with self._lock:                                         # V-YAA-03: while a trial runs, its project's keys are that trial's alone
                holder = self._held.get((project_of(name, body), LIFECYCLE), session)
            if holder != session:
                raise PolicyDenied("another session works with this project now")
            answer = self._wrapping(name, body, projects=projects)
            out = "DONE"
        finally:                                                     # no answer without its line
            with self._lock, open(self.state / "key-log.jsonl", "ab", buffering=0) as f:
                f.write(json.dumps({"at": time.time(), "session": session, "asked": summary(name, body), "result": out}).encode() + b"\n")
        return answer

    def _open(self, request: dict, pid: int, uid: int) -> tuple[dict, Any, Any]:
        builds = set(request) == {"build"}
        project, lifecycle = (request["build"], []) if builds else (request.get("project"), request.get("lifecycle"))
        if not builds and set(request) != {"project", "lifecycle"} or not isinstance(lifecycle, list) or not (lifecycle or project) or \
                not all(isinstance(p, str) for p in [*lifecycle, project or ""]):
            raise ValidationError("a session names its project (or none) and the projects of the lifecycle manager's records")
        who = BUILDER if builds else LIFECYCLE if lifecycle else CONTROLLER
        if uid != (self._builder_uid if builds else self._uid if lifecycle else self._controller_uid):
            raise PolicyDenied(f"user {uid} does not sign as {who}")
        scopes, holds = {who: lifecycle or [project]}, (project, who)
        for name, projects in scopes.items():
            project_principal(name, [*projects, *([project] if project is not None else [])])
        session = os.urandom(12).hex()
        with self._lock:
            if holds in self._held:
                raise PolicyDenied(f"another session signs for {project} now")
            if project is not None:
                self._held[holds] = session
        prints: dict[str, str] = {}

        def end() -> None:
            with self._lock:
                for mark in prints:
                    self._live.pop(mark, None)
                self._scope.pop(session, None)
                if project is not None:
                    self._held.pop(holds, None)
        try:
            with self._renewing:                                     # the server's certificate ends after 7 days (V-XA-01)
                self.tls.renew(*map(str, self.ca.issue("signer-server", server_host=self.host)))
                if self._keys is not None:
                    self._keys.renew()
            clients, without = {}, []
            for name, projects in scopes.items():
                for p in projects:
                    try:
                        self.keyring.ensure(p, name)                 # refused after a revocation or a retirement (CP17-04)
                    except Unavailable:                              # FR-11-6: for the data protection job the others go on; a trial needs all
                        without.append(f"{name}@{p}")
                        if project is not None or len(without) == len(projects):
                            raise
                clients[name], mark = self.ca.credential(f"session-{pid}-{os.urandom(6).hex()}", identity=name, projects=projects)
                prints[mark] = session
            with self._lock:
                if lifecycle:
                    self._scope[session] = frozenset(scopes[LIFECYCLE]) | ({project} if project is not None else set())
                self._live.update(prints)
        except BaseException:
            end()
            raise

        def status() -> dict:
            with self._lock:
                return {"signed": {s: dict(n) for s, n in (self._signed.get(project) or {}).items()}}
        return {"address": list(self.tls.address), "server_name": self.host, "ca_pem": self.ca.ca_pem.read_text("ascii"), "clients": clients,
                "keys": self._keys.where()["address"] if self._keys is not None and lifecycle else None,
                "register": str(self.register), "code": self._code, "session": session,
                "without_active_key": without, **status()}, status, end

    def close(self) -> None:
        self.desk.close()
        self.tls.close()
        if self._keys is not None:
            self._keys.close()


def session_keys(session: Any, *, reopen: Any = None) -> Any:
    """The port to the wrapping keys that the signer service holds, for a session of the runner's user (asmh.security.zones.ServiceSession);
    `reopen` as in asmh.security.zone_calls.CallClient."""
    from asmh.security.wrapping import RemoteWrappingKeys
    from asmh.security.zone_calls import CallClient
    from asmh.security.zones import Credential

    class Calls(CallClient):
        def _use(self, session: Any) -> None:
            a = session.answer
            if not a.get("keys"):
                raise PolicyDenied("OWNER: the signer service does not hold the wrapping keys of data protection (tools/setup_zones.md)")
            mine = a["clients"][LIFECYCLE]
            self.session, self._address, self._credential = session, tuple(a["keys"]), Credential(a["ca_pem"], mine["cert"], mine["key"])

        def __call__(self, name: str, body: bytes) -> bytes:
            return super().__call__(name.replace("-", "_"), body)
    return RemoteWrappingKeys(Calls(session, reopen=reopen))


def deployed_keys(entry: Mapping[str, Any]) -> Any:
    """The wrapping keys of the deployment's `signer.key_files` ({name in the data-protection file: path}), or None without it. Refused
    unless they are this user's alone: another one who could read them would need no session."""
    from asmh.security.wrapping import keys_of_files
    names = ("kms_master_key_file", "kms_custodian_key_file")
    files = entry.get("key_files")
    if files is None:
        return None
    if not isinstance(files, dict) or set(files) != set(names):
        raise ValidationError(f"signer.key_files names {' and '.join(names)}")
    for path in files.values():
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise PolicyDenied(f"OWNER: {path} is not a file of the signer's user alone (tools/setup_zones.md)")
    return keys_of_files(files, master=names[0], custodian=names[1])


def _serve_until_stopped(service: Any) -> int:
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    print(json.dumps({"ready": type(service).__name__, "pid": os.getpid()}), flush=True)
    stop.wait()
    service.close()
    return 0


TRUST_FILE = Path(__file__).resolve().parents[2] / "governance" / "policies" / "asmh-trust-policy-v3.json"
START_WAIT_S = 120.0


class LocalZone:
    """The signer zone as a process of its own that this process starts, uses and ends (`--until-stdin-closes`: also when this
    process is killed). `clients`: signing identity -> the projects it signs for; with more than one, each record is signed for
    the project it names. A retired project has no key: the zone serves the others, and `ready["without_active_key"]` names it. `command`: how a module of this checkout is
    started, as (module, *arguments) -> the command line."""

    def __init__(self, state: Path, clients: Mapping[str, Sequence[str]], *, command: Any = None, cwd: Path | None = None):
        self.state, self.scopes = _private_dir(Path(state)), {k: list(v) for k, v in clients.items()}
        ready = self.state / "ready.json"
        ready.unlink(missing_ok=True)
        args = ["serve", "--state", str(self.state), "--trust-policy", str(TRUST_FILE), "--until-stdin-closes"]
        for identity, projects in self.scopes.items():
            args += ["--client", f"{identity}@{','.join(projects)}"]
        start = command or (lambda module, *a: [sys.executable, "-B", "-m", module, *a])
        with open(self.state / "zone.log", "ab") as log:
            self.proc = subprocess.Popen(start("asmh.security.signer_deploy", *args), cwd=cwd or TRUST_FILE.parents[2], stdin=subprocess.PIPE,
                                         stdout=log, stderr=log, start_new_session=True)
        try:
            until = time.monotonic() + START_WAIT_S
            while not ready.exists():
                if self.proc.poll() is not None or time.monotonic() > until:
                    raise Unavailable(f"the signer zone did not start (exit {self.proc.poll()}); its log is {self.state / 'zone.log'}")
                time.sleep(0.1)
            self.ready = json.loads(ready.read_text(encoding="utf-8"))
            if self.ready["pid"] != self.proc.pid:
                raise PolicyDenied("another process answers as this trial's signer zone")
            if len(self.ready["without_active_key"]) == sum(map(len, self.scopes.values())):
                raise PolicyDenied(f"the signer zone has no active key for {self.ready['without_active_key']}: revoked or retired")
        except BaseException:
            self.close()
            raise

    def client(self, identity: str, *, register: Any = None) -> RemoteSigner:
        doc, projects = self.ready, self.scopes[identity]
        return RemoteSigner(tuple(doc["address"]), client_dir=Path(doc["clients"][identity]), server_name=doc["server_name"],
                            identity=identity, project_id=projects[0] if len(projects) == 1 else None, register=register)

    def close(self) -> None:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=30)


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ASMH signer zone (project keys in the KMS, mTLS and Unix-socket endpoints)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--state", type=Path, required=True)
    s.add_argument("--trust-policy", type=Path, required=True)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=0)
    s.add_argument("--peer", action="append", default=[], help="UID=IDENTITY@PROJECT[,PROJECT] for the Unix socket")
    s.add_argument("--client", action="append", default=[], help="IDENTITY@PROJECT[,PROJECT]: an mTLS client cert")
    s.add_argument("--until-stdin-closes", action="store_true", help="end when standard input closes (the starter ended)")
    n = sub.add_parser("sessions")
    n.add_argument("--deployment", type=Path, default=None)
    n.add_argument("--trust-policy", type=Path, required=True)
    r = sub.add_parser("rotate")
    r.add_argument("--state", type=Path, required=True)
    r.add_argument("--project", required=True)
    r.add_argument("--identity", required=True)
    v = sub.add_parser("revoke-key")
    v.add_argument("--state", type=Path, required=True)
    v.add_argument("--project", required=True)
    v.add_argument("--identity", required=True)
    v.add_argument("--version", type=int, required=True)
    v.add_argument("--reason", required=True)
    t = sub.add_parser("retire-project")
    t.add_argument("--state", type=Path, required=True)
    t.add_argument("--project", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "sessions":
        from asmh.security import zones
        doc = zones.deployment(a.deployment or zones.DEPLOYMENT)
        mine, policy = doc["signer"], a.trust_policy.resolve()
        return _serve_until_stopped(SignerSessions(
            Path(mine["state"]), json.loads(policy.read_text()), uid=doc["runner_uid"],
            controller_uid=pwd.getpwnam(doc["controller"]["user"]).pw_uid,
            builder_uid=pwd.getpwnam(doc["builder"]["user"]).pw_uid if "builder" in doc else None, socket_path=Path(mine["socket"]),
            register=Path(mine["register"]), keys=deployed_keys(mine), extra_code={policy.relative_to(zones.SOURCE).as_posix(): policy}))
    if a.cmd == "rotate":
        print(json.dumps(keyring(a.state).rotate(a.project, a.identity), sort_keys=True))
        return 0
    if a.cmd == "revoke-key":
        print(json.dumps(keyring(a.state).revoke(a.project, a.identity, a.version, reason=a.reason), sort_keys=True))
        return 0
    if a.cmd == "retire-project":
        print(json.dumps({"retired": retire_project_keys(keyring(a.state), a.project)}))
        return 0
    peers = {}
    for p in a.peer:
        uid, _, scope = p.partition("=")
        peers[int(uid)] = scope
    dep = SignerDeployment(a.state, json.loads(a.trust_policy.read_text()), host=a.host, port=a.port, peers=peers,
                           clients=a.client)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    if a.until_stdin_closes:
        def watch() -> None:
            while os.read(0, 4096):
                pass
            stop.set()
        threading.Thread(target=watch, name="starter", daemon=True).start()
    print(json.dumps({"ready": str(a.state / "ready.json"), "address": dep.ready["address"]}), flush=True)
    stop.wait()
    dep.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
