"""Project-scoped signing keys (re-review CP16-05; LLD C19.3 "KMS-backed key per project"; K3 sections 2 and 12;
NFR-SE-08, FR-RL-05).

LLD C19.3 gives each project its own KMS-backed key. K3 section 12 has evidence verification reject a record whose
signing identity is not listed for its predicate type. Both hold when every project has one key per signing identity:
the key belongs to (project, identity). The key's project scopes what it may sign, and its identity is what K3 checks.
The governance handoff records this reading, with a narrow CR draft for the owner, in case it should be read as a
single key per project.

* `ProjectKeyring` holds the keys under `keys/<project>/<identity>/v<n>/` (cosign key pairs). Each private key is
  encrypted with a password that the KMS releases only to the `signer` identity. The KMS wraps it under the
  project's own key-encryption key, so retiring a project crypto-shreds its signing keys.
  `keyring.json` is the public register: keyid, identity, project, version, status and times.
  - `rotate` makes a new ACTIVE version and RETIRES the old one: its private key file and KMS password are destroyed,
    and its public key stays in the register, so signatures made before still verify.
  - `revoke` marks a version REVOKED (key compromise): verifiers drop it, so nothing it signed verifies any more.
    A revoked ACTIVE key leaves the identity without an active key until the next rotation.
* `Principal` is an authenticated caller: one signing identity and the projects it is authorised for. Both come from
  the connection, never from the request: the mTLS certificate's SAN URIs, or the Unix peer uid mapping.
* `ProjectSigningService.sign_for(principal, payload, type, project_id)` signs only if all of these hold:
  - the identity is accepted and authorised by the active trust policy for the payload's predicate type (the same
    checks as `SigningService`);
  - `project_id` is one of the principal's projects;
  - a record that names a project (`predicate.project_id`) names this one.
  It signs with that project's ACTIVE key for that identity, and logs every decision with the project.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, documents
from asmh.security.dsse import CosignKeySigner, generate_key_pair, sign_envelope
from asmh.security.signer import SigningService, accepted_identities

PROJECT_ID = re.compile(r"^prj_[0-9A-Z]{26}\Z")
PROJECT_SAN_PREFIX = "urn:asmh:project:"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_project(project_id: str) -> str:
    if not isinstance(project_id, str) or not PROJECT_ID.match(project_id):
        raise ValidationError(f"{project_id!r} is not a project id")
    return project_id


@dataclass(frozen=True)
class Principal:
    identity: str
    projects: frozenset[str]
    session: str | None = None             # the signer service's session the caller's certificate belongs to


class ProjectKms:
    """The signer's view of the KMS for project keys: only the `signer` identity, one password per key version,
    wrapped under the project's own key-encryption key."""

    def __init__(self, kms: Any, caller: str):
        from asmh.security.signer_server import _kms_callers
        if caller not in _kms_callers():
            raise PolicyDenied(f"the KMS does not accept identity {caller!r}")
        self._kms = kms

    @staticmethod
    def _record(project: str, identity: str, version: int) -> str:
        return f"signer-key:{project}:{identity}:v{version}"

    def password(self, project: str, identity: str, version: int, *, create: bool = False) -> str:
        if identity not in accepted_identities():
            raise PolicyDenied(f"no signing key for identity {identity!r}")
        rec = self._record(_check_project(project), identity, version)
        k = self._kms.data_key(project, rec)
        if k is None:
            if not create:
                raise Unavailable(f"the KMS holds no key password for {identity} in {project} v{version}")
            k = self._kms.new_data_key(project, rec)
        return k.hex()

    def destroy(self, project: str, identity: str, version: int) -> bool:
        return self._kms.destroy(self._record(project, identity, version))


class ProjectKeyring:
    def __init__(self, directory: Path, kms: ProjectKms, *, clock: Callable[[], str] = _now):
        self.dir, self.kms, self.clock = Path(directory), kms, clock
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.register_path = self.dir / "keyring.json"
        self.retired_path = self.dir / "retired-projects.json"
        self.published_to = self.dir / "published-to"          # names the public copy of the register, for users who cannot open this one

    def retired(self, project: str) -> bool:
        """True once the project was retired: no key is ever made or used for it again."""
        return project in self._retirements()

    def _retirements(self) -> list[str]:
        """The retired projects. The list lies there from the first key on, so without it nobody knows which projects were retired."""
        if self.retired_path.exists():
            return documents.read(self.retired_path, "OWNER: the list of retired projects", shape=list, refuse=Unavailable)
        if self._entries():
            raise Unavailable(f"OWNER: the list of retired projects {self.retired_path} is gone but keys are registered: the signer's operator "
                              "restores it from a backup (or writes [] there if no project was ever retired); no key is used until then")
        return []

    def _keys_on_disk(self, project: str = "prj_*", identity: str = "*") -> list[Path]:
        """The version folders with a public key: a complete pair, or what is left of one that was retired or revoked."""
        return [p.parent for p in self.dir.glob(f"{project}/{identity}/v*/cosign.pub")]

    def _entries(self) -> list[dict[str, Any]]:
        """The register. Keys without one are a loss for the operator to repair, never "no key history" (V-XE-06): new keys would be made
        in the place of the old ones, and a revoked key's status forgotten."""
        if self.register_path.exists():
            return documents.read(self.register_path, "OWNER: the key register", shape=list, refuse=Unavailable)
        if self.retired_path.exists() or self._keys_on_disk():
            raise Unavailable(f"the key register {self.register_path} is gone but keys or retirements are there: the signer's operator "
                              "restores it from a backup; no key is made or used until then")
        return []

    @contextmanager
    def _locked(self) -> Iterator[list[dict[str, Any]]]:
        with open(self.dir / ".lock", "a") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            entries = self._entries()
            if not self.register_path.exists():                    # before the first key: from now on its absence is a loss
                self._write([])
            if not entries and not self.retired_path.exists():
                self._write_retirements([])
            before = json.dumps(entries, sort_keys=True)
            yield entries
            if json.dumps(entries, sort_keys=True) != before:
                self._write(entries)
                self._publish()

    def _write(self, entries: list[dict[str, Any]]) -> None:
        self._put(self.register_path, entries)

    def _write_retirements(self, projects: list[str]) -> None:
        self._put(self.retired_path, projects)

    @staticmethod
    def _put(path: Path, rows: list[Any]) -> None:
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w") as f:
            f.write(json.dumps(rows, indent=1, sort_keys=True))
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(path)

    def publish(self, path: Path) -> None:
        """From now on `path` is a copy of the register that every user can read, renewed with every change, also by the operator's
        commands (`rotate`, `revoke-key`)."""
        self.published_to.write_text(str(path))
        with self._locked():
            self._publish()

    def _publish(self) -> None:
        if self.published_to.exists():
            to = Path(self.published_to.read_text())
            tmp = to.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.records(), indent=1, sort_keys=True))
            os.chmod(tmp, 0o644)
            tmp.replace(to)

    def records(self) -> list[dict[str, Any]]:
        """The public key register (every version, with its status) for verifiers."""
        return self._entries()

    def _keydir(self, project: str, identity: str, version: int) -> Path:
        return self.dir / project / identity / f"v{version}"

    def _new(self, entries: list[dict[str, Any]], project: str, identity: str) -> dict[str, Any]:
        # a key that the register does not name (a crash, or an older register put back) is left where it is
        version = 1 + max([e["version"] for e in entries if (e["project_id"], e["identity"]) == (project, identity)]
                          + [int(p.name[1:]) for p in self._keys_on_disk(project, identity)], default=0)
        d = self._keydir(project, identity, version)
        if d.exists():
            shutil.rmtree(d)          # half a key pair, left by a crash: never registered, unused
        d.parent.mkdir(parents=True, exist_ok=True)
        for p in (self.dir / project, self.dir / project / identity):
            os.chmod(p, 0o700)
        signer = generate_key_pair(d, self.kms.password(project, identity, version, create=True))
        e = {"project_id": project, "identity": identity, "version": version, "keyid": signer.keyid,
             "public_key_pem": signer.public_key_pem, "status": "ACTIVE", "created_at": self.clock()}
        entries.append(e)
        return e

    def ensure(self, project: str, identity: str) -> dict[str, Any]:
        """The ACTIVE key of (project, identity). A key is created automatically only for a (project, identity) with
        no key history at all. Once any version exists, signing authority comes back only through an explicit
        `rotate` by the signer's operator (re-review CP17-04): a restart never restores it after the latest key was
        revoked or retired, and a retired project never gets a key again."""
        _check_project(project)
        if identity not in accepted_identities():
            raise PolicyDenied(f"no signing key for identity {identity!r}")
        with self._locked() as entries:
            if self.retired(project):
                raise Unavailable(f"project {project} is retired: no signing key is made for it")
            mine = [e for e in entries if (e["project_id"], e["identity"]) == (project, identity)]
            act = [e for e in mine if e["status"] == "ACTIVE"]
            if act:
                return dict(act[0])
            if mine:
                raise Unavailable(f"{identity} in {project} has no active key (latest v{max(e['version'] for e in mine)} "
                                  f"is {max(mine, key=lambda e: e['version'])['status']}): only an explicit rotation "
                                  "by the signer's operator issues a new one")
            return dict(self._new(entries, project, identity))

    def active(self, project: str, identity: str) -> tuple[CosignKeySigner, dict[str, Any]]:
        _check_project(project)
        with self._locked() as entries:
            act = [e for e in entries if (e["project_id"], e["identity"], e["status"]) == (project, identity, "ACTIVE")]
        if len(act) != 1 or self.retired(project):
            raise Unavailable(f"no active signing key for {identity} in {project}")
        e = act[0]
        d = self._keydir(project, identity, e["version"])
        signer = CosignKeySigner(d / "cosign.key", (d / "cosign.pub").read_text("ascii"),
                                 lambda: self.kms.password(project, identity, e["version"]))
        if signer.keyid != e["keyid"]:
            raise PolicyDenied(f"the key on disk for {identity} in {project} is not the registered one (fail closed)")
        return signer, e

    def _destroy_private(self, e: Mapping[str, Any]) -> None:
        d = self._keydir(e["project_id"], e["identity"], e["version"])
        if (d / "cosign.key").exists():
            (d / "cosign.key").unlink()
        self.kms.destroy(e["project_id"], e["identity"], e["version"])

    def rotate(self, project: str, identity: str) -> dict[str, Any]:
        """A new ACTIVE version. The previous ACTIVE one is RETIRED and its private key destroyed: it signs
        nothing more, and its public key still verifies what it signed before."""
        _check_project(project)
        if identity not in accepted_identities():
            raise PolicyDenied(f"no signing key for identity {identity!r}")
        old: list[dict[str, Any]] = []
        with self._locked() as entries:
            if self.retired(project):
                raise Unavailable(f"project {project} is retired: its keys are not rotated")
            for e in entries:
                if (e["project_id"], e["identity"], e["status"]) == (project, identity, "ACTIVE"):
                    e["status"], e["retired_at"] = "RETIRED", self.clock()
                    old.append(dict(e))
            new = dict(self._new(entries, project, identity))
            old += [dict(e) for e in entries if (e["project_id"], e["identity"]) == (project, identity)
                    and e["status"] != "ACTIVE" and e not in old]
        # the register (old RETIRED, new ACTIVE) is durable before the old private key is destroyed: a crash in
        # between leaves an unusable retired key's material, removed by the next rotation or retirement, never an
        # ACTIVE entry without its key
        for e in old:
            self._destroy_private(e)
        return new

    def revoke(self, project: str, identity: str, version: int, *, reason: str) -> dict[str, Any]:
        """Key compromise: the version is REVOKED and verifies nothing any more (K3 revocation KEY_COMPROMISE)."""
        if not str(reason).strip():
            raise ValidationError("a key revocation states its reason")
        with self._locked() as entries:
            hit = [e for e in entries if (e["project_id"], e["identity"], e["version"]) == (project, identity, version)]
            if not hit:
                raise ValidationError(f"no key version {version} for {identity} in {project}")
            e = hit[0]
            if e["status"] != "REVOKED":
                e["status"], e["revoked_at"], e["reason"] = "REVOKED", self.clock(), str(reason)[:300]
            out = dict(e)
        self._destroy_private(out)        # after the REVOKED status is durable (idempotent: a retry completes it)
        return out


class ProjectSigningService(SigningService):
    """See the module docstring. `sign(identity, ...)` without a project is refused: every signature is for one
    project with that project's key."""

    def __init__(self, keyring: ProjectKeyring, *, trust_policy: Mapping[str, Any],
                 on_log: Callable[[Any], None] | None = None, clock: Callable[[], datetime] | None = None):
        super().__init__({}, trust_policy=trust_policy, on_log=on_log, clock=clock)
        self.keyring = keyring

    def public_keys(self) -> list[dict[str, Any]]:
        return self.keyring.records()

    def sign(self, requester: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        self._record(requester, "REFUSED", "no_project_scope", payload_type, payload, None)
        raise PolicyDenied("the project-scoped signer signs only for an authenticated principal's project")

    def sign_for(self, principal: Principal, payload: bytes, payload_type: str, project_id: str) -> dict[str, Any]:
        who = principal.identity
        self._authorise(who, payload, payload_type)
        if project_id not in principal.projects:
            self._record(who, "REFUSED", "project_not_authorised", payload_type, payload, None, str(project_id))
            raise PolicyDenied(f"signature request from {who!r} refused: not authorised for project {project_id!r}")
        try:
            named = (json.loads(payload).get("predicate") or {}).get("project_id")
        except (ValueError, AttributeError):
            named = None
        if named is not None and named != project_id:
            self._record(who, "REFUSED", "cross_project_record", payload_type, payload, None, project_id)
            raise PolicyDenied(f"signature request from {who!r} refused: the record is for project {named!r}, the "
                               f"request for {project_id!r} (cross-project signing)")
        try:
            signer, entry = self.keyring.active(project_id, who)
        except Unavailable:
            self._record(who, "REFUSED", "no_active_key", payload_type, payload, None, project_id)
            raise
        env = sign_envelope(payload, payload_type, [signer])
        self._record(who, "SIGNED", "ok", payload_type, payload, signer.keyid, project_id, principal.session)
        return env


def project_principal(identity: str, projects: Any) -> Principal:
    if identity not in accepted_identities():
        raise ValidationError(f"{identity!r} is not a signing identity")
    ps = frozenset(_check_project(p) for p in projects)
    if not ps:
        raise ValidationError(f"{identity} is authorised for no project")
    return Principal(identity, ps)


def parse_scope(text: str) -> tuple[str, list[str]]:
    """IDENTITY@PROJECT[,PROJECT...] (CLI form of a principal's scope)."""
    ident, sep, projects = text.partition("@")
    if not sep:
        raise ValidationError(f"{text!r}: use IDENTITY@PROJECT[,PROJECT...]")
    return ident, [p for p in projects.split(",") if p]


def retire_project_keys(keyring: ProjectKeyring, project: str) -> int:
    """Project retirement (C19.4 crypto-shred): every ACTIVE key of the project is RETIRED and all its private
    material destroyed (key files and KMS passwords). The public register keeps every version, so retained evidence
    still verifies, and nothing can be signed for the project any more."""
    n = 0
    _check_project(project)
    with keyring._locked() as entries:
        done = keyring._retirements()
        if project not in done:
            keyring._write_retirements(sorted([*done, project]))
        for e in entries:
            if e["project_id"] == project and e["status"] == "ACTIVE":
                e["status"], e["retired_at"] = "RETIRED", keyring.clock()
                n += 1
        mine = [dict(e) for e in entries if e["project_id"] == project]
    for e in mine:                      # after the retirement and the RETIRED statuses are durable (retry-safe)
        keyring._destroy_private(e)
    shutil.rmtree(keyring.dir / project, ignore_errors=True)
    return n


class RemoteSigner:
    """The deployed project signer as the verification composition uses it: `EvidenceProducer(RemoteSigner(...))`
    signs each record over mTLS with the caller's client certificate (identity and authorised projects in its SAN
    URIs) for `project_id`, with that project's key. `sign(identity, ...)` refuses an identity other than the
    certificate's: the signer decides from the certificate, and this check only fails early.
    `project_id` None: each record is signed for the project it names (the lifecycle manager proves deletions of every project of a
    deployment, each with that project's own key); the signer refuses a project the certificate does not name."""

    def __init__(self, address: tuple[str, int], *, client_dir: Path | None = None, server_name: str, identity: str,
                 project_id: str | None, register: Callable[[], list[dict[str, Any]]] | None = None, credential: Any = None):
        """The client certificate from the files of `client_dir`, or a session's `credential` (asmh.security.zones.Credential)."""
        if (client_dir is None) == (credential is None):
            raise ValidationError("a client signs with the certificate of a directory or of a session")
        files = {} if client_dir is None else {k: Path(client_dir) / f for k, f in (("ca_pem", "ca.pem"), ("cert", "cert.pem"), ("key", "key.pem"))}
        self._tls = files or {"context": credential.context}
        self.address, self.server_name = tuple(address), server_name
        self.identity, self._register = identity, register
        self.project_id = None if project_id is None else _check_project(project_id)

    def sign(self, identity: str, payload: bytes, payload_type: str) -> dict[str, Any]:
        if identity != self.identity:
            raise PolicyDenied(f"this client signs as {self.identity}, not {identity}")
        from asmh.security.signer_server import sign_via_mtls
        project = self.project_id
        if project is None:
            try:
                project = _check_project(json.loads(payload)["predicate"]["project_id"])
            except (ValueError, KeyError, TypeError) as e:
                raise PolicyDenied("the record names no project it is signed for") from e
        return sign_via_mtls(self.address, payload, payload_type, server_name=self.server_name, extra={"project_id": project}, **self._tls)

    def public_keys(self) -> list[dict[str, Any]]:
        if self._register is None:
            raise Unavailable("no key register source configured for this client")
        return self._register()
