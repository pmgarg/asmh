"""The two wrapping keys of the KMS behind one port, so that the plane need not hold them (SEC-09; owner choice A of 27 December 2026:
"The runner cannot retrieve the wrapping keys").

* The **KMS wrapping key** wraps the project keys in the KMS file. A wrapped project key names its project (AES-256-GCM, associated
  data), so nobody gets a project's key by presenting it as another project's.
* The **custodian key** seals the key copies at the custodian. The project keys inside a copy are wrapped as well, so who opens a copy
  has no project key yet.

:class:`WrappingKeys` holds both keys (a development deployment, the owner's own commands, the service). :class:`RemoteWrappingKeys` has
the same methods and holds none: it asks the service of the `asmh-signer` user (HLD section 8, "asmh-signer + KMS"), whose side is
:func:`service`. The transport is the caller's: one call, a name and bytes in, bytes out.

What the service gives a session: project keys of the session's own projects, and key copies without any readable project key. Never a
wrapping key. LIMIT: while its session is open, the runner can have the project keys of that session unwrapped, and new ones wrapped,
because the plane that encrypts the content is the runner's process."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from pathlib import Path
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, canonical_json

KEY_BYTES = 32
WRAP_V2 = b"\x02"                                        # a wrapped project key: this, a nonce, the key sealed with its project's name
WRAPPED_BYTES = 1 + 12 + KEY_BYTES + 16
LEGACY_BYTES = KEY_BYTES + 8                             # RFC 3394, from before 27 December 2026: names no project
MARK = hashlib.sha256(b"asmh-kms-master-check-v1").digest()       # what a KMS file keeps wrapped to know its wrapping key
CUSTODY_AAD = b"asmh-kms-custody-v1"
OPERATIONS = ("wrap", "unwrap", "mark", "is-mark", "seal", "open", "facts")
WRAPPED = "wrapped_kek"                                  # in a key copy: its project keys are wrapped


class NotWrapped(PolicyDenied):
    """A value that does not open under the wrapping key for the project it is presented as."""


def _aad(project: str) -> bytes:
    if not isinstance(project, str) or not project:
        raise ValidationError("a project key belongs to a named project")
    return canonical_json({"asmh": "project-key", "v": 2, "project": project})


class WrappingKeys:
    def __init__(self, master: bytes | None = None, custodian: bytes | None = None, *, facts: Callable[[], Mapping[str, Any]] | None = None):
        for name, key in (("KMS master", master), ("KMS custodian", custodian)):
            if key is not None and (not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES):
                raise ValidationError(f"the {name} key is a 32-byte AES-256 key")
        if master is not None and master == custodian:
            raise PolicyDenied("the KMS master key and the custodian key are two keys (one copy must not open both)")
        self._master, self._custodian = (None if k is None else bytes(k) for k in (master, custodian))
        self._facts = facts

    @classmethod
    def of(cls, keys: Any, *, custodian: bool = False) -> Any:
        """The port for a raw key (tests, owner's commands), or the port itself."""
        if keys is None or isinstance(keys, (bytes, bytearray)):
            return cls(custodian=keys) if custodian else cls(master=keys)
        return keys

    # ---- the KMS wrapping key
    @property
    def wraps(self) -> bool:
        return self._master is not None

    def wrap(self, project: str, key: bytes) -> bytes:
        if len(key) != KEY_BYTES:
            raise ValidationError("a project key is a 32-byte AES-256 key")
        nonce = os.urandom(12)
        return WRAP_V2 + nonce + AESGCM(self._master).encrypt(nonce, bytes(key), _aad(project))

    def unwrap(self, project: str, wrapped: bytes) -> bytes:
        if len(wrapped) != WRAPPED_BYTES or wrapped[:1] != WRAP_V2:
            raise NotWrapped("not a wrapped project key")
        try:
            return AESGCM(self._master).decrypt(wrapped[1:13], wrapped[13:], _aad(project))
        except InvalidTag:
            raise NotWrapped(f"not a key of project {project} under this wrapping key") from None

    def unwrap_legacy(self, wrapped: bytes) -> bytes:
        """A project key wrapped before the wrapping named the project. Only for the one time a KMS file is brought up to date, and
        never through the service, which could not tell whose key it gives out."""
        try:
            return aes_key_unwrap(self._master, wrapped)
        except (InvalidUnwrap, ValueError):
            raise NotWrapped("not a project key under this wrapping key") from None

    def mark(self) -> bytes:
        return aes_key_wrap(self._master, MARK)

    def is_mark(self, value: bytes) -> bool:
        try:
            return aes_key_unwrap(self._master, value) == MARK
        except (InvalidUnwrap, ValueError):
            return False

    # ---- the custodian key
    def seal(self, body: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + AESGCM(self._custodian).encrypt(nonce, body, CUSTODY_AAD)

    def open(self, sealed: bytes) -> bytes:
        try:
            return AESGCM(self._custodian).decrypt(sealed[:12], sealed[12:], CUSTODY_AAD)
        except (InvalidTag, ValueError):
            raise PolicyDenied("it does not decrypt with the custodian key") from None

    def serves(self, project: str) -> bool:
        return True

    def facts(self) -> dict[str, Any]:
        """What a deployment check asks about the keys: fingerprints, the volume and the owner of each key file. No key."""
        return dict(self._facts()) if self._facts is not None else {}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


class RemoteWrappingKeys:
    """The port of a process that holds no key. ``call(name, body) -> bytes`` reaches :func:`service`. What was unwrapped once is kept
    in this process's memory, by the wrapped value it came from: whether a key may still be used is decided by the KMS file's status."""

    wraps = True

    def __init__(self, call: Callable[[str, bytes], bytes]):
        self._call, self._lock = call, threading.Lock()
        self._unwrapped: dict[tuple[str, bytes], bytes] = {}
        self._projects: frozenset[str] | None = None

    def _ask(self, name: str, **fields: Any) -> dict[str, Any]:
        doc = json.loads(self._call(name, canonical_json(fields)))
        if not isinstance(doc, dict):
            raise Unavailable(f"the key service gave no answer to {name}")
        return doc

    def wrap(self, project: str, key: bytes) -> bytes:
        return base64.b64decode(self._ask("wrap", project=project, value=_b64(key))["value"])

    def unwrap(self, project: str, wrapped: bytes) -> bytes:
        at = (project, bytes(wrapped))
        with self._lock:
            known = self._unwrapped.get(at)
        if known is None:
            got = self._ask("unwrap", project=project, value=_b64(wrapped))
            if "not_wrapped" in got:
                raise NotWrapped(str(got["not_wrapped"]))
            known = base64.b64decode(got["value"])
            with self._lock:
                self._unwrapped[at] = known
        return known

    def unwrap_legacy(self, wrapped: bytes) -> bytes:
        raise PolicyDenied("OWNER: this KMS file is from before the key service: bring it up to date once with the key files "
                           "(tools/setup_zones.py wrapping-keys, tools/setup_zones.md section 4)")

    def mark(self) -> bytes:
        return base64.b64decode(self._ask("mark")["value"])

    def is_mark(self, value: bytes) -> bool:
        return self._ask("is-mark", value=_b64(value))["is"] is True

    def seal(self, body: bytes) -> bytes:
        return base64.b64decode(self._ask("seal", value=_b64(body))["value"])

    def open(self, sealed: bytes) -> bytes:
        return base64.b64decode(self._ask("open", value=_b64(sealed))["value"])

    def serves(self, project: str) -> bool:
        """Whether this session is for the project. The KMS file is shared by the trials of a deployment; each session has its own."""
        if self._projects is None:
            self._projects = frozenset(self.facts()["projects"])
        return project in self._projects

    def facts(self) -> dict[str, Any]:
        return self._ask("facts")


# ------------------------------------------------------------------------------------------------ the service's side
def _all_wrapped(body: bytes) -> bool:
    try:
        doc = json.loads(body)
        return doc[WRAPPED] is True and all(len(bytes.fromhex(k)) == WRAPPED_BYTES for _p, k in doc["kek"])
    except (ValueError, KeyError, TypeError):
        return False


def _request(name: str, body: bytes) -> dict[str, Any]:
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        doc = None
    if name not in OPERATIONS or not isinstance(doc, dict):
        raise ValidationError(f"the key service has no request {name[:40]!r} like this")
    return doc


def _value(doc: Mapping[str, Any]) -> bytes:
    try:
        return base64.b64decode(doc["value"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise ValidationError("the request holds no base64 value") from None


def summary(name: str, body: bytes) -> str:
    """What a request asks for, for the service's log: no key and no content."""
    try:
        _request(name, body)
    except ValidationError:
        return "a request this service does not know"
    project = project_of(name, body)
    return f"{name} {project[:64]}" if project is not None else name


def project_of(name: str, body: bytes) -> str | None:
    """The project whose keys a request asks for; None when it names none."""
    try:
        project = _request(name, body).get("project")
    except ValidationError:
        return None
    return project if isinstance(project, str) else None


def service(keys: WrappingKeys) -> Callable[..., bytes]:
    """``handle(name, body, *, projects) -> bytes`` for the process that holds the keys. `projects`: those of the caller's session. It
    raises the errors of asmh.core.api."""
    def handle(name: str, body: bytes, *, projects: frozenset[str]) -> bytes:
        doc = _request(name, body)
        if name in ("wrap", "unwrap"):
            project = doc.get("project")
            if not isinstance(project, str) or project not in projects:
                raise PolicyDenied(f"this session is not for project {str(project)[:64]}")
            try:
                out: dict[str, Any] = {"value": _b64(getattr(keys, name)(project, _value(doc)))}
            except NotWrapped as e:                      # an answer about the value; every other refusal is about the caller
                out = {"not_wrapped": str(e)}
        elif name == "mark":
            out = {"value": _b64(keys.mark())}
        elif name == "is-mark":
            out = {"is": keys.is_mark(_value(doc))}
        elif name == "seal":
            copy = _value(doc)
            if not _all_wrapped(copy):
                raise PolicyDenied("a key copy holds wrapped project keys only")
            out = {"value": _b64(keys.seal(copy))}
        elif name == "open":
            copy = keys.open(_value(doc))
            if not _all_wrapped(copy):
                raise PolicyDenied("OWNER: a key copy from before the key service holds project keys in clear: bring the copies up to date "
                                   "once with the key files (tools/setup_zones.py wrapping-keys, tools/setup_zones.md section 4)")
            out = {"value": _b64(copy)}
        else:
            out = {**keys.facts(), "projects": sorted(projects)}
        return canonical_json(out)
    return handle


def key_file_facts(paths: Mapping[str, str | os.PathLike], *, status: Callable[..., Mapping[str, Any]] | None = None,
                   read: Callable[[str | os.PathLike], bytes] = lambda path: Path(path).read_bytes()) -> dict[str, Any]:
    """The facts of the key files as their holder sees them: {name: {fingerprint, device, encrypted, reason, uid, mode}}."""
    from asmh.security.data_protection import encryption_status
    from asmh.security.key_recovery import key_fingerprint
    out = {}
    for name, path in paths.items():
        st, on = os.stat(path), (status or encryption_status)(path)
        out[name] = {"fingerprint": key_fingerprint(name, read(path)), "device": on["device"], "encrypted": bool(on["encrypted"]),
                     "reason": str(on.get("reason") or ""), "uid": st.st_uid, "mode": st.st_mode & 0o777}
    return {"keys": out}


def keys_of_files(paths: Mapping[str, str | os.PathLike], *, master: str, custodian: str, status: Callable[..., Mapping[str, Any]] | None = None
                  ) -> WrappingKeys:
    """The keys of a deployment's two files, read by the user who owns them."""
    raw = {n: Path(paths[n]).read_bytes() for n in (master, custodian)}
    return WrappingKeys(raw[master], raw[custodian], facts=lambda: key_file_facts({n: paths[n] for n in raw}, status=status))


__all__ = ["OPERATIONS", "NotWrapped", "RemoteWrappingKeys", "WrappingKeys", "key_file_facts", "keys_of_files", "service", "summary"]
