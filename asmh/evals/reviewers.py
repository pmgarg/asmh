"""Reviewer credentials, the public reviewer register and owner-confirmed review records (review 04).

Roles and people
* The technical review author (ChatGPT, the designated independent technical reviewer) writes the review. The
  authenticated signer is a credential the owner controls on a separate evaluation account. A record names both;
  the signature proves who signed, the `review_author` field says who reviewed. Neither is the builder.
* Two roles with separate credentials: RELEVANCE_REVIEWER (attests that admitted tests are relevant to the task's
  stated behaviour) and HELDOUT_TASK_AUTHOR (signs held-out task packages for Z6 ingestion). A key id is registered
  for one role only, and one role's credential cannot act for the other.
* One registered identity never holds both OWNER_APPROVER and INDEPENDENT_VERIFIER (owner decision H of 2026-12-27). Two names in the
  register do not show that two people reviewed: who did the technical review is the record's `review_author`, never the key's name.

Secrets
* A credential file holds the key. It is created with O_EXCL and mode 0600 by `provision`, and `load_credential`
  refuses a symlink, a file of another user or a file readable or writable by group or others. A secret manager can
  provide the same file (for example a tmpfs mount); there is no way to pass a key as a command-line argument or an
  environment variable value, and no function prints or returns key bytes.
* The register (governance/reviewers/register.json) is public: identity, role, key id (a SHA-256 fingerprint of the
  key), algorithm, status. Two algorithms:
  - SSH-ED25519 (owner decision 2026-12-12): the signer makes an OpenSSH Ed25519 key on their own account
    (`ssh-keygen -t ed25519`); only the public key goes in the register, so anyone, CI included, verifies with the
    register alone. Signing and verification use OpenSSH's `ssh-keygen -Y sign|verify` (SSHSIG, namespace
    SSH_NAMESPACE), so no cryptography library is added. The private key never leaves the signer's account; the
    builder only ever sees the `.pub` line.
  - HMAC-SHA256: accepted for the isolated Phase 0 environment; the verifier needs the key, so verification runs on
    the owner's evaluation account.

Records
* `prepare_record` builds an unsigned record from the evaluation registry: exact task digest, exact admitted test
  inventory, verdict, technical review author, review reference, intended signer.
* `sign_record` signs only after the owner confirms the exact record digest interactively (`confirm` returns the
  text the owner typed); the confirmation becomes part of the signed record. It refuses records for another signer
  or role, and verdicts outside VERDICTS.
* `verify_record` refuses changed tasks (digest or admitted tests differ from the current registry), unregistered or
  revoked signers, role mismatches, altered records and records without owner confirmation.

The builder (Claude) writes and tests this code with synthetic keys only; it never creates or signs a review record
on behalf of the reviewer or the owner.
"""
from __future__ import annotations

import base64
import hashlib
import hmac as _hmac_mod
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, check_expiry, check_name, documents, expired, key_counts, named_in, one_person, record_digest, screen, utc_of

RELEVANCE_REVIEWER = "RELEVANCE_REVIEWER"
HELDOUT_TASK_AUTHOR = "HELDOUT_TASK_AUTHOR"
EVALUATION_SERVICE = "EVALUATION_SERVICE"           # review 05 IR20: signs evaluation evidence for SR-23
INDEPENDENT_VERIFIER = "INDEPENDENT_VERIFIER"       # review 05 IR21: signs phase exit-obligation evidence
OWNER_APPROVER = "OWNER_APPROVER"                   # checkpoint 12 E04/E07: signs the owner's benchmark decisions
SECURITY_APPROVER = "SECURITY_APPROVER"             # CR-0079: answers the ASK approvals of the role security_approver (dependencies)
#   (protocol digest approvals, resolutions of material audit disagreements); a human, never the evaluation service
LABELLER = "LABELLER"                               # CR-0170 (proposed): a person who answers labelling sheets (S4.3.1), and signs nothing else
EXPERT = "EXPERT"                                   # CR-0170 (proposed): a person who decides on a paper's clean replay (S5.2.4), and signs nothing else
ROLES = (RELEVANCE_REVIEWER, HELDOUT_TASK_AUTHOR, EVALUATION_SERVICE, INDEPENDENT_VERIFIER, OWNER_APPROVER, SECURITY_APPROVER, LABELLER, EXPERT)
HMAC, SSH_ED25519 = "HMAC-SHA256", "SSH-ED25519"
ALGORITHMS = (HMAC, SSH_ED25519)
SSH_NAMESPACE = "asmh-review"                       # SSHSIG namespace: a signature for anything else never verifies
SSH_TIMEOUT_S = 120
VERDICTS = ("RELEVANT_ALL", "CHANGES_REQUIRED", "REJECTED")
CREDENTIAL_FORMAT = "asmh-reviewer-credential/1"
REGISTER_FORMAT = "asmh-reviewer-register/1"
RECORD_FORMAT = "asmh-review-record/1"
BUILDER_IDENTITIES = ("builder", "asmh-builder", "claude-builder", "claude")
KEY_BYTES = 32


def key_id_of(key: bytes) -> str:
    return "hmac-sha256:" + hashlib.sha256(b"asmh-reviewer-key-id\0" + key).hexdigest()[:32]


def _mac(key: bytes, body: Any) -> str:
    return _hmac_mod.new(key, record_digest(body).encode(), hashlib.sha256).hexdigest()


def _signed_bytes(body: Any) -> bytes:
    """What every algorithm signs: the RFC 8785 record digest of the body (same input as the HMAC)."""
    return record_digest(body).encode()


# ------------------------------------------------------------------ SSH Ed25519 (public-key signatures)
def _ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if exe is None:
        raise ValidationError("ssh-keygen (OpenSSH) is required for SSH-ED25519 signatures and is not installed")
    return exe


def parse_ssh_public_key(line: str) -> tuple[str, str]:
    """`ssh-ed25519 <base64> [comment]` -> (canonical 'ssh-ed25519 <base64>', key id). Only Ed25519 keys."""
    parts = line.strip().split() if isinstance(line, str) else []
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise ValidationError("public key must be an OpenSSH 'ssh-ed25519 AAAA...' line")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise ValidationError("public key is not valid base64") from None
    want = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if not blob.startswith(want) or len(blob) != len(want) + 32:
        raise ValidationError("public key blob is not an Ed25519 key")
    fp = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"ssh-ed25519 {parts[1]}", f"ssh-ed25519:SHA256:{fp}"


def ssh_sign(private_key: Path, body: Any) -> str:
    """Sign the body digest with the signer's own OpenSSH key (ssh-keygen asks for its passphrase itself)."""
    out = subprocess.run([_ssh_keygen(), "-q", "-Y", "sign", "-f", str(private_key), "-n", SSH_NAMESPACE],
                         input=_signed_bytes(body), capture_output=True, timeout=SSH_TIMEOUT_S)
    if out.returncode != 0 or b"BEGIN SSH SIGNATURE" not in out.stdout:
        raise PolicyDenied("ssh-keygen could not sign: " + out.stderr.decode(errors="replace").strip()[:200])
    return out.stdout.decode()


# Checkpoint 28 cold review D2: the run data admission is now re-verified on every tool call of a run (inside the K1
# permission window), so a signature ssh-keygen already VERIFIED is not verified again by a subprocess. The memo holds
# only positive outcomes of the pure check (this public key, this exact signed byte string, this exact signature:
# the same inputs give the same answer) under the digest of all three; who may sign (the register entry, ACTIVE, its
# role and key id) is still decided on every call by the caller (ReviewerTrust._entry). Bounded; per process.
_VERIFIED: "OrderedDict[str, bool]" = OrderedDict()
_VERIFIED_MAX = 1024
_VERIFIED_LOCK = threading.Lock()


def _verified_key(key: str, message: bytes, signature: str) -> str:
    h = hashlib.sha256()
    for part in (key.encode(), message, signature.encode()):
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h.hexdigest()


def ssh_verify(public_key: str, identity: str, body: Any, signature: str) -> bool:
    """True only if `signature` is an SSHSIG by exactly this public key over this body in SSH_NAMESPACE."""
    if not isinstance(signature, str) or "BEGIN SSH SIGNATURE" not in signature:
        return False
    key, _ = parse_ssh_public_key(public_key)
    message = _signed_bytes(body)
    memo = _verified_key(key, message, signature)
    with _VERIFIED_LOCK:
        if memo in _VERIFIED:
            _VERIFIED.move_to_end(memo)
            return True
    ok = _ssh_verify_once(key, message, signature)
    if ok:
        with _VERIFIED_LOCK:
            _VERIFIED[memo] = True
            while len(_VERIFIED) > _VERIFIED_MAX:
                _VERIFIED.popitem(last=False)
    return ok


def _ssh_verify_once(key: str, message: bytes, signature: str) -> bool:
    principal = "asmh-signer"                        # the identity is bound by the register entry, not the file
    with tempfile.TemporaryDirectory() as d:
        allowed, sig = Path(d) / "allowed_signers", Path(d) / "sig"
        allowed.write_text(f'{principal} namespaces="{SSH_NAMESPACE}" {key}\n', encoding="utf-8")
        sig.write_text(signature, encoding="utf-8")
        out = subprocess.run([_ssh_keygen(), "-Y", "verify", "-f", str(allowed), "-I", principal, "-n", SSH_NAMESPACE,
                              "-s", str(sig)], input=message, capture_output=True, timeout=SSH_TIMEOUT_S)
    return out.returncode == 0


def _check_identity(identity: str, role: str) -> None:
    check_name(identity, "identity")
    if len(identity) > 128:
        raise ValidationError("identity must be a string of at most 128 characters")
    if named_in(identity, BUILDER_IDENTITIES):
        raise PolicyDenied("a builder identity cannot hold a reviewer or author credential")
    if role in (OWNER_APPROVER, SECURITY_APPROVER, LABELLER, EXPERT) and named_in(identity, ("asmh-eval-operator", "asmh-evaluation-service")):
        raise PolicyDenied(f"the {role.lower().replace('_', ' ')} is a human, never the evaluation operator or service")
    if role not in ROLES:
        raise ValidationError(f"role must be one of {ROLES}")


# ------------------------------------------------------------------ credential files (secret)
@dataclass(frozen=True)
class LoadedCredential:
    identity: str
    role: str
    key_id: str
    algorithm: str
    _key: bytes = b""                                # HMAC only
    _ssh_key: Path | None = None                     # SSH-ED25519 only: path of the signer's own private key

    def __repr__(self) -> str:                      # never show key bytes
        return f"LoadedCredential({self.identity!r}, {self.role}, {self.key_id})"

    def sign(self, body: Any) -> str:
        """The signature over `body` with this credential's algorithm."""
        if self.algorithm == SSH_ED25519:
            return ssh_sign(self._ssh_key, body)
        return _mac(self._key, body)

    def reviewer(self):
        """A ReviewerCredential for RELEVANCE_REVIEWER signing."""
        from asmh.evals.admission import ReviewerCredential
        if self.role != RELEVANCE_REVIEWER:
            raise PolicyDenied(f"a {self.role} credential cannot sign relevance reviews")
        return ReviewerCredential(self.identity, self._key, role=self.role, key_id=self.key_id,
                                  signer=None if self.algorithm == HMAC else self.sign)

    def holdout_author(self):
        """A HoldoutAuthor for signing held-out task packages (Z6)."""
        from asmh.evals.z6 import HoldoutAuthor
        if self.role != HELDOUT_TASK_AUTHOR:
            raise PolicyDenied(f"a {self.role} credential cannot sign held-out task packages")
        return HoldoutAuthor(self.identity, self._key, signer=None if self.algorithm == HMAC else self.sign)


def provision(path: Path, identity: str, role: str, *, now: str | None = None, algorithm: str = HMAC) -> dict:
    """Create a new credential file (mode 0600, never overwritten) and return its PUBLIC register entry.
    SSH-ED25519: a NEW dedicated OpenSSH Ed25519 key (never an existing system key) is generated next to the
    credential file as `<path>.key` (+ `.key.pub`) by ssh-keygen; ssh-keygen asks for an optional passphrase."""
    _check_identity(identity, role)
    Path(path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)      # e.g. ~/.config/asmh on a new machine
    if algorithm == SSH_ED25519:
        return _provision_ssh(Path(path), identity, role, now=now)
    if algorithm != HMAC:
        raise ValidationError(f"algorithm must be one of {ALGORITHMS}")
    key = os.urandom(KEY_BYTES)
    body = {"format": CREDENTIAL_FORMAT, "identity": identity, "role": role, "algorithm": ALGORITHMS[0],
            "key_id": key_id_of(key), "key_b64": base64.b64encode(key).decode()}
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(body, f)
        f.flush()
        os.fsync(f.fileno())
    return {"identity": identity, "role": role, "algorithm": ALGORITHMS[0], "key_id": body["key_id"],
            "status": "ACTIVE", "provisioned_at": now or _now()}


def _provision_ssh(path: Path, identity: str, role: str, *, now: str | None, passphrase: str | None = None) -> dict:
    key_path = path.with_name(path.name + ".key")
    if path.exists() or key_path.exists() or Path(str(key_path) + ".pub").exists():
        raise FileExistsError(f"{path} or its key already exists (never overwritten)")
    cmd = [_ssh_keygen(), "-q", "-t", "ed25519", "-C", f"asmh {role} {identity}", "-f", str(key_path)]
    if passphrase is not None:                       # tests only; interactively ssh-keygen asks itself
        cmd += ["-N", passphrase]
    out = subprocess.run(cmd, timeout=SSH_TIMEOUT_S)
    if out.returncode != 0 or not key_path.is_file():
        raise ValidationError("ssh-keygen could not create the key")
    os.chmod(key_path, 0o600)
    entry = ssh_register_entry(Path(str(key_path) + ".pub").read_text(encoding="utf-8"), identity, role, now=now)
    body = {"format": CREDENTIAL_FORMAT, "identity": identity, "role": role, "algorithm": SSH_ED25519,
            "key_id": entry["key_id"], "ssh_private_key": key_path.name}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(body, f)
    return entry


def ssh_register_entry(public_key_line: str, identity: str, role: str, *, now: str | None = None) -> dict:
    """The PUBLIC register entry for an OpenSSH Ed25519 public key (`<key>.pub`). No secret involved."""
    _check_identity(identity, role)
    key, kid = parse_ssh_public_key(public_key_line)
    return {"identity": identity, "role": role, "algorithm": SSH_ED25519, "key_id": kid, "public_key": key,
            "status": "ACTIVE", "provisioned_at": now or _now()}


def _private_file(path: Path, what: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise ValidationError(f"{what} {path} not found") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PolicyDenied(f"{what} must be a regular file, not a link")
    if st.st_uid != os.getuid():
        raise PolicyDenied(f"{what} belongs to another user")
    if st.st_mode & 0o077:
        raise PolicyDenied(f"{what} is readable or writable by group or others (chmod 600)")


def load_ssh_credential(private_key: Path, identity: str, role: str) -> LoadedCredential:
    """The signer's own OpenSSH Ed25519 key: the private file must be private to the current user; its key id comes
    from the matching `.pub` file. The private key is never read by this process (ssh-keygen reads it to sign)."""
    _check_identity(identity, role)
    private_key = Path(private_key)
    _private_file(private_key, "private key file")
    pub = private_key.with_name(private_key.name + ".pub")
    if not pub.is_file():
        raise ValidationError(f"public key {pub} not found next to the private key")
    _, kid = parse_ssh_public_key(pub.read_text(encoding="utf-8"))
    return LoadedCredential(identity, role, kid, SSH_ED25519, b"", private_key)


def load_credential(path: Path) -> LoadedCredential:
    """Read a credential file, refusing anything that is not a private regular file of the current user."""
    path = Path(path)
    _private_file(path, "credential file")
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
        if body.get("algorithm") == SSH_ED25519 and body.get("format") == CREDENTIAL_FORMAT:
            name = body["ssh_private_key"]
            if not isinstance(name, str) or "/" in name or name in (".", ".."):
                raise ValidationError("ssh_private_key must name a file next to the credential")
            c = load_ssh_credential(path.with_name(name), body["identity"], body["role"])
            if c.key_id != body["key_id"]:
                raise ValidationError("credential key id does not match its public key")
            return c
        key = base64.b64decode(body["key_b64"], validate=True)
        ident, role, alg, kid = body["identity"], body["role"], body["algorithm"], body["key_id"]
    except OSError as e:
        raise ValidationError(f"credential file cannot be read ({type(e).__name__})") from None
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValidationError("credential file is malformed") from None
    if body.get("format") != CREDENTIAL_FORMAT or alg != HMAC:
        raise ValidationError("credential file has an unknown format or algorithm")
    _check_identity(ident, role)
    if len(key) < KEY_BYTES or key_id_of(key) != kid:
        raise ValidationError("credential key is too short or does not match its key id")
    return LoadedCredential(ident, role, kid, alg, key)


# ------------------------------------------------------------------ public register
class ReviewerRegister:
    """Public list of signer identities, roles, key ids, their status (ACTIVE or REVOKED) and, where given, their `expires_at`. No secrets."""

    def __init__(self, entries: list[Mapping[str, Any]]):
        seen: dict[str, str] = {}
        self.entries = []
        for e in entries:
            e = dict(e)
            _check_identity(e.get("identity"), e.get("role"))
            if "person" in e:                                  # the human who holds the key, by the owner's statement (CR-0091)
                check_name(e["person"], f"register entry {e.get('key_id')}: person")
            if e.get("algorithm") not in ALGORITHMS or e.get("status") not in ("ACTIVE", "REVOKED"):
                raise ValidationError(f"register entry {e.get('key_id')}: unknown algorithm or status")
            check_expiry(e)
            kid = e.get("key_id")
            if e["algorithm"] == SSH_ED25519:
                key, want = parse_ssh_public_key(e.get("public_key", ""))
                if kid != want or e["public_key"] != key:
                    raise ValidationError(f"register entry {kid}: key id is not the fingerprint of its public key")
            elif not isinstance(kid, str) or not kid.startswith("hmac-sha256:") or "public_key" in e:
                raise ValidationError("register entry has no valid key id")
            if kid in seen:
                raise ValidationError(f"key id {kid} registered twice (one key, one identity, one role)")
            seen[kid] = e["role"]
            self.entries.append(e)
        for role in ROLES:
            active = [one_person(e["identity"]) for e in self.entries if e["role"] == role and e["status"] == "ACTIVE"]
            if len(active) != len(set(active)):
                raise ValidationError(f"an identity has two ACTIVE {role} keys; revoke the old one first")
        def holders(role):
            return {one_person(e["identity"]) for e in self.entries if e["role"] == role and e["status"] == "ACTIVE"}
        both = (holders(RELEVANCE_REVIEWER) & holders(HELDOUT_TASK_AUTHOR)) | \
            (holders(INDEPENDENT_VERIFIER) & (holders(HELDOUT_TASK_AUTHOR) | holders(EVALUATION_SERVICE))) | \
            (holders(OWNER_APPROVER) & (holders(EVALUATION_SERVICE) | holders(INDEPENDENT_VERIFIER))) | \
            (holders(SECURITY_APPROVER) & (holders(OWNER_APPROVER) | holders(EVALUATION_SERVICE))) | \
            ((holders(LABELLER) | holders(EXPERT)) & holders(EVALUATION_SERVICE))
        if both:
            raise ValidationError(f"the same identity holds conflicting roles {sorted(both)}: the held-out task author "
                                  "and the relevance reviewer, and the independent verifier and the author or the "
                                  "evaluation service, and the owner approver and the evaluation service or the "
                                  "independent verifier, and the security approver and the owner approver or the evaluation service, "
                                  "and a labeller or an expert and the evaluation service, must be separate signers")

    @classmethod
    def load(cls, path: Path) -> "ReviewerRegister":
        body = documents.read(path, "the reviewer register")
        if body.get("format") != REGISTER_FORMAT or not isinstance(body.get("entries"), list):
            raise ValidationError("not a reviewer register")
        return cls(body["entries"])

    def dump(self) -> dict:
        return {"format": REGISTER_FORMAT, "entries": self.entries}

    def find(self, identity: str | None, role: str, key_id: str | None = None) -> Mapping[str, Any] | None:
        for e in self.entries:
            if e["identity"] == identity and e["role"] == role and (key_id is None or e["key_id"] == key_id):
                return e
        return None

    def active(self, identity: str | None, role: str) -> Mapping[str, Any] | None:
        for e in self.entries:
            if e["identity"] == identity and e["role"] == role and key_counts(e):
                return e
        return None

    def security_approver_problem(self, identity: str) -> str | None:
        """CR-0079: why a SECURITY_APPROVER key of ``identity`` answers nothing: the register has to show, by the entries' ``person``, that
        somebody else than any owner holds it. A key of an owner that has ended still says who the owner is (V-WDD-05). None: it does."""
        from asmh.verify.api import person_of
        mine = [e for e in self.entries if e["role"] == SECURITY_APPROVER and key_counts(e) and e["identity"] == identity]
        owners = [e for e in self.entries if e["role"] == OWNER_APPROVER]
        if not mine:
            return f"{identity} has no SECURITY_APPROVER key that counts now"
        if not owners:
            return "the reviewer register names no owner, so it does not show that somebody else holds this key"
        for e in (*mine, *owners):
            if not person_of(e):
                return f"the reviewer register does not say which person holds the key of {e['identity']} (the owner adds 'person' to the entry)"
        if {person_of(e) for e in mine} & {person_of(e) for e in owners}:
            return f"{identity} is the person who holds the owner's key"
        return None

    def revoke(self, key_id: str, reason: str, *, now: str | None = None) -> "ReviewerRegister":
        if not reason:
            raise ValidationError("a revocation states its reason")
        out, hit = [], False
        for e in self.entries:
            if e["key_id"] == key_id:
                hit = True
                e = {**e, "status": "REVOKED", "revoked_at": now or _now(), "revocation_reason": reason}
            out.append(e)
        if not hit:
            raise ValidationError(f"key id {key_id} is not registered")
        return ReviewerRegister(out)

    def add(self, entry: Mapping[str, Any]) -> "ReviewerRegister":
        return ReviewerRegister([*self.entries, dict(entry)])


class ReviewerTrust:
    """What a verifier holds: the public register plus the HMAC keys it was given (by key id) on the owner's
    evaluation account. A key only counts while its register entry is ACTIVE, and not expired, for the same identity and role."""

    def __init__(self, register: ReviewerRegister, credentials: list[LoadedCredential] = ()):
        self.register = register
        self._keys: dict[str, LoadedCredential] = {}
        for c in credentials:
            e = register.find(c.identity, c.role, c.key_id)
            if e is None:
                raise PolicyDenied(f"credential {c.key_id} of {c.identity!r} ({c.role}) is not in the register")
            self._keys[c.key_id] = c

    def active(self, identity: str | None, role: str):
        return self.register.active(identity, role)

    def is_current(self, identity: str, role: str, key_id: str) -> bool:
        """Whether this key is, now, an ACTIVE register entry for this identity and role (current authority of an
        already verified record, re-review CP15-03)."""
        e = self.register.find(identity, role, key_id)
        return e is not None and key_counts(e)

    def _entry(self, identity: str, role: str, key_id: str) -> Mapping[str, Any]:
        e = self.register.find(identity, role, key_id)
        if e is None:
            raise PolicyDenied(f"signer {identity!r} with key {key_id or '(none)'} is not registered as {role}")
        if e["status"] != "ACTIVE":
            raise PolicyDenied(f"credential {key_id} of {identity!r} is revoked")
        if expired(e):
            raise PolicyDenied(f"credential {key_id} of {identity!r} expired on {e['expires_at']}")
        return e

    def verify(self, identity: str, role: str, key_id: str, body: Any, signature: Any, what: str) -> None:
        """The one signature check for every record kind: ACTIVE register entry for this identity, role and key id,
        then the entry's algorithm (SSH-ED25519 from the register alone; HMAC with a key this verifier holds)."""
        e = self._entry(identity, role, key_id)
        if e["algorithm"] == SSH_ED25519:
            ok = ssh_verify(e["public_key"], identity, body, signature)
        else:
            ok = isinstance(signature, str) and _hmac_mod.compare_digest(signature,
                                                                         _mac(self.key_for(identity, role, key_id),
                                                                              body))
        if not ok:
            raise PolicyDenied(f"{what} signature invalid")

    def key_for(self, identity: str, role: str, key_id: str) -> bytes:
        e = self._entry(identity, role, key_id)
        if e["algorithm"] != HMAC:
            raise PolicyDenied(f"{key_id} is a public-key ({e['algorithm']}) signer: verify with the register")
        c = self._keys.get(key_id)
        if c is None:
            raise PolicyDenied(f"verifier holds no key for {key_id}")
        return c._key

    def author_verifier(self):
        """For Z6Ingestor: verify(author, body, signature) against the author's ACTIVE register entry (any
        algorithm); raises PolicyDenied when the author is not an active HELDOUT_TASK_AUTHOR."""
        def verify(author: str, body: Any, signature: Any) -> None:
            e = self.active(author, HELDOUT_TASK_AUTHOR)
            if e is None:
                raise PolicyDenied(f"author {author!r} is not a registered holdout author")
            self.verify(author, HELDOUT_TASK_AUTHOR, e["key_id"], body, signature, "package")
        return verify

    def author_keys(self) -> dict[str, bytes]:
        """Keys of ACTIVE held-out task authors, for Z6Ingestor(author_keys=...)."""
        return {c.identity: c._key for c in self._keys.values()
                if c.role == HELDOUT_TASK_AUTHOR and self.active(c.identity, HELDOUT_TASK_AUTHOR)
                and self.active(c.identity, HELDOUT_TASK_AUTHOR)["key_id"] == c.key_id}


# ------------------------------------------------------------------ review records
def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _registry_entry(registry: Mapping[str, Any], task_id: str) -> Mapping[str, Any]:
    for e in registry.get("tasks", []):
        if e.get("task_id") == task_id:
            return e
    raise ValidationError(f"task {task_id} is not in the evaluation registry")


def prepare_record(registry: Mapping[str, Any], task_id: str, *, verdict: str, review_author: str, review_ref: str,
                   signer_identity: str, signer_key_id: str, notes: str = "") -> dict:
    """Unsigned review record bound to the task's current digest and exact admitted test inventory."""
    if verdict not in VERDICTS:
        raise ValidationError(f"verdict must be one of {VERDICTS}")
    if not review_author or named_in(review_author, BUILDER_IDENTITIES):
        raise PolicyDenied("the technical review author must be named and must not be the builder")
    if not review_ref:
        raise ValidationError("review_ref (digest or location of the review text) is required")
    _check_identity(signer_identity, RELEVANCE_REVIEWER)
    e = _registry_entry(registry, task_id)
    return {"format": RECORD_FORMAT, "kind": "RELEVANCE_REVIEW", "task_id": task_id,
            "task_digest": e["task_digest"], "admitted_tests": sorted(e["admitted_tests"]), "verdict": verdict,
            "review_author": review_author, "review_ref": review_ref, "notes": notes,
            "signer": {"identity": signer_identity, "role": RELEVANCE_REVIEWER, "key_id": signer_key_id},
            "owner_confirmation": None}


def record_body_digest(record: Mapping[str, Any]) -> str:
    """Digest the owner confirms: the record without confirmation and signature."""
    return record_digest({k: v for k, v in record.items() if k not in ("owner_confirmation", "attestation")})


def confirmation_phrase(record: Mapping[str, Any]) -> str:
    return "SIGN " + record_body_digest(record).split(":", 1)[1][:16]


def sign_record(record: Mapping[str, Any], credential: LoadedCredential, confirm: Callable[[str], str],
                *, now: str | None = None) -> dict:
    """Sign a review record after the owner types the exact confirmation phrase for its digest."""
    if record.get("format") != RECORD_FORMAT or record.get("kind") != "RELEVANCE_REVIEW":
        raise ValidationError("not a review record")
    if record.get("owner_confirmation") is not None or record.get("attestation") is not None:
        raise PolicyDenied("record is already confirmed or signed")
    if record.get("verdict") not in VERDICTS:
        raise ValidationError(f"verdict must be one of {VERDICTS}")
    s = record.get("signer") or {}
    if (s.get("identity"), s.get("role"), s.get("key_id")) != (credential.identity, credential.role,
                                                               credential.key_id):
        raise PolicyDenied("record names another signer, role or key: not authorised for this credential")
    body_digest = record_body_digest(record)
    phrase = confirmation_phrase(record)
    shown = screen.marked(record)                                            # what is signed stays as it is
    summary = (f"Task {shown['task_id']}\nTask digest {shown['task_digest']}\n"
               f"Admitted tests ({len(shown['admitted_tests'])}):\n  " + "\n  ".join(shown["admitted_tests"]) +
               f"\nVerdict {shown['verdict']}\nTechnical review author {shown['review_author']}\n"
               f"Review reference {shown['review_ref']}\nSigner {credential.identity} ({credential.role}, "
               f"{credential.key_id})\nRecord digest {body_digest}\n\nType exactly: {phrase}\n")
    typed = confirm(summary)
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("owner did not confirm this exact record; nothing signed")
    out = {**record, "owner_confirmation": {"confirmed": True, "method": "interactive", "phrase": phrase,
                                            "record_body_digest": body_digest, "confirmed_at": now or _now()}}
    if credential.role != RELEVANCE_REVIEWER:
        raise PolicyDenied(f"a {credential.role} credential cannot sign relevance reviews")
    att = credential.reviewer().attest(record["task_digest"], tuple(record["admitted_tests"]),
                                       verdict=record["verdict"], review_author=record["review_author"],
                                       record_digest=record_digest({k: v for k, v in out.items()
                                                                    if k != "attestation"}))
    out["attestation"] = {"task_digest": att.task_digest, "tests": list(att.tests), "reviewer": att.reviewer,
                          "verdict": att.verdict, "signature": att.signature, "role": att.role,
                          "key_id": att.key_id, "review_author": att.review_author,
                          "record_digest": att.record_digest}
    return out


def attestation_of(record: Mapping[str, Any]):
    from asmh.evals.admission import ReviewAttestation
    a = record.get("attestation")
    if not isinstance(a, Mapping):
        raise PolicyDenied("record is not signed")
    try:
        return ReviewAttestation(a["task_digest"], tuple(a["tests"]), a["reviewer"], a["verdict"], a["signature"],
                                 a["role"], a["key_id"], a["review_author"], a["record_digest"])
    except (KeyError, TypeError):
        raise ValidationError("record attestation is malformed") from None


def verify_record(record: Mapping[str, Any], registry: Mapping[str, Any], trust: ReviewerTrust):
    """Verify a signed record against the CURRENT registry and register; returns its ReviewAttestation."""
    att = attestation_of(record)
    if record.get("format") != RECORD_FORMAT or record.get("kind") != "RELEVANCE_REVIEW" or att.role != RELEVANCE_REVIEWER:
        raise PolicyDenied(f"not a relevance review signed as {RELEVANCE_REVIEWER} (P0B-06)")
    oc = record.get("owner_confirmation")
    if not isinstance(oc, Mapping) or oc.get("confirmed") is not True \
            or oc.get("record_body_digest") != record_body_digest(record) \
            or oc.get("phrase") != confirmation_phrase(record):
        raise PolicyDenied("record has no valid owner confirmation for its exact content")
    if att.record_digest != record_digest({k: v for k, v in record.items() if k != "attestation"}):
        raise PolicyDenied("record was altered after signing")
    s = record.get("signer") or {}
    if (att.reviewer, att.role, att.key_id) != (s.get("identity"), s.get("role"), s.get("key_id")) \
            or att.review_author != record.get("review_author") or att.verdict != record.get("verdict"):
        raise PolicyDenied("attestation does not match the record's signer, author or verdict")
    trust.verify(att.reviewer, att.role, att.key_id, att.body(), att.signature, "record")
    e = _registry_entry(registry, record["task_id"])
    if e["task_digest"] != att.task_digest or sorted(e["admitted_tests"]) != sorted(att.tests) \
            or att.task_digest != record.get("task_digest") or sorted(att.tests) != record.get("admitted_tests"):
        raise PolicyDenied(f"task {record['task_id']} changed since review (digest or admitted tests differ)")
    return att


# ------------------------------------------------------------------ phase exit evidence (review 05 IR21)
EVIDENCE_FORMAT = "asmh-exit-evidence/2"   # /2: the owner confirmation and verification time are signed (IR21)
MAX_CLOCK_SKEW = timedelta(minutes=5)


def candidate_ref(commit: str, tree: str) -> str:
    """The exact integrated candidate an exit decision is about: a git commit and its tree."""
    if not (isinstance(commit, str) and len(commit) == 40 and isinstance(tree, str) and len(tree) == 40):
        raise ValidationError("candidate is a 40-hex commit and a 40-hex tree")
    return f"git:{commit}:{tree}"


# The checks a candidate needs, by the exact names GitHub reports (tools/check_repo_controls.py holds the same list for the
# branch protection; a test compares the two).
REQUIRED_CHECKS = ("baseline-integrity", "python", "eval-corpus", "formal", "ajv-differential", "contract-validator",
                   *(f"contract-validator-full ({i})" for i in range(8)))


def observation_problems(candidate: Any, observations: Any) -> list[str]:
    """P0EV-06: why these observations cannot support a PASS of `candidate` (empty: they can). Every required check
    (REQUIRED_CHECKS) succeeded at the candidate's exact commit (V-IA-02: an absent one is named); every CI check run named is
    of that commit and succeeded or was skipped (V-IA-01: GitHub reports the jobs a pull request's push run skips under their
    unevaluated names, so no name is looked for: with every required check green a skipped job hides nothing); every runner run
    named succeeded (it may be of another commit: the signer is shown which)."""
    commit = str(candidate).split(":")[1] if str(candidate).startswith("git:") and str(candidate).count(":") == 2 else None
    obs = [o for o in observations or [] if isinstance(o, Mapping)]
    ci = [o for o in obs if o.get("kind") == "ci_check_run"]
    green = {o.get("name") for o in ci if o.get("head_sha") == commit and o.get("conclusion") == "success"}
    missing = [n for n in REQUIRED_CHECKS if n not in green]
    out = []
    if not commit or not green:
        out.append("no successful CI check run at the candidate's commit")
    elif missing:
        out.append(f"required CI checks without a success at the candidate's commit: {', '.join(missing)}")
    if len(obs) != len(observations or []):
        out.append("an observation is not a record")
    for o in ci:
        name = str(o.get("name"))
        if o.get("head_sha") != commit:
            out.append(f"CI check {name} is of commit {str(o.get('head_sha'))[:12]}, not the candidate's")
        elif o.get("conclusion") not in ("success", "skipped"):
            out.append(f"CI check {name}: {o.get('conclusion')}")
    out += [f"runner run {o.get('id')} ({o.get('name')}): {o.get('conclusion')}" for o in obs
            if o.get("kind") == "runner_run" and o.get("conclusion") != "success"]
    return out


def _observation_lines(candidate: Any, observations: Iterable[Mapping[str, Any]]) -> str:
    """Each observation as the signer sees it: what it is, its result, and whether it is of the candidate's commit."""
    commit = (str(candidate).split(":") + [""])[1]
    return "".join(f"  {o.get('kind')} {o.get('name')} {o.get('id') or ''}: {o.get('conclusion')} at "
                   f"{str(o.get('head_sha'))[:12]}{'' if o.get('head_sha') == commit else ' (ANOTHER COMMIT)'}\n"
                   for o in observations)


def prepare_evidence(*, ref: str, obligation_id: str, candidate: str, outcome: str, observations: list[Mapping],
                     verifier: LoadedCredential | Mapping[str, str], rationale: str) -> dict:
    """An unsigned exit-evidence record: what the independent verifier checked (actual CI jobs / runner runs at the
    exact candidate, artefact hashes) and the outcome. Signing is a separate, owner-confirmed step."""
    if outcome not in ("PASS", "FAIL"):
        raise ValidationError("outcome is PASS or FAIL")
    if not observations:
        raise ValidationError("evidence names the job records it relies on")
    if outcome == "PASS" and (why := observation_problems(candidate, observations)):
        raise ValidationError(f"the observations do not support a PASS: {'; '.join(why)}")
    v = verifier if isinstance(verifier, Mapping) else {"identity": verifier.identity, "role": verifier.role,
                                                        "key_id": verifier.key_id}
    return {"format": EVIDENCE_FORMAT, "ref": ref, "obligation_id": obligation_id, "candidate": candidate,
            "outcome": outcome, "observations": [dict(o) for o in observations], "rationale": rationale,
            "signer": dict(v), "owner_confirmation": None, "signature": None}


def _evidence_body(record: Mapping[str, Any]) -> dict:
    """What the owner confirms: the record without confirmation and signature."""
    return {k: v for k, v in record.items() if k not in ("owner_confirmation", "signature")}


def _evidence_signed_payload(record: Mapping[str, Any]) -> dict:
    """What the verifier signs: the body AND the owner confirmation, including confirmed_at, which is the
    verification time used for freshness. Nothing a resolver reads is outside the signature."""
    return {k: v for k, v in record.items() if k != "signature"}


def _evidence_phrase(body: Mapping[str, Any]) -> str:
    return "SIGN " + record_digest(body).split(":", 1)[1][:16]


def sign_evidence(record: Mapping[str, Any], credential: LoadedCredential, confirm: Callable[[str], str],
                  *, now: str | None = None) -> dict:
    """Run on the verifier's own account with the INDEPENDENT_VERIFIER credential, after the owner types the exact
    confirmation phrase for this record's digest. The builder never holds this credential."""
    if record.get("format") != EVIDENCE_FORMAT or record.get("signature") is not None:
        raise ValidationError("not an unsigned exit-evidence record")
    if credential.role != INDEPENDENT_VERIFIER:
        raise PolicyDenied(f"a {credential.role} credential cannot sign exit evidence")
    s = record.get("signer") or {}
    if (s.get("identity"), s.get("role"), s.get("key_id")) != (credential.identity, credential.role,
                                                               credential.key_id):
        raise PolicyDenied("record names another signer, role or key")
    if record.get("owner_confirmation") is not None:
        raise ValidationError("not an unsigned exit-evidence record")
    if record.get("outcome") == "PASS" and (why := observation_problems(record.get("candidate"),
                                                                        record.get("observations"))):
        raise PolicyDenied(f"the observations do not support a PASS; nothing signed: {'; '.join(why)}")
    body = _evidence_body(record)
    phrase = _evidence_phrase(body)
    confirmed_at = now or _now()
    if utc_of(confirmed_at) is None:
        raise ValidationError("confirmed_at must be a UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    shown = screen.marked(record)                                            # what is signed stays as it is
    typed = confirm(f"Obligation {shown['obligation_id']} {shown['outcome']}\nCandidate {shown['candidate']}\n"
                    f"Observations ({len(shown['observations'])}):\n"
                    f"{_observation_lines(shown['candidate'], shown['observations'])}Record digest {record_digest(body)}\n\n"
                    f"Type exactly: {phrase}\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("owner did not confirm this exact record; nothing signed")
    out = {**record, "owner_confirmation": {"confirmed": True, "phrase": phrase,
                                            "record_body_digest": record_digest(body),
                                            "confirmed_at": confirmed_at}, "signature": None}
    return {**out, "signature": credential.sign(_evidence_signed_payload(out))}


class SignedEvidenceResolver:
    """A trusted EvidenceResolver for phase_exit_decision: resolves a ref to a record signed by an ACTIVE
    INDEPENDENT_VERIFIER key of the register (keys held by the verifier on the owner's evaluation account).
    Anything unsigned, unknown, revoked, mis-roled or tampered resolves as untrusted. P0EV-06: two different records
    under one ref are refused (neither may stand in for the other), and `trusted_failures` names every trusted FAIL."""

    def __init__(self, trust: ReviewerTrust, records: Iterable[Mapping[str, Any]], *,
                 now: datetime | None = None):
        self.trust = trust
        self.records: dict[Any, Mapping[str, Any]] = {}
        for r in records:
            if self.records.setdefault(r.get("ref"), r) != r:
                raise ValidationError(f"two different evidence records have the ref {r.get('ref')!r}")
        self.now = now

    def trusted_failures(self, obligation_id: str, candidate_digest: str) -> list[str]:
        """The refs of every trusted FAIL of this obligation at this candidate, whatever the exit report cites."""
        got = [self.resolve(ref) for ref in self.records]
        return sorted(str(e.ref) for e in got if e.trusted and e.outcome == "FAIL"
                      and e.obligation_id == obligation_id and e.candidate_digest == candidate_digest)

    def resolve(self, ref: str):
        from asmh.evals.exit_report import EvidenceRecord
        r = self.records.get(ref)
        if r is None:
            return None
        s = r.get("signer") or {}
        oc = r.get("owner_confirmation")
        oc = oc if isinstance(oc, Mapping) else {}
        verified_at = utc_of(oc.get("confirmed_at"))
        now = self.now or datetime.now(timezone.utc)
        trusted = False
        try:
            body = _evidence_body(r)
            self.trust.verify(s.get("identity"), INDEPENDENT_VERIFIER, s.get("key_id"),
                              _evidence_signed_payload(r), r.get("signature"), "exit evidence")
            trusted = (r.get("format") == EVIDENCE_FORMAT and s.get("role") == INDEPENDENT_VERIFIER
                       and isinstance(r.get("signature"), str)
                       and oc.get("confirmed") is True
                       and oc.get("record_body_digest") == record_digest(body)
                       and oc.get("phrase") == _evidence_phrase(body)
                       and verified_at is not None and verified_at <= now + MAX_CLOCK_SKEW)
        except PolicyDenied:
            trusted = False
        # An untrusted record keeps the epoch so it can never look fresh; a trusted one carries the SIGNED time.
        at = verified_at if (trusted and verified_at is not None) else datetime(1970, 1, 1, tzinfo=timezone.utc)
        return EvidenceRecord(ref=ref, obligation_id=r.get("obligation_id"), candidate_digest=r.get("candidate"),
                              outcome=r.get("outcome"), verified_at=at, verifier=s.get("identity"), trusted=trusted,
                              problems=tuple(observation_problems(r.get("candidate"), r.get("observations")))
                              if r.get("outcome") == "PASS" else ())
