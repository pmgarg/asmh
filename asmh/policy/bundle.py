"""Signed, versioned policy bundle registry (S1.4.2; FR-POL-04, FR-POL-09; LLD C04.2; K6 sections 4 and 6).

A bundle directory holds exactly: ``.manifest``, ``bundle.json`` (name, version, serial, packages, mandatory),
``data.json``, ``policy/*.rego``, ``tests/*_test.rego``, ``examples/*.json`` and ``signatures/bundle.dsse.json``.
Anything else (an extra file, a symlink, a device) refuses the bundle.

Load (all or nothing; the previously active bundle stays active on any failure):
 1. copy the directory into a private (0700) work directory and work only on the copy (no check-then-use race);
 2. structural checks; the 11 K6 packages (C04.2) and the bundle's own `mandatory` list must be present, and every
    package that an earlier active bundle marked mandatory must still be present and still marked (K6 section 6);
 3. the digest (RFC 8785 canonical JSON of every file's SHA-256, signature excluded) must equal the in-toto subject of
    the DSSE statement; the statement must be signed by its AUTHOR and by a different human REVIEWER holding role
    `security_approver`, both keys taken from the trust register (FR-POL-04 "changeable only by a reviewed human
    change"; K6 section 6 "POLICY_CHANGE approval by a security approver");
 4. ``opa check`` and ``opa test`` (embedded Rego tests) must pass (FR-POL-09; P26 R11);
 5. a decision point is started on the copy and every decision example must give its expected decision and reason;
 6. the serial must exceed the active bundle's serial (no downgrade or replay); the same digest reloads idempotently.
Only then is the new decision point swapped in. The active bundle's ``{version, digest}`` is what the engine stamps on
every decision, and what run and evidence records carry (FR-POL-04).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import ValidationError, bytes_digest, check_expiry, documents, key_counts, named_in, record_digest
from asmh.policy.pdp import OpaServer, PdpError, opa_run
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, CosignKeySigner, add_signature, sign_envelope, verify_envelope
from asmh.core.api import workdirs

SIGNATURE = "signatures/bundle.dsse.json"
PREDICATE_TYPE = "https://asmh.local/attestations/policy-bundle/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
REQUIRED_PACKAGES = ("asmh.main", "asmh.tools", "asmh.network", "asmh.deps", "asmh.merge", "asmh.deploy", "asmh.spend",
                     "asmh.memory", "asmh.creds", "asmh.proposals", "asmh.autonomy")
SECURITY_APPROVER = "security_approver"
_ALLOWED = (re.compile(r"^\.manifest\Z"), re.compile(r"^bundle\.json\Z"), re.compile(r"^data\.json\Z"),
            re.compile(r"^policy/[a-z0-9_]+\.rego\Z"), re.compile(r"^tests/[a-z0-9_]+_test\.rego\Z"),
            re.compile(r"^examples/[a-z0-9_-]+\.json\Z"))
_PACKAGE = re.compile(r"^package\s+([a-z0-9_.]+)\s*$", re.M)


class BundleRefused(ValidationError):
    title = "Policy bundle refused"


# ---------------------------------------------------------------------------------------------------- bundle content
def read_bundle_files(root: Path) -> dict[str, bytes]:
    """Every file of the bundle except the signature, keyed by POSIX relative path. Refuses links and extra files."""
    root = Path(root)
    if not root.is_dir() or root.is_symlink():
        raise BundleRefused(f"{root} is not a bundle directory")
    out: dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            p = Path(dirpath, name)
            rel = p.relative_to(root).as_posix()
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                raise BundleRefused(f"bundle contains a symbolic link: {rel}")
            if stat.S_ISDIR(st.st_mode):
                if rel not in ("policy", "tests", "examples", "signatures"):
                    raise BundleRefused(f"unexpected directory in bundle: {rel}")
                continue
            if not stat.S_ISREG(st.st_mode):
                raise BundleRefused(f"bundle contains a non-regular file: {rel}")
            if rel == SIGNATURE:
                continue
            if not any(r.match(rel) for r in _ALLOWED):
                raise BundleRefused(f"unexpected file in bundle: {rel}")
            out[rel] = p.read_bytes()
    for need in (".manifest", "bundle.json", "data.json"):
        if need not in out:
            raise BundleRefused(f"bundle is missing {need}")
    return out


def bundle_digest(files: Mapping[str, bytes]) -> str:
    return record_digest({"files": {rel: bytes_digest(b) for rel, b in sorted(files.items())}})


def _json(files: Mapping[str, bytes], rel: str) -> Any:
    try:
        return json.loads(files[rel])
    except (KeyError, ValueError) as e:
        raise BundleRefused(f"{rel} is missing or not JSON") from e


def bundle_meta(files: Mapping[str, bytes]) -> dict[str, Any]:
    meta, manifest = _json(files, "bundle.json"), _json(files, ".manifest")
    if not isinstance(meta, dict):
        raise BundleRefused("bundle.json is not an object")
    for k, t in (("name", str), ("version", str), ("serial", int), ("packages", list), ("mandatory", list)):
        if not isinstance(meta.get(k), t) or isinstance(meta.get(k), bool):
            raise BundleRefused(f"bundle.json field {k} missing or not {t.__name__}")
    if not isinstance(manifest, dict) or manifest.get("revision") != meta["version"]:
        raise BundleRefused(".manifest revision must equal bundle.json version")
    declared = set(meta["packages"])
    found = set()
    for rel, b in files.items():
        if rel.startswith("policy/"):
            found.update(_PACKAGE.findall(b.decode("utf-8", "replace")))
    if found != declared:
        raise BundleRefused(f"packages in policy/ {sorted(found)} differ from bundle.json {sorted(declared)}")
    missing = [p for p in REQUIRED_PACKAGES if p not in declared]
    if missing:
        raise BundleRefused(f"bundle lacks required K6 packages {missing}")
    if not set(meta["mandatory"]) <= declared:
        raise BundleRefused("bundle.json marks a package mandatory that it does not contain")
    return meta


def statement(name: str, version: str, digest: str, *, author: str, reviewer: str, decision_ref: str) -> dict:
    return {"_type": STATEMENT_TYPE, "subject": [{"name": name, "digest": {"sha256": digest.split(":", 1)[1]}}],
            "predicateType": PREDICATE_TYPE,
            "predicate": {"version": version, "bundle_digest": digest, "author": author, "reviewed_by": reviewer,
                          "decision_ref": decision_ref}}


def sign_bundle(root: Path, *, author: str, author_signer: CosignKeySigner, reviewer: str,
                reviewer_signer: CosignKeySigner, decision_ref: str) -> dict:
    """Write signatures/bundle.dsse.json for the bundle as it is now. Used in tests with synthetic keys and by the
    owner's signing ceremony; the builder never holds an owner or security-approver key."""
    files = read_bundle_files(root)
    meta = bundle_meta(files)
    st = statement(meta["name"], meta["version"], bundle_digest(files), author=author, reviewer=reviewer,
                   decision_ref=decision_ref)
    env = sign_envelope(json.dumps(st, sort_keys=True).encode("utf-8"), IN_TOTO_PAYLOAD_TYPE,
                        [author_signer, reviewer_signer])
    sig = Path(root, SIGNATURE)
    sig.parent.mkdir(exist_ok=True)
    sig.write_text(json.dumps(env, indent=1) + "\n", "utf-8")
    return env


def _write_envelope(root: Path, env: Mapping[str, Any]) -> None:
    sig = Path(root, SIGNATURE)
    sig.parent.mkdir(exist_ok=True)
    sig.write_text(json.dumps(env, indent=1) + "\n", "utf-8")


def author_sign(root: Path, *, author: str, reviewer: str, decision_ref: str, signer: CosignKeySigner) -> dict:
    """Step 1 of the two-person signing ceremony, on the AUTHOR's own machine: the statement for the bundle as it is
    now (naming the reviewer and the decision), signed by the author's key only. The bundle stays unloadable
    (unreviewed) until the reviewer co-signs on their own machine (`review_sign`)."""
    if not (isinstance(decision_ref, str) and decision_ref.strip()):
        raise BundleRefused("a decision reference is required")
    if named_in(reviewer, [author]):
        raise BundleRefused("author and reviewer are the same principal (separation of duties)")
    files = read_bundle_files(root)
    meta = bundle_meta(files)
    st = statement(meta["name"], meta["version"], bundle_digest(files), author=author, reviewer=reviewer,
                   decision_ref=decision_ref)
    env = sign_envelope(json.dumps(st, sort_keys=True).encode("utf-8"), IN_TOTO_PAYLOAD_TYPE, [signer])
    _write_envelope(root, env)
    return env


def signed_statement(root: Path) -> tuple[dict, dict, str]:
    """(envelope, statement, current digest) of a bundle with a signature file, WITHOUT verifying anything: for
    display before review. `check_bundle_signature` is the verification."""
    files = read_bundle_files(root)
    try:
        env = json.loads(Path(root, SIGNATURE).read_bytes())
        import base64
        st = json.loads(base64.b64decode(env["payload"], validate=True))
    except (OSError, KeyError, TypeError, ValueError) as e:
        raise BundleRefused(f"no readable signature envelope: {e}") from e
    return env, st, bundle_digest(files)


def review_sign(root: Path, *, reviewer: str, signer: CosignKeySigner, trust: PolicyTrust) -> dict:
    """Step 2, on the REVIEWER's own machine: co-sign the author's envelope after checking that (a) the author's
    signature verifies against the register and is the named author's key, (b) the statement names THIS bundle's
    current content and version, (c) the reviewer is the named reviewer, holds security_approver in the register,
    and signs with the registered key. Then `check_bundle_signature` must pass."""
    env, st, digest = signed_statement(root)
    meta = bundle_meta(read_bundle_files(root))
    pred = st.get("predicate") or {}
    if st.get("predicateType") != PREDICATE_TYPE or pred.get("bundle_digest") != digest \
            or pred.get("version") != meta["version"]:
        raise BundleRefused("the signed statement does not name this bundle's current content and version")
    if pred.get("reviewed_by") != reviewer:
        raise BundleRefused(f"the statement names reviewer {pred.get('reviewed_by')!r}, not {reviewer!r}")
    if named_in(reviewer, [pred.get("author")]):
        raise BundleRefused("author and reviewer are the same principal (separation of duties)")
    mine = trust.current().get(signer.keyid)
    if mine is None or mine.principal != reviewer or mine.kind != "human" or SECURITY_APPROVER not in mine.roles:
        raise BundleRefused("the reviewer's key is not registered to this human with role security_approver")
    try:
        ver = verify_envelope(env, trust.keys())
    except ValidationError as e:
        raise BundleRefused(f"author signature does not verify: {e}") from e
    if not any(trust.entries[k].principal == pred.get("author") for k in ver.keyids):
        raise BundleRefused("no verified signature by the named author's registered key")
    env = add_signature(env, signer)
    _write_envelope(root, env)
    check_bundle_signature(root, trust)
    return env


# ---------------------------------------------------------------------------------------------------- trust register
@dataclass(frozen=True)
class SignerEntry:
    keyid: str
    public_key_pem: str
    principal: str
    kind: str                  # human | service
    roles: frozenset[str]
    status: str = "ACTIVE"              # ACTIVE | REVOKED; a record that names none is an active key
    expires_at: str | None = None       # UTC, where the owner gave the key an end

    def counts(self) -> bool:
        """The rule every register of people's keys follows (asmh.core.signer_keys), asked at each use: a key may end while a process runs."""
        return key_counts({"status": self.status, "expires_at": self.expires_at})


@dataclass(frozen=True)
class PolicyTrust:
    """Keys allowed to author or review policy bundles. The register file is owner-provisioned
    (governance/policies/policy-signers.json); only the owner adds keys, by a reviewed governance change."""
    entries: Mapping[str, SignerEntry] = field(default_factory=dict)

    @classmethod
    def from_records(cls, records: list[Mapping[str, Any]]) -> "PolicyTrust":
        from asmh.security.api import key_id
        out = {}
        for r in records:
            check_expiry({"key_id": r["keyid"], **r})
            e = SignerEntry(r["keyid"], r["public_key_pem"], r["principal"], r["kind"], frozenset(r.get("roles", [])),
                            r.get("status", "ACTIVE"), r.get("expires_at"))
            if e.status not in ("ACTIVE", "REVOKED"):
                raise ValidationError(f"policy signer {e.principal}: status must be ACTIVE or REVOKED, not {e.status!r}")
            if key_id(e.public_key_pem) != e.keyid:
                raise ValidationError(f"policy signer {e.principal}: keyid does not match the public key")
            if e.kind not in ("human", "service"):
                raise ValidationError(f"policy signer {e.principal}: kind must be human or service")
            if e.keyid in out:
                # one key registered twice (e.g. for two principals) would let one key holder pass as two people
                raise ValidationError(f"policy signer {e.principal}: key {e.keyid} is already registered for "
                                      f"{out[e.keyid].principal}; every signer needs their own key pair")
            out[e.keyid] = e
        return cls(out)

    @classmethod
    def from_file(cls, path: Path) -> "PolicyTrust":
        doc = documents.read(path, "the policy signers' register", refuse=BundleRefused)
        if not isinstance(doc.get("signers"), list):
            raise BundleRefused(f"{path} names no list of policy signers")
        return cls.from_records(doc["signers"])

    def current(self) -> dict[str, SignerEntry]:
        """The entries whose key counts now. `entries` keeps the revoked and expired ones for the register's own checks only."""
        return {k: e for k, e in self.entries.items() if e.counts()}

    def keys(self) -> dict[str, str]:
        return {k: e.public_key_pem for k, e in self.current().items()}


# ---------------------------------------------------------------------------------------------------- loaded bundle
@dataclass(frozen=True)
class LoadedBundle:
    name: str
    version: str
    serial: int
    digest: str
    mandatory: frozenset[str]
    author: str
    reviewer: str
    decision_ref: str
    tests_passed: int
    examples_passed: int
    serve_dir: Path

    def ref(self) -> dict[str, str]:
        """K5 common `policyBundle` {version, digest}: stamped on every decision, run and evidence record."""
        return {"version": self.version, "digest": self.digest}


def _check_signature(files: Mapping[str, bytes], sig_bytes: bytes | None, meta: Mapping[str, Any], digest: str,
                     trust: PolicyTrust) -> tuple[str, str, str]:
    if sig_bytes is None:
        raise BundleRefused("bundle is unsigned")
    try:
        env = json.loads(sig_bytes)
        ver = verify_envelope(env, trust.keys())
        st = ver.json()
    except (ValueError, ValidationError) as e:
        raise BundleRefused(f"bundle signature does not verify: {e}") from e
    if ver.payload_type != IN_TOTO_PAYLOAD_TYPE or st.get("_type") != STATEMENT_TYPE \
            or st.get("predicateType") != PREDICATE_TYPE:
        raise BundleRefused("signed payload is not a policy-bundle statement")
    pred = st.get("predicate") or {}
    subj = st.get("subject") or []
    if len(subj) != 1 or subj[0].get("name") != meta["name"] or \
            subj[0].get("digest", {}).get("sha256") != digest.split(":", 1)[1] or pred.get("bundle_digest") != digest:
        raise BundleRefused("signed statement does not name this bundle's digest (content changed after signing)")
    if pred.get("version") != meta["version"]:
        raise BundleRefused("signed statement names another version")
    author, reviewer, ref = pred.get("author"), pred.get("reviewed_by"), pred.get("decision_ref")
    if not (isinstance(author, str) and isinstance(reviewer, str) and isinstance(ref, str) and ref):
        raise BundleRefused("statement lacks author, reviewer or decision reference")
    signed_by = {trust.entries[k].principal: trust.entries[k] for k in ver.keyids}
    a, r = signed_by.get(author), signed_by.get(reviewer)
    if a is None:
        raise BundleRefused("bundle is not signed by its author's registered key")
    if r is None:
        raise BundleRefused("bundle is unreviewed: no signature by the named reviewer's registered key")
    if named_in(reviewer, [author]):
        raise BundleRefused("author and reviewer are the same principal (separation of duties)")
    if a.kind != "human" or r.kind != "human":
        raise BundleRefused("policy changes are human changes: author and reviewer must be human principals")
    if SECURITY_APPROVER not in r.roles:
        raise BundleRefused("reviewer does not hold role security_approver")
    return author, reviewer, ref


def check_bundle_signature(root: Path, trust: PolicyTrust) -> tuple[str, str, str]:
    """The registry's signature check alone (step 3 of a load, without OPA): (author, reviewer, decision_ref)."""
    files = read_bundle_files(root)
    meta = bundle_meta(files)
    sig = Path(root, SIGNATURE)
    return _check_signature(files, sig.read_bytes() if sig.is_file() else None, meta, bundle_digest(files), trust)


HIGH_WATER_RECORD = "policy_bundle_high_water"
HIGH_WATER_ID = "pbh_00000000000000000000000000"
POLICY_REGISTRY_ACTOR = {"id": "asmh-policy-registry", "kind": "service"}


class EngineBundleHighWater:
    """Durable anti-rollback state of the policy registry (review P05; K6 section 6): the highest serial ever
    activated, its digest and version, and every package ever marked mandatory, kept as a hash-chained record in the
    control plane's state store (`record:policy_bundle_high_water`), so a restarted registry refuses an older signed
    bundle, a different bundle at the same serial, or one that drops a mandatory package. `project_id` is the project
    under which the control plane keeps its own records (composition-supplied)."""

    def __init__(self, engine: Any, *, project_id: str):
        self.engine, self.project_id = engine, project_id

    def read(self) -> dict[str, Any] | None:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{HIGH_WATER_RECORD}", HIGH_WATER_ID)
        if p is None:
            return None
        d = dict(p.data)
        return {"serial": d["serial"], "digest": d["digest"], "version": d["version"],
                "mandatory": sorted(d.get("mandatory") or ()), "record_version": p.version}

    def advance(self, prev: Mapping[str, Any] | None, loaded: "LoadedBundle", mandatory: frozenset[str]) -> None:
        """Compare-and-set (review 13, P05): re-validate `loaded` against `prev` (the state every activation check
        used) and write the new high water only if the record is still at `prev`'s version, in one store
        transaction. Every activation, a same-bundle reload after a restart included, writes a version, so a
        concurrent activation between the checks and this write is refused (Conflict), never overwritten."""
        problem = high_water_problem(prev, loaded.serial, loaded.digest, loaded.mandatory)
        if problem:
            raise BundleRefused(problem)
        floor = frozenset((prev or {}).get("mandatory") or ()) | frozenset(mandatory) | loaded.mandatory
        data = {"serial": loaded.serial, "digest": loaded.digest, "version": loaded.version,
                "mandatory": sorted(floor)}
        prev_version = (prev or {}).get("record_version", 0)
        self.engine.put_record(HIGH_WATER_RECORD, HIGH_WATER_ID, data, project_id=self.project_id,
                               actor=dict(POLICY_REGISTRY_ACTOR),
                               idempotency_key=f"activate:{prev_version}:{loaded.serial}:{loaded.digest}",
                               expected_version=prev_version)


def high_water_problem(hw: Mapping[str, Any] | None, serial: int, digest: str, mandatory: frozenset[str] | set[str]
                       ) -> str | None:
    """Why a bundle (serial, digest, mandatory packages) may not be activated over the durable high water `hw`."""
    if hw is None:
        return None
    if serial < hw["serial"] or (serial == hw["serial"] and digest != hw["digest"]):
        return (f"rollback refused: serial {serial} ({digest}) is below or differs at the recorded high water serial "
                f"{hw['serial']} ({hw['digest']})")
    dropped = sorted(set(hw.get("mandatory") or ()) - set(mandatory))
    if dropped:
        return f"bundle removes or unmarks mandatory packages {dropped} (K6 section 6)"
    return None


RESTART_WAIT_S, RESTART_EVERY_S = 3.0, 5.0       # the longest wait for a server that ended; the time between two failed starts


class PolicyBundleRegistry:
    def __init__(self, trust: PolicyTrust, *, query_timeout_s: float = 0.250, workdir: Path | None = None,
                 high_water: EngineBundleHighWater | None = None):
        """`high_water`: the durable anti-rollback state (review P05). Production composes it; without it the
        serial and mandatory checks hold only for this process (contract tests)."""
        self.trust = trust
        self.high_water = high_water
        self.query_timeout_s = query_timeout_s
        self._root = Path(workdirs.make("policy", dir=workdir))
        os.chmod(self._root, 0o700)
        self._lock = threading.Lock()
        self._next_start = 0.0                                   # when a server that ended may be started again
        self._active: tuple[LoadedBundle, OpaServer] | None = None
        self._mandatory: frozenset[str] = frozenset()
        self.history: list[dict[str, Any]] = []
        self._observers: list[Callable[["LoadedBundle"], Any]] = []

    def observe(self, fn: Callable[["LoadedBundle"], Any]) -> None:
        """`fn(loaded)` runs after every activation of a NEW bundle, outside the registry lock (the control plane
        announces the new POLICY version, FR-SM-07; cp22 Fpolicy-02). A failing observer never undoes the activation
        (it is recorded in `history`); the control plane's `policy_version` maintenance job repeats the announcement."""
        self._observers.append(fn)

    def _notify(self, loaded: "LoadedBundle") -> None:
        for fn in list(self._observers):
            try:
                fn(loaded)
            except Exception as e:  # noqa: BLE001 - the bundle is active; the announcement is retried by maintenance
                self.history.append({"result": "OBSERVER_FAILED", "digest": loaded.digest, "reason": repr(e)[:300]})

    def active(self) -> tuple[LoadedBundle, OpaServer] | None:
        return self._active

    def revive(self) -> bool:
        """FR-12-1: start the server of the bundle in force again when its process ended. Asked for after a decision that found no server (it
        stays a fail-closed DENY) and by a load of the same bundle. True: a server runs. A failed start is tried again after
        `RESTART_EVERY_S`; the wait for the lock is bounded, because a load that holds it may wait for the caller's transaction."""
        def settled() -> bool:
            cur = self._active
            return cur is None or cur[1].alive() or time.monotonic() < self._next_start

        if not settled() and self._lock.acquire(timeout=RESTART_WAIT_S):
            try:
                if not settled():
                    self._start_again(self._active[0])
            finally:
                self._lock.release()
        cur = self._active
        return cur is not None and cur[1].alive()

    def _start_again(self, loaded: LoadedBundle) -> None:
        """Over the kept copy, only while it still is the verified bundle, byte for byte."""
        try:
            files = read_bundle_files(loaded.serve_dir.parent / "b")
            if bundle_digest(files) != loaded.digest:
                raise BundleRefused("the kept copy is not the bundle in force")
            shutil.rmtree(loaded.serve_dir, ignore_errors=True)
            self._active = (loaded, OpaServer(self._serve_dir(loaded.serve_dir.parent), timeout_s=self.query_timeout_s,
                                              startup_s=RESTART_WAIT_S))
            self.history.append({"result": "SERVER_RESTARTED", "digest": loaded.digest})
        except Exception as e:  # noqa: BLE001 - no server: every decision stays a DENY; tried again later
            self._next_start = time.monotonic() + RESTART_EVERY_S
            self.history.append({"result": "SERVER_NOT_RESTARTED", "digest": loaded.digest, "reason": repr(e)[:300]})

    @staticmethod
    def _serve_dir(work: Path) -> Path:
        """What the server reads: the policy and the data of the verified copy `work`/b, nothing else of the bundle."""
        serve = work / "serve"
        serve.mkdir()
        shutil.copytree(work / "b" / "policy", serve / "policy")
        shutil.copy2(work / "b" / "data.json", serve / "data.json")
        return serve

    def _mandatory_floor(self, hw: Mapping[str, Any] | None) -> frozenset[str]:
        return self._mandatory | frozenset((hw or {}).get("mandatory") or ())

    def load(self, path: Path) -> LoadedBundle:
        before = self._active
        loaded = self._load_locked(path)
        if before is None or before[0].digest != loaded.digest:
            self._notify(loaded)
        self._next_start = 0.0
        self.revive()                                            # the same bundle again also brings back a server that ended
        return loaded

    def _load_locked(self, path: Path) -> LoadedBundle:
        with self._lock:
            work = Path(tempfile.mkdtemp(prefix="bundle-", dir=self._root))
            try:
                loaded, server, hw = self._load(Path(path), work)
            except BundleRefused as e:
                shutil.rmtree(work, ignore_errors=True)
                self.history.append({"result": "REFUSED", "path": str(path), "reason": str(e)})
                raise
            except Exception as e:  # noqa: BLE001 - any other failure refuses the bundle (fail closed)
                shutil.rmtree(work, ignore_errors=True)
                self.history.append({"result": "REFUSED", "path": str(path), "reason": repr(e)})
                raise BundleRefused(f"bundle load failed: {e!r}") from e
            if server is None:                                   # same digest as active: idempotent
                shutil.rmtree(work, ignore_errors=True)
                return loaded
            if self.high_water is not None:                      # durable first: no activation it cannot record
                try:                                             # CAS against the state every check above used
                    self.high_water.advance(hw, loaded, self._mandatory_floor(hw) | loaded.mandatory)
                except Exception as e:  # noqa: BLE001 - unrecorded activation is refused (fail closed)
                    server.stop()
                    shutil.rmtree(work, ignore_errors=True)
                    self.history.append({"result": "REFUSED", "path": str(path), "reason": f"high water: {e!r}"})
                    raise BundleRefused(f"the activation could not be recorded durably: {e}") from e
            old = self._active
            self._active = (loaded, server)
            self._mandatory = self._mandatory | loaded.mandatory
            self.history.append({"result": "ACTIVATED", "version": loaded.version, "digest": loaded.digest})
            if old is not None:
                old[1].stop()
            return loaded

    def _load(self, src: Path, work: Path) -> tuple[LoadedBundle, OpaServer | None, dict[str, Any] | None]:
        copy = work / "b"
        shutil.copytree(src, copy, symlinks=True)
        files = read_bundle_files(copy)
        meta = bundle_meta(files)
        digest = bundle_digest(files)
        sig = copy / SIGNATURE
        author, reviewer, ref = _check_signature(files, sig.read_bytes() if sig.is_file() else None, meta, digest,
                                                 self.trust)
        if self._active is not None:
            cur = self._active[0]
            if digest == cur.digest:
                return cur, None, None
            if meta["serial"] <= cur.serial:
                raise BundleRefused(f"serial {meta['serial']} does not exceed the active serial {cur.serial}")
        hw = None
        if self.high_water is not None:
            try:
                hw = self.high_water.read()
            except Exception as e:  # noqa: BLE001 - unknown durable state: refuse (fail closed)
                raise BundleRefused(f"the durable bundle high water cannot be read: {e}") from e
        problem = high_water_problem(hw, meta["serial"], digest, set(meta["mandatory"]))
        if problem:
            raise BundleRefused(problem)
        from asmh.policy.autonomy import bundle_problems
        loosening = bundle_problems(_json(files, "data.json") or {})
        if loosening:
            raise BundleRefused(f"autonomy matrix refused (tighten-only, FR-POL-11): {loosening}")
        dropped = sorted(self._mandatory_floor(hw) - set(meta["mandatory"]))
        if dropped:
            raise BundleRefused(f"bundle removes or unmarks mandatory packages {dropped} (K6 section 6)")
        r = opa_run(["check", "policy", "data.json"], copy)
        if r.returncode != 0:
            raise BundleRefused("opa check failed: " + r.stderr.decode("utf-8", "replace")[-500:])
        r = opa_run(["test", "--format", "json", "policy", "tests", "data.json"], copy)
        try:
            results = json.loads(r.stdout or b"[]")
        except ValueError:
            results = None
        if r.returncode != 0 or not isinstance(results, list):
            raise BundleRefused("embedded policy tests failed: " + (r.stdout + r.stderr).decode("utf-8", "replace")[-800:])
        failed = [t.get("name") for t in results if t.get("fail") or t.get("error")]
        if failed or not results:
            raise BundleRefused(f"embedded policy tests failed or absent: {failed}")
        serve = self._serve_dir(work)
        server = OpaServer(serve, timeout_s=self.query_timeout_s)
        try:
            n_examples = self._run_examples(files, server)
            from asmh.policy.mandatory import mandatory_problems     # review P06: controls the bundle cannot edit
            weakened = mandatory_problems(lambda inp: server.query(inp, timeout_s=5.0))
            if weakened:
                raise BundleRefused(f"bundle weakens mandatory controls (conformance suite outside the bundle): "
                                    f"{weakened[:10]}")
        except BaseException:
            server.stop()
            raise
        loaded = LoadedBundle(meta["name"], meta["version"], meta["serial"], digest, frozenset(meta["mandatory"]),
                              author, reviewer, ref, len(results), n_examples, serve)
        return loaded, server, hw

    @staticmethod
    def _run_examples(files: Mapping[str, bytes], server: OpaServer) -> int:
        from asmh.schemas import k5
        schema = k5()
        n = 0
        for rel in sorted(f for f in files if f.startswith("examples/")):
            items = _json(files, rel)
            if not isinstance(items, list) or not items:
                raise BundleRefused(f"{rel} must be a non-empty list of decision examples")
            for ex in items:
                name = ex.get("name", "?") if isinstance(ex, dict) else "?"
                try:
                    inp, want = ex["input"], ex["expect"]
                    schema.validate("policy/decision-input.schema.json", inp)
                except (KeyError, TypeError, ValidationError) as e:
                    raise BundleRefused(f"decision example {rel}:{name} is malformed: {e}") from e
                if record_digest(inp["action"]["params"]) != inp["action"]["params_digest"]:
                    raise BundleRefused(f"decision example {rel}:{name}: params_digest does not match params")
                try:
                    got = server.query(inp, timeout_s=5.0)
                except PdpError as e:
                    raise BundleRefused(f"decision example {rel}:{name} could not be evaluated: {e}") from e
                if got.get("decision") != want.get("decision") or want.get("reason") not in (got.get("reasons") or []):
                    raise BundleRefused(f"decision example {rel}:{name} failed: expected {want}, got "
                                        f"{got.get('decision')} {got.get('reasons')}")
                n += 1
        if n == 0:
            raise BundleRefused("bundle has no decision examples")
        return n

    def close(self) -> None:
        with self._lock:
            if self._active is not None:
                self._active[1].stop()
                self._active = None
            shutil.rmtree(self._root, ignore_errors=True)
