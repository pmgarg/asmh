"""Private Z6 ingestion of held-out (sealed) evaluation packages (review 03; FR-EV-05 mandatory control, LLD C17.3).

Held-out tasks are authored outside the public repository by someone other than the builder. This module is the
evaluator-only path by which such a package enters the Z6 store. It is developed and tested with SYNTHETIC fixtures
only; no real sealed package is read by the builder or by any public CI job.

`Z6Ingestor.ingest(credential, package)`:
1. authenticates the caller as the evaluation service (HmacAuthenticator token; Z6 allow-list);
2. refuses a store located inside a git work tree (sealed material never lives in a repository);
3. reads the package archive safely: no absolute paths, `..`, links, devices, or oversized members;
4. verifies the author's signature over the package manifest (author keys held by the verifier, not by the builder)
   and the SHA-256 of every file; no unlisted file is accepted;
5. refuses contamination: a task id or any file content that also appears in the public corpus;
6. extracts into a fresh directory of the store, loads every task with the private SEALED-only loader, and
   registers the set (SEALED-<n>) in the transactional set registry;
7. appends every attempt, granted or refused, to the hash-chained access log.

`Z6Ingestor.admissions(...)` then issues Z6-zone task admissions (asmh/evals/admission.py) for a validated set.
The public loader `corpus.load_task` keeps refusing SEALED tasks. No runtime Z6 isolation is claimed: in production
this runs in its own zone with platform workload identity (C19.2).
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import re
import shutil
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, one_person, record_digest
from asmh.evals import corpus
from asmh.evals.admission import AdmissionAuthority, ReviewAttestation, SignedAdmission
from asmh.evals.sealed import ZONE_POLICY, AccessLog, Authenticator, SetRegistry, _who
from asmh.evals.validity import task_digest

MAX_MEMBERS = 2000
MAX_BYTES = 64 * 1024 * 1024
MANIFEST = "package.json"


def _mac(key: bytes, body) -> str:
    return hmac.new(key, record_digest(body).encode(), hashlib.sha256).hexdigest()


class HoldoutAuthor:
    """Held by the independent holdout author (never the builder). Signs a package manifest."""

    def __init__(self, identity: str, key: bytes, *, signer=None):
        if signer is None and len(key) < 32:
            raise ValidationError("author key must be at least 32 bytes")
        self.identity = identity
        self._sign = signer if signer is not None else (lambda body, k=key: _mac(k, body))

    def sign(self, manifest: dict) -> dict:
        body = {k: v for k, v in manifest.items() if k != "signature"}
        body["author"] = self.identity
        return {**body, "signature": self._sign(body)}


def build_package(author: HoldoutAuthor, set_id: str, package_id: str, tasks_root: Path) -> bytes:
    """Pack `tasks_root/<task>/...` into a signed tar archive (used by authors and by synthetic test fixtures)."""
    files = {}
    tasks = []
    for tdir in sorted(p for p in Path(tasks_root).iterdir() if p.is_dir()):
        entry = {}
        for f in sorted(tdir.rglob("*")):
            if f.is_file():
                rel = f"tasks/{tdir.name}/{f.relative_to(tdir).as_posix()}"
                data = f.read_bytes()
                files[rel] = data
                entry[rel] = hashlib.sha256(data).hexdigest()
        tasks.append({"task_id": tdir.name, "files": entry})
    manifest = author.sign({"package_id": package_id, "set_id": set_id, "tasks": tasks})
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in [(MANIFEST, json.dumps(manifest, sort_keys=True).encode()), *sorted(files.items())]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@dataclass(frozen=True)
class IngestResult:
    set_id: str
    package_id: str
    author: str
    tasks: tuple[str, ...]
    task_digests: Mapping[str, str]
    store_dir: Path


def _inside_git_worktree(p: Path) -> bool:
    p = p.resolve()
    return any((q / ".git").exists() for q in [p, *p.parents])


def _safe_members(data: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    total = 0
    try:
        tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as e:
        raise ValidationError(f"package is not a readable archive: {e}") from e
    with tar:
        members = tar.getmembers()
        if len(members) > MAX_MEMBERS:
            raise ValidationError("package has too many members")
        for m in members:
            name = PurePosixPath(m.name)
            if m.name.startswith("/") or name.is_absolute() or ".." in name.parts or "\\" in m.name:
                raise PolicyDenied(f"package member {m.name!r} escapes the package")
            if m.isdir():
                continue
            if not m.isfile():
                raise PolicyDenied(f"package member {m.name!r} is a link or special file")
            total += m.size
            if total > MAX_BYTES:
                raise ValidationError("package too large")
            if m.name in out:
                raise PolicyDenied(f"duplicate package member {m.name!r}")
            out[m.name] = tar.extractfile(m).read()
    return out


def _manifest_problem(m: Any) -> str:
    """What keeps a manifest from being one (its signature and digests are checked apart)."""
    if not isinstance(m, dict):
        return "not an object"
    if not all(isinstance(m.get(k), str) and m[k] for k in ("set_id", "package_id", "author")):
        return "set_id, package_id and author are texts"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", m["set_id"]):
        return "set_id is a plain name"
    tasks = m.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        return "it lists no tasks"
    for t in tasks:
        if not isinstance(t, dict) or not isinstance(t.get("task_id"), str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", t["task_id"]) \
                or not isinstance(t.get("files"), dict) or not t["files"]:
            return "each task names its task_id and its files"
        if not all(isinstance(h, str) and rel.startswith(f"tasks/{t['task_id']}/") for rel, h in t["files"].items()):
            return f"a file of {t['task_id']} is not in its folder"
    return "" if len({t["task_id"] for t in tasks}) == len(tasks) else "a task is listed twice"


def _public_fingerprints(public_corpus: Path) -> tuple[set[str], set[str]]:
    ids, hashes = set(), set()
    for t in corpus.load_corpus(public_corpus):
        ids.add(t.id)
        for f in t.root.rglob("*"):
            if f.is_file() and f.stat().st_size > 64:          # tiny boilerplate files are not fingerprints
                hashes.add(hashlib.sha256(f.read_bytes()).hexdigest())
    return ids, hashes


class Z6Ingestor:
    def __init__(self, store_root: Path, log: AccessLog, auth: Authenticator, registry: SetRegistry,
                 author_keys: "Mapping[str, bytes] | Callable[[str, dict, Any], None]", public_corpus: Path):
        """author_keys: HMAC keys by author identity, or a verifier (ReviewerTrust.author_verifier()) that checks
        any registered algorithm and raises PolicyDenied."""
        self.root, self.log, self.auth, self.registry = Path(store_root), log, auth, registry
        self._verify_author = author_keys if callable(author_keys) else None
        self._authors = {} if callable(author_keys) else dict(author_keys)
        self.public_corpus = Path(public_corpus)

    def _refuse(self, ident: str, resource: str, reason: str, exc=PolicyDenied):
        self.log.append(ident, "ingest", resource, False, reason)
        raise exc(reason)

    def ingest(self, credential: str, package: bytes) -> IngestResult:
        ident, why = _who(self.auth, credential)
        if ident is None:
            self._refuse("unauthenticated", "package", why)
        if ident not in ZONE_POLICY["Z6"]:
            self._refuse(ident, "package", f"{ident} may not ingest into Z6")
        if _inside_git_worktree(self.root):
            self._refuse(ident, "package", "the Z6 store may not be inside a git work tree (repository)")
        try:
            members = _safe_members(package)
        except (PolicyDenied, ValidationError) as e:
            self.log.append(ident, "ingest", "package", False, str(e))
            raise
        if MANIFEST not in members:
            self._refuse(ident, "package", "package manifest missing", ValidationError)
        try:
            manifest = json.loads(members.pop(MANIFEST))
        except (ValueError, RecursionError) as e:
            self._refuse(ident, "package", f"package manifest is not JSON ({type(e).__name__})", ValidationError)
        if why := _manifest_problem(manifest):
            self._refuse(ident, "package", f"package manifest is malformed: {why}", ValidationError)
        set_id = manifest["set_id"]
        body = {k: v for k, v in manifest.items() if k != "signature"}
        if self._verify_author is not None:
            try:
                self._verify_author(manifest.get("author"), body, manifest.get("signature"))
            except PolicyDenied as e:
                self._refuse(ident, set_id, f"{e.detail if hasattr(e, 'detail') else e} (altered, forged or "
                                            "unregistered author)")
        else:
            key = self._authors.get(manifest.get("author"))
            if key is None:
                self._refuse(ident, set_id, f"author {manifest.get('author')!r} is not a registered holdout author")
            if not hmac.compare_digest(str(manifest.get("signature", "")), _mac(key, body)):
                self._refuse(ident, set_id, "package signature invalid (altered or forged)")
        listed = {rel: h for t in manifest["tasks"] for rel, h in t["files"].items()}
        if set(listed) != set(members):
            self._refuse(ident, set_id, f"package files differ from the signed manifest "
                                        f"(unlisted {sorted(set(members) - set(listed))[:5]}, "
                                        f"missing {sorted(set(listed) - set(members))[:5]})")
        bad = [r for r, h in listed.items() if hashlib.sha256(members[r]).hexdigest() != h]
        if bad:
            self._refuse(ident, set_id, f"file digests do not match the signed manifest: {bad[:5]}")
        ids = [t["task_id"] for t in manifest["tasks"]]
        pub_ids, pub_hashes = _public_fingerprints(self.public_corpus)
        clash = sorted(set(ids) & pub_ids)
        reused = sorted(r for r, d in members.items() if hashlib.sha256(d).hexdigest() in pub_hashes)
        if clash or reused:
            self._refuse(ident, set_id, f"contaminated: task ids {clash} or files {reused[:5]} appear in the "
                                        f"public corpus")
        dest = self.root / set_id
        done = f"package {manifest['package_id']} by {manifest['author']}; manifest {record_digest(manifest)}"
        if dest.exists():
            entry, logged = self.registry.get(set_id), self._logged(set_id)
            if entry is not None and logged is not None:
                self._refuse(ident, set_id, f"{set_id} already ingested", ValidationError)
            # P0B-07: a stop between the store, the registry and the log: finished when the store holds exactly this package
            if self._stored_problem(dest, manifest) or entry is not None and (entry.kind != "SEALED" or sorted(entry.tasks) != sorted(ids)):
                self._refuse(ident, set_id, f"{set_id} is in the store with other content than this package", ValidationError)
            digests = {tid: task_digest(corpus._load(dest / "tasks" / tid, sealed=True)) for tid in ids}
            if entry is None:
                self.registry.register(credential, set_id, "SEALED", ids)
            self.log.append(ident, "ingest", set_id, True, done + " (finished after a stop)")
            return IngestResult(set_id, manifest["package_id"], manifest["author"], tuple(ids), digests, dest)
        tmp = self.root / f".{set_id}.incoming"
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            for rel, data in members.items():
                target = (tmp / rel).resolve()
                if tmp.resolve() not in target.parents:
                    raise PolicyDenied(f"{rel} escapes the store")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            (tmp / MANIFEST).write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")
            loaded = [corpus._load(tmp / "tasks" / tid, sealed=True) for tid in ids]
            tmp.rename(dest)
        except Exception as e:
            shutil.rmtree(tmp, ignore_errors=True)
            self.log.append(ident, "ingest", set_id, False, f"task packages invalid: {e}")
            raise
        digests = {t.id: task_digest(corpus._load(dest / "tasks" / t.id, sealed=True)) for t in loaded}
        self.registry.register(credential, set_id, "SEALED", ids)
        self.log.append(ident, "ingest", set_id, True, done)
        return IngestResult(set_id, manifest["package_id"], manifest["author"], tuple(ids), digests, dest)

    def _logged(self, set_id: str) -> str | None:
        """The access log's entry of the set's ingestion (its reason), or None."""
        return next((e["reason"] for e in reversed(self.log.entries())
                     if e.get("action") == "ingest" and e.get("resource") == set_id and e.get("granted") is True), None)

    def _stored_problem(self, dest: Path, manifest: Mapping[str, Any], task_id: str | None = None) -> str:
        """How the stored set (or one task of it) differs from the manifest: no missing, altered or added file."""
        try:
            if json.loads((dest / MANIFEST).read_text(encoding="utf-8")) != manifest:
                return "another manifest"
        except (OSError, ValueError):
            return "no readable manifest"
        want = {rel: h for t in manifest["tasks"] if task_id in (None, t["task_id"]) for rel, h in t["files"].items()}
        base = dest / "tasks" / (task_id or "")
        have = {p.relative_to(dest).as_posix(): p for p in base.rglob("*") if p.is_symlink() or not p.is_dir()}
        if set(have) != set(want):
            return f"files differ: {sorted(set(have) ^ set(want))[:5]}"
        bad = [r for r, h in want.items() if have[r].is_symlink() or hashlib.sha256(have[r].read_bytes()).hexdigest() != h]
        return f"altered files: {sorted(bad)[:5]}" if bad else ""

    def _load_problem(self, set_id: str, task_id: str) -> str:
        """P0B-07: why a stored task may not be used: its set is not registered and logged, or its files are no longer those the
        author signed. The log (hash-chained) names the manifest; an entry from before it did leaves the stored one."""
        entry, logged = self.registry.get(set_id), self._logged(set_id)
        if entry is None or logged is None or task_id not in entry.tasks:
            return "the ingestion of its set is not registered and logged"
        try:
            manifest = json.loads((self.root / set_id / MANIFEST).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return "its set has no readable manifest"
        if why := _manifest_problem(manifest):
            return f"the stored manifest is malformed: {why}"
        if "; manifest sha256:" in logged and f"; manifest {record_digest(manifest)}" not in logged:
            return "the stored manifest is not the ingested one"
        return self._stored_problem(self.root / set_id, manifest, task_id)

    def load(self, credential: str, set_id: str, task_id: str) -> corpus.TaskPackage:
        """Evaluator-only loader for an ingested sealed task (authenticated, logged; the set registered, the files unchanged)."""
        ident, why = _who(self.auth, credential)
        if ident is None or ident not in ZONE_POLICY["Z6"]:
            self.log.append(ident or "unauthenticated", "load", f"{set_id}/{task_id}", False, why or "not Z6")
            raise PolicyDenied("only the evaluation service may load sealed tasks")
        root = (self.root / set_id / "tasks" / task_id).resolve()
        if self.root.resolve() not in root.parents or not root.is_dir():
            self.log.append(ident, "load", f"{set_id}/{task_id}", False, "unknown task")
            raise ValidationError(f"{set_id}/{task_id} not in the Z6 store")
        if why := self._load_problem(set_id, task_id):
            self.log.append(ident, "load", f"{set_id}/{task_id}", False, why)
            raise PolicyDenied(f"{set_id}/{task_id}: {why}")
        self.log.append(ident, "load", f"{set_id}/{task_id}", True)
        return corpus._load(root, sealed=True)

    def admissions(self, credential: str, authority: AdmissionAuthority, entries: Iterable[dict],
                   attestations: Mapping[str, ReviewAttestation] | None = None, *,
                   records: Mapping[str, Mapping] | None = None, trust=None) -> list[SignedAdmission]:
        """Z6 admissions for validated sealed tasks. `entries`: {task_id, set_id, validity_status, admitted_tests,
        manifest} from the evaluator's own validity run inside Z6. Review 04: `records` are owner-confirmed signed
        relevance records (asmh/evals/reviewers.py), verified with `trust` against the digest of the task as loaded
        from the Z6 store and the admitted tests of this validity run; each verified record supplies the task's
        attestation."""
        entries = list(entries)
        if records:
            if trust is None:
                raise PolicyDenied("signed relevance records need a ReviewerTrust to be verified")
            from asmh.evals.reviewers import verify_record
            from asmh.evals.validity import task_digest as _digest
            attestations = dict(attestations or {})
            for e in entries:
                rec = records.get(e["task_id"])
                if rec is None:
                    continue
                task = self.load(credential, e["set_id"], e["task_id"])
                reg = {"tasks": [{"task_id": task.id, "task_digest": _digest(task),
                                  "admitted_tests": sorted(e["admitted_tests"])}]}
                attestations[task.id] = verify_record(rec, reg, trust)
        if authority.zone != "Z6":
            raise PolicyDenied("sealed tasks are admitted only by the Z6 authority")
        out = []
        for e in entries:
            task = self.load(credential, e["set_id"], e["task_id"])
            att = (attestations or {}).get(task.id)
            author = json.loads((self.root / e["set_id"] / MANIFEST).read_text(encoding="utf-8")).get("author")
            if att is not None and one_person(att.reviewer) == one_person(author):
                raise PolicyDenied(f"{task.id}: the held-out task author {author!r} cannot also attest its relevance")
            out.append(authority.issue(task_id=task.id, task_digest=task_digest(task), set_="SEALED",
                                       validity_status=e["validity_status"], admitted_tests=tuple(e["admitted_tests"]),
                                       manifest=e["manifest"], attestation=att, set_id=e["set_id"]))
        return out
