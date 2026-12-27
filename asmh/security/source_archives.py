"""Source archives for the test command (owner decision 6 of 2026-12-24; FR-RL-01, LLD C19.5, S2.7.4): ecosystem ``other``.

Some repositories need data from another repository to run their own test suite (simdjson needs simdjson-data). Such an archive is
admitted by the same path as a package, with these differences:

* it comes from a repository the organisation NAMED (``OrgContext.source_repositories``), through the guarded fetcher;
* it is pinned three times: version ``<commit>.<tree>`` (git object ids) and the sha256 of the archive. Nothing is unpacked before
  the sha256 is the pinned one. GitHub states the commit's tree, and the controller computes the tree id again from the files in the
  archive, so the content is the committed one;
* GitHub also serves the commits of a repository's forks at the repository's own address. The controller therefore asks whether the
  commit is in the history of the default branch or is the commit of a tag. ``commit_in_history`` in the owner's view states the
  answer; null means that it is neither (it can be another branch's or a fork's commit), and the owner decides on that;
* the scope is always ``test_only``: it is never installed, never passes the merge check of ``asmh.deps.json`` and is only placed as
  read-only files for the test command. No build, install or product session mounts it, so it cannot be in the product package;
* GitHub publishes no advisories, publisher proof or archive hash, so admission is ASK, and the OWNER decides the exact view (this is
  the recorded decision an unknown licence needs). ``EngineDependencyAdmissions`` refuses a review by any other role.

It stays closed until two owner decisions are in force: a policy bundle that names the registry ``other`` (before that ``dep.add`` is
DENY) and an admission policy document with the ``source_archives`` clause of CR-0057 (version 5; version 4 has none).

Trusted: the organisation's configuration, the policy bundle, the approval records. The archive and GitHub's answers are untrusted
data: only regular files and folders are placed, never a link, a device or a path outside the target, and nothing in it runs here."""
from __future__ import annotations

import errno
import gzip
import hashlib
import io
import shutil
import stat
import tarfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.admission import NA
from asmh.security.dep_controller import CONTROLLER_ACTOR, DependencyController, DependencyOutcome, FetchedArtifact
from asmh.security.dep_install import SOURCE_ECOSYSTEM, SOURCE_PIN, TEST_SCOPE, InstallRefused, InstallReport, _norm
from asmh.security.dep_proposals import _derived_id
from asmh.security.dep_sources import GuardedFetcher, RegistrySource, json_answer, usable

GITHUB = RegistrySource(SOURCE_ECOSYSTEM, "github.com", "https://api.github.com", ("codeload.github.com:443",))
CLAUSE = {"ecosystem": SOURCE_ECOSYSTEM, "scope": TEST_SCOPE, "decided_by": "owner"}
VIEW_TYPE = "dependency_view"
VIEW_RECORD = "record:" + VIEW_TYPE
EFFECT = ("APPROVE lets the project's test command read exactly this archive (commit, tree and sha256 below), read-only; it is never "
          "installed, merged or shipped. It is also your decision on its licence and on every fact shown as null: null means that "
          "nobody could establish it. DENY keeps the archive out.")
MAX_FILES, MAX_BYTES = 100_000, 1024 ** 3
MAX_ENTRIES, MAX_HEADER = 2 * MAX_FILES, 64 * 1024      # files and folders; one read of anything but a file's content (a long name)
MAX_STREAM = MAX_BYTES + 4096 * MAX_ENTRIES              # everything decompressed, headers and padding included
MAX_TAG_PAGES = 10
NAMES = (errno.ENAMETOOLONG, errno.EINVAL, errno.EISDIR, errno.ENOTDIR, errno.EEXIST)      # what a file name in the archive causes


class _Bounded(io.RawIOBase):
    """The decompressed archive, never more of it than the limits: the reader below it takes sizes from the archive's own headers."""

    def __init__(self, blob: bytes) -> None:
        self._z, self.content = gzip.GzipFile(fileobj=io.BytesIO(blob)), 0

    def readable(self) -> bool:
        return True

    def read(self, n: int = -1) -> bytes:
        if not 0 <= n <= max(MAX_HEADER, self.content) or self._z.tell() + n > MAX_STREAM:
            raise InstallRefused("the source archive is larger than the limit")
        return self._z.read(n)

    def tell(self) -> int:
        return self._z.tell()

    def seek(self, to: int, whence: int = io.SEEK_SET) -> int:
        if whence != io.SEEK_SET or to > MAX_STREAM:
            raise InstallRefused("the source archive is larger than the limit")
        return self._z.seek(to)


def archive_files(blob: bytes) -> dict[str, tuple[bool, bytes]]:
    """{path below the archive's one top folder: (executable, content)}. Anything but regular files and folders is refused."""
    out: dict[str, tuple[bool, bytes]] = {}
    tops, total, entries = set(), 0, 0
    try:
        stream = _Bounded(blob)
        with tarfile.open(fileobj=stream, mode="r:") as t:
            while (m := t.next()) is not None:
                t.members = []                          # not kept: nothing here looks a member up again
                entries += 1
                if entries > MAX_ENTRIES:
                    raise InstallRefused("the source archive has more entries than the limit")
                top, _, rel = m.name.partition("/")
                rel = rel.rstrip("/")
                tops.add(top)
                if m.isdir():
                    continue
                parts = rel.split("/")
                if not m.isreg() or m.name.startswith("/") or not rel or {"", ".", "..", ".git"} & set(parts) or rel in out:
                    raise InstallRefused(f"source archive member {m.name!r} is not a plain file below one folder")
                total += m.size
                if len(out) >= MAX_FILES or total > MAX_BYTES:
                    raise InstallRefused("the source archive is larger than the limit")
                stream.content = m.size
                out[rel] = (bool(m.mode & 0o100), t.extractfile(m).read())
                stream.content = 0
    except (tarfile.TarError, OSError, EOFError, ValueError, RecursionError, zlib.error) as e:
        raise InstallRefused(f"the source archive is unreadable: {type(e).__name__}") from e
    if len(tops) != 1 or not out:
        raise InstallRefused("the source archive must hold files below exactly one top folder")
    return out


def git_tree(files: Mapping[str, tuple[bool, bytes]]) -> str:
    """The git tree id of these files."""
    return _tree({p: (exe, _object("blob", data)) for p, (exe, data) in files.items()})


def folder_tree(folder: Path) -> str:
    """The git tree id of the files below ``folder`` (nothing but files and folders in it), read in parts."""
    blobs = {}
    for f in sorted(Path(folder).rglob("*")):
        st = f.lstat()
        if stat.S_ISDIR(st.st_mode):
            continue
        if not stat.S_ISREG(st.st_mode):
            raise InstallRefused(f"source archive: {f.name!r} is no plain file")
        h, size = hashlib.sha1(f"blob {st.st_size}".encode() + b"\0"), 0      # noqa: S324 (git's object id)
        with f.open("rb") as src:
            while part := src.read(1 << 20):
                h.update(part)
                size += len(part)
        if size != st.st_size:
            raise InstallRefused(f"source archive: {f.name!r} changed while it was read")
        blobs[f.relative_to(folder).as_posix()] = (bool(st.st_mode & 0o111), h.digest())
    return _tree(blobs)


def _tree(files: Mapping[str, tuple[bool, bytes]]) -> str:
    root: dict[str, Any] = {}
    for path, (exe, blob) in files.items():
        *dirs, name = path.split("/")
        node = root
        for d in dirs:
            node = node.setdefault(d, {})
            if not isinstance(node, dict):
                raise InstallRefused(f"source archive: {path!r} is below a file")
        if name in node:
            raise InstallRefused(f"source archive: {path!r} is both a file and a folder")
        node[name] = ("100755" if exe else "100644", blob)

    def write(node: dict) -> bytes:
        rows = [(n + "/", "40000", n, write(v)) if isinstance(v, dict) else (n, v[0], n, v[1]) for n, v in node.items()]
        return _object("tree", b"".join(f"{mode} {n}".encode() + b"\0" + oid
                                        for _k, mode, n, oid in sorted(rows, key=lambda r: r[0].encode())))
    return write(root).hex()


def _object(kind: str, data: bytes) -> bytes:
    return hashlib.sha1(f"{kind} {len(data)}".encode() + b"\0" + data).digest()      # noqa: S324 (git's object id)


class GithubArchives:
    """Facts and archives of the named repositories at their approved endpoints."""
    ecosystem = SOURCE_ECOSYSTEM

    def __init__(self, repositories: Sequence[str], *, source: RegistrySource = GITHUB, fetcher: GuardedFetcher | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        if source.ecosystem != SOURCE_ECOSYSTEM:
            raise ValidationError("GithubArchives needs a RegistrySource of ecosystem 'other'")
        self.source, self.registry, self.clock = source, source.registry, clock
        self.fetcher = fetcher if fetcher is not None else GuardedFetcher(source)
        if self.fetcher.source != source:
            raise ValidationError("the fetcher is bound to another registry source")
        self.repositories = {_norm(r): r for r in repositories}
        if len(self.repositories) != len(set(repositories)) or any(
                r.count("/") != 1 or not all(p.strip(".") and p.replace("-", "").replace("_", "").replace(".", "").isalnum()
                                             for p in r.split("/")) for r in repositories):
            raise ValidationError("source repositories are distinct 'owner/name' values")

    def _json(self, path: str) -> Any:
        status, body, _ = usable(self.fetcher, self.registry, self.source.api + path, api=True, accept="application/vnd.github+json")
        if status in (404, 422):                     # 422: GitHub's answer for a commit id it does not have
            return None
        if status != 200:
            raise PolicyDenied(f"{self.registry} answered {status} for {path} (facts unknown)")
        return json_answer(self.registry, path, body)

    def _in_history(self, repo: str, commit: str, branch: Any) -> str | None:
        """Where the repository itself (not a fork of it) has the commit: "default branch", "tag", or None. The answers name no branch or
        tag, so that a new tag on the same commit does not ask the owner again."""
        if isinstance(branch, str) and branch:
            got = self._json(f"/repos/{repo}/compare/{quote(branch, safe='')}...{commit}?per_page=1") or {}
            if got.get("status") in ("identical", "behind") and got.get("ahead_by") == 0:
                return "default branch"
        for page in range(1, MAX_TAG_PAGES + 1):
            tags = self._json(f"/repos/{repo}/tags?per_page=100&page={page}")
            if not isinstance(tags, list):
                return None
            if any(isinstance(t, dict) and (t.get("commit") or {}).get("sha") == commit for t in tags):
                return "tag"
            if len(tags) < 100:
                return None
        return None

    def fetch(self, name: str, version: str, wheelhouse: Path, env: Mapping[str, str] | None = None, *,
              pinned_publisher: str | None = None, sha256: str | None = None) -> FetchedArtifact | None:
        """``sha256``: the pinned hash of the archive ("sha256:<hex>"); an archive with another hash is never unpacked."""
        repo = self.repositories.get(_norm(name))
        if repo is None:
            raise PolicyDenied(f"{name}: not one of the repositories approved for source archives")
        commit, _, tree = version.partition(".")
        head = self._json(f"/repos/{repo}")
        got = self._json(f"/repos/{repo}/commits/{commit}") if head is not None else None
        if got is None or got.get("sha") != commit:
            return None
        stated = ((got.get("commit") or {}).get("tree") or {}).get("sha")
        host = self.source.artefact_hosts[0].rpartition(":")[0]
        status, blob, _ = usable(self.fetcher, self.registry, f"https://{host}/{repo}/tar.gz/{commit}", api=False)
        if status != 200:
            raise PolicyDenied(f"{repo}@{commit}: download answered {status}")
        digest = hashlib.sha256(blob).hexdigest()
        if sha256 != f"sha256:{digest}":
            raise InstallRefused(f"{repo}@{commit}: the pinned hash is {sha256}, the archive's is sha256:{digest}")
        made = git_tree(archive_files(blob))
        if not tree == stated == made:
            raise InstallRefused(f"{repo}@{commit}: the pinned tree is {tree}, {self.registry} states {stated} and the archive's "
                                 f"files give {made}")
        Path(wheelhouse).mkdir(parents=True, exist_ok=True)
        dest = Path(wheelhouse) / f"{digest}.tar.gz"
        dest.write_bytes(blob)
        lic = ((self._json(f"/repos/{repo}/license?ref={commit}") or {}).get("license") or {}).get("spdx_id")
        try:
            age = (self.clock() - datetime.fromisoformat(str(head.get("created_at")).replace("Z", "+00:00"))).days
        except (ValueError, TypeError):
            age = None
        facts = {"exists": True, "malicious": None, "first_publish_age_days": age, "publisher_verified": NA,
                 "repository": repo, "commit": commit, "tree": made,
                 "commit_in_history": self._in_history(repo, commit, head.get("default_branch")), "downloaded_sha256": f"sha256:{digest}",
                 # the archive's own hash is computed here; GitHub publishes none, and no advisory source covers a repository
                 "versions": {version: {"sha256": None, "licence": None if lic in (None, "NOASSERTION") else lic, "vulns": None,
                                        "install_scripts": NA}}}
        return FetchedArtifact(_norm(name), version, dest.name, f"sha256:{digest}", dest, (), facts)


class SourceArchiveController(DependencyController):
    """The dependency controller for ecosystem ``other``: one archive at a time, scope ``test_only``, reviewed by the owner."""
    review_role = "owner"

    def __init__(self, engine: Any, *, registry: GithubArchives, org: Any, **kw: Any):
        super().__init__(engine, registry=registry, org=org, **kw)
        if set(registry.repositories.values()) != set(org.source_repositories):
            raise PolicyDenied("the archive source serves other repositories than the organisation names")
        if self.doc.get("source_archives") != CLAUSE:
            raise PolicyDenied(f"the admission policy {self.doc.get('policy_id')} does not approve source archives (CR-0057)")

    def _closure(self, lock, root):
        if len(lock) != 1 or _norm(lock[0]["name"]) != _norm(root):
            raise ValidationError("a source archive is admitted alone")
        e = lock[0]
        if not SOURCE_PIN.match(str(e.get("version") or "")):
            raise PolicyDenied(f"{e.get('name')}: a source archive version is '<commit>.<tree>', both 40 hex digits")
        if (self.org.registry_sources.get(self.registry.ecosystem) or {}).get(self.registry.registry) != self.registry.source \
                or self.registry.repositories.get(_norm(e["name"])) not in self.org.source_repositories:
            raise PolicyDenied(f"{e['name']}: not an approved source repository, or its approved endpoints changed")
        f = self.registry.fetch(e["name"], str(e["version"]), self.wheelhouse, self.env, sha256=e.get("sha256"))
        return [{"ecosystem": self.registry.ecosystem, "name": _norm(e["name"]), "version": str(e["version"]),
                 "sha256": f.sha256 if f is not None else "",
                 "source": {"kind": "registry", "registry": self.registry.registry}}], [f]

    def request(self, lock: Sequence[Mapping[str, str]], *, root: str, subject: Mapping[str, Any], scope: str = TEST_SCOPE,
                expected_sha256: Mapping[str, str] | None = None) -> DependencyOutcome:
        if scope != TEST_SCOPE or not expected_sha256:
            raise ValidationError(f"a source archive has scope {TEST_SCOPE} and a pinned sha256")
        want = {_norm(k): v for k, v in expected_sha256.items()}
        lock = [{**e, "sha256": want.get(_norm(e["name"]))} for e in lock]
        return self._request(lock, root=root, subject=subject, scope=scope, expected_sha256=expected_sha256)

    def _admission_approval(self, view_digest, decision, subject, view):
        """The approval names the view by digest only: the view itself is recorded first, so that the owner sees every fact
        (and every unknown one) before deciding. The record grants nothing; `request` always decides on facts fetched again."""
        rid = _derived_id(f"dependency_view:{self.project_id}|{view_digest}")
        with self.engine.store.read() as u:
            shown = u.projections.get(VIEW_RECORD, rid) is not None
        if not shown:
            self.engine.put_record(VIEW_TYPE, rid, {
                "effect": EFFECT, "view_digest": view_digest, "view": dict(view), "requested_for": str(subject.get("principal") or "unknown")},
                project_id=self.project_id, actor=dict(CONTROLLER_ACTOR), idempotency_key=f"view:{self.project_id}:{view_digest}")
        return super()._admission_approval(view_digest, decision, subject, view)

    def install(self, admission_id: str, target: Path, **_kw: Any) -> InstallReport:
        raise InstallRefused(f"admission {admission_id}: a source archive is never installed; it is placed for the test command")

    def merge_check(self, tree: Path, *, subject: Mapping[str, Any]) -> list[str]:
        return ["source archives are for the test command only: they never pass a merge check"]

    def place(self, admission_id: str, target: Path, *, subject: Mapping[str, Any]) -> InstallReport:
        """Write the archive's files, read-only, into ``target`` (new or empty) after re-establishing current authority."""
        target = Path(target)
        if target.exists() and any(target.iterdir()):
            raise ValidationError(f"target {target} is not empty")
        ca = self.current(admission_id, subject=subject)
        if ca.scope != TEST_SCOPE or len(ca.artifacts) != 1:
            raise InstallRefused(f"admission {admission_id} is not a source archive admission")
        art = ca.artifacts[0]

        def write() -> InstallReport:
            blob = (self.wheelhouse / f"{art.sha256.removeprefix('sha256:')}.tar.gz").read_bytes()
            if "sha256:" + hashlib.sha256(blob).hexdigest() != art.sha256:
                raise InstallRefused(f"{art.name}: the stored archive is not the admitted one")
            files = archive_files(blob)
            if git_tree(files) != art.version.partition(".")[2]:
                raise InstallRefused(f"{art.name}: the archive's files are not the admitted tree")
            try:
                for rel, (exe, data) in files.items():
                    p = target / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(data)
                    p.chmod(0o555 if exe else 0o444)
            except OSError as e:
                shutil.rmtree(target, ignore_errors=True)
                if e.errno not in NAMES:
                    raise                       # this machine's trouble (a full disk) says nothing about the archive
                raise InstallRefused(f"{art.name}: not placed ({type(e).__name__})") from e
            return InstallReport(admission_id, ca.digest, str(target), ((art.name, art.version, art.sha256),), ())
        return self._admitted(self.admissions.requester(admission_id), write, None)


__all__ = ["GITHUB", "GithubArchives", "SourceArchiveController", "VIEW_RECORD", "archive_files", "git_tree"]
