"""S4.5.4 at the merge (FR-AD-05): does what a change adds or changes copy code whose licence the approved policy does not permit?

The merge decision asks it about the merge tree, when it authorises the merge and again when the intent is claimed (I01). Compared are the
regular files of that tree with the target branch as it is now: a file that is there already, under whatever name, is no addition, and of a
changed file only the matches count that its present version does not have.

What it is compared with: every package and source archive that the plane fetched for this project, also the refused ones, by the licence the
package itself states (an archive: by the word of its registry in the admission record). It trusts the controllers' own folders, which no
agent writes; a file of an admission that is no longer there makes the answer a wait, never a "no copy". A project that fetched nothing has an
empty index. Without a dependency controller no approved policy is there to judge a licence: then a file that names a restricted one waits.

Limits: a copy of code that the plane never fetched is seen only by the licence header it carries; no other index of open source code exists."""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, ReadView, ValidationError, thaw
from asmh.release.licensing import CodeIndex, stated_by, verbatim_refusal
from asmh.security.api import archive_files, wheel_metadata
from asmh.verify.api import Reason

MAX_WORK, MAX_FILE = 1 << 30, 8 << 20          # bytes of one package; a larger single file is data, and no source code


def _wheel(path: Path) -> tuple[str, str | None, dict[str, bytes]]:
    """(name and version, the licence it states, its text files)."""
    text = wheel_metadata(path)
    if text is None:
        raise ValidationError(f"{path.name} has not one METADATA")
    name, licence = stated_by(text.encode())
    with zipfile.ZipFile(path) as z:
        members = [i for i in z.infolist() if not i.is_dir() and ".dist-info/" not in i.filename and i.file_size <= MAX_FILE]
        if sum(i.file_size for i in members) > MAX_WORK:
            raise ValidationError(f"{path.name} unpacks to more than {MAX_WORK >> 30} GiB")
        return name, licence, _texts((i.filename, z.read(i)) for i in members)


def _texts(files: Any) -> dict[str, bytes]:
    return {p: b for p, b in files if b"\0" not in b and len(b) <= MAX_FILE}


class MergeLicences:
    """`packages()` and `archives()`: the project's dependency controller and its source archive controller now, or None."""

    def __init__(self, engine: Any, project_id: str, *, host: Any, target: str, packages: Callable[[], Any], archives: Callable[[], Any] = lambda: None):
        self.engine, self.project_id, self.host, self.target = engine, project_id, host, target
        self.packages, self.archives = packages, archives
        self._read: dict[str, CodeIndex] = {}                    # by the sha256 of the file: what a fetched file holds never changes

    def __call__(self, _task: str, _candidate: str, tree: str) -> list[Reason]:
        packages = self.packages()
        try:
            index = self._index(packages)
            files, before = self._changed(tree)
        except (AsmhError, OSError, ValueError, zipfile.BadZipFile) as e:
            return [Reason("LICENCE_CHECK_ERROR", f"FR-AD-05: nobody can say now whether the change copies licensed code: {getattr(e, 'detail', None) or e}"[:900])]
        policy, profile = (None, "") if packages is None else (packages.doc, packages.org.profile)
        why = verbatim_refusal(files, index, policy=policy, profile=profile, before=before)
        if why is None:
            return []
        return [Reason("LICENCE_CHECK_ERROR", f"FR-AD-05: no approved dependency policy is composed to judge this: {why}") if policy is None else
                Reason("LICENSED_CODE_COPIED", f"FR-AD-05: {why}")]

    def _changed(self, tree: str) -> tuple[dict[str, bytes], dict[str, bytes]]:
        """The regular files the merge brings in, and what those of them that exist already hold on the target."""
        head = self.host.head(self.target)
        if head is None:
            raise ValidationError(f"the target branch {self.target} does not exist")
        now, then = self.host.regular_files(head), self.host.regular_files(tree)
        held = set(now.values())
        new = {p: oid for p, oid in then.items() if oid not in held}
        old = {p: now[p] for p in new if p in now}
        blobs = self.host.blobs({*new.values(), *old.values()})
        return {p: blobs[o] for p, o in new.items()}, {p: blobs[o] for p, o in old.items()}

    # ------------------------------------------------------------------------------------------------ the index
    def _index(self, packages: Any) -> CodeIndex:
        with self.engine.store.read() as u:
            admitted = [thaw(p.data) for p in ReadView(u).projections("record:dependency_admission") if p.data.get("project_id") == self.project_id]
        wanted = {a["sha256"]: (a["ecosystem"], f"{a['name']} {a['version']}") for d in admitted for a in d.get("artifacts") or ()}
        said = {str(r.get("sha256")): ((r.get("facts") or {}).get("versions") or {}).get(str(r.get("version")), {}).get("licence")
                for d in admitted for r in (d.get("view") or {}).get("closure") or ()}
        parts, archives = {}, self.archives()
        for path in _files(packages, "*.whl"):
            sha = _sha(path)
            if sha not in self._read:
                name, licence, texts = _wheel(path)
                self._read[sha] = CodeIndex({name: (licence or "not stated", texts)})
            parts[sha] = self._read[sha]
        for path in _files(archives, "*.tar.gz"):
            sha = _sha(path)
            key = f"{sha} {said.get(sha)}"
            if key not in self._read:
                name = wanted.get(sha, ("", f"source archive {sha[:19]}"))[1]
                self._read[key] = CodeIndex({name: (said.get(sha) or "not stated", _texts((p, b) for p, (_x, b) in archive_files(path.read_bytes()).items()))})
            parts[sha] = self._read[key]
        if gone := sorted(name for sha, (_eco, name) in wanted.items() if sha not in parts):
            raise ValidationError(f"the admitted packages {gone[:5]} are not in the plane's folder of fetched packages")
        return CodeIndex.joined(parts[s] for s in sorted(parts))


def _files(controller: Any, pattern: str) -> list[Path]:
    return [] if controller is None else sorted(p for p in Path(controller.wheelhouse).glob(pattern) if p.is_file())


def _sha(path: Path) -> str:
    with path.open("rb") as f:
        return "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()


def merge_licences(cp: Any, project_id: str, *, host: Any, target: str) -> MergeLicences:
    """The check of a project on the running control plane; its dependency controllers may be composed later."""
    return MergeLicences(cp.engine, project_id, host=host, target=target, packages=lambda: cp._dependencies.get(project_id),
                         archives=lambda: cp._source_archives.get(project_id))


__all__ = ["MergeLicences", "merge_licences"]
