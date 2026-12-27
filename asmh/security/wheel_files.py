"""Admitted packages placed by a process that has neither the admission service nor an installer: the verification controller's service.

It is given the wheels, not an installed tree: the candidate's commit names the sha256 of each (``asmh.deps.json``), so what is unpacked here is
what the commit says, whoever handed it over. That the packages are admitted is the merge check's matter; the service has no admission records.

Unpacked as ``pip install --target`` lays a wheel out (purelib, platlib and data at the root, scripts in ``bin``), without compiling anything and
without the start scripts of entry points: a step starts a program through an interpreter, and the interpreter's own metadata is there."""
from __future__ import annotations

import stat
import zipfile
from pathlib import Path, PurePosixPath
from typing import Sequence

from asmh.core.api import ValidationError
from asmh.security.dep_install import AdmittedArtifact, InstallRefused, admitted_wheels

MAX_UNPACKED = 4 << 30          # bytes of one closure, as the archives state them; zipfile unpacks no more than an entry states
MAX_MEMBERS = 200_000
_ROOTS = {"purelib": ".", "platlib": ".", "data": ".", "scripts": "bin"}


def _placed(name: str) -> PurePosixPath | None:
    """Where a member of a wheel goes below the target; None: nowhere (C headers)."""
    p = PurePosixPath(name)
    if not p.parts or p.is_absolute() or ".." in p.parts or "\\" in name or "\0" in name:
        raise InstallRefused(f"a wheel member leaves its folder: {name!r}"[:200])
    if p.parts[0].endswith(".data") and len(p.parts) > 2:
        root = _ROOTS.get(p.parts[1])
        return None if root is None else PurePosixPath(root, *p.parts[2:])
    return p


def place_wheels(wheels: Path, declared: Sequence[tuple[str, str, str]], target: Path) -> None:
    """Unpack into ``target`` exactly the wheels ``declared`` names as (name, version, sha256). :class:`ValidationError`: a file is missing, is
    another package than its hash is declared for, or was not declared. :class:`InstallRefused`: a declared package cannot be laid out."""
    found, problems = admitted_wheels(wheels, [AdmittedArtifact("pypi", n, v, h, "declared") for n, v, h in declared])
    extra = sum(1 for _ in Path(wheels).iterdir()) - len({f for f, _text in found.values()})
    if not problems and extra:
        problems = [f"{extra} file(s) that are not declared"]
    if problems:
        raise ValidationError("; ".join(problems)[:600])
    target, size, count = Path(target), 0, 0
    target.mkdir(parents=True, exist_ok=True)
    for name in sorted(found):
        with zipfile.ZipFile(found[name][0]) as z:
            for m in z.infolist():
                size, count = size + m.file_size, count + 1
                if size > MAX_UNPACKED or count > MAX_MEMBERS:
                    raise InstallRefused(f"{name}: the packages unpack to more than {MAX_UNPACKED >> 30} GiB or {MAX_MEMBERS} files")
                mode = m.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise InstallRefused(f"{name}: {m.filename!r} is a link"[:200])
                to = None if m.is_dir() else _placed(m.filename)
                if to is None:
                    continue
                out = target / to
                try:
                    out.parent.mkdir(parents=True, exist_ok=True)
                    with z.open(m) as src, out.open("wb") as dst:
                        while part := src.read(1 << 20):
                            dst.write(part)
                except (FileExistsError, IsADirectoryError, NotADirectoryError):
                    raise InstallRefused(f"{name}: {m.filename!r} is a file in one package and a folder in another"[:300]) from None
                out.chmod(0o755 if mode & 0o111 or to.parts[0] == "bin" else 0o644)


__all__ = ["place_wheels"]
