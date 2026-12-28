"""The release file: one tar with everything that runs at a target, so that one digest covers it (FR-RL-02, FR-RL-04).

`install.sh` and the start command of a product need more than what its build command wrote: the committed files (mounted at /src), the
admitted dependencies and the runtime manifest itself. All of them are in the file, and a target runs nothing that is not:

    release.json            what this is: project, commit, tree, name and digest of the build result, dependencies
    runtime-manifest.json   the registered manifest the build and every start follow
    artifact/<name>         what the build command wrote
    src/                    the files of the commit
    deps/<n>/               the packages of the n-th admission the commit lists
    NOTICE                  the licences of those packages and of licensed code in src/, with their texts (asmh.release.licensing)

The same input gives the same bytes: names are sorted, and owners and times are left out."""
from __future__ import annotations

import io
import json
import os
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Mapping

from asmh.core.api import ValidationError, bounded, bytes_digest, canonical_json, record_digest

FORMAT = "asmh-release/1"
ABOUT, RUNTIME, ARTIFACT, SOURCE, DEPENDENCIES, NOTICE = "release.json", "runtime-manifest.json", "artifact", "src", "deps", "NOTICE"
MAX_FILE = 256 << 20                           # of a release file: it is handed over in one call
MAX_UNPACKED, MAX_MEMBERS = 1 << 30, 100_000


def pack(tree: Path, out: Path) -> str:
    """Writes the folder `tree` as a release file; its digest."""
    names = []
    for folder, dirs, files in os.walk(tree):
        names += [os.path.relpath(os.path.join(folder, n), tree) for n in [*dirs, *files]]
    with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as t:
        for name in sorted(names, key=os.fsencode):
            path = tree / name
            info = t.gettarinfo(str(path), arcname=name)
            if not (info.isreg() or info.isdir() or info.issym()):
                if not info.islnk():
                    raise ValidationError(f"{name} is neither a file, a folder nor a link")
                info.type, info.linkname, info.size = tarfile.REGTYPE, "", path.stat().st_size
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            info.mode = 0o755 if info.isdir() or info.mode & 0o111 else 0o644
            if info.isreg():
                with open(path, "rb") as f:
                    t.addfile(info, f)
            else:
                t.addfile(info)
    if out.stat().st_size > MAX_FILE:
        raise ValidationError(f"the release file has {out.stat().st_size} bytes; at most {MAX_FILE} are handed over")
    return "sha256:" + bounded.sha256(out).hexdigest()


def unpack(f: BinaryIO, to: Path) -> None:
    """Any tar into the new folder `to`, within the limits; no member leaves the folder (the `data` filter)."""
    size = 0
    to.mkdir(parents=True)
    try:
        with tarfile.open(fileobj=f) as t:
            for n, m in enumerate(t):
                size += m.size
                if n >= MAX_MEMBERS or size > MAX_UNPACKED:
                    raise ValidationError(f"it unpacks to more than {MAX_UNPACKED} bytes or {MAX_MEMBERS} files")
                t.extract(m, to, filter="data")
    except (tarfile.TarError, EOFError, OSError, ValueError) as e:
        raise ValidationError(f"it cannot be unpacked: {type(e).__name__}: {e}"[:300]) from None


@dataclass(frozen=True)
class Release:
    """An unpacked release file, for a target or a check."""
    root: Path
    digest: str
    about: Mapping[str, Any]
    runtime: Mapping[str, Any]                 # the runtime manifest

    @property
    def artifact(self) -> Path:
        return self.root / ARTIFACT / self.about["artifact"]["name"]


def opened(data: bytes, digest: str, to: Path) -> Release:
    """Unpacks these bytes only if they are the ones the digest names."""
    if bytes_digest(data) != digest:
        raise ValidationError(f"these are not the bytes of {digest}")
    unpack(io.BytesIO(data), to)
    try:
        about, runtime = (json.loads((to / n).read_text("utf-8")) for n in (ABOUT, RUNTIME))
        if about["format"] != FORMAT or about["runtime_manifest_digest"] != record_digest(runtime):
            raise ValueError("it contradicts itself")
        r = Release(to, digest, about, runtime)
        if "sha256:" + bounded.sha256(r.artifact).hexdigest() != about["artifact"]["digest"]:
            raise ValueError("its build result is another file")
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ValidationError(f"{digest} is no {FORMAT} file: {type(e).__name__}: {e}"[:300]) from None
    return r


def described(tree: Path, about: Mapping[str, Any], runtime: Mapping[str, Any]) -> None:
    (tree / ABOUT).write_bytes(canonical_json({"format": FORMAT, **about, "runtime_manifest_digest": record_digest(dict(runtime))}))
    (tree / RUNTIME).write_bytes(canonical_json(dict(runtime)))
