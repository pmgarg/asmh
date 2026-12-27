"""The exact files of a git tree, without git's attribute processing (checkpoint 22 full review FEVALS-01).

``git archive`` reads ``.gitattributes`` from the tree it archives: ``export-ignore`` leaves files out (the attributes
file itself included), ``export-subst`` rewrites file content, and ``text``/``eol`` attributes convert line endings.
A candidate tree is written by an untrusted agent, so an export through ``git archive`` is the source the AGENT chose
to show, while the record still names the whole commit and tree. Every consumer that must see the exact tree (the
person's source review packet, D's frozen candidate, B's merge-tree export) uses :func:`tree_archive` instead:

* the listing is ``git ls-tree -r`` of the tree object and every blob comes from ``git cat-file --batch``: no
  attribute, filter, conversion or substitution is ever applied;
* every blob is hashed and must hash to its object id, and the listing (path, mode, object id) must hash to the tree
  id, so what is exported is exactly the tree that is named, or nothing is;
* the archive is a deterministic PAX tar (mtime 0, uid/gid 0); a submodule (gitlink) is an empty directory carrying its
  commit id in the ``ASMH.gitlink`` PAX header, so :func:`tar_tree_id` can recompute the tree id from the archive
  alone (the person's review CLI checks the packet's ``source.tar`` against the packet's tree before showing it).

Pure plumbing over the repository's object database; nothing here runs candidate code.
"""
from __future__ import annotations

import hashlib
import io
import os
import subprocess
import tarfile
from pathlib import Path
from typing import Any, Callable, Iterable

from asmh.core.interfaces.errors import ValidationError

GITLINK_PAX = "ASMH.gitlink"
_MODES = {"100644": 0o644, "100755": 0o755, "120000": 0o777, "160000": 0o755}
_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent", "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
_HEX = frozenset("0123456789abcdef")


def _git(repo: Path, *args: str, data: bytes | None = None, timeout: float = 120) -> bytes:
    try:
        r = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(repo), *args], input=data,
                           capture_output=True, timeout=timeout, env=_ENV)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValidationError(f"git {args[0]} failed in {repo}: {exc}") from None
    if r.returncode != 0:
        raise ValidationError(f"git {args[0]} failed in {repo}: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout


def _algo(oid: str) -> Callable[..., Any]:
    if len(oid) == 40 and set(oid) <= _HEX:
        return hashlib.sha1
    if len(oid) == 64 and set(oid) <= _HEX:
        return hashlib.sha256
    raise ValidationError(f"not a full git object id: {oid!r}")


def _obj(algo, kind: bytes, body: bytes) -> bytes:
    return algo(kind + b" " + str(len(body)).encode() + b"\0" + body).digest()


def _tree_hash(algo, node: dict) -> bytes:
    items = []
    for name, v in node.items():
        if isinstance(v, dict):
            items.append((name + b"/", b"40000", name, _tree_hash(algo, v)))
        else:
            items.append((name, v[0].encode(), name, v[1]))
    items.sort(key=lambda t: t[0])
    return _obj(algo, b"tree", b"".join(mode + b" " + name + b"\0" + digest for _, mode, name, digest in items))


def _clean(path: bytes) -> bytes:
    parts = path.split(b"/")
    if not path or path.startswith(b"/") or any(p in (b"", b".", b"..") for p in parts) \
            or any(p.lower() == b".git" for p in parts):
        raise ValidationError(f"unsafe path in tree: {path!r}")
    return path


MAX_DEPTH, MAX_PATH = 200, 3000      # V-YC-03: folders in folders and bytes of a path of a commit; past them the host's own tools end
TOO_DEEP = f"the tree holds more than {MAX_DEPTH} folders inside each other, or a path of more than {MAX_PATH} bytes: keep them flatter"


def tree_id_of(entries: list[tuple[bytes, str, str]], like: str) -> str:
    """The id of the tree holding exactly ``entries`` ((path, mode, object id) of every non-tree entry, paths
    relative and '/'-separated), in the object format of ``like`` (a sha1 or sha256 object id)."""
    algo = _algo(like)
    root: dict = {}
    for path, mode, oid in entries:
        if mode not in _MODES:
            raise ValidationError(f"unsupported tree entry mode {mode} for {path!r}")
        *dirs, name = _clean(path).split(b"/")
        if len(dirs) > MAX_DEPTH or len(path) > MAX_PATH:
            raise TreeRefused(TOO_DEEP)
        node = root
        for d in dirs:
            node = node.setdefault(d, {})
            if not isinstance(node, dict):
                raise ValidationError(f"{path!r}: a parent is also a file")
        if name in node:
            raise ValidationError(f"{path!r} appears twice")
        node[name] = (mode, bytes.fromhex(oid))
    return _tree_hash(algo, root).hex()


def read_blobs(repo: Path | str, oids: Iterable[str], *, timeout: float = 120) -> dict[str, bytes]:
    """{object id: content} of blobs of ``repo``, each hashed against its id."""
    want = list(dict.fromkeys(oids))
    contents: dict[str, bytes] = {}
    if not want:
        return contents
    out = _git(Path(repo), "cat-file", "--batch", data="".join(f"{o}\n" for o in want).encode(), timeout=timeout)
    i = 0
    for oid in want:
        nl = out.index(b"\n", i)
        head = out[i:nl].decode(errors="replace").split(" ")
        if len(head) != 3 or head[0] != oid or head[1] != "blob":
            raise ValidationError(f"object {oid} is not a readable blob ({' '.join(head)[:80]})")
        size = int(head[2])
        body = out[nl + 1:nl + 1 + size]
        if len(body) != size or out[nl + 1 + size:nl + 2 + size] != b"\n":
            raise ValidationError(f"object {oid}: truncated")
        if _obj(_algo(oid), b"blob", body).hex() != oid:
            raise ValidationError(f"object {oid} does not hash to its id")
        contents[oid] = body
        i = nl + 2 + size
    return contents


class TreeRefused(ValidationError):
    """V-RD-04: the commit's own tree holds something nobody may write out or record (a link that leaves it, two names that
    read alike). It is what the author committed, so a repair can remove it: never a fault or a wait of the reader."""


def shown_path(path: str) -> str:
    """V-RD-04: a file name as text every record, digest and message can hold. Git and Linux allow names that are not
    UTF-8 (Python shows their bytes as lone surrogates, which no record can store): such a byte is written ``\\xNN``, as
    asmh.sched.integration.githost writes it. Any other name is returned unchanged."""
    return os.fsencode(path).decode("utf-8", "backslashreplace")


def tree_archive(repo: Path | str, rev: str, *, timeout: float = 120) -> tuple[bytes, str, list[str]]:
    """(tar bytes, tree id, paths) of the tree of ``rev`` (a commit or tree id) in ``repo``: every tracked file with
    the exact bytes and mode of its blob, every symlink as a link, every submodule as an empty directory. No
    ``.gitattributes`` (export-ignore, export-subst, eol, filters) of the tree, the repository or the user applies."""
    repo = Path(repo)
    from asmh.core.gitobjects import GitObjects
    with GitObjects(repo) as g:                      # V-XE-01: git itself takes a commit's tree from a commit-graph file if there is one
        tree = g.tree_of(g.resolve(rev))
    listing: list[tuple[bytes, str, str]] = []
    try:
        listed = _git(repo, "ls-tree", "-r", "-z", "--full-tree", tree, timeout=timeout)
    except ValidationError as e:
        if "allowed tree depth" in str(e):                                                    # git's own limit, 2048 folders
            raise TreeRefused(TOO_DEEP) from None
        raise
    for rec in listed.split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, _kind, oid = meta.decode().split(" ")
        listing.append((path, mode, oid))
    if tree_id_of(listing, tree) != tree:
        raise ValidationError(f"the listing of tree {tree} does not hash to it")
    blobs = [oid for _p, mode, oid in listing if mode != "160000"]
    contents = read_blobs(repo, blobs, timeout=timeout)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT, encoding="utf-8",
                      errors="surrogateescape") as t:
        for path, mode, oid in listing:
            ti = tarfile.TarInfo(path.decode("utf-8", "surrogateescape"))
            ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname, ti.mode = 0, 0, 0, "", "", _MODES[mode]
            if mode == "160000":
                ti.type, ti.pax_headers = tarfile.DIRTYPE, {GITLINK_PAX: oid}
                t.addfile(ti)
            elif mode == "120000":
                ti.type, ti.linkname = tarfile.SYMTYPE, contents[oid].decode("utf-8", "surrogateescape")
                t.addfile(ti)
            else:
                ti.size = len(contents[oid])
                t.addfile(ti, io.BytesIO(contents[oid]))
    return buf.getvalue(), tree, [p.decode("utf-8", "surrogateescape") for p, _m, _o in listing]


def extract_tree(data: bytes, dest: Path, *, outside: bool = True) -> None:
    """Write the files of a :func:`tree_archive` into ``dest`` with the tar ``data`` filter. A link that is absolute or leaves the tree is
    refused (TreeRefused: what the commit's author wrote, never a crash of the reader); ``outside=False`` leaves such links out instead,
    for a reader that names what it did not get."""
    def keep(m: tarfile.TarInfo, path: str) -> tarfile.TarInfo | None:
        try:
            up = m.linkname.split("/")
            if m.issym() and next((i for i, x in enumerate(up) if x != ".."), len(up)) > m.name.count("/"):
                raise tarfile.LinkOutsideDestinationError(m, m.linkname)   # also one that comes back by the name ``dest`` happens to have
            return tarfile.data_filter(m, path)
        except (tarfile.AbsoluteLinkError, tarfile.LinkOutsideDestinationError) as e:
            if outside:
                raise TreeRefused(f"the tree has a symbolic link that leaves it ({e}): keep every link inside the repository, or replace it "
                                      "by the file") from None
            return None
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        t.extractall(dest, filter=keep)


def tar_tree_id(data: bytes, like: str) -> tuple[str, list[str]]:
    """(the git tree id, the file paths) of the tree a tar (as :func:`tree_archive` writes it) holds, computed from
    the archive alone in the object format of ``like``. Regular files are blobs (mode 100755 when the owner may
    execute, else 100644), symlinks are links, a directory with the ``ASMH.gitlink`` header is a submodule and other
    directories are implied by their files. Any other member (hard link, device, fifo), an unsafe or repeated path
    refuses the archive."""
    algo = _algo(like)
    entries: list[tuple[bytes, str, str]] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:", encoding="utf-8", errors="surrogateescape") as t:
            for m in t:
                raw = m.name.encode("utf-8", "surrogateescape")
                if m.isdir():
                    gl = m.pax_headers.get(GITLINK_PAX)
                    if gl is not None:
                        _algo(gl)
                        entries.append((raw, "160000", gl))
                    continue
                if m.issym():
                    entries.append((raw, "120000", _obj(algo, b"blob", m.linkname.encode(
                        "utf-8", "surrogateescape")).hex()))
                elif m.isreg():
                    f = t.extractfile(m)
                    body = f.read() if f is not None else b""
                    entries.append((raw, "100755" if m.mode & 0o100 else "100644", _obj(algo, b"blob", body).hex()))
                else:
                    raise ValidationError(f"archive member {m.name!r} is not a file, link or submodule")
    except tarfile.TarError as exc:
        raise ValidationError(f"not a readable tar archive: {exc}") from None
    return tree_id_of(entries, like), [p.decode("utf-8", "surrogateescape") for p, _m, _o in entries]


__all__ = ["GITLINK_PAX", "TreeRefused", "extract_tree", "shown_path", "tar_tree_id", "tree_archive", "tree_id_of"]
