"""Copy a tree out of an ext4 drive of a finished VM without root (debugfs), complete or not at all (internal review VM-06).

debugfs exits 0 whatever happened, so its exit code proves nothing. The copy is compared with the drive's own directory listing
(every folder, file and link by name, every file by size), and any fault debugfs reports on the way is an error. Names are never put into
a debugfs command: the whole tree is dumped by one request and folders are listed by inode number, so a name with a quote, a
blank or a line break is an ordinary name."""
from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

from asmh.core.api import ValidationError, holes

# read from the start, one whole entry after the other: a name can hold anything but "/", also a line like debugfs' own
_LINE = re.compile(rb"/(\d+)/(\d{6})/\d+/\d+/([^/]*)/(\d*)/\n|debugfs: ls -p <(\d+)>\n|\n")
_HARMLESS = (b"while changing ownership of",)       # the caller is not root: the copy belongs to whoever runs it


MAX_DEPTH, MAX_PATH = 200, 3000       # folders in folders, bytes of a path; no project comes near, and the host's tools end soon after


class NoFolder(ValidationError):
    """The drive was read and holds no such folder, or none that can be a project's: what the guest left, no fault of the reader's."""


def _debugfs(image: Path, *requests: str, timeout: float = 1200) -> bytes:
    """The output of the requests; ValidationError when debugfs says anything but its banner."""
    r = subprocess.run(["debugfs", "-f", "-", str(image)], input="".join(f"{q}\n" for q in requests).encode(), capture_output=True,
                       timeout=timeout)
    said = [ln for ln in r.stderr.splitlines() if ln.strip() and not re.match(rb"debugfs \d", ln) and not any(h in ln for h in _HARMLESS)]
    if r.returncode != 0 or said:
        raise ValidationError(f"the drive {Path(image).name} could not be read completely: "
                              f"{b'; '.join(said[:3]).decode('utf-8', 'replace')[:300] or r.returncode}")
    return r.stdout


def _entries(image: Path, folders: list[int]) -> list[list[tuple[int, int, bytes, int]]]:
    """Per folder (by inode): (inode, mode, name, size) of what it holds."""
    out = _debugfs(image, *(f"ls -p <{i}>" for i in folders))
    asked, listed, at = [], [], 0
    while at < len(out):
        m = _LINE.match(out, at)
        if m is None or (m[1] and not listed):
            raise ValidationError(f"the drive {Path(image).name} has no readable listing")
        if m[5]:
            asked.append(int(m[5]))
            listed.append([])
        elif m[1]:
            listed[-1].append((int(m[1]), int(m[2], 8), m[3], int(m[4] or 0)))
        at = m.end()
    if asked != folders:
        raise ValidationError(f"the drive {Path(image).name} has no readable listing")
    if any({b".", b".."} - {e[2] for e in one} for one in listed):         # every folder holds itself and its parent
        raise ValidationError(f"the drive {Path(image).name} has an unreadable folder")
    return [[e for e in one if e[2] not in (b".", b"..")] for one in listed]


def listing(image: Path, path: str = "/") -> dict[bytes, tuple[str, int]]:
    """{relative path: (dir | file | link, size of a file)} of the tree at ``path``. Sockets, pipes and devices are not copied by
    anyone and are left out."""
    folder = 2
    for name in [n for n in path.encode().split(b"/") if n]:
        folder = next((ino for ino, mode, n, _s in _entries(image, [folder])[0] if n == name and stat.S_ISDIR(mode)), 0)
        if not folder:
            raise NoFolder(f"the drive {Path(image).name} has no folder {path}")
    out: dict[bytes, tuple[str, int]] = {}
    level, seen = [(folder, b"")], {folder}
    while level:
        below = []
        for (_ino, at), found in zip(level, _entries(image, [i for i, _ in level])):
            for ino, mode, name, size in found:
                rel = at + name
                if rel.count(b"/") > MAX_DEPTH or len(rel) > MAX_PATH:                      # V-YC-03
                    raise NoFolder(f"{path} on the drive {Path(image).name} holds more than {MAX_DEPTH} folders inside each other, "
                                   f"or a path of more than {MAX_PATH} bytes")
                if stat.S_ISDIR(mode):
                    if ino in seen:
                        raise ValidationError(f"the drive {Path(image).name} has a folder inside itself")
                    seen.add(ino)
                    out[rel] = ("dir", 0)
                    below.append((ino, rel + b"/"))
                elif stat.S_ISREG(mode):
                    out[rel] = ("file", size)
                elif stat.S_ISLNK(mode):
                    out[rel] = ("link", 0)
        level = below
    return out


class MadeOfHoles(ValidationError):
    """The drive's files claim more than the drive can hold: they are made of holes, the doing of what ran there, and a copy would fill
    the host's disk."""


def size_problem(image: Path, tree: dict[bytes, tuple[str, int]]) -> str:
    size = Path(image).stat().st_size
    return f"files larger than the {size >> 20} MB of its drive" if sum(n for _kind, n in tree.values()) > size else ""


def _on_host(root: Path) -> tuple[dict[bytes, tuple[str, int]], dict[bytes, int]]:
    """What the copy holds; and all of it is opened to its owner. A program in the VM may have closed files and folders against itself.
    The caller is an ordinary user, who could neither read, move nor remove them; Git records none of these mode bits. The second
    result: the modes that were changed, as they were."""
    out: dict[bytes, tuple[str, int]] = {}
    was: dict[bytes, int] = {}

    def open_to_owner(at: bytes, name: bytes, mode: int, need: int) -> None:
        if mode & need != need:
            was[name] = mode
            os.chmod(at, mode | need)

    def folder(at: bytes, rel: bytes) -> None:
        open_to_owner(at, rel.rstrip(b"/"), stat.S_IMODE(os.lstat(at).st_mode), 0o700)
        for e in os.scandir(at):
            st = e.stat(follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                out[rel + e.name] = ("dir", 0)
                folder(e.path, rel + e.name + b"/")
            elif stat.S_ISLNK(st.st_mode):
                out[rel + e.name] = ("link", 0)
            else:
                out[rel + e.name] = ("file", st.st_size)
                if stat.S_ISREG(st.st_mode):
                    open_to_owner(e.path, rel + e.name, stat.S_IMODE(st.st_mode), 0o400)
    folder(os.fsencode(root), b"")
    return out, was


def dump_tree(image: Path, path: str, dest: Path) -> dict[bytes, int]:
    """Copy what the drive's folder ``path`` holds into the new folder ``dest``, open to its owner, or raise ValidationError.
    Returns the modes, by name, of what had to be opened for that."""
    dest = Path(dest)
    if re.search(r'[\s"\\<>]', f"{path}{dest}"):
        raise ValidationError("the drive's folder and the destination are the caller's own plain paths")
    want = listing(image, path)
    if problem := size_problem(image, want):
        raise MadeOfHoles(f"{path} holds {problem}")
    dest.mkdir()
    name = path.rstrip("/").rsplit("/", 1)[-1]
    _debugfs(image, f"rdump {path} {dest}")
    copied = dest / name                                # debugfs makes the folder itself, except for the root
    if not copied.is_dir():
        raise ValidationError(f"{path} was not copied")
    have, was = _on_host(copied)
    if name:
        top = dest / f".asmh-top-{os.urandom(6).hex()}"  # it may hold an entry of its own name
        copied.rename(top)
        for p in list(top.iterdir()):
            p.rename(dest / p.name)
        top.rmdir()
    if have != want:
        wrong = sorted(k for k in want.keys() | have.keys() if want.get(k) != have.get(k))
        raise ValidationError(f"the copy of {path} is not what the drive holds: {len(wrong)} of {len(want)} entries differ, "
                              f"for example {wrong[0].decode('utf-8', 'replace')[:120]!r}")
    for rel, (kind, size) in have.items():               # debugfs wrote every hole out; each session could add a drive full of them (V-YEE-03)
        if kind == "file" and size >= holes.SMALL and stat.S_ISREG(os.lstat(at := os.path.join(os.fsencode(dest), rel)).st_mode):
            holes.dig(at)
    return was


__all__ = ["MadeOfHoles", "NoFolder", "dump_tree", "listing", "size_problem"]
