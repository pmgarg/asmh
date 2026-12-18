"""CP23 full review F-EVALS-02: the interpreter and standard library that run the gate are checked against an
INDEPENDENT, reviewed pin, never against themselves.

Before, ``execution_identity.interpreter_identity`` measured ``executable_sha256`` and ``stdlib_sha256`` of the running
interpreter and ``problems()`` required them only to be non-empty: an interpreter vouched for itself, and one line
planted in a copied interpreter's ``json/__init__.py`` ran inside ``python -I -S tools/execution_gate.py`` (exit 0).

Trust anchor (what this check trusts, who can write it):

* the PIN ``governance/interpreter-pin.txt`` of the checkout (``PIN_PATH``): a tracked file under the protected
  ``governance/`` tree, produced by ``tools/interpreter_pin.py make`` from INDEPENDENT provenance (the
  python-build-standalone release archive whose SHA-256 its release ``SHA256SUMS`` names, or the Debian package
  database ``/var/lib/dpkg/info/*.md5sums``/conffiles for the system interpreter) and approved by the owner. Only the
  owner's reviewed change to the trusted ref writes it; the checkout identity binds it to the commit (a changed,
  older, emptied or deleted pin makes the checkout dirty and is refused), and the protected workflow step
  (``tools/verify_interpreter_pin.sh``) checks with git that it is the committed file before any Python runs;
* per pinned interpreter: its real executable path, version, bytecode tag, base prefix, the installation ROOTS and
  ``manifest_sha256``, a digest of every non-directory entry under the roots (type, permission bits, path, link
  target) and of the content of every file and of every link's target file (``sitecustomize.py -> /etc/...``),
  bytecode caches INCLUDED (cp23 fix wave 2, P2-EVALS-01: a ``__pycache__/*.pyc`` planted, edited, added or removed
  after the pin changes the digest; before, caches were excluded and a planted stdlib ``.pyc`` stamped with its
  source's mtime and size passed and ran). The digest is defined so that coreutils/findutils reproduce it byte for byte without Python
  (``manifest_shell``), which is what the workflow step does.

What it does NOT trust: anything the running interpreter says about itself (its version string is compared, never
used to select the entry), its RECORD/metadata, a pin anywhere but the checkout's ``governance/`` path (no environment
variable or argument redirects it in production), a pin inside the interpreter's own tree.

BOOTSTRAP LIMIT (stated honestly). ``check_running`` uses only built-in modules (``sys``, ``posix``, ``_sha2``: they
are compiled into the executable, so no standard-library source runs for this check) and is called by the gate and
the paid-step launcher BEFORE they import anything else. But the interpreter has already executed its start-up
modules (``encodings``, ``codecs``, ``io``, ``abc`` from the standard library directory, the rest frozen into the
executable) and the executable itself: a fully compromised interpreter can lie about itself (``_sha2`` or ``posix``
replaced in the binary, a planted ``encodings`` that patches them). The in-process check therefore detects a planted
standard library before any OTHER module of it runs (the reviewer's json probe: the planted code never runs), but it
is not the root of trust. The root of trust is the protected workflow step that verifies the interpreter bytes with
separate tools (``sh``, ``find``, ``sort``, ``sha256sum``, ``git``: root-owned runner image binaries) against the
committed pin BEFORE Python is started at all (before ``uv sync``, which runs the interpreter to query it).

Standard library only, and at module level BUILT-INS only (this module is imported before anything is verified).
Development evidence plumbing: it decides nothing about qualification.
"""
import sys
import posix
import _sha2

PIN_PATH = "governance/interpreter-pin.txt"
FORMAT = "asmh-interpreter-pin/1"
KEYS = frozenset({"label", "kind", "version", "cache_tag", "executable", "base_prefix", "root", "files",
                  "manifest_sha256", "provenance"})
REQUIRED = ("label", "kind", "version", "cache_tag", "executable", "base_prefix", "root", "files", "manifest_sha256")
KINDS = frozenset({"standalone", "system"})
_IFMT, _IFDIR, _IFREG, _IFLNK = 0o170000, 0o040000, 0o100000, 0o120000
_TYPE = {0o040000: "d", 0o100000: "f", 0o120000: "l", 0o010000: "p", 0o140000: "s", 0o020000: "c", 0o060000: "b"}
_HEX = frozenset("0123456789abcdef")


class PinError(Exception):
    """The pin cannot be read or parsed."""


# ------------------------------------------------------------------------------------------------ paths (no os.path)
def _join(a: str, b: str) -> str:
    return a.rstrip("/") + "/" + b if a != "/" else "/" + b


def _dirname(p: str) -> str:
    d = p.rsplit("/", 1)[0]
    return d or "/"


def realpath(p: str, _depth: int = 0) -> str:
    """os.path.realpath, with built-ins only (absolute result; symbolic links resolved component by component)."""
    if _depth > 40:
        raise OSError("too many levels of symbolic links: " + p)
    if not p.startswith("/"):
        p = _join(posix.getcwd(), p)
    out = "/"
    parts = [x for x in p.split("/") if x and x != "."]
    i = 0
    while i < len(parts):
        part = parts[i]
        i += 1
        if part == "..":
            out = _dirname(out)
            continue
        cand = _join(out, part)
        try:
            st = posix.lstat(cand)
        except OSError:
            out = cand                       # a missing component: kept as is (as realpath does)
            continue
        if st.st_mode & _IFMT == _IFLNK:
            target = posix.readlink(cand)
            base = target if target.startswith("/") else _join(out, target)
            out = realpath(base, _depth + 1)
        else:
            out = cand
    return out


def inside(p: str, root: str) -> bool:
    return p == root or p.startswith(root.rstrip("/") + "/")


# ------------------------------------------------------------------------------------------------ hashing
def file_sha256(path: str) -> str:
    """Hex SHA-256 of the file at `path` (links followed, as sha256sum does)."""
    h = _sha2.sha256()
    fd = posix.open(path, posix.O_RDONLY)
    try:
        while True:
            chunk = posix.read(fd, 1 << 20)
            if not chunk:
                break
            h.update(chunk)
    finally:
        posix.close(fd)
    return h.hexdigest()


def _entries(root: str, out: list) -> None:
    """`find ROOT ! -type d -print` (no link followed; bytecode caches included), into `out` as (path, lstat)."""
    try:
        st = posix.lstat(root)
    except OSError:
        out.append((root, None))
        return
    if st.st_mode & _IFMT != _IFDIR:
        out.append((root, st))
        return
    try:
        names = posix.listdir(root)
    except OSError:
        out.append((root, None))
        return
    for name in names:
        _entries(_join(root, name), out)


def manifest(roots: list) -> tuple:
    """(manifest bytes, number of entries, problems) of the installation `roots`: exactly the bytes of

        { find ROOTS ! -type d -printf '%y %m %p -> %l\\n' | LC_ALL=C sort
          find ROOTS -xtype f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum; }

    (``manifest_shell``): every non-directory entry (type, permission bits, path, link target), then the SHA-256 of
    every regular file and of every link's final target file, bytecode caches (``__pycache__``) included. A path
    sha256sum would escape (newline, backslash) or an unreadable entry is a problem (refused: the shell digest could
    not be the same)."""
    entries: list = []
    problems: list = []
    for r in roots:
        _entries(r, entries)
    meta: list = []
    files: list = []
    for path, st in entries:
        if st is None:
            problems.append(path + ": missing or unreadable")
            continue
        if "\n" in path or "\\" in path:
            problems.append(repr(path) + ": a path with a newline or backslash")
            continue
        kind = _TYPE.get(st.st_mode & _IFMT, "U")
        target = posix.readlink(path) if kind == "l" else ""
        meta.append((kind + " " + format(st.st_mode & 0o7777, "o") + " " + path + " -> " + target + "\n")
                     .encode("utf-8", "surrogateescape"))
        try:
            final = posix.stat(path) if kind == "l" else st
        except OSError:
            continue                          # a dangling link: listed, no content (find -xtype f is false)
        if final.st_mode & _IFMT == _IFREG:
            files.append(path)
    meta.sort()
    body = b"".join(meta)
    for path in sorted(files, key=lambda p: p.encode("utf-8", "surrogateescape")):
        try:
            body += (file_sha256(path) + "  " + path + "\n").encode("utf-8", "surrogateescape")
        except OSError:
            problems.append(path + ": unreadable")
    return body, len(meta), problems


def manifest_sha256(roots: list) -> tuple:
    """(hex digest, entries, problems) of manifest(roots)."""
    body, n, problems = manifest(roots)
    return _sha2.sha256(body).hexdigest(), n, problems


# ------------------------------------------------------------------------------------------------ the pin
def read_text(path: str) -> str:
    fd = posix.open(path, posix.O_RDONLY)
    try:
        data = b""
        while True:
            chunk = posix.read(fd, 1 << 16)
            if not chunk:
                break
            data += chunk
    finally:
        posix.close(fd)
    return data.decode("utf-8")


def parse(text: str) -> list:
    """The pinned interpreters of a pin text: [{key: value, "root": [..], "provenance": [..]}]. PinError when the
    format line is missing, a key is unknown or a required one is absent, a value is malformed, or two entries pin
    the same executable."""
    entries: list = []
    fmt = None
    cur = None
    for n, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[interpreter]":
            cur = {"root": [], "provenance": []}
            entries.append(cur)
            continue
        key, sep, value = line.partition(" = ")
        key, value = key.strip(), value.strip()
        if not sep:
            raise PinError("line " + str(n) + ": not 'key = value'")
        if cur is None:
            if key != "format" or fmt is not None:
                raise PinError("line " + str(n) + ": only the format line precedes the first [interpreter]")
            fmt = value
            continue
        if key not in KEYS:
            raise PinError("line " + str(n) + ": unknown key " + repr(key))
        if key in ("root", "provenance"):
            cur[key].append(value)
        elif key in cur:
            raise PinError("line " + str(n) + ": duplicate key " + repr(key))
        else:
            cur[key] = value
    if fmt != FORMAT:
        raise PinError("not an " + FORMAT + " pin (format line " + repr(fmt) + ")")
    seen = set()
    for e in entries:
        missing = [k for k in REQUIRED if not e.get(k)]
        if missing:
            raise PinError("pinned interpreter " + repr(e.get("label")) + " has no " + ", ".join(missing))
        if e["kind"] not in KINDS:
            raise PinError("pinned interpreter " + e["label"] + ": unknown kind " + repr(e["kind"]))
        d = e["manifest_sha256"]
        if not (len(d) == 64 and set(d) <= _HEX) or not e["files"].isdigit():
            raise PinError("pinned interpreter " + e["label"] + ": malformed manifest_sha256 or files")
        for p in [e["executable"], e["base_prefix"], *e["root"]]:
            if not p.startswith("/") or "//" in p or "/./" in p or "/../" in p or p.endswith(("/.", "/..")):
                raise PinError("pinned interpreter " + e["label"] + ": " + repr(p) + " is not an absolute path")
        for i, a in enumerate(e["root"]):
            for b in e["root"][i + 1:]:
                if inside(a, b) or inside(b, a):
                    raise PinError("pinned interpreter " + e["label"] + ": overlapping roots " + a + ", " + b)
        if e["executable"] in seen:
            raise PinError("two pinned interpreters name the executable " + e["executable"])
        seen.add(e["executable"])
    return entries


def load(repo: str, *, pin_file: str = None) -> list:
    """The pinned interpreters of the checkout at `repo` (its ``governance/interpreter-pin.txt``; `pin_file` only for
    the review tool, tools/interpreter_pin.py verify: no production caller redirects it)."""
    path = pin_file or _join(repo, PIN_PATH)
    try:
        text = read_text(path)
    except FileNotFoundError:
        raise PinError("no interpreter pin " + PIN_PATH + " in the checkout (the reviewed governance pin is "
                       "required: tools/interpreter_pin.py make, owner-approved)") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise PinError("the interpreter pin " + PIN_PATH + " is unreadable: " + type(exc).__name__) from None
    entries = parse(text)
    if not entries:
        raise PinError("the interpreter pin " + PIN_PATH + " pins no interpreter (empty)")
    return entries


def _running_paths(skip: list) -> tuple:
    """(existing sys.path entries, loaded module files) of this process, real paths, `skip` (the checkout's own
    entries the caller added) left out."""
    paths, files = [], []
    for entry in list(sys.path):
        if not entry or entry in skip:
            continue
        try:
            posix.stat(entry)
        except OSError:
            continue
        paths.append(realpath(entry))
    for name, m in list(sys.modules.items()):
        f = getattr(m, "__file__", None)
        if isinstance(f, str) and f:
            files.append((name, realpath(f)))
    return paths, files


def check_running(repo: str, *, skip_paths: list = (), executable: str = None, prune: bool = False,
                  pin_file: str = None) -> tuple:
    """(problems, matching pin entry or None) for THIS interpreter against the checkout's pin. Refused: no pin, an
    empty or malformed pin, an interpreter whose real executable no entry names (an alternate interpreter or path),
    a version, bytecode tag or base prefix other than the entry's, a standard-library path or loaded start-up module
    outside the entry's roots, and any difference of the installation from ``manifest_sha256`` (a planted, edited,
    added or removed file). `prune`: remove sys.path entries that do not exist (``python312.zip``) so a file
    created there after this check is never imported. Built-ins only."""
    skip = [realpath(s) for s in skip_paths] + list(skip_paths)
    try:
        entries = load(repo, pin_file=pin_file)
    except PinError as exc:
        return [str(exc)], None
    exe = realpath(executable or sys.executable)
    match = [e for e in entries if e["executable"] == exe]
    if not match:
        return ["the interpreter " + exe + " is not pinned in " + PIN_PATH + " (pinned: "
                + ", ".join(e["executable"] for e in entries) + ")"], None
    e = match[0]
    out = []
    roots = e["root"]
    if not any(inside(exe, r) for r in roots):
        out.append("the pinned executable " + exe + " is outside its pinned roots")
    if executable is None:
        if sys.version.split()[0] != e["version"]:
            out.append("interpreter version " + sys.version.split()[0] + " is not the pinned " + e["version"])
        if sys.implementation.cache_tag != e["cache_tag"]:
            out.append("bytecode tag " + str(sys.implementation.cache_tag) + " is not the pinned " + e["cache_tag"])
        if realpath(sys.base_prefix) != e["base_prefix"]:
            out.append("base prefix " + realpath(sys.base_prefix) + " is not the pinned " + e["base_prefix"])
        paths, files = _running_paths(skip)
        for p in paths:
            if not any(inside(p, r) for r in roots) and not any(inside(p, s) for s in skip):
                out.append("sys.path " + p + " is outside the pinned interpreter's roots")
        for name, f in files:
            if not any(inside(f, r) for r in roots) and not any(inside(f, s) for s in skip):
                out.append("start-up module " + name + " was loaded from " + f + ", outside the pinned roots")
        if prune:
            for entry in list(sys.path):
                try:
                    posix.stat(entry)
                except OSError:
                    sys.path.remove(entry)
    digest, n, problems = manifest_sha256(roots)
    out += problems
    if digest != e["manifest_sha256"] or str(n) != e["files"]:
        out.append("the interpreter installation " + ", ".join(roots) + " differs from its pin " + e["label"]
                   + " (manifest sha256:" + digest + " with " + str(n) + " entries; pinned sha256:"
                   + e["manifest_sha256"] + " with " + e["files"] + "): a planted, edited, added or removed file")
    return out, e


def manifest_shell() -> str:
    """The POSIX shell + coreutils/findutils pipeline whose output's SHA-256 is manifest_sha256 (roots as "$@")."""
    return ("{ find \"$@\" ! -type d -printf '%y %m %p -> %l\\n' | LC_ALL=C sort; "
            "find \"$@\" -xtype f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum; } "
            "| sha256sum")


__all__ = ["FORMAT", "PIN_PATH", "PinError", "check_running", "file_sha256", "inside", "load", "manifest",
           "manifest_sha256", "manifest_shell", "parse", "realpath"]
