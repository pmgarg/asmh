#!/usr/bin/env python3
"""Produce and verify the interpreter pin (CP23 full review F-EVALS-02; asmh.evals.interpreter_pin). Standard
library only. Run it with a TRUSTED interpreter (e.g. the runner image's system Python, root-owned), never with the
interpreter being pinned: ``make`` checks the target installation's bytes against its independent provenance FIRST
and only then starts the target (``-I -S``) to read its version, bytecode tag and paths.

  # uv-managed CPython: the python-build-standalone archive and the SHA-256 its release SHA256SUMS names
  python3 -I tools/interpreter_pin.py make \\
      --python ~/.local/share/uv/python/cpython-3.12.13-linux-x86_64-gnu/bin/python3.12 \\
      --archive cpython-3.12.13+20260718-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz \\
      --archive-sha256 5854aa6e...

  # Ubuntu's system Python: every file (and link target) against the Debian package database's md5sums/conffiles
  python3 -I tools/interpreter_pin.py make --python /usr/bin/python3.12 --dpkg

  # print the header + entries to governance/interpreter-pin.txt (a PROTECTED file: an owner-reviewed change)
  python3 -I tools/interpreter_pin.py header

  # check an interpreter (not running it) against a pin; print its manifest for a diff
  python3 -I tools/interpreter_pin.py verify --python /usr/bin/python3.12 [--pin governance/interpreter-pin.txt]
  python3 -I tools/interpreter_pin.py manifest --python /usr/bin/python3.12 --pin governance/interpreter-pin.txt

``make`` refuses (exit 1) when an installed file differs from its provenance, except the files the installer
itself writes (standalone: ``BUILD``, ``lib/pythonX.Y/EXTERNALLY-MANAGED`` and uv's rewritten
``_sysconfigdata_*.py``, accepted only when it is nothing but one literal ``build_time_vars`` dictionary); each such
file is listed with its digest on a ``provenance`` line for the reviewer. The system kind refuses a file no Debian
package owns or whose md5 differs.
"""
import ast
import fnmatch
import glob
import hashlib
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from asmh.evals import interpreter_pin as IP  # noqa: E402

INSTALLER_WRITTEN = ("BUILD", "lib/python*/EXTERNALLY-MANAGED", "lib/python*/_sysconfigdata_*.py")


def _query(python: str) -> dict:
    code = ("import sys,json;print(json.dumps({'version':sys.version.split()[0],"
            "'cache_tag':sys.implementation.cache_tag,'base_prefix':sys.base_prefix,'path':sys.path}))")
    out = subprocess.run([python, "-I", "-S", "-B", "-c", code], capture_output=True, text=True, check=True, timeout=60,
                         env={"PATH": "/usr/bin:/bin"}).stdout
    return json.loads(out)


def _literal_sysconfigdata(data: bytes) -> bool:
    try:
        tree = ast.parse(data)
    except SyntaxError:
        return False
    body = [n for n in tree.body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))]
    if len(body) != 1 or not isinstance(body[0], ast.Assign) or len(body[0].targets) != 1:
        return False
    t = body[0].targets[0]
    if not (isinstance(t, ast.Name) and t.id == "build_time_vars"):
        return False
    try:
        return isinstance(ast.literal_eval(body[0].value), dict)
    except ValueError:
        return False


def _manifest_entries(roots: list[str]) -> list[tuple[str, str, str]]:
    """[(path, kind 'f'/'l'/other, sha256 hex of the (final) file or link target text)] of the roots."""
    out = []
    raw: list = []
    for r in roots:
        IP._entries(r, raw)
    for path, st in raw:
        if st is None:
            out.append((path, "?", ""))
        elif os.path.islink(path):
            out.append((path, "l", os.readlink(path)))
        elif os.path.isfile(path):
            out.append((path, "f", IP.file_sha256(path)))
        else:
            out.append((path, "o", ""))
    return out


def _bytecode_cache(path: str, kind: str) -> bool:
    """A regular ``__pycache__/*.pyc`` file (compiled at install time: py3compile, or the archive's own caches)."""
    parts = path.split("/")
    return kind == "f" and len(parts) >= 2 and parts[-2] == "__pycache__" and parts[-1].endswith(".pyc")


def _caches_line(caches: list) -> list[str]:
    """cp23 fix wave 2 (P2-EVALS-01): the bytecode caches present at pin time are PINNED by their bytes (in the
    manifest: a planted, edited, added or removed one is refused later) but not vouched for by the provenance (dpkg
    lists no .pyc; a .pyc cannot be reproduced byte for byte). The gate and the paid steps never load them: they run
    with -B and a fresh pycache_prefix."""
    if not caches:
        return []
    d = hashlib.sha256("".join(f"{v}  {p}\n" for p, v in sorted(caches)).encode()).hexdigest()
    return [f"bytecode caches pinned as present at pin time (not from provenance; never loaded by the gate or the "
            f"paid steps: -B, fresh pycache_prefix): {len(caches)} files sha256:{d}"]


def archive_problems(root: str, archive: str, sha: str) -> tuple[list[str], list[str]]:
    """(problems, provenance lines): the standalone installation at `root` against the release archive."""
    got = hashlib.sha256(Path(archive).read_bytes()).hexdigest()
    if got != sha.lower():
        return [f"the archive hashes to {got}, not the given (release SHA256SUMS) {sha}"], []
    members: dict[str, tuple[str, str]] = {}
    with tarfile.open(archive) as t:
        for m in t:
            parts = m.name.split("/", 1)
            if len(parts) != 2 or parts[0] != "python" or "__pycache__" in m.name.split("/"):
                continue
            if m.isfile():
                members[parts[1]] = ("f", hashlib.sha256(t.extractfile(m).read()).hexdigest())
            elif m.issym():
                members[parts[1]] = ("l", m.linkname)
    problems, prov = [], [f"python-build-standalone {Path(archive).name} sha256:{got}"]
    seen = set()
    caches = []
    for path, kind, val in _manifest_entries([root]):
        rel = path[len(root) + 1:]
        if _bytecode_cache(rel, kind):
            caches.append((rel, val))
            continue
        seen.add(rel)
        if members.get(rel) == (kind, val):
            continue
        if kind == "f" and any(fnmatch.fnmatchcase(rel, pat) for pat in INSTALLER_WRITTEN):
            if rel.rsplit("/", 1)[-1].startswith("_sysconfigdata_") and not _literal_sysconfigdata(
                    Path(path).read_bytes()):
                problems.append(f"{rel}: installer-rewritten sysconfig data that is not one literal dictionary")
                continue
            prov.append(f"installer-written {rel} sha256:{val} (archive: {members.get(rel, ('', 'absent'))[1]})")
            continue
        problems.append(f"{rel}: {'not in the archive' if rel not in members else 'differs from the archive'}")
    problems += [f"{rel}: in the archive, missing from the installation" for rel in sorted(set(members) - seen)]
    return problems, prov + _caches_line(caches)


def dpkg_problems(roots: list[str], info: str = "/var/lib/dpkg") -> tuple[list[str], list[str]]:
    """(problems, provenance lines): every file and link target of `roots` against the Debian package database."""
    owner: dict[str, tuple[str, str]] = {}
    for f in glob.glob(os.path.join(info, "info", "*.md5sums")):
        pkg = os.path.basename(f)[:-len(".md5sums")]
        for line in Path(f).read_text(errors="replace").splitlines():
            md5, _, rel = line.partition("  ")
            if rel:
                owner["/" + rel] = (md5, pkg)
    versions: dict[str, str] = {}
    pkg = None
    in_conf = False
    for line in Path(info, "status").read_text(errors="replace").splitlines():
        if line.startswith("Package: "):
            pkg, in_conf = line[9:].strip(), False
        elif line.startswith("Version: ") and pkg:
            versions[pkg] = line[9:].strip()
        elif line.startswith("Conffiles:"):
            in_conf = True
        elif in_conf and line.startswith(" /"):
            bits = line.split()
            if len(bits) >= 2:
                owner.setdefault(bits[0], (bits[1], pkg or "?"))
        elif not line.startswith(" "):
            in_conf = False
    problems, used, caches = [], set(), []
    for path, kind, _val in _manifest_entries(roots):
        if _bytecode_cache(path, kind):
            caches.append((path, _val))
            continue
        target = os.path.realpath(path) if kind == "l" else path
        if kind == "l" and not os.path.isfile(target):
            continue
        if kind not in ("f", "l"):
            problems.append(f"{path}: not a file or link")
            continue
        # usr-merge: the package may list /lib/... for /usr/lib/...
        cands = [target, path] + [t[4:] for t in (target, path) if t.startswith("/usr/")]
        hit = next((owner[c] for c in cands if c in owner), None)
        if hit is None:
            problems.append(f"{path}: no Debian package owns {target}")
            continue
        md5 = hashlib.md5(Path(target).read_bytes()).hexdigest()  # noqa: S324 (dpkg's own digest, compared only)
        if md5 != hit[0]:
            problems.append(f"{path}: differs from package {hit[1]} (md5 {md5} != {hit[0]})")
        used.add(hit[1].split(":")[0])
    prov = ["debian packages " + ", ".join(f"{p}={versions.get(p, '?')}" for p in sorted(used))]
    return problems, prov + _caches_line(caches)


def make(python: str, archive: str | None, archive_sha: str | None, use_dpkg: bool, label: str | None) -> int:
    exe = os.path.realpath(python)
    if archive:
        root = str(Path(exe).parent.parent)
        problems, prov = archive_problems(root, archive, archive_sha or "")
        kind, roots = "standalone", [root]
    elif use_dpkg:
        kind = "system"                 # /usr/bin/python3.12 -> /usr/lib/python3.12 (its stdlib, lib-dynload inside)
        roots = [exe, os.path.realpath(os.path.join(os.path.dirname(os.path.dirname(exe)), "lib",
                                                    os.path.basename(exe)))]
        problems, prov = dpkg_problems(roots)
    else:
        print("make needs --archive/--archive-sha256 (standalone) or --dpkg (system)", file=sys.stderr)
        return 2
    if problems:
        print("\n".join(f"refused: {p}" for p in problems), file=sys.stderr)
        return 1
    q = _query(exe)                     # only now is the target started (-I -S)
    base = os.path.realpath(q["base_prefix"])
    if not all(any(IP.inside(os.path.realpath(p), r) for r in roots) for p in q["path"] if p and os.path.exists(p)):
        print("refused: a standard-library path of the interpreter lies outside its installation", file=sys.stderr)
        return 1
    digest, n, problems = IP.manifest_sha256(roots)
    if problems:
        print("\n".join(f"refused: {p}" for p in problems), file=sys.stderr)
        return 1
    lines = ["[interpreter]", f"label = {label or kind + '-' + q['version'] + '-' + Path(base).name}",
             f"kind = {kind}", f"version = {q['version']}", f"cache_tag = {q['cache_tag']}", f"executable = {exe}",
             f"base_prefix = {base}", *[f"root = {r}" for r in roots], f"files = {n}", f"manifest_sha256 = {digest}",
             *[f"provenance = {p}" for p in prov]]
    print("\n".join(lines) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("op", choices=("make", "verify", "manifest", "header"))
    ap.add_argument("--python")
    ap.add_argument("--archive")
    ap.add_argument("--archive-sha256")
    ap.add_argument("--dpkg", action="store_true")
    ap.add_argument("--label")
    ap.add_argument("--pin", help="pin file (default: this checkout's governance/interpreter-pin.txt)")
    a = ap.parse_args(argv)
    if a.op == "header":
        print(f"# Interpreter pin (CP23 F-EVALS-02): PROTECTED governance file, owner-reviewed. Produced by\n"
              f"# tools/interpreter_pin.py make; verified by tools/verify_interpreter_pin.sh (workflow, before any\n"
              f"# Python runs) and asmh.evals.interpreter_pin.check_running (gate, before any other import).\n"
              f"format = {IP.FORMAT}\n")
        return 0
    if not a.python:
        ap.error("--python is required")
    if a.op == "make":
        return make(a.python, a.archive, a.archive_sha256, a.dpkg, a.label)
    pin = a.pin or str(ROOT / IP.PIN_PATH)
    if a.op == "manifest":
        e = [x for x in IP.load(str(ROOT), pin_file=pin) if x["executable"] == IP.realpath(a.python)]
        if not e:
            print(f"refused: {a.python} is not pinned in {pin}", file=sys.stderr)
            return 1
        sys.stdout.buffer.write(IP.manifest(e[0]["root"])[0])
        return 0
    problems, entry = IP.check_running(str(ROOT), executable=a.python, pin_file=pin)
    for p in problems:
        print(f"refused: {p}", file=sys.stderr)
    if not problems:
        print(f"ok: {IP.realpath(a.python)} is pinned interpreter {entry['label']}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
