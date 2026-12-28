"""R31 P17-c: what the Python files of a merge tree import, against what the project may use (C11 import resolver, FR-RL-01).

The dependency controller checks what a tree DECLARES (`asmh.deps.json`). A package that is only imported was seen by nobody: nothing installs
it, so the product breaks where it is first needed, or takes whatever the machine it runs on has under that name. From phase 4 on, when trees
become releases, every import must name the standard library, a module of the tree, or a package the tree declares and the controller admitted.

What is Python is decided by the detector of the edit guard (`asmh.repo.python_code`), never by the extension alone. Trusted: the text of the
tree, which the candidate wrote, and the install of an admitted closure. Limits, on purpose: an import whose target the text does not name is
not reported here (a layering rule reads it as UNKNOWN), a name the tree itself holds is taken for the tree's (code of others in the
tree is `candidate_outside_code`'s), and only Python is read."""
from __future__ import annotations

import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.repo.api import python_code, python_imports
from asmh.security.api import admitted_wheels, is_accepted_file
from asmh.verify.api import declared_closures

# what the verifier's own image gives a test; a release holds no test runner, so nothing else may import them
TEST_TOOLS = frozenset({"pytest", "_pytest", "hypothesis"})
_CYTHON = re.compile(r"^\s*(?:cimport|import|from)\s+([\w.]+(?:\s*,\s*[\w.]+)*)", re.M)
MAX_SHOWN = 20


def _test_file(rel: str) -> bool:
    n = rel.rsplit("/", 1)[-1]
    return n == "conftest.py" or n.startswith("test_") or n.endswith("_test.py")


def _own_names(files: Iterable[str]) -> set[str]:
    """Every name an import could find in the tree itself: its folders and the stems of its files."""
    out: set[str] = set()
    for f in files:
        *folders, name = f.split("/")
        out |= {*folders, name.split(".", 1)[0]}
    return out


def _imported(rel: str, text: str) -> set[str] | None:
    """The top-level modules a file names; None: it is no Python. ValueError, SyntaxError: it is Python nobody can read."""
    code = python_code(rel, text)
    if code is None:
        return None
    package = ".".join(rel.split("/")[:-1])
    try:
        names = python_imports(code, "", package)[0]
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        if not rel.lower().endswith((".pyx", ".pxd", ".pxi")):
            raise
        names = {n.strip() for m in _CYTHON.finditer(code) for n in m[1].split(",")}       # Cython is no Python to `ast`
    return {n.split(".")[0] for n in names if n and not n.startswith(".")}


def import_problems(tree: Path, admitted: Callable[[], set[str]], *, unchanged: Callable[[Path, str], bool] = lambda _p, _r: False) -> list[str]:
    """Every import of the tree that names neither the standard library, nor the tree, nor an admitted package. `admitted()` gives the
    module names of the admitted packages, asked only when something is left to explain. `unchanged(file, path)`: the file is as the
    owner accepted it at intake (FR-RL-01 is about new and changed dependencies)."""
    files = {str(p.relative_to(tree)): p for p in sorted(Path(tree).rglob("*")) if p.is_file() and not p.is_symlink()
             and ".git" not in p.relative_to(tree).parts}
    own, wanted, out = _own_names(files), {}, []
    for rel, p in files.items():
        raw = p.read_bytes()
        if b"\0" in raw[:8192]:
            continue
        try:
            names = _imported(rel, raw.decode("utf-8", "replace"))
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
            if not unchanged(p, rel):
                out.append(f"{rel}: Python that does not parse ({type(e).__name__}): nobody can say what it imports")
            continue
        for n in names or ():
            if n not in sys.stdlib_module_names and n not in own and not (n in TEST_TOOLS and _test_file(rel)) and not unchanged(p, rel):
                wanted.setdefault(n, []).append(rel)
    if wanted:
        have = admitted()
        out += [f"{', '.join(at[:3])}{' and more' if len(at) > 3 else ''}: imports {n!r}, which is not in the standard library, not in this "
                f"product and not an admitted dependency (propose it with dependency.add, or remove the import)"
                for n, at in sorted(wanted.items()) if n not in have]
    return out[:MAX_SHOWN]


def admitted_modules(ctl: Any, tree: Path) -> set[str]:
    """The top-level modules in the wheels of the closures the tree declares, read from the controller's own wheelhouse by the admitted
    hashes. A closure without its wheels gives nothing, so what needs it stays refused. Writes nothing and reaches no network."""
    out: set[str] = set()
    for admission in declared_closures(tree):
        found, _problems = admitted_wheels(ctl.wheelhouse, ctl.admissions.load(admission).artifacts)
        for wheel, _hash in found.values():
            with zipfile.ZipFile(wheel) as z:
                for name in z.namelist():
                    parts = name.split("/")
                    if parts[0].endswith(".data") and len(parts) > 2 and parts[1] in ("purelib", "platlib"):
                        parts = parts[2:]
                    if not parts[0].endswith((".dist-info", ".data")) and (len(parts) > 1 or parts[0].endswith((".py", ".so", ".pyd"))):
                        out.add(parts[0].split(".", 1)[0])
    return out


def checked_imports(ctl: Any, tree: Path, accepted: Mapping[str, str] | None) -> list[str]:
    """The import check at the merge boundary, beside `ctl.merge_check`; `accepted`: the files of the repository accepted at intake."""
    same = (lambda p, rel: is_accepted_file(p, accepted.get(rel))) if accepted else (lambda _p, _rel: False)
    return import_problems(Path(tree), lambda: admitted_modules(ctl, Path(tree)), unchanged=same)


__all__ = ["TEST_TOOLS", "admitted_modules", "checked_imports", "import_problems"]
