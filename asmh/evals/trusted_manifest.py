"""Checkpoint 22 re-review CP22-02: the EXPECTED content of the installed environment comes from the hash-pinned
artifacts named by the tracked ``uv.lock``, never from the environment being checked.

Before, ``execution_identity.environment_problems`` accepted a site-directory file when the installed
distribution's own ``RECORD`` listed it with that hash. The RECORD lives in the same writable directory as the code:
editing a package file AND its RECORD row passed (the reviewer's synthetic probe). Here the expected manifest is
computed from the wheel ARCHIVES whose SHA-256 the lock pins:

* trust anchor: ``uv.lock`` of the checkout (a tracked file: bound by the checkout identity to the commit the
  workflow checked out at the trusted ref) and SHA-256. A wheel is read only from bytes whose SHA-256 equals one of
  the lock's ``wheels = [{ url, hash }]`` entries for that package and version; the wheel STORE is content-addressed
  (``<sha256>.whl``) and verified on every read, so its location and whoever writes it are not trusted: a replaced,
  truncated, older or foreign file simply does not match and the package is refused (fail closed, no fallback to
  RECORD). ``fetch`` fills the store from the lock's URLs (verified the same way before it is stored);
* expected manifest (``wheel_manifest``): per installed path, the SHA-256 of the file in the wheel archive itself
  (root, ``.data/purelib``, ``.data/platlib`` -> site directory; ``.data/scripts`` -> ``bin`` with the ``#!python``
  shebang rewritten to this environment's interpreter; ``.data/data`` and ``.data/headers`` -> the prefix);
* the checked environment (``venv_problems``): every installed distribution must be ONE package of the lock at its
  locked version, installed from one of its hash-pinned wheels byte for byte (no file missing, none altered), and
  every file of the environment prefix must be one of: such a wheel file; installer-generated, non-executable
  distribution metadata (``INSTALLER``, ``REQUESTED``, ``direct_url.json``, ``RECORD``: never trusted for any hash);
  the editable install of the checkout's own project (metadata only; its ``entry_points.txt`` exactly the tracked
  ``pyproject.toml``'s scripts); a console script generated for an entry point of a verified distribution, exactly
  uv's template; or the documented venv FOOTPRINT (``VENV_FOOTPRINT``). Bytecode, the seeder, start-up hooks and
  ``.pth`` files are checked by ``execution_identity`` as before (this module only adds the manifest).
* completeness (checkpoint 23 independent review CP23-02; ``selected_closure``): the checks above looked only at the
  distributions PRESENT, so a whole distribution deleted with its dist-info, or an absent site directory, passed. The
  EXPECTED installation is derived from the lock and the tracked ``pyproject.toml`` alone (installed metadata is never
  the authority for what should exist): the closure ``uv sync --frozen`` installs (the project editable, its
  dependencies, the default dependency groups, no extras), each environment marker evaluated for the running
  interpreter (``marker_environment``; the interpreter itself is checked against the reviewed pin), an optional
  dependency only when its extra is selected. Every distribution of it must be installed at its locked version and
  nothing else; every site directory must exist (inside the venv, its own among them); the lock must admit this
  interpreter (``requires-python``, ``supported-markers``) and match the pyproject.toml it was locked from (a stale
  lock is refused); a marker, group or edge that cannot be evaluated is refused (fail closed).

Allowed venv footprint (documented, CP22-02 "do not expand allowlists"): ``pyvenv.cfg`` (keys ``PYVENV_KEYS`` only,
``include-system-site-packages = false``, ``home`` the base interpreter's directory), the interpreter links
``bin/python``, ``bin/python3``, ``bin/python3.X`` (symbolic links resolving to the base interpreter), ``lib64 ->
lib``, and the generated, never-gated activation files ``ACTIVATION_FILES`` plus uv's ``.gitignore``, ``.lock``,
``CACHEDIR.TAG`` (non-executable data, at most 4 KiB). Nothing else.

Standard library only (it runs in the gate's ``-I -S`` interpreter, before any of the environment's code is
importable). Development evidence plumbing: it decides nothing about qualification.
"""
from __future__ import annotations

import configparser
import hashlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Iterable, Mapping

STORE_ENV = "ASMH_WHEEL_STORE"
GENERATED_METADATA = frozenset({"INSTALLER", "REQUESTED", "direct_url.json", "RECORD"})
EDITABLE_METADATA = frozenset({"METADATA", "WHEEL", "RECORD", "INSTALLER", "REQUESTED", "direct_url.json",
                               "entry_points.txt", "uv_build.json", "uv_cache.json", "top_level.txt"})
# uv >= 0.14 also writes `python-version` and `bin/activate.xsh` (GitHub CI's uv 0.14.0, 2026-12-18): inert metadata
# read by uv / a shell activation script, never by the interpreter's startup (site reads home and
# include-system-site-packages only)
PYVENV_KEYS = frozenset({"home", "implementation", "uv", "version_info", "version", "include-system-site-packages",
                         "prompt", "executable", "command", "virtualenv", "python-version"})
ACTIVATION_FILES = frozenset({"activate", "activate.bat", "activate.csh", "activate.fish", "activate.nu",
                              "activate.xsh", "activate.ps1", "Activate.ps1", "activate_this.py", "deactivate.bat", "pydoc.bat"})
VENV_DATA_FILES = frozenset({".gitignore", ".lock", "CACHEDIR.TAG"})
_SMALL = 4096
_CHUNK = 1 << 20


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def default_store() -> Path:
    v = os.environ.get(STORE_ENV)
    return Path(v) if v else Path.home() / ".cache" / "asmh-wheels"


# ------------------------------------------------------------------------------------------------ the lock
def read_lock(repo: Path) -> dict | None:
    """{"wheels": {(name, version): [(filename, url, sha256 hex)]}, "editable": {name}, "versions": {name: {v}}}
    from the checkout's uv.lock; None when it is missing or unreadable."""
    try:
        import tomllib
        data = tomllib.loads((Path(repo) / "uv.lock").read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    wheels: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    editable: set[str] = set()
    versions: dict[str, set[str]] = {}
    for pkg in data.get("package") or []:
        if not (isinstance(pkg, Mapping) and isinstance(pkg.get("name"), str)):
            continue
        name, version = norm(pkg["name"]), str(pkg.get("version"))
        versions.setdefault(name, set()).add(version)
        src = pkg.get("source") if isinstance(pkg.get("source"), Mapping) else {}
        if src.get("editable") == "." or src.get("virtual") == ".":
            editable.add(name)
        for w in pkg.get("wheels") or []:
            if not isinstance(w, Mapping):
                continue
            url, h = w.get("url"), w.get("hash")
            if isinstance(url, str) and isinstance(h, str) and h.startswith("sha256:") and len(h) == 71:
                wheels.setdefault((name, version), []).append((url.rsplit("/", 1)[-1], url, h[7:].lower()))
    return {"wheels": wheels, "editable": editable, "versions": versions}


# ------------------------------------------------------------------------------------------------ the selected closure
# Checkpoint 23 independent review CP23-02: the installation was checked distribution by distribution, only for the
# distributions PRESENT; a whole distribution deleted with its dist-info (or an absent site directory) left nothing to
# check. The EXPECTED installation is derived here from the lock alone (installed metadata is never the authority for
# what should exist): the closure `uv sync --frozen` installs (every workflow syncs exactly so:
# tests/dev/test_cp24_identity_closure.py) -- the checkout's own project (editable; a virtual project is not
# installed), its dependencies, the default dependency group(s) of the tracked pyproject.toml (``[tool.uv]
# default-groups``, uv's default ``dev``), no extra -- following the lock's dependency edges, each environment marker
# evaluated for THIS interpreter's platform (verified against the reviewed interpreter pin), an optional dependency
# only when an edge or the selection names its extra. Anything that cannot be evaluated is a problem (fail closed).
SYNC_DEFAULT_GROUPS = ("dev",)
MARKER_VARIABLES = frozenset({"implementation_name", "implementation_version", "os_name", "platform_machine",
                              "platform_release", "platform_system", "platform_version", "python_full_version",
                              "platform_python_implementation", "python_version", "sys_platform", "extra"})
_MARKER_TOKEN = re.compile(r"""\s*(?:(?P<str>'[^']*'|"[^"]*")|(?P<op>===|==|!=|<=|>=|~=|<|>)|(?P<lp>\()|(?P<rp>\))"""
                           r"""|(?P<word>[A-Za-z_][A-Za-z0-9_.]*))""")
_VERSION = re.compile(r"^v?(\d+(?:\.\d+)*)(?:(a|b|rc)(\d+))?\Z")


def _lock_data(repo: Path) -> dict | None:
    try:
        import tomllib
        data = tomllib.loads((Path(repo) / "uv.lock").read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def marker_environment() -> dict[str, str]:
    """PEP 508 environment marker values of the running interpreter (the one the identity pins and measures)."""
    import platform
    impl = sys.implementation
    iv = f"{impl.version.major}.{impl.version.minor}.{impl.version.micro}"
    if impl.version.releaselevel != "final":
        iv += impl.version.releaselevel[0] + str(impl.version.serial)
    return {"implementation_name": impl.name, "implementation_version": iv, "os_name": os.name,
            "platform_machine": platform.machine(), "platform_release": platform.release(),
            "platform_system": platform.system(), "platform_version": platform.version(),
            "python_full_version": platform.python_version(),
            "platform_python_implementation": platform.python_implementation(),
            "python_version": ".".join(platform.python_version_tuple()[:2]), "sys_platform": sys.platform}


def _parse_version(v: str) -> tuple[tuple[int, ...], tuple] | None:
    m = _VERSION.match(v.strip())
    if m is None:
        return None
    pre = (0, m.group(2), int(m.group(3))) if m.group(2) else (1,)          # a pre-release sorts before its final
    return tuple(int(x) for x in m.group(1).split(".")), pre


def _version_cmp(a: str, op: str, b: str) -> bool:
    """`a op b` for versions (PEP 440 release segments, pre-releases a/b/rc; `==`/`!=` with a trailing `.*`).
    ValueError when either side is not such a version."""
    wildcard = b.endswith(".*") and op in ("==", "!=")
    pa, pb = _parse_version(a), _parse_version(b[:-2] if wildcard else b)
    if pa is None or pb is None:
        raise ValueError(f"not a comparable version: {a!r} {op} {b!r}")
    if wildcard:
        n = len(pb[0])
        eq = (pa[0] + (0,) * n)[:n] == pb[0]
        return eq if op == "==" else not eq
    width = max(len(pa[0]), len(pb[0]))
    ka = ((pa[0] + (0,) * width)[:width], pa[1])
    kb = ((pb[0] + (0,) * width)[:width], pb[1])
    if op == "~=":
        if len(pb[0]) < 2:
            raise ValueError(f"~= needs at least two release segments: {b!r}")
        n = len(pb[0]) - 1
        return ka >= kb and (pa[0] + (0,) * n)[:n] == pb[0][:n]
    return {"==": ka == kb, "!=": ka != kb, "<": ka < kb, "<=": ka <= kb, ">": ka > kb, ">=": ka >= kb}[op]


def specifier_contains(spec: str, version: str) -> bool:
    """Whether `version` satisfies the comma-separated version specifier `spec` (ValueError when unparseable)."""
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    if not clauses:
        raise ValueError(f"empty version specifier {spec!r}")
    ok = True
    for c in clauses:
        m = re.match(r"^(===|==|!=|<=|>=|~=|<|>)\s*(\S+)\Z", c)
        if m is None:
            raise ValueError(f"unparseable version specifier {c!r}")
        op, v = m.groups()
        r = version.strip() == v if op == "===" else _version_cmp(version, op, v)
        ok = r and ok                                   # every clause evaluated: an unparseable one always raises
    return ok


def _marker_tokens(marker: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    marker = marker.strip()
    while pos < len(marker):
        m = _MARKER_TOKEN.match(marker, pos)
        if m is None or m.end() == pos:
            raise ValueError(f"unparseable environment marker {marker!r} at {pos}")
        kind = m.lastgroup or ""
        out.append((kind, m.group(kind)))
        pos = m.end()
        while pos < len(marker) and marker[pos].isspace():
            pos += 1
    return out


def evaluate_marker(marker: str, env: Mapping[str, str], *, extras: Iterable[str] = ()) -> bool:
    """A PEP 508 environment marker evaluated for `env` (``extra`` against `extras`). ValueError when it cannot be
    evaluated (syntax, an unknown variable, an ordering of values that are not versions): fail closed. Every clause is
    evaluated (no short circuit), so an unevaluable clause is never hidden by another."""
    toks = _marker_tokens(marker)
    ext = {norm(e) for e in extras}
    i = 0

    def peek(kind: str, val: str | None = None) -> bool:
        return i < len(toks) and toks[i][0] == kind and (val is None or toks[i][1] == val)

    def take() -> tuple[str, str]:
        nonlocal i
        if i >= len(toks):
            raise ValueError(f"environment marker {marker!r} ends early")
        i += 1
        return toks[i - 1]

    def value() -> tuple[str, str]:
        kind, v = take()
        if kind == "str":
            return "lit", v[1:-1]
        if kind == "word" and v in MARKER_VARIABLES:
            return "var", v
        raise ValueError(f"environment marker {marker!r}: {v!r} is not a known marker variable or a quoted string")

    def resolve(x: tuple[str, str]) -> str:
        if x[0] == "lit":
            return x[1]
        if x[1] not in env:
            raise ValueError(f"environment marker {marker!r}: no value for {x[1]}")
        return str(env[x[1]])

    def compare(lhs, op, rhs) -> bool:
        if ("var", "extra") in (lhs, rhs):
            other = rhs if lhs == ("var", "extra") else lhs
            if other[0] != "lit" or op not in ("==", "!="):
                raise ValueError(f"environment marker {marker!r}: unsupported comparison of extra")
            return (norm(other[1]) in ext) == (op == "==")
        a, b = resolve(lhs), resolve(rhs)
        if op in ("in", "not in"):
            return (a in b) == (op == "in")
        try:
            return _version_cmp(a, op, b)
        except ValueError:
            if op in ("==", "!=", "==="):
                return (a == b) == (op != "!=")
            raise

    def atom() -> bool:
        if peek("lp"):
            take()
            r = disj()
            if not peek("rp"):
                raise ValueError(f"environment marker {marker!r}: unbalanced parenthesis")
            take()
            return r
        lhs = value()
        if peek("op"):
            op = take()[1]
        elif peek("word", "in"):
            take()
            op = "in"
        elif peek("word", "not"):
            take()
            if not peek("word", "in"):
                raise ValueError(f"environment marker {marker!r}: 'not' without 'in'")
            take()
            op = "not in"
        else:
            raise ValueError(f"environment marker {marker!r}: no comparison operator")
        return compare(lhs, op, value())

    def conj() -> bool:
        r = atom()
        while peek("word", "and"):
            take()
            r = atom() and r
        return r

    def disj() -> bool:
        r = conj()
        while peek("word", "or"):
            take()
            r = conj() or r
        return r

    result = disj()
    if i != len(toks):
        raise ValueError(f"environment marker {marker!r}: unexpected {toks[i][1]!r}")
    return result


def _pyproject(repo: Path) -> dict | None:
    try:
        import tomllib
        data = tomllib.loads((Path(repo) / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _declared_groups(py: Mapping) -> dict[str, list]:
    groups = {norm(k): list(v) for k, v in (py.get("dependency-groups") or {}).items() if isinstance(v, list)}
    legacy = ((py.get("tool") or {}).get("uv") or {}).get("dev-dependencies")
    if isinstance(legacy, list):
        groups.setdefault("dev", []).extend(legacy)
    return groups


def sync_selection(repo: str | os.PathLike) -> dict | None:
    """What `uv sync --frozen` (every workflow's sync) selects in the checkout: {"groups": [...], "extras": []} from
    the tracked pyproject.toml (``[tool.uv] default-groups``; absent: ``dev`` when the project declares it, uv's
    default). None when the pyproject.toml is unreadable."""
    py = _pyproject(Path(repo))
    if py is None:
        return None
    declared = _declared_groups(py)
    dg = ((py.get("tool") or {}).get("uv") or {}).get("default-groups", None)
    if dg is None:
        groups = [g for g in SYNC_DEFAULT_GROUPS if g in declared]
    elif dg == "all":
        groups = sorted(declared)
    elif isinstance(dg, list) and all(isinstance(g, str) for g in dg):
        groups = [norm(g) for g in dg]
    else:
        groups = [f"<unreadable default-groups {dg!r}>"]
    return {"groups": groups, "extras": []}


def _requirement(text: str) -> tuple | None:
    m = re.match(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[([^\]]*)\])?\s*([^;@]*?)\s*(?:;\s*(.+?))?\s*$",
                 text)
    if m is None:
        return None
    extras = tuple(sorted(norm(e.strip()) for e in (m.group(2) or "").split(",") if e.strip()))
    return norm(m.group(1)), extras, _norm_spec(m.group(3) or ""), _norm_marker(m.group(4) or "")


def _norm_spec(s: str) -> str:
    s = re.sub(r"\s+", "", s.strip().strip("()"))
    return ",".join(sorted(c for c in s.split(",") if c))


def _norm_marker(s: str) -> str:
    return re.sub(r"\s+", " ", s.replace('"', "'")).strip()


def _lock_requirement(d: Mapping) -> tuple:
    return (norm(str(d.get("name"))), tuple(sorted(norm(e) for e in d.get("extras") or [])),
            _norm_spec(str(d.get("specifier") or "")), _norm_marker(str(d.get("marker") or "")))


def _lock_matches_pyproject(repo: Path, root: Mapping) -> list[str]:
    """Why the lock's record of the project's requirements (``[package.metadata]``) is not the tracked
    pyproject.toml's: `uv sync --frozen` installs the lock without checking (a STALE lock is not the reviewed set)."""
    py = _pyproject(repo)
    if py is None:
        return ["the checkout has no readable pyproject.toml to check the uv.lock against"]
    proj = py.get("project") or {}
    want_dist, bad = set(), []
    for text in proj.get("dependencies") or []:
        want_dist.add(_requirement(text) if isinstance(text, str) else None)
    for extra, reqs in (proj.get("optional-dependencies") or {}).items():
        for text in reqs or []:
            r = _requirement(text) if isinstance(text, str) else None
            if r is not None:
                tag = f"extra == '{norm(extra)}'"
                r = r[:3] + (f"{r[3]} and {tag}" if r[3] else tag,)
            want_dist.add(r)
    declared = _declared_groups(py)
    want_dev: dict[str, set] = {}
    for g in declared:
        seen: set[str] = set()

        def expand(name: str) -> Iterable:
            if name in seen:
                return [None]
            seen.add(name)
            out = []
            for e in declared.get(name, [None]):
                if isinstance(e, str):
                    out.append(_requirement(e))
                elif isinstance(e, Mapping) and isinstance(e.get("include-group"), str):
                    out += expand(norm(e["include-group"]))
                else:
                    out.append(None)
            return out
        want_dev[g] = set(expand(g))
    if None in want_dist or any(None in v for v in want_dev.values()):
        bad.append("pyproject.toml holds a requirement this check cannot read (a URL, a malformed entry, an "
                   "include-group cycle): refused rather than compared partially")
    meta = root.get("metadata") if isinstance(root.get("metadata"), Mapping) else {}
    got_dist = {_lock_requirement(d) for d in meta.get("requires-dist") or [] if isinstance(d, Mapping)}
    got_dev = {norm(g): {_lock_requirement(d) for d in v if isinstance(d, Mapping)}
               for g, v in (meta.get("requires-dev") or {}).items() if isinstance(v, list)}
    if want_dist - {None} != got_dist:
        bad.append("the uv.lock is stale against the tracked pyproject.toml: its project requirements "
                   f"{sorted(got_dist ^ (want_dist - {None}))[:6]} differ")
    if {g: v - {None} for g, v in want_dev.items() if v - {None}} != {g: v for g, v in got_dev.items() if v}:
        bad.append("the uv.lock is stale against the tracked pyproject.toml: its dependency groups differ "
                   f"(pyproject {sorted(want_dev)}, uv.lock {sorted(got_dev)})")
    return bad


def selected_closure(repo: str | os.PathLike, *, markers: Mapping[str, str] | None = None,
                     selection: Mapping | None = None) -> tuple[dict[str, str], list[str]]:
    """({normalised name: locked version} that `uv sync --frozen` installs from the checkout's uv.lock on this
    platform, problems). Derived from the tracked lock and pyproject.toml only. `markers` (default: this
    interpreter's, marker_environment) and `selection` ({"groups", "extras"}; default sync_selection) name another
    platform or selection. Problems: no lock, a lock that does not admit this interpreter (requires-python,
    supported-markers), is stale against pyproject.toml, lacks a selected group or extra, has no single project
    root, an ambiguous or dangling dependency edge, or a marker that cannot be evaluated."""
    repo = Path(repo)
    data = _lock_data(repo)
    if data is None:
        return {}, ["the checkout has no readable uv.lock to derive the expected installation from"]
    env = dict(marker_environment() if markers is None else markers)
    sel = sync_selection(repo) if selection is None else {"groups": [norm(g) for g in selection.get("groups") or []],
                                                          "extras": [norm(e) for e in selection.get("extras") or []]}
    if sel is None:
        return {}, ["the checkout has no readable pyproject.toml (its sync selection is unknown)"]
    probs: list[str] = []
    rp = data.get("requires-python")
    try:
        if not isinstance(rp, str):
            probs.append("the uv.lock names no requires-python (the platform it was locked for is unknown)")
        elif not specifier_contains(rp, env.get("python_full_version", "")):
            probs.append(f"the uv.lock's requires-python {rp!r} does not admit this interpreter "
                         f"{env.get('python_full_version')!r} (the lock was resolved for another platform)")
    except ValueError as exc:
        probs.append(f"the uv.lock's requires-python cannot be evaluated ({exc})")
    for key in ("supported-markers", "required-markers"):
        ms = data.get(key)
        if ms is None:
            continue
        try:
            if not (isinstance(ms, list) and any(evaluate_marker(str(m), env) for m in ms)):
                probs.append(f"the uv.lock's {key} {ms!r} do not include this platform")
        except ValueError as exc:
            probs.append(f"the uv.lock's {key} cannot be evaluated ({exc})")
    pkgs = [p for p in data.get("package") or [] if isinstance(p, Mapping) and isinstance(p.get("name"), str)]
    by_name: dict[str, list[Mapping]] = {}
    for p in pkgs:
        by_name.setdefault(norm(p["name"]), []).append(p)
    roots = [p for p in pkgs if isinstance(p.get("source"), Mapping)
             and (p["source"].get("editable") == "." or p["source"].get("virtual") == ".")]
    if len(roots) != 1:
        return {}, probs + [f"the uv.lock has {len(roots)} project roots (editable or virtual '.'), not one"]
    root = roots[0]
    probs += _lock_matches_pyproject(repo, root)
    dev = root.get("dev-dependencies") if isinstance(root.get("dev-dependencies"), Mapping) else {}
    dev = {norm(k): v for k, v in dev.items()}
    for g in sel["groups"]:
        if g not in dev:
            probs.append(f"dependency group {g!r} is selected (pyproject.toml / uv sync) but the uv.lock's project "
                         "has no such group (an inconsistent group selection)")
    expected: dict[str, str] = {}
    if root["source"].get("editable") == ".":
        expected[norm(root["name"])] = str(root.get("version"))       # a virtual project is not installed

    def edges(pkg: Mapping, extras: frozenset, is_root: bool) -> list:
        out = list(pkg.get("dependencies") or [])
        opt = pkg.get("optional-dependencies") if isinstance(pkg.get("optional-dependencies"), Mapping) else {}
        opt = {norm(k): v for k, v in opt.items()}
        for e in sorted(extras):
            if e not in opt:
                probs.append(f"extra {e!r} of {pkg['name']} is selected but the uv.lock records no such extra")
                continue
            out += list(opt[e] or [])
        if is_root:
            for g in sel["groups"]:
                out += list(dev.get(g) or [])
        return out

    seen: set = set()
    queue = [(root, frozenset(sel["extras"]), True)]
    while queue:
        pkg, extras, is_root = queue.pop()
        for dep in edges(pkg, extras, is_root):
            if not (isinstance(dep, Mapping) and isinstance(dep.get("name"), str)):
                probs.append(f"{pkg['name']}: a dependency entry of the uv.lock is unreadable ({dep!r})")
                continue
            if dep.get("marker") is not None:
                try:
                    if not evaluate_marker(str(dep["marker"]), env, extras=extras):
                        continue
                except ValueError as exc:
                    probs.append(f"{pkg['name']} -> {dep['name']}: {exc} (the closure cannot be derived)")
                    continue
            name = norm(dep["name"])
            cands = [c for c in by_name.get(name, []) if dep.get("version") is None
                     or str(c.get("version")) == str(dep["version"])]
            if len(cands) != 1:
                probs.append(f"{pkg['name']} -> {dep['name']}: {len(cands)} uv.lock packages match the edge "
                             "(dangling or ambiguous)")
                continue
            t = cands[0]
            v = str(t.get("version"))
            if expected.get(name, v) != v:
                probs.append(f"{name}: the closure selects two versions ({expected[name]}, {v})")
                continue
            expected[name] = v
            key = (name, v, frozenset(norm(x) for x in dep.get("extra") or []))
            if key not in seen:
                seen.add(key)
                queue.append((t, key[2], t is root))
    return expected, sorted(set(probs))


# ------------------------------------------------------------------------------------------------ the store
def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verified_wheel(store: Path, sha: str) -> bytes | None:
    """The bytes of the store's artifact for `sha`, or None when absent or not hashing to `sha` (whoever wrote it)."""
    p = Path(store) / f"{sha}.whl"
    try:
        if p.is_symlink() or not p.is_file():
            return None
        data = p.read_bytes()
    except OSError:
        return None
    return data if _sha256(data) == sha else None


def _compatible(filename: str) -> bool:
    """Whether a wheel's tags can install on this interpreter (a selection for fetch only: verification accepts
    any hash-pinned wheel of the package whose content the environment holds exactly)."""
    parts = filename[:-4].split("-")
    if len(parts) < 5:
        return False
    py, abi, plat = parts[-3], parts[-2], parts[-1]
    x, y = sys.version_info[:2]

    def runs(tag: str, a: str) -> bool:        # PEP 425; the same rule as asmh/security/dep_controller.py, which this file cannot import
        m = re.fullmatch(r"(py|cp)(\d)(\d*)", tag)
        if m is None or int(m[2]) != x or int(m[3] or 0) > y:
            return False
        if m[1] == "py":
            return a == "none"
        return a == "abi3" or (m[3] == str(y) and a in ("none", f"cp{x}{y}"))
    machine = os.uname().machine
    plats = plat.split(".")
    ok_plat = "any" in plats or any(sys.platform.startswith("linux") and p.endswith(machine)
                                    and (p.startswith("manylinux") or p.startswith("linux")) for p in plats)
    return ok_plat and any(runs(t, a) for t in py.split(".") for a in abi.split("."))


def fetch(repo: Path, store: Path, names: Iterable[tuple[str, str]] | None = None, *, opener=None) -> list[str]:
    """Download into `store` each lock wheel (of `names`, default: every locked package) compatible with this
    interpreter that the store does not already hold verified; each is stored only when its bytes hash to the
    lock's value. Returns the problems (empty: all present)."""
    lock = read_lock(repo)
    if lock is None:
        return ["the checkout has no readable uv.lock"]
    store = Path(store)
    store.mkdir(parents=True, exist_ok=True)
    want = set(lock["wheels"]) if names is None else {(norm(n), v) for n, v in names}
    out = []
    for key in sorted(want):
        for filename, url, sha in lock["wheels"].get(key, []):
            if not _compatible(filename) or verified_wheel(store, sha) is not None:
                continue
            try:
                with (opener or urllib.request.urlopen)(url, timeout=120) as r:
                    data = r.read()
            except Exception as exc:   # noqa: BLE001 (any transport failure: reported, nothing stored)
                out.append(f"{filename}: download failed ({type(exc).__name__})")
                continue
            if _sha256(data) != sha:
                out.append(f"{filename}: downloaded bytes do not hash to the uv.lock value (not stored)")
                continue
            fd, tmp = tempfile.mkstemp(dir=store, prefix=".part-")
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, store / f"{sha}.whl")
    return out


# ------------------------------------------------------------------------------------------------ a wheel
def wheel_manifest(data: bytes) -> dict:
    """Installed layout of a wheel's own content: {"site": {rel: sha256}, "scripts": {name: bytes},
    "prefix": {rel: sha256} (data/headers), "dist_info": name, "entry_points": text or ""}."""
    site: dict[str, str] = {}
    scripts: dict[str, bytes] = {}
    prefix: dict[str, str] = {}
    dist_info, eps = None, ""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            name = info.filename
            if info.is_dir():
                continue
            if name.startswith("/") or ".." in name.split("/"):
                raise ValueError(f"wheel member outside its root: {name}")
            body = z.read(info)
            top, _, rest = name.partition("/")
            if top.endswith(".dist-info"):
                dist_info = top
                if rest == "entry_points.txt":
                    eps = body.decode("utf-8", "replace")
            if top.endswith(".data") and rest:
                kind, _, sub = rest.partition("/")
                if kind in ("purelib", "platlib"):
                    site[sub] = _sha256(body)
                elif kind == "scripts":
                    scripts[sub] = body
                elif kind == "data":
                    prefix[sub] = _sha256(body)
                elif kind == "headers":
                    prefix[f"include/site/{sub}"] = _sha256(body)
                continue
            site[name] = _sha256(body)
    return {"site": site, "scripts": scripts, "prefix": prefix, "dist_info": dist_info, "entry_points": eps}


def _entry_points(text: str) -> dict[str, str]:
    cp = configparser.ConfigParser(delimiters=("=",), interpolation=None)
    cp.optionxform = str  # type: ignore[assignment]
    try:
        cp.read_string(text)
    except configparser.Error:
        return {}
    out = {}
    for sec in ("console_scripts", "gui_scripts"):
        if cp.has_section(sec):
            out.update({k.strip(): v.strip() for k, v in cp.items(sec)})
    return out


def console_script(python: str, spec: str) -> bytes:
    """uv's generated console script for an entry point `module:attr` (exactly what uv 0.11 writes)."""
    module, _, attr = spec.partition(":")
    attr = attr.split("[", 1)[0].strip()
    head = attr.split(".", 1)[0]
    return (f"#!{python}\n# -*- coding: utf-8 -*-\nimport sys\nfrom {module.strip()} import {head}\n"
            f"if __name__ == \"__main__\":\n    if sys.argv[0].endswith(\"-script.pyw\"):\n"
            f"        sys.argv[0] = sys.argv[0][:-11]\n    elif sys.argv[0].endswith(\".exe\"):\n"
            f"        sys.argv[0] = sys.argv[0][:-4]\n    sys.exit({attr}())\n").encode()


def _rewrite_shebang(body: bytes, python: str) -> bytes:
    if body.startswith(b"#!python"):
        return b"#!" + python.encode() + body[len(b"#!python"):]
    return body


# ------------------------------------------------------------------------------------------------ the environment
def _file_sha(p: Path, hashes: dict) -> str:
    key = str(p)
    if key not in hashes:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            while chunk := f.read(_CHUNK):
                h.update(chunk)
        hashes[key] = h.hexdigest()
    return hashes[key]


def _small_data(p: Path) -> bool:
    st = os.lstat(p)
    return stat.S_ISREG(st.st_mode) and not st.st_mode & 0o111 and st.st_size <= _SMALL


def _project_scripts(repo: Path) -> dict[str, str] | None:
    try:
        import tomllib
        data = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    proj = data.get("project") or {}
    out = {}
    for sec in ("scripts", "gui-scripts"):
        out.update({k: str(v) for k, v in (proj.get(sec) or {}).items()})
    return out


class _Dist:
    __slots__ = ("name", "version", "dir", "manifest", "editable", "scripts")

    def __init__(self, name, version, d):
        self.name, self.version, self.dir = name, version, d
        self.manifest: dict | None = None
        self.editable = False
        self.scripts: dict[str, str] = {}


def venv_problems(repo: str | os.PathLike, site_dirs: Iterable[str | os.PathLike], *,
                  prefix: str | os.PathLike | None, store: str | os.PathLike | None = None,
                  base_executable: str | os.PathLike | None = None, hashes: dict | None = None,
                  markers: Mapping[str, str] | None = None, selection: Mapping | None = None) -> tuple[list[str], set]:
    """(problems, {(site dir, rel path) the manifest accounts for}) of the environment: every installed distribution
    a lock package installed byte for byte from one of its hash-pinned wheels (from `store`, verified), and (when
    `prefix` is a venv) every file of the prefix outside the site directories in the documented footprint, a
    generated console script of a verified distribution's entry point, or a wheel's data/header/script file.

    CP23-02: and the installation COMPLETE and EXACT against the closure the lock selects (``selected_closure``:
    this platform's markers, `uv sync --frozen`'s groups and extras, or `markers`/`selection`): every distribution of
    it installed at its locked version, none outside it; every site directory present (with a venv `prefix`: inside
    it, its own site-packages among them)."""
    repo = Path(repo).resolve()
    store = default_store() if store is None else Path(store)
    hashes = {} if hashes is None else hashes
    out: list[str] = []
    covered: set[tuple[str, str]] = set()
    lock = read_lock(repo)
    if lock is None:
        return ["environment: the checkout has no readable uv.lock (no hash-pinned artifacts to verify against)"], covered
    given = [Path(s) for s in site_dirs]
    out += _site_dir_problems(given, prefix)
    sites = [s for s in given if s.is_dir() and not s.is_symlink()]
    dists: list[_Dist] = []
    seen: dict[str, str] = {}
    for site in sites:
        for di in sorted(site.glob("*.dist-info")):
            m = re.match(r"^(.+?)-([^-]+)\.dist-info$", di.name)
            if m is None or di.is_symlink() or not di.is_dir():
                continue                               # reported by execution_identity
            name = norm(m.group(1))
            if name in seen:
                out.append(f"environment {site.name}/{di.name}: a second installed distribution of {name} "
                           f"(also {seen[name]}): one lock package installs once")
                continue
            seen[name] = di.name
            d = _Dist(name, m.group(2), di)
            dists.append(d)
            label = f"environment {site.name}/{di.name}"
            if name in lock["editable"]:
                d.editable = True
                out += _editable_problems(d, repo, label)
                continue
            cands = lock["wheels"].get((name, d.version))
            if not cands:
                out.append(f"{label}: {name} {d.version} has no hash-pinned wheel in the checkout's uv.lock "
                           "(a source build or a package outside the lock is never trusted)")
                continue
            best: tuple[int, list[str], dict] | None = None
            for filename, _url, sha in cands:
                data = verified_wheel(store, sha)
                if data is None:
                    continue
                try:
                    man = wheel_manifest(data)
                except (zipfile.BadZipFile, ValueError, KeyError) as exc:
                    out.append(f"{label}: hash-pinned wheel {filename} is unreadable ({exc})")
                    continue
                if man["dist_info"] != di.name:
                    continue
                bad = []
                for rel, want in sorted(man["site"].items()):
                    if rel.startswith(di.name + "/") and rel.rsplit("/", 1)[-1] in ("RECORD",):
                        continue
                    p = site / rel
                    if not (p.is_file() and not p.is_symlink()):
                        bad.append(f"{rel}: missing (the hash-pinned wheel {filename} installs it)")
                    elif _file_sha(p, hashes) != want:
                        bad.append(f"{rel}: differs from the hash-pinned wheel {filename} (uv.lock sha256)")
                if not bad:
                    d.manifest = man
                    break
                if best is None or len(bad) < best[0]:
                    best = (len(bad), bad, man)
            if d.manifest is None:
                if best is None:
                    out.append(f"{label}: no artifact in the wheel store {store} hashes to a uv.lock wheel of "
                               f"{name} {d.version} for this distribution (fetch: tools/execution_gate.py fetch)")
                else:
                    out += [f"environment {site.name}/{b}" for b in best[1][:10]]
                    # already refused: its other files are reported as this distribution's mismatches only
                    covered.update((str(site), rel) for rel in best[2]["site"])
                    covered.update((str(site), f.relative_to(site).as_posix()) for f in di.rglob("*"))
                continue
            for rel in d.manifest["site"]:
                covered.add((str(site), rel))
            d.scripts = _entry_points(d.manifest["entry_points"])
    # every file of a verified distribution's metadata directory is the wheel's or installer-generated metadata
    for d in dists:
        if d.manifest is None and not d.editable:
            continue
        site = d.dir.parent
        for f in sorted(d.dir.rglob("*")):
            rel = f.relative_to(site).as_posix()
            if f.is_dir() and not f.is_symlink():
                continue
            if (str(site), rel) in covered:
                continue
            sub = f.relative_to(d.dir).as_posix()
            allowed = EDITABLE_METADATA if d.editable else GENERATED_METADATA
            if sub in allowed and _small_data(f) or (sub == "RECORD" and not os.lstat(f).st_mode & 0o111
                                                      and stat.S_ISREG(os.lstat(f).st_mode)):
                covered.add((str(site), rel))
                continue
            out.append(f"environment {site.name}/{rel}: not a file of the hash-pinned wheel nor installer-generated "
                       "metadata")
            covered.add((str(site), rel))              # reported once, here
    out += _closure_problems(repo, dists, markers, selection)
    if prefix is not None and Path(prefix).resolve() != Path(sys.base_prefix).resolve():
        out += _footprint_problems(Path(prefix), sites, dists, base_executable, hashes)
    return sorted(set(out)), covered


def _site_dir_problems(given: list[Path], prefix) -> list[str]:
    """CP23-02: an absent site directory was skipped (nothing in it to check). Every site directory named must be a
    directory; with a venv `prefix`, inside it, and the venv's own site-packages one of them."""
    if not given:
        return ["environment: no site directory to verify (the installation cannot be measured: refused)"]
    out = [f"environment site directory {s}: absent or not a directory (the installation it holds is missing)"
           for s in given if s.is_symlink() or not s.is_dir()]
    if prefix is not None and Path(prefix).resolve() != Path(sys.base_prefix).resolve():
        pre = Path(os.path.realpath(prefix))
        real = [Path(os.path.realpath(s)) for s in given]
        out += [f"environment site directory {s}: not inside the environment prefix {pre} (another environment's)"
                for s, r in zip(given, real) if pre not in r.parents]
        own = pre / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}" / "site-packages"
        if own not in real:
            out.append(f"environment site directory {own}: the environment's own site-packages is not among the "
                       "site directories measured")
    return out


def _closure_problems(repo: Path, dists: list[_Dist], markers, selection) -> list[str]:
    """CP23-02: the installed distributions against the closure derived from the lock (never from what is
    installed): a selected distribution that is not installed (removed with its metadata), one at another version,
    one the selection does not hold."""
    closure, probs = selected_closure(repo, markers=markers, selection=selection)
    out = [f"environment: {p}" for p in probs]
    installed = {d.name: d for d in dists}
    for name, ver in sorted(closure.items()):
        d = installed.get(name)
        if d is None:
            out.append(f"environment: {name} {ver} of the uv.lock closure selected for this platform and `uv sync "
                       "--frozen` is not installed (no distribution of it in the site directories: removed with its "
                       "metadata, or never synced)")
        elif d.version != ver:
            out.append(f"environment {d.dir.parent.name}/{d.dir.name}: {name} {d.version} is installed where the "
                       f"uv.lock closure selects {ver}")
    for name, d in sorted(installed.items()):
        if name not in closure:
            out.append(f"environment {d.dir.parent.name}/{d.dir.name}: {name} {d.version} is not in the uv.lock "
                       "closure selected for this platform and `uv sync --frozen` (an unexpected distribution)")
    return out


def _editable_problems(d: _Dist, repo: Path, label: str) -> list[str]:
    """The checkout's own project, installed editable: metadata only, its entry points exactly pyproject's."""
    out = []
    for f in sorted(d.dir.rglob("*")):
        sub = f.relative_to(d.dir).as_posix()
        if f.is_dir() and not f.is_symlink():
            continue
        if sub not in EDITABLE_METADATA or not (_small_data(f) or sub in ("METADATA", "RECORD")
                                                and stat.S_ISREG(os.lstat(f).st_mode)
                                                and not os.lstat(f).st_mode & 0o111):
            out.append(f"{label}/{sub}: not editable-install metadata of the checkout's project")
    want = _project_scripts(repo)
    eps = d.dir / "entry_points.txt"
    got = _entry_points(eps.read_text(encoding="utf-8", errors="replace")) if eps.is_file() else {}
    if eps.is_file():
        cp = configparser.ConfigParser(delimiters=("=",), interpolation=None)
        try:
            cp.read_string(eps.read_text(encoding="utf-8", errors="replace"))
            extra = [s for s in cp.sections() if s not in ("console_scripts", "gui_scripts")]
        except configparser.Error:
            extra = ["(unparseable)"]
        if extra:
            out.append(f"{label}/entry_points.txt: entry-point groups {extra} the tracked pyproject.toml does not "
                       "declare (a plugin hook loads them)")
    if want is None or got != want:
        out.append(f"{label}/entry_points.txt: not exactly the tracked pyproject.toml's scripts")
    d.scripts = got if want is not None and got == want else {}
    du = d.dir / "direct_url.json"
    if du.is_file():
        try:
            url = json.loads(du.read_text(encoding="utf-8")).get("url", "")
        except (ValueError, OSError, AttributeError):
            url = ""
        if not (isinstance(url, str) and url.startswith("file://")
                and Path(os.path.realpath(url[len("file://"):])) == repo):
            out.append(f"{label}/direct_url.json: the editable install is not of this checkout")
    return out


def _footprint_problems(prefix: Path, sites: list[Path], dists: list[_Dist], base_executable, hashes) -> list[str]:
    out = []
    base = Path(os.path.realpath(base_executable or getattr(sys, "_base_executable", None) or sys.executable))
    python = str(prefix / "bin" / "python")
    cfg = prefix / "pyvenv.cfg"
    try:
        lines = cfg.read_text(encoding="utf-8").splitlines()
        kv = {k.strip(): v.strip() for k, _, v in (x.partition("=") for x in lines if x.strip())}
    except (OSError, UnicodeDecodeError):
        kv = None
    if kv is None or set(kv) - PYVENV_KEYS:
        out.append(f"environment pyvenv.cfg: unreadable or keys outside {sorted(PYVENV_KEYS)}")
    else:
        if kv.get("include-system-site-packages", "").lower() != "false":
            out.append("environment pyvenv.cfg: include-system-site-packages is not false (the base installation's "
                       "site directory would load)")
        home = kv.get("home")
        if not home or Path(os.path.realpath(home)) not in (base.parent, Path(os.path.realpath(sys.base_prefix)) / "bin"):
            out.append(f"environment pyvenv.cfg: home {home!r} is not the base interpreter's directory")
    scripts: dict[str, bytes] = {}
    data: dict[str, str] = {}
    for d in dists:
        for nm, spec in d.scripts.items():
            scripts[nm] = console_script(python, spec)
        if d.manifest:
            for nm, body in d.manifest["scripts"].items():
                scripts[nm] = _rewrite_shebang(body, python)
            data.update(d.manifest["prefix"])
    site_set = {s.resolve() for s in sites}
    for dirpath, dirnames, filenames in os.walk(prefix):
        dp = Path(dirpath)
        dirnames[:] = sorted(n for n in dirnames if (dp / n).resolve() not in site_set or (dp / n).is_symlink())
        for name in sorted(filenames) + [n for n in dirnames if (dp / n).is_symlink()]:
            p = dp / name
            rel = p.relative_to(prefix).as_posix()
            why = _footprint_file(p, rel, base, scripts, data, hashes)
            if why:
                out.append(f"environment prefix {rel}: {why}")
        dirnames[:] = [n for n in dirnames if not (dp / n).is_symlink()]
    return out


def _footprint_file(p: Path, rel: str, base: Path, scripts, data, hashes) -> str | None:
    if rel == "pyvenv.cfg":
        return None if _small_data(p) else "pyvenv.cfg is not a small non-executable file"
    if rel in VENV_DATA_FILES:
        return None if _small_data(p) else "not a small non-executable data file"
    if rel == "lib64":
        return None if p.is_symlink() and os.readlink(p) == "lib" else "lib64 is not the link to lib"
    if rel.startswith("bin/") and "/" not in rel[4:]:
        name = rel[4:]
        if re.fullmatch(r"python(3(\.\d+)?)?", name):
            return None if p.is_symlink() and Path(os.path.realpath(p)) == base else \
                "interpreter entry that is not a link to the base interpreter"
        if p.is_symlink():
            return "a symbolic link in bin that is not an interpreter link"
        if name in ACTIVATION_FILES:
            return None
        if name in scripts:
            try:
                return None if p.read_bytes() == scripts[name] else \
                    "differs from the console script generated for a verified distribution's entry point"
            except OSError:
                return "unreadable"
        return "not a console script of any verified distribution, an interpreter link or an activation file"
    if rel in data:
        return None if not p.is_symlink() and _file_sha(p, hashes) == data[rel] else \
            "differs from the hash-pinned wheel's data file"
    if rel.startswith("lib/") and p.is_symlink():
        return "a symbolic link outside the site directories"
    return "not part of the documented venv footprint nor of a hash-pinned wheel"


__all__ = ["ACTIVATION_FILES", "EDITABLE_METADATA", "GENERATED_METADATA", "MARKER_VARIABLES", "PYVENV_KEYS",
           "STORE_ENV", "SYNC_DEFAULT_GROUPS", "VENV_DATA_FILES", "console_script", "default_store", "evaluate_marker",
           "fetch", "marker_environment", "read_lock", "selected_closure", "specifier_contains", "sync_selection",
           "venv_problems", "verified_wheel", "wheel_manifest"]


def adopt_venv() -> Path | None:
    """In an ``-S`` interpreter: the virtual environment of ``sys.executable`` (its ``pyvenv.cfg``, located as the
    site module locates it) made this process's ``sys.prefix``/``sys.exec_prefix``, WITHOUT adding its site
    directories to sys.path or processing any ``.pth``: the environment is then measured (sysconfig paths, prefix) as
    a normal start would see it, while none of its code has run. None when the executable is not a venv's."""
    exe_dir = Path(os.path.abspath(sys.executable)).parent
    for cand in (exe_dir / "pyvenv.cfg", exe_dir.parent / "pyvenv.cfg"):
        if cand.is_file():
            prefix = str(cand.parent)
            sys.prefix = sys.exec_prefix = prefix
            try:
                import sysconfig
                cv = sysconfig.get_config_vars()
                for k in ("prefix", "exec_prefix", "base", "platbase"):
                    cv[k] = prefix
            except Exception:   # noqa: BLE001 (sysconfig recomputes from sys.prefix where it does not cache)
                pass
            return Path(prefix)
    return None
