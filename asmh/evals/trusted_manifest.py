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
    pys = set(py.split("."))
    ok_py = bool(pys & {"py3", f"py{x}{y}", f"cp{x}{y}", "py2.py3"}) or any(
        t.startswith("cp3") and t[3:].isdigit() and int(t[3:]) <= y and abi == "abi3" for t in pys)
    ok_abi = abi in ("none", "abi3", f"cp{x}{y}")
    machine = os.uname().machine
    plats = plat.split(".")
    ok_plat = "any" in plats or any(sys.platform.startswith("linux") and p.endswith(machine)
                                    and (p.startswith("manylinux") or p.startswith("linux")) for p in plats)
    return ok_py and ok_abi and ok_plat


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
                  base_executable: str | os.PathLike | None = None, hashes: dict | None = None) -> tuple[list[str], set]:
    """(problems, {(site dir, rel path) the manifest accounts for}) of the environment: every installed distribution
    a lock package installed byte for byte from one of its hash-pinned wheels (from `store`, verified), and (when
    `prefix` is a venv) every file of the prefix outside the site directories in the documented footprint, a
    generated console script of a verified distribution's entry point, or a wheel's data/header/script file."""
    repo = Path(repo).resolve()
    store = default_store() if store is None else Path(store)
    hashes = {} if hashes is None else hashes
    out: list[str] = []
    covered: set[tuple[str, str]] = set()
    lock = read_lock(repo)
    if lock is None:
        return ["environment: the checkout has no readable uv.lock (no hash-pinned artifacts to verify against)"], covered
    sites = [Path(s) for s in site_dirs if Path(s).is_dir()]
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
    if prefix is not None and Path(prefix).resolve() != Path(sys.base_prefix).resolve():
        out += _footprint_problems(Path(prefix), sites, dists, base_executable, hashes)
    return sorted(set(out)), covered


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


__all__ = ["ACTIVATION_FILES", "EDITABLE_METADATA", "GENERATED_METADATA", "PYVENV_KEYS", "STORE_ENV",
           "VENV_DATA_FILES", "console_script", "default_store", "fetch", "read_lock", "venv_problems",
           "verified_wheel", "wheel_manifest"]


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
