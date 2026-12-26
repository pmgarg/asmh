"""ABI_API compatibility analyzer for C and C++ libraries (K06; LLD C10.17 "domain analyzers": LIBRARY_API in C/C++ needs the
ABI_API class, source API AND binary ABI; registered tool ``libabigail-abidiff``; C13 tool run in the controller's sandbox, never in
a worker; phase 2 qualifies the tool on seeded breaking and compatible changes before it is registered, C13.13).

:func:`install_package` builds and installs a frozen revision exactly as product validation does (the product's own build command
and COMMITTED install script, packaged build, in the digest-pinned toolchain image through :class:`TestHostSandbox`) and keeps the
installed prefix. :func:`compare` then decides one change old -> new:

* SOURCE API: the test host GENERATED from the OLD declared API (``interfaces.library``) must build against the NEW installed
  headers and libraries; if it does not, an existing consumer no longer compiles: BREAKING. Without an old declared API the
  source side is unchecked, so the verdict can never be COMPATIBLE.
* BINARY ABI: every shared library of the old package is paired with the new one by SONAME (a library that is gone or whose
  SONAME changed is BREAKING) and compared by ``abidiff`` with the public headers of each side, in the analyzer image (no network,
  no capabilities, unprivileged, read-only inputs). abidiff's exit status and report are classified conservatively by
  :func:`classify_abidiff`: incompatible change, removed symbols, or a layout/arity change in a changed function or type (size,
  offset, parameter added/removed, vtable) is BREAKING; additions only are COMPATIBLE; any other change (for example a typedef
  rename of the same size) is UNKNOWN, as is a tool error, a timeout or a crash of the tool (P2C-08). Nothing is COMPATIBLE unless
  BOTH libraries carry DWARF type information for every function they export (P2C-01): without it abidiff compares symbols only, says
  nothing of a changed type or layout, and the verdict is UNKNOWN; a removed symbol it still sees, and that is BREAKING.

The verdict is BREAKING over UNKNOWN over COMPATIBLE. The record carries what the design's ``record_compat_analysis`` binds
(interface id, both contract digests, analyzer class, tool, tool version, verdict, report reference) plus the report itself; the
report reference is the digest of the canonical report. Registering the tool and accepting the verdict into an interface change
belong to the design compiler (C10), not here; :func:`qualification_record` summarises a seeded qualification run for that step.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from asmh.core.api import workdirs
from asmh.verify.cli_runtime import CXX_IMAGE, HARDENING, LIMITS
from asmh.verify.service import FrozenCandidate
from asmh.verify.product_vm import HostEngine, MicrovmEngine, PlaneEngine, host_image_id
from asmh.verify.testhost_runtime import TestHostSandbox, library_spec

ANALYZER_CLASS = "ABI_API"
TOOL = "libabigail-abidiff"
ABI_IMAGE = os.environ.get("ASMH_ABI_IMAGE", "asmh-abi-analyzer:dev")
MAX_REPORT = 64 * 1024
# abidiff exit status bits (libabigail abidiff(1)): 1 error, 2 usage error, 4 ABI change, 8 incompatible ABI change
ABIDIFF_ERROR, ABIDIFF_USAGE, ABIDIFF_CHANGE, ABIDIFF_INCOMPATIBLE = 1, 2, 4, 8
TIMED_OUT = 124
NO_TYPES = ("no DWARF type information on both sides: abidiff compared symbols only, so type and layout changes are not seen (build the "
            "library with -g and install it unstripped)")
_SUMMARY = re.compile(r"(\d+) Removed(?: \(\d+ filtered out\))?, (\d+) Changed(?: \(\d+ filtered out\))?, (\d+) Added")
BREAKING_MARKERS = ("type size changed", "offset changed", "was removed", "was added", "has been removed", "vtable")
_BREAKING = re.compile("|".join(re.escape(m) for m in BREAKING_MARKERS))
RANK = {"COMPATIBLE": 0, "UNKNOWN": 1, "BREAKING": 2}


def _canon(x) -> str:
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def classify_abidiff(exit_code: int, report: str, debug_info: bool) -> tuple[str, str]:
    """(verdict, reason) for one abidiff run (see the module docstring)."""
    if exit_code == TIMED_OUT:
        return "UNKNOWN", "abidiff did not finish in its time limit"
    if not 0 <= exit_code < 16 or exit_code & (ABIDIFF_ERROR | ABIDIFF_USAGE):      # 125 to 127 and 128 + a signal are no abidiff status
        return "UNKNOWN", f"abidiff failed (exit {exit_code})"
    if exit_code & ABIDIFF_INCOMPATIBLE:
        return "BREAKING", "abidiff reports an incompatible ABI change"
    sums = [tuple(int(n) for n in m.groups()) for m in _SUMMARY.finditer(report)]
    if exit_code & ABIDIFF_CHANGE:
        if any(r for r, _, _ in sums):
            return "BREAKING", "symbols removed"
        changed = any(c for _, c, _ in sums)
        if changed and _BREAKING.search(report):
            return "BREAKING", "a changed function or type changes layout or arity: " + _BREAKING.search(report).group(0)
        if changed or not sums:
            return "UNKNOWN", "abidiff reports changes it does not classify as incompatible; an architect decides"
    if not debug_info:
        return "UNKNOWN", NO_TYPES
    return "COMPATIBLE", "additions only" if exit_code & ABIDIFF_CHANGE else "no ABI change"


def untyped_functions(listing: str) -> list[str]:
    """The exported functions without type information in what abidw prints of a library: some of its objects were built without -g, or their
    types are in a file beside it (-gsplit-dwarf). Weak ones are left out (inline and template code, and the constructors the compiler makes,
    which never have any), as are thunks."""
    typed = {m.split("@")[0] for m in re.findall(r"elf-symbol-id='([^']*)'", listing)}
    rows = [dict(re.findall(r"([\w-]+)='([^']*)'", m)) for m in re.findall(r"<elf-symbol ([^>]*)>", listing)]
    same = {r["name"]: {r["name"], *(x.split("@")[0] for x in r.get("alias", "").split(",") if x)} for r in rows if r.get("name")}
    for names in list(same.values()):                        # one of several names of a function lists the others, or is listed by them
        for n in names:
            same.setdefault(n, {n}).update(names)
    return sorted(r["name"] for r in rows if r.get("type") == "func-type" and r.get("is-defined") == "yes" and r.get("binding") == "global-binding"
                  and not r["name"].startswith("_ZT") and not same[r["name"]] & typed)


class ToolFailed(Exception):
    """A tool of the analyzer did not finish: nothing is known of what it was asked."""


@dataclass
class InstalledPackage:
    """A packaged build of one frozen revision, installed into ``prefix`` (kept until :meth:`close`)."""
    commit: str
    artifact: str | None
    prefix: Path | None
    phases: dict
    source_api: dict = field(default_factory=dict)
    _tmp: Path | None = None

    def close(self) -> None:
        if self._tmp is not None:
            shutil.rmtree(self._tmp, ignore_errors=True)


def install_package(snapshot: FrozenCandidate, manifest: Mapping, consumer_api: Mapping | None = None,
                    image: str = CXX_IMAGE, engine: HostEngine | MicrovmEngine | PlaneEngine | None = None) -> InstalledPackage:
    """Build and install ``snapshot`` as product validation does; with ``consumer_api`` (an OLD ``interfaces.library``), also check
    that the host generated from it builds against this installation (the source API side of the comparison)."""
    m = json.loads(json.dumps(manifest))
    if consumer_api is not None:
        m.setdefault("interfaces", {})["library"] = json.loads(json.dumps(consumer_api))
    tmp = workdirs.make("abi")
    with TestHostSandbox(snapshot, m, packaged=True, image=image, engine=engine or HostEngine()) as sb:
        ph = {"BUILD": sb.act({"op": "build"}).get("status")}
        ph["INSTALL"] = sb.act({"op": "install"}).get("status") if ph["BUILD"] == "PASS" else "NOT_RUN"
        pkg = InstalledPackage(snapshot.commit, sb.artifact, None, ph, _tmp=tmp)
        if ph["INSTALL"] != "PASS":
            return pkg
        if consumer_api is not None:
            h = sb._compile_host()
            pkg.source_api = {"status": h["status"], "host": h.get("host"), "error": h.get("error"),
                              "tail": (h.get("tail") or "")[-2000:]}
        pkg.prefix = sb.export_prefix(tmp / "prefix")
    return pkg


class AbiAnalyzer:
    """Runs abidiff in the analyzer image on two installed packages."""

    def __init__(self, image: str = ABI_IMAGE, engine: HostEngine | MicrovmEngine | PlaneEngine | None = None):
        """``engine``: where the tool and the packages' own build and installation run (asmh.verify.product_vm)."""
        self.image, self.engine = image, engine or HostEngine()
        self.image_id = host_image_id(image, "ABI analyzer image (asmh/verify/images/abi/build.sh)")
        v = self._run(["cat", "/etc/asmh-abi-tool-version"], {})
        self.tool_version = v.stdout.decode().strip() or "unknown"

    def _run(self, cmd: list[str], mounts: Mapping[str, Path], timeout: int = 300) -> subprocess.CompletedProcess:
        args = ["run", "--rm", *HARDENING, *LIMITS, "--read-only", "--tmpfs", "/tmp"]
        on = self.engine.open([self.image])
        try:
            image = on.image(self.image)
            for dest, src in mounts.items():
                args += on.mount(src, dest, ro=True)
            return on.docker(*args, image, *cmd, timeout=timeout)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, TIMED_OUT, b"", b"timed out")
        finally:
            on.close()

    def inventory(self, old: Path, new: Path) -> dict[str, list[dict]]:
        """Shared libraries of each prefix: path, SONAME and whether DWARF type information is present."""
        script = ('for side in old new; do [ -d "/$side/lib" ] || continue; find "/$side/lib" -type f -name "*.so*" | sort | '
                  'while IFS= read -r f; do s=$(readelf -d "$f" 2>/dev/null | sed -n "s/.*Library soname: \\[\\(.*\\)\\]/\\1/p"); '
                  'd=$(readelf -S "$f" 2>/dev/null | grep -c "\\.debug_info" || true); '
                  'printf "%s\\t%s\\t%s\\t%s\\n" "$side" "$f" "$s" "$d"; done; done')
        r = self._run(["sh", "-c", script], {"/old": old, "/new": new})
        if r.returncode != 0:                                 # a listing cut short would show the rest of the new libraries as removed
            raise ToolFailed(f"the installed libraries could not be listed (exit {r.returncode})")
        inv: dict[str, list[dict]] = {"old": [], "new": []}
        for line in r.stdout.decode(errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) == 4 and parts[0] in inv:
                inv[parts[0]].append({"path": parts[1], "soname": parts[2] or Path(parts[1]).name,
                                      "debug_info": parts[3].strip() not in ("", "0")})
        return inv

    def untyped(self, prefix: Path, lib: str, side: str) -> list[str]:
        """:func:`untyped_functions` of one library of ``prefix``, which is mounted at ``/<side>``."""
        script = """{ abidw "$1" || echo FAILED; } | grep -oE "<elf-symbol [^>]*>|elf-symbol-id='[^']*'|^FAILED$" | sort -u"""
        r = self._run(["sh", "-c", script, "sh", lib], {f"/{side}": prefix})
        text = r.stdout.decode(errors="replace")
        if r.returncode != 0 or "FAILED" in text.splitlines():
            raise ToolFailed(f"the type information of {lib} could not be read (exit {r.returncode})")
        return untyped_functions(text)

    def abidiff(self, old: Path, new: Path, old_lib: str, new_lib: str) -> tuple[int, str]:
        cmd = ["abidiff"]
        if (old / "include").is_dir() and (new / "include").is_dir():
            cmd += ["--headers-dir1", "/old/include", "--headers-dir2", "/new/include"]
        r = self._run(cmd + [old_lib, new_lib], {"/old": old, "/new": new})
        out = (r.stdout + r.stderr).decode(errors="replace")
        return r.returncode, out[:MAX_REPORT] + ("\n[report truncated]" if len(out) > MAX_REPORT else "")


def compare(old: InstalledPackage, new: InstalledPackage, *, interface_id: str, old_digest: str, new_digest: str, at: str,
            analyzer: AbiAnalyzer | None = None) -> dict:
    """One ABI_API analysis record for the change old -> new (see the module docstring)."""
    an = analyzer or AbiAnalyzer()
    reasons: list[tuple[str, str]] = []
    libs: list[dict] = []
    if old.prefix is None or new.prefix is None:
        reasons.append(("UNKNOWN", f"package did not build and install (old {old.phases}, new {new.phases})"))
    else:
        src = new.source_api
        if not src:
            reasons.append(("UNKNOWN", "no old declared API: source compatibility unchecked"))
        elif src.get("status") != "PASS":
            reasons.append(("BREAKING", "source API: a consumer of the old declared API does not build against the new package"))
        try:
            inv = an.inventory(old.prefix, new.prefix)
        except ToolFailed as e:
            inv = {"old": [], "new": []}
            reasons.append(("UNKNOWN", str(e)))
        else:
            if not inv["old"]:
                reasons.append(("UNKNOWN", "the old package installs no shared library to compare"))
        by_soname = {x["soname"]: x for x in inv["new"]}
        for o in inv["old"]:
            n = by_soname.get(o["soname"])
            if n is None:
                libs.append({"soname": o["soname"], "verdict": "BREAKING", "reason": "library removed or SONAME changed"})
                reasons.append(("BREAKING", f"{o['soname']}: library removed or SONAME changed"))
                continue
            code, rep = an.abidiff(old.prefix, new.prefix, o["path"], n["path"])
            v, why = classify_abidiff(code, rep, o["debug_info"] and n["debug_info"])
            if v == "COMPATIBLE":                             # only now it matters whether abidiff saw the types of everything
                try:
                    if bare := {side: names for side, pkg, lib in (("old", old, o), ("new", new, n))
                                if (names := an.untyped(pkg.prefix, lib["path"], side))}:
                        v, why = "UNKNOWN", "exported functions without type information, so their changes are not seen: " \
                                            f"{ {k: x[:10] for k, x in bare.items()} }"
                except ToolFailed as e:
                    v, why = "UNKNOWN", str(e)
            libs.append({"soname": o["soname"], "exit_code": code, "verdict": v, "reason": why,
                         "debug_info": [o["debug_info"], n["debug_info"]], "report": rep})
            reasons.append((v, f"{o['soname']}: {why}"))
    verdict = max((v for v, _ in reasons), key=RANK.__getitem__, default="UNKNOWN")
    report = {"analyzer_class": ANALYZER_CLASS, "tool": TOOL, "tool_version": an.tool_version, "image": an.image,
              "image_id": an.image_id, "old": {"commit": old.commit, "artifact": old.artifact},
              "new": {"commit": new.commit, "artifact": new.artifact}, "source_api": new.source_api, "libraries": libs,
              "reasons": [f"{v}: {why}" for v, why in reasons], "verdict": verdict}
    report_ref = "sha256:" + hashlib.sha256(_canon(report).encode()).hexdigest()
    return {"interface_id": interface_id, "old_digest": old_digest, "new_digest": new_digest, "analyzer_class": ANALYZER_CLASS,
            "tool": TOOL, "tool_version": f"{an.tool_version} ({an.image_id})", "verdict": verdict, "report_ref": report_ref,
            "at": at, "report": report}


def analyze_library_change(old: FrozenCandidate, new: FrozenCandidate, old_manifest: Mapping, new_manifest: Mapping, *,
                           interface_id: str, old_digest: str, new_digest: str, at: str, analyzer: AbiAnalyzer | None = None,
                           old_package: InstalledPackage | None = None) -> dict:
    """Install both revisions (the new one with the OLD declared API as its consumer) and :func:`compare` them."""
    api = library_spec(old_manifest) or None
    analyzer = analyzer or AbiAnalyzer()
    op = old_package or install_package(old, old_manifest, engine=analyzer.engine)
    np = install_package(new, new_manifest, consumer_api=api, engine=analyzer.engine)
    try:
        return compare(op, np, interface_id=interface_id, old_digest=old_digest, new_digest=new_digest, at=at, analyzer=analyzer)
    finally:
        np.close()
        if old_package is None:
            op.close()


def qualification_record(results: list[dict], *, tool_version: str, at: str) -> dict:
    """C13.13: the tool is fit to register only if every seeded case got its expected verdict. ``results`` items are
    ``{"case", "kind": "BREAKING"|"COMPATIBLE", "expected", "verdict", "report_ref"}``. A BREAKING change judged COMPATIBLE is a
    false negative (unsafe); anything else that differs is a mismatch; both block qualification."""
    rows = [dict(r, ok=r.get("verdict") == r.get("expected")) for r in results]
    fn = [r["case"] for r in rows if r.get("kind") == "BREAKING" and r.get("verdict") == "COMPATIBLE"]
    kinds = {r.get("kind") for r in rows}
    rec = {"analyzer_class": ANALYZER_CLASS, "tool": TOOL, "tool_version": tool_version, "at": at, "cases": rows,
           "false_negatives": fn, "mismatches": [r["case"] for r in rows if not r["ok"]],
           "covers": sorted(k for k in kinds if k), "qualified": bool(rows) and all(r["ok"] for r in rows)
           and {"BREAKING", "COMPATIBLE"} <= kinds}
    rec["digest"] = "sha256:" + hashlib.sha256(_canon(rec).encode()).hexdigest()
    return rec
