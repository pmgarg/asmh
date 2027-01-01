"""The mandatory checks of the second domain profile, C++ (owner decision 7 of 2026-12-24; S2.7.4, FR-VR-29, LLD C13.19).

Four checks run in the pinned C++ verifier image (asmh/verify/images/cxx-verifier) on the frozen candidate, each with its own clean
build: static analysis, address, undefined-behaviour and thread sanitizer. The controller puts its switches into the compiler's own
specs file (``CliSandbox.instrument``), so every gcc or g++ the build starts has them, after the switches the build itself gives.

* static analysis: the clean build with the analyzer and the defect warnings of ``DEFECTS`` as errors;
  GCC 14's analyzer is made for C. On a C++ unit that uses the standard library it stops at its budget without a word, and with
  a larger budget it reports false defects in ``std::vector``; so C++ rests on the compiler's own flow warnings at ``-O2``, and an
  analyzer finding still fails the check when there is one. The result says how many units are C++ (``cxx_units``);
* sanitizers: the clean build and install, the repository's own suite, and the protected test host tests of the release scope.
  Any sanitizer report FAILS, whatever the suite says.

PASS needs positive evidence that the check ran: the debug information of the files the build and the suite made must name at least
one compiled source file of the candidate, every one it names must carry the check's switches, and no installed program or library
may be without it (a stripped one shows nothing). Nor may the candidate's own code switch a check off. That is decided by what the pinned
compiler saw: the preprocessed text of every compilation of the build and the suite (:mod:`asmh.verify.cxx_compiled`), one for each file the
debug information names. The source text itself is read as well (:mod:`asmh.verify.cxx_switches`), which also covers what this build does not
compile; either is enough to fail. A switch that already stood there when the owner accepted the repository is allowed and named in the
facts (``switched_off_since_intake``). No such file, no complete suite
result, a missing image or any other missing or empty result is a failed check (``NO_RESULT``), never a skipped one.

Cross-build and timing are part of the profile and NOT DEFINED yet (``NOT_YET_DEFINED``): every plan record names them so, with no
outcome. They are not checks of the plan, so no result can make them look passed.

Trusted: the image, the controller's specs file (mounted read-only) and the protected store. The candidate writes its build output,
its debug information, its own suite and the sanitizer report folder: a candidate that forges those can hide a defect of its OWN
suite, as at level 1. What it cannot influence is the outcome of the protected tests, which the controller's host observes.
Not covered, and said in the facts: product sources the build does not compile, and code no test runs."""
from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import ValidationError
from asmh.verify import cxx_compiled as CC
from asmh.verify import mutation as MU
from asmh.verify.cxx_switches import switches, texts

PROFILE = "cpp-native"
ENVIRONMENT = "cxx_verifier"
STATIC, ASAN, UBSAN, TSAN = "static-analysis", "address-sanitizer", "undefined-behaviour-sanitizer", "thread-sanitizer"
# analyzer and compiler diagnostics that name a defect, not a style; each is an error of the static analysis build
DEFECTS = ("analyzer-double-free", "analyzer-use-after-free", "analyzer-free-of-non-heap", "analyzer-mismatching-deallocation",
           "analyzer-out-of-bounds", "analyzer-null-dereference",
           "analyzer-use-of-pointer-in-stale-stack-frame", "analyzer-write-to-const", "analyzer-double-fclose",
           "analyzer-infinite-recursion", "array-bounds", "dangling-pointer", "delete-non-virtual-dtor", "format-security",
           "free-nonheap-object", "mismatched-new-delete", "return-type", "stringop-overflow", "uninitialized", "use-after-free")
_COMMON = "%<w -g"
_SAN_ENV = {"ASAN_OPTIONS": "detect_leaks=1:log_path=/san/r:exitcode=99", "LSAN_OPTIONS": "exitcode=99",
            "UBSAN_OPTIONS": "print_stacktrace=1:log_path=/san/r:exitcode=99", "TSAN_OPTIONS": "log_path=/san/r:exitcode=99"}


def _sanitizer(name: str) -> dict:
    return {"flag": f"-fsanitize={name}", "self_spec": f"{_COMMON} -fsanitize={name} -fno-sanitize-recover=all", "env": _SAN_ENV}


INSTRUMENT = {STATIC: {"flag": "-fanalyzer", "self_spec": " ".join([_COMMON, "-O2 -Wall -fanalyzer", *(f"-Werror={d}" for d in DEFECTS),
                                                                      "-Wuse-after-free=2"]),
                       "env": {}},
              ASAN: _sanitizer("address"), UBSAN: _sanitizer("undefined"), TSAN: _sanitizer("thread")}
CHECKS = tuple(INSTRUMENT)
CHECK_ENV = {c: ENVIRONMENT for c in CHECKS}
CHECK_ITEMS = {STATIC: "CPP-QLT-1", ASAN: "CPP-QLT-2", UBSAN: "CPP-QLT-3", TSAN: "CPP-QLT-4"}
NOT_YET_DEFINED = {"cross-build": "NOT_DEFINED: target platforms and toolchains need their own owner decision",
                   "timing": "NOT_DEFINED: needs the calibrated performance checks of owner decision 9"}
# one line per compilation unit of every ELF file and archive in /out: producer (with its switches), name, directory
_UNITS = ("find /out -type f -print0 | xargs -0 -r -n 50 readelf --debug-dump=info --dwarf-depth=1 -W 2>/dev/null "
          "| grep -E 'DW_AT_(producer|name|comp_dir) ' || true")
# installed ELF programs, libraries and archives that carry no compilation unit: nothing shows how they were compiled
_BARE = ("find /opt/product -type f | while IFS= read -r f; do readelf -h -- \"$f\" 2>/dev/null | grep -q Class: || continue; "
         "readelf --debug-dump=info --dwarf-depth=1 -W -- \"$f\" 2>/dev/null | grep -q DW_AT_producer || echo \"$f\"; done")
_ATTR = re.compile(r"DW_AT_(producer|name|comp_dir)\s*:\s*(?:\((?:strp|line_strp|strx\d?|string|alt|GNU_\w+)\)\s*)?(?:\([^)]*offset[^)]*\):\s*)?(.*)$")
_DIAG = re.compile(r"\[-Werror=([a-z-]+)")


def compiled_units(text: str) -> list[tuple[str, str]]:
    """[(source path, producer)] of readelf's top-level compilation units."""
    out: list[dict] = []
    for line in text.splitlines():
        m = _ATTR.search(line)
        if m is None:
            continue
        if m[1] == "producer":
            out.append({})
        if out:
            out[-1].setdefault(m[1], m[2].strip())
    return [(n if n.startswith("/") else f"{u.get('comp_dir', '')}/{n}", u.get("producer", "")) for u in out
            for n in [u.get("name", "")] if n]


def unit_problem(units: list[tuple[str, str]], flag: str, files: Any) -> tuple[str | None, list[str]]:
    """(why these units do not show that the check covered the candidate's code | None, the candidate's sources they name). ``files``:
    the candidate's paths. A suite may compile from its own copy of the source below the output folder."""
    built = [(q, p) for n, p in units for q in [_norm(n)] if q.startswith(("/src/", "/out/"))]
    names = {own for q, _p in built for own in [_own(q, files)] if own}
    if not names:
        return "no compiled source file of the candidate was found in the build output", []
    bare = sorted({q for q, p in built if flag not in p.split()})
    return (f"compiled without {flag}: {bare[:10]}" if bare else None), sorted(names)


def _own(path: str, files: Any) -> str | None:
    parts = path.split("/")[2:]
    if path.startswith("/src/"):
        return "/".join(parts) if "/".join(parts) in files else None
    return next((s for i in range(1, len(parts)) for s in ["/".join(parts[i:])] if s in files), None)


def _norm(path: str) -> str:
    import posixpath
    return posixpath.normpath(path)


def _units(session: Any) -> list[tuple[str, str]]:
    r = session._sb._run(["sh", "-c", _UNITS], [("out", "/out", True)], timeout=300)
    return compiled_units(r.stdout.decode(errors="replace")) if r.returncode == 0 else []


def _reports(session: Any) -> list[str]:
    """The sanitizer reports of the session. Each file counts by its name alone; its text, written by the container's user with that
    user's mode, is read in a container of the same user."""
    names = sorted(p.name for p in (session._sb._work / "san").iterdir())
    out = []
    for n in names:
        r = session._sb._run(["head", "-c", "600", "--", f"/san/{n}"], [("san", "/san", True)], timeout=60)
        out.append(r.stdout.decode(errors="replace") or n if r.returncode == 0 else n)
    return out


def _result(outcome: str, cls: str | None, detail: str, **facts) -> dict:
    return {"outcome": outcome, "failure_class": cls, "detail": detail[-800:], **({"facts": facts} if facts else {})}


def _named(units: list[tuple[str, str]]) -> set[str]:
    return {n for q, _p in units for n in [_norm(q)] if n.startswith(("/src/", "/out/"))}


def _compiled(s: Any, records: list[Path], check: str, fc: Any, accepted: Any, units: list[tuple[str, str]]) -> tuple[list[str], dict]:
    """(why the compiler's own view of the build does not show that the check covered the candidate, facts)"""
    def judge(folders: list[Path], tree: Any) -> CC.Seen:
        def source(path: str) -> str | None:
            name = path[len("/src/"):]
            p = Path(tree.root) / name
            return p.read_text(errors="replace") if name in tree.files and not p.is_symlink() else None
        return CC.judge(folders, source, static=check == STATIC, defects=DEFECTS, copies=copies)
    copies = CC.copies_of(set().union(*map(CC.recorded, records)), fc.files)
    now = judge(records, fc)
    problems = now.problems + [f"{n}: compiled, but the compiler's view of it was not recorded" for n in sorted(_named(units) - now.units)]
    if not problems:                                         # DEC28: the candidate's build can write its records, so they prove nothing alone
        problems = CC.unconfirmed(now, judge([CC.replay(s._sb, r, fc.root, (), "own") for r in records], fc), _named(units))
    if problems:
        return problems, {}
    before = judge([CC.replay(s._sb, r, accepted.root, copies) for r in records], accepted) if accepted is not None and now.hits else None
    return CC.compare(now, before)


def run_check(check: str, native: Any, fc: Any, plan: Any, protected: Mapping[str, bytes], accepted: Any = None) -> dict:
    """One mandatory check on the frozen candidate ``fc``: {outcome PASS | FAIL, failure_class, detail, facts}. ``accepted``: the frozen
    repository the owner accepted at intake, None when ASMH created the product."""
    ins = INSTRUMENT[check]
    ins = {**ins, "recorder": CC.recorder(check == STATIC)}
    off, old = (switches(texts(x.root, x.files), static=check == STATIC, defects=DEFECTS) if x is not None else {} for x in (fc, accepted))
    new = sorted(f"{p}: {line}"[:200] for (p, line), n in off.items() if n > old.get((p, line), 0))
    said = {"switches": new[:20]} if new else {}
    with native.open(fc, plan.native, timeout_s=plan.timeout_s, instrument=ins) as s:
        built, why, _ = s.build()
        if not built:
            found = sorted(set(_DIAG.findall(s._sb.log[-1]["observation"].get("tail") or "")))
            rep = _reports(s)
            return _result("FAIL", "CHECK_FAILED" if found or rep else "BUILD_ERROR", f"{why} {rep[:1] or ''}",
                           diagnostics=found, reports=len(rep), **said)
        records = [s._sb.take_records(last=check == STATIC)]     # out of reach of the suite; what the build made needs its own records
        lost = sorted(_named(_units(s)) - CC.recorded(records[0]))
        if check != STATIC:
            o, cls, detail, facts = s.own_tests()
            records.append(s._sb.take_records(last=True))        # before a protected test is compiled or run beside candidate code
        if check != STATIC:
            seen = {h: s.protected(b) for h, b in sorted(protected.items())}
            rep = _reports(s)
            bad = sorted(h for h, r in seen.items() if r[0] == "FAIL")
            if rep or o == "FAIL" or bad:
                return _result("FAIL", "CHECK_FAILED", f"{len(rep)} sanitizer reports; own suite {o} {cls or ''} {detail}; protected "
                               f"tests failed: {bad[:10]}; {rep[0] if rep else ''}", reports=len(rep), own_tests=facts,
                               protected_failed=bad, **said)
            unrun = sorted(h for h, r in seen.items() if r[0] != "PASS")
            if o != "PASS" or unrun:
                return _result("FAIL", "NO_RESULT", f"own suite {o} {cls or ''} {detail}; protected tests without a result: {unrun[:10]}")
        units = _units(s)
        compiled, seen_facts = _compiled(s, records, check, fc, accepted, units)
        compiled = [f"{n}: compiled by the build, but the compiler's view of it was not recorded" for n in lost] + compiled
        if new or compiled:
            return _result("FAIL", "NO_RESULT", f"the code switches {check} off, so nothing shows the check covered it: compiled {compiled[:5]}; "
                           f"source text {new[:5]}", **said, **({"compiled_switches": compiled[:20]} if compiled else {}))
        problem, names = unit_problem(units, ins["flag"], fc.files)
        r = s._sb._run(["sh", "-c", _BARE], [("prefix", "/opt/product", True)], timeout=300)
        bare = r.stdout.decode(errors="replace").splitlines()
        if not problem and (r.returncode != 0 or bare):
            problem = f"installed files without debug information, so nothing shows the check covered them: {bare[:10]}"
        if problem:
            return _result("FAIL", "NO_RESULT", problem)
        rest = sorted(p for p in fc.files if MU.cxx_product_source(p) and not re.search(r"\.h[a-z+]*$", p) and p not in names)
        return _result("PASS", None, f"{len(names)} source files compiled with {ins['flag']}", compiled=len(names),
                       cxx_units=sum(1 for n in names if not n.endswith(".c")),
                       product_sources_not_compiled=len(rest), examples_not_compiled=rest[:10],
                       **{**({"switched_off_since_intake": len(off), "examples_switched_off": sorted(f"{p}: {x}"[:200] for p, x in off)[:20]}
                             if off else {}), **seen_facts},
                       **({} if check == STATIC else {"own_tests": facts.get("cases"), "protected_tests": len(protected)}))


def profile_checks(verifier: Any, repo: Path, candidate: str, plan: Any, accepted: str | None = None) -> dict[str, dict]:
    """Every mandatory check of the profile on ``candidate``, for the release scope run (asmh.verify.system). A product that is not
    configured as a native one has no result for any check. ``accepted``: the commit the owner accepted at intake, if any."""
    from asmh.verify.service import CONTROLLER, ExecutorUnavailable, freeze
    from asmh.verify.testhost_tests import is_testhost
    if plan.native is None or verifier.native is None:
        return {}
    protected: dict[str, bytes] = {}
    why = f"C++ profile checks of {plan.task_id}"
    for crit in plan.criteria:
        for h, body in verifier.store.blackbox_subset(CONTROLLER, crit, purpose=why).items():
            if is_testhost(verifier.store.record_of(CONTROLLER, h, purpose=why)):
                protected[h] = body
    work = Path(tempfile.mkdtemp(prefix="cxx-profile-", dir=verifier.workdir))
    fc, was = freeze(repo, candidate, work / "candidate"), freeze(repo, accepted, work / "accepted") if accepted else None
    out = {}
    for c in CHECKS:
        try:
            out[c] = run_check(c, verifier.native, fc, plan, protected, was)
        except (ExecutorUnavailable, ValidationError) as e:
            out[c] = _result("FAIL", "NO_RESULT", f"{type(e).__name__}: {e}")
    return out


def no_result(why: str) -> dict[str, dict]:
    """Every check of the profile without a result."""
    return {c: _result("FAIL", "NO_RESULT", why) for c in CHECKS}


def environments(native: Any) -> dict[str, bool]:
    """{the profile's environment: whether the pinned image is there now}."""
    from asmh.verify.service import ExecutorUnavailable
    if native is None:
        return {ENVIRONMENT: False}
    try:
        native.identity()
    except ExecutorUnavailable:
        return {ENVIRONMENT: False}
    return {ENVIRONMENT: True}


__all__ = ["CHECKS", "CHECK_ENV", "CHECK_ITEMS", "ENVIRONMENT", "NOT_YET_DEFINED", "PROFILE", "environments", "no_result", "profile_checks",
           "run_check"]
