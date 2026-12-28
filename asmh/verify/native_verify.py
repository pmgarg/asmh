"""Native (C and C++) products in the verifier: levels 1 to 3 in the pinned C++ toolchain image (S2.7.4; FR-EV-17, FR-VR-05,
FR-VR-14, FR-VR-15). Phase 2 only; the Python path of :class:`asmh.verify.service.VerifierService` is unchanged.

A product is native when the trusted product configuration (``product_of``, never the candidate) has ``native``::

    {"artifact": "dist/lib.tar.gz", "install_script": "install.sh", "test_command": ["sh", "run-tests.sh"]}

* build: the clean rebuild (``build_command``) of the read-only candidate into ``$ASMH_BUILD_OUT``, then the committed install
  script into an empty prefix, both without network (:class:`asmh.verify.cli_runtime.CliSandbox`);
* level 1: ``test_command`` runs the repository's own suite in the same way and must write a JUnit report to
  ``$ASMH_BUILD_OUT/junit.xml`` (``ctest --output-junit``). The report is the candidate's word, as at level 1 for Python. Anything
  but a complete, all-passed report is no pass: a failed case FAILS, a skipped case, an empty or unreadable report, a report left
  by the build, or a passing report of a failing command is UNVERIFIABLE. A product without a test command is UNVERIFIABLE. A skipped
  case is the candidate's own, so its names go back to the builder (:func:`own_tests_skipped`, the failure route; P2C-09), unless
  a signed allowance for that one test is in force (:mod:`asmh.verify.allowed_skips`, CR-0080): then it is a named exclusion, no pass;
* level 2: the protected test host tests (:mod:`asmh.verify.testhost_tests`) against the installed library;
* level 3: the same tests against C++ mutants, each rebuilt and installed. A mutant that does not build tells nothing about the
  suite and is not counted; when none could be evaluated the level is UNVERIFIABLE.

The image is resolved to its content id when a session opens and that id is what runs and what the environment identity binds.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, NotFound, Outage, PolicyDenied, ValidationError, record_digest
from asmh.core.api import bounded
from asmh.security.api import folder_tree
from asmh.verify import allowed_skips as SK
from asmh.verify import native_coverage as NC
from asmh.verify import testhost_tests as TT
from asmh.verify.capabilities import NATIVE_PHASE
from asmh.verify.cli_runtime import _rel, given_back
from asmh.verify.product_vm import CONTAINER, HostEngine, host_image_id
from asmh.verify.testhost_runtime import TestHostSandbox

NATIVE_IMAGE = os.environ.get("ASMH_CXX_VERIFIER_IMAGE", "asmh-cxx-verifier:dev")   # asmh/verify/images/cxx-verifier/build.sh
REPORT = "junit.xml"
SKIPPED = "OWN_TEST_SKIPPED"            # the failure class the route diagnoses (asmh.verify.recovery)
_ID = re.compile(r"^sha256:[0-9a-f]{64}\Z")


def native_plan(product: Mapping, phase: int, mandatory: Mapping[str, Mapping] | None = None) -> dict | None:
    """The native part of a verification plan from the trusted product configuration (None: a Python product, or phase 1). ``mandatory``:
    what the approved MANDATORY requirements say (:func:`asmh.verify.allowed_skips.mandatory_requirements`)."""
    n = product.get("native")
    if n is None or phase < NATIVE_PHASE:
        return None
    test = n.get("test_command") if isinstance(n, Mapping) else None
    if not isinstance(n, Mapping) or not _rel(n.get("artifact")) or not _rel(n.get("install_script")) \
            or not (test is None or (isinstance(test, (list, tuple)) and test and all(isinstance(x, str) for x in test))):
        raise ValidationError("native product configuration needs a relative artifact and install_script, and test_command as an "
                              "argument list")
    arch = n.get("test_archives") or ()
    if not isinstance(arch, (list, tuple)) or not all(isinstance(a, str) and a for a in arch) or len(set(arch)) != len(arch) \
            or (arch and not test):
        raise ValidationError("native test_archives is a list of distinct source archive admissions, used by a test_command")
    return {"build_command": list(product["build_command"]), "artifact": n["artifact"], "install_script": n["install_script"],
            "test_command": list(test) if test else None, **({"test_archives": list(arch)} if arch else {}),
            **({"mandatory": {r: dict(q) for r, q in mandatory.items()}} if test and mandatory is not None else {}),
            **({"allowed_skips": skips} if (skips := SK.records(n.get("allowed_skips"), test)) else {})}


def skipped_reason(skipped: list, cases: int) -> str:
    """Why level 1 is not decided, in words its builder can act on."""
    names = ", ".join(" ".join(str(n).split())[:60] for n in skipped[:5]) + (f" and {len(skipped) - 5} more" if len(skipped) > 5 else "")
    return (f"level 1 (the repository's own tests) is UNVERIFIABLE: {len(skipped)} of {cases} tests were skipped: {names}. A skipped test shows "
            "nothing, so the suite is no pass although nothing failed. The tests run without network, devices or special hardware: make each of "
            "them run there, or leave one that cannot out of the tests this command registers")[:560]


def own_tests_skipped(results: Any) -> list[dict]:
    """The own suite of a native product that is UNVERIFIABLE only because the candidate's tests skipped themselves, for the failure route:
    the verdict stays, and the builder, who alone can change it, is told which and why."""
    return [{"level": 1, "check": r.check, "outcome": r.outcome, "failure_class": SKIPPED, "detail": r.detail} for r in results
            if r.level == 1 and r.outcome == "UNVERIFIABLE" and r.failure_class == "NOT_RUN" and (r.facts or {}).get("skipped")]


@dataclass(frozen=True)
class NativeToolchain:
    """The verifier's C++ toolchain sandbox."""
    image: str = NATIVE_IMAGE
    stop: Callable[[], bool] | None = None
    # owner decision 6: place(admission_id, target, subject=) of the project's source archive controller (None: none composed)
    place_archive: Callable[..., Any] | None = None
    runs_on: Any = field(default_factory=HostEngine)      # asmh.verify.product_vm engine of the candidate's containers
    skip_trust: Callable[[], Any] = lambda: None          # CR-0080: the plane's reviewer register, as it is now (None: no allowance counts)
    mandatory: Callable[[Any], Mapping[str, Mapping]] = lambda planned: planned or {}      # CR-0080: the approved mandatory requirements in force; the plane's own records are in the plan
    protected_tests: Callable[[], Any] = tuple            # CR-0080: every test of the protected store (ProtectedStore.inventory), as it is now
    calibrations: Any = None            # asmh.verify.performance_calibration; None: every PERFORMANCE oracle is refused (CR-0022)

    def identity(self) -> dict:
        from asmh.verify.service import ExecutorUnavailable
        try:
            got = host_image_id(self.image)
        except (OSError, subprocess.SubprocessError) as e:
            raise ExecutorUnavailable(f"native toolchain image {self.image} unavailable ({type(e).__name__})") from e
        except ExecutorUnavailable:
            got = ""
        if not _ID.match(got):
            raise ExecutorUnavailable(f"native toolchain image {self.image} unavailable (asmh/verify/images/cxx-verifier/build.sh)")
        where = self.runs_on.identity()          # a microVM the candidate's containers ran in is part of the environment
        return {"native_image": self.image, "native_image_id": got,
                **({} if where["isolation"] == CONTAINER else {"native_runs_on": where["identity"]})}

    def stoppable(self, stop: Callable[[], bool]) -> "NativeToolchain":
        return replace(self, stop=stop)

    def open(self, fc: Any, native: Mapping, *, mutant: Any = None, timeout_s: int = 900,
             instrument: Mapping | None = None) -> "NativeSession":
        return NativeSession(self, fc, native, mutant=mutant, timeout_s=timeout_s, instrument=instrument)


@dataclass(frozen=True)
class VerifierEnvironment:
    """The executor whose identity a project's evidence binds: the verifier's, with the C++ toolchain image's content id when the
    trusted product configuration makes the project a native product."""
    executor: Any
    native: NativeToolchain | None
    project_id: str
    product_of: Callable[[str], Mapping | None]

    def native_of(self) -> Any:
        """The product's C++ build when a toolchain runs it here, else None."""
        return None if self.native is None else (self.product_of(self.project_id) or {}).get("native")

    def identity(self) -> dict:
        ident = dict(self.executor.identity())
        if self.native_of() is not None:
            ident.update(self.native.identity())
        return ident


@dataclass
class NativeSession:
    """One candidate (or one mutant of it), built and installed once; every protected call then runs in a fresh container that
    mounts the installed prefix read-only, so tests share the installation and nothing else."""
    tool: NativeToolchain
    fc: Any
    native: Mapping
    mutant: Any = None
    timeout_s: int = 900
    instrument: Mapping | None = None            # decision 7: the C++ profile's compiler switches (asmh.verify.cxx_profile)
    _sb: Any = field(default=None, repr=False)
    _library: str | None = None
    _archives: list = field(default_factory=list, repr=False)          # what :meth:`_test_archives` placed: admission and git tree

    def __enter__(self) -> "NativeSession":
        man = {"build": {"command": list(self.native["build_command"]), "artifact": self.native["artifact"]},
               "install": {"script": self.native["install_script"]}}
        self._sb = TestHostSandbox(self.fc, man, image=self.tool.identity()["native_image_id"], mutant=self.mutant,
                                   instrument=self.instrument, members=True, engine=self.tool.runs_on)
        self._sb.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        self._sb.__exit__(*exc)

    def _check(self) -> None:
        from asmh.verify.service import VerificationStopped
        if self.tool.stop is not None and self.tool.stop():
            raise VerificationStopped("verification stopped by the controller")

    def build(self) -> tuple[bool, str, dict]:
        """(built and installed, failure text, facts)."""
        for op in ("build", "install"):
            self._check()
            o = self._sb.act({"op": op})
            if o["status"] != "PASS":
                return False, f"{op}: {o.get('error') or ''} {o.get('tail') or ''}".strip()[-300:], {}
        return True, "", {"artifact": self._sb.artifact}

    def own_tests(self) -> tuple[str, str | None, str, dict]:
        """Level 1: (outcome, failure class, detail, facts) of the repository's own suite."""
        from asmh.verify.service import parse_junit
        cmd = self.native.get("test_command")
        if not cmd:
            return "UNVERIFIABLE", "NOT_RUN", "the product configuration names no command for the repository's own tests", {}
        self._check()
        rep = self._sb.output(REPORT)
        if rep.is_symlink() or rep.is_file():
            rep.unlink()                                      # a report the build wrote is not a report of this run
        elif rep.exists():
            return "UNVERIFIABLE", "UNPARSEABLE_OUTPUT", f"the build left a {REPORT} that is not a file", {}
        try:
            data = self._test_archives()
        except (Outage, OSError):
            raise                             # GitHub or this machine failed, not the product: waited out, never a result (SW2-04)
        except AsmhError as e:
            return "UNVERIFIABLE", "NOT_RUN", f"a source archive the suite needs was not placed: {type(e).__name__}: {e}"[:500], {}
        r = self._sb.run_on_source(cmd, timeout=self.timeout_s, data=data)
        tail = (r.stdout + r.stderr).decode(errors="replace")[-300:]
        if r.returncode == 124:
            return "FAIL", "TIMEOUT", "time limit reached", {}
        if isinstance(r, bounded.Flooded):
            return "FAIL", "TIMEOUT", bounded.FLOODED, {}      # its own fault, as a time limit is (VM-04)
        if rep.is_file() and not os.access(rep, os.R_OK):
            given_back(rep.parent, f"the {REPORT} of the suite")
        report = bounded.read_text(rep)
        cases = None if report is None else parse_junit(report)
        if cases is None:
            return "UNVERIFIABLE", "UNPARSEABLE_OUTPUT", f"no readable {REPORT}: {tail}", {}
        by = {s: sorted(c[1] for c in cases if c[2] == s) for s in ("PASS", "FAIL", "ERROR", "SKIPPED")}
        facts = {"cases": len(cases), "passed": len(by["PASS"]), "failed": by["FAIL"] + by["ERROR"], "skipped": by["SKIPPED"],
                 **({"test_archives": self._archives} if data else {})}
        if facts["failed"]:
            return "FAIL", "TEST_FAILED", f"{len(facts['failed'])} of {len(cases)} failed: {facts['failed'][:10]}"[:500], facts
        if r.returncode != 0:
            return "UNVERIFIABLE", "RESULT_MISMATCH", f"the test command ended with {r.returncode} but reports no failure: {tail}", facts
        if not cases:
            return "UNVERIFIABLE", "NOT_RUN", f"{REPORT} holds no test: nothing ran", facts
        allowed = {e["body"]["test"]: e for e in self.native.get("allowed_skips") or ()}
        names, out, lapsed = [], [], {}
        now, unknown = None, None
        if by["SKIPPED"]:
            try:
                now = SK.basis(self.tool.mandatory(self.native.get("mandatory")), self.tool.protected_tests())
            except (NotFound, PolicyDenied, ValidationError) as e:          # no authenticated current records: nothing says what an allowance would rest on
                unknown = f"the approved mandatory requirements in force are not established: {e}"[:400]
        if allowed:                                          # CR-0080
            names, trust = [f"{c[0]}::{c[1]}" for c in cases], self.tool.skip_trust()
            scope = SK.scope_run(self.native["build_command"], self.native)
            skips = {n for n, c in zip(names, cases) if c[2] == "SKIPPED"}
            for t, e in sorted(allowed.items()):
                why = None if t not in skips else f"the report names it {n} times, and an allowance is for one test" if (n := names.count(t)) > 1 else unknown or \
                    SK.refusal(e, trust=trust, scope=scope, files=self.fc.files, root=Path(self.fc.root), now=now)
                if why is not None:
                    lapsed[t] = why
                elif t in skips:
                    out.append({**{k: e["body"][k] for k in SK.FIELDS if k != "format"}, "allowance": record_digest(e)})
            facts["skipped"] = sorted(skips - {e["test"] for e in out})
        if out:
            facts["excluded"] = out                          # named in the signed evidence, never counted as passed
        if lapsed:
            facts["allowance_refused"] = lapsed
        if facts["skipped"]:
            if now is not None:
                facts["allowance_for"] = now                 # what a person who allows a skip has to read and sign for (reviewer_cli allow-skip --basis)
            note = "".join(f"; the signed allowance for {t} does not count: {why}" for t, why in lapsed.items()) or (f"; {unknown}" if unknown else "")
            return "UNVERIFIABLE", "NOT_RUN", (skipped_reason(facts["skipped"], len(cases)) + note)[:900], facts
        if gone := sorted(t for t in allowed if t not in names):
            return "UNVERIFIABLE", "NOT_RUN", f"allowed_skips names tests the suite does not have: {gone[:10]}"[:500], facts
        if not by["PASS"]:
            return "UNVERIFIABLE", "NOT_RUN", "no test ran: every test is an allowed skip", facts
        return "PASS", None, f"{len(by['PASS'])} passed" + (f", {len(out)} not run, as a signed allowance permits" if out else ""), facts

    def _test_archives(self) -> str | None:
        """The folder of the session that holds the admitted source archives (None: the product names none)."""
        ids = self.native.get("test_archives") or []
        if not ids:
            return None
        if self.tool.place_archive is None:
            raise ValidationError("the product names source archives but no source archive controller is composed")
        if not self._sb.output("../test-data").exists():
            from asmh.verify.product_deps import INSTALL_SUBJECT
            root, placed = self._sb.output("../test-data"), []
            try:
                for n, aid in enumerate(ids):
                    self.tool.place_archive(aid, root / str(n), subject=dict(INSTALL_SUBJECT))
                    # what the suite is given, by git's own name for its files: the admitted version is "<commit>.<this tree>"
                    placed.append({"admission": aid, "tree": folder_tree(root / str(n))})
            except BaseException:
                shutil.rmtree(root, ignore_errors=True)          # all of them or none
                raise
            self._archives = placed
        return "test-data"

    def own_coverage(self) -> tuple[dict[str, list[str]], str]:
        """Which code each own test executed (:mod:`asmh.verify.native_coverage`), after :meth:`own_tests` passed."""
        self._check()
        files = {p: (Path(self.fc.root) / p).read_text(errors="replace") for p in self.fc.files if not (Path(self.fc.root) / p).is_symlink()}
        return NC.collect(self._sb, self.native["test_command"], files, self.timeout_s, data=self._test_archives())

    def _performance(self, library: Mapping, call: Mapping) -> tuple[str, str | None, str]:
        if self.mutant is not None:                           # level 3 asks whether wrong RESULTS are found; a mutant is not timed
            return "PASS", None, ""
        return self.tool.calibrations.judge(self.fc.commit, library, call, self._sb.act)

    def protected(self, body: bytes) -> tuple[str, str | None, str]:
        """Level 2 or 3: one protected test host test against the installed library. ``observed`` then holds what a quality target
        is measured with (S2.2.3): the controller's own measure of each call's process, start-up included, and its peak memory.
        The time the host program states for a call is made in the library's own process and is not used."""
        self.observed = None
        cal = self.tool.calibrations
        spec, probs = TT.parse(body, *([cal.problem] if cal is not None else []))
        if spec is None:
            return "UNVERIFIABLE", "TEST_REFUSED", "; ".join(probs)[:300]
        self._check()
        if "command" in spec:
            return self._command(spec)
        want = repr(spec["library"])
        if want != self._library or self._sb.host is None:
            self._sb.manifest, self._sb.host, self._library = TT.manifest_of(spec, self.native), None, None
            o = self._sb.act({"op": "start"})
            if o["status"] != "PASS":
                # the installed library lacks a header, library or symbol of the approved design's API
                return "FAIL", "BUILD_ERROR", f"{o.get('error')}: {o.get('tail') or ''}"[:500]
            self._library = want
        seen: list[Mapping] = []

        def act(a: dict) -> Mapping:
            seen.append(self._sb.act(a))
            return seen[-1]
        out = TT.judge(spec, act, (lambda call: self._performance(spec["library"], call)) if cal is not None else None)
        ms, mem = [o.get("process_ms") for o in seen], [o.get("mem_mb") for o in seen]
        self.observed = {"latency_ms": sorted(ms) if ms and None not in ms else None,
                         **({"peak_memory_bytes": int(max(mem) * 1024 ** 2)} if mem and None not in mem else {})}
        return out

    def _command(self, spec: Mapping) -> tuple[str, str | None, str]:
        """Owner decision 3 of 2026-12-24: one protected test of an installed command. Every run is a fresh container that mounts the
        installed prefix read-only, without network; the controller's own runner reads the exit status and the output."""
        name = spec["command"]["name"]
        path = next((p for p in (f"bin/{name}", name) if self._sb.has_installed(p)), None)
        if path is None:
            return "FAIL", "BUILD_ERROR", f"the installed product has no command bin/{name} or {name}"
        self._sb.manifest, self._sb.host, self._library = TT.command_manifest(name, path, self.native), None, None
        seen: list[Mapping] = []

        def act(a: dict) -> Mapping:
            self._check()
            seen.append(self._sb.act({**a, "command": name}))
            return seen[-1]
        out = TT.judge(spec, act)
        ms, mem = [o.get("latency_ms") for o in seen], [o.get("mem_mb") for o in seen]
        self.observed = {"latency_ms": sorted(ms) if ms and None not in ms else None,
                         **({"peak_memory_bytes": int(max(mem) * 1024 ** 2)} if mem and None not in mem else {})}
        return out


__all__ = ["NATIVE_IMAGE", "NATIVE_PHASE", "NativeSession", "NativeToolchain", "VerifierEnvironment", "native_plan"]
