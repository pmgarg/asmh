"""C08.1 build and test discovery (FR-RU-01): candidate commands from the repository's manifests and CI configuration,
validated by running each once in a sandbox.

Discovery is deterministic: it reads package.json, pyproject.toml / setup.cfg / tox.ini / pytest.ini, pom.xml,
build.gradle(.kts), go.mod, Cargo.toml, CMakeLists.txt, Makefile and GitHub Actions / GitLab CI files, and proposes
argv lists. A command is only DISCOVERED until `validate` runs it: validation needs a `CommandRunner` that reports a
sandboxed isolation class (C19; the composition root supplies the real sandbox). A runner that reports any other
isolation is refused, so a host process can never mark a command VALIDATED.
"""
from __future__ import annotations

import json
import re
import shlex
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

import yaml

from asmh.core.api import ValidationError, record_digest
from asmh.repo.index import checkout_state, _git

SANDBOX_ISOLATION = ("MICROVM",)        # C19 isolation class (asmh.security agent_vm / asmh.verify microvm)
KINDS = ("BUILD", "TEST", "LINT", "INSTALL")


@dataclass(frozen=True)
class RunOutcome:
    exit_code: int
    duration_s: float
    output_digest: str
    isolation: str                    # the isolation class the runner actually used (reported by C19)
    timed_out: bool = False


class CommandRunner(Protocol):
    def run(self, argv: Sequence[str], *, cwd: str, commit: str, timeout_s: int) -> RunOutcome: ...


@dataclass
class Command:
    kind: str
    argv: list[str]
    source: str                       # manifest path (and key) the command was derived from
    status: str = "DISCOVERED"        # DISCOVERED | VALIDATED | FAILED | REFUSED
    evidence: dict[str, Any] = field(default_factory=dict)

    def key(self) -> tuple[str, tuple[str, ...]]:
        return self.kind, tuple(self.argv)


@dataclass
class Discovery:
    commit: str
    commands: list[Command]
    problems: list[str]

    def to_record(self) -> dict[str, Any]:
        return {"commit": self.commit, "problems": self.problems,
                "commands": [{"kind": c.kind, "argv": c.argv, "source": c.source, "status": c.status,
                              "evidence": c.evidence} for c in self.commands]}

    def digest(self) -> str:
        return record_digest(self.to_record())

    def of(self, kind: str, status: str | None = None) -> list[Command]:
        return [c for c in self.commands if c.kind == kind and (status is None or c.status == status)]


def _add(out: list[Command], kind: str, argv: Sequence[str], source: str) -> None:
    c = Command(kind, list(argv), source)
    if all(x.key() != c.key() for x in out):
        out.append(c)


def discover(root: str | Path, commit: str = "HEAD") -> Discovery:
    rootp = Path(root).resolve()
    full = checkout_state(rootp, commit)
    files = set(_git(rootp, "ls-files", "-z").split("\0")) - {""}
    out: list[Command] = []
    problems: list[str] = []

    def text(p: str) -> str:
        return (rootp / p).read_text("utf-8", "replace")

    for p in sorted(files):
        name = p.rsplit("/", 1)[-1]
        d = p.rsplit("/", 1)[0] if "/" in p else "."
        if "node_modules/" in p or "/vendor/" in p or p.startswith("vendor/"):
            continue
        try:
            if name == "package.json":
                pkg = json.loads(text(p))
                scripts = pkg.get("scripts") or {}
                runner = "pnpm" if f"{d}/pnpm-lock.yaml".lstrip("./") in files else \
                    "yarn" if f"{d}/yarn.lock".lstrip("./") in files else "npm"
                prefix = ["--prefix", d] if runner == "npm" and d != "." else (["--cwd", d] if d != "." else [])
                if (f"{d}/package-lock.json".lstrip("./") in files) or runner != "npm":
                    _add(out, "INSTALL", [runner, "ci" if runner == "npm" else "install", *prefix], p)
                for s, kind in (("build", "BUILD"), ("test", "TEST"), ("lint", "LINT")):
                    if s in scripts and "no test specified" not in scripts[s]:
                        _add(out, kind, [runner, "run", s, *prefix] if runner == "npm" else [runner, *prefix, s], p)
            elif name == "pyproject.toml":
                t = tomllib.loads(text(p))
                tool = t.get("tool", {})
                cwd = [] if d == "." else ["--directory", d]
                if "uv" in tool or f"{d}/uv.lock".lstrip("./") in files:
                    _add(out, "INSTALL", ["uv", "sync", "--frozen", *cwd], p)
                    run = ["uv", "run", *cwd, "--frozen"]
                else:
                    run = ["python", "-m"]
                    _add(out, "INSTALL", ["python", "-m", "pip", "install", "-e", d], p)
                if "pytest" in tool or any("pytest" in json.dumps(v) for v in
                                           (t.get("project", {}).get("optional-dependencies", {}),
                                            t.get("dependency-groups", {}))):
                    _add(out, "TEST", [*run, "pytest", "-q"] if run[0] == "uv" else ["python", "-m", "pytest", "-q"], p)
                if "build-system" in t:
                    _add(out, "BUILD", ["uv", "build", *cwd] if run[0] == "uv" else ["python", "-m", "build", d], p)
                if "importlinter" in tool:
                    _add(out, "LINT", [*run, "lint-imports"], p)
            elif name in ("pytest.ini", "tox.ini", "setup.cfg") and "[pytest]" in text(p) or \
                    name in ("setup.cfg", "tox.ini") and "[tool:pytest]" in text(p):
                _add(out, "TEST", ["python", "-m", "pytest", "-q", d], p)
            elif name == "pom.xml":
                _add(out, "BUILD", ["mvn", "-B", "-q", "-f", p, "-DskipTests", "package"], p)
                _add(out, "TEST", ["mvn", "-B", "-q", "-f", p, "test"], p)
            elif name in ("build.gradle", "build.gradle.kts"):
                gw = "./gradlew" if f"{d}/gradlew".lstrip("./") in files else "gradle"
                _add(out, "BUILD", [gw, "-p", d, "assemble"], p)
                _add(out, "TEST", [gw, "-p", d, "test"], p)
            elif name == "go.mod":
                _add(out, "BUILD", ["go", "build", "./..."] if d == "." else ["go", "-C", d, "build", "./..."], p)
                _add(out, "TEST", ["go", "test", "./..."] if d == "." else ["go", "-C", d, "test", "./..."], p)
            elif name == "Cargo.toml":
                t = tomllib.loads(text(p))
                if "package" in t or "workspace" in t:
                    _add(out, "BUILD", ["cargo", "build", "--manifest-path", p], p)
                    _add(out, "TEST", ["cargo", "test", "--manifest-path", p], p)
            elif name == "CMakeLists.txt" and d == ".":
                _add(out, "BUILD", ["cmake", "-S", ".", "-B", "build"], p)
                _add(out, "BUILD", ["cmake", "--build", "build"], p)
                if re.search(r"\benable_testing\s*\(|\badd_test\s*\(|\bctest\b", text(p), re.I):
                    _add(out, "TEST", ["ctest", "--test-dir", "build", "--output-on-failure"], p)
            elif name in ("Makefile", "makefile", "GNUmakefile"):
                targets = set(re.findall(r"^([A-Za-z][\w.-]*)\s*:(?!=)", text(p), re.M))
                for tgt, kind in (("all", "BUILD"), ("build", "BUILD"), ("test", "TEST"), ("check", "TEST"),
                                  ("lint", "LINT")):
                    if tgt in targets:
                        _add(out, kind, ["make", "-C", d, tgt], p)
            elif p.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
                wf = yaml.safe_load(text(p)) or {}
                for job, spec in (wf.get("jobs") or {}).items():
                    for i, step in enumerate((spec or {}).get("steps") or []):
                        run = (step or {}).get("run")
                        if isinstance(run, str):
                            _ci_commands(out, run, f"{p}#jobs.{job}.steps[{i}]")
            elif name == ".gitlab-ci.yml":
                ci = yaml.safe_load(text(p)) or {}
                for job, spec in ci.items():
                    if isinstance(spec, dict):
                        for i, line in enumerate(spec.get("script") or []):
                            if isinstance(line, str):
                                _ci_commands(out, line, f"{p}#{job}.script[{i}]")
        except (ValueError, yaml.YAMLError, tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            problems.append(f"{p}: {type(e).__name__}: {str(e)[:200]}")
    if not any(c.kind == "TEST" for c in out):
        problems.append("no test command discovered")
    return Discovery(full, out, problems)


_CI_TEST = re.compile(r"\b(pytest|go test|cargo test|npm (run )?test|yarn test|pnpm test|ctest|mvn\b.*\btest\b|"
                      r"gradlew?\b.*\btest\b|make (test|check))\b")
_CI_BUILD = re.compile(r"\b(go build|cargo build|npm run build|yarn build|pnpm build|cmake --build|mvn\b.*\bpackage\b|"
                       r"make( all| build)?$)")


def _ci_commands(out: list[Command], script: str, source: str) -> None:
    for line in script.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or any(ch in line for ch in "|;&><`$"):
            continue                    # only plain single commands; shell pipelines are not rewritten
        try:
            argv = shlex.split(line)
        except ValueError:
            continue
        if _CI_TEST.search(line):
            _add(out, "TEST", argv, source)
        elif _CI_BUILD.search(line):
            _add(out, "BUILD", argv, source)


def validate(discovery: Discovery, runner: CommandRunner, root: str | Path, *, timeout_s: int = 1800,
             kinds: Sequence[str] = ("INSTALL", "BUILD", "TEST")) -> Discovery:
    """Run each discovered command of `kinds` once, in order (installs first), through the sandboxed runner."""
    rootp = Path(root).resolve()
    checkout_state(rootp, discovery.commit)
    order = {k: i for i, k in enumerate(("INSTALL", "BUILD", "TEST", "LINT"))}
    for c in sorted(discovery.commands, key=lambda c: order[c.kind]):
        if c.kind not in kinds:
            continue
        declared = getattr(runner, "isolation", None)
        if declared is not None and declared not in SANDBOX_ISOLATION:      # known beforehand: nothing is executed
            c.status, c.evidence = "REFUSED", {"isolation": declared,
                                               "reason": f"isolation {declared!r} is not a sandbox"}
            continue
        r = runner.run(c.argv, cwd=str(rootp), commit=discovery.commit, timeout_s=timeout_s)
        ev = {"exit_code": r.exit_code, "duration_s": r.duration_s, "output_digest": r.output_digest,
              "isolation": r.isolation, "timed_out": r.timed_out}
        if r.isolation not in SANDBOX_ISOLATION:
            c.status, c.evidence = "REFUSED", {**ev, "reason": f"isolation {r.isolation!r} is not a sandbox"}
            continue
        c.status = "VALIDATED" if r.exit_code == 0 and not r.timed_out else "FAILED"
        c.evidence = ev
    return discovery


def validated_commands(discovery: Discovery | Mapping[str, Any], kind: str) -> list[list[str]]:
    rec = discovery.to_record() if isinstance(discovery, Discovery) else discovery
    if not isinstance(rec.get("commands"), list):
        raise ValidationError("not a discovery record")
    return [c["argv"] for c in rec["commands"] if c["kind"] == kind and c["status"] == "VALIDATED"]


__all__ = ["Command", "CommandRunner", "Discovery", "KINDS", "RunOutcome", "SANDBOX_ISOLATION", "discover", "validate",
           "validated_commands"]
