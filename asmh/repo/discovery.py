"""C08.1 build and test discovery (FR-RU-01): candidate commands from the repository's manifests and CI configuration,
validated by running each once in a sandbox.

Discovery is deterministic: it reads package.json, pyproject.toml / setup.cfg / tox.ini / pytest.ini, pom.xml,
build.gradle(.kts), go.mod, Cargo.toml, CMakeLists.txt, Makefile and GitHub Actions / GitLab CI files, and proposes
argv lists. A command is only DISCOVERED until `validate` runs it: validation needs a `CommandRunner` that reports a
sandboxed isolation class (C19; the composition root supplies the real sandbox). A runner that reports any other
isolation is refused, so a host process can never mark a command VALIDATED.

What is proposed is what can run in a sandbox without network, from a clean checkout, in the order given:

* manifests come first, CI files after them; one command is listed once (`make test` is `make -C . test`);
* CMake: the configure step takes the options (`-D...`) most of the repository's own Linux CI jobs configure with, because
  a default configure of many projects builds no test; `ctest` gets `--no-tests=error`, so "no tests were found" is a
  failure and never a pass. A CI `cmake` or `ctest` line of a repository with a root CMakeLists.txt is a variant of that
  build in a directory of its own and is not listed again;
* CI: only plain commands of jobs that run on Linux, whose program is a known build or test tool. `cd` and
  `working-directory` are followed (`env -C DIR`);
* Python: the editable install uses the installed back ends (`--no-build-isolation`), the package build an isolated environment with
  the back end versions the project itself asks for (the toolchain's pip takes them from its own wheels, never from the network); a
  repository with test files but no configured test command gets `python -m pytest -q`;
* uv: `uv sync --frozen` downloads the lock's files, so a package with a build system of its own is installed, built and tested with the
  same pip, build and pytest commands as any other, and the uv commands are named under `skipped`. A uv workspace, or a project
  without a build system, has only the uv commands;
* Makefile: a target whose recipe starts a program from the developer's home directory (`~/...`, `$(HOME)/...`) cannot run from a
  clean checkout and is named under `skipped`;
* a manifest that cannot be read, or whose content has another shape than its tool gives it, is named under `problems`; it never takes the
  other manifests with it. A job of a CI file is read on its own, too, and one whose matrix the workflow computes is named;
* a manifest in an auxiliary directory (examples, scripts, docs, ...) is not the repository's build: with a root manifest it
  is listed under `skipped` with its reason, never silently dropped.

Trust: everything here is the repository's own word. A VALIDATED command says that it ended with 0, not that the code is
right; the verifier decides that with its own tests.
"""
from __future__ import annotations

import json
import posixpath
import re
import shlex
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

import yaml

from asmh.core.api import ValidationError, record_digest
from asmh.repo.index import checkout_state, yaml_documents, _git
from asmh.repo.sources import tree_file

SANDBOX_ISOLATION = ("MICROVM",)        # C19 isolation class (asmh.security agent_vm / asmh.verify microvm)
KINDS = ("BUILD", "TEST", "LINT", "INSTALL")


@dataclass(frozen=True)
class RunOutcome:
    exit_code: int
    duration_s: float
    output_digest: str
    isolation: str                    # the isolation class the runner actually used (reported by C19)
    timed_out: bool = False
    log_tail: str = ""                # the end of a failed command's output: why it failed
    toolchain: str = ""               # the content id of the image or rootfs the command ran in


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
    skipped: list[dict[str, str]] = field(default_factory=list)      # manifests and CI lines not proposed, with the reason

    def to_record(self) -> dict[str, Any]:
        return {"commit": self.commit, "problems": self.problems, "skipped": self.skipped,
                "commands": [{"kind": c.kind, "argv": c.argv, "source": c.source, "status": c.status,
                              "evidence": c.evidence} for c in self.commands]}

    def digest(self) -> str:
        return record_digest(self.to_record())

    def of(self, kind: str, status: str | None = None) -> list[Command]:
        return [c for c in self.commands if c.kind == kind and (status is None or c.status == status)]


AUXILIARY = frozenset({"example", "examples", "demo", "demos", "script", "scripts", "doc", "docs", "tools", "benchmark",
                       "benchmarks", "fuzz", "fuzzing", "third_party", "thirdparty", "extern", "external", "deps",
                       "dependencies"})
_MANIFESTS = frozenset({"package.json", "pyproject.toml", "pytest.ini", "tox.ini", "setup.cfg", "pom.xml", "build.gradle",
                        "build.gradle.kts", "go.mod", "Cargo.toml", "CMakeLists.txt", "Makefile", "makefile", "GNUmakefile"})
_MAKEFILES = ("Makefile", "makefile", "GNUmakefile")
# what reading a manifest of another shape than its tool gives it raises, beside the parsers' own errors
_SHAPE = (OSError, ValueError, yaml.YAMLError, AttributeError, TypeError, LookupError, RecursionError)
_PY_TEST = re.compile(r"(^|/)(test_[^/]*|[^/]*_test)\.py$")


def _add(out: list[Command], kind: str, argv: Sequence[str], source: str) -> None:
    if argv[0] == "make" and "-C" not in argv:
        argv = ["make", "-C", ".", *argv[1:]]
    "\0".join((*argv, source)).encode()          # half a character (an escape of the manifest) is no command: UnicodeEncodeError
    c = Command(kind, list(argv), source)
    if all(x.key() != c.key() for x in out):
        out.append(c)


def _mapping(value: Any, what: str) -> Mapping[str, Any]:
    """A table of a manifest; absent is empty."""
    if value is None or isinstance(value, dict):
        return value or {}
    raise TypeError(f"{what} is a {type(value).__name__}, not a mapping")


def _table(value: Any, key: str) -> Mapping[str, Any]:
    """A table of a pyproject.toml that is read for another manifest's sake: its own entry names what is wrong with it."""
    return got if isinstance(value, Mapping) and isinstance(got := value.get(key), Mapping) else {}


def discover(root: str | Path, commit: str = "HEAD") -> Discovery:
    rootp = Path(root).resolve()
    full = checkout_state(rootp, commit)
    files = set(_git(rootp, "ls-files", "-z").split("\0")) - {""}
    out: list[Command] = []
    problems: list[str] = []
    skipped: list[dict[str, str]] = []

    def text(p: str) -> str:
        return tree_file(rootp, p).read_text("utf-8", "replace")

    def is_ci(p: str) -> bool:
        return p == ".gitlab-ci.yml" or p.startswith(".github/workflows/")
    rooted = bool(files & _MANIFESTS)
    for p in sorted(files, key=lambda p: (is_ci(p), p.count("/"), p)):
        name = p.rsplit("/", 1)[-1]
        d = p.rsplit("/", 1)[0] if "/" in p else "."
        if "node_modules/" in p or "/vendor/" in p or p.startswith("vendor/"):
            continue
        if rooted and name in _MANIFESTS and d != "." and set(d.lower().split("/")) & AUXILIARY:
            if name != "CMakeLists.txt":
                skipped.append({"source": p, "reason": "auxiliary directory; the repository has a manifest at its root"})
            continue
        try:
            if name == "package.json":
                scripts = _mapping(_mapping(json.loads(text(p)), "the file").get("scripts"), "scripts")
                runner = "pnpm" if f"{d}/pnpm-lock.yaml".lstrip("./") in files else \
                    "yarn" if f"{d}/yarn.lock".lstrip("./") in files else "npm"
                prefix = ["--prefix", d] if runner == "npm" and d != "." else (["--cwd", d] if d != "." else [])
                if (f"{d}/package-lock.json".lstrip("./") in files) or runner != "npm":
                    _add(out, "INSTALL", [runner, "ci" if runner == "npm" else "install", *prefix], p)
                for s, kind in (("build", "BUILD"), ("test", "TEST"), ("lint", "LINT")):
                    if s in scripts and not isinstance(scripts[s], str):
                        raise TypeError(f"scripts.{s} is a {type(scripts[s]).__name__}, not a command")
                    if s in scripts and "no test specified" not in scripts[s]:
                        _add(out, kind, [runner, "run", s, *prefix] if runner == "npm" else [runner, *prefix, s], p)
            elif name == "pyproject.toml":
                t = tomllib.loads(text(p))
                tool, project = _mapping(t.get("tool"), "tool"), _mapping(t.get("project"), "project")
                cwd = [] if d == "." else ["--directory", d]
                uv = _uses_uv(files, t, d)
                if uv and _pip_can(t):
                    skipped.append({"source": p, "reason": f"uv sync, uv build, uv run: {UV_OFFLINE}"})
                    uv = False
                if uv:
                    _add(out, "INSTALL", ["uv", "sync", "--frozen", *cwd], p)
                    run = ["uv", "run", *cwd, "--frozen"]
                else:
                    run = ["python", "-m"]
                    _add(out, "INSTALL", ["python", "-m", "pip", "install", "--no-build-isolation", "-e", d], p)
                if "pytest" in tool or any("pytest" in json.dumps(v) for v in
                                           (project.get("optional-dependencies", {}),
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
                opts, where = _cmake_options(files, text)
                _add(out, "BUILD", ["cmake", "-S", ".", "-B", "build", *opts], p + (f" with the options of {where}" if opts
                                                                                    else ""))
                _add(out, "BUILD", ["cmake", "--build", "build", "--parallel", "2"], p)
                if re.search(r"\benable_testing\s*\(|\badd_test\s*\(|\bctest\b", text(p), re.I):
                    _add(out, "TEST", ["ctest", "--test-dir", "build", "--output-on-failure", "--no-tests=error"], p)
            elif name in _MAKEFILES:
                targets, home = _targets(text(p)), _home_programs(text(p))
                for tgt, kind in (("all", "BUILD"), ("build", "BUILD"), ("test", "TEST"),
                                  ("check", _check_kind(targets)), ("lint", "LINT")):
                    if tgt in home:
                        skipped.append({"source": p, "reason": f"make {tgt}: its recipe starts {home[tgt]}, which no checkout holds"})
                    elif tgt in targets:
                        _add(out, kind, ["make", "-C", d, tgt], p)
            elif is_ci(p) and name.endswith((".yml", ".yaml")):
                for where, script, cwd in _ci_scripts(p, text(p), skipped, problems):
                    _ci_commands(out, script, where, cwd, files, text, skipped)
        except _SHAPE as e:
            problems.append(f"{p}: {type(e).__name__}: {str(e)[:200]}")
    if not any(c.kind == "TEST" for c in out) and (tests := sorted(p for p in files if _PY_TEST.search(p))):
        _add(out, "TEST", ["python", "-m", "pytest", "-q"], f"{tests[0]} (test files, no configured test command)")
    if not any(c.kind == "TEST" for c in out):
        problems.append("no test command discovered")
    plain = lambda s: s.encode("utf-8", "backslashreplace").decode()                                        # noqa: E731
    return Discovery(full, out, [plain(x) for x in problems], [{k: plain(v) for k, v in x.items()} for x in skipped])


def _targets(makefile: str) -> set[str]:
    return set(re.findall(r"^([A-Za-z][\w.-]*)\s*:(?!=)", makefile, re.M))


def _home_programs(makefile: str) -> dict[str, str]:
    """{target: program} of the targets with a recipe line that starts a program under the developer's home directory. Only plain
    variables with one assignment are expanded: a target this cannot read is proposed, and its run decides."""
    given: dict[str, set[str]] = {}
    for name, value in re.findall(r"^([A-Za-z_]\w*)[ ]*[:?]?=[ ]*(.*?)[ ]*$", makefile, re.M):
        given.setdefault(name, set()).add(value)
    given = {k: v for k, v in given.items() if len(v) == 1 and k != "HOME"}
    out: dict[str, str] = {}
    target = None
    for line in makefile.splitlines():
        if m := re.match(r"([A-Za-z][\w.-]*)\s*:(?!=)", line):
            target = m[1]
        elif line.startswith("\t") and target:
            for _ in range(5):
                line = re.sub(r"\$[({](\w+)[)}]", lambda m: next(iter(given.get(m[1], {m[0]}))), line)
            if m := re.match(r"\t[@+-]*\s*((?:~|\$\(HOME\)|\$\{HOME\}|\$\$HOME)/\S+)", line):
                out.setdefault(target, m[1])
        elif line.strip() and not line.startswith(("\t", "#")):
            target = None
    return out


UV_OFFLINE = "the sandbox has no network for the lock's files; the project's own build system, build and pytest run instead"


def _uses_uv(files: set[str], pyproject: Mapping[str, Any], d: str) -> bool:
    return "uv" in _table(pyproject, "tool") or f"{d}/uv.lock".lstrip("./") in files


def _pip_can(pyproject: Mapping[str, Any]) -> bool:
    """A package that builds without uv: a build system, and no dependency only uv can find (workspace members, uv sources)."""
    uv = _table(_table(pyproject, "tool"), "uv")
    return "build-system" in pyproject and not uv.get("workspace") and not uv.get("sources")


def _check_kind(targets: set[str]) -> str:
    """`check` is the GNU name of the test target; beside a `test` target it is the linters."""
    return "LINT" if "test" in targets else "TEST"


_CI_TEST = re.compile(r"\b(pytest|go test|cargo test|npm (run )?test|yarn test|pnpm test|ctest|mvn\b.*\btest\b|"
                      r"gradlew?\b.*\btest\b|make (test|check))\b")
_CI_BUILD = re.compile(r"\b(go build|cargo build|npm run build|yarn build|pnpm build|cmake --build|mvn\b.*\bpackage\b|"
                       r"make( all| build)?$)")
_CI_TOOLS = frozenset({"pytest", "python", "python3", "go", "cargo", "npm", "yarn", "pnpm", "ctest", "cmake", "mvn", "./mvnw",
                       "gradle", "./gradlew", "make", "uv", "poetry", "hatch"})
_OTHER_OS = re.compile(r"windows|macos|bsd", re.I)
_SHELL = "|;&><`$"


def _lines(script: Any) -> list[str]:
    """The commands of a GitLab `script`: one string, or a list whose entries may be lists themselves (a YAML alias, `!reference`)."""
    if script is None or isinstance(script, str):
        return [script] if script else []
    if not isinstance(script, list):
        raise TypeError(f"script is a {type(script).__name__}, not a command or a list of them")
    return [x for s in script if isinstance(s, (str, list)) for x in _lines(s)]


def _ci_scripts(path: str, body: str, skipped: list[dict[str, str]], problems: list[str] | None = None) -> list[tuple[str, str, str]]:
    """(source, script, working directory) of every shell step of the CI file's Linux jobs. A job of another shape is a problem of its
    own."""
    docs = yaml_documents(body)
    if len(docs) > 1:
        raise yaml.YAMLError("a CI file is one document")
    doc = _mapping(docs[0] if docs else None, "the file")
    out: list[tuple[str, str, str]] = []
    problems = [] if problems is None else problems
    gitlab = path == ".gitlab-ci.yml"
    for job, spec in (doc if gitlab else _mapping(doc.get("jobs"), "jobs")).items():
        if gitlab and not isinstance(spec, dict):
            continue                                                             # `stages`, `include`, ...: no job
        at = f"{path}#{job}" if gitlab else f"{path}#jobs.{job}"
        try:
            if gitlab:
                out.append((f"{at}.script", "\n".join(_lines(spec.get("script"))), "."))      # one shell runs them all
            else:
                out += _github_job(at, _mapping(spec, "the job"), skipped, problems)
        except _SHAPE as e:
            problems.append(f"{at}: {type(e).__name__}: {str(e)[:200]}")
    return out


def _github_job(at: str, spec: Mapping[str, Any], skipped: list[dict[str, str]], problems: list[str]) -> list[tuple[str, str, str]]:
    strategy = spec.get("strategy")
    computed = isinstance(strategy, str) and "${{" in strategy                  # the whole matrix is an answer of another job
    matrix = strategy if computed else _mapping(strategy, "strategy").get("matrix")
    if computed:
        problems.append(f"{at}: its strategy is computed when the workflow runs ({strategy[:80]}): the job's variants are not known")
    on = f"{spec.get('runs-on')} {json.dumps(matrix, default=str) if '${{' in str(spec.get('runs-on')) else ''}"
    if _OTHER_OS.search(on) and not re.search("ubuntu|linux", on, re.I):
        skipped.append({"source": at, "reason": f"runs on {str(spec.get('runs-on'))[:60]}, not Linux"})
        return []
    base = _mapping(_mapping(spec.get("defaults"), "defaults").get("run"), "defaults.run").get("working-directory") or "."
    steps = spec.get("steps") or []
    if not isinstance(steps, list):
        raise TypeError(f"steps is a {type(steps).__name__}, not a list")
    return [(f"{at}.steps[{i}]", step["run"], str(step.get("working-directory") or base)) for i, step in enumerate(steps)
            if isinstance(_mapping(step, f"steps[{i}]").get("run"), str)]


def _cmake_options(files: set[str], text: Any) -> tuple[list[str], str]:
    """The `-D` options more than half of the repository's Linux CI configure lines share. An option whose value the CI file
    computes (`${{ matrix.x }}`) or a toolchain option (CMAKE_...) belongs to one job, not to the project."""
    lines: list[tuple[str, set[str]]] = []
    for p in sorted(files):
        if not p.startswith(".github/workflows/") and p != ".gitlab-ci.yml" or not p.endswith((".yml", ".yaml")):
            continue
        try:
            scripts = _ci_scripts(p, text(p), [])
        except _SHAPE:
            continue                                                             # named by the file's own entry
        for where, script, _cwd in scripts:
            for line in re.split(r"\n|&&|;", re.sub(r"\\\\?\n", " ", script)):
                if re.match(r"\s*cmake\s", line) and "--build" not in line and "--install" not in line and "-D" in line:
                    lines.append((where, set(re.findall(r"-D\s*([A-Za-z_]\w*(?::\w+)?=[\w./+-]+)(?=\s|$)", line))))

    def cmake(p: str) -> str:
        try:
            return text(p)
        except OSError:
            return ""                                                            # a link that leads nowhere
    # the sandbox has no network: a project's own option for downloads is OFF, so configuring uses what the tree carries or fails
    offline = sorted({f"{o}=OFF" for p in files if p.endswith((".cmake", "CMakeLists.txt")) for o in
                      re.findall(r"\boption\s*\(\s*(\w*ALLOW_DOWNLOADS?\w*)", cmake(p))})
    share = sorted({o for _w, os in lines for o in os if not o.startswith("CMAKE_")
                    and 2 * sum(o in x for _w2, x in lines) > len(lines)})
    share = [o for o in share if o.split("=")[0].split(":")[0] not in {x[:-4] for x in offline}]
    return [f"-D{o}" for o in share + offline], f"{len(lines)} CI configure lines" if share else "the offline sandbox"


def _ci_commands(out: list[Command], script: str, source: str, cwd: str, files: set[str], text: Any,
                 skipped: list[dict[str, str]]) -> None:
    try:
        root = tomllib.loads(text("pyproject.toml")) if "pyproject.toml" in files else {}
    except (OSError, ValueError, RecursionError):
        root = {}                           # named by the manifest's own entry
    for line in re.sub(r"\\\n", " ", script).splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if m := re.fullmatch(r"cd\s+([\w./-]+)", line):
            cwd = _join(cwd, m[1])
            continue
        if re.search(r"(^|&&|;)\s*cd\s", line):
            cwd = "?"                       # a `cd` inside a compound line: where the rest of the step runs is not known
        if any(ch in line for ch in _SHELL):
            continue                        # only plain single commands; shell pipelines are not rewritten
        try:
            argv = shlex.split(line)
        except ValueError:
            continue
        kind = "TEST" if _CI_TEST.search(line) else "BUILD" if _CI_BUILD.search(line) else None
        if kind is None:
            continue
        why = None
        if argv[0] not in _CI_TOOLS:
            why = f"{argv[0]} is not a build or test tool that runs from a checkout"
        elif argv[0] in ("cmake", "ctest") and "CMakeLists.txt" in files:
            why = "a variant of the build of the root CMakeLists.txt"
        elif argv[0] == "uv" and _uses_uv(files, root, ".") and _pip_can(root):
            why = UV_OFFLINE
        elif cwd == "?" or cwd.startswith(("/", "..")):
            why = "its working directory is not a directory of the checkout"
        if why:
            skipped.append({"source": source, "reason": f"{line[:120]}: {why}"})
            continue
        if argv[0] == "make" and argv[1:] == ["check"]:
            mk = next((m for m in _MAKEFILES if _join(cwd, m) in files), None)
            kind = _check_kind(_targets(text(_join(cwd, mk)))) if mk else kind
        _add(out, kind, argv if cwd == "." else ["make", "-C", cwd, *argv[1:]] if argv[0] == "make" and "-C" not in argv
             else ["env", "-C", cwd, *argv], source)


def _join(cwd: str, rel: str) -> str:
    return "?" if cwd == "?" else posixpath.normpath(posixpath.join(cwd, rel))


def validate(discovery: Discovery, runner: CommandRunner, root: str | Path, *, timeout_s: int = 1800,
             kinds: Sequence[str] = ("INSTALL", "BUILD", "TEST")) -> Discovery:
    """Run each discovered command of `kinds` once, in order (installs first, tests last), through the sandboxed runner. A
    runner with `run_all` runs them in ONE sandbox on one scratch copy, so a test finds what the install and build made."""
    rootp = Path(root).resolve()
    checkout_state(rootp, discovery.commit)
    todo = run_order(discovery, kinds)
    if not todo:
        return discovery
    declared = getattr(runner, "isolation_for", lambda _argvs, _root: getattr(runner, "isolation", None))(
        [c.argv for c in todo], rootp)
    if declared is not None and declared not in SANDBOX_ISOLATION:          # known beforehand: nothing is executed
        for c in todo:
            c.status, c.evidence = "REFUSED", {"isolation": declared, "reason": f"isolation {declared!r} is not a sandbox"}
        return discovery
    together = getattr(runner, "run_all", None)
    if together is not None:
        got = list(together([c.argv for c in todo], cwd=str(rootp), commit=discovery.commit, timeout_s=timeout_s))
        if len(got) != len(todo):
            raise ValidationError(f"the command runner answered {len(got)} of {len(todo)} commands")
    else:
        got = (runner.run(c.argv, cwd=str(rootp), commit=discovery.commit, timeout_s=timeout_s) for c in todo)
    for c, r in zip(todo, got):
        ev = {"exit_code": r.exit_code, "duration_s": r.duration_s, "output_digest": r.output_digest,
              "isolation": r.isolation, "timed_out": r.timed_out, **({"toolchain": r.toolchain} if r.toolchain else {}), **({"log_tail": r.log_tail} if r.log_tail else {})}
        if r.isolation not in SANDBOX_ISOLATION:
            c.status, c.evidence = "REFUSED", {**ev, "reason": f"isolation {r.isolation!r} is not a sandbox"}
            continue
        c.status = "VALIDATED" if r.exit_code == 0 and not r.timed_out else "FAILED"
        c.evidence = ev
    return discovery


def run_order(discovery: Discovery, kinds: Sequence[str] = ("INSTALL", "BUILD", "TEST")) -> list[Command]:
    """The commands of `kinds` in the order they have to run: installs, builds, tests, linters; else as discovered."""
    order = {k: i for i, k in enumerate(("INSTALL", "BUILD", "TEST", "LINT"))}
    return sorted((c for c in discovery.commands if c.kind in kinds), key=lambda c: order[c.kind])


def validated_commands(discovery: Discovery | Mapping[str, Any], kind: str) -> list[list[str]]:
    rec = discovery.to_record() if isinstance(discovery, Discovery) else discovery
    if not isinstance(rec.get("commands"), list):
        raise ValidationError("not a discovery record")
    return [c["argv"] for c in rec["commands"] if c["kind"] == kind and c["status"] == "VALIDATED"]


__all__ = ["Command", "CommandRunner", "Discovery", "KINDS", "RunOutcome", "SANDBOX_ISOLATION", "discover", "run_order", "validate",
           "validated_commands"]
