#!/usr/bin/env python3
"""Do the tests of a commit fail without its fix? (review lesson, kind 8: a regression test that passes without the fix proves nothing)

    python3 tools/check_tests_prove_fix.py [COMMIT] [--each-file] [--timeout SECONDS]

In a scratch clone the new and changed tests of the commit run twice: as committed, where each must pass, and with every file outside
tests/ put back to the parent commit, where at least one must fail. A test that passes both times is listed for a person to read: it is
the control with honest input, or it proves nothing. A test file that cannot even be loaded without the fix, and a test that ends there
because it misses a name, an attribute or an argument, shows no more than that something is new, or it is just the fault that was fixed: only
a person can tell, so it is listed as "read it" and does not count as failing (a commit of new files only has no earlier state and is told
so). What a test says in words of its own (hasattr, a child process) is taken as it is. --each-file puts back one file at a time and names those whose loss no test notices.
Exit code 0: shown. 1: not shown, with the reason. 2: only tests to read. The repository itself is not touched."""
from __future__ import annotations

import argparse
import ast
import builtins
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from asmh.core.api import workdirs  # noqa: E402  (a test may leave what an ordinary removal cannot remove)


def git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"git {args[0]}: {r.stderr.strip()[:300]}")
    return r.stdout


def _tests(source: str) -> dict[str, str]:
    """{name of a test (Class::test_x), what it consists of}."""
    out: dict[str, str] = {}

    def walk(body: list[ast.stmt], prefix: str) -> None:
        for n in body:
            if isinstance(n, ast.ClassDef):
                walk(n.body, f"{prefix}{n.name}::")
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test"):
                out[prefix + n.name] = ast.dump(n)
    walk(ast.parse(source).body, "")
    return out


def changed(repo: Path, commit: str) -> tuple[list[tuple[str, str]], list[str]]:
    """([(state, file outside tests/)], the new and changed tests) of ``commit``."""
    if len(git(repo, "rev-list", "--parents", "-n", "1", commit).split()) != 2:
        raise SystemExit("a commit with one parent is needed: a merge or a first commit has no fix of its own")
    product, tests = [], []
    fields = git(repo, "diff", "--name-status", "--no-renames", "-z", f"{commit}^", commit).split("\0")
    for state, name in zip(fields[::2], fields[1::2]):
        if not name.startswith("tests/"):
            product.append((state, name))
        elif state != "D" and name.endswith(".py") and Path(name).name.startswith("test_"):
            old = _tests(git(repo, "show", f"{commit}^:{name}")) if state != "A" else {}
            tests += [f"{name}::{k}" for k, v in _tests(git(repo, "show", f"{commit}:{name}")).items() if old.get(k) != v]
    return product, tests


MISSING = "missing"                                              # the test ended because a name is not there
_NO_NAME = re.compile(r"(?:\w+\.)*(?:(?:ImportError|ModuleNotFoundError|NameError)\b|AttributeError: '(\w+)' object has no |AttributeError: .* has no attribute "
                      r"|TypeError: .*(?:unexpected keyword argument|positional arguments? but \d+ (?:was|were) given|takes no (?:keyword )?arguments))")


def outcome(case: ET.Element) -> str:
    for kind in ("error", "failure", "skipped"):
        if (at := case.find(kind)) is not None:
            m = _NO_NAME.match((at.get("message") or "").removeprefix("failed on setup with ").removeprefix("failed on teardown with ").lstrip('"'))
            new = m is not None and not (m.group(1) and (m.group(1) == "NoneType" or hasattr(builtins, m.group(1))))
            return MISSING if new and kind != "skipped" else kind
    return "passed"


def run(tree: Path, tests: list[str], timeout: float) -> dict[str, set[str]]:
    """{test: outcomes of its cases}; nothing for a test that did not run."""
    out: dict[str, set[str]] = {t: set() for t in tests}
    with workdirs.held("prove-fix") as d:
        report = Path(d) / "report.xml"
        env = {**os.environ, "PYTHONPATH": str(tree), "PYTHONDONTWRITEBYTECODE": "1"}
        # one process per file: a file that cannot be loaded hides none of the others
        for name in sorted({t.split("::")[0] for t in tests}):
            report.unlink(missing_ok=True)
            mine = [t for t in tests if t.split("::")[0] == name]
            try:
                subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--basetemp={d}/t", f"--junitxml={report}",
                                "-o", "junit_family=xunit1", *mine], cwd=tree, env=env, capture_output=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                print(f"  {name}: no result within {timeout:.0f} s")
                continue
            if not report.is_file():
                continue
            for c in ET.parse(report).iter("testcase"):
                module = name.removesuffix(".py").replace("/", ".")
                cls = (c.get("classname") or "").removeprefix(module).strip(".").replace(".", "::")
                key = "::".join(x for x in (name, cls, (c.get("name") or "").split("[")[0]) if x)
                if key in out:
                    out[key].add(outcome(c))
    return out


def put_back(tree: Path, commit: str, files: list[tuple[str, str]], rev: str) -> None:
    for state, name in files:
        gone = state == ("A" if rev.endswith("^") else "D")
        if gone:
            (tree / name).unlink(missing_ok=True)
        else:
            git(tree, "checkout", "-q", rev, "--", name)


def check(repo: Path, commit: str, *, each_file: bool = False, timeout: float = 600) -> int:
    commit = git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").strip()
    product, tests = changed(repo, commit)
    print(f"{commit[:12]} {git(repo, 'log', '-1', '--format=%s', commit).strip()}")
    if not product:
        print("  only tests changed: there is no fix to take out")
        return 0
    if not tests:
        print("  NOT SHOWN: the commit changes no test")
        return 1
    with workdirs.held("prove-fix") as d:
        tree = Path(d) / "tree"
        git(repo, "clone", "-q", "--shared", "--no-checkout", str(repo.resolve()), str(tree))
        git(tree, "checkout", "-q", "--detach", commit)
        whole = run(tree, tests, timeout)
        bad = [t for t, got in whole.items() if got & {"failure", "error", MISSING} or not got]
        skipped = [t for t, got in whole.items() if got == {"skipped"}]
        put_back(tree, commit, product, f"{commit}^")
        without = run(tree, tests, timeout)
        fail = [t for t, got in without.items() if t not in bad and got & {"failure", "error"}]
        read = [t for t, got in without.items() if t not in bad and t not in fail and (not got or MISSING in got)]
        for t in tests:
            print("  " + (f"FAILS WITH THE FIX    {t}" if t in bad else f"skipped here          {t}" if t in skipped else
                          f"fails without the fix {t}" if t in fail else
                          f"a name is missing: read it {t}" if t in read else f"passes both ways      {t}"))
        unseen = []
        if each_file and not bad and fail:
            put_back(tree, commit, product, commit)
            for f in product:
                put_back(tree, commit, [f], f"{commit}^")
                got = run(tree, [t for t in tests if t not in skipped], timeout)
                if not any(o & {"failure", "error", MISSING} or not o for o in got.values()):
                    unseen.append(f[1])
                put_back(tree, commit, [f], commit)
            for name in unseen:
                print(f"  NO TEST NOTICES the loss of the change in {name}")
    if not bad and not fail and all(state == "A" for state, _ in product) and all(o <= {MISSING} for o in without.values()):
        print("  only new files, which the tests need to load: there is no earlier state to compare with")
        return 0
    if read and not bad and not fail:
        print("  A PERSON MUST READ IT: without the fix its tests end only at a name that is not there")
        return 2
    if bad or not fail or unseen:
        print("  NOT SHOWN: " + ("a test of the commit does not pass as committed" if bad else
                                 "no test of the commit fails without its fix" if not fail else "a part of the fix is tested by nothing"))
        return 1
    print("  shown: the tests fail without the fix")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("commit", nargs="?", default="HEAD")
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--each-file", action="store_true")
    ap.add_argument("--timeout", type=float, default=600, help="seconds for the tests of one file")
    a = ap.parse_args(argv)
    return check(a.repo, a.commit, each_file=a.each_file, timeout=a.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
