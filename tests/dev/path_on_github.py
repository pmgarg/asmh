"""The path of phases 3 to 6 on the real test repository, started where a key of the GitHub App may be. No model is called.

  python -m tests.dev.path_on_github --app-id 6428713 --key FILE

It says before it starts what this computer or the repository still lacks. Then it goes through the 15 steps of tests/dev/test_p36_path.py and says
at each point what it waits for: you (the issue, the approval of each pull request) or GitHub (the check). Ctrl-C stops it; a stopped run is not
taken up again, because its records are in memory. `--start-over` first takes the product of an earlier run off main, through a pull request that
the code owner approves.

It is meant for a computer of its own: the verifier's housekeeping also removes from Docker what ended programs of the same user left there.

What it shows: the 15 steps with the real GitHub, its real check and its real code owner. What it does not show: everything in STAND_INS of the path
test except GitHub (scripted agents, the scripted owner and reviewer of the plane, test keys, simulated customers). It is no acceptance of any story."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from asmh.core.api import AsmhError, ValidationError  # noqa: E402
from tools.repository_host_check import API, Check, Setup  # noqa: E402

RUN = "ASMH_PATH_ON_GITHUB"                              # what the start command hands to its test: a JSON object
KEPT = (".github/", "README.md", "LICENSE", ".gitignore", "tests/test_code_owners.py")          # of the repository itself, no part of a product


class StartOver(Check):
    """One pull request of the App that takes the product of an earlier run off main."""
    message = "Start over: take the product of the last run away\n"
    then = "This program goes on by itself"

    def __init__(self, s: Setup, say: Callable[[str], None] = print) -> None:
        super().__init__(s, say)
        self.host._body = lambda *_a: ("The path test starts over: this takes the product of its last run off main. The code owner approves it, the App "  # type: ignore[method-assign]
                                       "merges it. The harness did not verify it.")

    def _change(self, git: Callable[..., str]) -> None:
        git("update-index", "-z", "--index-info", text="".join(f"0 {'0' * 40}\t{n}\0" for n in product_files(git("ls-files", "-z").split("\0"))))

    def _refused_without_approval(self, number: int, c: str) -> bool:
        return True                                      # the connection check tried that; nothing is tried here

    def run(self, sleep: Callable[[float], None]) -> bool:
        if not self.propose():
            return False
        rec = self.host._record(self.task)[0]
        while not self._done():
            why = self.host.review(self.task, rec["commit"], self.host.mirror.head("main"), fresh=True)
            if {r.code for r in why} - {"HOST_APPROVAL_MISSING", "HOST_UNREACHABLE"}:
                return self.merge()                      # says why not
            if not why:
                return self.merge()
            sleep(self.s.pause_s)
        return True


def product_files(names: Any) -> list[str]:
    return sorted(n for n in names if n and not any(n == k or (k.endswith("/") and n.startswith(k)) for k in KEPT))


def computer_lacks() -> list[str]:
    """What this computer needs and has not, each with the command that mends it."""
    if sys.platform != "linux":
        return ["this path runs on Linux only: the policy engine and the verification containers use Linux's process control"]
    from asmh.release import scanners
    from asmh.verify.api import DockerExecutor
    out = []
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        return ["Docker does not answer: start it"]
    try:
        DockerExecutor().identity()
    except Exception as e:  # noqa: BLE001 - whatever it says, the image is not usable
        out.append(f"the verification image is missing ({type(e).__name__}): bash tools/build_runner_image.sh")
    try:
        scanners.scanner(scanners.SYFT), scanners.scanner(scanners.TRIVY), scanners.database(scanners.database_root())
    except AsmhError as e:
        out.append(f"the scanners or their database are missing ({e.detail}): python -m asmh.release.scanners")
    return out


def settings_of_its_own() -> None:
    """The computer has other installations of the harness: their settings are not this run's."""
    for name in [n for n in os.environ if n.startswith("ASMH_") and n != "ASMH_VULN_DB"]:
        del os.environ[name]


def ready(s: Setup, *, start_over: bool, say: Callable[[str], None], sleep: Callable[[float], None]) -> bool:
    """The repository is as the path needs it: the App's rights, the branch protection, and a main without a product."""
    c = Check(s, say=say)
    try:
        if not c.check():
            return False
        m = c.host.mirror
        main = m.head("main")
        there = product_files(subprocess.run(["git", "-C", str(m.repo), "ls-tree", "-r", "-z", "--name-only", main], capture_output=True, text=True,
                                             check=True).stdout.split("\0"))
    finally:
        c.close()
    if not there:
        return True
    if not start_over:
        say(f"NOT READY: main has the product of an earlier run ({', '.join(there[:4])}{' and more' if len(there) > 4 else ''}). Start again with "
            "--start-over: a pull request then takes it away, and you approve that")
        return False
    o = StartOver(Setup(**{**vars(s), "state": s.state / f"over-{main[:12]}"}), say=say)
    try:
        return o.run(sleep)
    finally:
        o.close()


def main(argv: list[str] | None = None) -> int:
    import time
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repository", default="pmgarg/asmh-demo-product")
    ap.add_argument("--app-id", required=True)
    ap.add_argument("--key", type=Path, required=True)
    ap.add_argument("--check", default="product-tests")
    ap.add_argument("--state", type=Path, default=Path("~/.asmh-owner/path-on-github"))
    ap.add_argument("--start-over", action="store_true")
    ap.add_argument("--wait-hours", type=float, default=12.0, help="how long one wait may last")
    ap.add_argument("--api", default=API, help=argparse.SUPPRESS)                  # these three: the rehearsal with a stand-in of GitHub
    ap.add_argument("--git-url", default="", help=argparse.SUPPRESS)
    ap.add_argument("--pause", type=float, default=20.0, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    key, state = a.key.expanduser().resolve(), a.state.expanduser().resolve()
    settings_of_its_own()
    if lacks := computer_lacks():
        for x in lacks:
            print(f"NOT READY: {x}", file=sys.stderr)
        return 2
    s = Setup(a.repository, a.app_id, key, state, check=a.check, never=("pmgarg/asmh",), wait_s=a.wait_hours * 3600, pause_s=a.pause,
              api=a.api, git_url=a.git_url)
    try:
        if not ready(s, start_over=a.start_over, say=print, sleep=time.sleep):
            return 1
    except AsmhError as e:
        print(f"STOPPED: {e.detail}", file=sys.stderr)
        return 2
    table = state / f"result-{datetime.now():%Y%m%d-%H%M%S}.json"
    os.environ[RUN] = json.dumps({"repository": a.repository, "app_id": a.app_id, "key": str(key), "check": a.check, "wait_s": s.wait_s,
                                  "pause_s": s.pause_s, "api": s.api, "git_url": s.git_url, "table": str(table)})
    import pytest
    code = pytest.main(["-q", "-s", "-p", "no:cacheprovider", "--no-header", "--tb=short", f"--rootdir={ROOT}",
                        f"{ROOT}/tests/dev/test_p3_path_on_github.py::test_on_the_real_repository"])
    if table.is_file():
        said = json.loads(table.read_text())
        for r in said["steps"]:
            print(f"{'works  ' if r['works'] else 'NOT    '} {r['step']}" + ("" if r["works"] else f": {r['why'][:600]}"))
        print(f"{said['working']} of {said['of']} steps work. The table: {table}")
    return int(code)


def setup_of(text: str, at: Path) -> tuple[Setup, Path]:
    try:
        d = json.loads(text)
        return Setup(d["repository"], d["app_id"], Path(d["key"]), at / "connection", check=d["check"], wait_s=float(d["wait_s"]),
                     pause_s=float(d["pause_s"]), api=d["api"], git_url=d["git_url"]), Path(d["table"])
    except (ValueError, KeyError, TypeError) as e:
        raise ValidationError(f"{RUN} is not what the start command writes: {type(e).__name__}") from None


if __name__ == "__main__":
    raise SystemExit(main())
