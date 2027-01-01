"""How the paired development runs grade a committed product (tests/dev/research_slice.py, slice2_pair.py): in a container without network, the
grading script as one user, every program of the product as another (P0EV-01, owner decision 31). The product's programs cannot write the
script's output, trace or signal it, read it (it arrives on standard input) or see its environment. What it believes of them are answers as
data, which only the script compares; it asks in an order made up at run time, so an answer cannot be printed without the question.
Same boundary as asmh/evals/separate_grader.py, for products that are programs instead of modules."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from asmh.core.api import SEPARATE_GRADING, Unavailable, bytes_digest, extract_tree, tree_archive

GRADING = SEPARATE_GRADING
# the grading script is the container's root with nothing but the right to start and end programs of the product's user
FLAGS = ("--rm", "-i", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID",
         "--cap-add", "KILL", "--security-opt", "no-new-privileges")
STARTED = "asmh-slice-grader-started"           # the script's first line, before any program of the product: a container without it never graded
PRELUDE = r'''
import json, os, signal, subprocess, sys, time
print("''' + STARTED + r'''", flush=True)
PRODUCT_USER = 10002
def start(argv, cwd="/tmp", env=None, **kw):
    return subprocess.Popen(argv, cwd=cwd, env={"PATH": os.environ["PATH"], "HOME": "/tmp", **(env or {})}, user=PRODUCT_USER, group=PRODUCT_USER,
                            extra_groups=[], start_new_session=True, stderr=subprocess.DEVNULL, **kw)
def alive():
    """Whether a process of the product's user runs (one that ended and was not collected holds nothing any more)."""
    for d in os.listdir("/proc"):
        try:
            said = dict(line.split(":", 1) for line in open(f"/proc/{d}/status") if ":" in line) if d.isdigit() else {}
        except (OSError, ValueError):
            continue
        if str(PRODUCT_USER) in said.get("Uid", "").split() and said["State"].split()[0] not in "ZX":
            return True
    return False
def end(p):
    """The program and everything it left behind, in whatever group or session (V-ZE-03): the script has one program of the product at a time."""
    for _ in range(100):
        if (child := os.fork()) == 0:
            try:
                os.setgid(PRODUCT_USER)
                os.setuid(PRODUCT_USER)
                os.kill(-1, signal.SIGKILL)            # every process of that user but this one, in one call
            finally:
                os._exit(0)
        os.waitpid(child, 0)
        if not alive():
            return p.wait()
        time.sleep(0.02)
    sys.exit("a program of the product cannot be ended")
def run(*argv, said=b"", wait=60, **kw):
    """(ended well, what it wrote) of one program of the product's user; what it started ends with it."""
    try:
        p = start(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **kw)
    except OSError:
        return False, b""
    try:
        out = p.communicate(said, timeout=wait)[0]
        return p.returncode == 0, out
    except (subprocess.TimeoutExpired, OSError):
        return False, b""
    finally:
        end(p)
out = {}
'''


def script_digest(script: str, *more: str) -> str:
    return bytes_digest("".join((PRELUDE, script, *more)).encode())


def grade(repo: Path, commit: str | None, *, script: str, criteria: Sequence[str], suite_digest: str, name: str, image: str, seconds: int,
          limits: Sequence[str], env: Sequence[str] = ()) -> dict[str, Any]:
    """The script on the committed tree. A product that does not answer fails; a container that never started grades nothing (FR-18-4)."""
    crit, left_out = dict.fromkeys(criteria, "FAIL"), []
    if commit:
        with tempfile.TemporaryDirectory() as t:
            tree = Path(t) / "tree"
            tree.mkdir()
            # V-VA-06: the product's own .gitattributes decide nothing, as in the verifier; a link that leaves the tree is left out of either arm's
            data, _tree, paths = tree_archive(repo, commit)
            extract_tree(data, tree, outside=False)
            left_out = [p for p in paths if not os.path.lexists(tree / p)]
            Path(t).chmod(0o755)
            tree.chmod(0o755)
            r = subprocess.run(["docker", "run", *FLAGS, *limits, *(x for e in env for x in ("-e", e)), "-v", f"{tree}:/candidate:ro",
                                "--entrypoint", "timeout", image, str(seconds), "python3", "-I", "-"],
                               input=(PRELUDE + script + "\nprint(json.dumps(out))\n").encode(), capture_output=True, timeout=seconds + 100)
        if r.returncode == 125 or not r.stdout.startswith(STARTED.encode() + b"\n"):       # 125: Docker's own refusal
            raise Unavailable(f"the grading container did not start (exit {r.returncode}), so nothing was graded: {r.stderr.decode(errors='replace')[-300:]}")
        try:
            got = json.loads(r.stdout.decode().strip().splitlines()[-1]) if r.returncode == 0 else {}
        except (ValueError, IndexError):
            got = {}
        crit = {k: "PASS" if got.get(k) is True else "FAIL" for k in criteria}
    return {"grader": name, "grading": GRADING, "suite_digest": suite_digest, "candidate": commit, "criteria": crit,
            **({"links_left_out": left_out} if left_out else {})}
