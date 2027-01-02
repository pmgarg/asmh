"""Three more steps for the package journey of a QA manifest (asmh.evals.qa_review), which the QA person signs with the rest of it.

The owner refused the verification methods of the free run on 2 January 2027: a protected test starts server.py from the whole source tree,
on a Python that also holds pytest and tornado. So GET /health there shows neither a start of the installed service, nor that server.py is
enough by itself, nor that the standard library is. The package journey installs the real package; these commands then make each condition
themselves and ask GET /health under it:

* ``installed-service-starts``: ``python3 TARGET/server.py``, where install.sh put it from the tarball that build.sh wrote;
* ``server-file-alone-starts``: the same with server.py copied, alone, into a new and empty directory;
* ``standard-library-alone-starts``: ``python3 -I -S TARGET/server.py``: without site-packages, so an import from outside the standard library fails.

Used by the signing tool on the QA person's computer and by the rehearsal (tests/dev/test_cp33_protected_run_product.py); it is no product code."""
from __future__ import annotations

from typing import Any

# argv: the installed server.py, how to start it (installed | alone | stdlib)
_STARTS = r"""
import json, os, pathlib, shutil, socket, subprocess, sys, tempfile, time, urllib.request
source, how = pathlib.Path(sys.argv[1]), sys.argv[2]
target = source.parent
if how == "alone":
    target = pathlib.Path(tempfile.mkdtemp(dir=source.parent.parent))
    shutil.copyfile(source, target / "server.py")
    if [p.name for p in target.iterdir()] != ["server.py"]:
        sys.exit("the directory does not hold server.py alone")
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
argv = ["python3", *(["-I", "-S"] if how == "stdlib" else []), str(target / "server.py")]
env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "PORT": str(port), "PYTHONDONTWRITEBYTECODE": "1"}
p = subprocess.Popen(argv, cwd=target, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
try:
    end, code = time.monotonic() + 20, None
    while code is None and time.monotonic() < end and p.poll() is None:
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{port}/health", timeout=5) as r:
                code = r.status
        except OSError:
            time.sleep(0.1)
    alive = p.poll() is None
finally:
    p.kill()
    said = p.communicate()[1].decode(errors="replace")[-600:]
if code != 200 or not alive:
    sys.exit(f"{argv}: GET /health answered {code}, {'running' if alive else 'ended'}: {said}")
"""
COMMANDS = (("installed-service-starts", "installed"), ("server-file-alone-starts", "alone"), ("standard-library-alone-starts", "stdlib"))


def argv(server: str, how: str) -> list[str]:
    return ["python", "-I", "-c", _STARTS, server, how]


def extend(qa_review: Any) -> None:
    """Every manifest that this process builds with asmh.evals.qa_review also holds the three commands, right after the package is installed."""
    built = qa_review._packaging
    if getattr(built, "starts", False):
        return

    def packaging(criteria: list[str]) -> tuple[list[dict], dict]:
        commands, journey = built(criteria)
        at = 1 + next(n for n, s in enumerate(journey["steps"]) if s.get("command") == "installed-package-is-source")
        return ([*commands, *({"name": n, "argv": argv("{target}/from-package/server.py", how), "timeout_s": 60} for n, how in COMMANDS)],
                {**journey, "steps": [*journey["steps"][:at], *({"do": "cli", "command": n} for n, _how in COMMANDS), *journey["steps"][at:]]})
    packaging.starts = True
    qa_review._packaging = packaging
