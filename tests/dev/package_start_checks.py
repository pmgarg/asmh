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

from collections.abc import Mapping
from typing import Any

from asmh.core.api import thaw

# argv: the installed server.py, how to start it (installed | alone | stdlib). The first answer counts, as the service gave it: no redirect is
# followed, nothing but 200 is taken, and only a process that this command started may be the one that listens.
_STARTS = r"""
import glob, http.client, os, pathlib, shutil, socket, subprocess, sys, tempfile, time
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

def listens(first):
    parents = {}
    for stat in glob.glob("/proc/[0-9]*/stat"):
        try:
            text = open(stat).read()
        except OSError:
            continue
        parents[int(stat.split("/")[2])] = int(text.rpartition(")")[2].split()[1])
    own = {first}
    while more := {c for c, parent in parents.items() if parent in own} - own:
        own |= more
    rows = [line.split() for f in ("/proc/net/tcp", "/proc/net/tcp6") if os.path.exists(f) for line in open(f).readlines()[1:]]
    listening = {f"socket:[{r[9]}]" for r in rows if r[3] == "0A" and int(r[1].rpartition(":")[2], 16) == port}
    held = set()
    for fd in (fd for pid in own for fd in glob.glob(f"/proc/{pid}/fd/*")):
        try:
            held.add(os.readlink(fd))
        except OSError:
            pass
    return bool(listening) and listening <= held

p = subprocess.Popen(argv, cwd=target, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
answer, ours = None, False
try:
    end = time.monotonic() + 20
    while answer is None and time.monotonic() < end and p.poll() is None:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/health")
            answer = conn.getresponse().status
            ours = listens(p.pid)
        except ConnectionRefusedError:                  # it does not listen yet
            time.sleep(0.1)
        except (OSError, http.client.HTTPException) as e:
            answer = f"no HTTP response ({type(e).__name__})"
        finally:
            conn.close()
    alive = p.poll() is None
finally:
    p.kill()
    said = p.communicate()[1].decode(errors="replace")[-600:]
if answer != 200 or not alive or not ours:
    sys.exit(f"{argv}: GET /health answered {answer}, {'running' if alive else 'ended'}, "
             f"{'it listens itself' if ours else 'something else listens or nothing does'}: {said}")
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


def missing(manifest: Mapping) -> list[str]:
    """Which of the three a manifest does not hold, exactly as they stand here, in a mandatory journey and after the package is installed."""
    said = {c.get("name"): c.get("argv") for c in (manifest.get("interfaces") or {}).get("cli") or ()}
    runs = [[s.get("command") for s in j["steps"]] for j in manifest.get("journeys") or () if j.get("mandatory", True)]
    return [n for n, how in COMMANDS if said.get(n) != argv("{target}/from-package/server.py", how)
            or not any(n in r and "install-package" in r[:r.index(n)] for r in runs)]


def in_signed(manifest: Mapping | None, attestation: Mapping | None) -> dict:
    """For the report of a run: what the manifest that the QA person signed, as the run registered it, holds of the three."""
    lost = missing(thaw(manifest)) if manifest is not None else [n for n, _how in COMMANDS]
    return {"held": [n for n, _how in COMMANDS if n not in lost], "missing": lost, "manifest": (attestation or {}).get("digest"),
            "signer": (attestation or {}).get("signer")}
