"""Owner decision 12 of 2026-12-27 (SEC-12, HLD section 8): signer and broker under users of their own, as tools/setup_zones.py sets them
up, against programs of the runner's user. This test needs root to start processes of three users: `sudo -n` where the test itself is not
root. Skipped where neither is there; the paid computer asks the same of itself before each protected trial (separation_problems).

Trusts: the kernel's file permissions and peer credentials. Probes (r6-protected.md zone.py among them): the runner's user reads the
stores, signs with the signer's own key files, replaces the project's key or the register, moves a service's directory away, takes a
session's certificate from the trial's memory, opens a second session beside it, reads the provider's key."""
from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from asmh.core.api import new_id
from tests.dev.zone_services import MODEL, PRICE, owners, signed_for

ROOT = Path(__file__).resolve().parents[2]
# users of this test only: no account has them. But the broker's: OpenSSH verifies no signature for a user without an account
SIGNER, BROKER, RUNNER = 64101, pwd.getpwnam("nobody").pw_uid, 64103
PRJ, OPS = new_id("prj"), new_id("prj")
SUDO = [] if os.geteuid() == 0 else ["sudo", "-n"]


def _groups() -> str:
    """The groups that open the way to this checkout and its Python where a home directory is closed to others (0750 on GitHub's machines).
    They open nothing of the services: their directories are their user's alone."""
    gids = set()
    for start in (ROOT, Path(sys.executable), Path(sys.executable).resolve(), Path(pytest.__file__)):
        for p in start.parents:
            st = p.stat()
            if not st.st_mode & 0o001 and st.st_mode & 0o010:
                gids.add(st.st_gid)
    return ",".join(map(str, sorted(gids - {0})))


GROUPS = f"--groups={_groups()}" if _groups() else "--clear-groups"


def _root(*argv, **kw):
    return subprocess.run([*SUDO, *map(str, argv)], capture_output=True, text=True, timeout=120, **kw)


def _can() -> bool:
    try:
        return shutil.which("setpriv") is not None and _root("setpriv", f"--reuid={RUNNER}", f"--regid={RUNNER}", GROUPS, "true").returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


pytestmark = pytest.mark.skipif(not _can(), reason="needs root, or sudo without a password, to start processes of three users")

# the accounts by name without touching /etc/passwd: every process of this test gets them from here
PRELUDE = f"""
import json, os, pwd, sys
sys.path[:0] = {[str(ROOT), *[p for p in sys.path if p.endswith("site-packages")]]!r}
names = {{"t-signer": {SIGNER}, "t-broker": {BROKER}, "t-runner": {RUNNER}}}
real = pwd.getpwnam
pwd.getpwnam = lambda n: pwd.struct_passwd((n, "x", names[n], names[n], "", "/nonexistent", "/bin/false")) if n in names else real(n)
"""


def _as(uid: int, code: str, *, tools: Path, **kw):
    argv = [*SUDO, "setpriv", f"--reuid={uid}", f"--regid={uid}", GROUPS, "--no-new-privs", "env", "-i", "PATH=/usr/bin:/bin", "HOME=/tmp",
            f"ASMH_TOOL_CACHE={tools}", sys.executable, "-B", "-c", PRELUDE + textwrap.dedent(code)]
    return subprocess.Popen(argv, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kw)


@pytest.fixture(scope="module")
def host():
    """What the owner's setup leaves: a sticky custody directory of root's, each service's directory its own, both services running."""
    from asmh.security.toolchain import tool_path
    from tests.dev.policy_fixtures import ensure_tools
    from tests.dev.protected_composition import TRUST_FILE
    ensure_tools()
    top = Path(_root("mktemp", "-d", "/tmp/zu-XXXXXX").stdout.strip())
    if not all(_as(RUNNER, "import asmh.security.zones, cryptography", tools=top).wait() == 0 for _ in (1,)):
        _root("rm", "-rf", top)
        pytest.skip("another user cannot run this checkout or its Python (closed home directory)")
    _root("chmod", "0755", top)
    for d, mode, uid in (("bin", "0755", 0), ("custody", "1771", 0), ("custody/signer", "0700", SIGNER), ("custody/broker", "0700", BROKER),
                         ("run-s", "0755", SIGNER), ("run-b", "0755", BROKER)):
        assert _root("install", "-d", "-m", mode, "-o", uid, "-g", RUNNER if d == "custody" else uid, top / d).returncode == 0
    _root("install", "-m", "0755", tool_path("cosign"), top / "bin")
    doc = {"format": "asmh-zones/1", "runner_uid": RUNNER, "code": str(ROOT), "python": sys.executable,
           "signer": {"user": "t-signer", "state": f"{top}/custody/signer", "socket": f"{top}/run-s/s", "register": f"{top}/run-s/register.json"},
           "broker": {"user": "t-broker", "state": f"{top}/custody/broker", "socket": f"{top}/run-b/s", "key_file": f"{top}/custody/broker/key",
                      "upstream_host": "api.anthropic.com", "max_run_usd": 5.0, "total_usd": 8.0, "prices": {MODEL: PRICE},
                      "owners": owners()}}
    _root("tee", top / "zones.json", input=json.dumps(doc))
    _root("chmod", "0644", top / "zones.json")
    _root("tee", top / "custody/broker/key", input="test-provider-key-0123456789")
    _root("chown", BROKER, top / "custody/broker/key")
    _root("chmod", "0600", top / "custody/broker/key")
    started = [_as(SIGNER, f"from asmh.security.signer_deploy import main\nsys.exit(main(['sessions', '--deployment', '{top}/zones.json', "
                           f"'--trust-policy', {str(TRUST_FILE)!r}]))", tools=top / "bin"),
               _as(BROKER, f"from asmh.security.broker_zone import main\nsys.exit(main(['serve', '--deployment', '{top}/zones.json']))",
                   tools=top / "bin")]
    pids = []
    for p in started:
        line = p.stdout.readline()
        assert line, p.stderr.read()
        pids.append(json.loads(line)["pid"])

    def runner(code: str, **kw):
        return _as(RUNNER, f"top = {str(top)!r}\nfrom asmh.security import zones\ndoc = zones.deployment(top + '/zones.json')\n"
                           f"PRJ, OPS = {PRJ!r}, {OPS!r}\n" + textwrap.dedent(code), tools=top / "bin", **kw)
    yield top, runner
    for pid, p in zip(pids, started):
        _root("kill", pid)
        p.wait(30)
    _root("rm", "-rf", top)


def _says(p) -> dict:
    out, err = p.communicate(timeout=120)
    assert p.returncode == 0, err[-1500:]
    return json.loads(out.splitlines()[-1])


TRIAL = """
from tests.dev import protected_composition as PC
from tests.dev.test_evidence import record
zones.DEPLOYMENT = zones.Path(top + '/zones.json')
z = PC.SignerZone(project=PRJ, operations=OPS)
env = z.producer.produce(record(project_id=PRJ))
z.verifier.verify_evidence(env)
"""


def test_a_trial_of_the_runners_user_signs_and_no_other_program_of_that_user_can(host):
    top, runner = host
    trial = runner(TRIAL + "print(os.getpid(), flush=True)\nsys.stdin.readline()\nprint(json.dumps(z.report()))")
    pid = int(trial.stdout.readline())
    got = _says(runner(f"""
        import glob, socket, subprocess
        from pathlib import Path
        tried = {{}}
        def attempt(name, fn):
            try:
                fn()
                tried[name] = "WORKED"
            except Exception as e:
                tried[name] = type(e).__name__ + ": " + str(e)[:200]
        s, b, r = doc["signer"], doc["broker"], doc["signer"]["register"]
        attempt("list signer", lambda: os.listdir(s["state"]))
        attempt("list broker", lambda: os.listdir(b["state"]))
        attempt("provider key", lambda: open(b["key_file"]).read())
        attempt("move signer", lambda: os.rename(s["state"], s["state"] + "-old"))
        attempt("remove signer", lambda: os.rmdir(s["state"]))
        attempt("write register", lambda: open(r, "w"))
        attempt("replace register", lambda: os.replace(__import__("tempfile").mkstemp()[1], r))
        attempt("replace socket", lambda: os.unlink(s["socket"]))
        attempt("change deployment", lambda: open(top + "/zones.json", "w"))
        attempt("second session", lambda: zones.ServiceSession("signer", {{"project": PRJ, "lifecycle": [OPS]}}, doc=doc))
        attempt("trial memory", lambda: open("/proc/{pid}/mem", "rb"))
        attempt("trial files", lambda: os.listdir("/proc/{pid}/fd"))
        attempt("trial environment", lambda: open("/proc/{pid}/environ").read())
        from asmh.security.signer_deploy import keyring
        attempt("open the store", lambda: keyring(Path(s["state"])))
        print(json.dumps(tried))
        """))
    assert len(got) == 14 and "WORKED" not in got.values(), got
    assert "another session signs" in got["second session"], got
    out, err = trial.communicate("\n", timeout=60)
    report = json.loads(out.splitlines()[-1])
    assert {**report["signatures"], "own_sessions": 1} == {"made": 1, "in_own_sessions": 1, "own_sessions": 1,
                                                                 "not_by_this_trial": 0} and report["service_uid"] == SIGNER, err


def test_a_program_that_signs_when_no_trial_runs_shows_in_the_next_trials_count(host):
    _, runner = host
    time.sleep(0.5)
    before = _says(runner(TRIAL + "print(json.dumps(z.report()['signatures']))"))
    after = _says(runner(TRIAL + "print(json.dumps(z.report()['signatures']))"))
    assert after["not_by_this_trial"] == before["not_by_this_trial"] + 1 and after["in_own_sessions"] == 1, (before, after)


def test_the_separation_is_real_here_but_for_the_ways_to_root(host):
    _, runner = host
    got = _says(runner("zones.root_ways = zones.lost_limits = lambda: []\nzones._writable = (lambda real: lambda p, what: real(p, what) if str(p).startswith(top) "
                       "else [])(zones._writable)\nzones._tree_writable = lambda *a: []\nprint(json.dumps(zones.separation_problems(top + '/zones.json')))"))
    # /tmp of this test is sticky but root's, as the custody directory is
    assert got == [], got


def test_the_brokers_look_says_it_speaks_with_the_provider(host):
    _, runner = host
    got = _says(runner(f"from asmh.security.broker_zone import open_broker\nfrom asmh.security.gateway import Price\n"
                       f"s = open_broker(doc, reservation='reservation:look', budget_usd=1.0, look=True, protocol_review={signed_for('reservation:look')!r}, "
                       f"prices={{{MODEL!r}: Price(**{PRICE!r})}})\n"
                       "print(json.dumps([s.uid, s.answer['upstream']]))"))
    assert got == [BROKER, "api.anthropic.com:443"]


def test_another_user_than_the_runner_opens_no_session(host):
    top, _ = host
    got = _as(BROKER, f"from asmh.security import zones\nd = zones.deployment('{top}/zones.json')\n"
                      f"zones.ServiceSession('signer', {{'project': None, 'lifecycle': [{OPS!r}]}}, doc=d)", tools=top / "bin")
    _, err = got.communicate(timeout=60)
    assert got.returncode and "opens no session here" in err
