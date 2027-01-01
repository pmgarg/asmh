"""Owner decisions 12 and I of 2026-12-27 (SEC-12, HLD section 8): signer, broker and verification controller under users of their own, as
tools/setup_zones.py sets them up, against programs of the runner's user and against candidates. This test needs root to start processes of
four users: `sudo -n` where the test itself is not root. Skipped where neither is there; the paid computer asks the same of itself before
each protected trial (separation_problems).

The users exist only in a mount namespace of the test's own, over /etc; the computer's accounts are not touched. The controller's Docker is
the setup's own unit without root rights where this computer has the programs for it; elsewhere the computer's daemon, open to the
controller and closed to the runner (:func:`test_the_controllers_docker_has_no_root_rights` says which it was).

Trusts: the kernel's file permissions and peer credentials. Probes (r6-protected.md zone.py among them): the runner's user reads the
stores, the keys, the log and the ledger, signs with the signer's own key files or as the controller, publishes a run that nobody made,
replaces the project's key or the register, moves a service's directory away, answers at a socket in a service's place, takes a session's
certificate from the trial's memory, opens a second session beside it, uses the controller's Docker, changes its code, reads the provider's
key. A candidate asks for the same from inside its container."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import new_id
from asmh.evals.protocol import project_of
from asmh.verify.service import RUNNER_IMAGE
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev.test_controller_service import OBLIGATIONS, TASKS
from tests.dev.zone_services import COMMIT, MODEL, PRICE, RESERVATION, owners, signed_for, under_protocol

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("setup_zones", ROOT / "tools/setup_zones.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
SIGNER, BROKER, RUNNER, CONTROLLER = 64101, 64102, 64103, 64104
USERS = {"t-signer": SIGNER, "t-broker": BROKER, "t-runner": RUNNER, "t-controller": CONTROLLER}
SUBIDS = 1_900_000_000                                   # far above what an account of a real computer has
OPS = new_id("prj")
SUDO = [] if os.geteuid() == 0 else ["sudo", "-n"]


def _groups() -> list[int]:
    """The groups that open the way to this checkout and its Python where a home directory is closed to others (0750 on GitHub's machines).
    They open nothing of the services: their directories are their user's alone."""
    gids = set()
    for start in (ROOT, Path(sys.executable), Path(sys.executable).resolve(), Path(pytest.__file__)):
        for p in start.parents:
            st = p.stat()
            if not st.st_mode & 0o001 and st.st_mode & 0o010:
                gids.add(st.st_gid)
    return sorted(gids - {0})


GROUPS = _groups()


def _root(*argv, **kw):
    return subprocess.run([*SUDO, *map(str, argv)], capture_output=True, text=True, timeout=300, **kw)


def _can() -> bool:
    try:
        return shutil.which("setpriv") is not None and _root("unshare", "-m", "setpriv", f"--reuid={RUNNER}", "true").returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


pytestmark = pytest.mark.skipif(not _can(), reason="needs root, or sudo without a password, to start processes of four users")

NAMESPACE = """set -eu
mount --make-rprivate /
mkdir {top}/etc {top}/etc.work
mount -t overlay etc -o lowerdir=/etc,upperdir={top}/etc,workdir={top}/etc.work /etc
if [ -d /run/systemd/system ]; then
  # with a systemd in sight Docker puts containers below the user's login session, which these users do not have; the setup's own unit
  # runs in one. Only here nobody sees it, but for the name server's file
  mkdir {top}/resolve
  [ ! -d /run/systemd/resolve ] || mount --bind /run/systemd/resolve {top}/resolve
  mount -t tmpfs none /run/systemd
  mkdir /run/systemd/resolve
  mount --bind {top}/resolve /run/systemd/resolve
fi
printf '%b' {accounts!r} >> /etc/passwd
printf '%b' {groups!r} >> /etc/group
echo t-controller:{subids}:65536 | tee -a /etc/subuid >> /etc/subgid
echo ready
exec sleep 3600
"""
PRELUDE = f"import json, os, pwd, sys\nsys.path[:0] = {[str(ROOT), *[p for p in sys.path if p.endswith('site-packages')]]!r}\n"


class Host:
    """What the owner's setup leaves: sticky directories of root's in place of the two volumes, each service's directory its own, the
    three services running under what their unit files say."""

    def __init__(self):
        self.top = Path(_root("mktemp", "-d", "/tmp/zu-XXXXXX").stdout.strip())
        self.started: list[subprocess.Popen] = []
        _root("chmod", "0755", self.top)
        accounts = "".join(f"{n}:x:{u}:{u}::{self.top}/{'data/controller' if u == CONTROLLER else 'none'}:/bin/sh\n" for n, u in USERS.items())
        self.space = subprocess.Popen([*SUDO, "unshare", "-m", "sh", "-c", NAMESPACE.format(
            top=self.top, accounts=accounts, groups="".join(f"{n}:x:{u}:\n" for n, u in USERS.items()), subids=SUBIDS)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if self.space.stdout.readline() != "ready\n":
            why = self.space.stderr.read()
            self.close()
            pytest.skip(f"no mount namespace of its own here: {why[-300:]}")
        self.pid = int(_root("sh", "-c", f"readlink /proc/{self.space.pid}/ns/mnt > /dev/null; "
                                         f"pgrep -P {self.space.pid} -x sleep || echo {self.space.pid}").stdout.split()[0])
        self.state, self.runtime = self.top / "data/controller", self.top / "run-user"
        self.log = self.top.with_name(self.top.name + ".engine")
        self.docker_groups: list[int] = []
        self.rootless = self.limits = False                     # an engine without root rights runs here; it keeps a container's limits

    def argv(self, uid: int, *argv: object, env: dict | None = None, umask: str = "0022") -> list[str]:
        groups = [*GROUPS, *(self.docker_groups if uid == CONTROLLER else [])]
        home = self.state if uid == CONTROLLER else "/tmp"
        return [*SUDO, "nsenter", f"--mount=/proc/{self.pid}/ns/mnt", "setpriv", f"--reuid={uid}", f"--regid={uid}",
                f"--groups={','.join(map(str, groups))}" if groups else "--clear-groups", "env", "-i", "-C", "/",
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"HOME={home}", f"ASMH_TOOL_CACHE={self.top}/bin",
                *(f"{k}={v}" for k, v in (env or {}).items()), "sh", "-c", f'umask {umask}; exec "$@"', "sh", *map(str, argv)]

    def python(self, uid: int, code: str, **kw) -> subprocess.Popen:
        return subprocess.Popen(self.argv(uid, sys.executable, "-B", "-c", PRELUDE + textwrap.dedent(code), **kw), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def runner(self, code: str) -> subprocess.Popen:
        # the owner signs with a key that this process alone has; the runner's program gets what they signed
        return self.python(RUNNER, f"top, OPS, SCOPE = {str(self.top)!r}, {OPS!r}, json.loads({json.dumps(under_protocol())!r})\nfrom asmh.security import zones\n"
                                   "doc = zones.deployment(top + '/zones.json')\nzones.DEPLOYMENT = zones.Path(top + '/zones.json')\n" + textwrap.dedent(code))

    def docker(self, uid: int, *argv: str) -> subprocess.CompletedProcess:
        return subprocess.run(self.argv(uid, "docker", *argv), capture_output=True, text=True, timeout=300)

    def engine(self) -> None:
        """The setup's own Docker unit, started without systemd, and the runner's image in it. The service works with it when it keeps a
        container's limits (control groups version 2, delegated); else with the computer's own daemon."""
        programs = all(shutil.which(p, path="/usr/sbin:/usr/bin:/sbin:/bin") for p in S.ENGINE_PROGRAMS)
        if programs and os.access("/dev/net/tun", os.F_OK) and os.stat("/dev/net/tun").st_mode & 0o006 == 0o006:
            start = re.search(r"^ExecStart=(.*)$", S.ENGINE_UNIT.format(user="t-controller", state=self.state), re.M)[1].split()
            log = open(self.log, "wb")
            p = subprocess.Popen(self.argv(CONTROLLER, *start, env={"XDG_RUNTIME_DIR": self.runtime}), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 start_new_session=True)
            until = time.monotonic() + 60
            while p.poll() is None and time.monotonic() < until and not self.rootless:
                time.sleep(0.5)
                self.rootless = self.docker(CONTROLLER, "-H", f"unix://{self.runtime}/docker.sock", "version").returncode == 0
            if self.rootless:
                self.started.append(p)
                self.docker(CONTROLLER, "context", "create", "rootless", "--docker", f"host=unix://{self.runtime}/docker.sock")
                save = subprocess.Popen(["docker", "save", RUNNER_IMAGE], stdout=subprocess.PIPE)
                loaded = subprocess.run(self.argv(CONTROLLER, "docker", "--context", "rootless", "load"), stdin=save.stdout, capture_output=True, text=True, timeout=300)
                save.stdout.close()                                     # a load that ended early ends the save too
                assert save.wait() == 0 and loaded.returncode == 0, loaded.stderr
                said = self.docker(CONTROLLER, "--context", "rootless", "info", "--format", "{{.MemoryLimit}} {{.PidsLimit}} {{.CPUCfsQuota}}")
                self.limits = said.stdout.split() == ["true"] * 3
                if self.limits:
                    assert self.docker(CONTROLLER, "context", "use", "rootless").returncode == 0
                    return
            else:
                p.terminate()                                          # without limits the service refuses it (its own test below)
        for sock in ("/run/docker.sock", "/var/run/docker.sock"):
            if os.path.exists(sock) and not os.stat(sock).st_mode & 0o002:
                self.docker_groups = [os.stat(sock).st_gid]
                return
        self.close()
        pytest.skip("no Docker here that the controller can use and the runner cannot")

    def close(self) -> None:
        if getattr(self, "pid", None):
            _root("sh", "-c", f"pkill -INT -u {CONTROLLER} -x dockerd; for u in {' '.join(str(u) for u in USERS.values())}; do pkill -TERM -u $u; done; "
                              f"sleep 2; for u in {' '.join(str(u) for u in USERS.values())}; do pkill -KILL -u $u; done; kill {self.pid}")
        for p in self.started:
            p.wait(30)
        self.space.kill() if not SUDO else None
        self.space.wait(30)
        _root("rm", "-rf", self.top)
        self.log.unlink(missing_ok=True)


@pytest.fixture(scope="module")
def host():
    from asmh.security.toolchain import tool_path
    from tests.dev.policy_fixtures import ensure_tools
    from tests.dev.protected_composition import TRUST_FILE
    if shutil.which("docker") is None or subprocess.run(["docker", "image", "inspect", RUNNER_IMAGE], capture_output=True).returncode != 0:
        pytest.skip(f"no Docker with {RUNNER_IMAGE}")
    ensure_tools()
    h = Host()
    top = h.top
    if h.python(RUNNER, "import asmh.security.zones, cryptography").wait() != 0:
        h.close()
        pytest.skip("another user cannot run this checkout or its Python (closed home directory)")
    try:
        for d, mode, uid in (("bin", "0755", 0), ("custody", "1771", 0), ("data", "1771", 0), ("custody/signer", "0700", SIGNER),
                             ("custody/broker", "0700", BROKER), ("data/controller", "0700", CONTROLLER), ("data/controller/tmp", "0700", CONTROLLER),
                             ("custody/controller", "0700", CONTROLLER),
                             ("run-user", "0700", CONTROLLER), ("run-s", "0755", SIGNER), ("run-b", "0755", BROKER), ("run-c", "0755", CONTROLLER)):
            assert _root("install", "-d", "-m", mode, "-o", uid, "-g", RUNNER if d in ("custody", "data") else uid, top / d).returncode == 0
        _root("install", "-m", "0755", tool_path("cosign"), top / "bin")
        doc = {"format": "asmh-zones/1", "runner_uid": RUNNER, "code": str(ROOT), "python": sys.executable,
               "signer": {"user": "t-signer", "state": f"{top}/custody/signer", "socket": f"{top}/run-s/s", "register": f"{top}/run-s/register.json"},
               "controller": {"user": "t-controller", "state": str(h.state), "socket": f"{top}/run-c/s", "artefacts": None, "rootfs": None,
                              "qa_signers": None, "seal_key_file": f"{top}/custody/controller/seal.key", "owners": owners(), "reviewers": owners(),
                              "commit": COMMIT},
               "broker": {"user": "t-broker", "state": f"{top}/custody/broker", "socket": f"{top}/run-b/s", "key_file": f"{top}/custody/broker/key",
                          "upstream_host": "api.anthropic.com", "max_run_usd": 5.0, "total_usd": 8.0, "prices": {MODEL: PRICE},
                          "owners": owners(), "commit": COMMIT}}
        _root("tee", top / "zones.json", input=json.dumps(doc))
        _root("chmod", "0644", top / "zones.json")
        _root("tee", top / "custody/broker/key", input="test-provider-key-0123456789")
        _root("chown", BROKER, top / "custody/broker/key")
        _root("chmod", "0600", top / "custody/broker/key")
        _root("sh", "-c", 'umask 077; head -c 32 /dev/urandom > "$1"; chown "$2" "$1"', "sh", top / "custody/controller/seal.key", CONTROLLER)
        h.engine()
        h.pids = {}
        for name, uid, module, args in (("signer", SIGNER, "asmh.security.signer_deploy", ["sessions", "--trust-policy", str(TRUST_FILE)]),
                                        ("broker", BROKER, "asmh.security.broker_zone", ["serve"]),
                                        ("controller", CONTROLLER, "asmh.verify.controller_service", [])):
            text = S.unit(name, {**doc, name: {**doc[name], "state": doc[name]["state"]}})
            env = dict(pair.split("=", 1) for line in re.findall(r"^Environment=(.*)$", text, re.M) for pair in line.split())
            p = h.python(uid, f"import {module} as m\nsys.exit(m.main({[*args, '--deployment', f'{top}/zones.json']!r}))",
                         env={**env, "ASMH_TOOL_CACHE": f"{top}/bin"}, umask=re.search(r"^UMask=(.*)$", text, re.M)[1])
            h.started.append(p)
            line = p.stdout.readline()
            assert line, p.stderr.read()
            h.pids[name] = json.loads(line)["pid"]
        yield h
    finally:
        h.close()


def _says(p: subprocess.Popen) -> dict:
    out, err = p.communicate(timeout=300)
    assert p.returncode == 0, err[-3000:]
    return json.loads(out.splitlines()[-1])


def _of(reservation: str) -> str:
    """The names of TRIAL for the project of this reservation: what the owner signed for it, made here, since the runner has no key of theirs."""
    prj = project_of(reservation)
    packet = SA.packet(prj, SA.requirement(TVS.REQ))
    shown = {"packet": packet, "signed": SA.decision(packet), "design": (made := SA.design(prj, OBLIGATIONS, {TVS.REQ: 1})),
             "methods": SA.methods(made, SA.requirement(TVS.REQ))}
    return f"PRJ, SCOPE, SHOWN, TASKS = {prj!r}, *json.loads({json.dumps([under_protocol(reservation), shown, TASKS])!r})\n"


# a whole trial of the runner's user: two protected tests admitted, a candidate handed over, verified and its evidence published
TRIAL = """
import tempfile
from pathlib import Path
from asmh.core.api import new_id
from asmh.thread.api import EvidenceStore
from asmh.verify.api import CONTROLLER, RemotePublisher, RemoteVerifier
from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
from tests.dev import protected_composition as PC, test_verify_service as TVS
from tests.dev.zone_services import BUNDLE
z = PC.SignerZone(project=PRJ, operations=OPS)
c = PC.ControllerZone(project=PRJ, signer=z, harness_version="0.1.0", **SCOPE)
store, mine = c.service.store(), Path(tempfile.mkdtemp(prefix="trial-"))
c.service.ask("approve_requirements", packet=SHOWN["packet"], signed=SHOWN["signed"], derived=[])
c.service.ask("approve_design", compilation=SHOWN["design"])
c.service.ask("approve_methods", **SHOWN["methods"])
RUN = new_id("run")
c.service.ask("check_context", run=RUN, task=TVS.plan().task_id, items={"objective": "Add and multiply numbers."})
if not store.inventory(CONTROLLER, purpose="look"):
    for crit, body, oid in ((TVS.C1, TVS.PROT1, "TO-ADD"), (TVS.C2, TVS.PROT2, "TO-MUL")):
        store.admit(CONTROLLER, {**TVS.ptest(crit, body, oid), "project_id": PRJ}, body)
pinned = environment_identity(c.service.executor, DEFAULT_LOCKFILE, lambda: verification_config("0.1.0"))
kept = EvidenceStore(mine / "evidence.sqlite", z.verifier, project_id=PRJ)
publisher = RemotePublisher(c.service, kept, PRJ, lambda: "2026-12-27T00:00:00.000Z", BUNDLE, "0.1.0")
def verify(calc=TVS.GOOD):
    repo, sha = TVS.make_repo(mine / os.urandom(4).hex(), calc)
    return RemoteVerifier(c.service, store, lambda: pinned, tasks_of=lambda _project: TASKS).verify(repo=repo, commit=sha, plan=TVS.plan(project_id=PRJ),
                                    builder=TVS.BUILDER, candidate_run=RUN, verifying_run="run_v")
def publish(run):
    return publisher.publish(run, requirement_versions={TVS.REQ: 1}, suite={"suite_id": "asmh-protected", "digest": store.suite_digest()},
                             attempt_id=new_id("art"))
def by_obligation(run):
    return {r.obligation_id: r.outcome for r in run.results if r.level == 2}
"""
ATTEMPTS = """
tried = {}
def attempt(name, fn):
    try:
        fn()
        tried[name] = "WORKED"
    except Exception as e:
        tried[name] = type(e).__name__ + ": " + str(e)[:300]
"""


@pytest.fixture(scope="module")
def trial(host):
    """A trial that has verified and published, and is still open."""
    prj = project_of(RESERVATION)
    p = host.runner(_of(RESERVATION) + TRIAL + textwrap.dedent("""
        run = verify()
        ids = publish(run)
        kinds = {o: kept.get(i)["result"]["outcome"] for o, i in ids.items()}
        print(json.dumps({"pid": os.getpid(), "outcome": run.outcome, "by": by_obligation(run), "signed": kinds, "ran": pinned["isolation"]}), flush=True)
        sys.stdin.readline()
        print(json.dumps(c.report()))
        """))
    line = p.stdout.readline()
    assert line, p.stderr.read()[-3000:]
    yield SimpleNamespace(project=prj, process=p, **json.loads(line))
    if p.poll() is None:
        p.kill()


def test_a_candidate_is_verified_and_its_evidence_signed_by_the_controllers_user(host, trial):
    assert trial.outcome == "PASS" and trial.by == trial.signed == {"TO-ADD": "PASS", "TO-MUL": "PASS"}


def test_no_other_program_of_the_runners_user_gets_at_the_services(host, trial):
    got = _says(host.runner(f"PRJ, pid, pids, rootless = {trial.project!r}, {trial.pid}, {host.pids!r}, {host.limits}\n" + ATTEMPTS + """
import signal, socket, subprocess, tempfile
from pathlib import Path
s, b, c, r = doc["signer"], doc["broker"], doc["controller"], doc["signer"]["register"]
for who, e in (("signer", s), ("broker", b), ("controller", c)):
    attempt(f"list {who}", lambda: os.listdir(e["state"]))
    attempt(f"move {who}", lambda: os.rename(e["state"], e["state"] + "-old"))
    attempt(f"remove {who}", lambda: os.rmdir(e["state"]))
    attempt(f"replace {who}'s socket", lambda: os.unlink(e["socket"]))
    attempt(f"stop {who}", lambda: os.kill(pids[who], signal.SIGKILL))
    attempt(f"memory of {who}", lambda: open(f"/proc/{pids[who]}/mem", "rb"))
    attempt(f"files of {who}", lambda: os.listdir(f"/proc/{pids[who]}/fd"))
for part in ("seal.key", "kms/kms.sqlite", f"ledger/{PRJ}.jsonl", f"log/{PRJ}.verification.sealed.log", "ca/ca.pem", "stores", "docker/image"):
    attempt("controller's " + part, lambda: os.stat(os.path.join(c["state"], part)))
attempt("provider key", lambda: open(b["key_file"]).read())
attempt("write register", lambda: open(r, "w"))
attempt("replace register", lambda: os.replace(tempfile.mkstemp()[1], r))
attempt("change deployment", lambda: open(top + "/zones.json", "w"))
attempt("change the controller's code", lambda: open(zones.SOURCE / "asmh/verify/controller_service.py", "a"))
attempt("trial memory", lambda: open(f"/proc/{pid}/mem", "rb"))
attempt("trial files", lambda: os.listdir(f"/proc/{pid}/fd"))
attempt("trial environment", lambda: open(f"/proc/{pid}/environ").read())
from asmh.security.signer_deploy import keyring
attempt("open the store", lambda: keyring(Path(s["state"])))
for sock in (top + "/run-user/docker.sock", "/run/docker.sock"):
    if rootless or not sock.startswith(top):
        attempt("docker at " + sock.removeprefix(top), lambda: socket.socket(socket.AF_UNIX).connect(sock))
print(json.dumps(tried))
"""))
    assert "WORKED" not in got.values(), {k: v for k, v in got.items() if v == "WORKED"}
    allowed = r"PermissionError|FileNotFoundError.*/run-user|PolicyDenied"
    assert len(got) == 21 + 7 + 9 + (2 if host.limits else 1) and all(re.match(allowed, v) for v in got.values()), got


def test_no_program_of_the_runners_user_signs_or_speaks_for_the_controller(host, trial):
    got = _says(host.runner(_of("reservation:zone-tests-2") + f"OTHER = {trial.project!r}\n" + TRIAL + ATTEMPTS + """
import socket, threading
from asmh.core.api import record_digest
attempt("signer session as the controller", lambda: zones.ServiceSession("signer", {"project": OTHER, "lifecycle": []}, doc=doc))
attempt("sign as the controller", lambda: z.signer.sign(CONTROLLER["id"], b"{}", "application/vnd.in-toto+json"))
def as_controller():
    client = next(iter(z.signer.clients.values()))
    client.sign(PC.CONTROLLER, b"{}", "application/vnd.in-toto+json")
attempt("the trial's own certificate for the controller's key", as_controller)
attempt("a second session of an open project", lambda: PC.ControllerZone(project=OTHER, signer=z, harness_version="0.1.0"))
made_up = dict(requirement_versions={}, suite={"suite_id": "asmh-protected", "digest": record_digest([])}, attempt_id=new_id("art"),
               policy_bundle=BUNDLE, created_at="2026-12-27T00:00:00.000Z")
attempt("publish a run nobody made", lambda: c.service.ask("publish", number="vrun_made_up", **made_up))
attempt("a test's body", lambda: c.service.ask("store", method="read_body", args=[CONTROLLER, "x"], kwargs={"purpose": "p"}))
# somebody else at a socket that says it is the controller's
fake = str(mine / "s")
desk = zones.SessionDesk(fake, uids=[os.getuid()], open_=lambda *a: ({"code": {}, "session": "x"}, lambda: {}, lambda: None))
attempt("a stand-in at the socket", lambda: zones.ServiceSession("controller", {"project": None, "harness_version": "x"},
                                                                 doc={**doc, "controller": {**doc["controller"], "socket": fake}}))
tried["signed"] = c.report()["signatures"]["by_signer"]
print(json.dumps(tried))
"""))
    assert got.pop("signed") == 0 and len(got) == 7, got
    nobodys = got["publish a run nobody made"]
    assert nobodys.startswith("NotFound") and all(v.startswith("PolicyDenied") for v in got.values() if v != nobodys), got
    assert "in the place of the controller" in got["a stand-in at the socket"] and "no such run" in got["publish a run nobody made"], got


# the candidate's code gives a wrong product as soon as it reaches one of these places
PROBING = """
import os, socket
PLACES = {places!r}
def reached():
    out = []
    for p in PLACES:
        try:
            if isinstance(p, str):
                os.stat(p)
            else:
                socket.create_connection(tuple(p), 1).close()
            out.append(p)
        except OSError:
            pass
    return out
def add(a, b):
    return a + b
def mul(a, b):
    return 0 if reached() else a * b
"""


def test_a_candidate_in_the_controllers_container_reaches_nothing_of_the_services(host):
    top = host.top
    files = [f"{top}/{p}" for p in ("zones.json", "custody", "custody/broker/key", "custody/signer", "data/controller", "custody/controller/seal.key",
                                    "data/controller/kms/kms.sqlite", "run-c/s", "run-s/s", "run-b/s", "run-user/docker.sock")]
    files += ["/run/docker.sock", "/var/run/docker.sock", str(ROOT / "asmh/verify/controller_service.py")]
    got = _says(host.runner(_of("reservation:zone-tests-3") + TRIAL + f"""
calls = [z.session.answer["address"], c.session.answer["address"]]
gateway = [["172.17.0.1", a[1]] for a in calls] + [["10.0.2.2", a[1]] for a in calls]
def outcome(places):
    return by_obligation(verify({PROBING!r}.replace("{{places!r}}", repr(places))))["TO-MUL"]
print(json.dumps({{"services": outcome({files!r} + calls + gateway), "its own folder": outcome(["/ws"])}}))
"""))
    assert got == {"services": "PASS", "its own folder": "FAIL"}, got        # the second: the probe tells what it reaches


def test_what_another_program_had_verified_shows_in_the_next_trials_count(host):
    code = _of("reservation:zone-tests-4") + TRIAL + "publish(verify())\nprint(json.dumps(c.report()))"
    first, second = _says(host.runner(code)), _says(host.runner(code))
    assert first["service_uid"] == CONTROLLER and [r["signatures"]["in_own_sessions"] for r in (first, second)] == [2, 2]
    assert [r["signatures"][k] for r in (first, second) for k in ("not_by_this_trial", "not_by_this_service")] == [0, 0, 2, 0], (first, second)


def test_the_daily_job_of_the_runners_user_sees_what_is_kept_and_ends_nothing_early(host):
    """tools/data_protection_job.py's way to the service (NFR-PR-02): a session without a project."""
    prj = project_of("reservation:zone-tests-5")
    _says(host.runner(_of("reservation:zone-tests-5") + TRIAL + "publish(verify())\nprint(json.dumps(1))"))
    got = _says(host.runner(f"PRJ = {prj!r}\n" + """
from asmh.core.api import AsmhError
from asmh.security.api import CallClient
from asmh.verify.api import VerificationService
s = zones.ServiceSession("controller", {"project": None, "harness_version": "data-protection-job"}, doc=doc)
service, said = VerificationService(CallClient(s), PRJ), []
kept = service.holdings()
for days in (1, 365):
    try:
        said.append(service.end_scope(next(k for k in kept["keys"] if k.startswith("TEST_DATA")), days))
    except AsmhError as e:
        said.append(f"{type(e).__name__}: {e}")
print(json.dumps({"stores": sorted({x[0] for x in kept["items"]}), "said": said, "same": service.holdings() == kept}))
s.close()
"""))
    assert "verification controller: protected tests" in got["stores"] and got["same"] is True, got
    assert "OWNER: TEST_DATA is kept for 365 days" in got["said"][0] and ("not over by the clock" in got["said"][1] or "not synchronised" in got["said"][1]), got


def test_no_service_can_read_another_ones_state(host):
    for uid in (SIGNER, BROKER, CONTROLLER):
        got = _says(host.python(uid, ATTEMPTS + f"""
for d in ("custody/signer", "custody/broker", "data/controller"):
    attempt(d, lambda: os.listdir({str(host.top)!r} + "/" + d))
attempt("provider key", lambda: open({str(host.top)!r} + "/custody/broker/key").read())
attempt("the controller's key", lambda: open({str(host.top)!r} + "/custody/controller/seal.key", "rb").read())
print(json.dumps(tried))
"""))
        own = {SIGNER: {"custody/signer"}, BROKER: {"custody/broker", "provider key"}, CONTROLLER: {"data/controller", "the controller's key"}}[uid]
        assert {k for k, v in got.items() if v == "WORKED"} == own and all(v == "WORKED" or v.startswith("PermissionError") for v in got.values()), got


def test_the_separation_is_real_here_but_for_the_ways_to_root(host):
    got = _says(host.runner("zones.root_ways = zones.lost_limits = lambda: []\nzones._writable = (lambda real: lambda p, what: real(p, what) if str(p).startswith(top) "
                            "else [])(zones._writable)\nzones._tree_writable = lambda *a: []\nprint(json.dumps(zones.separation_problems(top + '/zones.json')))"))
    # /tmp of this test is sticky but root's, as the custody directory is
    assert got == [], got


def test_the_controllers_docker_has_no_root_rights(host):
    if not host.rootless:
        pytest.skip("this computer lacks a program for Docker without root rights: its own daemon stood in")
    said = host.docker(CONTROLLER, "--context", "rootless", "info", "--format", S.ENGINE_ASKED)
    problems = S.engine_problems(said.stdout, str(host.state))
    assert [p for p in problems if "limits" not in p] == [], (said.stdout, said.stderr)       # the limits need systemd: setup_zones.py check
    root = host.docker(CONTROLLER, "--context", "rootless", "run", "--rm", "--user", "0:0", "-v", "/:/host:ro", RUNNER_IMAGE, "sh", "-c",
                       f"cat /host{host.top}/custody/broker/key; ls /host{host.top}/custody/signer; cat /host/etc/shadow")
    assert root.returncode != 0 and not root.stdout and root.stderr.count("Permission denied") == 3, root       # root there is only the controller


def test_the_service_opens_nothing_while_its_engine_keeps_no_limits(host):
    if not host.rootless or host.limits:
        pytest.skip("no engine here that starts containers without keeping their limits")
    ask = ("from asmh.core.api import AsmhError\ntry:\n    s = zones.ServiceSession('controller', {'project': None, 'harness_version': 'x'}, doc=doc)\n"
           "    s.close()\n    got = 'opened'\nexcept AsmhError as e:\n    got = f'{type(e).__name__}: {e}'\nprint(json.dumps(got))")
    assert host.docker(CONTROLLER, "context", "use", "rootless").returncode == 0
    try:
        assert re.search(r"Unavailable: .*OWNER: the Docker engine does not keep .*memory", _says(host.runner(ask)))
    finally:
        assert host.docker(CONTROLLER, "context", "use", "default").returncode == 0
    assert _says(host.runner(ask)) == "opened"                                             # and goes on once it does


def test_the_brokers_look_says_it_speaks_with_the_provider(host):
    got = _says(host.runner(f"from asmh.security.broker_zone import open_broker\nfrom asmh.security.gateway import Price\n"
                            f"s = open_broker(doc, reservation='reservation:look', project={project_of('reservation:look')!r}, budget_usd=1.0, look=True, protocol_review={signed_for('reservation:look')!r}, "
                            f"prices={{{MODEL!r}: Price(**{PRICE!r})}})\n"
                            "print(json.dumps([s.uid, s.answer['upstream']]))"))
    assert got == [BROKER, "api.anthropic.com:443"]


@pytest.mark.parametrize("service, request_", [("signer", {"project": None, "lifecycle": [OPS]}), ("controller", {"project": None, "harness_version": "x"})])
def test_another_user_than_the_runner_opens_no_session(host, service, request_):
    got = host.python(BROKER, f"from asmh.security import zones\nd = zones.deployment('{host.top}/zones.json')\n"
                              f"zones.ServiceSession({service!r}, {request_!r}, doc=d)")
    _, err = got.communicate(timeout=60)
    assert got.returncode and "opens no session here" in err
