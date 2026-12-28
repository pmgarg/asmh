"""CR-0137 (PROPOSED: counts for no acceptance before the owner approves it). AT-FR-RL-06, AT-FR-RL-07 with the users of a protected installation: the
deployer with the staging helper, the verification controller's service and the control plane are processes of three users (S4.2.2; asmh/release/staging_access.py).

Real: the users and the kernel's word about them, the helper as its own program, the services as their unit files start them, the containers of staging and
production, really built and signed release files. As in test_zones_users.py the users exist only in a mount namespace of this test's own; it needs root.
STAND-IN: the builder's signer is one of its own (CR-0130 is not set up), so the service is started with that signer's published keys. The deployer's account is
made here, because tools/setup_zones.py makes none yet. Where this computer has no Docker without root rights, the controller and the deployer
share the computer's own; that the controller cannot use the deployer's engine is then NOT shown, and the test says so.

Probed by the control plane's user: asking the helper itself, reading and changing the copy, the state and the files of the deployment, the engine, the
configuration, the helper's process and socket, and answering in the helper's place. By the controller's user: everything but the helper's calls."""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys

import pytest

from asmh.release.api import DATA_CHECKS
from tests.dev import signed_approvals as SA
from tests.dev import test_zones_users as U
from tests.dev.release_world import needs_build
from tests.dev.test_controller_release_data import SALES, built  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ
from tests.dev.test_zones_users import ATTEMPTS, CONTROLLER, PRELUDE, RUNNER, _root, _says, host  # noqa: F401 (fixture)
from tests.dev.zone_services import RESERVATION, under_protocol

DEPLOYER = 64105
REQ = "req_01J00000000000000000000001"
ALL = ("rollback_rehearsal", *DATA_CHECKS, "DAT-1")
pytestmark = U.pytestmark

# what the deployer does before the checks: the first release serves production with three sales, its copy is laid down, the second one goes to staging
DEPLOYS = """
from pathlib import Path
from asmh.release.api import ContainerTarget, Revision, lay_down
target = ContainerTarget(Path(ROOT_), PRJ, file=lambda d: open(PUB + "/" + d[7:], "rb").read())
def rev(name): return Revision("int_" + name, "rel_" + name, (FILES[name],), 100)
"""
# what the control plane does: it has the approvals shown, and asks for the data checks
ASKS = """
import base64, tempfile
from asmh.core.api import AsmhError, record_digest
from asmh.thread.api import EvidenceStore
from asmh.verify.api import RemotePublisher
from asmh.verify.controller_phase2 import recorders
from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
from tests.dev import protected_composition as PC
from tests.dev.zone_services import BUNDLE
z = PC.SignerZone(project=PRJ, operations=OPS)
c = PC.ControllerZone(project=PRJ, signer=z, harness_version="0.1.0", **SCOPE)
c.service.ask("approve_requirements", packet=SHOWN["packet"], signed=SHOWN["signed"], derived=[])
c.service.ask("approve_design", compilation=SHOWN["design"])
pinned = record_digest(environment_identity(c.service.executor, DEFAULT_LOCKFILE, lambda: {**verification_config("0.1.0"), **recorders(2)}))
kept = EvidenceStore(zones.Path(tempfile.mkdtemp(prefix="asks-")) / "evidence.sqlite", z.verifier, project_id=PRJ)
publisher = RemotePublisher(c.service, kept, PRJ, lambda: "2026-12-28T00:00:00.000Z", BUNDLE, "0.1.0", phase=2)
def handed(name):
    m, provenance = MADE[name]
    return {"manifest": m, "file": open(PUB + "/" + m["artifacts"][0]["digest"][7:], "rb").read(), "provenance": provenance}
def ask(name):
    m = MADE[name][0]
    got = publisher.publish_gate(gate="RELEASE_DATA", repo=REPO, commit=m["source_commit"], other=m["source_commit"], tree=m["source_tree"], task="", environment_digest=pinned,
                                 native=None, about={**handed(name), "previous": handed("first"), "datasets": SALES, "evidence": []})
    records = [kept.get(i) for i in got["evidence"]]
    return {"outcomes": got["outcomes"], "said": [r["result"]["details"] for r in records], "by": sorted({r["verifier"]["identity"] for r in records})}
"""


@pytest.fixture(scope="module", autouse=True)
def deployer():
    """The fifth account of the namespace, before `host` makes it."""
    U.USERS["t-deployer"] = DEPLOYER
    yield
    del U.USERS["t-deployer"]


@pytest.fixture(scope="module")
def world(host, built):  # noqa: F811
    top, pub = host.top, host.top / "pub"
    gid = os.stat("/run/docker.sock").st_gid

    def as_deployer(code, *args):
        argv = host.argv(DEPLOYER, sys.executable, "-B", *(args or ("-c", PRELUDE + code)), env={"PYTHONPATH": ":".join([str(U.ROOT), *(p for p in sys.path if p.endswith("site-packages"))])})
        at = next(i for i, x in enumerate(argv) if x.startswith(("--groups=", "--clear-groups")))
        argv[at] = "--groups=" + ",".join(map(str, [*U.GROUPS, gid]))
        return subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for d, mode, uid in (("pub", "0755", 0), ("data/deployer", "0700", DEPLOYER), ("run-d", "0755", DEPLOYER)):
        assert _root("install", "-d", "-m", mode, "-o", uid, "-g", uid, top / d).returncode == 0
    digests = {}
    for name, (m, data, _p) in built.made.items():
        digests[name] = m["artifacts"][0]["digest"]
        subprocess.run([*U.SUDO, "tee", str(pub / digests[name][7:])], input=data, stdout=subprocess.DEVNULL, check=True)
    assert _root("sh", "-c", f"cp -r {built.world.product.host} {pub}/repo && chown -R {RUNNER}:{RUNNER} {pub}/repo && cp {built.world.register} {pub}/register.json "
                             f"&& chmod 0644 {pub}/register.json").returncode == 0

    def configured(name, **over):
        doc = json.loads((top / "zones.json").read_text())
        doc["controller"]["staging"] = {PRJ: {"socket": f"{top}/run-d/s", "uid": DEPLOYER, **over}}
        if name != "zones.json":
            doc["signer"]["register"] = f"{pub}/register.json"
        _root("tee", top / name, input=json.dumps(doc))
        _root("chmod", "0644", top / name)
    host.configured = lambda **over: configured("zones-controller.json", **over)
    host.configured()
    # the service again, now with the published keys of the builder's signer
    _root("kill", host.pids["controller"])
    host.started[-1].wait(30)
    unit = U.S.unit("controller", json.loads((top / "zones.json").read_text()))
    env = dict(pair.split("=", 1) for line in re.findall(r"^Environment=(.*)$", unit, re.M) for pair in line.split())
    p = host.python(CONTROLLER, f"import asmh.verify.controller_service as m\nsys.exit(m.main(['--deployment', '{top}/zones-controller.json']))",
                    env={**env, "ASMH_TOOL_CACHE": f"{top}/bin"}, umask=re.search(r"^UMask=(.*)$", unit, re.M)[1])
    host.started.append(p)
    line = p.stdout.readline()
    assert line, p.stderr.read()
    host.pids["controller"] = json.loads(line)["pid"]

    names = f"ROOT_, PUB, PRJ, FILES = {str(top / 'data/deployer/target')!r}, {str(pub)!r}, {PRJ!r}, {digests!r}\n"
    host.deploys = lambda code: _says(as_deployer(names + DEPLOYS + code))
    host.deploys("""
target.apply("PRODUCTION", rev("first"))
target.ask("PRODUCTION", "rel_first", [{"path": "/add"}] * 3)
print(1)
""")
    _root("tee", pub / "way.json", input=json.dumps({"project_id": PRJ, "root": str(top / "data/deployer/target"), "socket": f"{top}/run-d/s", "controller_uid": CONTROLLER}))
    helper = as_deployer("", "-m", "asmh.release.staging_access", "--config", str(pub / "way.json"))
    host.started.append(helper)
    line = helper.stdout.readline()
    assert line, helper.stderr.read()
    host.pids["helper"] = json.loads(line)["pid"]
    packet = SA.packet(PRJ, SA.requirement(REQ))
    shown = {"packet": packet, "signed": SA.decision(packet), "design": SA.design(PRJ, {"TO-ADD": [f"{REQ}.AC1"], "TO-MUL": [f"{REQ}.AC2"]}, {REQ: 1})}
    said = {n: [m, p_] for n, (m, _f, p_) in built.made.items()}
    given = base64.b64encode(json.dumps([PRJ, under_protocol(RESERVATION), shown, said, SALES]).encode()).decode()
    host.asks = lambda code: _says(host.runner(f"import base64\nPRJ, SCOPE, SHOWN, MADE, SALES = json.loads(base64.b64decode({given!r}))\n"
                                               f"PUB, REPO = {str(pub)!r}, {str(pub / 'repo')!r}\n" + ASKS + code))
    yield host
    helper.terminate()
    host.deploys("target.remove()\nprint(1)\n")


def up(world, name):
    """The copy, then the release on staging; every time with a key of its own, because a key that is done changes nothing."""
    assert world.deploys(f"""
from asmh.core.api import new_id
target.clear("STAGING", new_id("int"))
lay_down(target, FILES[{name!r}])
target.apply("STAGING", Revision(new_id("int"), "rel_{name}", (FILES[{name!r}],), 100))
print(json.dumps([r.release_id for r in target.running("STAGING")]))
""") == [f"rel_{name}"]


@needs_build
def test_the_service_sees_staging_through_the_deployers_program_and_signs(world):
    """The honest release, and the one whose migration loses a record. Three users: who deploys, who checks and signs, who asks."""
    up(world, "good")
    got = world.asks("print(json.dumps(ask('good')))")
    assert got["outcomes"] == dict.fromkeys(ALL, "PASS") and got["by"] == ["asmh-verification-controller"], got
    up(world, "loses")
    got = world.asks("print(json.dumps(ask('loses')))")
    assert got["outcomes"]["reconciliation"] == got["outcomes"]["DAT-1"] == "FAIL" and "1 rows missing" in " ".join(got["said"]), got
    got = world.deploys("""
import stat
uids = {str(p): p.stat().st_uid for p in (Path(ROOT_).parent, Path(ROOT_) / "staging" / "backups" / "of-production.sqlite")}
print(json.dumps([sorted(set(uids.values())), json.loads(target.ask("PRODUCTION", "rel_first", [{"path": "/count"}])["answers"][0]["text"])["text"]]))
""")
    assert got == [[DEPLOYER], 3]


@needs_build
def test_the_control_planes_user_gets_at_nothing_of_the_way(world):
    """It neither reads the customers' copy nor changes what the service will see; and what answers in the helper's place is not believed."""
    up(world, "good")
    got = _says(world.runner(f"pid, PUB = {world.pids['helper']}, {str(world.top / 'pub')!r}\n" + ATTEMPTS + """
import signal, socket
from asmh.release.api import StagingDoor
d = top + "/data/deployer"
door = StagingDoor({"socket": top + "/run-d/s", "uid": DEPLOYER})
attempt("ask what runs", door.running)
attempt("ask for the copy", door.handed)
attempt("crash", lambda: door.crash("STAGING", "rel_good"))
attempt("list the target", lambda: os.listdir(d))
attempt("read the copy", lambda: open(d + "/target/staging/backups/of-production.sqlite", "rb").read())
attempt("change the state", lambda: open(d + "/target/staging/state.json", "w"))
attempt("move the target", lambda: os.rename(d, d + "-old"))
attempt("unlink the socket", lambda: os.unlink(top + "/run-d/s"))
attempt("the way's configuration", lambda: open(PUB + "/way.json", "w"))
attempt("the service's configuration", lambda: open(top + "/zones-controller.json", "w"))
attempt("stop the helper", lambda: os.kill(pid, signal.SIGKILL))
attempt("the helper's memory", lambda: open(f"/proc/{pid}/mem", "rb"))
attempt("the engine", lambda: socket.socket(socket.AF_UNIX).connect("/run/docker.sock"))
print(json.dumps(tried))
""".replace("DEPLOYER", str(DEPLOYER))))
    assert len(got) == 13 and all(v.startswith("PermissionError") for k, v in got.items() if k not in ("ask what runs", "ask for the copy", "crash")), got
    assert all(got[k].startswith(f"PolicyDenied: user {RUNNER} asks nothing") for k in ("ask what runs", "ask for the copy", "crash")), got
    # a stand-in of the control plane's user at a socket that the service is led to: the kernel names another user than the configuration
    fake = world.runner("""
import socket, tempfile
at = tempfile.mkdtemp(prefix="fake-"); os.chmod(at, 0o755)
s = socket.socket(socket.AF_UNIX); s.bind(at + "/s"); os.chmod(at + "/s", 0o666); s.listen(4)
print(json.dumps(at + "/s"), flush=True)
heard = []
conn, _who = s.accept()
heard.append(conn.recv(4096).decode())
print(json.dumps(heard), flush=True)
""")
    try:
        world.configured(socket=json.loads(fake.stdout.readline()))
        got = world.asks("print(json.dumps(ask('good')))")
        assert set(got["outcomes"].values()) == {"UNVERIFIABLE"} and f"user {RUNNER} answers for staging, not the deployer {DEPLOYER}" in " ".join(got["said"]), got
        assert json.loads(fake.communicate(timeout=30)[0]) == [""]               # and nothing was asked of it
    finally:
        world.configured()
        if fake.poll() is None:
            fake.kill()
    got = world.asks("print(json.dumps(ask('good')))")
    assert set(got["outcomes"].values()) == {"PASS"}, got


@needs_build
def test_the_controllers_user_has_the_calls_of_the_way_and_nothing_else_of_the_deployer(world):
    up(world, "good")
    got = _says(world.python(CONTROLLER, f"top, pid, FIRST = {str(world.top)!r}, {world.pids['helper']}, 'rel_first'\n" + ATTEMPTS + """
import signal, socket
from asmh.release.api import StagingDoor
d = top + "/data/deployer"
door = StagingDoor({"socket": top + "/run-d/s", "uid": DEPLOYER})
print([r.release_id for r in door.running()], door.handed()[0]["stored"])
attempt("production by its release", lambda: door.crash("STAGING", FIRST))
attempt("ask production by its release", lambda: door.ask("STAGING", FIRST, [{"path": "/add"}]))
attempt("list the target", lambda: os.listdir(d))
attempt("production's data", lambda: open(d + "/target/production/state.json").read())
attempt("change the state", lambda: open(d + "/target/staging/state.json", "w"))
attempt("stop the helper", lambda: os.kill(pid, signal.SIGKILL))
attempt("unlink the socket", lambda: os.unlink(top + "/run-d/s"))
attempt("the deployer's engine", lambda: socket.socket(socket.AF_UNIX).connect("/run/docker.sock"))
print(json.dumps({**tried, "seen": [[r.release_id, r.percent] for r in door.running()]}))
""".replace("DEPLOYER", str(DEPLOYER))))
    assert got.pop("seen") == [["rel_good", 100]]
    engine = got.pop("the deployer's engine")
    assert engine.startswith("PermissionError") if world.limits else engine == "WORKED"          # WORKED: the shared engine of this computer, NOT the separation
    assert len(got) == 7 and all(v.startswith("Unavailable" if "production by" in k else "PermissionError") for k, v in got.items()), got


def test_the_deployers_user_reads_nothing_of_the_controller_or_the_signer(world):
    """No protected test, no credential and no signing key lies where the account that runs the products can read it, and neither service answers it as somebody else."""
    got = world.deploys(f"top, pids = {str(world.top)!r}, {({k: world.pids[k] for k in ('controller', 'signer')})!r}\n" + ATTEMPTS + """
import os
from asmh.security import zones
from asmh.security.api import ServiceSession
doc = json.load(open(top + "/zones.json"))
for d in ("data/controller", "custody/controller", "custody/signer", "custody/broker"):
    attempt(d, lambda: os.listdir(top + "/" + d))
attempt("the controller's key", lambda: open(top + "/custody/controller/seal.key", "rb").read())
for who, pid in pids.items():
    attempt("memory of " + who, lambda: open(f"/proc/{pid}/mem", "rb"))
attempt("a session with the signer", lambda: ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=doc))
attempt("a session with the controller", lambda: ServiceSession("controller", {"project": PRJ, "harness_version": "0.1.0"}, doc=doc))
print(json.dumps(tried))
""")
    refused = {k: v for k, v in got.items() if v.startswith(("PermissionError", "PolicyDenied"))}
    assert len(got) == 9 and refused == got, got
