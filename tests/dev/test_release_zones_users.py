"""CR-0130 and CR-0137 (both PROPOSED: these tests count for no acceptance before the owner approves them). AT-FR-RL-02, AT-FR-RL-03, AT-FR-RL-06 with the users of a
protected installation: the control plane, the signer, the verification controller, the build service and the deployer are programs of five users
(S4.1.1, S4.2.1; asmh/release/build_service.py, asmh/release/deploy_service.py).

Real: the users and the kernel's word about them, each service as its own program, one signer for all of them, releases that are built, signed and deployed, the
containers. As in test_zones_users.py the users exist only in a mount namespace of this test's own; it needs root.
NOT shown where this computer has no Docker without root rights: that the control plane's user cannot reach the builder's and the deployer's engines is shown,
that these two and the controller cannot use each other's is not, because they then share the computer's own.

Probed by the control plane's user: the builder's certificate at the signer, the folders, keys, files and configuration of both accounts, their processes and their
engine, a release file that nobody signed, a commit that nobody accepted, a request for the customers' data. By the builder's: deploying and signing as somebody else. By the deployer's: signing."""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys

import pytest

from asmh.release import scanners
from tests.dev import release_world as W
from tests.dev import signed_approvals as SA
from tests.dev import source_words
from tests.dev import test_zones_users as U
from tests.dev.release_files import data_statement
from tests.dev.test_controller_release_data import RUNTIME, SALES
from tests.dev.test_controller_service import PRJ
from tests.dev.test_staging_access_users import ALL, ASKS, REQ
from tests.dev.test_zones_users import ATTEMPTS, CONTROLLER, RUNNER, SIGNER, _root, _says, host  # noqa: F401 (fixture)
from tests.dev.zone_services import RESERVATION, under_protocol

DEPLOYER, BUILDER = 64105, 64106
pytestmark = U.pytestmark

# the control plane: it has the product's repository, asks for the build, hands the release to the deployer and asks the service what it sees
PLANE = """
from pathlib import Path
from asmh.release.api import BuildRecords, DeployDoor, Revision, zoned_build
from asmh.security.api import LiveKeyRegister
from tests.dev import deploy_orders, release_world as W
from tests.dev.release_files import STORING
from asmh.core.api import new_id
W.PROJECT = PRJ
at = Path(HOME_)
def keys():
    d = json.loads(Path(doc["signer"]["register"]).read_text())
    return d["keys"] if isinstance(d, dict) else d
records, store = BuildRecords(W.TRUST, LiveKeyRegister(keys), require_project_keys=True), W.ArtifactStore(at / "artifacts")
def builds(repository, install=None, proof=None):
    made = zoned_build(PRJ, deployment=lambda: doc, store=store, records=records, repository=repository, install=install)
    made.proof = proof and (lambda: proof)
    return made
def door(made, proofs, words=False):
    # `proofs`: {"release environment": the signed evidence that is handed over}
    refs, of = {m["artifacts"][0]["digest"]: p for m, p in made.values()}, {m["artifacts"][0]["digest"]: m for m, _p in made.values()}
    def order(environment, revision, operation):
        said = deploy_orders.order(of[revision.digests[0]], environment, revision, None, records={})
        said["evidence"] = proofs[revision.release_id.removeprefix("rel_") + " " + environment]
        if words:                                                 # the owner and the verification service sign outside of this user (_words)
            print("ASK " + json.dumps([said, environment, operation]), flush=True)
            said = json.loads(sys.stdin.readline())
        return said
    return DeployDoor(PRJ, doc["deployer"]["projects"][PRJ], file=store.get, provenance=lambda d: refs[d], order=order)
def rev(made, name, percent=100):
    return Revision(new_id("int"), "rel_" + name, (made[name][0]["artifacts"][0]["digest"],), percent)
"""


@pytest.fixture(scope="module", autouse=True)
def accounts():
    U.USERS.update({"t-deployer": DEPLOYER, "t-builder": BUILDER})
    yield
    for name in ("t-deployer", "t-builder"):
        del U.USERS[name]


@pytest.fixture(scope="module")
def world(host):  # noqa: F811
    top, gid = host.top, os.stat("/run/docker.sock").st_gid
    for d, mode, uid in (("data/deployer", "0700", DEPLOYER), ("run-d", "0755", DEPLOYER), ("run-dc", "0755", DEPLOYER), ("data/builder", "0700", BUILDER), ("run-w", "0755", BUILDER),
                         ("data/deployer/tmp", "0700", DEPLOYER), ("data/builder/tmp", "0700", BUILDER), ("plane", "0700", RUNNER), ("etc-asmh", "0755", 0)):
        assert _root("install", "-d", "-m", mode, "-o", uid, "-g", uid, top / d).returncode == 0
    for tool in (scanners.SYFT, scanners.TRIVY):
        _root("install", "-m", "0755", scanners.scanner(tool)[0], top / "bin")
    assert _root("sh", "-c", f"cp -r {scanners.database_root()} {top}/data/builder/vulnerabilities && chown -R {BUILDER}:{BUILDER} {top}/data/builder/vulnerabilities").returncode == 0
    target = {"project_id": PRJ, "root": f"{top}/data/deployer/targets/{PRJ}"}
    doc = json.loads((top / "zones.json").read_text())
    doc["controller"]["staging"] = {PRJ: {"socket": f"{top}/run-dc/s", "uid": DEPLOYER}}
    doc["builder"] = {"user": "t-builder", "state": f"{top}/data/builder", "socket": f"{top}/run-w/s", "builder_id": W.BUILDER_ID,
                      "database": f"{top}/data/builder/vulnerabilities", "projects": {PRJ: {"source": W.SOURCE_URI, "branch": "main"}}}
    doc["deployer"] = {"user": "t-deployer", "state": f"{top}/data/deployer", "projects": {PRJ: {"socket": f"{top}/run-d/s", "uid": DEPLOYER}}}
    for name, text in (("zones.json", doc), ("etc-asmh/deploy.json", {**target, "socket": f"{top}/run-d/s", "plane_uid": RUNNER, "register": doc["signer"]["register"], "deployment": f"{top}/zones.json"}),
                       ("etc-asmh/staging.json", {**target, "socket": f"{top}/run-dc/s", "controller_uid": CONTROLLER})):
        _root("tee", top / name, input=json.dumps(text))
        _root("chmod", "0644", top / name)

    def program(name, uid, module, *args, env=None, umask="0022"):
        """As the unit file starts it; the builder and the deployer with the group of this computer's Docker, where they have none of their own."""
        p = host.python(uid, f"import {module} as m\nsys.exit(m.main({[*map(str, args)]!r}))", env={"ASMH_TOOL_CACHE": f"{top}/bin", **(env or {})}, umask=umask)
        host.started.append(p)
        line = p.stdout.readline()
        assert line, p.stderr.read()
        host.pids[name] = json.loads(line)["pid"]
    # the signer reads at its start who the builder is: started again, as the setup does
    _root("kill", host.pids["signer"])
    host.started[-3].wait(30)
    text = U.S.unit("signer", doc)
    program("signer", SIGNER, "asmh.security.signer_deploy", "sessions", "--trust-policy", W.TRUST_FILE, "--deployment", top / "zones.json",
            umask=re.search(r"^UMask=(.*)$", text, re.M)[1])
    plain = host.argv

    def argv(uid, *a, **kw):
        out = plain(uid, *a, **kw)
        if uid in (DEPLOYER, BUILDER):
            at = next(i for i, x in enumerate(out) if x.startswith(("--groups=", "--clear-groups")))
            out[at] = "--groups=" + ",".join(map(str, [*U.GROUPS, gid]))
        return out
    host.argv = argv
    program("builder", BUILDER, "asmh.release.build_service", "--deployment", top / "zones.json", env={"TMPDIR": f"{top}/data/builder/tmp"})
    program("deployer", DEPLOYER, "asmh.release.deploy_service", "--config", top / "etc-asmh/deploy.json", env={"TMPDIR": f"{top}/data/deployer/tmp"})
    program("helper", DEPLOYER, "asmh.release.staging_access", "--config", top / "etc-asmh/staging.json", env={"TMPDIR": f"{top}/data/deployer/tmp"})
    packet = SA.packet(PRJ, SA.requirement(REQ))
    shown = {"packet": packet, "signed": SA.decision(packet), "design": SA.design(PRJ, {"TO-ADD": [f"{REQ}.AC1"], "TO-MUL": [f"{REQ}.AC2"]}, {REQ: 1})}
    given = base64.b64encode(json.dumps([PRJ, under_protocol(RESERVATION), shown, SALES, RUNTIME, f"{top}/plane"]).encode()).decode()
    names = f"import base64\nPRJ, SCOPE, SHOWN, SALES, RUNTIME, HOME_ = json.loads(base64.b64decode({given!r}))\nPUB, REPO, MADE = '', HOME_ + '/host.git', {{}}\n"
    host.plane = lambda code: _says(host.runner(names + PLANE + code))
    host.talks = lambda code: _words(host, host.runner(names + PLANE + code))
    host.asks = ASKS
    yield host
    # what the deployment left in the engine: by the deployer itself, as at the end of a project
    p = host.python(DEPLOYER, f"from pathlib import Path\nfrom asmh.release.api import ContainerTarget\nContainerTarget(Path({target['root']!r}), {PRJ!r}, file=None).remove()\nprint(1)")
    p.communicate(timeout=120)


def _words(host, p):  # noqa: F811
    """What the plane's program says at its end. Meanwhile each order that it shows gets the owner's signature, which is made here, and the verification service's
    answer, which that service's user signs (CR-0137)."""
    from tests.dev import deploy_orders
    for line in p.stdout:
        if not line.startswith("ASK "):
            break
        said, environment, operation = json.loads(line[4:])
        said["approval"] = deploy_orders.person(said, environment)
        said["standing"] = _says(host.python(CONTROLLER, f"top, PRJ, SAID = {str(host.top)!r}, {PRJ!r}, json.loads({json.dumps([said, environment, operation])!r})\n" + SIGNS + """
from tests.dev.deploy_orders import answer
out = answer(*SAID, producer)
session.close()
print(json.dumps(out))
"""))
        p.stdin.write(json.dumps(said) + "\n")
        p.stdin.flush()
    err = p.stderr.read()
    assert p.wait(60) == 0, err[-3000:]
    return json.loads(line)


# the program that signs for the verification service, as that service's user
SIGNS = """
from asmh.security import zones
from asmh.security.api import Credential, RemoteSigner, ServiceSession
from asmh.thread.api import EvidenceProducer
session = ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=zones.deployment(top + "/zones.json"))
a, who = session.answer, "asmh-verification-controller"
c = a["clients"][who]
producer = EvidenceProducer(RemoteSigner(tuple(a["address"]), credential=Credential(a["ca_pem"], c["cert"], c["key"]), server_name=a["server_name"], identity=who, project_id=PRJ))
"""


@pytest.fixture(scope="module")
def made(world):
    """Two releases of a storing shop, built and signed by the builder's program. The signer is a program of its own and holds version 3 of the trust policy, so
    each commit is a source baseline that the owner signs (outside the control plane); a third commit is one that nobody accepted."""
    commits = world.plane("""
import pickle
product, commits = W.Product(at), {}
for name, migrate in (("first", "SELECT 1"), ("good", "ALTER TABLE sale ADD COLUMN note TEXT"), ("unmerged", "SELECT 1")):
    commits[name] = product.commit(name, files={"shop/server.py": STORING.format(version=name, migrate=migrate)})
Path(at / "product.pickle").write_bytes(pickle.dumps(product))
print(json.dumps(commits))
""")
    said = {name: source_words.baseline(commits[name], n, project=PRJ) for n, name in enumerate(("first", "good"), 1)}
    # the service knows of no release of the project: it names a number, and the owner signs it (CR-0130)
    asks = world.plane(f"commits, said = json.loads({json.dumps([commits, said])!r})\n" + """
import pickle
from asmh.core.api import PolicyDenied
product = pickle.loads(Path(at / "product.pickle").read_bytes())
try:
    builds(product.host, product.install, said["first"]).build(product.composition(commits["first"], 3), RUNTIME)
    print("built", file=sys.stderr)
except PolicyDenied as e:
    print(json.dumps({"refused": str(e)}))
""")["refused"]
    assert "knows no earlier release" in asks
    said["first"]["history"] = source_words.begin(asks, said["first"]["trust"]["record"], project=PRJ)
    return world.plane(f"commits, said = json.loads({json.dumps([commits, said])!r})\n" + """
import pickle
from asmh.core.api import PolicyDenied
product, made = pickle.loads(Path(at / "product.pickle").read_bytes()), {}
def refused(name, proof, why):
    try:
        builds(product.host, product.install, proof).build(product.composition(commits[name], 3), RUNTIME)
    except PolicyDenied as e:
        assert why in str(e), e
    else:
        raise AssertionError("built " + name)
refused("unmerged", None, "was only named")
for n, name in enumerate(("first", "good"), 1):
    commit = commits[name]
    refused("unmerged", said[name], "not the baseline that the owner authorised")
    changed = json.loads(json.dumps(said[name]))
    changed["trust"]["record"]["source_baseline"] = commits["unmerged"]
    refused("unmerged", changed, "signature invalid")
    got = builds(product.host, product.install, said[name]).build(product.composition(commit, n), RUNTIME)
    a = got.artifacts[0]
    made[name] = ({"release_id": "rel_" + name, "project_id": PRJ, "source_commit": commit, "source_tree": got.source_tree, "changes_data": True,
                   "artifacts": [{"name": a.name, "digest": a.digest}]}, json.loads(store.get(a.provenance_ref)))
refused("first", said["first"], "version 2 of the owner")
print(json.dumps(made))
""")


@pytest.fixture(scope="module")
def proofs(world, made):
    """The evidence that each deployment needs, signed by the program that signs for the verification service, as that service's user. STAND-IN: nothing was
    checked for it (tests/dev/deploy_orders.py); that the service signs it only after its checks is test_release_with_service.py."""
    return _says(world.python(CONTROLLER, f"top, PRJ = {str(world.top)!r}, {PRJ!r}\nmade = json.loads({json.dumps(made)!r})\n" + SIGNS + """
from tests.dev.deploy_orders import proofs
sign, first, good = producer, made["first"][0], made["good"][0]
out = {name: [sign.produce(r) for r in proofs(m, where, before).values()] for name, m, where, before in (
    ("first PRODUCTION", first, "PRODUCTION", None), ("good STAGING", good, "STAGING", None), ("good PRODUCTION", good, "PRODUCTION", first["artifacts"][0]["digest"]))}
session.close()
print(json.dumps(out))
"""))


@W.needs_build
def test_five_users_take_a_release_from_its_commit_to_staging_and_the_service_signs_what_it_saw(world, made, proofs):
    given = f"made, proofs, ADMITTED = json.loads({json.dumps([made, proofs, data_statement(PRJ)])!r})\n"
    world.talks(given + """
target = door(made, proofs, words=True)
target.apply("PRODUCTION", rev(made, "first"))
target.ask("PRODUCTION", "rel_first", [{"path": "/add"}] * 3)
target.apply("STAGING", rev(made, "good"))
print("{}")
""")
    got = world.plane(given + world.asks.replace("def handed(name):\n    m, provenance = MADE[name]\n    return", (
        "def handed(name):\n    m, provenance = made[name]\n    return")).replace('open(PUB + "/" + m["artifacts"][0]["digest"][7:], "rb").read()', 'store.get(m["artifacts"][0]["digest"])')
        .replace("m = MADE[name][0]", "m = made[name][0]") + """
print(json.dumps(ask("good")))
""")
    got |= world.talks(given + """
target = door(made, proofs, words=True)
target.apply("PRODUCTION", rev(made, "good"))
print(json.dumps({"answer": sorted(target.ask("PRODUCTION", "rel_good", [{"path": "/count"}])["answers"][0]), "running": [[r.release_id, r.percent] for r in target.running("PRODUCTION")]}))
""")
    assert got["outcomes"] == dict.fromkeys(ALL, "PASS") and got["by"] == ["asmh-verification-controller"], got
    assert got["answer"] == ["code", "ms"] and got["running"] == [["rel_good", 100]]


@W.needs_build
def test_the_control_planes_user_neither_signs_as_the_builder_nor_touches_what_is_deployed(world, made, proofs):
    got = world.plane(f"(made, proofs), pids = json.loads({json.dumps([made, proofs])!r}), {world.pids!r}\n" + ATTEMPTS + """
import signal, socket, subprocess
from asmh.core.api import bytes_digest
from asmh.security.api import ServiceSession
b, d = doc["builder"]["state"], doc["deployer"]["state"]
data = b"nobody built this"
forged = DeployDoor(PRJ, doc["deployer"]["projects"][PRJ], file=lambda _d: data, provenance=lambda _d: made["good"][1], order=lambda *_a: {})
way, alone = door(made, proofs), door(made, {"good STAGING": [], "good PRODUCTION": proofs["good STAGING"]})
attempt("sign as the builder", lambda: ServiceSession("signer", {"build": PRJ}, doc=doc))
attempt("deploy what nobody signed", lambda: forged.apply("PRODUCTION", Revision("int_x", "rel_x", (bytes_digest(data),), 100)))
attempt("deploy on the builder's signature alone", lambda: alone.apply("STAGING", rev(made, "good")))
attempt("deploy without the person", lambda: door(made, proofs).apply("PRODUCTION", rev(made, "good")))
attempt("deploy to production what passed for staging", lambda: alone.apply("PRODUCTION", rev(made, "good")))
attempt("ask for the customers' data", lambda: way._ask("export", environment="PRODUCTION"))
attempt("ask the staging helper", lambda: DeployDoor(PRJ, doc["controller"]["staging"][PRJ], file=None, provenance=None, order=None).running("STAGING"))
for who, at_ in (("builder", b), ("deployer", d)):
    attempt("list " + who, lambda: os.listdir(at_))
    attempt("move " + who, lambda: os.rename(at_, at_ + "-old"))
    attempt("stop " + who, lambda: os.kill(pids[who], signal.SIGKILL))
    attempt("memory of " + who, lambda: open(f"/proc/{pids[who]}/mem", "rb"))
attempt("the builder's authority", lambda: open(b + "/ca/ca.key", "rb"))
attempt("a deployed file", lambda: open(f"{d}/targets/{PRJ}/production/state.json", "w"))
attempt("the deployer's configuration", lambda: open(top + "/etc-asmh/deploy.json", "w"))
attempt("root's file", lambda: open(top + "/zones.json", "w"))
attempt("the deployer's socket", lambda: os.unlink(top + "/run-d/s"))
attempt("the engine", lambda: socket.socket(socket.AF_UNIX).connect("/run/docker.sock"))
tried["still"] = [r.release_id for r in way.running("PRODUCTION")]
print(json.dumps(tried))
""")
    assert got.pop("still") and got.pop("sign as the builder").startswith("PolicyDenied") and got.pop("deploy what nobody signed").startswith("PolicyDenied")
    assert "a build signature alone orders no deployment" in got.pop("deploy on the builder's signature alone")
    assert "no person's signed approval of this deployment" in got.pop("deploy without the person")
    assert "signed APV-3 of this file is missing" in got.pop("deploy to production what passed for staging")
    assert got.pop("ask for the customers' data").startswith("ValidationError") and got.pop("ask the staging helper").startswith(f"PolicyDenied: user {RUNNER} asks nothing")
    assert len(got) == 14 and all(v.startswith("PermissionError") for v in got.values()), got


@W.needs_build
def test_the_builder_deploys_nothing_and_the_deployer_signs_nothing(world, made):
    top = world.top
    code = (f"top, PRJ = {str(top)!r}, {PRJ!r}\nfrom asmh.security import zones\nfrom asmh.security.api import ServiceSession\nfrom asmh.release.api import DeployDoor\n"
            "doc = zones.deployment(top + '/zones.json')\n" + ATTEMPTS + """
attempt("deploy", lambda: DeployDoor(PRJ, doc["deployer"]["projects"][PRJ], file=None, provenance=None, order=None).running("PRODUCTION"))
attempt("build", lambda: ServiceSession("signer", {"build": PRJ}, doc=doc).close())
attempt("evidence", lambda: ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=doc).close())
attempt("deletions", lambda: ServiceSession("signer", {"project": PRJ, "lifecycle": [PRJ]}, doc=doc).close())
attempt("a build session", lambda: ServiceSession("builder", {"project": PRJ}, doc=doc).close())
attempt("the other's folder", lambda: os.listdir(doc["deployer" if os.geteuid() == """ + str(BUILDER) + """ else "builder"]["state"]))
print(json.dumps(tried))
""")
    for uid, may in ((BUILDER, {"build"}), (DEPLOYER, set())):
        got = _says(world.python(uid, code))
        assert {n for n, v in got.items() if v == "WORKED"} == may, got
        assert all(v.startswith(("PolicyDenied", "PermissionError")) for n, v in got.items() if n not in may), got
