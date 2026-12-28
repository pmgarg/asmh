"""CR-0130 and CR-0137, both PROPOSED (these tests count for no acceptance before the owner approves them): the users of the build service and of the deployer
that the owner's setup makes (tools/setup_zones.py release-accounts), and the helper by which the verification controller sees staging.

The privileged steps run only on the owner's computer; here they are printed or noted. Real: the files that are written, and two operating system users
at both ends of the way to staging (where this runs as root)."""
from __future__ import annotations

import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.release import database_route
from asmh.release.staging_access import StagingDesk
from asmh.release.targets import ADDRESS
from asmh.security import zones
from tests.dev import release_world as W
from tests.dev.as_root import needs_root
from tests.dev.test_setup_zones import DRY, SCRIPT, S, document

PRJ = "prj_01J00000000000000000000001"
REPOSITORY = "https://github.com/owner/shop"
IDS = {S.CONTROLLER: 63001, "asmh-builder": 63002, "asmh-deployer": 63003}


@pytest.fixture
def computer(tmp_path, monkeypatch):
    """A deployment that is installed, on a computer whose accounts have these ids; each step is noted, files are really written."""
    ran = []

    class Steps(S.Steps):
        def run(self, *argv, **_kw):
            ran.append(" ".join(map(str, argv)))

    def account(n):
        if n not in IDS:
            raise KeyError(n)
        return pwd.struct_passwd((n, "x", IDS[n], IDS[n], "", "/", ""))
    monkeypatch.setattr(S, "pwd", SimpleNamespace(struct_passwd=pwd.struct_passwd, getpwnam=account, getpwuid=pwd.getpwuid))
    for name in ("ETC", "UNITS", "USER_UNITS", "BASE", "RUN"):
        (tmp_path / name).mkdir()
        monkeypatch.setattr(S, name, tmp_path / name)
    monkeypatch.setattr(S, "head", lambda: "c" * 40)
    monkeypatch.setattr(S, "STAMP", tmp_path / "stamp")
    (tmp_path / "stamp").write_text("c" * 40)
    file = tmp_path / "ETC/zones.json"
    was = S.document(1000, tmp_path / "custody", tmp_path / "data", total_usd=20.0, max_run_usd=5.0, owners=[], reviewers=[], commit="c" * 40)
    file.write_text(json.dumps(was))
    return SimpleNamespace(make=lambda *projects, **kw: S.release_accounts(SimpleNamespace(**{
        "project": list(projects), "source": [REPOSITORY] * len(projects), "branch": "main", **kw}), Steps(dry=False)), steps=lambda: Steps(dry=False), ran=ran, at=tmp_path,
                           was=was, doc=lambda: json.loads(file.read_text()))


def test_each_account_has_its_own_folder_and_docker_and_the_way_leads_to_the_deployer(computer):
    computer.make(PRJ)
    doc, data = computer.doc(), computer.at / "data"
    assert {n: doc[n]["user"] for n in S.ACCOUNTS} == S.ACCOUNTS and zones.deployment(computer.at / "ETC/zones.json") == doc
    for name, user in S.ACCOUNTS.items():
        assert f"install -d -m 0700 -o {user} -g {user} {data / user} {data / user / 'tmp'}" in computer.ran
        unit = (computer.at / "USER_UNITS" / f"{user}-docker.service").read_text()
        assert f"ConditionUser={user}\n" in unit and f"--data-root {data / user}/docker\n" in unit and "dockerd-rootless.sh" in unit
        assert any(r.startswith(f"runuser -u {user} ") and r.endswith("tools/build_runner_image.sh") for r in computer.ran)
    way, said = doc["controller"]["staging"][PRJ], json.loads((computer.at / f"ETC/staging-{PRJ}.json").read_text())
    assert way == {"socket": said["socket"], "uid": IDS["asmh-deployer"]} and said["controller_uid"] == IDS[S.CONTROLLER] and len(said["socket"]) - len(str(computer.at)) < 100
    assert said["root"].startswith(str(data / "asmh-deployer") + "/") and said["project_id"] == PRJ
    unit = (computer.at / f"UNITS/asmh-staging-{PRJ}.service").read_text()
    assert "User=asmh-deployer\n" in unit and f"ReadWritePaths={data / 'asmh-deployer'}\n" in unit and "asmh.release.staging_access" in unit
    assert Path(said["socket"]).parent.name in unit                            # systemd makes the folder of the socket
    deploys, told = doc["deployer"]["projects"][PRJ], json.loads((computer.at / f"ETC/deploy-{PRJ}.json").read_text())
    assert deploys == {"socket": told["socket"], "uid": IDS["asmh-deployer"]} and told["plane_uid"] == doc["runner_uid"] and told["register"] == doc["signer"]["register"]
    assert (told["root"], told["project_id"]) == (said["root"], PRJ) and told["socket"] != said["socket"]        # one target, two ways to it
    unit = (computer.at / f"UNITS/asmh-deploy-{PRJ}.service").read_text()
    assert "User=asmh-deployer\n" in unit and "asmh.release.deploy_service" in unit and "IPAddressDeny=any\n" in unit
    builder = doc["builder"]
    assert builder["projects"] == {PRJ: {"source": REPOSITORY, "branch": "main"}} and builder["builder_id"] == W.BUILDER_ID
    unit = (computer.at / "UNITS/asmh-builder.service").read_text()
    assert "User=asmh-builder\n" in unit and f"--deployment {computer.at}/ETC/zones.json\n" in unit and Path(builder["socket"]).parent.name == "asmh-builder" and "IPAddressDeny=any\n" in unit
    unit = (computer.at / "UNITS/asmh-builder-database.service").read_text()
    assert "User=asmh-builder\n" in unit and f"ASMH_VULN_DB={builder['database']} " in unit and unit.count("Type=oneshot") == 1 and "Restart=" not in unit
    # CR-0130: what fetches the database reaches one address; only the way itself reaches the network, under a user without a name, let in by root's word
    word, at = computer.at / "ETC" / database_route.CREDENTIAL, f"{database_route.ADDRESS}:{database_route.PORT}"
    assert "IPAddressDeny=any\n" in unit and re.findall("IPAddressAllow=(.*)", unit) == [database_route.ADDRESS] and f"{database_route.VARIABLE}={at}\n" in unit
    assert f"LoadCredential={database_route.CREDENTIAL}:{word}\n" in unit and word.stat().st_mode & 0o777 == 0o600 and len(word.read_text()) > 32
    way = (computer.at / "UNITS/asmh-registry-route.service").read_text()
    assert "DynamicUser=yes\n" in way and "-m asmh.release.database_route\n" in way and f"LoadCredential={database_route.CREDENTIAL}:{word}\n" in way and "User=asmh" not in way
    reach = {p.name for p in (computer.at / "UNITS").glob("*.service") if "IPAddressDeny=any\n" not in p.read_text()}
    assert reach == {"asmh-registry-route.service"} and word.read_text() not in unit + way + json.dumps(doc)
    # CR-0137: the verification controller speaks with one address, and the doors of staging and production are not there
    assert re.findall("IPAddress.*", S.unit("controller", doc)) == ["IPAddressDeny=any", "IPAddressAllow=127.0.0.1 ::1"] and ADDRESS not in ("127.0.0.1", "::1")
    order = [computer.ran.index(x) for x in ("systemctl restart asmh-signer.service", "systemctl restart asmh-registry-route.service", "systemctl start asmh-builder-database.service",
                                             f"systemctl restart asmh-builder.service asmh-registry-route.service asmh-staging-{PRJ}.service asmh-deploy-{PRJ}.service")]
    assert order == sorted(order)                                              # the signer knows the builder before the builder asks it
    kept = {k: v for k, v in doc.items() if k not in S.ACCOUNTS}
    kept["controller"] = {k: v for k, v in kept["controller"].items() if k != "staging"}
    assert kept == computer.was                                                # what phases 1 and 2 installed is as it was


def test_an_install_and_a_repeated_command_keep_the_accounts_and_every_way(computer):
    computer.make(PRJ)
    other = PRJ[:-1] + "2"
    computer.make(other)
    doc = computer.doc()
    assert set(doc["controller"]["staging"]) == set(doc["builder"]["projects"]) == set(doc["deployer"]["projects"]) == {PRJ, other}
    assert computer.ran.count("systemctl restart asmh-signer.service") == 1    # only when it did not know the builder yet
    S.keep_the_owners_words(fresh := document())
    assert fresh["controller"]["staging"] == computer.doc()["controller"]["staging"] and all(fresh[n] == computer.doc()[n] for n in S.ACCOUNTS)


def test_start_and_stop_take_the_accounts_along_only_where_they_are(computer):
    S.accounts(computer.steps(), start=True), S.accounts(computer.steps(), start=False)
    assert computer.ran == []                                                  # a computer of phases 1 and 2
    computer.make(PRJ)
    computer.ran.clear()
    S.accounts(computer.steps(), start=True)
    assert computer.ran[-1] == f"systemctl restart asmh-builder.service asmh-registry-route.service asmh-staging-{PRJ}.service asmh-deploy-{PRJ}.service" and "systemctl restart user@63003.service" in computer.ran
    computer.ran.clear()
    S.accounts(computer.steps(), start=False)
    assert computer.ran == [f"systemctl stop asmh-builder.service asmh-registry-route.service asmh-staging-{PRJ}.service asmh-deploy-{PRJ}.service", "systemctl stop user@63002.service", "systemctl stop user@63003.service"]


def test_the_check_names_what_is_not_as_it_was_made(computer, monkeypatch):
    says = {}

    def child(argv, **_kw):
        argv = list(map(str, argv))
        user = argv[2] if argv[0] == "runuser" else argv[-1]
        out = f"[name=rootless]|{computer.at}/data/{user}/docker|true|true|true" if argv[0] == "runuser" else user if argv[0] == "id" else ""
        return subprocess.CompletedProcess(argv, *says.get((argv[0], user), (0, out)), "")
    monkeypatch.setattr(S, "child", child)
    assert S.account_problems(computer.doc()) == []                            # no account was made: nothing to say
    computer.make(PRJ)
    monkeypatch.setitem(IDS, "asmh-builder", 63002)
    real = os.lstat
    owner = {f"{computer.at}/data/asmh-builder": (63002, 0o40700), f"{computer.at}/data/asmh-deployer": (63003, 0o40700)}
    monkeypatch.setattr(S.os, "lstat", lambda p, **kw: SimpleNamespace(st_uid=owner[str(p)][0], st_mode=owner[str(p)][1]) if str(p) in owner else real(p, **kw))
    assert S.account_problems(computer.doc()) == []

    def said(why):
        got = S.account_problems(computer.doc())
        return len(got) == 1 and why in got[0]
    for uid, mode in ((63002, 0o40750), (1000, 0o40700)):
        owner[f"{computer.at}/data/asmh-builder"] = (uid, mode)
        assert said("is not asmh-builder's alone")
    owner[f"{computer.at}/data/asmh-builder"] = (63002, 0o40700)
    for key, answer, why in ((("id", "asmh-deployer"), (0, "asmh-deployer docker"), "in the groups asmh-deployer docker"),
                             (("runuser", "asmh-deployer"), (1, ""), "asmh-deployer's Docker does not answer"),
                             (("runuser", "asmh-builder"), (0, "[]|/var/lib/docker|true|true|true"), "asmh-builder's Docker"),
                             *((("systemctl", u), (3, ""), f"{u} does not run") for u in (
                                 f"asmh-staging-{PRJ}.service", f"asmh-deploy-{PRJ}.service", "asmh-builder.service", "asmh-registry-route.service", "asmh-builder-database.timer"))):
        says[key] = answer
        got = S.account_problems(computer.doc())
        assert got and all(why in g for g in got), got
        says.clear()
    monkeypatch.setitem(IDS, "asmh-deployer", IDS[S.CONTROLLER])               # one user for both ends of the way
    owner[f"{computer.at}/data/asmh-deployer"] = (IDS[S.CONTROLLER], 0o40700)
    assert said("asmh-deployer is not a user of its own")
    monkeypatch.delitem(IDS, "asmh-deployer")
    assert said("give the command again")


@pytest.mark.parametrize("project", ["prj_x", "../../etc/passwd", PRJ + "\nUser=root", PRJ + " x"])
def test_a_project_id_that_is_none_is_refused_before_anything_is_done(computer, project):
    with pytest.raises(S.Refused, match="is no project id"):
        computer.make(PRJ, project)
    assert computer.ran == [] and computer.doc() == computer.was


@pytest.mark.parametrize("kw", [{"source": []}, {"source": [REPOSITORY, REPOSITORY]}, {"source": ["file:///etc"]}, {"source": [REPOSITORY + "\nx"]}, {"branch": "--all"},
                                {"branch": "main\n"}])
def test_a_project_without_a_proper_address_of_its_repository_is_refused(computer, kw):
    with pytest.raises(S.Refused):
        computer.make(PRJ, **kw)
    assert computer.ran == [] and computer.doc() == computer.was


def test_a_folder_of_somebody_else_is_not_taken_over(computer):
    (computer.at / "data/asmh-builder").mkdir(parents=True)
    with pytest.raises(S.Refused, match="exists and is not asmh-builder's"):
        computer.make()
    assert computer.doc() == computer.was


def test_a_dry_run_changes_nothing():
    r = subprocess.run([sys.executable, SCRIPT, "release-accounts", "--project", PRJ, "--source", REPOSITORY, "--dry-run"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "useradd --system" in r.stdout and "NOT YET" not in r.stdout, r.stderr
    assert all(line.startswith(("[dry-run]", "    ")) for line in r.stdout.splitlines())
    plain = subprocess.run([sys.executable, SCRIPT, *DRY], capture_output=True, text=True, timeout=60).stdout
    assert "asmh-builder" not in plain and "asmh-deployer" not in plain        # an install makes none of it unasked


@needs_root
def test_only_the_controllers_user_is_answered_on_the_way_to_staging():
    """Two real users at the two ends, by the kernel's word."""
    ask = "import socket,sys\ns=socket.socket(socket.AF_UNIX)\ns.connect(sys.argv[1])\ntry: s.sendall(b'{\"call\": \"running\"}\\n')\nexcept OSError: pass  # refused before it was read\nprint(s.makefile('rb').readline().decode())"
    with tempfile.TemporaryDirectory(prefix="ra-", dir="/tmp") as d:
        os.chmod(d, 0o755)
        desk = StagingDesk(SimpleNamespace(running=lambda _environment: ()), d + "/s", controller_uid=IDS[S.CONTROLLER])
        try:
            def answer(uid):
                r = subprocess.run(["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups", "/usr/bin/python3", "-I", "-c", ask, d + "/s"], capture_output=True, text=True, cwd="/",
                                   timeout=60)
                assert r.returncode == 0, r.stderr
                return json.loads(r.stdout)
            assert answer(IDS[S.CONTROLLER]) == {"said": [], "size": 0}
            for other in (1000, IDS["asmh-builder"], 0):
                assert answer(other)["refused"]["error"] == "PolicyDenied"
        finally:
            desk.close()
