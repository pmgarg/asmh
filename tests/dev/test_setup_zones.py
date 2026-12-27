"""The owner's setup of signer and broker (tools/setup_zones.py): what it writes is what the services and the trials read. Its privileged
steps run only on the owner's computer; here they are printed."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import pwd
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from asmh.security import zones
from asmh.security.gateway import Price, price_table_digest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "setup_zones.py"
spec = importlib.util.spec_from_file_location("setup_zones", SCRIPT)
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
DRY = ["install", "--runner", "nobody", "--total-usd", "20", "--dry-run"]


def test_the_brokers_prices_are_the_trials_own():
    from tests.dev import kvm_real_model_trial as K
    got = S.prices()
    assert set(got) == set(K.PRICES)
    for m, p in got.items():
        mine = Price(*K.PRICES[m], **({"cache_read_factor": K.CACHE_READ[m]} if m in K.CACHE_READ else {}))
        assert price_table_digest(m, Price(**p)) == price_table_digest(m, mine)


def test_the_document_is_what_the_services_read(tmp_path):
    path = tmp_path / "zones.json"
    path.write_text(json.dumps(S.document(1000, Path("/srv/asmh/custody"), total_usd=20.0, max_run_usd=5.0, owners=[])))
    doc = zones.deployment(path)
    from tests.dev.zone_services import deployment
    fake = zones.deployment(deployment(tmp_path / "x"))
    assert {s: set(doc[s]) for s in zones.SERVICES} == {s: set(fake[s]) for s in zones.SERVICES} and set(doc) == set(fake)
    assert S.ETC / "zones.json" == zones.DEPLOYMENT and [doc[s]["user"] for s in zones.SERVICES] == list(zones.SERVICES.values())


def test_the_pinned_packages_are_the_locks():
    lock = {p["name"]: p for p in tomllib.loads((ROOT / "uv.lock").read_text())["package"]}
    want, todo = set(), [d["name"] for d in lock["asmh"]["dependencies"]]
    while todo:
        name = todo.pop()
        if name not in want:
            want.add(name)
            todo += [d["name"] for d in lock[name].get("dependencies", ())]
    listed, name = {}, None
    for line in (ROOT / "tools/zones-requirements.txt").read_text().splitlines():
        if line and line[0] not in " #":
            name, version = line.split(" ")[0].split("==")
            listed[name] = (version, set())
        elif "--hash=" in line:
            listed[name][1].add(line.strip(" \\").removeprefix("--hash="))
    assert set(listed) == want
    for name, (version, hashes) in listed.items():
        files = [*lock[name].get("wheels", ()), *([lock[name]["sdist"]] if "sdist" in lock[name] else [])]
        assert version == lock[name]["version"] and hashes and hashes <= {f["hash"] for f in files}, name


def test_the_broker_gets_the_owners_of_the_governance_branch_only(tmp_path):
    def git(*a):
        subprocess.run(["git", "-C", tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True)
    git("init", "-q")
    with pytest.raises(S.Refused, match="fetch origin"):
        S.owners(tmp_path)
    where = tmp_path / S.REGISTER
    where.parent.mkdir(parents=True)

    def governed(*entries):
        where.write_text(json.dumps({"entries": entries}))
        git("add", "-A")
        git("commit", "-qm", "x")
        git("update-ref", S.GOVERNANCE_REF, "HEAD")
    mine = {"role": "OWNER_APPROVER", "status": "ACTIVE", "identity": "o"}
    governed({**mine, "status": "REVOKED"}, {**mine, "role": "INDEPENDENT_VERIFIER"})
    with pytest.raises(S.Refused, match="no owner with a key in use"):
        S.owners(tmp_path)
    governed(mine, {**mine, "role": "INDEPENDENT_VERIFIER"})
    where.write_text(json.dumps({"entries": [{**mine, "identity": "of the checkout"}]}))
    assert S.owners(tmp_path) == [mine]


def test_a_dry_run_shows_every_step_and_changes_nothing():
    r = subprocess.run([sys.executable, SCRIPT, *DRY], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    for part in ("useradd --system", "--require-hashes", "chmod 1771", "-m 0700 -o asmh-signer", "User=asmh-broker", "NoNewPrivileges=yes", "daemon-reload"):
        assert part in r.stdout, part
    assert all(line.startswith(("[dry-run]", "    ")) for line in r.stdout.splitlines()), r.stdout


@pytest.mark.parametrize("argv, why", [(["install", "--runner", "root", "--total-usd", "1", "--max-run-usd", "1", "--dry-run"], "not root"),
                                       (["install", "--runner", "nobody", "--total-usd", "1", "--dry-run"], "not above"),
                                       (["install", "--runner", "no-such-user", "--total-usd", "9", "--dry-run"], "no user")])
def test_wrong_arguments_are_refused(argv, why):
    r = subprocess.run([sys.executable, SCRIPT, *argv], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and why in r.stderr


def test_code_that_somebody_else_can_change_is_not_installed(tmp_path):
    (tmp_path / "a").write_text("x")
    (tmp_path / "a").chmod(0o666)
    assert str(tmp_path / "a") in S.foreign_paths(tmp_path)
    if os.geteuid() == 0:
        (tmp_path / "a").chmod(0o644)
        assert str(tmp_path / "a") not in S.foreign_paths(tmp_path)


def test_the_key_goes_into_a_new_file_of_the_broker_alone(tmp_path):
    me, victim = pwd.getpwuid(os.geteuid()), tmp_path / "victim"
    victim.write_text("untouched")
    (tmp_path / "k.new").symlink_to(victim)
    (tmp_path / "k").symlink_to(victim)
    S.store_key(tmp_path / "k", "test-provider-key-0123456789", me)
    assert victim.read_text() == "untouched" and not (tmp_path / "k").is_symlink() and (tmp_path / "k").stat().st_mode & 0o777 == 0o600
    from asmh.security.secrets import file_secret
    assert file_secret(tmp_path / "k")() == "test-provider-key-0123456789"
    r = subprocess.run([sys.executable, SCRIPT, "key"], capture_output=True, text=True, input="sk-abc\n", timeout=60)
    assert r.returncode == 1 and "sk-abc" not in r.stdout + r.stderr


def test_the_builds_give_their_files_to_the_user_of_a_rootless_daemon():
    """Shown for real on Dec 27 2026: Docker 29.10 without root, same ext4 bytes, owned by the invoking user."""
    builds = [f for top in ("tools", "asmh", "evals") for f in (ROOT / top).rglob("*.sh") if "HOST_UID" in f.read_text()]
    assert {f.relative_to(ROOT).as_posix() for f in builds} >= {
        "tools/build_trial_rootfs.sh", "tools/build_runner_image.sh", "asmh/verify/images/product-vm/build.sh", "asmh/verify/images/browser/build.sh"}
    for f in builds:
        text = f.read_text()
        given_to = {w.replace("\\", "") for w in re.findall(r"\bchown (?:-R )?(\S+)", re.sub(r"for x in [^;]+;", "", text))}      # not a list of tools
        assert "*name=rootless*) owner=0" in text and given_to == {'"$HOST_UID"'}, (f.name, given_to)


@pytest.mark.parametrize(("said", "code", "root"), [("[name=seccomp,profile=builtin]", 0, 0), ("[name=seccomp name=rootless]", 0, "own"),
                                                    ("[]", 1, None), ("", 0, None)])
def test_the_verifier_asks_the_engine_who_a_containers_root_is(tmp_path, monkeypatch, said, code, root):
    from asmh.verify import service as SVC
    tool = tmp_path / "docker"
    tool.write_text(f"#!/bin/sh\n[ \"$1\" = info ] || exit 9\necho '{said}'\nexit {code}\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    if root is None:
        with pytest.raises(SVC.ExecutorUnavailable):
            SVC.container_root({"PATH": f"{tmp_path}:/usr/bin:/bin"})
    else:
        assert SVC.container_root({"PATH": f"{tmp_path}:/usr/bin:/bin"}) == (os.getuid() if root == "own" else root)


def test_only_the_containers_root_writes_a_report_that_counts(tmp_path):
    """The candidate side is another uid in both kinds of engine, so its report never counts."""
    from asmh.verify.service import _trusted_report
    (tmp_path / "res").mkdir(mode=0o755)
    report, me = tmp_path / "res" / "junit.xml", os.getuid()
    report.write_text("<testsuite/>")
    report.chmod(0o644)
    assert _trusted_report(tmp_path, me) == "<testsuite/>"
    assert _trusted_report(tmp_path, me + 1) is None and _trusted_report(tmp_path, me + 10001) is None
    report.chmod(0o666)
    assert _trusted_report(tmp_path, me) is None
