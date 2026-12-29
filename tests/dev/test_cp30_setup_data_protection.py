"""Checkpoint 30 D6, Setup A (owner decision list 2026-12-23; NFR-PR-01..04, NFR-PR-07): the owner's runner setup
script tools/setup_data_protection.sh, its non-privileged parts only. cryptsetup is never run here (dry-run and
argument handling only; `setup`/`open` stop before any change without an interactive terminal), no real key or
passphrase exists in this test.

* the config it writes is exactly the format the production loader reads (asmh.evals.deployment
  data_protection_config_problems: no problem once the owner's custodian key exists);
* a passphrase or key is never accepted as an argument (and never echoed back);
* setup/open need an interactive terminal (cryptsetup asks for the passphrase there) and a non-root runner user;
* dry-run prints the LUKS2 plan and changes nothing;
* verify uses the production encryption check: a directory that is not on dm-crypt fails it."""
from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.interfaces.ids import new_id
from asmh.evals import deployment as D

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "setup_data_protection.sh"


def _user() -> str:
    me = pwd.getpwuid(os.getuid()).pw_name
    return "nobody" if me == "root" else me


def _sh(*args, cwd=None):
    return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                          timeout=60, cwd=cwd)


def _common(tmp: Path, *extra):
    return ["--base", str(tmp / "base"), "--containers", str(tmp / "containers"), "--user", _user(),
            "--config", str(tmp / "cfg" / "data-protection.json"), "--python", sys.executable, *extra]


def test_print_config_is_the_format_the_production_loader_reads(tmp_path):
    ops = new_id("prj")
    r = _sh("print-config", *_common(tmp_path, "--operations-project", ops))
    assert r.returncode == 0, r.stderr
    doc = json.loads(r.stdout)
    cfg = tmp_path / "etc" / "data-protection.json"
    cfg.parent.mkdir()
    cfg.write_text(r.stdout)
    # the two keys are not there yet: the loader names exactly them, nothing else
    _, problems = D.data_protection_config_problems(cfg, checkout=ROOT)
    assert [n in p and "does not exist" in p for n, p in zip((D.KEY_FILE, D.MASTER_KEY_FILE), problems, strict=True)] == [True] * 2, problems
    for name in (D.KEY_FILE, D.MASTER_KEY_FILE):
        key = Path(doc[name])
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_bytes(os.urandom(D.CUSTODIAN_KEY_BYTES))              # synthetic, this test only
        key.chmod(0o600)
    parsed, problems = D.data_protection_config_problems(cfg, checkout=ROOT)
    assert problems == [] and parsed == doc, problems
    assert set(doc) == {"format", D.OPERATIONS_PROJECT, D.KEY_FILE, D.MASTER_KEY_FILE, *D.PATH_KEYS}
    assert doc["format"] == D.DATA_PROTECTION_FORMAT and doc[D.OPERATIONS_PROJECT] == ops
    # two volumes: the custodian target and key on the custody volume, never under the data volume
    data, custody = str(tmp_path / "base" / "data"), str(tmp_path / "base" / "custody")
    assert all(doc[k].startswith(data + "/") for k in D.PATH_KEYS if k != "kms_custody_root")
    assert doc["kms_custody_root"].startswith(custody + "/") and doc[D.KEY_FILE].startswith(custody + "/")
    assert doc[D.MASTER_KEY_FILE].startswith(custody + "/") and doc[D.MASTER_KEY_FILE] != doc[D.KEY_FILE]
    # without --operations-project a new id is made (and kept from an existing config file: idempotent)
    r2 = _sh("print-config", *_common(tmp_path))
    assert r2.returncode == 0 and json.loads(r2.stdout)[D.OPERATIONS_PROJECT].startswith("prj_"), r2.stderr
    (tmp_path / "cfg").mkdir()
    (tmp_path / "cfg" / "data-protection.json").write_text(json.dumps({**doc, "retention_days": {"*": {"SPEC": 9}}}))
    r3 = _sh("print-config", *_common(tmp_path))
    assert json.loads(r3.stdout) == {**doc, "retention_days": {"*": {"SPEC": 9}}}          # what the owner added stays


@pytest.mark.parametrize("args", [["--passphrase", "hunter2-xyz"], ["--passphrase=hunter2-xyz"],
                                  ["--password", "hunter2-xyz"], ["-p", "hunter2-xyz"], ["--key-file", "/tmp/k"],
                                  ["--key", "hunter2-xyz"], ["--secret=hunter2-xyz"], ["--master-key-file=/tmp/k"]])
def test_a_passphrase_or_key_argument_is_refused_and_never_echoed(tmp_path, args):
    for cmd in ("setup", "open", "print-config"):
        r = _sh(cmd, *args, *_common(tmp_path, "--dry-run"))
        assert r.returncode == 2 and "never given on the command line" in r.stderr, (cmd, args, r.stderr)
        assert "hunter2" not in r.stdout + r.stderr
    assert not (tmp_path / "base").exists() and not (tmp_path / "containers").exists()


def test_arguments_are_checked_before_anything_happens(tmp_path):
    bad = {("setup", "--unknown"): "unknown option", ("format-disk",): "unknown command",
           ("setup", "--user", "root"): "must not be root", ("setup", "--base", "relative/x"): "absolute path",
           ("setup", "--data-size", "lots"): "--data-size",
           ("print-config", "--operations-project", "prj_nope"): "prj_<26-char ULID>",
           ("setup", "--config", str(ROOT / "dp.json")): "outside the checkout",
           ("setup", "--base", str(ROOT / "vol")): "outside the checkout"}
    for args, why in bad.items():
        r = _sh(*args[:1], *_common(tmp_path), *args[1:])
        assert r.returncode == 2 and why in r.stderr, (args, r.stderr)
    assert _sh("--help").returncode == 0 and "verify" in _sh("--help").stdout


def test_setup_and_open_need_an_interactive_terminal_and_change_nothing_without_one(tmp_path):
    for cmd in ("setup", "open"):
        r = _sh(cmd, *_common(tmp_path))
        assert r.returncode == 2 and "interactive terminal" in r.stderr, r.stderr
    assert not (tmp_path / "base").exists() and not (tmp_path / "containers").exists()
    assert not (tmp_path / "cfg").exists()


def test_dry_run_prints_the_two_luks2_volumes_and_changes_nothing(tmp_path):
    r = _sh("setup", *_common(tmp_path, "--dry-run", "--operations-project", new_id("prj")))
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "== kernel " in out                                            # uname -r reported first
    for v in ("asmh-data", "asmh-custody"):
        assert f"[dry-run] cryptsetup luksFormat --type luks2 --verify-passphrase {tmp_path}/containers/{v}.luks" in out
        assert f"[dry-run] cryptsetup open --type luks2 {tmp_path}/containers/{v}.luks {v}" in out
    for name in ("kms-custodian.key", "kms-wrapping.key"):
        assert f"make no key: 'setup_zones.py wrapping-keys' makes {tmp_path}/base/custody/{name} for the signer's user" in out
    assert f"ASMH_DATA_PROTECTION_CONFIG={tmp_path}/cfg/data-protection.json" in out
    assert not (tmp_path / "base").exists() and not (tmp_path / "containers").exists()
    assert not (tmp_path / "cfg").exists()


def test_the_runners_docker_is_started_again_once_a_volume_was_mounted(tmp_path):
    """29 December 2026, run 52460172586: Docker had started before the volumes were open, did not see them, and refused every agent start."""
    for cmd in ("setup", "open"):
        out = _sh(cmd, *_common(tmp_path, "--dry-run")).stdout
        again = out.index(f"[dry-run] systemctl --user -M {_user()}@ restart docker.service")
        assert out.rindex("[dry-run] mount -o nodev,nosuid") < again, out
    part = SCRIPT.read_text()
    part = part[part.index("docker_sees_them() {"):part.index("own_passphrase() {")]
    stub = tmp_path / "systemctl"
    stub.write_text('#!/bin/sh\necho "$*" >> "$SAID"\ncase "$*" in *is-active*) exit "$ACTIVE";; *) exit "$AGAIN";; esac\n')
    stub.chmod(0o755)

    def after(mounted, active, again):
        said = tmp_path / "said"
        said.write_text("")
        r = subprocess.run(["bash", "-c", 'set -euo pipefail\nsay() { echo "$*"; }\ndie() { echo "$*" >&2; exit 1; }\n' + part + "\ndocker_sees_them"], capture_output=True,
                           text=True, env={"PATH": f"{tmp_path}:/usr/bin:/bin", "SAID": str(said), "DRY_RUN": "0", "RUN_USER": "r", "MOUNTED": mounted,
                                           "ACTIVE": active, "AGAIN": again})
        return r.returncode, "restart docker.service" in said.read_text(), r.stderr
    assert after("1", "0", "0") == (0, True, "")
    assert after("0", "0", "0") == (0, False, "") and after("1", "3", "0") == (0, False, "")       # nothing was mounted; no Docker runs
    code, _, why = after("1", "0", "1")
    assert code == 1 and "cannot see them" in why


def test_verify_fails_a_directory_that_is_not_on_dm_crypt(tmp_path):
    r = _sh("print-config", *_common(tmp_path, "--operations-project", new_id("prj")))
    doc = json.loads(r.stdout)
    for k in D.PATH_KEYS:
        Path(doc[k]).mkdir(parents=True, exist_ok=True, mode=0o700)
    key = Path(doc[D.KEY_FILE])
    key.write_bytes(os.urandom(D.CUSTODIAN_KEY_BYTES))
    key.chmod(0o600)
    cfg = tmp_path / "cfg" / "data-protection.json"
    cfg.parent.mkdir(mode=0o700)
    cfg.write_text(r.stdout)
    cfg.chmod(0o600)
    v = _sh("verify", "--config", str(cfg), "--python", sys.executable, "--user", _user())
    assert v.returncode == 1, v.stdout + v.stderr
    assert "VERIFY FAIL" in v.stdout and "not encrypted" in v.stdout and "data_root" in v.stdout
    cfg.chmod(0o644)
    v = _sh("verify", "--config", str(cfg), "--python", sys.executable, "--user", _user())
    assert "readable or writable by others" in v.stdout
    assert _sh("verify", "--config", str(tmp_path / "none.json"), "--user", _user()).returncode == 1


def test_the_script_never_traces_and_never_handles_the_passphrase_itself():
    text = SCRIPT.read_text()
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "set -x" not in code and "set +x" in code
    assert "read -s" not in code and "read -p" not in code and "--key-file" not in code.replace(
        "--key-file*", "")                                 # only in the refusal pattern
    assert "cryptsetup luksFormat --type luks2 --verify-passphrase" in code


def test_selftest_needs_a_terminal_and_dry_run_shows_a_throwaway_container_only(tmp_path):
    """selftest (owner's WSL2 runner: try dm-crypt before the real setup): without a terminal it is refused and
    changes nothing; its dry run names only a throwaway container in a temp folder, never the real volumes, and the
    script still never handles a passphrase (cryptsetup asks on the terminal)."""
    r = _sh("selftest", *_common(tmp_path))
    assert r.returncode == 2 and "interactive terminal" in r.stderr, r.stderr
    r = _sh("selftest", *_common(tmp_path, "--dry-run"))
    assert r.returncode == 0, r.stderr
    assert "mktemp -d /tmp/asmh-selftest." in r.stdout and "cryptsetup luksFormat --type luks2 --verify-passphrase" \
        in r.stdout and "cryptsetup close" in r.stdout
    assert "asmh-data" not in r.stdout and "asmh-custody" not in r.stdout
    assert not (tmp_path / "base").exists() and not (tmp_path / "containers").exists()
    assert not (tmp_path / "cfg").exists()


# Final review FR-17-1, FR-17-2, FR-17-3 (NFR-PR-01, NFR-PR-07). No dm-crypt here: a plain file stands for the unlocked device and cryptsetup is
# a stand-in that fails where the real one does; blkid, mkfs.ext4, e2fsck, debugfs and the script's own functions are the real ones.
VOLUME = """
sed -e "s#/dev/mapper#$W/mapper#g" -e 's/^main "\\$@"$//' "$SCRIPT" > "$W/s.sh"
source "$W/s.sh"; CMD=setup DRY_RUN=0 BASE="$W/base" CONTAINERS="$W/c" RUN_USER=root; mkdir -p "$W/mapper" "$W/c"
mount() { :; }; mountpoint() { return 1; }; chown() { :; }
install() { mkdir -p "${@: -1}"; }
cryptsetup() {
  local file="${@: -1}"
  case "$1" in
    isLuks) [ "$(head -c 4 "$file" | tr -d '\\0')" = LUKS ] ;;
    luksFormat) [ "${TYPED:-YES}" = YES ] || return 2; printf LUKS | dd of="$file" conv=notrunc status=none ;;
    open) [ "${TYPED:-YES}" = YES ] || return 2; truncate -s 200M "$W/mapper/$file" ;;
    close) rm -f "$W/mapper/$file" ;;
  esac
}
"""
needs_ext4 = pytest.mark.skipif(not all(map(shutil.which, ("mkfs.ext4", "blkid", "debugfs", "e2fsck"))), reason="needs e2fsprogs and util-linux")


def _volume(tmp: Path, code: str):
    return subprocess.run(["bash", "-c", VOLUME + code], capture_output=True, text=True, timeout=60,
                          env={**os.environ, "W": str(tmp), "SCRIPT": str(SCRIPT), "PATH": os.environ["PATH"] + ":/usr/sbin:/sbin"})


CREATE, OPEN_IT = 'create_volume v "$W/c/v.luks" 20M;', 'open_volume v "$W/c/v.luks" "$W/base/v";'


@needs_ext4
def test_no_command_makes_a_file_system_on_a_volume_that_exists(tmp_path):
    r = _volume(tmp_path, CREATE + OPEN_IT)
    assert r.returncode == 0, r.stderr
    dev = tmp_path / "mapper" / "v"
    (tmp_path / "evidence").write_text("the project's evidence")
    subprocess.run(["debugfs", "-w", "-R", f"write {tmp_path}/evidence evidence", str(dev)], check=True, capture_output=True)
    with dev.open("r+b") as f:                                           # an unclean stop: the primary superblock is lost
        f.seek(1024)
        f.write(bytes(1024))
    damaged = dev.read_bytes()
    for again in (OPEN_IT, CREATE + OPEN_IT):                            # `open` after a reboot, and `setup` once more
        r = _volume(tmp_path, again)
        assert r.returncode == 1 and "no file system can be read" in r.stderr and "e2fsck -b" in r.stderr, r.stderr
        assert dev.read_bytes() == damaged
    subprocess.run(["e2fsck", "-fy", "-b", "32768", str(dev)], capture_output=True)            # what the message says brings it back
    assert subprocess.run(["debugfs", "-R", "cat evidence", str(dev)], capture_output=True, text=True).stdout == "the project's evidence"
    assert _volume(tmp_path, OPEN_IT).returncode == 0


@needs_ext4
@pytest.mark.parametrize("stop", ["TYPED=yes; " + CREATE, "mkfs.ext4() { return 1; }; " + CREATE, "mv() { return 1; }; " + CREATE],
                         ids=["no passphrase", "before the file system", "before the name"])
def test_a_setup_that_was_broken_off_is_simply_run_again(tmp_path, stop):
    r = _volume(tmp_path, stop + "echo WENT ON")
    assert r.returncode != 0 and "WENT ON" not in r.stdout and not (tmp_path / "c" / "v.luks").exists()
    r = _volume(tmp_path, CREATE + OPEN_IT)
    assert r.returncode == 0 and [p.name for p in (tmp_path / "c").iterdir()] == ["v.luks"], r.stderr
    dev = tmp_path / "mapper" / "v"
    before = dev.read_bytes()
    assert _volume(tmp_path, CREATE + OPEN_IT).returncode == 0 and dev.read_bytes() == before             # and once more keeps it


@needs_ext4
def test_what_setup_did_not_make_is_left_alone_and_an_empty_leftover_is_named(tmp_path):
    at = tmp_path / "c" / "v.luks"
    at.parent.mkdir()
    for content, says in ((bytes(20 << 20), f"sudo rm {at}"), (b"x" * (20 << 20), "refusing to touch it")):
        at.write_bytes(content)                                          # the first one: what a setup before this fix left
        r = _volume(tmp_path, CREATE)
        assert r.returncode == 1 and says in r.stderr and at.read_bytes() == content, r.stderr
    at.unlink()
    (tmp_path / "mapper").mkdir(exist_ok=True)
    (tmp_path / "mapper" / "v").write_text("somebody's")
    r = _volume(tmp_path, CREATE)
    assert r.returncode == 1 and "is open, but its container" in r.stderr and (tmp_path / "mapper" / "v").read_text() == "somebody's"


@pytest.mark.parametrize("damage", [lambda t: t.replace('"retention_days"', ',"retention_days"'), lambda t: "", lambda t: "[]",
                                    lambda t: t.replace("prj_", "prx_"), lambda t: t.replace("operations_project", "operations_projekt")],
                         ids=["a comma too many", "empty", "a list", "no project id", "no project"])
def test_a_damaged_config_stops_the_script_and_is_never_replaced(tmp_path, damage):
    args = _common(tmp_path)
    doc = {**json.loads(_sh("print-config", *args).stdout), "retention_days": {"EVIDENCE_AUDIT": 3650}}
    at = tmp_path / "cfg" / "data-protection.json"
    at.parent.mkdir()
    at.write_text(damage(json.dumps(doc, indent=1)))
    before = at.read_text()
    for cmd in (["print-config", *args], ["setup", *args, "--dry-run"]):
        r = _sh(*cmd)
        assert r.returncode == 2 and str(at) in r.stderr and "nothing was changed" in r.stderr and "luksFormat" not in r.stdout, (r.stdout, r.stderr)
    assert at.read_text() == before
