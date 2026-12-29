#!/usr/bin/env python3
"""Owner's setup of the signer, the broker and the verification controller as services under users of their own (HLD section 8; owner
decisions 12 and I of 2026-12-27).
Read tools/setup_zones.md first. The OWNER runs this with sudo on the paid computer; the builder never runs it and never sees the key.

  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py install --runner USER --total-usd N [--max-run-usd N] [--custody DIR] [--data DIR]
                                                            [--containers-only] [--dry-run]
      users asmh-signer, asmh-broker and asmh-verification-controller, their directories on the encrypted volumes, a Python of their own,
      /etc/asmh/zones.json, the systemd units; the controller's own Docker without root rights, and in it, built by the controller's user
      from this commit, the images and root file systems that candidates run in. Safe to repeat; run it again after every change of the
      checkout. Keys, books, logs and stores are kept. --containers-only: no microVMs, for a computer without /dev/kvm; a protected trial
      refuses that.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py key [--dry-run]
      asks for the provider's key on the terminal (not shown) and stores it for the broker alone.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py wrapping-keys [--config FILE] [--dry-run]
      once, while no trial runs, after tools/setup_data_protection.sh and before the copy of the keys: makes the two wrapping keys of data
      protection, for the signer alone; keys that the runner's user made are replaced. Again after `recover-keys`. FILE: the
      runner's data-protection file, when it is not at its usual place.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py start | stop [--dry-run]
      start after each boot, once the encrypted volumes are open; stop before they are closed.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py revoke (--key-id KEY | --reservation RESERVATION) --reason TEXT [--dry-run]
      ends what you approved, at once and for good: the broker sends no further call. KEY: a key of yours or of a verifier; nothing is sent for
      anybody until the updated reviewer register is installed (tools/setup_zones.md, "Revoke"). Needs no new commit and no restart.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py withdraw (--approval ID | --evidence ID) --reason TEXT [--dry-run]
      CR-0137 and CR-0130, both PROPOSED: takes back your approval of a deployment, or a record of evidence, on this computer, at once and for good. The deployer and
      the build service look here before each deployment and each signature, and the control plane cannot hold it back. Needs no commit and no restart.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py release-accounts --project PROJECT --source URL [--branch main] [--dry-run]
      CR-0130 and CR-0137, both PROPOSED: give it after you approved them. Users asmh-builder (makes and signs releases) and asmh-deployer (holds the
      containers of staging and production), each with a directory and a Docker without root rights of its own, and their programs: the build service, and
      for PROJECT the deployments and the small helper by which the verification controller sees its staging environment, and nothing else. After `install`,
      while no trial runs; safe to repeat, also for a further project.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py check
      whether the services run, whether the controller's Docker is its own, without root rights and keeps its limits, and, asked as the
      runner's user, whether the separation is real. Changes nothing.

--dry-run prints each step and changes nothing (no root needed)."""
from __future__ import annotations

import argparse
import ast
import getpass
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]
BASE = Path("/opt/asmh-zones")
ETC, UNITS, LIB, RUN = Path("/etc/asmh"), Path("/etc/systemd/system"), Path("/var/lib/asmh-signer"), Path("/run")
SERVICES = {"signer": "asmh-signer", "broker": "asmh-broker", "controller": "asmh-verification-controller"}
CONTROLLER = SERVICES["controller"]
STAMP = BASE / "installed-commit"
# CR-0130, CR-0137 (both proposed). Not among SERVICES: a trial of phases 1 and 2 needs neither
ACCOUNTS = {"builder": "asmh-builder", "deployer": "asmh-deployer"}
PROJECT = re.compile(r"^prj_[0-9A-HJKMNP-TV-Z]{26}$")
BUILDER_ID = "https://asmh.local/builders/build-service@v1"      # the owner's trust record of a project names it
SOURCE_URI = re.compile(r"^https://[A-Za-z0-9][A-Za-z0-9._~/-]{3,200}\Z")
BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,100}\Z")
# the programs of the two accounts. Their Docker's socket lies in /run/user, so not ProtectHome; it must see the same files, so not PrivateTmp
ACCOUNT_UNIT = """[Unit]
Description=ASMH {what}
RequiresMountsFor={state}

[Service]
User={user}
ExecStart={python} -I -B -m {module}
Environment=HOME={state} XDG_RUNTIME_DIR=/run/user/{uid} TMPDIR={state}/tmp ASMH_TOOL_CACHE={tools}
RuntimeDirectory={name}
RuntimeDirectoryMode=0755
ReadWritePaths={state}
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
UMask=0022
InaccessiblePaths=-/home -/root
{extra}
"""
SERVES = "Restart=on-failure\nRestartSec=5\nIPAddressDeny=any\nIPAddressAllow=localhost"
# A vulnerability report rests on a database of the last 24 hours (trust policy v3). What fetches it may speak with one address, asmh/release/database_route.py, and
# only that program reaches the network, for the hosts of its list. Its user has no name and no file; root's word lets the one in to the other (CR-0130)
ROUTE_UNIT = """[Unit]
Description=ASMH way of the vulnerability database to its registries (CR-0130)

[Service]
DynamicUser=yes
ExecStart={python} -I -B -m asmh.release.database_route
LoadCredential={credential}:{word}
Restart=on-failure
RestartSec=5
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
UMask=0077
InaccessiblePaths=-/srv/asmh
"""
DATABASE_TIMER = """[Unit]
Description=ASMH vulnerability database of the build service, every six hours

[Timer]
OnActiveSec=1min
OnUnitActiveSec=6h

[Install]
WantedBy=timers.target
"""
# CR-0170 point 6, PROPOSED: whose key counts now. The controller speaks with this host only, so a program of root's unit reads the protected governance branch
# for it, once for each question; systemd holds the socket, which the controller's user alone may open (asmh/security/register_source.py)
REGISTER_UNIT, REGISTER_SOCKET = "asmh-register", RUN / "asmh-register.sock"
REGISTER_LISTENS = """[Unit]
Description=ASMH way of the verification controller to the register of keys (CR-0170)

[Socket]
ListenStream={socket}
SocketUser={user}
SocketMode=0600
Accept=yes
MaxConnections=16
"""
REGISTER_ANSWERS = """[Unit]
Description=ASMH register of keys as the protected governance branch has it now (CR-0170)
CollectMode=inactive-or-failed

[Service]
DynamicUser=yes
ExecStart={python} -I -B -m asmh.security.register_source --url {url} --ref {ref}
StandardInput=socket
StandardOutput=socket
StandardError=journal
RuntimeMaxSec=140
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
UMask=0077
InaccessiblePaths=-/srv/asmh
"""
# The controller's Docker: a unit of the controller's own user manager, because only there the kernel's control groups are the user's to
# hand on, and without them a container's limits do not hold. The file is root's. Its socket lies in /run/user/UID, open to that user alone.
ENGINE, USER_UNITS = "asmh-verification-docker.service", Path("/etc/systemd/user")
ENGINE_UNIT = """[Unit]
Description=ASMH Docker of {user}, without root rights
ConditionUser={user}

[Service]
Type=notify
NotifyAccess=all
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/bin/dockerd-rootless.sh --data-root {state}/docker
Delegate=yes
KillMode=mixed
TimeoutStartSec=120
TasksMax=infinity
LimitNOFILE=524288
Restart=on-failure
RestartSec=5
"""
ENGINE_PROGRAMS = ("dockerd-rootless.sh", "rootlesskit", "newuidmap", "newgidmap", "slirp4netns", "ip", "iptables", "docker")
VM_PROGRAMS = ("mkfs.ext4", "debugfs", "e2fsck")
IMAGE_SOURCES = ("evals", "asmh/verify/images", "asmh/security/probes", "tools")
SUBIDS = 65536
FREE_GB = 20                             # what the controller's images need on the data volume at the first install (8 GB without microVMs)
PRICE_FILE = "tests/dev/kvm_real_model_trial.py"
PRICE_NAMES = ("input_per_mtok", "output_per_mtok", "long_input_per_mtok", "long_output_per_mtok", "long_above_tokens")
GOVERNANCE_REF, REGISTER = "refs/remotes/origin/governance/phase1-controls", "governance/reviewers/register.json"
QA_REGISTER = "governance/reviewers/qa-signers.json"
WRAPPING_KEYS = {"kms_master_key_file": "kms-wrapping.key", "kms_custodian_key_file": "kms-custodian.key"}      # tools/setup_data_protection.sh
STAGED = ".next"                              # asmh/evals/deployment.py reads them under this name
RENEWED = "wrapping-keys-renewed"
KEY_BYTES = 32
RESERVATION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$")      # asmh/security/broker_zone.py
KEY = re.compile(r"^[!-~]{20,300}$")

# WSL registers its handler for Windows programs at every start for the whole virtual machine, whatever /etc/wsl.conf says. This unit switches the kernel's
# binfmt_misc off as a whole, also for what is registered later, before anything of a user runs. The services, every user manager (which holds the runner's
# and the controller's Docker) and the GitHub runner need it: if the closing fails, none of them starts (the reviewer's condition of 2026-12-28).
DOOR, CLOSE = "asmh-no-windows.service", Path("/usr/local/sbin/asmh-no-windows")
CLOSE_TEXT = """#!/bin/sh
set -eu
T=$(mktemp -d /run/asmh-no-windows.XXXXXX)
mount -t binfmt_misc none "$T"        # the kernel's own switch; WSL lays a stand-in over the usual one
trap 'umount "$T" && rmdir "$T"' EXIT
echo 0 > "$T/status"                  # nothing runs this way any more, also nothing that is registered later
for f in "$T"/WSLInterop*; do [ ! -e "$f" ] || echo -1 > "$f"; done
# looked at while it is still mounted
[ "$(cat "$T/status")" = disabled ] || { echo "the switch is still on" >&2; exit 1; }
for f in "$T"/WSLInterop*; do [ ! -e "$f" ] || { echo "$f is still registered" >&2; exit 1; }; done
echo "closed: switch off, no WSLInterop entry"
"""
DOOR_UNIT = f"""[Unit]
Description=ASMH: no way from Linux to Windows programs
DefaultDependencies=no
After=local-fs.target systemd-binfmt.service
Before=sysinit.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={CLOSE}

[Install]
WantedBy=sysinit.target
"""
BEHIND = f"Requires={DOOR}\nAfter={DOOR}"

UNIT = """[Unit]
Description=ASMH {service} (HLD section 8, {user})
RequiresMountsFor={mounts}
{behind}

[Service]
User={user}
ExecStart={python} -I -B -m {module}
Environment=HOME={state} ASMH_TOOL_CACHE={tools}
RuntimeDirectory={user}
RuntimeDirectoryMode=0755
StateDirectory={user}
StateDirectoryMode=0755
ReadWritePaths={writes}
Restart=on-failure
RestartSec=5
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
{extra}
"""
MODULES = {"signer": "asmh.security.signer_deploy sessions --trust-policy {src}/governance/policies/asmh-trust-policy-v3.json",
           "broker": "asmh.security.broker_zone serve",
           "controller": "asmh.verify.controller_service"}
ALONE = "UMask=0077\nProtectHome=yes\nPrivateDevices=yes"
# signer and controller speak with this host only; the broker's own deny floor (asmh/security/gateway.py PinnedHTTPS) limits it to the provider
LOCAL = "IPAddressDeny=any\nIPAddressAllow=localhost"
EXTRA = {"signer": f"{ALONE}\n{LOCAL}", "broker": ALONE,
         # /run/user holds its Docker's socket, so not ProtectHome. What it writes a container's user must read; the state directory above
         # it is closed. TMPDIR: its Docker must see the same files, and PrivateTmp is this unit's alone
         # 127.0.0.1 and not all of 127.0.0.0/8: the doors of staging and production have 127.0.0.2 (asmh/release/targets.py ADDRESS, CR-0137)
         "controller": f"UMask=0022\nInaccessiblePaths=-/home -/root\nEnvironment=TMPDIR={{state}}/tmp\nIPAddressDeny=any\nIPAddressAllow=127.0.0.1 ::1\n{{devices}}"}
DEVICES = {False: "PrivateDevices=yes",
           True: "DevicePolicy=closed\nDeviceAllow=/dev/kvm rw\nSupplementaryGroups=kvm\n"
                 "Environment=ASMH_PRODUCT_VM_ROOTFS={state}/vm/product-vm-rootfs.ext4\n"
                 "Environment=ASMH_REPO_ROOTFS={state}/vm/repo-rootfs.ext4 ASMH_REPO_CXX_ROOTFS={state}/vm/repo-cxx-rootfs.ext4"}


class Refused(Exception):
    pass


def child(argv, **kw) -> subprocess.CompletedProcess:
    """Every program that this script starts. It starts at the root of the disk, never in the folder the owner stands in: that one is the
    runner's user's, and `python -m venv` would run a venv.py from there as root (V-WBB-01)."""
    return subprocess.run([str(a) for a in argv], cwd="/", **kw)


def prices(source: Path = SOURCE) -> dict:
    """The list prices the trials book with, read from their source without running it: {model: gateway price fields}."""
    found = {}
    for node in ast.parse((source / PRICE_FILE).read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in ("PRICES", "CACHE_READ"):
            found[node.targets[0].id] = ast.literal_eval(node.value)
    return {m: {**dict(zip(PRICE_NAMES, p)), **({"cache_read_factor": found["CACHE_READ"][m]} if m in found["CACHE_READ"] else {})}
            for m, p in found["PRICES"].items()}


def governed(file: str, source: Path = SOURCE) -> str:
    """A file of the protected governance branch as GitHub gave it to this clone (never of the checkout of a trial's commit)."""
    said = child(["git", "-C", source, "show", f"{GOVERNANCE_REF}:{file}"], capture_output=True, text=True)
    if said.returncode != 0:
        raise Refused(f"this clone has no {file} of {GOVERNANCE_REF}: sudo git -C {source} fetch origin")
    return said.stdout


def owners(source: Path = SOURCE) -> list[dict]:
    """The owners whose signed protocol opens a broker session, and whose signed operations the controller follows: public keys only."""
    found = [e for e in reviewers(source) if e["role"] == "OWNER_APPROVER"]
    if not [e for e in found if e.get("status") == "ACTIVE"]:
        raise Refused("the reviewer register of the governance branch names no owner with a key in use")
    return found


def reviewers(source: Path = SOURCE) -> list[dict]:
    """Whose signature the controller counts, public keys only: of the owners and the independent verifiers under a review of the source, of a labeller
    and an expert (CR-0170, proposed) under their own signed files alone. Each reader names the roles that it takes."""
    return [e for e in json.loads(governed(REGISTER, source))["entries"] if e.get("role") in ("OWNER_APPROVER", "INDEPENDENT_VERIFIER", "LABELLER", "EXPERT")]


def document(runner_uid: int, custody: Path, data: Path, *, total_usd: float, max_run_usd: float, owners: list[dict], reviewers: list[dict],
             commit: str, microvm: bool = True, wrapping: bool = False) -> dict:
    """`wrapping`: the signer has the two wrapping keys of data protection. `commit`: what is installed; controller and broker take an owner's
    protocol for this candidate only."""
    s, b, c = custody / SERVICES["signer"], custody / SERVICES["broker"], data / CONTROLLER
    return {"format": "asmh-zones/1", "runner_uid": runner_uid, "code": str(SOURCE), "python": str(BASE / "venv/bin/python"),
            "signer": {"user": SERVICES["signer"], "state": str(s), "socket": str(RUN / "asmh-signer/sessions.sock"),
                       "register": str(LIB / "register.json"),
                       **({"key_files": {name: str(custody / file) for name, file in WRAPPING_KEYS.items()}} if wrapping else {})},
            # on the data volume: it holds images, candidates and evidence, and the custody volume is small
            "controller": {"user": CONTROLLER, "state": str(c), "socket": str(RUN / CONTROLLER / "sessions.sock"),
                           "artefacts": str(c / "vm") if microvm else None, "rootfs": str(c / "vm/rootfs.ext4") if microvm else None,
                           "qa_signers": str(ETC / "qa-signers.json"), "seal_key_file": str(custody / CONTROLLER / "seal.key"),
                           "owners": owners, "reviewers": reviewers, "commit": commit,
                           "register_socket": str(REGISTER_SOCKET)},
            "broker": {"user": SERVICES["broker"], "state": str(b), "socket": str(RUN / "asmh-broker/sessions.sock"),
                       "key_file": str(b / "provider-key"), "upstream_host": "api.anthropic.com", "max_run_usd": max_run_usd,
                       "total_usd": total_usd, "prices": prices(), "owners": owners, "commit": commit}}


def unit(service: str, doc: dict) -> str:
    state = doc[service]["state"]
    extra = EXTRA[service].format(state=state, devices=DEVICES[doc["controller"]["artefacts"] is not None].format(state=state))
    mounts = state
    if service == "controller":                       # beside its key on the custody volume it keeps the head of its record of deletions; the key stays read-only
        seal = Path(doc[service]["seal_key_file"])
        mounts, extra = f"{state} {seal.parent}", f"ReadOnlyPaths={seal}\n{extra}"
    return UNIT.format(service=service, user=SERVICES[service], state=state, mounts=mounts, writes=mounts, behind=BEHIND, python=doc["python"], tools=BASE / "bin",
                       module=MODULES[service].format(src=SOURCE), extra=extra)


def runner_unit(runner: pwd.struct_passwd) -> str | None:
    """The service that starts the GitHub runner of this user, as its own installer noted it (actions-runner/svc.sh)."""
    try:
        name = (Path(runner.pw_dir) / "actions-runner/.service").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not re.fullmatch(r"actions\.runner\.[A-Za-z0-9._@-]+\.service", name) or not (UNITS / name).is_file():
        raise Refused(f"{runner.pw_dir}/actions-runner/.service names {name[:100]!r}, which is no service of a GitHub runner here")
    return name


def close_the_way(runner: str, do: Steps) -> None:
    """:data:`DOOR`, now and at every start, and what may not start without it."""
    do.write(CLOSE, CLOSE_TEXT)
    do.run("chmod", "0755", CLOSE)
    do.write(UNITS / DOOR, DOOR_UNIT)
    unit_of = None if do.dry else runner_unit(pwd.getpwnam(runner))
    for name in ("user@.service", *([unit_of] if unit_of else [])):
        do.run("install", "-d", "-m", "0755", UNITS / f"{name}.d")
        do.write(UNITS / f"{name}.d/20-no-windows.conf", f"[Unit]\n{BEHIND}\n")
    if unit_of is None:
        print(f"{'[dry-run] ' if do.dry else ''}no GitHub runner is installed as a service for {runner}: after it is, run install again", flush=True)
    do.run("systemctl", "daemon-reload")
    do.run("systemctl", "enable", "--now", DOOR)


def way_problems(runner: pwd.struct_passwd) -> list[str]:
    """What would start although the way to Windows programs is not closed."""
    out = [] if child(["systemctl", "is-active", "--quiet", DOOR]).returncode == 0 else [f"{DOOR} did not close the way from Linux to Windows programs"]
    for name in filter(None, (*(f"{u}.service" for u in SERVICES.values()), f"user@{runner.pw_uid}.service", f"user@{controller_uid()}.service", runner_unit(runner))):
        said = child(["systemctl", "show", "-p", "Requires", "-p", "After", name], capture_output=True, text=True).stdout
        if sum(DOOR in line.partition("=")[2].split() for line in said.splitlines()) != 2:
            out.append(f"{name} starts without {DOOR}: run install again")
    return out


def free_ids(text: str) -> int:
    """The first of SUBIDS subordinate ids that no line of /etc/subuid or /etc/subgid gives to anybody."""
    ends = [int(first) + int(count) for _, first, count in (line.split(":") for line in text.split() if line.count(":") == 2)]
    return max([100000, *ends])


def foreign_paths(root: Path) -> list[str]:
    """What under `root`, or above it, somebody other than root could change."""
    out = []
    for p in (root, *root.parents, *root.rglob("*")):
        st = os.lstat(p)
        if st.st_uid != 0 or (not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            out.append(str(p))
    return out


class Steps:
    def __init__(self, dry: bool):
        self.dry = dry

    def run(self, *argv: str, **kw) -> None:
        shown = list(map(str, argv))
        if shown[:2] == ["runuser", "-u"] and "-i" in shown:         # as_controller's environment, the same every time
            shown = [f"as {shown[2]}:", *shown[len(as_controller(".")):]]
        print(("[dry-run] " if self.dry else "+ ") + " ".join(shown), flush=True)
        if not self.dry:
            child(argv, check=True, **kw)

    def write(self, path: Path, text: str) -> None:
        print(f"{'[dry-run] ' if self.dry else '+ '}write {path}:" + "".join("\n    " + line for line in text.splitlines()), flush=True)
        if not self.dry:
            tmp = path.with_name(path.name + ".new")
            tmp.write_text(text, encoding="utf-8")
            tmp.chmod(0o644)
            tmp.replace(path)


def controller_uid(user: str = CONTROLLER) -> int | str:
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:                                                 # a dry run before the first install
        return "UID"


def as_controller(state: str | Path, user: str = CONTROLLER) -> list[str]:
    """How a program is started as the controller's user (or `user`), with nothing of the caller's environment. Its Docker is found by the context that
    :func:`engine` writes into its home, as the service itself finds it."""
    uid = controller_uid(user)
    return ["runuser", "-u", user, "--", "env", "-i", "-C", str(state), "PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"HOME={state}",
            f"TMPDIR={state}/tmp", f"XDG_RUNTIME_DIR=/run/user/{uid}", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"]


def start_engine(doc: dict, do: Steps) -> None:
    me = as_controller(doc["controller"]["state"])
    do.run("systemctl", "restart", f"user@{controller_uid()}.service")
    do.run(*me, "systemctl", "--user", "restart", ENGINE)


def build_images(doc: dict, do: Steps) -> None:
    """What candidates run in, built by the controller's user in its own Docker from the installed commit: never by the runner's user, and
    never taken from the runner's Docker."""
    state, me = Path(doc["controller"]["state"]), as_controller(doc["controller"]["state"])
    src, vm = state / "images", state / "vm"
    runner_image(state, me, do)
    for name in ("browser", "cxx-verifier", "abi"):
        do.run(*me, "bash", src / f"asmh/verify/images/{name}/build.sh")
    if doc["controller"]["artefacts"] is not None:
        do.run(*me, doc["python"], "-B", SOURCE / "tools/bench_env.py", "fetch", vm)
        do.run(*me, "bash", src / "tools/build_trial_rootfs.sh", vm)
        do.run(*me, "bash", src / "asmh/verify/images/product-vm/build.sh", vm)
        for name in ("repo-python", "cxx-verifier"):                 # what a repository's own commands run in (S2.1.1)
            do.run(*me, "bash", src / f"asmh/verify/images/{name}/rootfs.sh", vm)
    else:
        do.run(*me, "bash", src / "asmh/verify/images/repo-python/build.sh")
    do.run(*me, "rm", "-rf", src)
    do.run("rm", "-f", BASE / "images.tar")


def runner_image(state: Path, me: list[str], do: Steps) -> None:
    """The first of the images, in the Docker of the user that `me` starts programs as; the sources of all of them stay in `state`/images."""
    tar, src = BASE / "images.tar", state / "images"
    do.run(*me, "sh", "-euc", "docker context inspect rootless > /dev/null 2>&1 || "
                              "docker context create rootless --docker host=unix://$XDG_RUNTIME_DIR/docker.sock; docker context use rootless")
    do.run("git", "-C", SOURCE, "archive", "--format=tar", "-o", tar, "HEAD", *IMAGE_SOURCES)
    do.run("chmod", "0644", tar)
    do.run(*me, "rm", "-rf", src)
    do.run(*me, "mkdir", src)
    do.run(*me, "tar", "-xf", tar, "-C", src)
    do.run(*me, "bash", src / "tools/build_runner_image.sh")


def engine_of(user: str) -> str:
    return f"{user}-docker.service"


def release_accounts(a: argparse.Namespace, do: Steps) -> None:
    """CR-0130, CR-0137: neither the control plane's user nor the controller's can read what the builder signs with, or touch the containers of staging and
    production. What each account may do is in the units; root's deployment file names the accounts and the controller's way to staging."""
    if bad := [p for p in a.project if not PROJECT.match(p)]:
        raise Refused(f"{bad[0]!r} is no project id")
    doc = installed() if not do.dry else {
        "python": str(BASE / "venv/bin/python"), "runner_uid": "UID", "controller": {"state": f"/srv/asmh/data/{CONTROLLER}"}, "signer": {"register": str(LIB / "register.json")}}
    data, known = Path(doc["controller"]["state"]).parent, "builder" in doc
    built = dict((doc.get("builder") or {}).get("projects") or {})
    built.update({p: {"source": uri, "branch": a.branch} for p, uri in zip(a.project, a.source)})
    if a.source and len(a.source) != len(a.project) or any(p not in built for p in a.project):
        raise Refused("each new --project has its --source, the address of its repository as your trust record names it")
    if bad := [x for e in built.values() for x, rule in ((e["source"], SOURCE_URI), (e["branch"], BRANCH)) if not rule.match(x)]:
        raise Refused(f"{bad[0]!r} is no https address of a repository, or no name of a branch")
    for name, user in ACCOUNTS.items():
        state = data / user
        try:
            pwd.getpwnam(user)
        except KeyError:
            do.run("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", state, "--shell", "/usr/sbin/nologin", user)
        if not do.dry and os.path.lexists(state) and os.lstat(state).st_uid != pwd.getpwnam(user).pw_uid:
            raise Refused(f"{state} exists and is not {user}'s: look at it, then move it away")
        do.run("install", "-d", "-m", "0700", "-o", user, "-g", user, state, state / "tmp")
        subordinate_ids(user, do)
        do.run("install", "-d", "-m", "0755", USER_UNITS)
        do.write(USER_UNITS / engine_of(user), ENGINE_UNIT.format(user=user, state=state))
        do.run("loginctl", "enable-linger", user)
        doc[name] = {**(doc.get(name) or {}), "user": user, "state": str(state)}
    state = data / ACCOUNTS["builder"]
    doc["builder"].update(socket=str(RUN / "asmh-builder/sessions.sock"), builder_id=BUILDER_ID, database=str(state / "vulnerabilities"), projects=built)
    account_unit("asmh-builder", "build service, which builds, scans and signs releases (CR-0130)", "builder", doc, do,
                 module=f"asmh.release.build_service --deployment {ETC / 'zones.json'}", extra=SERVES)
    account_unit(DATABASE, "vulnerability database of the build service (CR-0130)", "builder", doc, do, module="asmh.release.scanners database",
                 extra=f"Type=oneshot\nEnvironment=ASMH_VULN_DB={state / 'vulnerabilities'} ASMH_REGISTRY_ROUTE={ROUTE_AT[0]}:{ROUTE_AT[1]}\n"
                       f"LoadCredential={ROUTE_WORD}:{ETC / ROUTE_WORD}\nIPAddressDeny=any\nIPAddressAllow={ROUTE_AT[0]}\n\n[Unit]\nRequires={ROUTE}.service\nAfter={ROUTE}.service")
    do.write(UNITS / f"{ROUTE}.service", ROUTE_UNIT.format(python=doc["python"], credential=ROUTE_WORD, word=ETC / ROUTE_WORD))
    if not do.dry:
        store_file(ETC / ROUTE_WORD, secrets.token_urlsafe(48).encode(), pwd.getpwuid(os.geteuid()))
    do.write(UNITS / f"{DATABASE}.timer", DATABASE_TIMER)
    way, deploys = dict(doc["controller"].get("staging") or {}), dict(doc["deployer"].get("projects") or {})
    for project in a.project:
        way[project], deploys[project] = staging_way(project, doc, do), deployments(project, doc, do)
    doc["controller"]["staging"], doc["deployer"]["projects"] = way, deploys
    do.write(ETC / "zones.json", json.dumps(doc, indent=1) + "\n")
    do.run("systemctl", "daemon-reload")
    for name, user in ACCOUNTS.items():
        start_account(doc[name], do)
        me = as_controller(doc[name]["state"], user)
        runner_image(Path(doc[name]["state"]), me, do)
        do.run(*me, "rm", "-rf", Path(doc[name]["state"]) / "images")
    do.run("rm", "-f", BASE / "images.tar")
    # the pinned scanners are root's, as every program that a service starts; the image of the attack goes to the Docker of the user that attacks
    do.run("env", f"ASMH_TOOL_CACHE={BASE / 'bin'}", doc["python"], "-I", "-B", "-m", "asmh.release.scanners", "tools")
    do.run("chmod", "-R", "u=rwX,go=rX", BASE / "bin")
    do.run(*as_controller(doc["controller"]["state"]), f"ASMH_TOOL_CACHE={BASE / 'bin'}", doc["python"], "-I", "-B", "-m", "asmh.release.scanners", "image")
    if not known:
        do.run("systemctl", "restart", f"{SERVICES['signer']}.service")     # it reads at its start who the builder's user is
    do.run("systemctl", "restart", f"{ROUTE}.service")
    do.run("systemctl", "start", f"{DATABASE}.service")
    do.run("systemctl", "enable", "--now", f"{DATABASE}.timer")
    do.run("systemctl", "restart", *programs(doc))


DATABASE = "asmh-builder-database"
ROUTE, ROUTE_WORD, ROUTE_AT = "asmh-registry-route", "registry-route", ("127.0.0.3", 18473)       # as asmh/release/database_route.py has them


def programs(doc: dict) -> list[str]:
    """The units of the two accounts that this deployment has."""
    return [*(["asmh-builder.service", f"{ROUTE}.service"] if (doc.get("builder") or {}).get("socket") else []),
            *(f"asmh-{kind}-{p}.service" for kind, of in (("staging", doc["controller"].get("staging")), ("deploy", (doc.get("deployer") or {}).get("projects"))) for p in of or {})]


def accounts(do: Steps, *, start: bool) -> None:
    """The accounts of releases and their helpers, where the owner made them, with the services: they lie on the same encrypted volume."""
    path = ETC / "zones.json"
    doc = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {"controller": {}}
    helpers = programs(doc)
    if not start and helpers:
        do.run("systemctl", "stop", *helpers)
    for name in ACCOUNTS:
        if name in doc:
            start_account(doc[name], do) if start else do.run("systemctl", "stop", f"user@{controller_uid(doc[name]['user'])}.service")
    if start and helpers:
        do.run("systemctl", "restart", *helpers)


def staging_way(project: str, doc: dict, do: Steps) -> dict:
    """The helper of one project: root writes both ends of the way, the user that answers and the only one that is answered."""
    return _of_the_deployer("staging", project, "way of the verification controller to the staging environment of {project} (CR-0137)", "asmh.release.staging_access",
                            {"controller_uid": controller_uid()}, doc, do)


def deployments(project: str, doc: dict, do: Steps) -> dict:
    """What deploys one project, for the control plane's user alone. It checks the build service's signature with the keys that the signer publishes."""
    return _of_the_deployer("deploy", project, "deployments of {project} (CR-0137)", "asmh.release.deploy_service",
                            {"plane_uid": doc["runner_uid"], "register": doc["signer"]["register"], "deployment": str(ETC / "zones.json")}, doc, do)


def _of_the_deployer(kind: str, project: str, what: str, module: str, more: dict, doc: dict, do: Steps) -> dict:
    config, sock = ETC / f"{kind}-{project}.json", RUN / f"asmh-{kind}-{project}" / "s.sock"
    do.write(config, json.dumps({"project_id": project, "root": f"{doc['deployer']['state']}/targets/{project}", "socket": str(sock), **more}, indent=1) + "\n")
    account_unit(f"asmh-{kind}-{project}", what.format(project=project), "deployer", doc, do, module=f"{module} --config {config}", extra=SERVES)
    return {"socket": str(sock), "uid": controller_uid(ACCOUNTS["deployer"])}


def account_unit(name: str, what: str, account: str, doc: dict, do: Steps, *, module: str, extra: str) -> None:
    user = ACCOUNTS[account]
    do.write(UNITS / f"{name}.service", ACCOUNT_UNIT.format(name=name, what=what, user=user, uid=controller_uid(user), state=doc[account]["state"], python=doc["python"],
                                                            tools=BASE / "bin", module=module, extra=extra))


def start_account(entry: dict, do: Steps) -> None:
    do.run("systemctl", "restart", f"user@{controller_uid(entry['user'])}.service")
    do.run(*as_controller(entry["state"], entry["user"]), "systemctl", "--user", "restart", engine_of(entry["user"]))


def subordinate_ids(user: str, do: Steps) -> None:
    for file, option in (("/etc/subuid", "--add-subuids"), ("/etc/subgid", "--add-subgids")):
        text = Path(file).read_text(encoding="utf-8") if os.path.exists(file) else ""
        if not any(line.startswith(f"{user}:") for line in text.splitlines()):
            first = free_ids(text)
            do.run("usermod", option, f"{first}-{first + SUBIDS - 1}", user)


def install(a: argparse.Namespace, do: Steps) -> None:
    custody, data, microvm = Path(a.custody), Path(a.data), not a.containers_only
    if not 0 < a.max_run_usd <= a.total_usd:
        raise Refused("--max-run-usd is above 0 and not above --total-usd")
    try:
        runner = pwd.getpwnam(a.runner).pw_uid
    except KeyError:
        raise Refused(f"no user {a.runner!r}") from None
    if runner == 0:
        raise Refused("the runner's user is not root")
    if not do.dry:
        bad = foreign_paths(SOURCE)
        if bad:
            raise Refused(f"the code of the services must be root's alone; {len(bad)} paths are not, first {bad[0]}: clone it with sudo into "
                          f"{BASE}/src and start this script from there")
        changed = child(["git", "-C", SOURCE, "status", "--porcelain"], capture_output=True, text=True, check=True).stdout
        if changed:
            raise Refused(f"the checkout differs from its commit: {changed.splitlines()[0]}")
        for volume in (custody, data):
            if not os.path.ismount(volume):
                raise Refused(f"{volume} is not mounted: tools/setup_data_protection.sh open")
        if not (data / CONTROLLER / "docker").exists() and shutil.disk_usage(data).free < FREE_GB << 30:
            raise Refused(f"{data} has less than {FREE_GB} GB free, which the images of the verification controller need")
        missing = [x for x in (*ENGINE_PROGRAMS, *(VM_PROGRAMS if microvm else ())) if shutil.which(x, path="/usr/sbin:/usr/bin:/sbin:/bin") is None]
        if missing:
            raise Refused(f"not installed: {', '.join(missing)} (tools/setup_zones.md, step 1)")
        if microvm and not os.path.exists("/dev/kvm"):
            raise Refused("no /dev/kvm: candidates of a protected trial run in microVMs. --containers-only installs without them, for development")
        print(f"commit {head()}", flush=True)
    for service, user in SERVICES.items():
        try:
            pwd.getpwnam(user)
        except KeyError:
            home = ("--home-dir", data / CONTROLLER) if service == "controller" else ()
            do.run("useradd", "--system", "--user-group", "--no-create-home", *home, "--shell", "/usr/sbin/nologin", user)
    try:
        signers, reads, qa = owners(), reviewers(), governed(QA_REGISTER)
    except Refused as e:
        if not do.dry:
            raise
        signers, reads, qa = [], [], ""
        print(f"[dry-run] {e}", flush=True)
    for e in signers:
        dry = "[dry-run] " if do.dry else ""
        print(f"{dry}owner whose signature opens a broker session: {e['identity']} {e['key_id']} {e['status']}", flush=True)
    for e in reads:
        if e["role"] != "OWNER_APPROVER":
            print(f"{'[dry-run] ' if do.dry else ''}independent verifier whose signed source review counts: {e['identity']} {e['key_id']} {e['status']}", flush=True)
    doc = document(runner, custody, data, total_usd=a.total_usd, max_run_usd=a.max_run_usd, owners=signers, reviewers=reads, commit=head(), microvm=microvm,
                   wrapping=signer_holds_the_keys(custody))
    keep_the_owners_words(doc)
    for key in still_in_use(doc):
        print(f"{'[dry-run] ' if do.dry else ''}THE KEY {key} IS REVOKED HERE, and the reviewer register of the governance branch still names it as in use: the broker "
              "sends no call until that register is updated and installed", flush=True)
    if not do.dry and pwd.getpwnam(CONTROLLER).pw_dir != doc["controller"]["state"]:
        do.run("usermod", "--home", doc["controller"]["state"], CONTROLLER)
    venv = BASE / "venv"
    if do.dry or not (venv / "bin/python").exists():
        do.run(a.python, "-I", "-m", "venv", "--copies", venv)
    do.run(venv / "bin/python", "-I", "-m", "pip", "--isolated", "install", "-q", "--require-hashes", "--only-binary", ":all:", "-r",
           SOURCE / "tools/zones-requirements.txt")
    do.write(venv / "lib/python3.12/site-packages/asmh-zones.pth", f"{SOURCE}\n")
    do.run("env", f"ASMH_TOOL_CACHE={BASE / 'bin'}", venv / "bin/python", "-I", "-B", SOURCE / "tools/fetch_policy_tools.py")
    do.run("chmod", "-R", "u=rwX,go=rX", BASE / "venv", BASE / "bin")
    # as tools/setup_data_protection.sh leaves them: root's and sticky, so the runner's user cannot move a service's directory away
    for volume in (custody, data):
        do.run("chown", f"root:{pwd.getpwnam(a.runner).pw_gid}", volume)
        do.run("chmod", "1771", volume)
    for service, user in SERVICES.items():
        state = Path(doc[service]["state"])
        if not do.dry and os.path.lexists(state) and os.lstat(state).st_uid != pwd.getpwnam(user).pw_uid:
            raise Refused(f"{state} exists and is not {user}'s: look at it, then move it away")
        do.run("install", "-d", "-m", "0700", "-o", user, "-g", user, state, *([state / "tmp"] if service == "controller" else []))
    seal = Path(doc["controller"]["seal_key_file"])
    if not do.dry and os.path.lexists(seal.parent) and os.lstat(seal.parent).st_uid != pwd.getpwnam(CONTROLLER).pw_uid:
        raise Refused(f"{seal.parent} exists and is not {CONTROLLER}'s: look at it, then move it away")
    do.run("install", "-d", "-m", "0700", "-o", CONTROLLER, "-g", CONTROLLER, seal.parent)
    make_seal_key(seal, Path(doc["controller"]["state"]), do)
    subordinate_ids(CONTROLLER, do)
    do.run("install", "-d", "-m", "0755", ETC)
    # whose signature on a QA manifest counts for the controller, which reads the file anew each time: root's, as the owners above are
    do.write(ETC / "qa-signers.json", qa)
    do.write(ETC / "zones.json", json.dumps(doc, indent=1) + "\n")
    if do.dry or (UNITS / f"{CONTROLLER}.service").exists():
        do.run("systemctl", "stop", f"{CONTROLLER}.service")         # its Docker starts anew and its images change
    for service, user in SERVICES.items():
        do.write(UNITS / f"{user}.service", unit(service, doc))
    register_units(doc, do)
    do.run("install", "-d", "-m", "0755", USER_UNITS)
    do.write(USER_UNITS / ENGINE, ENGINE_UNIT.format(user=CONTROLLER, state=doc["controller"]["state"]))
    close_the_way(a.runner, do)
    do.run("loginctl", "enable-linger", CONTROLLER)
    start_engine(doc, do)
    build_images(doc, do)
    do.write(STAMP, ("COMMIT" if do.dry else head()) + "\n")


def register_units(doc: dict, do: Steps) -> None:
    """The address is that of root's own clone; the branch is the one that `governed` reads."""
    url = child(["git", "-C", SOURCE, "remote", "get-url", "origin"], capture_output=True, text=True).stdout.strip()
    if not SOURCE_URI.match(url):
        raise Refused(f"root's clone comes from {url!r}, which is no https address: the register of keys could not be read from there")
    do.write(UNITS / f"{REGISTER_UNIT}.socket", REGISTER_LISTENS.format(socket=REGISTER_SOCKET, user=CONTROLLER))
    do.write(UNITS / f"{REGISTER_UNIT}@.service", REGISTER_ANSWERS.format(python=doc["python"], url=url, ref="refs/heads/" + GOVERNANCE_REF.removeprefix("refs/remotes/origin/")))


def keep_the_owners_words(doc: dict) -> None:
    """The owner's longer retention periods and the revocations outlive an install: without them content would end too early, and a revoked key
    would count again when the register that is installed is an older one."""
    path = ETC / "zones.json"           # not `installed()`: this install may be the one for another commit
    if not os.path.lexists(path):
        return
    try:
        was = json.loads(path.read_text(encoding="utf-8"))
        days, revoked = was.get("controller", {}).get("retention_days"), was.get("revocations")
        withdrawn, staging, accounts = was.get("withdrawn"), was.get("controller", {}).get("staging"), {n: was[n] for n in ACCOUNTS if n in was}
    except (OSError, ValueError, AttributeError) as e:
        raise Refused(f"{path} cannot be read ({type(e).__name__}), so the retention periods and the revocations in it are not known: repair it") from None
    if revoked is not None:
        doc["revocations"] = revoked
    if withdrawn is not None:
        doc["withdrawn"] = withdrawn
    if days is not None:
        doc["controller"]["retention_days"] = days
    if staging is not None:
        doc["controller"]["staging"] = staging                      # of `release-accounts`, as the accounts are
    doc.update(accounts)


def still_in_use(doc: dict) -> list[str]:
    """The keys revoked here that the register in `doc` names as in use (asmh.security.zones.open_revocations, which the broker asks)."""
    gone = doc.get("revocations", {}).get("keys", {})
    return sorted({e["key_id"] for e in (*doc["broker"]["owners"], *doc["controller"]["reviewers"]) if e["key_id"] in gone and e["status"] == "ACTIVE"})


def revoke(a: argparse.Namespace, do: Steps) -> None:
    """CR-0098: the owner's word on this computer, in root's file, which the broker reads before every call and the controller at every use. It only takes away, so it needs no
    register and no commit; nothing here takes it back."""
    if do.dry:
        print(f"[dry-run] write into {ETC / 'zones.json'} that {a.key_id or a.reservation} is revoked: {a.reason}")
        return
    path = ETC / "zones.json"                                        # not `installed()`: it must work whatever the checkout is at
    doc = json.loads(path.read_text(encoding="utf-8"))
    qa = Path(doc["controller"].get("qa_signers") or os.devnull)
    signers = json.loads(qa.read_text(encoding="utf-8"))["entries"] if qa.is_file() else []
    known = {e["key_id"]: e["identity"] for e in (*signers, *doc["broker"]["owners"], *(doc["controller"].get("reviewers") or ()))}
    if a.key_id and a.key_id not in known:
        raise Refused(f"no key {a.key_id!r} is installed here, so nothing was revoked. The keys: {', '.join(f'{k} ({who})' for k, who in known.items())}")
    if a.reservation and not RESERVATION.match(a.reservation):
        raise Refused(f"{a.reservation!r} is no reservation, so nothing was revoked")
    said = doc.setdefault("revocations", {"keys": {}, "reservations": {}})
    what, name = ("keys", a.key_id) if a.key_id else ("reservations", a.reservation)
    said[what].setdefault(name, {"at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "reason": a.reason})
    do.write(path, json.dumps(doc, indent=1) + "\n")
    print(f"REVOKED {name}{f' of {known[name]}' if a.key_id else ''}: from now on the broker sends no call under it. A call that was already sent still ends and counts.")
    if a.key_id in {e["key_id"] for e in signers}:
        print("The controller takes no signature of this QA key from now on. Next: have the key marked REVOKED in the register of QA signers of the "
              "governance branch, then fetch, install and start (tools/setup_zones.md, \"Revoke\").")
    if a.key_id in {e["key_id"] for e in (*doc["broker"]["owners"], *(doc["controller"].get("reviewers") or ()))}:
        print("Next: have the key marked REVOKED in the reviewer register of the governance branch, then fetch, install and start "
              "(tools/setup_zones.md, \"Revoke\"). Until then the broker sends no call for anybody.")
    if a.reservation and a.reservation not in _reservations(Path(doc["broker"]["state"])):
        print(f"NOTE: the broker's books do not know {a.reservation}: no trial has used it here. Look whether it is spelled right.")


WITHDRAWN = {"approvals": re.compile(r"apr_[0-9A-HJKMNP-TV-Z]{26}\Z"), "evidence": re.compile(r"evd_[0-9A-HJKMNP-TV-Z]{26}\Z")}


def withdraw(a: argparse.Namespace, do: Steps) -> None:
    """CR-0137: the owner's word on this computer, in root's file (asmh.security.zones.withdrawn). It only takes away; nothing here takes it back."""
    what, name = ("approvals", a.approval) if a.approval is not None else ("evidence", a.evidence)
    if not WITHDRAWN[what].match(name):
        raise Refused(f"{name!r} is no id of {'an approval (apr_...)' if a.approval is not None else 'a record of evidence (evd_...)'}, so nothing was withdrawn")
    path = ETC / "zones.json"
    if do.dry:
        print(f"[dry-run] write into {path} that {name} is withdrawn: {a.reason}")
        return
    doc = json.loads(path.read_text(encoding="utf-8"))
    said = doc.setdefault("withdrawn", {k: {} for k in WITHDRAWN})
    said[what].setdefault(name, {"at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "reason": a.reason})
    do.write(path, json.dumps(doc, indent=1) + "\n")
    print(f"WITHDRAWN {name}: from now on nothing is deployed on it. What runs already goes on running: the control plane takes it back, or you stop it.")


def _reservations(state: Path) -> set[str]:
    try:
        return set(json.loads((state / "spend.json").read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return set()


def make_seal_key(path: Path, state: Path, do: Steps) -> None:
    """The key that wraps the controller's own keys, on the other volume than what they open. It is made once: a new one opens nothing."""
    if do.dry:
        print(f"[dry-run] make {path} from {KEY_BYTES} random bytes, 0600, {CONTROLLER}'s, unless it is there")
    elif os.path.lexists(path):
        print(f"+ {path} is there and stays")
    elif (state / "kms/kms.sqlite").exists():
        raise Refused(f"{path} is gone, and the protected tests in {state} open only with it: put it back from your backup "
                      "(tools/restore.md, restore-services). Without one they are lost too: move that directory away, then install again")
    else:
        store_file(path, os.urandom(KEY_BYTES), pwd.getpwnam(CONTROLLER))
        print(f"+ made {path}, {CONTROLLER}'s alone")


def signer_holds_the_keys(custody: Path) -> bool:
    """Whether the wrapping keys were given to the signer. One of them alone is a step that was cut off."""
    try:
        signer = pwd.getpwnam(SERVICES["signer"]).pw_uid
    except KeyError:
        return False
    held = [os.path.lexists(custody / f) and os.lstat(custody / f).st_uid == signer for f in WRAPPING_KEYS.values()]
    if any(held) and not all(held):
        raise Refused("only one of the two wrapping keys is the signer's: run `wrapping-keys` again")
    return all(held)


def make_wrapping_keys(a: argparse.Namespace, do: Steps) -> None:
    """V-RAA-03 (owner choice A, condition 2): the two keys are the signer's from their first byte. Keys that the runner's user made, before this was
    so, are never handed over, because a program of that user may have a copy or an open handle: new ones take their place, and what was under
    the old ones is put under the new ones. Safe to repeat after a crash at any step: the new files wait beside the old ones until
    everything is under them, and `RENEWED` says so."""
    if do.dry:
        print(f"[dry-run] make new {' and '.join(WRAPPING_KEYS.values())} on the custody volume, for asmh-signer alone, 0600\n"
              "[dry-run] when the runner's user has two such files: tools/data_protection_job.py renew-keys, then the new files take their place\n"
              f"[dry-run] name them in {ETC / 'zones.json'} (signer.key_files)")
        return
    doc = installed()
    runner, signer = pwd.getpwuid(doc["runner_uid"]), pwd.getpwnam(SERVICES["signer"])
    files = {name: Path(doc["signer"]["state"]).parent / f for name, f in WRAPPING_KEYS.items()}
    nexts, renewed = {name: p.with_name(p.name + STAGED) for name, p in files.items()}, ETC / RENEWED
    whose = {name: _owner_of_key(p) for name, p in files.items()}
    if not renewed.exists() and set(whose.values()) != {signer.pw_uid}:
        master, custodian = whose["kms_master_key_file"], whose["kms_custodian_key_file"]
        used = Path(doc["controller"]["state"]).parent / "data/kms.sqlite"
        old = custodian == runner.pw_uid and master in (runner.pw_uid, None)               # no wrapping key: from before 27 December 2026
        if not old and (cut := [str(p) for p in nexts.values() if _owner_of_key(p) == signer.pw_uid]):              # V-RCA-03
            raise Refused(f"{' and '.join(cut)} show that a renewal of the keys was cut off, and {used} may be partly under the old keys: put "
                          f"{' and '.join(map(str, files.values()))} back as they were (the files that were moved away; "
                          "tools/setup_zones.md, section 4), then run this again: it ends the renewal")
        if not old and (whose != dict.fromkeys(files) or used.exists()):
            raise Refused(f"{' and '.join(map(str, files.values()))} are not both there and the signer's, and {used} may need the old ones: put them "
                          "back from your copy of the keys (tools/restore.md, \"The custody volume is lost\"), then run this again")
        for name, p in nexts.items():
            if (there := _owner_of_key(p)) is None:
                store_file(p, os.urandom(KEY_BYTES), signer)
            elif there != signer.pw_uid:
                raise Refused(f"{p} is not the signer's: look who made it, remove it, then run this again")
        if old:
            if users := _users_of(used):
                raise Refused(f"{used} is open in {', '.join(users)}: that program would go on under the old keys. Stop the trial, the runner service "
                              "or the daily job's timer (tools/setup_zones.md, section 4), then run this again")
            if doc["signer"].pop("key_files", None):               # the runner's old keys came back from an old copy (V-OAA-02): not the signer's
                do.write(ETC / "zones.json", json.dumps(doc, indent=1) + "\n")
            do.run(doc["python"], "-I", "-B", SOURCE / "tools/data_protection_job.py", "renew-keys", "--config",
                   a.config or f"{runner.pw_dir}/.config/asmh/data-protection.json")
        do.write(renewed, "the new wrapping keys are in use: their files take the place of the old ones\n")
    if renewed.exists():
        for name, p in nexts.items():
            if _owner_of_key(p) == signer.pw_uid:
                os.replace(p, files[name])
    elif left := [p for p in nexts.values() if os.path.lexists(p)]:              # V-OBB-04: a renewal that failed; or the runner's user put them there
        print(f"NOT USED: {' and '.join(map(str, left))}, from a renewal that did not end or from somebody else. When `check` is good, delete them as root")
    if any(_owner_of_key(p) != signer.pw_uid for p in files.values()):
        raise Refused(f"{' and '.join(map(str, files.values()))} are not both the signer's: put them back from your copy of the keys "
                      f"(tools/restore.md, \"The custody volume is lost\"), remove {renewed}, then run this again")
    doc["signer"]["key_files"] = {name: str(p) for name, p in files.items()}
    do.write(ETC / "zones.json", json.dumps(doc, indent=1) + "\n")
    renewed.unlink(missing_ok=True)
    print(f"the wrapping keys are {signer.pw_name}'s alone; restart the services: {Path(__file__).name} start\n"
          "Now make the copy of the keys (tools/restore.md, \"Before a paid run\"). A copy from before this step does not open what is written now.")


def _users_of(path: Path) -> list[str]:
    """The processes that have the file open (V-OAA-03), in the kernel's words. Only root sees all."""
    out = []
    if not path.exists():
        return out
    it = path.stat()
    for proc in sorted(Path("/proc").glob("[0-9]*"), key=lambda p: int(p.name)):
        try:
            if any(_is_open_as(fd, it) for fd in (proc / "fd").iterdir()):
                out.append(f"process {proc.name} ({(proc / 'comm').read_text().strip()})")
        except OSError:                                   # it ended meanwhile
            continue
    return out


def _is_open_as(fd: Path, it: os.stat_result) -> bool:
    try:
        return os.path.samestat(fd.stat(), it)
    except OSError:
        return False


def _owner_of_key(path: Path) -> int | None:
    """The user of a key file, None when there is none. The runner's user can write beside it, so anything else under its name is refused."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size != KEY_BYTES or st.st_nlink != 1:
        raise Refused(f"{path} is not a key file of {KEY_BYTES} bytes and of one name: look who made it")
    return st.st_uid


def head() -> str:
    return child(["git", "-C", SOURCE, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()


def installed() -> dict:
    """The deployment as installed, refused when the checkout has moved on since: the services would run new code on old images."""
    try:
        was = STAMP.read_text(encoding="utf-8").strip()
        doc = json.loads((ETC / "zones.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Refused(f"nothing is installed, or not to its end ({type(e).__name__}: {e}): install first") from None
    if was != head():
        raise Refused(f"{was[:12]} is installed and the checkout is at {head()[:12]}: install it first")
    return doc


def account_problems(doc: dict) -> list[str]:
    """CR-0130, CR-0137: what is not as `release-accounts` left it. Nothing where the owner made no such account."""
    out = []
    for name, user in ACCOUNTS.items():
        if name not in doc:
            continue
        try:
            it, st = pwd.getpwnam(user), os.lstat(doc[name]["state"])
        except (KeyError, OSError) as e:
            out.append(f"{user} is not there as `release-accounts` made it ({type(e).__name__}): give the command again")
            continue
        if it.pw_uid in (0, doc["runner_uid"], controller_uid()):
            out.append(f"{user} is not a user of its own")
        if st.st_uid != it.pw_uid or not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o077:
            out.append(f"{doc[name]['state']} is not {user}'s alone")
        groups = child(["id", "-nG", user], capture_output=True, text=True).stdout.split()
        if groups != [user]:
            out.append(f"{user} is in the groups {' '.join(groups)}: its own is enough")
        said = child([*as_controller(doc[name]["state"], user), "docker", "info", "--format", ENGINE_ASKED], capture_output=True, text=True)
        out += [p.replace("the controller's", f"{user}'s") for p in engine_problems(said.stdout, doc[name]["state"])] if said.returncode == 0 else [
            f"{user}'s Docker does not answer: {said.stderr.strip()[-300:]}"]
    return out + [f"{unit_} does not run" for unit_ in [*programs(doc), *([f"{DATABASE}.timer"] if (doc.get("builder") or {}).get("socket") else [])]
                  if child(["systemctl", "is-active", "--quiet", unit_]).returncode != 0]


def engine_problems(said: str, state: str) -> list[str]:
    """What the controller's Docker says of itself (ENGINE_ASKED), against what candidates need."""
    options, root, *limits = said.strip().split("|")
    out = [] if "name=rootless" in options else ["the controller's Docker runs with root rights"]
    if root != f"{state}/docker":
        out.append(f"the controller's Docker keeps its images at {root}, not in its own state: another daemon answers")
    lost = [n for n, on in zip(("memory", "processes", "processor time"), limits) if on != "true"]
    if len(limits) != 3 or lost:
        out.append(f"the controller's Docker does not keep a container's limits of {', '.join(lost) or '?'} (tools/setup_zones.md, control groups)")
    return out


ENGINE_ASKED = "{{.SecurityOptions}}|{{.DockerRootDir}}|{{.MemoryLimit}}|{{.PidsLimit}}|{{.CPUCfsQuota}}"
LOOK = """import json
from asmh.security import api as S
from asmh.verify.api import VerificationService
s = S.ServiceSession("controller", {"project": None, "harness_version": "check"}, doc=S.deployment(S.DEPLOYMENT))
got = VerificationService(S.CallClient(s), "").executor.identity()
s.close()
print(json.dumps({"candidates run": got["isolation"]}))
"""


def check(do: Steps) -> int:
    """Asks and changes nothing. The runner's questions are asked as the runner's user, because root could do everything."""
    doc = installed()
    state, runner = doc["controller"]["state"], pwd.getpwuid(doc["runner_uid"])
    problems = [f"{u}.service does not run" for u in SERVICES.values()
                if child(["systemctl", "is-active", "--quiet", f"{u}.service"]).returncode != 0]
    problems += way_problems(runner)
    said = child([*as_controller(state), "docker", "info", "--format", ENGINE_ASKED], capture_output=True, text=True)
    problems += engine_problems(said.stdout, state) if said.returncode == 0 else \
        [f"the controller's Docker does not answer: {said.stderr.strip()[-300:]}"]
    groups = child(["id", "-nG", CONTROLLER], capture_output=True, text=True).stdout.split()
    if groups != [CONTROLLER]:
        problems.append(f"{CONTROLLER} is in the groups {' '.join(groups)}: its own is enough")
    problems += [f"the key {k} is revoked here and still in use in the installed reviewer register: the broker sends nothing (tools/setup_zones.md, \"Revoke\")"
                 for k in still_in_use(doc)]
    problems += account_problems(doc)
    for p in problems:
        print(f"PROBLEM {p}")
    if child([*as_controller(state), doc["python"], "-I", "-B", "-m", "asmh.security.register_source", "--ask", REGISTER_SOCKET]).returncode != 0:
        print("NOTE: the register of keys cannot be read from the governance branch now. Until it can, no label, no statement of yours about a labeller and no "
              "expert's decision counts (CR-0170); the trials of phases 1 and 2 do not need it.")
    ask = ["runuser", "-u", runner.pw_name, "--", "env", "-i", "-C", "/", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", f"HOME={runner.pw_dir}",
           doc["python"], "-I", "-B"]
    codes = [child([*ask, *what]).returncode for what in (["-c", LOOK], ["-m", "asmh.security.zones"])]
    ok = not problems and not any(codes)
    print("CHECK " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def set_key(do: Steps) -> None:
    if do.dry:
        print("[dry-run] ask for the provider's key and store it, 0600, for asmh-broker")
        return
    entry = json.loads((ETC / "zones.json").read_text())["broker"]
    if not sys.stdin.isatty():
        raise Refused("the key is typed or pasted on a terminal, never piped or given as an argument")
    value = getpass.getpass("The provider's key (not shown): ").strip()
    if not KEY.match(value):
        raise Refused("this does not look like a key: nothing was written")
    store_key(Path(entry["key_file"]), value, pwd.getpwnam(entry["user"]))
    print(f"stored for {entry['user']} alone; restart the broker: {Path(__file__).name} start")


def store_key(path: Path, value: str, owner: pwd.struct_passwd) -> None:
    store_file(path, (value + "\n").encode(), owner)


def store_file(path: Path, content: bytes, owner: pwd.struct_passwd) -> None:
    """The directory is the service's own, so nothing in it is trusted: the file is made new, never followed, and then moved into place."""
    where = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        new = path.name + ".new"
        try:
            os.unlink(new, dir_fd=where)
        except FileNotFoundError:
            pass
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=where)
        with os.fdopen(fd, "wb") as f:
            os.fchown(f.fileno(), owner.pw_uid, owner.pw_gid)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(new, path.name, src_dir_fd=where, dst_dir_fd=where)
    finally:
        os.close(where)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("install", "key", "wrapping-keys", "release-accounts", "start", "stop", "revoke", "withdraw", "check"):
        p = sub.add_parser(name)
        p.add_argument("--dry-run", action="store_true")
        if name == "wrapping-keys":
            p.add_argument("--config", help="the runner's data-protection file")
        if name == "release-accounts":
            p.add_argument("--project", action="append", default=[], help="a project that is released: built, deployed, and seen on staging by the verification controller")
            p.add_argument("--source", action="append", default=[], help="the https address of that project's repository, as your trust record of the project names it")
            p.add_argument("--branch", default="main", help="the branch that is released")
        if name == "revoke":
            what = p.add_mutually_exclusive_group(required=True)
            what.add_argument("--key-id", help="the key as `install` shows it")
            what.add_argument("--reservation", help="the base reservation of one trial")
            p.add_argument("--reason", required=True)
        if name == "withdraw":
            what = p.add_mutually_exclusive_group(required=True)
            what.add_argument("--approval", help="the approval of a deployment, as the file you signed names it")
            what.add_argument("--evidence", help="one record of evidence")
            p.add_argument("--reason", required=True)
        if name == "install":
            p.add_argument("--runner", required=True, help="the user the GitHub runner works as")
            p.add_argument("--total-usd", type=float, required=True, help="the most the broker ever spends since its first install, over all trials")
            p.add_argument("--max-run-usd", type=float, default=5.0, help="the highest budget of one trial")
            p.add_argument("--custody", default="/srv/asmh/custody")
            p.add_argument("--data", default="/srv/asmh/data", help="the encrypted volume that takes the verification controller's directory")
            p.add_argument("--containers-only", action="store_true", help="candidates run in containers, not in microVMs: development only")
            p.add_argument("--python", default="/usr/bin/python3.12")
    a = ap.parse_args(argv)
    do = Steps(a.dry_run)
    try:
        if not a.dry_run and os.geteuid() != 0:
            raise Refused("run it with sudo (or with --dry-run)")
        if a.cmd == "install":
            install(a, do)
        elif a.cmd == "key":
            set_key(do)
        elif a.cmd == "wrapping-keys":
            make_wrapping_keys(a, do)
        elif a.cmd == "revoke":
            revoke(a, do)
        elif a.cmd == "withdraw":
            withdraw(a, do)
        elif a.cmd == "release-accounts":
            release_accounts(a, do)
        elif a.cmd == "check":
            return check(do)
        elif a.cmd == "start":
            if not do.dry:
                start_engine(installed(), do)
            else:
                start_engine({"controller": {"state": f"/srv/asmh/data/{CONTROLLER}"}}, do)
            do.run("systemctl", "restart", f"{REGISTER_UNIT}.socket", *(f"{u}.service" for u in SERVICES.values()))
            accounts(do, start=True)
        else:
            accounts(do, start=False)
            do.run("systemctl", "stop", *(f"{u}.service" for u in reversed(SERVICES.values())),
                   *([f"{REGISTER_UNIT}.socket"] if (UNITS / f"{REGISTER_UNIT}.socket").exists() else []))       # an install from before CR-0170 has none
            do.run("systemctl", "stop", f"user@{controller_uid()}.service")      # its Docker, which keeps the data volume busy
    except (Refused, subprocess.CalledProcessError, OSError) as e:
        print(f"setup_zones: REFUSED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
