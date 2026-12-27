#!/usr/bin/env python3
"""Owner's setup of the signer and the broker as services under users of their own (HLD section 8; owner decision 12 of 2026-12-27).
Read tools/setup_zones.md first. The OWNER runs this with sudo on the paid computer; the builder never runs it and never sees the key.

  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py install --runner USER --total-usd N [--max-run-usd N] [--custody DIR] [--dry-run]
      users asmh-signer and asmh-broker, their directories on the custody volume, a Python of their own, /etc/asmh/zones.json, two
      systemd units. Safe to repeat; run it again after every change of the checkout. Keys, books and logs are kept.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py key [--dry-run]
      asks for the provider's key on the terminal (not shown) and stores it for the broker alone.
  sudo python3 /opt/asmh-zones/src/tools/setup_zones.py start | stop [--dry-run]
      start after each boot, once the custody volume is open; stop before it is closed.

--dry-run prints each step and changes nothing (no root needed)."""
from __future__ import annotations

import argparse
import ast
import getpass
import json
import os
import pwd
import re
import stat
import subprocess
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]
BASE = Path("/opt/asmh-zones")
ETC, UNITS, LIB, RUN = Path("/etc/asmh"), Path("/etc/systemd/system"), Path("/var/lib/asmh-signer"), Path("/run")
SERVICES = {"signer": "asmh-signer", "broker": "asmh-broker"}
PRICE_FILE = "tests/dev/kvm_real_model_trial.py"
PRICE_NAMES = ("input_per_mtok", "output_per_mtok", "long_input_per_mtok", "long_output_per_mtok", "long_above_tokens")
GOVERNANCE_REF, REGISTER = "refs/remotes/origin/governance/phase1-controls", "governance/reviewers/register.json"
KEY = re.compile(r"^[!-~]{20,300}$")

UNIT = """[Unit]
Description=ASMH {service} (HLD section 8, {user})
RequiresMountsFor={state}

[Service]
User={user}
ExecStart={python} -I -B -m {module}
Environment=HOME={state} ASMH_TOOL_CACHE={tools}
RuntimeDirectory={user}
RuntimeDirectoryMode=0755
StateDirectory={user}
StateDirectoryMode=0755
ReadWritePaths={state}
UMask=0077
Restart=on-failure
RestartSec=5
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
{extra}
"""
MODULES = {"signer": "asmh.security.signer_deploy sessions --trust-policy {src}/governance/policies/asmh-trust-policy-v3.json",
           "broker": "asmh.security.broker_zone serve"}
# the signer speaks with this host only; the broker's own deny floor (asmh/security/gateway.py PinnedHTTPS) limits it to the provider
EXTRA = {"signer": "IPAddressDeny=any\nIPAddressAllow=localhost", "broker": ""}


class Refused(Exception):
    pass


def prices(source: Path = SOURCE) -> dict:
    """The list prices the trials book with, read from their source without running it: {model: gateway price fields}."""
    found = {}
    for node in ast.parse((source / PRICE_FILE).read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id in ("PRICES", "CACHE_READ"):
            found[node.targets[0].id] = ast.literal_eval(node.value)
    return {m: {**dict(zip(PRICE_NAMES, p)), **({"cache_read_factor": found["CACHE_READ"][m]} if m in found["CACHE_READ"] else {})}
            for m, p in found["PRICES"].items()}


def owners(source: Path = SOURCE) -> list[dict]:
    """The owners whose signed protocol opens a broker session: public keys only, from the protected governance branch as GitHub gave it to
    this clone (never from the checkout of a trial's commit)."""
    said = subprocess.run(["git", "-C", source, "show", f"{GOVERNANCE_REF}:{REGISTER}"], capture_output=True)
    if said.returncode != 0:
        raise Refused(f"this clone has no {GOVERNANCE_REF}: sudo git -C {source} fetch origin")
    found = [e for e in json.loads(said.stdout)["entries"] if e.get("role") == "OWNER_APPROVER"]
    if not [e for e in found if e.get("status") == "ACTIVE"]:
        raise Refused("the reviewer register of the governance branch names no owner with a key in use")
    return found


def document(runner_uid: int, custody: Path, *, total_usd: float, max_run_usd: float, owners: list[dict]) -> dict:
    s, b = custody / SERVICES["signer"], custody / SERVICES["broker"]
    return {"format": "asmh-zones/1", "runner_uid": runner_uid, "code": str(SOURCE), "python": str(BASE / "venv/bin/python"),
            "signer": {"user": SERVICES["signer"], "state": str(s), "socket": str(RUN / "asmh-signer/sessions.sock"),
                       "register": str(LIB / "register.json")},
            "broker": {"user": SERVICES["broker"], "state": str(b), "socket": str(RUN / "asmh-broker/sessions.sock"),
                       "key_file": str(b / "provider-key"), "upstream_host": "api.anthropic.com", "max_run_usd": max_run_usd,
                       "total_usd": total_usd, "prices": prices(), "owners": owners}}


def unit(service: str, doc: dict) -> str:
    return UNIT.format(service=service, user=SERVICES[service], state=doc[service]["state"], python=doc["python"], tools=BASE / "bin",
                       module=MODULES[service].format(src=SOURCE), extra=EXTRA[service])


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
        print(("[dry-run] " if self.dry else "+ ") + " ".join(map(str, argv)), flush=True)
        if not self.dry:
            subprocess.run([str(a) for a in argv], check=True, **kw)

    def write(self, path: Path, text: str) -> None:
        print(f"{'[dry-run] ' if self.dry else '+ '}write {path}:\n" + "\n".join("    " + line for line in text.splitlines()), flush=True)
        if not self.dry:
            tmp = path.with_name(path.name + ".new")
            tmp.write_text(text, encoding="utf-8")
            tmp.chmod(0o644)
            tmp.replace(path)


def install(a: argparse.Namespace, do: Steps) -> None:
    custody = Path(a.custody)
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
        changed = subprocess.run(["git", "-C", SOURCE, "status", "--porcelain"], capture_output=True, text=True, check=True).stdout
        if changed:
            raise Refused(f"the checkout differs from its commit: {changed.splitlines()[0]}")
        if not os.path.ismount(custody):
            raise Refused(f"{custody} is not mounted: tools/setup_data_protection.sh open")
        subprocess.run(["git", "-C", SOURCE, "log", "-1", "--format=commit %H"], check=True)
    for user in SERVICES.values():
        try:
            pwd.getpwnam(user)
        except KeyError:
            do.run("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", user)
    try:
        signers = owners()
    except Refused as e:
        if not do.dry:
            raise
        signers = []
        print(f"[dry-run] {e}", flush=True)
    for e in signers:
        print(f"{'[dry-run] ' if do.dry else ''}owner whose signature opens a broker session: {e['identity']} {e['key_id']} {e['status']}", flush=True)
    doc = document(runner, custody, total_usd=a.total_usd, max_run_usd=a.max_run_usd, owners=signers)
    venv = BASE / "venv"
    if do.dry or not (venv / "bin/python").exists():
        do.run(a.python, "-m", "venv", "--copies", venv)
    do.run(venv / "bin/python", "-m", "pip", "install", "-q", "--require-hashes", "--only-binary", ":all:", "-r",
           SOURCE / "tools/zones-requirements.txt")
    do.write(venv / "lib/python3.12/site-packages/asmh-zones.pth", f"{SOURCE}\n")
    do.run("env", f"ASMH_TOOL_CACHE={BASE / 'bin'}", venv / "bin/python", "-B", SOURCE / "tools/fetch_policy_tools.py")
    do.run("chmod", "-R", "u=rwX,go=rX", BASE / "venv", BASE / "bin")
    # as tools/setup_data_protection.sh leaves it: root's and sticky, so the runner's user cannot move a service's directory away
    do.run("chown", f"root:{pwd.getpwnam(a.runner).pw_gid}", custody)
    do.run("chmod", "1771", custody)
    for service, user in SERVICES.items():
        state = Path(doc[service]["state"])
        if not do.dry and os.path.lexists(state) and os.lstat(state).st_uid != pwd.getpwnam(user).pw_uid:
            raise Refused(f"{state} exists and is not {user}'s: look at it, then move it away")
        do.run("install", "-d", "-m", "0700", "-o", user, "-g", user, doc[service]["state"])
    do.run("install", "-d", "-m", "0755", ETC)
    do.write(ETC / "zones.json", json.dumps(doc, indent=1) + "\n")
    for service, user in SERVICES.items():
        do.write(UNITS / f"{user}.service", unit(service, doc))
    do.run("systemctl", "daemon-reload")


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
    """The directory is the broker's own, so nothing in it is trusted: the file is made new, never followed, and then moved into place."""
    where = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        new = path.name + ".new"
        try:
            os.unlink(new, dir_fd=where)
        except FileNotFoundError:
            pass
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=where)
        with os.fdopen(fd, "w") as f:
            os.fchown(f.fileno(), owner.pw_uid, owner.pw_gid)
            f.write(value + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(new, path.name, src_dir_fd=where, dst_dir_fd=where)
    finally:
        os.close(where)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("install", "key", "start", "stop"):
        p = sub.add_parser(name)
        p.add_argument("--dry-run", action="store_true")
        if name == "install":
            p.add_argument("--runner", required=True, help="the user the GitHub runner works as")
            p.add_argument("--total-usd", type=float, required=True, help="the most the broker ever spends since its first install, over all trials")
            p.add_argument("--max-run-usd", type=float, default=5.0, help="the highest budget of one trial")
            p.add_argument("--custody", default="/srv/asmh/custody")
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
        else:
            do.run("systemctl", "restart" if a.cmd == "start" else "stop", *(f"{u}.service" for u in SERVICES.values()))
    except (Refused, subprocess.CalledProcessError, OSError) as e:
        print(f"setup_zones: REFUSED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
