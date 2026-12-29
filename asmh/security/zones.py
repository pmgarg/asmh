"""The services of zones Z2 (signer; broker) and Z3 (the verification controller) as a deployment runs them: each a process of its own operating system user (HLD section 8,
"Process and identity"; security architecture section 4; owner decision 12 of 2026-12-27).

* **Deployment file.** `/etc/asmh/zones.json`, written by the owner's `tools/setup_zones.py` as root: which user each service has, where
  its socket and state lie and which user may open a session. A caller reads it and can write none of it.
* **Session.** A caller opens a session over the service's Unix socket. The kernel names both ends (SO_PEERCRED): the service serves the
  one user of the deployment file, the caller speaks only with the service's own user. The answer holds client certificates for this
  session; the calls themselves are mTLS. The caller keeps the keys in memory no file names (:class:`Credential`) and makes its memory
  unreadable for other processes of its user. The certificates count while the connection is open: the session ends with its process.
* **What a session does not prove.** Any process of the permitted user may open a session while nobody holds the same scope. A service
  therefore gives a scope to one session at a time and counts what it did for which session, so a use beside the trial shows.
* :func:`separation_problems` asks, as the caller, whether the separation is real here: other users, state and code out of reach, and no
  known way for the caller's account to become root without a password (a Docker daemon that runs as root is one)."""
from __future__ import annotations

import ctypes
import grp
import hashlib
import json
import os
import pwd
import re
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, places

DEPLOYMENT = Path("/etc/asmh/zones.json")
FORMAT = "asmh-zones/1"
SERVICES = {"signer": "asmh-signer", "broker": "asmh-broker", "controller": "asmh-verification-controller"}
ROOT_HELPERS = frozenset({"/usr/local/sbin/asmh-bench-net"})      # tools/host/asmh-bench-net: takes a slot number and nothing else
UNIT_FILES = tuple(f"/etc/systemd/system/{user}.service" for user in SERVICES.values()) + (
    "/etc/systemd/user/asmh-verification-docker.service",)
SUDO_TAGS = frozenset({"NOPASSWD:", "NOEXEC:", "NOFOLLOW:", "NOMAIL:", "LOG_INPUT:", "LOG_OUTPUT:"})   # any other changes what may run, or how
SUDO_DEFAULTS = re.compile(r"!\s*(?:authenticate|env_reset)\b|(?<!!)\bsetenv\b|\bexempt_group\b|"
                           r"\benv_(?:keep|check)\b[^,]*?(?:\*|\b(?:BASH_ENV|BASHOPTS|SHELLOPTS|PS4|ENV|LD_\w+|PYTHON\w+|PERL\w+)\b)")
ROOT_GROUPS = frozenset({"disk", "shadow", "kmem", "lxd", "incus-admin", "libvirt"})
SOURCE = Path(__file__).resolve().parents[2]
MAX_LINE, MAX_SESSIONS, OPENING_S = 1 << 20, 8, 30.0
CLOSING_S = 10.0                       # how long a caller waits for the service to end its session
_ERRORS = {"PolicyDenied": PolicyDenied, "ValidationError": ValidationError}


def refuse_foreign_code_as_root(root: Path = Path(__file__).resolve().parents[2]) -> None:
    """The owner's commands run with sudo (V-YBB-01). From a checkout, or with a Python environment, that somebody other than root can
    change, that somebody is root at the next command. It cannot protect from a tree that was already changed; it stops the owner from
    making a habit of one that can be."""
    if os.geteuid() != 0:
        return
    for top in {root, Path(sys.prefix).resolve(), Path(sys.executable).resolve()}:
        for p in (top, *top.parents, *(top.rglob("*") if top != Path(sys.base_prefix) and top.is_dir() else ())):
            st = os.lstat(p)
            if st.st_uid != 0 or not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
                raise PolicyDenied(f"{p} is not root's alone, so whoever can change it would be root with this command. Use root's own copy: "
                                   f"cd / && sudo /opt/asmh-zones/venv/bin/python -I -B /opt/asmh-zones/src/tools/... (tools/setup_zones.md, section 2)")


def watched_terminal(proc: Path = Path("/proc")) -> str:
    """Why a program of another user could see what is typed here, or "": such a user's own terminal, a shell of theirs above this process, or
    sudo from one (CR-0087 clause 3). A terminal that root's shell was opened in from outside, such as `wsl -u root`, has none of these."""
    try:
        owner = os.fstat(sys.stdin.fileno()).st_uid
    except (OSError, ValueError, AttributeError):
        owner = 0                                                       # no terminal: the command that asks says so itself
    if owner != 0:
        return f"this terminal belongs to user {owner}"
    if os.environ.get("SUDO_UID", "0") != "0":
        return "this command was started with sudo by another user"
    pid = os.getppid()
    while pid > 1:
        said = dict(line.split(":", 1) for line in (proc / str(pid) / "status").read_text().splitlines() if ":" in line)
        if set(said["Uid"].split()) != {"0"}:
            return f"it was opened from the program {said['Name'].strip()} of another user"
        pid = int(said["PPid"])
    return ""


def refuse_watched_terminal() -> None:
    why = watched_terminal()
    if why:
        raise PolicyDenied(f"no passphrase is asked for here: {why}, and every program of that user could read what you type. Open root's own terminal from "
                           "Windows (wsl -d Ubuntu -u root), or log in as root on a console, and give the command there without sudo (tools/restore.md)")


def deployment(path: str | os.PathLike = DEPLOYMENT) -> dict[str, Any]:
    p = Path(path)
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Unavailable(f"OWNER: no deployment of the signer, the broker and the verification controller ({type(e).__name__}: {p}): tools/setup_zones.md") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or type(doc.get("runner_uid")) is not int or \
            not all(isinstance(doc.get(s), dict) for s in SERVICES):
        raise ValidationError(f"{p} is not an {FORMAT} document with runner_uid, {', '.join(SERVICES)}")
    return doc


def revocations(doc: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """What the owner revoked on this computer (`tools/setup_zones.py revoke`): {"keys": {key id: when and why}, "reservations": {...}}."""
    said = doc.get("revocations", {"keys": {}, "reservations": {}})
    if not isinstance(said, dict) or set(said) != {"keys", "reservations"} or not all(isinstance(v, dict) for v in said.values()):
        raise ValidationError("OWNER: the revocations in the deployment file cannot be read, so no approval counts (tools/setup_zones.md, \"Revoke\")")
    return said


WITHDRAWN = ("approvals", "evidence")


def withdrawn(doc: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """What the owner took back on this computer (`tools/setup_zones.py withdraw`; CR-0137, proposed): {"approvals": {id: when and why}, "evidence": {...}}. The
    control plane cannot write it, so it cannot hold a withdrawal back either."""
    said = doc.get("withdrawn", {k: {} for k in WITHDRAWN})
    if not isinstance(said, dict) or set(said) != set(WITHDRAWN) or not all(isinstance(v, dict) for v in said.values()):
        raise ValidationError("OWNER: the withdrawals in the deployment file cannot be read, so no approval and no evidence counts (tools/setup_zones.md, \"Withdraw\")")
    return said


def register_now(doc: Mapping[str, Any], service: str, whose: str = "owners") -> list[dict[str, Any]]:
    """The reviewer register as `service` counts it: the entries of the owner's last setup, a key that was revoked here since then as revoked."""
    gone = revocations(doc)["keys"]
    return [{**e, "status": "REVOKED"} if e.get("key_id") in gone else dict(e) for e in doc[service].get(whose) or ()]


def open_revocations(doc: Mapping[str, Any]) -> list[str]:
    """The keys revoked here that the installed copy of the reviewer register still names as in use: the register is not updated yet."""
    gone = revocations(doc)["keys"]
    return sorted({str(e["key_id"]) for s in ("broker", "controller") for whose in ("owners", "reviewers") for e in doc[s].get(whose) or ()
                   if e.get("key_id") in gone and e.get("status") == "ACTIVE"})


RESTORING = ".restoring"                 # in a service's directory while it is put back from a backup (asmh.evals.service_backup)


def own_state(path: str | os.PathLike) -> Path:
    """The service's state directory, refused unless it is this user's alone (a renamed stand-in is somebody else's)."""
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise PolicyDenied(f"{path} is not a directory of this service alone")
    if os.path.lexists(Path(path) / RESTORING):
        raise Unavailable(f"OWNER: the restoration of {path} from a backup was cut off: run restore-services again (tools/setup_zones.md)")
    return Path(path)


def code_facts(extra: Mapping[str, Path] | None = None) -> dict[str, str]:
    """{path in the repository: sha256} of the harness code this process has loaded, for the caller to compare with its own."""
    files = {}
    for name, mod in list(sys.modules.items()):
        f = getattr(mod, "__file__", None)
        if name.split(".")[0] == "asmh" and f and Path(f).is_relative_to(SOURCE):
            files[Path(f).relative_to(SOURCE).as_posix()] = Path(f)
    return {rel: hashlib.sha256(p.read_bytes()).hexdigest() for rel, p in sorted({**files, **(extra or {})}.items())}


def code_differences(facts: Mapping[str, str], root: Path = SOURCE) -> list[str]:
    def digest(rel: str) -> str | None:
        try:
            return hashlib.sha256((root / rel).read_bytes()).hexdigest()
        except OSError:
            return None
    return sorted(rel for rel, d in facts.items() if digest(rel) != d)


# ------------------------------------------------------------------------------------------------------------ sessions
def peer(conn: socket.socket) -> tuple[int, int]:
    """(pid, uid) of the other end, as the kernel knows it."""
    pid, uid, _gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return pid, uid


def _line(f: Any) -> dict[str, Any] | None:
    raw = f.readline(MAX_LINE)
    if not raw:
        return None
    try:
        doc = json.loads(raw) if raw.endswith(b"\n") else None
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        raise ValidationError("a session speaks one JSON object per line")
    return doc


class SessionDesk:
    """The service's side, for the users `uids`. `open_(request, pid, uid)` returns (answer, status, end): the answer to send, a callable for
    the session's state whenever the caller asks, and what ends the session; it raises to refuse."""

    def __init__(self, path: str | os.PathLike, *, uids: Iterable[int],
                 open_: Callable[[dict, int, int], tuple[dict, Callable[[], dict], Callable[[], None]]]):
        self.path, self.uids, self._open = Path(path), frozenset(uids), open_
        self.path.unlink(missing_ok=True)
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(self.path))
        os.chmod(self.path, 0o666)                                   # who may connect is decided by the kernel's peer uid, below
        self._sock.listen(16)
        self._slots, self._conns, self._closed = threading.BoundedSemaphore(MAX_SESSIONS), set(), threading.Event()
        threading.Thread(target=self._serve, name="asmh-session-desk", daemon=True).start()

    def _serve(self) -> None:
        while not self._closed.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:                                              # FR-12-2: e.g. no file descriptor free for a moment
                self._closed.wait(0.2)
                continue
            pid, uid = peer(conn)
            if uid not in self.uids or not self._slots.acquire(blocking=False):
                with conn:
                    self._send(conn, _refusal(PolicyDenied(f"user {uid} opens no session here" if uid not in self.uids else "too many sessions")))
                continue
            try:
                threading.Thread(target=self._session, args=(conn, pid, uid), name="asmh-session", daemon=True).start()
            except RuntimeError as e:                                    # no thread can be started now
                self._slots.release()
                with conn:
                    self._send(conn, _refusal(Unavailable(str(e))))

    @staticmethod
    def _send(conn: socket.socket, doc: Mapping[str, Any]) -> bool:
        try:
            conn.sendall(json.dumps(doc).encode() + b"\n")
            return True
        except OSError:
            return False

    def _session(self, conn: socket.socket, pid: int, uid: int) -> None:
        self._conns.add(conn)
        try:
            with conn, conn.makefile("rb") as f:
                conn.settimeout(OPENING_S)
                try:
                    request = _line(f)
                    if request is None:
                        return
                    answer, status, end = self._open(request, pid, uid)
                except (PolicyDenied, ValidationError, Unavailable) as e:
                    self._send(conn, _refusal(e))
                    return
                try:
                    conn.settimeout(None)
                    alive = self._send(conn, answer)
                    while alive and _line(f) is not None:
                        alive = self._send(conn, status())
                finally:
                    end()                                                # before the connection closes: the caller waits for that
        except (OSError, ValidationError):
            return                                                       # the caller broke off or said nonsense: its session is over
        finally:
            self._conns.discard(conn)
            self._slots.release()

    def close(self) -> None:
        self._closed.set()
        for s in (self._sock, *self._conns):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self._sock.close()
        self.path.unlink(missing_ok=True)


def _refusal(e: Exception) -> dict[str, str]:
    return {"error": type(e).__name__, "detail": str(e)}


def private_memory() -> None:
    """Other processes of this user can no longer read this process's memory, files or environment (prctl PR_SET_DUMPABLE 0)."""
    if ctypes.CDLL(None, use_errno=True).prctl(4, 0) != 0:
        raise Unavailable("this process cannot make its memory private")


class Credential:
    """One client certificate of a session and the CA it trusts. The key is in anonymous memory, never in a file with a name."""

    def __init__(self, ca_pem: str, cert: str, key: str):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_verify_locations(cadata=ca_pem)
        fd = os.memfd_create("asmh-credential", os.MFD_CLOEXEC)
        try:
            with open(fd, "wb", closefd=False) as f:
                f.write((cert + key).encode())
            self.context.load_cert_chain(f"/proc/self/fd/{fd}")
        finally:
            os.close(fd)


class ServiceSession:
    """The caller's side: `answer` is what the service granted. Closing it, or the end of this process, ends the session."""

    def __init__(self, service: str, request: Mapping[str, Any], *, doc: Mapping[str, Any], checkout: Path = SOURCE):
        entry = doc[service]
        want = pwd.getpwnam(entry["user"]).pw_uid
        self.service, self._lock = service, threading.Lock()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(60.0)
        try:
            try:
                self._sock.connect(entry["socket"])
            except PermissionError:
                raise PolicyDenied(f"OWNER: this account may not reach the socket of the {service} service {entry['socket']}: tools/setup_zones.md") from None
            except OSError as e:
                raise Unavailable(f"OWNER: the {service} service does not run ({type(e).__name__}): tools/setup_zones.md") from None
            self.uid = peer(self._sock)[1]
            if self.uid != want:
                raise PolicyDenied(f"user {self.uid} answers in the place of the {service} service's user {entry['user']} ({want})")
            private_memory()
            self._file = self._sock.makefile("rb")
            self.answer = self._ask(request)
            old = code_differences(self.answer["code"], checkout)
            if old:
                raise PolicyDenied(f"OWNER: the {service} service runs other code than this checkout ({len(old)} files, first "
                                   f"{old[0]}): install this commit (tools/setup_zones.md)")
        except BaseException:
            self.close()
            raise

    def _ask(self, doc: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            try:
                try:
                    self._sock.sendall(json.dumps(doc).encode() + b"\n")
                except OSError:                                          # it may have refused and closed before it was asked (V-XA-05)
                    pass
                reply = _line(self._file)
            except (OSError, ValidationError) as e:
                raise Unavailable(f"the {self.service} service did not answer: {type(e).__name__}") from None
        if reply is None:
            raise Unavailable(f"the {self.service} service ended the session")
        if "error" in reply:
            raise _ERRORS.get(reply["error"], Unavailable)(f"{self.service}: {reply.get('detail')}")
        return reply

    def status(self) -> dict[str, Any]:
        return self._ask({"ask": "status"})

    def close(self) -> None:
        """Returns when the service has ended the session, so that the next one of this project can open at once."""
        try:
            self._sock.shutdown(socket.SHUT_WR)
            self._sock.settimeout(CLOSING_S)
            while self._sock.recv(65536):
                pass
        except OSError:                                                  # it ended before, or the service is gone or stuck
            pass
        self._sock.close()


# ---------------------------------------------------------------------------------------- is the separation real here?
def separation_problems(path: str | os.PathLike = DEPLOYMENT, *, checkout: Path = SOURCE, units: tuple[str, ...] = UNIT_FILES) -> list[str]:
    """Why a program of this account could use the services' keys without them (empty: it could not, as far as asked here). Asked as the
    caller's own user, by trying: nothing is read or changed."""
    if os.geteuid() == 0:
        return ["this process runs as root: no user separation binds it"]
    try:
        doc = deployment(path)
    except (Unavailable, ValidationError) as e:
        return [str(e)]
    out, uids = _writable(Path(path), "the deployment file"), {}
    for service in SERVICES:
        e = doc[service]
        try:
            uids[service] = pwd.getpwnam(e["user"]).pw_uid
        except KeyError:
            out.append(f"{service}: no operating system user {e.get('user')!r}")
            continue
        if uids[service] in (0, os.geteuid()):
            out.append(f"{service}: its user {e['user']} is this process's own or root")
        try:
            os.listdir(e["state"])
            out.append(f"{service}: this account can open its state {e['state']}")
        except PermissionError:
            pass
        except OSError as x:
            out.append(f"{service}: its state cannot be asked for ({type(x).__name__}: {e['state']})")
        out += _writable(Path(e["state"]).parent, f"{service}: the place of its state")
    out += places.shared({f"the state of the {s}": doc[s]["state"] for s in SERVICES}, may_be_closed=True)      # DEC28-08
    if len(set(uids.values())) != len(uids):
        out.append("two of the services share one user")
    if os.access(doc["signer"].get("register", ""), os.W_OK):
        out.append("this account can write the published key register")
    python = Path(doc.get("python") or "/nonexistent")
    trees = [Path(doc.get("code") or "/nonexistent")]
    if (python.parent.parent / "pyvenv.cfg").exists():               # with its packages and, beside it, the signer's programs
        trees += [python.parent.parent, python.parent.parent.parent / "bin"]
    for p in (*trees, python):
        out += _writable(p, "the services' code")
    for p in trees:
        out += _tree_writable(p, "the services' code")
    for unit in units:
        if os.path.lexists(unit):
            out += _writable(Path(unit), "a service's unit file")
    return out + root_ways() + lost_limits()


def _tree_writable(root: Path, what: str) -> list[str]:
    """The first thing under `root` that somebody who is not root could change."""
    for where, dirs, files in os.walk(root):
        for name in (*dirs, *files):
            p = os.path.join(where, name)
            try:
                st = os.lstat(p)
            except OSError as e:
                return [f"{what} cannot be asked for ({type(e).__name__}: {p})"]
            if st.st_uid != 0 or not stat.S_ISLNK(st.st_mode) and os.access(p, os.W_OK):
                return [f"{what} can be changed by somebody who is not root ({p})"]
    return []


def _writable(path: Path, what: str) -> list[str]:
    for p in (path, *path.parents):
        try:
            st = os.stat(p)
        except OSError as e:
            return [f"{what} cannot be asked for ({type(e).__name__}: {p})"]
        if st.st_uid != 0 or os.access(p, os.W_OK) and not st.st_mode & stat.S_ISVTX:
            return [f"{what} can be replaced by somebody who is not root ({p})"]
    return []


def _said(*argv: str) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})
        return r.returncode, r.stdout
    except FileNotFoundError:
        return 127, ""
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, type(e).__name__


def root_ways(*, sockets: tuple[str, ...] = ("/run/docker.sock", "/run/containerd/containerd.sock", "/run/podman/podman.sock",
                                             "/var/lib/lxd/unix.socket", "/var/snap/lxd/common/lxd/unix.socket",
                                             "/var/lib/incus/unix.socket", "/run/libvirt/libvirt-sock"),
              interop: str = "/proc/sys/fs/binfmt_misc", mounts: str = "/proc/mounts") -> list[str]:
    """The ways of these kinds by which a program of this account becomes root without a password: every boundary between users is then
    only a convention. A list of known ways, asked by trying where that changes nothing; it cannot show that there is no other."""
    out = [f"this account can write {s}: a container started there as root reads every file (rootless Docker: tools/setup_zones.md)"
           for s in sockets if os.access(s, os.W_OK)]
    code, text = _said("docker", "info", "--format", "{{json .SecurityOptions}}")
    if code == 0 and "name=rootless" not in text and not out:
        out.append("the Docker daemon this account uses is not rootless: a container started there as root reads every file")
    out += [f"this account is in the group {g}, which opens root's files or programs" for g in sorted(_groups() & ROOT_GROUPS)]
    if _said("sudo", "-n", "true")[0] == 0:
        out.append("sudo runs 'true' for this account without a password, so it runs more than the root helpers")
    code, text = _said("sudo", "-n", "-l")
    if code == 0:
        out += _sudo_rules(text)
    try:
        doors = [p for p in Path(interop).glob("WSLInterop*") if p.read_text().startswith("enabled")]
    except OSError:
        doors = []
    if doors:
        out.append("Windows programs start from here (WSL interop): `wsl.exe -u root` needs no password")
    try:
        rows = [line.split() for line in Path(mounts).read_text().splitlines()]
    except OSError:
        rows = []
    out += [f"a Windows drive is mounted and writable ({r[1]}): what starts there may start `wsl.exe -u root`" for r in rows
            if len(r) > 3 and r[2] in ("9p", "drvfs") and r[0][1:2] == ":" and os.access(r[1].replace("\\040", " "), os.W_OK)]
    return out


def _groups() -> set[str]:
    names = set()
    for g in {os.getegid(), *os.getgroups()}:
        try:
            names.add(grp.getgrgid(g).gr_name)
        except KeyError:
            pass
    return names


def _sudo_rules(text: str) -> list[str]:
    """What `sudo -n -l` lists beyond the root helpers, each as a plain NOPASSWD rule."""
    head, _, rules = text.partition("may run the following commands")
    out, lines = [], (rules or text).splitlines()
    loose = SUDO_DEFAULTS.search(" ".join(head.split()) if rules else "")
    if loose:
        out.append(f"sudo's defaults for this account hold {loose.group(0)!r}: a program or its environment then passes unasked")
    helpers = set()
    for line in lines:
        tags = set(re.findall(r"\b[A-Z_]+:", line))
        if "NOPASSWD:" not in tags:
            continue
        for part in re.split(r"\b[A-Z_]+:", line, maxsplit=1)[1].split(","):
            command = re.sub(r"\b[A-Z_]+:", "", part).strip()
            if command not in ROOT_HELPERS:
                out.append(f"sudo runs {command!r} for this account without a password")
            elif tags - SUDO_TAGS:
                out.append(f"sudo runs {command!r} for this account with {' '.join(sorted(tags - SUDO_TAGS))} an environment of its choice")
            else:
                helpers.add(command)
    return out + [p for h in sorted(helpers) for p in _writable(Path(h), "a root helper")]


def lost_limits() -> list[str]:
    """Limits that the harness gives its containers and this engine only pretends to keep: without the kernel's control groups a rootless
    Docker starts a container all the same, with a warning, and it may then use all memory and start any number of processes."""
    code, text = _said("docker", "info", "--format", "{{.MemoryLimit}} {{.PidsLimit}} {{.CPUCfsQuota}}")
    if code != 0:
        return []                                         # no engine: no container either
    kept = dict(zip(("memory", "number of processes", "processor time"), text.split()))
    lost = [name for name, on in kept.items() if on != "true"]
    if len(kept) != 3:
        return ["the Docker engine does not say which limits of a container it keeps"]
    return [f"the Docker engine does not keep a container's limit of {', '.join(lost)} (tools/setup_zones.md, control groups)"] if lost else []


def main() -> int:
    """`python -m asmh.security.zones`, as the runner's user: what still keeps the services from being separate; nothing is changed."""
    problems = separation_problems()
    print(json.dumps({"user": pwd.getpwuid(os.geteuid()).pw_name, "problems": problems}, indent=1))
    return 1 if problems else 0


__all__ = ["DEPLOYMENT", "Credential", "ServiceSession", "SessionDesk", "code_differences", "code_facts", "deployment", "lost_limits", "own_state",
           "peer", "private_memory", "root_ways", "separation_problems"]

if __name__ == "__main__":
    sys.exit(main())
