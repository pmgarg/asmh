"""S1.9.7 runtime isolation checks (CHK-12 at run time): every container the verifier starts is checked against the
trust-zone profile it claims BEFORE it runs. CHK-12 proves the profile table obeys ISO-1..4; this module proves the
actual `docker run` argv obeys the profile, so a drifted flag tuple, an extra mount or a widened capability is a refusal,
never a weaker run (fail closed: PolicyDenied, the controller records UNVERIFIABLE).

Owner decision 8 (2026-12-23, FR-VR-14; trust-zones.yaml mounts frozen_candidate mode ro in every candidate profile):
the candidate is mounted READ-ONLY at /ws in EVERY profile that runs candidate code; a build writes only into its
separate output folder /out (ASMH_BUILD_OUT, PYTHONPYCACHEPREFIX under it; build profile only). A writable /ws is refused.

Profiles (design/baseline/05-contracts/trust-zones.yaml):
  candidate_build       frozen candidate ro + its own empty output folder /out rw, no network (stricter than
                        registry_proxy_only), no protected store
  candidate_own_tests   level 1: the candidate's own tests (frozen candidate ro, report directory /out); no protected
                        store, no network
  candidate_in_process  frozen candidate ro + ONE per-criterion test subset ro + the trusted runner ro, network none,
                        result directory written by the trusted runner (ISO-2 exception); only CAP_SETUID/CAP_SETGID
  candidate_blackbox    frozen candidate ro, network = a per-run internal network (test_interface_only), no protected
                        store; CR-0022: plus /work rw, only the controller's size-capped per-test volume (a test
                        with a disk expectation), which the controller lists after it stopped the candidate
  blackbox_driver       the controller's test driver (Z3 side): protected subset ro + result directory, same network
"""
from __future__ import annotations

from dataclasses import dataclass

from asmh.core.api import PolicyDenied

PROFILES = ("candidate_build", "candidate_own_tests", "candidate_in_process", "candidate_blackbox", "blackbox_driver")
UNTRUSTED = frozenset({"candidate_build", "candidate_own_tests", "candidate_in_process", "candidate_blackbox"})
# container target -> required mode ("rw" / "ro") per profile
MOUNTS = {
    "candidate_build": {"/ws": "ro", "/out": "rw"},           # /out: the build's separate output folder (decision 8)
    "candidate_own_tests": {"/ws": "ro", "/out": "rw"},
    "candidate_in_process": {"/ws": "ro", "/protected": "ro", "/runner/inproc_runner.py": "ro", "/out": "rw"},
    "candidate_blackbox": {"/ws": "ro", "/work": "rw"},      # /work: CR-0022, only the controller's per-test volume
    "blackbox_driver": {"/protected": "ro", "/out": "rw"},
}
REQUIRED_MOUNTS = {"candidate_build": {"/ws", "/out"}, "candidate_own_tests": {"/ws", "/out"},
                   "candidate_in_process": {"/ws", "/protected", "/runner/inproc_runner.py"},
                   "candidate_blackbox": {"/ws"}, "blackbox_driver": {"/protected", "/out"}}
CAP_ADD = {"candidate_in_process": {"SETUID", "SETGID"}}
USERS = {"candidate_in_process": "0:0"}                       # the trusted runner drops the candidate side to 10001
DEFAULT_USER = "10001:10001"
ENV_ALLOWED = frozenset({"PYTHONHASHSEED", "PYTHONDONTWRITEBYTECODE", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "TZ", "HOME",
                         "ASMH_TARGET_HOST", "ASMH_TARGET_PORT", "ASMH_TARGET", "ASMH_READY_S", "ASMH_TARGET_PORTS",
                         "ASMH_BUILD_OUT", "PYTHONPYCACHEPREFIX"})
# decision 8: the build's output folder (and Python's bytecode cache under it); only the build profile sets them
BUILD_ONLY_ENV = frozenset({"ASMH_BUILD_OUT", "PYTHONPYCACHEPREFIX"})
ENV_DRIVER_ONLY = frozenset({"ASMH_TARGET_HOST", "ASMH_TARGET_PORT", "ASMH_TARGET", "ASMH_READY_S",
                             "ASMH_TARGET_PORTS"})
FORBIDDEN_FLAGS = ("--privileged", "--pid", "--uts", "--userns", "--device", "--volumes-from", "--mount",
                   "--add-host", "--dns", "--link", "--publish", "-p", "--publish-all", "-P", "--security-opt=seccomp",
                   "--cgroupns", "--gpus", "--runtime", "--sysctl", "--group-add", "--env-file=")
REQUIRED_PAIRS = (("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges"))
REQUIRED_PRESENT = ("--read-only", "--memory", "--pids-limit")
# flags whose next argv element is their value
VALUED = frozenset({"--network", "--cap-drop", "--cap-add", "--security-opt", "--memory", "--memory-swap", "--cpus",
                    "--pids-limit", "--ipc", "--tmpfs", "--user", "--env-file", "-v", "--volume", "-w", "--workdir",
                    "-e", "--env", "--name", "--label", "--network-alias", "--stop-timeout", "--pid", "--uts",
                    "--userns", "--device", "--volumes-from", "--mount", "--add-host", "--dns", "--link", "--publish",
                    "-p", "--cgroupns", "--gpus", "--runtime", "--sysctl", "--group-add", "--entrypoint"})


@dataclass(frozen=True)
class RunSpec:
    options: tuple[tuple[str, str | None], ...]     # (flag, value) in order
    image: str
    command: tuple[str, ...]


def parse_run(argv: list[str] | tuple[str, ...]) -> RunSpec:
    """Split a `docker run ...` argv into options, image and command. Unknown option shapes are refused."""
    a = list(argv)
    if a[:2] != ["docker", "run"]:
        raise PolicyDenied(f"not a docker run invocation: {a[:2]!r}")
    i, opts = 2, []
    while i < len(a):
        t = a[i]
        if not t.startswith("-"):
            return RunSpec(tuple(opts), t, tuple(a[i + 1:]))
        if "=" in t and t.startswith("--"):
            k, v = t.split("=", 1)
            opts.append((k, v))
            i += 1
        elif t in VALUED:
            if i + 1 >= len(a):
                raise PolicyDenied(f"docker option {t} has no value")
            opts.append((t, a[i + 1]))
            i += 2
        elif t in ("--rm", "-d", "--detach", "--read-only", "--init", "-i", "-t", "--privileged", "--publish-all",
                   "-P"):
            opts.append((t, None))
            i += 1
        else:
            raise PolicyDenied(f"unrecognised docker option {t!r}: refused rather than guessed")
    raise PolicyDenied("docker run without an image")


def problems(argv, profile: str, *, internal_networks: frozenset[str] | set[str] = frozenset(),
             launch_names: frozenset[str] | set[str] = frozenset(),
             work_volumes: frozenset[str] | set[str] = frozenset()) -> list[str]:
    """Every way the argv departs from the profile (empty = conforms). `launch_names` (CR-0020): the startup settings
    the controller validated for this candidate launch; allowed only in candidate_blackbox, never a reserved name or a
    variable the profile sets itself. `work_volumes` (CR-0022): the size-capped volume the controller created for this
    test's writable working directory; the only named-volume source allowed, only at /work of candidate_blackbox."""
    if profile not in PROFILES:
        return [f"unknown isolation profile {profile!r}"]
    try:
        spec = parse_run(argv)
    except PolicyDenied as e:
        return [str(e)]
    p: list[str] = []
    opts = spec.options
    flags = [k for k, _ in opts]
    vals = lambda k: [v for f, v in opts if f == k]  # noqa: E731
    for f in FORBIDDEN_FLAGS:
        if f.endswith("="):
            if any(k == f[:-1] and v != "/dev/null" for k, v in opts):
                p.append(f"{f[:-1]} other than /dev/null")
        elif "=" in f:
            k, v = f.split("=", 1)
            if any(fk == k and (fv or "").startswith(v) for fk, fv in opts):
                p.append(f"forbidden option {f}")
        elif f in flags:
            p.append(f"forbidden option {f}")
    for k, v in REQUIRED_PAIRS:
        if v not in vals(k):
            p.append(f"missing {k} {v}")
    for k in REQUIRED_PRESENT:
        if k not in flags:
            p.append(f"missing {k}")
    if vals("--env-file") != ["/dev/null"]:
        p.append("environment must start empty (--env-file /dev/null exactly once)")
    for k in ("--ipc",):
        if vals(k) != ["none"]:
            p.append(f"{k} must be none")
    users = vals("--user")
    want_user = USERS.get(profile, DEFAULT_USER)
    if users != [want_user]:
        p.append(f"user must be {want_user}, got {users!r}")
    caps = set(vals("--cap-add"))
    if not caps <= CAP_ADD.get(profile, set()):
        p.append(f"capabilities beyond the profile: {sorted(caps - CAP_ADD.get(profile, set()))}")
    nets = vals("--network") + vals("--net")
    if profile in ("candidate_build", "candidate_own_tests", "candidate_in_process"):
        if nets != ["none"]:
            p.append(f"network must be none, got {nets!r}")
    else:
        if len(nets) != 1 or nets[0] in ("host", "bridge", "default", "none") or nets[0].startswith("container:") \
                or nets[0] not in internal_networks:
            p.append(f"network must be one per-run internal network, got {nets!r}")
    for v in vals("-e") + vals("--env"):
        name = (v or "").split("=", 1)[0]
        if "=" not in (v or ""):
            p.append(f"environment variable {name!r} inherited from the host")
        elif name in launch_names and profile == "candidate_blackbox" and name not in ENV_ALLOWED \
                and _reserved(name) is None:
            continue
        elif name not in ENV_ALLOWED or (name in ENV_DRIVER_ONLY and profile != "blackbox_driver") \
                or (name in BUILD_ONLY_ENV and profile != "candidate_build"):
            p.append(f"environment variable {name!r} not allowed for {profile}")
    seen: dict[str, str] = {}
    for v in vals("-v") + vals("--volume"):
        parts = (v or "").split(":")
        if len(parts) not in (2, 3):
            p.append(f"mount {v!r} must be host:container[:mode]")
            continue
        src, dst, mode = parts[0], parts[1], (parts[2] if len(parts) == 3 else "rw")
        if dst == "/work" and not (profile == "candidate_blackbox" and src in work_volumes and mode == "rw,nocopy"):
            p.append(f"mount /work must be the controller's per-test working-directory volume (CR-0022), got {src!r}")
        elif dst != "/work" and ("docker.sock" in src or src in ("/", "/var/run", "/run", "/proc", "/sys", "/dev")
                                 or not src.startswith("/")):
            p.append(f"mount source {src!r} forbidden")
        allowed = MOUNTS[profile]
        if dst not in allowed:
            p.append(f"mount target {dst!r} not in the {profile} profile")
        elif allowed[dst] == "ro" and mode != "ro":
            p.append(f"mount {dst} must be read-only")
        elif mode not in ("ro", "rw") and not (dst == "/work" and mode == "rw,nocopy"):
            p.append(f"mount mode {mode!r} not allowed")
        if dst in seen:
            p.append(f"mount target {dst} twice")
        seen[dst] = mode
    missing = REQUIRED_MOUNTS[profile] - set(seen)
    if missing:
        p.append(f"profile mounts missing: {sorted(missing)}")
    if profile in UNTRUSTED and profile != "candidate_in_process" and "/protected" in seen:
        p.append("ISO-1: an untrusted profile mounts the protected store")
    for t in vals("--tmpfs"):
        if not (t or "").startswith("/tmp:"):
            p.append(f"tmpfs {t!r} outside /tmp")
    return p


def _reserved(name: str) -> str | None:
    from asmh.verify.launch import reserved_launch_name
    return reserved_launch_name(name, ENV_ALLOWED)


def enforce(argv, profile: str, *, internal_networks=frozenset(), launch_names=frozenset(),
            work_volumes=frozenset()) -> None:
    """Refuse (PolicyDenied) a container whose argv departs from its profile. Called before every docker run."""
    p = problems(argv, profile, internal_networks=internal_networks, launch_names=launch_names,
                 work_volumes=work_volumes)
    if p:
        raise PolicyDenied(f"isolation profile {profile} violated: " + "; ".join(p))
