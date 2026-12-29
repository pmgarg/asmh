"""The production composition root of a qualified-trial deployment (checkpoint 24 round 4; S1.13.1, S1.13.2, S1.13.4,
S1.18.1): what the deployment's own configuration composes onto the control plane before
``asmh.evals.production.QualifiedTrialRunner`` runs a trial, and what a development run reports when the owner's
pieces are not there.

Data protection (NFR-PR-01/02/03/04/07). ``compose_data_protection(cp, config_path, ...)`` reads the deployment's
data-protection file (``$ASMH_DATA_PROTECTION_CONFIG``, format ``asmh-data-protection-deployment/1``) and calls
``ControlPlane.compose_data_protection`` with it: per-project KMS and protected store under ``data_root``, retention and
legal holds (LifecycleJob), the BackupSchedule over the state store and the protected data, the KMS key backup at the
SEPARATE custodian target under the custodian's key, and the evidence, artifact, log and temporary roots of the
boundary. ``trial_maintenance(cp, project_id)`` gives the conductor the trial project's maintenance jobs AND the
operations project's (``data_lifecycle``, ``kms_backup``, ``backup``, ``restore_drill``, ``data_protection_check``),
so the production runner itself runs the daily backup and the monthly restore drill.

QA signer register (FR-VR-32/36, K07). ``ProtectedQaSigners(path, checkout=...)`` is the ``qa_signers`` port of D's
ProductValidation: the owner-provisioned ``governance/reviewers/qa-signers.json`` as the workflow fetched it from the
PROTECTED governance ref to the runner's temp directory (``$ASMH_QA_SIGNER_REGISTER``), re-read at every use. The
dispatched checkout's copy is never the trust anchor. ``production_verification_plane_of`` composes D's verification
plane with it, and refuses while the register has no ACTIVE entry of the required use.

Owner-provided pieces (never created here): the dm-crypt volume(s) holding every path of the data-protection file;
the KMS custodian key file and the KMS wrapping key file (each 32 random bytes, mode 0600, outside the checkout, on another
encrypted volume than the data); a recovery copy of them, tried and signed, if the owner wants one (asmh.evals.key_recovery, CR-0106); the
custodian target directory on a volume separate from the data, backups and drills; the QA signer register entry (the
QA person's OpenSSH Ed25519 public key, use QUALIFIED, added by the owner through the key ceremony).

Fail closed. A QUALIFIED composition (``qualified=True``) raises PolicyDenied naming the exact missing configuration;
a DEVELOPMENT composition returns the same problems in its status (and logs them as a warning), so a development run
records the gap explicitly in its report and continues on synthetic or public data only.

Trust anchors: the data-protection file and the two key files are the deployment's (runner service user, outside the
checkout); the encryption check reads the kernel's mount table and the dm device tree (never a flag); the QA register
is the protected governance ref's copy. Probes (tests/dev/test_at_production_root.py): ABSENT (no file, no key, no
register), EMPTY (an empty register, an empty key file), OLDER COPY / ALTERNATE PATH (a register or key inside the
dispatched checkout), ALTERED (a register entry whose key id is not its key's fingerprint; a key file readable by
others).
"""
from __future__ import annotations

import json
import logging
import os
import stat
from datetime import datetime
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, key_counts, places

DATA_PROTECTION_ENV = "ASMH_DATA_PROTECTION_CONFIG"
QA_REGISTER_ENV = "ASMH_QA_SIGNER_REGISTER"
DATA_PROTECTION_FORMAT = "asmh-data-protection-deployment/1"
CUSTODIAN_KEY_BYTES = 32
# the boundary paths of the data-protection file, each with the owner action that provides it
PATH_KEYS: Mapping[str, str] = {
    "data_root": "the KMS and protected data store directory, on the owner's dm-crypt volume",
    "backups_root": "the daily backup target, on the owner's dm-crypt volume",
    "drills_root": "the restore-drill scratch directory, on the owner's dm-crypt volume",
    "evidence_root": "the evidence stores, on the owner's dm-crypt volume",
    "artifacts_root": "the artifact stores, on the owner's dm-crypt volume",
    "logs_dir": "the sealed plane logs, on the owner's dm-crypt volume",
    "temp_dir": "the plane's temporary files (TMPDIR of the runner service), on the owner's dm-crypt volume",
    "kms_custody_root": "the KMS custodian target, on a dm-crypt volume SEPARATE from data, backups and drills",
}
KEY_FILE = "kms_custodian_key_file"
SIGNERS_KEY_NAMES = {KEY_FILE: "kms-custodian.key", "kms_master_key_file": "kms-wrapping.key"}     # on the custody volume (tools/setup_zones.py)
STAGED = ".next"                                 # behind the name of a key file that takes the old one's place (tools/setup_zones.py)
MASTER_KEY_FILE = "kms_master_key_file"          # wraps the project keys in the KMS file (SEC-09, owner decision 10)
OPERATIONS_PROJECT = "operations_project"
RETENTION = "retention_days"
# the operations project's jobs a qualified trial needs from the production root (NFR-PR-02/07, Fpolicy-05)
DATA_PROTECTION_JOBS = ("backup", "data_lifecycle", "data_protection_check", "kms_backup", "restore_drill")

log = logging.getLogger("asmh.deployment")


def _inside(path: Path, checkout: Path | str | None) -> bool:
    if checkout is None:
        return False
    try:
        return path.resolve().is_relative_to(Path(checkout).resolve())
    except OSError:
        return True


@dataclass
class DataProtectionStatus:
    """What the production root composed: ``composed`` (ControlPlane.compose_data_protection ran), ``problems`` (empty:
    data protection holds), ``config`` (the file it read) and the operations project. A development run puts
    ``as_report()`` in its report (the gap recorded explicitly)."""
    qualified: bool
    composed: bool = False
    problems: list[str] = field(default_factory=list)
    config: str | None = None
    operations_project: str | None = None
    recovery: str = "not looked at: data protection is not composed"         # CR-0106: said, and no condition of a run

    def as_report(self) -> dict[str, Any]:
        return {"qualified": self.qualified, "composed": self.composed, "problems": list(self.problems),
                "config": self.config, "operations_project": self.operations_project,
                "recovery": self.recovery, "holds": self.composed and not self.problems}


def data_protection_config_problems(config_path: str | os.PathLike | None, *,
                                    checkout: Path | str | None, key_files: str = "own") -> tuple[dict[str, Any] | None, list[str]]:
    """(the parsed data-protection file or None, its problems). Every problem names the exact configuration missing
    and the owner's action that provides it. `key_files`: "own", this process reads them, so they are its user's; "held", the owner's
    commands as root, whoever's they are; "away", another user's service holds them and this process does not look (owner choice A)."""
    if not config_path or not str(config_path).strip():
        return None, [f"OWNER: no data-protection deployment file (${DATA_PROTECTION_ENV}, format "
                      f"{DATA_PROTECTION_FORMAT}: {OPERATIONS_PROJECT}, {', '.join(PATH_KEYS)}, {KEY_FILE}, "
                      f"{MASTER_KEY_FILE})"]
    p = Path(config_path).expanduser()
    if _inside(p, checkout):
        return None, [f"${DATA_PROTECTION_ENV} names a file inside the dispatched checkout ({p}): the deployment's "
                      "file lives outside it (the runner service's configuration)"]
    if not p.is_file():
        return None, [f"OWNER: the data-protection deployment file {p} does not exist"]
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return None, [f"the data-protection deployment file {p} is not readable JSON ({type(e).__name__})"]
    if not isinstance(doc, dict) or doc.get("format") != DATA_PROTECTION_FORMAT:
        return None, [f"the data-protection deployment file {p} is not {DATA_PROTECTION_FORMAT}"]
    out = []
    if not isinstance(doc.get(OPERATIONS_PROJECT), str) or not doc[OPERATIONS_PROJECT].startswith("prj_"):
        out.append(f"OWNER: {OPERATIONS_PROJECT} (the project id the lifecycle, backup and drill records are kept in)")
    for k, what in PATH_KEYS.items():
        v = doc.get(k)
        if not isinstance(v, str) or not os.path.isabs(v):
            out.append(f"OWNER: {k}: {what} (an absolute path)")
        elif _inside(Path(v), checkout):
            out.append(f"{k} ({v}) lies inside the dispatched checkout")
    out += places.shared({k: doc[k] for k in PATH_KEYS if isinstance(doc.get(k), str) and os.path.isabs(doc[k])})        # DEC28-08
    out += _key_file_problems(doc.get(KEY_FILE), checkout, key_files=key_files)
    out += _key_file_problems(doc.get(MASTER_KEY_FILE), checkout, MASTER_KEY_FILE, key_files=key_files)
    out += [f"{name} lies inside {k}: it must not be copied with what it protects" for name in (KEY_FILE, MASTER_KEY_FILE)
            for k in PATH_KEYS if isinstance(doc.get(name), str) and isinstance(doc.get(k), str) and _inside(Path(doc[name]), doc[k])]
    out += _retention(doc.get(RETENTION))[1]
    return doc, out


def _retention(doc: Any) -> tuple[dict[tuple[str, str], int], list[str]]:
    """The file's optional `retention_days` (NFR-PR-02 "configured per data class and project"; SEC-01):
    {"*" or a project id: {data class: whole days}} as ((project, class) -> days, problems). At least two: the content of a day ends when all of it is at most that old
    (scope_due), so a period of one day would end while the day runs."""
    from asmh.security.api import DEFAULT_RETENTION_DAYS
    if doc is None:
        return {}, []
    want = f"{RETENTION} is {{\"*\" or a project id: {{data class: whole days, at least 2}}}}"
    if not isinstance(doc, dict) or not all(isinstance(v, dict) for v in doc.values()):
        return {}, [want]
    out, bad = {}, []
    for project, classes in doc.items():
        for tag, days in classes.items():
            if (project != "*" and not project.startswith("prj_")) or tag not in DEFAULT_RETENTION_DAYS \
                    or type(days) is not int or days < 2:
                bad.append(f"{want}; not {project!r}: {tag!r}: {days!r}")
            else:
                out[(project, tag)] = days
    return out, bad


_held: dict[str, bytes] = {}                       # what `leave_root` read: path of a key file -> its content


def key_file(path: str | os.PathLike) -> bytes:
    """The content of one of the two key files."""
    return _held.get(os.fspath(path)) or Path(path).read_bytes()


def signers_key(path: str | os.PathLike) -> bool:
    """Whether root took this key from the signer's own file (`leave_root`)."""
    return os.fspath(path) in _held


def key_bytes(doc: Mapping[str, Any]) -> tuple[bytes, bytes]:
    """(the custodian key, the KMS wrapping key) of a data-protection file without problems."""
    return key_file(doc[KEY_FILE]), key_file(doc[MASTER_KEY_FILE])


def signers_key_paths(zoned: Mapping[str, Any]) -> dict[str, str]:
    """name -> where the signer's key file lies, by root's deployment file alone: beside the signer's own directory."""
    return {name: os.path.join(os.path.dirname(zoned["signer"]["state"]), f) for name, f in SIGNERS_KEY_NAMES.items()}


def keys_of_the_signer(zoned: Mapping[str, Any], *, lost: bool = False) -> dict[str, tuple[str, bytes]]:
    """V-TBB-01: name -> (path, content) of the two key files that root's own deployment file names, each the signer's user's alone. Root takes
    a key from nowhere else: the data-protection file is the runner's, and a key that it names could be one that the runner knows.
    `lost`: files that are gone are left out, for the commands of the way back; else they are refused. A file of anybody else is always
    refused, the runner's too (V-RAA-03): the signer's keys are made as the signer's."""
    import pwd
    files, out = zoned["signer"].get("key_files"), {}
    if not isinstance(files, dict) or set(files) != {KEY_FILE, MASTER_KEY_FILE}:
        if lost:
            return {}
        raise PolicyDenied("OWNER: the two wrapping keys are not the signer's yet: tools/setup_zones.md, section 4, then this command again")
    signer = pwd.getpwnam(zoned["signer"]["user"]).pw_uid
    for name, path in files.items():
        content = None
        try:
            with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid != signer:
                    raise PolicyDenied(f"OWNER: {path} is not a file of the signer's user alone: look at it (tools/setup_zones.md, section 4)")
                if len(content := f.read(CUSTODIAN_KEY_BYTES + 1)) != CUSTODIAN_KEY_BYTES:
                    raise PolicyDenied(f"OWNER: {path} is not a key of {CUSTODIAN_KEY_BYTES} bytes: put it back with recover-keys (tools/restore.md)")
        except FileNotFoundError:
            pass
        except OSError as e:
            raise PolicyDenied(f"OWNER: {path} cannot be read ({type(e).__name__}): look at it (tools/setup_zones.md, section 4)") from None
        if content is not None:
            out[name] = (path, content)
        elif not lost:
            raise PolicyDenied(f"OWNER: {path} is gone: tools/restore.md, \"The custody volume is lost\", and tools/setup_zones.md, section 4")
    return out


def leave_root(config: str | os.PathLike | None, first: Callable[[], Any] = lambda: None) -> Any:
    """For the owner's commands, which `sudo` runs because the two key files are the signer's: from a tree that is root's alone, read these
    two (:func:`keys_of_the_signer`; what the data-protection file says of them must agree), do `first` (what needs root: the files of the
    three services), then be the user of the data-protection file for good. The answer is `first`'s. Everything else, the stores, the
    backups, the drive and what is written, is touched as that user: root would follow a link that a program of that user put there, or give
    it a file it may not have. The kernel lets no other
    process of that user look into this one (not dumpable since the change of user), which the keys in its memory need.
    Nothing to do for a process that is not root, and for a deployment that is root's own."""
    if os.geteuid() != 0 or not config:
        return first()
    import ctypes
    import pwd

    from asmh.evals import service_backup
    from asmh.security.api import refuse_foreign_code_as_root
    zoned = service_backup.zones()
    try:
        with open(Path(config).expanduser(), "rb") as f:
            uid, doc = os.fstat(f.fileno()).st_uid, json.loads(f.read())
        user = pwd.getpwuid(uid)
    except (OSError, ValueError, KeyError) as e:
        raise PolicyDenied(f"the data-protection file {config} cannot be read, or its user is not known: {e}") from None
    if not isinstance(doc, dict):
        raise PolicyDenied(f"the data-protection file {config} is not one: a JSON object is expected")
    if zoned is not None and uid != zoned["runner_uid"]:
        raise PolicyDenied(f"the data-protection file {config} is not a file of the runner's user, for whom the services were set up")
    if uid == 0:
        return first()
    refuse_foreign_code_as_root()
    for name, (path, content) in (keys_of_the_signer(zoned, lost=True) if zoned is not None else {}).items():
        if doc.get(name) != path:
            raise PolicyDenied(f"OWNER: {config} names {doc.get(name)!r} as {name}, but the signer's key is {path}. A program of the runner's "
                               "user may have changed it: look at the file and put that path back")
        _held[path] = content
    out = first()
    os.initgroups(user.pw_name, user.pw_gid)
    os.setresgid(user.pw_gid, user.pw_gid, user.pw_gid)
    os.setresuid(uid, uid, uid)
    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0 or os.getresuid() != (uid, uid, uid):          # PR_SET_DUMPABLE
        raise PolicyDenied("this process could not become the runner's user: nothing was done")
    os.environ.update(HOME=user.pw_dir, USER=user.pw_name, LOGNAME=user.pw_name)
    return out


def _key_file_problems(path: Any, checkout: Path | str | None, name: str = KEY_FILE, *, key_files: str = "own") -> list[str]:
    if not isinstance(path, str) or not os.path.isabs(path):
        return [f"OWNER: {name}: the key file ({CUSTODIAN_KEY_BYTES} random bytes, mode 0600, outside the checkout, on another "
                "volume than the data; `tools/setup_zones.py wrapping-keys` makes it)"]
    p = Path(path)
    if _inside(p, checkout):
        return [f"{name} ({path}) lies inside the dispatched checkout: never a key"]
    if key_files == "away":
        return []
    try:
        st = p.stat()
    except OSError:
        return [f"OWNER: {name} ({path}) does not exist (`tools/setup_zones.py wrapping-keys` makes it; after a loss: tools/restore.md)"]
    if not stat.S_ISREG(st.st_mode):
        return [f"{name} ({path}) is not a regular file"]
    if st.st_mode & 0o077:
        return [f"{name} ({path}) is readable or writable by others (mode {oct(st.st_mode & 0o777)}): 0600 only"]
    if key_files == "own" and st.st_uid not in (os.geteuid(), 0):
        return [f"{name} ({path}) belongs to another user (uid {st.st_uid}), who can replace it"]
    if st.st_size != CUSTODIAN_KEY_BYTES:
        return [f"{name} ({path}) holds {st.st_size} bytes, not a {CUSTODIAN_KEY_BYTES}-byte key"]
    return []


def compose_data_protection(cp: Any, config_path: str | os.PathLike | None, *, signer: Any, qualified: bool,
                            checkout: Path | str | None, owner_authorizer: Callable[..., Any] | None = None,
                            encryption_status: Callable[..., Any] | None = None,
                            retention_days: Mapping[tuple[str, str], int] | None = None,
                            owner_trust_of: Callable[[], Any] | None = None, recovery_trust_of: Callable[[], Any] | None = None,
                            owner_clock: Callable[[], datetime] | None = None,
                            clock_check: Callable[[], str | None] | None = None, keys: Any = None,
                            recovery_checks: Mapping[str, Any] | None = None) -> DataProtectionStatus:
    """Compose the deployment's data protection onto `cp` from its data-protection file (module doc). `signer`: the
    lifecycle manager's signing service (deletion proofs); `owner_trust_of`: the owner's reviewer register (ReviewerTrust) read
    from the protected governance ref at every use: the verifier of the owner's key operations and legal holds is built
    on it (SEC-04; `owner_authorizer` replaces it in tests), on `owner_clock` (default the plane's clock; a trial whose plane
    keeps its own time passes the machine's, because the owner signs in real time, and everything about retention counts in it);
    without either, a qualified deployment is refused;
    `recovery_trust_of`: the same register for the one check of the key recovery made here, before any run is live, so it may wait
    longer for the ref (default `owner_trust_of`);
    `clock_check`: why the machine's time may not be believed, or None; nothing is destroyed at the end of a period while it says why (V-XE-03);
    `keys` (owner choice A): the port to the service that holds the two wrapping keys (asmh.security.api RemoteWrappingKeys). Without it
    this process reads the key files itself: a deployment without spend works so, and data protection is not said to hold;
    `recovery_checks`: other ports of key_recovery.problems (tests);
    `encryption_status`: the composed encryption check port (default: the kernel mount table,
    asmh.security.data_protection.encryption_status). Qualified: PolicyDenied while anything is missing or
    data_protection_problems() is non-empty. Development: the status carries the problems (logged, never silent)."""
    status = DataProtectionStatus(qualified=bool(qualified), config=None if not config_path else os.fspath(config_path))
    doc, problems = data_protection_config_problems(config_path, checkout=checkout, key_files="own" if keys is None else "away")
    if signer is None:
        problems.append("no lifecycle manager signing service is composed (its signed deletion proofs, NFR-PR-02)")
    if owner_authorizer is None and owner_trust_of is not None:
        from asmh.policy.api import data_protection_authorizer
        owner_authorizer = data_protection_authorizer(owner_trust_of, clock=owner_clock or cp.clock.dt)
    if owner_authorizer is None:
        problems.append("no register of the owner's keys is composed (owner_trust_of): a legal hold and a project key "
                        "revocation or crypto-shred could not be ordered (NFR-PR-03/04)")
    if not problems:
        key, master = key_bytes(doc) if keys is None else (keys, keys)
        status.operations_project = doc[OPERATIONS_PROJECT]
        cp.compose_data_protection(
            data_root=doc["data_root"], signer=signer, operations_project=doc[OPERATIONS_PROJECT],
            backups_root=doc["backups_root"], drills_root=doc["drills_root"],
            kms_custody_root=doc["kms_custody_root"], kms_custodian_key=key, kms_master_key=master, evidence_root=doc["evidence_root"],
            artifacts_root=doc["artifacts_root"], temp_dir=doc["temp_dir"], logs_dir=doc["logs_dir"],
            owner_authorizer=owner_authorizer, encryption_status=encryption_status,
            retention_days=retention_days if retention_days is not None else _retention(doc.get(RETENTION))[0],
            clock_check=clock_check, content_clock=None if owner_clock is None else lambda: owner_clock().timestamp(),
            **({"archive_root": doc["archive_root"]} if isinstance(doc.get("archive_root"), str) else {}))
        status.composed = True
        from asmh.evals import key_recovery
        key_recovery.older_backups_destroyed(config_path, doc, cp.data_protection.kms, trust_of=recovery_trust_of or owner_trust_of,
                                             now=(owner_clock or cp.clock.dt)(), service=cp.data_protection.expiry.service)
        status.recovery = key_recovery.recovery_said(config_path, doc, trust_of=recovery_trust_of or owner_trust_of, now=(owner_clock or cp.clock.dt)(),
                                                     keys=keys)
        problems = [*cp.data_protection_problems(),
                    *key_recovery.problems(doc, encryption_status=encryption_status, keys=keys, **dict(recovery_checks or {}))]
    status.problems = list(problems)
    if problems:
        if qualified:
            raise PolicyDenied("a qualified deployment composes data protection from the owner's configuration: "
                               + "; ".join(problems), issues=list(problems))
        log.warning("DEVELOPMENT run without proven data protection (synthetic or public data only): %s",
                    "; ".join(problems))
    return status


class OperationsJobs:
    """The conductor's maintenance for a trial project on a plane with data protection: the trial project's jobs and
    the operations project's data-protection jobs, run in one round (names of the latter prefixed "operations.")."""

    def __init__(self, trial: Any, operations: Any):
        self.trial, self.operations = trial, operations
        self.jobs = {**dict(getattr(trial, "jobs", {}) or {}),
                     **{f"operations.{k}": v for k, v in dict(getattr(operations, "jobs", {}) or {}).items()}}

    def run_due(self) -> dict[str, str]:
        out = dict(self.trial.run_due() or {})
        out.update({f"operations.{k}": v for k, v in (self.operations.run_due() or {}).items()})
        return out


def trial_maintenance(cp: Any, project_id: str) -> Any:
    """The conductor's `jobs` for a trial project on the production plane `cp`: its own maintenance and the operations
    project's data-protection jobs (backup daily, restore drill monthly, lifecycle and KMS backup daily). PolicyDenied
    when the plane composes no data protection or its operations jobs lack any of DATA_PROTECTION_JOBS. A plane that
    composes no maintenance at all (a test's stand-in plane) yields None (the conductor then has no jobs)."""
    maintenance = getattr(cp, "maintenance", None)
    if not callable(maintenance):
        return None
    dp = getattr(cp, "data_protection", None)
    if dp is None:
        raise PolicyDenied(f"trial project {project_id}: the plane composes no data protection (S1.13.1, S1.13.4): no "
                           "backup or restore drill would run")
    trial = maintenance(project_id)
    if project_id == dp.project:
        ops = trial
    else:
        ops = maintenance(dp.project)
    missing = [j for j in DATA_PROTECTION_JOBS if j not in getattr(ops, "jobs", {})]
    if missing:
        raise PolicyDenied(f"the operations project {dp.project} registers no {missing} job(s) (NFR-PR-02/07)")
    return trial if ops is trial else OperationsJobs(trial, ops)


# --------------------------------------------------------------------------------------------- QA signer register
class ProtectedQaSigners:
    """D's ProductValidation ``qa_signers`` port over the protected QA signer register (module doc). Called: the
    register re-read now, or None when it has problems (no QA key: every pre-attestation is refused). ``problems()``:
    why no attestation of ``require_use`` can verify (empty: at least one ACTIVE entry of that use)."""

    def __init__(self, path: str | os.PathLike | None, *, checkout: Path | str | None,
                 require_use: str | None = "QUALIFIED"):
        self.path = None if not path or not str(path).strip() else Path(path).expanduser()
        self.checkout, self.require_use = checkout, require_use

    def _load(self) -> tuple[Any, list[str]]:
        from asmh.core.api import AsmhError
        from asmh.verify.api import QaSignerRegister
        if self.path is None:
            return None, [f"OWNER: no QA signer register from the protected governance ref (${QA_REGISTER_ENV}: "
                          "governance/reviewers/qa-signers.json of governance/phase1-controls, fetched outside the "
                          "checkout)"]
        if _inside(self.path, self.checkout):
            return None, [f"${QA_REGISTER_ENV} names a file inside the dispatched checkout ({self.path}): the trust "
                          "anchor is the protected governance ref's register"]
        if not self.path.is_file():
            return None, [f"the QA signer register {self.path} is not a file"]
        try:
            reg = QaSignerRegister.load(self.path)
        except (AsmhError, ValueError, OSError, KeyError, TypeError) as e:
            return None, [f"the QA signer register {self.path} is not valid: {e}"]
        active = [e for e in reg.entries if key_counts(e)
                  and (self.require_use is None or e["use"] == self.require_use)]
        if not active:
            use = f"{self.require_use} " if self.require_use else ""
            return reg, [f"OWNER: the QA signer register {self.path} has no ACTIVE {use}QA entry (the QA key ceremony "
                         "has not registered a key)"]
        return reg, []

    def problems(self) -> list[str]:
        return self._load()[1]

    def __call__(self) -> Any:
        reg, problems = self._load()
        return None if problems else reg


def production_verification_plane_of(cp: Any, *, qa_signers: ProtectedQaSigners, discovery_rootfs: Mapping[str, Any] | None = None,
                                     dependency_config: str | os.PathLike | None = None,
                                     dependency_fetchers: Mapping[str, Any] | None = None, **ports: Any) -> Callable[[str], Any]:
    """QualifiedTrialRunner's ``verification_plane_of``: D's verification and integration plane of a trial project
    (asmh.sched.api.verification_plane) with merges, whose product validation reads the protected QA signer register.
    PolicyDenied (fail closed) while the register has problems; `ports` are the plane's other trusted ports.

    S2.1.1: this root supplies the Python and C++ toolchains a repository's own commands are run with, of the isolation class of
    ``ports["executor"]`` (asmh.verify.discovery_toolchains); ``discovery_rootfs`` {"python" | "cxx": ext4 file} for microVMs, default
    $ASMH_REPO_ROOTFS and $ASMH_REPO_CXX_ROOTFS. A missing one is a named failure in the index record, never another image.

    FR-RL-01, owner decision 6: from phase 2 it also composes the project's dependency and source archive controllers from
    ``dependency_config`` (default $ASMH_DEPENDENCY_CONFIG; asmh.evals.deployment_dependencies): the verifier's install port, the merge
    check of ``asmh.deps.json`` and the archives a native test command reads. What is missing is named in ``plane.dependencies``; then no
    package and no archive reaches the project. ``dependency_fetchers`` {"pypi" | "other": GuardedFetcher}: the deployment's own transport."""
    if not isinstance(qa_signers, ProtectedQaSigners):
        raise PolicyDenied("the production plane's QA signers are the protected register (ProtectedQaSigners) only")
    if ports.get("merges", True) is not True:
        raise PolicyDenied("a trial's production plane composes merges (its product is complete only once merged)")
    ports.pop("merges", None)
    from asmh.sched.api import verification_plane
    from asmh.verify.api import discovery_toolchains
    if ports.get("repository_toolchains") is None and ports.get("executor") is not None and ports.get("workdir") is not None:
        ports["repository_toolchains"] = discovery_toolchains(ports["executor"], Path(ports["workdir"]) / "repository",
                                                              rootfs=discovery_rootfs)

    def plane_of(project_id: str) -> Any:
        why = qa_signers.problems()
        if why:
            raise PolicyDenied(f"trial project {project_id}: product validation has no QA signer: " + "; ".join(why),
                               issues=why)
        if int(getattr(cp, "deployed_phase", 1) or 1) < 2:
            return verification_plane(cp, project_id, qa_signers=qa_signers, merges=True, **ports)
        from asmh.evals.deployment_dependencies import DEPENDENCY_ENV, compose_dependencies
        deps = compose_dependencies(cp, project_id, dependency_config if dependency_config is not None else os.environ.get(DEPENDENCY_ENV),
                                    checkout=qa_signers.checkout, fetchers=dependency_fetchers)
        mine = {**ports, "product_of": deps.product_of(ports["product_of"])} if ports.get("product_of") is not None else dict(ports)
        if deps.controller is not None:
            mine["dependencies"] = deps.controller.install
            mine["merge_ports"] = {**dict(ports.get("merge_ports") or {}), "dependency_check_of": cp.dependency_check_of}
        plane = verification_plane(cp, project_id, qa_signers=qa_signers, merges=True, **mine)
        plane.dependencies = deps
        held = getattr(plane.controller, "environment_problem_of", None)
        if isinstance(held, dict) and callable(product_of := ports.get("product_of")):
            env = held.get(project_id, lambda **_k: None)
            held[project_id] = lambda **k: env(**k) or deps.waiting(product_of(project_id))     # its data is part of what a suite runs in
        return plane
    return plane_of


__all__ = ["DATA_PROTECTION_ENV", "DATA_PROTECTION_FORMAT", "DATA_PROTECTION_JOBS", "DataProtectionStatus",
           "OperationsJobs", "PATH_KEYS", "ProtectedQaSigners", "QA_REGISTER_ENV", "compose_data_protection",
           "data_protection_config_problems", "production_verification_plane_of", "trial_maintenance"]
