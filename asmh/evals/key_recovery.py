"""Custody and recovery of the deployment's wrapping keys (SEC-09, owner decision 10 and choice A of 27 December 2026).

The first two hold on every deployment whose data protection is said to hold (`problems`), the protected phase 1 environment and a paid
trial included. The other three are the owner's choice and no condition of a run (CR-0106): the run's report says in one line whether they
were done (`recovery_said`). The numbers are those under which the owner accepts two encrypted containers on one disk:

1. both key files (the KMS wrapping key and the KMS custodian key) lie on an encrypted volume that is not the volume of the data,
   evidence, artifacts, logs, backups or drills (`custody_problems`), belong to another user than the runner, and the owner attests that
   this volume has a passphrase of its own;
2. the runner cannot get them: it reads neither file and cannot replace it, and works through the service of their user, which never gives
   a wrapping key out (`separation_problems`, asmh.security.wrapping);
3. the owner has a recovery copy of the keys away from the computer, and attests where;
4. the owner has a backup away from the computer (asmh.evals.away_backup), which is not older than it may be, and attests where;
5. the restoration was tried with these two things ALONE: `demonstrate` opened the KMS file in use with the keys from the copy, and
   restored state, evidence and artifacts from the backup; where the signer, the broker and the verification controller are set up,
   `try_services` opened what the backup holds of them (asmh.evals.service_backup), made new signing keys and signed with them. Both apply what was
   deleted, shredded or revoked since, before anything is restored (asmh.evals.current_deletions).

The attestation also says whether every older backup and every copy of it is destroyed (`older_backups`). Until the owner signs that, no
deletion whose key may lie in one is called proved (`older_backups_destroyed`; asmh.security.privacy, `withheld`).

The attestation is a KEY_RECOVERY record signed with the owner's key (tools/reviewer_cli.py owner-operation) that names the demonstration.
The demonstration and the attestation lie beside the data-protection file. Commands: tools/data_protection_job.py recovery-copy,
away-backup, recovery-demo, recover-keys. How the owner uses them: tools/restore.md.

Trust anchors: the attestation counts by its signature against the owner's register on the protected governance ref; the
demonstration counts because the attestation names its digest; the keys in use are read and compared by fingerprint. ABSENT:
said, with the owner's step. EMPTY or ALTERED: a digest or a signature that does not verify. OLDER COPY: other fingerprints
after a key change. ALTERNATE PATH: files are looked for beside the data-protection file only; the volumes come from the
kernel's mount table. What it cannot show: that the owner still has the two copies, and where, and what the passphrases are; that is what
they attest."""
from __future__ import annotations

import json
import logging
import os
import pwd
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError, listing, record_digest, workdirs
from asmh.evals import away_backup, current_deletions, deployment
from asmh.evals.deployment import KEY_FILE, MASTER_KEY_FILE, OPERATIONS_PROJECT, PATH_KEYS, STAGED, data_protection_config_problems, \
    key_bytes, key_file, keys_of_the_signer, signers_key, signers_key_paths

DEMONSTRATION_FORMAT = "asmh-key-recovery-demonstration/3"
EARLIER_FORMAT = "asmh-key-recovery-demonstration/2"       # its backup is in no key record, and may exist
DEMONSTRATION_FILE = "key-recovery.json"
ATTESTATION_FILE = "key-recovery.signed.json"
KEY_FILES = (KEY_FILE, MASTER_KEY_FILE)
CUSTODY_ROOT = "kms_custody_root"
OWN_PASSPHRASE = "own"
DESTROYED, SOME_KEPT = "destroyed", "kept"          # older_backups
ATTESTED: Mapping[str, str] = {"kept": "where you keep the copy of the keys", "backup_kept": "where you keep the backup, away from the computer",
                               "custody_passphrase": OWN_PASSPHRASE, "older_backups": "destroyed|kept"}
log = logging.getLogger(__name__)
_STEP = "tools/restore.md, 'Before a paid run'"


def _status(port: Callable[..., Any] | None) -> Callable[..., Any]:
    from asmh.security.api import encryption_status
    return port or encryption_status


def _facts(doc: Mapping[str, Any], keys: Any = None, encryption_status: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Of each key file, as the one who holds it says: fingerprint, volume, owner and mode."""
    if keys is not None:
        said = keys.facts().get("keys")
        if not isinstance(said, Mapping) or set(said) != set(KEY_FILES):
            raise PolicyDenied("the key service says nothing about the two key files")
        return dict(said)
    from asmh.security.api import key_file_facts
    return key_file_facts({n: doc[n] for n in KEY_FILES}, status=_status(encryption_status), read=key_file)["keys"]


def _fingerprints(doc: Mapping[str, Any], keys: Any = None, encryption_status: Callable[..., Any] | None = None) -> dict[str, str]:
    return {name: f["fingerprint"] for name, f in _facts(doc, keys, encryption_status).items()}


def readable_here(path: str | os.PathLike) -> bool:
    """Whether this process can read the file or put another in its place."""
    try:
        os.close(os.open(path, os.O_RDONLY))
        return True
    except OSError:
        at = Path(path)
        return any(os.access(p, os.W_OK) for p in (at, at.parent)) and not _sticky_for_others(at)


def _sticky_for_others(at: Path) -> bool:
    """A directory like the custody volume's root: everybody may add to it, nobody may move or remove what is another's."""
    try:
        d, f = os.stat(at.parent), os.lstat(at)
    except OSError:                                     # not there: whoever may write the directory can put one there
        return False
    return bool(d.st_mode & 0o1000) and os.geteuid() not in (0, d.st_uid, f.st_uid) and not os.access(at, os.W_OK)


def separation_problems(doc: Mapping[str, Any], keys: Any = None, *, encryption_status: Callable[..., Any] | None = None,
                        key_readable: Callable[[str], bool] = readable_here) -> list[str]:
    """Owner choice A, condition 2: why this process, the runner, could get the wrapping keys."""
    if keys is None:
        return ["OWNER: the runner reads the wrapping keys itself: set up the service that holds them under another user "
                "(tools/setup_zones.md)"]
    out = []
    for name, f in _facts(doc, keys, encryption_status).items():
        if key_readable(doc[name]):
            out.append(f"OWNER: the runner can read or replace {name} ({doc[name]}): it belongs to the key service's user alone "
                       "(tools/setup_zones.md)")
        elif f["mode"] & 0o077 or f["uid"] == os.geteuid() != 0:
            out.append(f"OWNER: {name} ({doc[name]}) is not its holder's alone (user {f['uid']}, mode {oct(f['mode'])})")
    return out


def custody_problems(doc: Mapping[str, Any], *, encryption_status: Callable[..., Any] | None = None, keys: Any = None) -> list[str]:
    """Why the key files are not in a custody of their own: on an encrypted volume, and on none of the protected data."""
    check, out = _status(encryption_status), []
    volumes = {k: check(doc[k])["device"] for k in PATH_KEYS if k != CUSTODY_ROOT}
    for name, st in _facts(doc, keys, encryption_status).items():
        if not st["encrypted"]:
            out.append(f"{name} ({doc[name]}): storage encryption not verified: {st['reason']}")
        same = sorted(k for k, device in volumes.items() if device == st["device"])
        if same:
            out.append(f"OWNER: {name} ({doc[name]}) is on the volume of {', '.join(same)}: who gets that volume has the content and "
                       "its key (SEC-09)")
    return out


def recovery_problems(config: str | os.PathLike, doc: Mapping[str, Any], *, trust_of: Callable[[], Any] | None,
                      now: datetime, keys: Any = None, max_age_s: float = away_backup.MAX_AGE_S) -> list[str]:
    """Why no recovery of the keys in use is demonstrated and attested by the owner."""
    from asmh.policy.api import KEY_RECOVERY, verify_attestation
    at = Path(config).expanduser().parent
    try:
        demo = _demonstration(at / DEMONSTRATION_FILE)
    except (OSError, ValueError, ValidationError) as e:
        return [f"OWNER: no demonstrated recovery of the keys ({type(e).__name__}: {DEMONSTRATION_FILE} beside the data-protection "
                f"file): make the recovery copy and try it ({_STEP})"]
    if demo["keys"] != _fingerprints(doc, keys) or demo["operations_project"] != doc[OPERATIONS_PROJECT]:
        return [f"OWNER: the demonstrated recovery is of other keys than the ones in use: make a new recovery copy and try it ({_STEP})"]
    from asmh.evals import service_backup
    if service_backup.zones() is not None and not isinstance(demo.get("services"), dict):
        return [f"OWNER: the backup away from the computer was made without the files of the signer, the broker and the verification controller: "
                f"make a new one, try it and sign ({_STEP})"]
    if service_backup.zones() is not None and demo["deletions_applied"].get("established_by") not in (
            current_deletions.CHECKPOINT, current_deletions.STATEMENT, f"{current_deletions.CHECKPOINT} and {current_deletions.STATEMENT}"):
        return [f"OWNER: the recovery was tried with {current_deletions.OWN}, which may be an old copy: try it again ({_STEP})"]
    old = away_backup.age_problem(demo["away"]["made_at"], now, max_age_s)
    if old:
        return [f"OWNER: {old}: make a new one, try it and sign ({_STEP})"]
    if trust_of is None:
        return ["the owner's attestation of the key recovery cannot be checked: no register of the owner's keys is composed"]
    try:
        envelope = json.loads((at / ATTESTATION_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return [f"OWNER: no attestation of the key recovery ({type(e).__name__}: {ATTESTATION_FILE}): sign it ({_STEP})"]
    try:
        trust = trust_of()
    except Unavailable as e:                                    # an outage says nothing about what the owner signed (V-UD-02)
        return [f"the register of the owner's keys cannot be read now, so the attestation of the key recovery is not checked: {e}"]
    try:
        said = verify_attestation(envelope, trust, capability=KEY_RECOVERY, project=doc[OPERATIONS_PROJECT], now=now)
        if said.get("demonstration") != record_digest(demo):
            raise PolicyDenied("it names another demonstration")
        for name, what in (("kept", "the copy of the keys"), ("backup_kept", "the backup away from the computer")):
            if not str(said.get(name) or "").strip():
                raise PolicyDenied(f"it does not say where the owner keeps {what}")
        if said.get("custody_passphrase") != OWN_PASSPHRASE:
            raise PolicyDenied("it does not say that the custody volume has a passphrase of its own")
        if said.get("older_backups") not in (DESTROYED, SOME_KEPT):
            raise PolicyDenied("it does not say whether the older backups and all their copies are destroyed")
        if said["granted_at"] < demo["at"]:
            raise PolicyDenied("it was signed before the demonstration")
    except (AsmhError, AttributeError, KeyError, TypeError, ValueError) as e:
        return [f"OWNER: the attestation of the key recovery does not count: {e} ({_STEP})"]
    return []


def problems(doc: Mapping[str, Any], *, encryption_status: Callable[..., Any] | None = None, keys: Any = None,
             key_readable: Callable[[str], bool] = readable_here) -> list[str]:
    """Why no run may start: conditions 1 and 2 of the module doc. `keys`: the port to the service that holds the keys; None: this process
    reads the files."""
    return [*custody_problems(doc, encryption_status=encryption_status, keys=keys),
            *separation_problems(doc, keys, encryption_status=encryption_status, key_readable=key_readable)]


def recovery_said(config: str | os.PathLike, doc: Mapping[str, Any], *, trust_of: Callable[[], Any] | None, now: datetime, keys: Any = None,
                  max_age_s: float = away_backup.MAX_AGE_S) -> str:
    """CR-0106 clause 2: the one line of a run's report on conditions 3 to 5. It never says more than what was tried and signed."""
    why = recovery_problems(config, doc, trust_of=trust_of, now=now, keys=keys, max_age_s=max_age_s)
    try:
        at = _demonstration(Path(config).expanduser().parent / DEMONSTRATION_FILE)["at"]
        tried = f"a recovery was tried at {datetime.fromtimestamp(at, timezone.utc):%Y-%m-%d %H:%M} UTC"
    except (OSError, OverflowError, ValueError, ValidationError):
        return "no recovery was tried: what a loss of this computer or its disk takes cannot be brought back"
    return f"{tried}, and the owner signed it" if not why else f"{tried}, but it does not count for the state now: {'; '.join(why)}"


def older_backups_destroyed(config: str | os.PathLike, doc: Mapping[str, Any], kms: Any, *, trust_of: Callable[[], Any] | None, now: datetime,
                            service: Any = None) -> list[str]:
    """DEC28-05: note in the key records what the owner signed: every backup from before the demonstrated one is destroyed. Which are thereby gone.
    `service`: the verification controller's, which verifies the same signature and notes it for itself; a proof waits for both.
    Without a signature that verifies, now, nothing changes, and `recovery_problems` says why."""
    from asmh.policy.api import KEY_RECOVERY, verify_attestation
    at = Path(config).expanduser().parent
    try:
        raw = json.loads((at / DEMONSTRATION_FILE).read_text(encoding="utf-8"))
        if raw.get("format") == EARLIER_FORMAT:
            kms.note_away_copy(away_backup.name_of(raw["away"]["made_at"]), float(raw["away"]["made_at"]))
        demo, envelope = _demonstration(at / DEMONSTRATION_FILE), json.loads((at / ATTESTATION_FILE).read_text(encoding="utf-8"))
        said = verify_attestation(envelope, trust_of(), capability=KEY_RECOVERY, project=doc[OPERATIONS_PROJECT], now=now)       # type: ignore[misc]
        if said.get("demonstration") != record_digest(demo) or said.get("older_backups") != DESTROYED or said["granted_at"] < demo["at"]:
            return []
    except (OSError, ValueError, AsmhError, AttributeError, KeyError, TypeError):
        return []
    gone = [n for n, (made_at, how) in kms.away_copies().items() if how is None and made_at < demo["away"]["made_at"]]
    if gone:
        kms.away_copies_gone(gone, f"the owner signed that it is destroyed ({said['decided_by']}, {record_digest(demo)})")
    if service is not None:
        try:
            service.backups_gone(doc[OPERATIONS_PROJECT], envelope, demo)
        except AsmhError as e:                                      # the proofs wait for its word too (`proofs_withheld`)
            log.warning("the verification controller's service does not take the owner's word on older backups: %s", e)
    return gone


def _demonstration(path: Path) -> dict[str, Any]:
    demo = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(demo, dict) or demo.get("format") != DEMONSTRATION_FORMAT or not isinstance(demo.get("keys"), dict) \
            or not isinstance(demo.get("at"), (int, float)) or not demo.get("copy") or not demo.get("events") or not demo.get("evidence") \
            or not isinstance(demo.get("away"), dict) or not isinstance(demo["away"].get("made_at"), (int, float)) \
            or not isinstance(demo.get("deletions_applied"), dict):
        raise ValidationError(f"not a {DEMONSTRATION_FORMAT} record")
    return demo


def attestation_target(path: str | os.PathLike, said: Mapping[str, str]) -> tuple[str, dict[str, Any]]:
    """(operations project, what the owner signs) for a demonstration file (tools/reviewer_cli.py)."""
    demo = _demonstration(Path(path))
    if set(said) != set(ATTESTED) or not all(v.strip() for v in said.values()):
        raise ValidationError("KEY_RECOVERY names the targets " + ", ".join(f"{n}=<{what}>" for n, what in ATTESTED.items()))
    if said["custody_passphrase"].strip() != OWN_PASSPHRASE:
        raise ValidationError(f"custody_passphrase={OWN_PASSPHRASE} says that the custody volume opens with another passphrase than the data "
                              "volume, which you alone know and which is stored nowhere on the computer. Without that, do not sign")
    if said["older_backups"].strip() not in (DESTROYED, SOME_KEPT):
        raise ValidationError(f"older_backups={DESTROYED} says that every backup from before this one, and every copy of it, is destroyed: then deletions are "
                              f"proved that waited for that. If one may still exist, say older_backups={SOME_KEPT}: they wait")
    return demo["operations_project"], {"demonstration": record_digest(demo), "copy": demo["copy"], "backup": demo["away"]["sha256"],
                                        **{n: v.strip() for n, v in said.items()}}


# ------------------------------------------------------------------------------------------------ the owner's commands
def _doc(config: Any, checkout: Any) -> dict[str, Any]:
    doc, bad = data_protection_config_problems(config, checkout=checkout, key_files="held")
    if doc is None or bad:
        raise PolicyDenied("the data-protection file is not usable: " + "; ".join(bad), issues=bad)
    return doc


def _write_new(path: Path, raw: bytes, owner: pwd.struct_passwd | None = None) -> None:
    """The whole file or none, never over another one, for this user alone, or for `owner`, whose it is before anything is in it."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}")
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            if owner is not None:
                os.fchown(f.fileno(), owner.pw_uid, owner.pw_gid)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, path)
    except FileExistsError:
        raise ValidationError(f"{path} exists: nothing was written") from None
    finally:
        tmp.unlink(missing_ok=True)


def _apart(to: Path, doc: Mapping[str, Any], check: Callable[..., Any]) -> None:
    here = check(to)["device"]
    same = sorted(k for k in (*PATH_KEYS, *KEY_FILES) if check(doc[k])["device"] == here)
    if same:
        raise PolicyDenied(f"{to} is on the volume of {', '.join(same)}: the copy would be lost with what it is for")


def make_away_backup(config: str | os.PathLike, to: str | os.PathLike, *, checkout: Path | str | None = None,
                     encryption_status: Callable[..., Any] | None = None,
                     now: Callable[[], datetime] = lambda: datetime.now(timezone.utc), services: tuple[Any, Mapping[str, Any]] | None = None
                     ) -> dict[str, Any]:
    """The backup for a drive that leaves the computer, as a new file in the directory `to` (asmh.evals.away_backup). `services`: what
    `services_part` gave; needed where the three services are set up."""
    from asmh.evals import service_backup
    from asmh.evals import standing_maintenance as SM
    doc, to = _doc(config, checkout), Path(to).expanduser()
    if services is None and service_backup.zones() is not None:
        raise PolicyDenied("the files of the three services are not in it: they are read before this command leaves root (tools/data_protection_job.py)")
    if not to.is_dir():
        raise ValidationError(f"{to} is no directory: is the drive connected?")
    _apart(to, doc, _status(encryption_status))
    part, said = services if services is not None else (None, "none are set up on this computer")
    at = now() if services is None else datetime.fromtimestamp(services[1]["made_at"], timezone.utc)           # noted then (`services_part`)
    name = away_backup.name_of(at.timestamp())
    backups = SM.backups(config, checkout=checkout)
    if backups:
        _note(doc, at.timestamp(), key_bytes(doc))
    try:
        out = away_backup.make(doc, to, key_bytes(doc)[0], backups=backups, now=at, services=part)
    except BaseException:
        if backups and not (to / name).exists():
            _kms(doc, at.timestamp(), key_bytes(doc)).away_copies_gone([name], "never written")
        raise
    return {**out, "services": said}


def _kms(doc: Mapping[str, Any], now: float, keys: tuple[bytes, bytes]) -> Any:
    """The KMS file in use, with the custodian's copies. `keys`: (custodian key, wrapping key)."""
    from asmh.security.api import Kms, KmsCustody
    custodian, master = keys
    live = Path(doc["data_root"]) / "kms.sqlite"
    if not live.is_file():
        raise PolicyDenied(f"{live} is not there, so nobody could say later which keys this backup holds: let the daily job run first")
    kms = Kms(live, master=master, clock=lambda: now)
    kms.custody = KmsCustody(doc[CUSTODY_ROOT], custodian, master=master, clock=lambda: now)
    return kms


def _note(doc: Mapping[str, Any], made_at: float, keys: tuple[bytes, bytes]) -> None:
    """DEC28-05: the key records name the backup before a key is read for it, and the copy of them that goes into it does too: so a deletion that
    ends from now on waits for it, and after a loss it is seen which records are younger than it."""
    kms = _kms(doc, made_at, keys)
    kms.note_away_copy(away_backup.name_of(made_at), made_at)
    kms.custody.export(kms)


def services_part(config: str | os.PathLike, *, checkout: Path | str | None = None,
                  now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> tuple[Any, Mapping[str, Any]] | None:
    """The three services' files for the backup, sealed (asmh.evals.service_backup.take); None where none are set up."""
    from asmh.evals import service_backup
    zoned = service_backup.zones()
    if zoned is None:
        return None
    held = keys_of_the_signer(zoned)                                      # never by the runner's file, which `doc` is
    custodian = held[KEY_FILE][1]
    doc, at = _doc(config, checkout), now()
    if (Path(doc["data_root"]) / "kms.sqlite").is_file():
        with service_backup.as_user(_owner(config), lambda out: _note(doc, at.timestamp(), (custodian, held[MASTER_KEY_FILE][1]))):            # before the first key of the controller is read
            pass
    _name_there(zoned, away_backup.name_of(at.timestamp()), at.timestamp())
    return service_backup.take(zoned, custodian, project=doc[OPERATIONS_PROJECT], now=at)


def _name_there(zoned: Mapping[str, Any], name: str, made_at: float) -> None:
    """The records of the verification controller's service name the backup too, before its first byte: written by a process of its user."""
    from asmh.evals import service_backup
    from asmh.verify.api import deletion_records_of, note_backup_away
    with service_backup.as_user(service_backup._user(zoned, "controller"), lambda _out: note_backup_away(
            deletion_records_of(zoned["controller"], clock=lambda: made_at, clock_check=current_deletions.clock_check), name, made_at)):
        pass


def _owner(config: str | os.PathLike) -> pwd.struct_passwd:
    """The runner's user, whose file the data-protection file is: what lies in its directories is read and written as that user."""
    return pwd.getpwuid(os.stat(Path(config).expanduser()).st_uid)


def _records(config: str | os.PathLike, doc: Mapping[str, Any], keys: Mapping[str, bytes], away: Path, there: Mapping[str, Any] | None,
             statement: Mapping[str, Any] | None = None) -> Any:
    """What must not come back from the backup `away` (asmh.evals.current_deletions). What the runner's user keeps is read as that user."""
    from asmh.evals import service_backup
    with open(away, "rb") as f:
        made_at = away_backup.header(f)["made_at"]                              # a changed header does not open later on
    both = keys[KEY_FILE], keys[MASTER_KEY_FILE]
    with service_backup.as_user(_owner(config), lambda out: out.write(json.dumps(current_deletions.known(doc, both).plain()).encode())) as f:
        here = current_deletions.Records.of(json.loads(f.read()))
    return current_deletions.established(doc, here, _of(away, made_at), there=there, statement=statement)


def try_services(config: str | os.PathLike, copy: str | os.PathLike, passphrase: str, away: str | os.PathLike, *,
                 there: Mapping[str, Any] | None = None, statement: Mapping[str, Any] | None = None,
                 checkout: Path | str | None = None, encryption_status: Callable[..., Any] | None = None) -> dict[str, Any] | None:
    """What of the three services comes back from the recovery copy and the backup alone; None where none are set up."""
    from asmh.evals import service_backup
    zoned = service_backup.zones()
    if zoned is None:
        return None
    doc, keys = _doc(config, checkout), _keys(Path(copy).expanduser().read_bytes(), passphrase)
    away = Path(away).expanduser()
    return service_backup.try_out(zoned, keys[KEY_FILE], away, project=doc[OPERATIONS_PROJECT], records=_records(config, doc, keys, away, there, statement),
                                  days=_days(doc), encryption_status=encryption_status)


def _days(doc: Mapping[str, Any]) -> dict[tuple[str, str], int]:
    return deployment._retention(doc.get(deployment.RETENTION))[0]


def restore_services(config: str | os.PathLike, copy: str | os.PathLike, passphrase: str, away: str | os.PathLike, *, spent_since: float | None = None,
                     statement: Mapping[str, Any] | None = None, checkout: Path | str | None = None, encryption_status: Callable[..., Any] | None = None) -> dict[str, Any]:
    """After a loss: the files of every service that has none, from the backup (asmh.evals.service_backup.put_back). The key files need not be there.
    `statement`: the owner's signed reconciliation, needed where the verification controller's records are lost too (asmh.evals.current_deletions)."""
    from asmh.evals import service_backup
    from asmh.security.api import refuse_foreign_code_as_root
    refuse_foreign_code_as_root()
    zoned = service_backup.zones()
    doc, bad = data_protection_config_problems(config, checkout=checkout, key_files="away")
    if zoned is None:
        bad.append("the three services are not set up on this computer: tools/setup_zones.md, sections 1 and 2, then this command again")
    if doc is None or bad:
        raise PolicyDenied("; ".join(bad), issues=bad)
    keys = _keys(Path(copy).expanduser().read_bytes(), passphrase)
    away = Path(away).expanduser()
    return service_backup.put_back(zoned, keys[KEY_FILE], away, project=doc[OPERATIONS_PROJECT], spent_since=spent_since,
                                   records=_records(config, doc, keys, away, current_deletions.independent(), statement), days=_days(doc), encryption_status=encryption_status)


def make_copy(config: str | os.PathLike, to: str | os.PathLike, passphrase: str, *, checkout: Path | str | None = None,
              encryption_status: Callable[..., Any] | None = None,
              now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> dict[str, Any]:
    """The recovery copy of the keys in use, into the new file `to`, which is on none of the deployment's volumes."""
    from asmh.security.api import seal_recovery_copy
    doc, to, check = _doc(config, checkout), Path(to).expanduser(), _status(encryption_status)
    _apart(to.parent, doc, check)
    raw = seal_recovery_copy({name: key_file(doc[name]) for name in KEY_FILES}, passphrase,
                             made_at=now().strftime("%Y-%m-%dT%H:%M:%SZ"), signers=all(signers_key(doc[name]) for name in KEY_FILES))
    _write_new(to, raw)
    return {"written": os.fspath(to), "copy": _digest(raw), "keys": _fingerprints(doc)}


def _digest(raw: bytes) -> str:
    import hashlib
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _keys(raw: bytes, passphrase: str) -> dict[str, bytes]:
    from asmh.security.api import open_recovery_copy
    keys = open_recovery_copy(raw, passphrase)
    if set(keys) != set(KEY_FILES):
        raise PolicyDenied(f"the recovery copy holds {sorted(keys)}, not {sorted(KEY_FILES)}")
    return keys


def demonstrate(config: str | os.PathLike, copy: str | os.PathLike, passphrase: str, away: str | os.PathLike, *,
                checkout: Path | str | None = None, encryption_status: Callable[..., Any] | None = None,
                now: Callable[[], datetime] = lambda: datetime.now(timezone.utc), services: Mapping[str, Any] | None = None,
                there: Mapping[str, Any] | None = None, statement: Mapping[str, Any] | None = None, trust_of: Callable[[], Any] | None = None) -> dict[str, Any]:
    """The restoration with nothing but what the owner keeps away from the computer: the keys of the recovery copy open the KMS file in
    use, and from the backup `away` the newest trial with evidence is restored with its content, without what was deleted since. Writes the demonstration beside
    the data-protection file and returns it. What was restored is deleted again. `services`: what `try_services` counted.
    `there`, `statement`: as in `unpack_away`; where no services are set up, this trial alone may go by this computer's own records, and says so."""
    from asmh.evals import service_backup
    from asmh.evals import standing_maintenance as SM
    if (services is None or there is None) and service_backup.zones() is not None:
        raise PolicyDenied("the files of the three services were not tried: that is done before this command leaves root (tools/data_protection_job.py)")
    from asmh.security.api import Kms, copy_database, key_fingerprint
    doc, raw = _doc(config, checkout), Path(copy).expanduser().read_bytes()
    keys = _keys(raw, passphrase)
    names = {n: key_fingerprint(n, k) for n, k in keys.items()}
    if names != _fingerprints(doc):
        raise PolicyDenied("the recovery copy holds other keys than the ones in use (an older copy): make a new one")
    live, away = Path(doc["data_root"]) / "kms.sqlite", Path(away).expanduser()
    _apart(away.parent, doc, _status(encryption_status))
    if not live.is_file():
        raise PolicyDenied("there is no backup to restore yet: let one trial without provider calls run on this deployment first")
    drills = Path(doc["drills_root"])
    drills.mkdir(mode=0o700, parents=True, exist_ok=True)
    with workdirs.held_after_sweep("key-recovery", dir=drills) as work:
        copy_database(live, work / "kms.sqlite")
        Kms(work / "kms.sqlite", master=keys[MASTER_KEY_FILE])                       # refuses another wrapping key
        (work / "restored").mkdir(mode=0o700)
        head = away_backup.unpack(away, work / "away", keys[KEY_FILE], project=doc[OPERATIONS_PROJECT])
        old = away_backup.age_problem(head["made_at"], now())
        if old:
            raise PolicyDenied(f"{old}: make a new one")
        both = keys[KEY_FILE], keys[MASTER_KEY_FILE]
        records = current_deletions.established(doc, current_deletions.known(doc, both), _of(away, head["made_at"]), there=there, statement=statement,
                                                trust_of=trust_of, try_out=True)
        left_out = current_deletions.leave_out(work / "away" / away_backup.CUSTODY, both, records)
        unpacked = {**doc, "backups_root": os.fspath(work / "away" / away_backup.BACKUPS), CUSTODY_ROOT: os.fspath(work / "away" / away_backup.CUSTODY)}
        taken = sorted((b for b in SM.backups_in(unpacked) if b.get("files", {}).get("evidence")), key=lambda b: b["taken_at"])
        if not taken:
            raise PolicyDenied("no backup in it holds evidence, so restoring one would not show that evidence comes back: let one trial "
                               "without provider calls run first")
        out = SM.restore_in(unpacked, taken[-1]["backup"], work / "restored", keys=both, records=records)
        if out["content_problems"]:
            raise PolicyDenied("the state was restored, but not everything it needs: " + "; ".join(out["content_problems"][:5]),
                               issues=out["content_problems"])
    demo = {"format": DEMONSTRATION_FORMAT, "operations_project": doc[OPERATIONS_PROJECT], "keys": names, "copy": _digest(raw),
            "away": {"sha256": away_backup.digest(away), "made_at": head["made_at"]}, "evidence": out["trees"]["evidence"],
            "artifacts": out["trees"].get("artifacts", 0), "at": now().timestamp(), "backup": out["backup"], "backup_taken_at": out["taken_at"], "events": out["events"],
            "custodian_copy": out["keys"], "deletions_applied": {"established_by": records.source,
                "destroyed_keys_known": len(records.destroyed), "projects_shredded": len(records.shredded), "projects_revoked": len(records.revoked),
                "left_out_of_the_backup": len(left_out), "past_their_period": len(out["ended"])}, **({} if services is None else {"services": dict(services)})}
    path = Path(config).expanduser().parent / DEMONSTRATION_FILE
    path.unlink(missing_ok=True)                       # an older demonstration; its attestation names it and stops counting
    _write_new(path, json.dumps(demo, indent=1, sort_keys=True).encode() + b"\n")
    return {**demo, "written": os.fspath(path), "backup made": away_backup.day(head["made_at"]), "newest state in it": away_backup.day(out["taken_at"])}


def _foreign(doc: Mapping[str, Any], keys: Mapping[str, bytes], config: Path) -> list[str]:
    """V-UB-07: why the keys of a recovery copy are not this deployment's, by what they are for: the KMS file in use, the custodian's
    copies and the demonstration. Nothing of the three is there: nothing to compare with."""
    from asmh.security.api import Kms, KmsCustody, copy_database, key_fingerprint
    out, live = [], Path(doc["data_root"]) / "kms.sqlite"
    if live.is_file():
        with workdirs.held("keys") as d:
            copy_database(live, d / "kms.sqlite")
            try:
                if Kms.holds_unmarked_keys(d / "kms.sqlite"):
                    raise PolicyDenied("it is not wrapped under any key")
                Kms(d / "kms.sqlite", master=keys[MASTER_KEY_FILE])
            except AsmhError as e:
                out.append(f"{MASTER_KEY_FILE} of the copy does not open {live}: {e}")
    if Path(doc[CUSTODY_ROOT]).is_dir():
        custody = KmsCustody(doc[CUSTODY_ROOT], keys[KEY_FILE], master=keys[MASTER_KEY_FILE])
        if custody.backups() and len(custody.unreadable()) == len(custody.backups()):
            out.append(f"{KEY_FILE} of the copy opens none of the custodian's copies in {doc[CUSTODY_ROOT]}")
    try:
        known = _demonstration(config.expanduser().parent / DEMONSTRATION_FILE)["keys"]
    except (OSError, ValueError, ValidationError):
        known = None
    if known is not None and not out and not live.is_file() and known != {n: key_fingerprint(n, k) for n, k in keys.items()}:
        out.append("the copy holds other keys than the ones whose recovery was demonstrated")
    return out


def unpack_away(config: str | os.PathLike, copy: str | os.PathLike, passphrase: str, away: str | os.PathLike, to: str | os.PathLike, *,
                there: Mapping[str, Any] | None = None, statement: Mapping[str, Any] | None = None, trust_of: Callable[[], Any] | None = None,
                checkout: Path | str | None = None, encryption_status: Callable[..., Any] | None = None) -> dict[str, Any]:
    """After the loss of the disk: what the backup away from the computer holds, into the new directory `to`, never outside an encrypted volume.
    The key files need not be there; the keys are those of the recovery copy. What was deleted, shredded or revoked since is left out: by the
    records of the verification controller's service (`there`), or by the owner's signed reconciliation (`statement`); without one that covers this
    backup nothing is written (asmh.evals.current_deletions.established)."""
    from asmh.security.api import unencrypted_paths
    doc, bad = data_protection_config_problems(config, checkout=checkout, key_files="away")
    to = Path(to).expanduser()
    if to.exists():
        bad.append(f"{to} exists: nothing was written")
    bad += unencrypted_paths({"the target": to.parent}, status=encryption_status)
    if doc is None or bad:
        raise PolicyDenied("; ".join(bad), issues=bad)
    keys = _keys(Path(copy).expanduser().read_bytes(), passphrase)
    both, away = (keys[KEY_FILE], keys[MASTER_KEY_FILE]), Path(away).expanduser()
    with open(away, "rb") as f:
        made_at = away_backup.header(f)["made_at"]
    records = current_deletions.established(doc, current_deletions.known(doc, both), _of(away, made_at), there=there, statement=statement, trust_of=trust_of)
    head = away_backup.unpack(away, to, keys[KEY_FILE], project=doc[OPERATIONS_PROJECT])
    try:
        left_out = current_deletions.leave_out(to / away_backup.CUSTODY, both, records)
    except BaseException:
        shutil.rmtree(to, ignore_errors=True)
        raise
    return {"written": os.fspath(to), "backup made": away_backup.day(head["made_at"]),
            "backups": [p.name for p in listing.entries(to / away_backup.BACKUPS, "backup-*")],
            "deleted_since_by": records.source, "left_out": left_out, "kms_copies": len(listing.entries(to / away_backup.CUSTODY, "kms-custody-*.bin"))}


def _of(away: Path, made_at: float) -> current_deletions.Of:
    return current_deletions.Of(away_backup.digest(away), made_at, away_backup.name_of(made_at))


def staged_keys() -> dict[str, bytes]:
    """The two new key files that `setup_zones.py wrapping-keys` made for the signer's user, read by root."""
    from asmh.evals import service_backup
    zoned = service_backup.zones()
    if zoned is None:
        raise PolicyDenied("the signer's service is not set up (tools/setup_zones.md)")
    files = {n: p + STAGED for n, p in signers_key_paths(zoned).items()}
    return {n: key for n, (_path, key) in keys_of_the_signer({**zoned, "signer": {**zoned["signer"], "key_files": files}}).items()}


def renew_keys(config: str | os.PathLike, new: Mapping[str, bytes], *, checkout: Path | str | None = None) -> dict[str, Any]:
    """V-RAA-03: a key that the runner's user once owned is not used any more. The project keys in the KMS file and in the custodian's copies,
    which are under the old two keys, are wrapped and sealed under the two `new` ones; each then names its project. Can be repeated after a crash
    at any place: what is under the new keys already stays."""
    from asmh.security.api import Kms, KmsCustody
    doc, bad = data_protection_config_problems(config, checkout=checkout, key_files="away")
    if doc is None or bad:
        raise PolicyDenied("the data-protection file is not usable: " + "; ".join(bad), issues=bad)
    # a deployment from before 27 December 2026 has no wrapping key: its project keys lie in the KMS file as they are
    custodian, master = key_file(doc[KEY_FILE]), key_file(doc[MASTER_KEY_FILE]) if os.path.lexists(doc[MASTER_KEY_FILE]) else None
    if {custodian, master} & set(new.values()):
        raise PolicyDenied("a new key is one of the old ones")
    live = Path(doc["data_root"]) / "kms.sqlite"
    old, now = (KmsCustody(doc[CUSTODY_ROOT], c, master=m) for c, m in ((custodian, master), (new[KEY_FILE], new[MASTER_KEY_FILE])))
    if live.is_file():
        old.require_same_binding(live)
        now.require_same_binding(live)
        try:
            bad = Kms(live, master=master).renew_master(new[MASTER_KEY_FILE])
        except PolicyDenied as e:
            try:
                Kms(live, master=new[MASTER_KEY_FILE])                                    # a run before this one came as far as here
            except PolicyDenied:
                raise e from None
    return {"kms": "renewed" if live.is_file() else "none yet", "copies": old.renew(new[KEY_FILE], new[MASTER_KEY_FILE]),
            "unreadable_copies": now.unreadable(), "keys_that_opened_nothing": bad}


def recover_keys(config: str | os.PathLike, copy: str | os.PathLike, passphrase: str, *, checkout: Path | str | None = None,
                 encryption_status: Callable[..., Any] | None = None) -> dict[str, str]:
    """After the loss of the custody volume: the missing key files, from the recovery copy. A key file that is there is never
    replaced, and nothing is written to a directory that is on no encrypted volume (a closed volume looks like that). With the services set
    up they are files of the signer's user from their first byte, which only root can make; what the runner's user could have prepared is
    looked at as that user. V-OAA-02: keys of a copy that was made before `setup_zones.py wrapping-keys` were the runner's once, so they come back as
    the runner's, and the same command replaces them as it did then."""
    from asmh.evals import service_backup
    from asmh.security.api import signers_copy
    zoned = service_backup.zones()
    if zoned is not None and os.geteuid() not in (0, pwd.getpwnam(zoned["signer"]["user"]).pw_uid):
        raise PolicyDenied("the two keys are the signer's: run this with sudo from root's copy (tools/restore.md)")
    raw = Path(copy).expanduser().read_bytes()
    keys, theirs = _keys(raw, passphrase), signers_copy(raw)
    if zoned is None:                                                                      # a development deployment: its own keys
        doc = _to_recover(config, keys, checkout, encryption_status)
        return {n: _put_key(Path(doc[n]), keys[n], None) for n in KEY_FILES}
    signer, paths = pwd.getpwnam(zoned["signer"]["user"]), signers_key_paths(zoned)
    there = {**zoned, "signer": {**zoned["signer"], "key_files": paths}}
    cut_off = _cut_off(paths, signer)
    try:
        held = {path: key for path, key in keys_of_the_signer(there, lost=True).values()}
    except PolicyDenied as e:
        raise PolicyDenied(f"nothing was written: {e}. " + (cut_off or "A key file that is not the signer's is never completed: move both away, then "
                                                            "this command again, then `setup_zones.py wrapping-keys`")) from None
    if held and not theirs:
        raise PolicyDenied("nothing was written: the copy is from before `setup_zones.py wrapping-keys`, when the runner's user had the keys, and "
                           f"{' and '.join(held)} is the signer's. Take a newer copy")

    def look(_out: Any) -> None:
        deployment._held.update(held)
        try:
            doc = _to_recover(config, keys, checkout, encryption_status)
        except PolicyDenied as e:
            if cut_off:
                raise PolicyDenied(f"{e}. {cut_off}") from None
            raise
        if {n: doc[n] for n in KEY_FILES} != paths:
            raise PolicyDenied(f"OWNER: nothing was written: {config} names other key files than the signer's ({', '.join(paths.values())})")
        if not theirs:
            for n in KEY_FILES:
                _put_key(Path(paths[n]), keys[n], None)
    with service_backup.as_user(pwd.getpwuid(zoned["runner_uid"]), look):
        pass
    if not theirs:
        return dict.fromkeys(KEY_FILES, OLD_KEYS)
    return {n: _put_key(Path(paths[n]), keys[n], signer) for n in KEY_FILES}


def _cut_off(paths: Mapping[str, str], signer: pwd.struct_passwd) -> str:
    """V-RCA-03: the way on when new keys of the signer wait beside the two files: the KMS may be under them already, so no copy fits, and only
    `wrapping-keys`, with the two old files in their places, ends it. Empty: no such files."""
    new = [p + STAGED for p in paths.values() if os.path.lexists(p + STAGED) and os.lstat(p + STAGED).st_uid == signer.pw_uid]
    return f"{' and '.join(new)} show that a renewal of the keys was cut off: leave {' and '.join(paths.values())} where they are, or put back what " \
           "you moved away, and run `setup_zones.py wrapping-keys` again: it ends the renewal" if new else ""


OLD_KEYS = ("written as a file of the runner's user, who had this key before: nothing uses it like this. Put the KMS file or its copies back first, then "
            "run `setup_zones.py wrapping-keys`, which makes new keys and puts everything under them (tools/restore.md)")


def _to_recover(config: Any, keys: Mapping[str, bytes], checkout: Any, encryption_status: Any) -> dict[str, Any]:
    """The data-protection document when the copy's keys belong to this deployment and may be written; else refused."""
    from asmh.security.api import key_fingerprint, unencrypted_paths
    doc, bad = data_protection_config_problems(config, checkout=checkout, key_files="held")
    if doc is None or any(not isinstance(doc.get(n), str) or not os.path.isabs(doc[n]) for n in KEY_FILES):
        raise PolicyDenied("the data-protection file is not usable: " + "; ".join(bad), issues=bad)
    bad = unencrypted_paths({n: Path(doc[n]).parent for n in KEY_FILES}, status=encryption_status)
    bad += [f"{n} ({doc[n]}) is there and is another key" for n in KEY_FILES if Path(doc[n]).exists()
            and key_fingerprint(n, key_file(doc[n])) != key_fingerprint(n, keys[n])]
    bad = bad or _foreign(doc, keys, Path(config))
    if bad:
        raise PolicyDenied("nothing was written: " + "; ".join(bad), issues=bad)
    return doc


def _put_key(path: Path, key: bytes, owner: pwd.struct_passwd | None) -> str:
    if path.exists():
        return "kept"
    if owner is None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write_new(path, key, owner)
    return "written"


__all__ = ["ATTESTATION_FILE", "DEMONSTRATION_FILE", "attestation_target", "custody_problems", "demonstrate", "make_away_backup", "make_copy",
           "problems", "readable_here", "recover_keys", "recovery_problems", "renew_keys", "restore_services", "separation_problems", "services_part", "staged_keys",
           "try_services", "unpack_away"]
