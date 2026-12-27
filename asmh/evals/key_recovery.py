"""Custody and recovery of the deployment's wrapping keys (SEC-09, owner decision 10 of 27 December 2026).

Three things hold on every deployment whose data protection is said to hold (`problems`), the protected phase 1 environment and a
paid trial included:

1. both key files (the KMS wrapping key and the KMS custodian key) lie on an encrypted volume that is not the volume of the
   data, evidence, artifacts, logs, backups or drills;
2. the recovery copy was tried: `demonstrate` opened it and, with the keys FROM THE COPY alone, opened the KMS file in use and
   restored the newest backup with its content: state, evidence and artifacts;
3. the owner attested it: a KEY_RECOVERY record signed with their own key (tools/reviewer_cli.py owner-operation) that names this
   demonstration and where they keep the copy.

The demonstration and the attestation lie beside the data-protection file. Commands: tools/data_protection_job.py recovery-copy,
recovery-demo, recover-keys. How the owner uses them: tools/restore.md.

Trust anchors: the attestation counts by its signature against the owner's register on the protected governance ref; the
demonstration counts because the attestation names its digest; the keys in use are read and compared by fingerprint. ABSENT:
said, with the owner's step. EMPTY or ALTERED: a digest or a signature that does not verify. OLDER COPY: other fingerprints
after a key change. ALTERNATE PATH: files are looked for beside the data-protection file only; the volumes come from the
kernel's mount table. What it cannot show: that the owner still has the copy, and where; that is what they attest."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, Unavailable, ValidationError, record_digest, workdirs
from asmh.evals.deployment import KEY_FILE, MASTER_KEY_FILE, OPERATIONS_PROJECT, PATH_KEYS, data_protection_config_problems

DEMONSTRATION_FORMAT = "asmh-key-recovery-demonstration/1"
DEMONSTRATION_FILE = "key-recovery.json"
ATTESTATION_FILE = "key-recovery.signed.json"
KEY_FILES = (KEY_FILE, MASTER_KEY_FILE)
CUSTODY_ROOT = "kms_custody_root"
_STEP = "tools/restore.md, 'The recovery copy of the keys'"


def _status(port: Callable[..., Any] | None) -> Callable[..., Any]:
    from asmh.security.api import encryption_status
    return port or encryption_status


def _fingerprints(doc: Mapping[str, Any]) -> dict[str, str]:
    from asmh.security.api import key_fingerprint
    return {name: key_fingerprint(name, Path(doc[name]).read_bytes()) for name in KEY_FILES}


def custody_problems(doc: Mapping[str, Any], *, encryption_status: Callable[..., Any] | None = None) -> list[str]:
    """Why the key files are not in a custody of their own: on an encrypted volume, and on none of the protected data."""
    check, out = _status(encryption_status), []
    volumes = {k: check(doc[k])["device"] for k in PATH_KEYS if k != CUSTODY_ROOT}
    for name in KEY_FILES:
        st = check(doc[name])
        if not st["encrypted"]:
            out.append(f"{name} ({doc[name]}): storage encryption not verified: {st['reason']}")
        same = sorted(k for k, device in volumes.items() if device == st["device"])
        if same:
            out.append(f"OWNER: {name} ({doc[name]}) is on the volume of {', '.join(same)}: who gets that volume has the content and "
                       "its key (SEC-09)")
    return out


def recovery_problems(config: str | os.PathLike, doc: Mapping[str, Any], *, trust_of: Callable[[], Any] | None,
                      now: datetime) -> list[str]:
    """Why no recovery of the keys in use is demonstrated and attested by the owner."""
    from asmh.policy.api import KEY_RECOVERY, verify_attestation
    at = Path(config).expanduser().parent
    try:
        demo = _demonstration(at / DEMONSTRATION_FILE)
    except (OSError, ValueError, ValidationError) as e:
        return [f"OWNER: no demonstrated recovery of the keys ({type(e).__name__}: {DEMONSTRATION_FILE} beside the data-protection "
                f"file): make the recovery copy and try it ({_STEP})"]
    if demo["keys"] != _fingerprints(doc) or demo["operations_project"] != doc[OPERATIONS_PROJECT]:
        return [f"OWNER: the demonstrated recovery is of other keys than the ones in use: make a new recovery copy and try it ({_STEP})"]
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
        if not str(said.get("kept") or "").strip():
            raise PolicyDenied("it does not say where the owner keeps the copy")
        if said["granted_at"] < demo["at"]:
            raise PolicyDenied("it was signed before the demonstration")
    except (AsmhError, AttributeError, KeyError, TypeError, ValueError) as e:
        return [f"OWNER: the attestation of the key recovery does not count: {e} ({_STEP})"]
    return []


def problems(config: str | os.PathLike, doc: Mapping[str, Any], *, trust_of: Callable[[], Any] | None, now: datetime,
             encryption_status: Callable[..., Any] | None = None) -> list[str]:
    return custody_problems(doc, encryption_status=encryption_status) + recovery_problems(config, doc, trust_of=trust_of, now=now)


def _demonstration(path: Path) -> dict[str, Any]:
    demo = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(demo, dict) or demo.get("format") != DEMONSTRATION_FORMAT or not isinstance(demo.get("keys"), dict) \
            or not isinstance(demo.get("at"), (int, float)) or not demo.get("copy") or not demo.get("events"):
        raise ValidationError(f"not a {DEMONSTRATION_FORMAT} record")
    return demo


def attestation_target(path: str | os.PathLike, kept: str) -> tuple[str, dict[str, Any]]:
    """(operations project, what the owner signs) for a demonstration file (tools/reviewer_cli.py)."""
    demo = _demonstration(Path(path))
    if not kept.strip():
        raise ValidationError("say where the recovery copy is kept (--target kept=...)")
    return demo["operations_project"], {"demonstration": record_digest(demo), "copy": demo["copy"], "kept": kept.strip()}


# ------------------------------------------------------------------------------------------------ the owner's commands
def _doc(config: Any, checkout: Any) -> dict[str, Any]:
    doc, bad = data_protection_config_problems(config, checkout=checkout)
    if doc is None or bad:
        raise PolicyDenied("the data-protection file is not usable: " + "; ".join(bad), issues=bad)
    return doc


def _write_new(path: Path, raw: bytes) -> None:
    """The whole file or none, never over another one, for this user alone."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}")
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, path)
    except FileExistsError:
        raise ValidationError(f"{path} exists: nothing was written") from None
    finally:
        tmp.unlink(missing_ok=True)


def make_copy(config: str | os.PathLike, to: str | os.PathLike, passphrase: str, *, checkout: Path | str | None = None,
              encryption_status: Callable[..., Any] | None = None,
              now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> dict[str, Any]:
    """The recovery copy of the keys in use, into the new file `to`, which is on none of the deployment's volumes."""
    from asmh.security.api import seal_recovery_copy
    doc, to, check = _doc(config, checkout), Path(to).expanduser(), _status(encryption_status)
    here = check(to.parent)["device"]
    same = sorted(k for k in (*PATH_KEYS, *KEY_FILES) if check(doc[k])["device"] == here)
    if same:
        raise PolicyDenied(f"{to} is on the volume of {', '.join(same)}: the copy would be lost with what it is for")
    raw = seal_recovery_copy({name: Path(doc[name]).read_bytes() for name in KEY_FILES}, passphrase,
                             made_at=now().strftime("%Y-%m-%dT%H:%M:%SZ"))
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


def demonstrate(config: str | os.PathLike, copy: str | os.PathLike, passphrase: str, *, checkout: Path | str | None = None,
                now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> dict[str, Any]:
    """The restoration with the keys of the recovery copy alone: the KMS file in use opens, and the newest backup is restored with
    its content. Writes the demonstration beside the data-protection file and returns it. What was restored is deleted again."""
    from asmh.evals import standing_maintenance as SM
    from asmh.security.api import Kms, copy_database, key_fingerprint
    doc, raw = _doc(config, checkout), Path(copy).expanduser().read_bytes()
    keys = _keys(raw, passphrase)
    names = {n: key_fingerprint(n, k) for n, k in keys.items()}
    if names != _fingerprints(doc):
        raise PolicyDenied("the recovery copy holds other keys than the ones in use (an older copy): make a new one")
    taken = sorted(SM.backups(config, checkout=checkout), key=lambda b: b["taken_at"])
    live = Path(doc["data_root"]) / "kms.sqlite"
    if not taken or not live.is_file():
        raise PolicyDenied("there is no backup to restore yet: let one trial without provider calls run on this deployment first")
    drills = Path(doc["drills_root"])
    drills.mkdir(mode=0o700, parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="key-recovery-", dir=drills))
    try:
        copy_database(live, work / "kms.sqlite")
        Kms(work / "kms.sqlite", master=keys[MASTER_KEY_FILE])                       # refuses another wrapping key
        (work / "restored").mkdir(mode=0o700)
        out = SM.restore(config, taken[-1]["backup"], work / "restored", checkout=checkout, keys=(keys[KEY_FILE], keys[MASTER_KEY_FILE]))
        if out["content_problems"]:
            raise PolicyDenied("the state was restored, but not everything it needs: " + "; ".join(out["content_problems"][:5]),
                               issues=out["content_problems"])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    demo = {"format": DEMONSTRATION_FORMAT, "operations_project": doc[OPERATIONS_PROJECT], "keys": names, "copy": _digest(raw),
            "at": now().timestamp(), "backup": out["backup"], "backup_taken_at": out["taken_at"], "events": out["events"],
            "custodian_copy": out["keys"]}
    path = Path(config).expanduser().parent / DEMONSTRATION_FILE
    path.unlink(missing_ok=True)                       # an older demonstration; its attestation names it and stops counting
    _write_new(path, json.dumps(demo, indent=1, sort_keys=True).encode() + b"\n")
    return {**demo, "written": os.fspath(path)}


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


def recover_keys(config: str | os.PathLike, copy: str | os.PathLike, passphrase: str, *, checkout: Path | str | None = None,
                 encryption_status: Callable[..., Any] | None = None) -> dict[str, str]:
    """After the loss of the custody volume: the missing key files, from the recovery copy. A key file that is there is never
    replaced, and nothing is written to a directory that is on no encrypted volume (a closed volume looks like that)."""
    from asmh.security.api import key_fingerprint, unencrypted_paths
    doc, bad = data_protection_config_problems(config, checkout=checkout)
    if doc is None or any(not isinstance(doc.get(n), str) or not os.path.isabs(doc[n]) for n in KEY_FILES):
        raise PolicyDenied("the data-protection file is not usable: " + "; ".join(bad), issues=bad)
    keys = _keys(Path(copy).expanduser().read_bytes(), passphrase)
    bad = unencrypted_paths({n: Path(doc[n]).parent for n in KEY_FILES}, status=encryption_status)
    bad += [f"{n} ({doc[n]}) is there and is another key" for n in KEY_FILES if Path(doc[n]).exists()
            and key_fingerprint(n, Path(doc[n]).read_bytes()) != key_fingerprint(n, keys[n])]
    bad = bad or _foreign(doc, keys, Path(config))
    if bad:
        raise PolicyDenied("nothing was written: " + "; ".join(bad), issues=bad)
    out = {}
    for n in KEY_FILES:
        out[n] = "kept" if Path(doc[n]).exists() else "written"
        if out[n] == "written":
            Path(doc[n]).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _write_new(Path(doc[n]), keys[n])
    return out


__all__ = ["ATTESTATION_FILE", "DEMONSTRATION_FILE", "attestation_target", "custody_problems", "demonstrate", "make_copy", "problems",
           "recover_keys", "recovery_problems"]
