"""Every reader of a signed or protected file, on one table: what it says when the file is absent, empty, cut off, not readable, of another
kind, dated ahead, or holds one bad item among three good ones (avoid-list kinds 5, 6 and 7).

Rules: a good file is taken (so the refusals below are not those of a reader that refuses everything); every damaged one is refused or
told with the file's name; "could not be read" never looks like "nothing there"; one bad item never hides the good ones without a word.

``test_every_reader_has_a_row_or_a_reason`` scans the package: a new function that opens a file and parses it fails until it has a row
here or a line in ELSEWHERE that says why it needs none. What the scan does not find: reading and parsing that lie in two functions (the
sealed backup away from the computer, tests/dev/test_choice_a_key_service.py; the acceptance suite, tests/dev/test_controller_service.py;
key files, which are not parsed), a parser other than json, yaml, toml and pickle, and a file opened through a name made at run time."""
from __future__ import annotations

import ast
import builtins
import io
import json
import os
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from asmh.core.api import AsmhError, documents, line_log
from asmh.evals.trial_resume import TrialStateError

ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 27, 5, tzinfo=timezone.utc)
KEY = bytes(range(32))

ROWS: dict[str, "Row"] = {}


class Row:
    def __init__(self, make: Callable, *, absent: str, names: str | None, covers: tuple[str, ...], raises: tuple = (), other: Any = (), quiet: tuple = ()):
        """`make(tmp, monkeypatch)` -> (the good file, read). `read()` gives the value, or (for a reader that tells instead of raising)
        a `Told`. `absent`: "refused", or "nothing": the caller asks what it means that there is none. `names`: what the refusal names,
        default the file's name. `other`: a JSON value of another kind than the reader's. `quiet`: damages that this reader cannot tell
        from none, for the reason at its row."""
        self.make, self.absent, self.names, self.covers, self.raises, self.other, self.quiet = (
            make, absent, names, covers, raises, other, quiet)


class Told(Exception):
    pass


def row(name: str, *covers: str, absent: str = "refused", names: str | None = None, raises: tuple = (), other: Any = (), quiet: tuple = ()):
    def take(make):
        ROWS[name] = Row(make, absent=absent, names=names, covers=covers, raises=raises, other=other, quiet=quiet)
        return make
    return take


def told(problems: Any, value: Any = None) -> Any:
    """The value, or the refusal in a reader's list of problems."""
    if problems:
        raise Told(problems if isinstance(problems, str) else "; ".join(map(str, problems)))
    return value


def put(path: Path, doc: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    path.chmod(0o600)
    return path


# ------------------------------------------------------------------------------------------------ registers of keys
def _register(n: int = 1) -> dict:
    from asmh.evals import reviewers as R
    from tests.dev.owner_signing import owner_key
    entries = [owner_key()[0]]
    for i in range(1, n):
        entries.append(_reviewer(i))
    return {"format": R.REGISTER_FORMAT, "entries": entries}


def _reviewer(i: int) -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from asmh.evals import reviewers as R
    public = Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32).public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    key, kid = R.parse_ssh_public_key(public)
    return {"identity": f"reviewer-{i}", "role": R.INDEPENDENT_VERIFIER, "algorithm": R.SSH_ED25519, "key_id": kid, "public_key": key,
            "status": "ACTIVE", "registered_at": "2026-12-01T00:00:00Z"}


@row("reviewer register", "evals/reviewers:ReviewerRegister.load")
def _(tmp, mp):
    from asmh.evals.reviewers import ReviewerRegister
    f = put(tmp / "register.json", _register())
    return f, lambda: ReviewerRegister.load(f)


@row("QA signer register", "verify/qa_signers:QaSignerRegister.load")
def _(tmp, mp):
    from asmh.verify import qa_signers as Q
    f = put(tmp / "qa-signers.json", {"format": Q.REGISTER_FORMAT, "entries": []})
    return f, lambda: Q.QaSignerRegister.load(f)


@row("policy signers", "policy/bundle:PolicyTrust.from_file")
def _(tmp, mp):
    from asmh.policy.bundle import PolicyTrust
    f = put(tmp / "signers.json", {"signers": []})
    return f, lambda: PolicyTrust.from_file(f)


@row("signature of a policy bundle", "policy/bundle:signed_statement", names="signature")
def _(tmp, mp):
    import base64
    from asmh.policy import bundle as B
    root = tmp / "bundle"
    mp.setattr(B, "read_bundle_files", lambda r: {})
    mp.setattr(B, "bundle_digest", lambda files: "sha256:0")
    f = put(root / B.SIGNATURE, {"payload": base64.b64encode(b'{"digest": "sha256:0"}').decode()})
    return f, lambda: B.signed_statement(root)


@row("signer's published key register", "thread/signed_path:register_file.records", other={})
def _(tmp, mp):
    from asmh.thread.signed_path import register_file
    f = put(tmp / "keyring.json", [{"keyid": "k"}])
    return f, register_file(f)


@row("credential file", "evals/reviewers:load_credential", names="credential")
def _(tmp, mp):
    import base64
    from asmh.evals import reviewers as R
    f = put(tmp / "credential.json", {"format": R.CREDENTIAL_FORMAT, "algorithm": R.HMAC, "identity": "verifier-a", "role": R.INDEPENDENT_VERIFIER,
                                      "key_id": R.key_id_of(KEY), "key_b64": base64.b64encode(KEY).decode()})
    return f, lambda: R.load_credential(f)


# ------------------------------------------------------------------------------------------------ the signer and the broker
def _keyring(tmp):
    from asmh.security.project_signer import ProjectKeyring
    ring = ProjectKeyring(tmp / "keys", SimpleNamespace(password=lambda *a, **k: "p", destroy=lambda *a: True))
    ring._write([{"project_id": "prj_a", "identity": "asmh-verification-controller", "version": 1, "status": "ACTIVE"}])
    ring._write_retirements(["prj_old"])
    return ring


@row("signer's key register", "security/project_signer:ProjectKeyring._entries", other={})
def _(tmp, mp):
    ring = _keyring(tmp)
    return ring.register_path, ring.records


@row("signer's list of retired projects", "security/project_signer:ProjectKeyring._retirements", other={})
def _(tmp, mp):
    ring = _keyring(tmp)
    return ring.retired_path, lambda: ring.retired("prj_old")


@row("signature log", "core/line_log:CountedLines.read", other="x")
def _(tmp, mp):
    from asmh.security.signer_deploy import SignerSessions
    f = tmp / "signature-log.jsonl"
    log = line_log.CountedLines(f)
    log.append(json.dumps({"result": "SIGNED", "project_id": "prj_a", "requester": "r", "keyid": "k", "session": "s"}).encode())

    def read():
        s = SignerSessions.__new__(SignerSessions)
        s._log_path, s._log_lines, s._signed, s.keyring = f, log, {}, _keyring(tmp)
        s._read_log()
        assert s._signed == {"prj_a": {"s": {"r@k": 1}}}
    return f, read


@row("broker's books", "security/broker_zone:SpendBook.__init__")
def _(tmp, mp):
    from asmh.security.broker_zone import CALL_LOG, SpendBook
    (tmp / CALL_LOG).write_text("{}\n")
    f = put(tmp / "spend.json", {"res-1": {"limit": 5.0, "spent": {"s": 1.0}, "held": {}}})
    return f, lambda: SpendBook(f, total_usd=8.0)


@row("deployment of signer and broker", "security/zones:deployment")
def _(tmp, mp):
    from asmh.security import zones
    f = put(tmp / "zones.json", {"format": zones.FORMAT, "runner_uid": 1, **{s: {} for s in zones.SERVICES}})
    return f, lambda: zones.deployment(f)


@row("signer client's config", "thread/signed_path:evidence_path_from_client", names="client.json")
def _(tmp, mp):
    from asmh.security.signer_deploy import CLIENT_FORMAT
    from asmh.thread import signed_path as S
    mp.setattr(S, "project_evidence_path", lambda *a, **k: "path")
    f = put(tmp / "client.json", {"format": CLIENT_FORMAT, "projects": ["prj_a"], "address": ["h", 1], "server_name": "h", "identity": "i", "key_register": "k"})
    return f, lambda: S.evidence_path_from_client("prj_a", tmp, store_path=tmp / "e.db", trust_policy={}, cipher=None)


@row("ledger of the verification controller", "core/line_log:CountedLines.read", other="x", names="ledger of prj_a")
def _(tmp, mp):
    from asmh.verify.controller_service import ControllerService
    s = ControllerService.__new__(ControllerService)
    s.state = s.stores = tmp
    s.details = s.qa = SimpleNamespace(path=lambda p: tmp / f"{p}.log")    # nothing else of the project is there (test_controller_retention.py)
    f = s._ledger_file("prj_a")
    f.parent.mkdir()
    s._ledger_lock = threading.Lock()
    line_log.CountedLines(f).append(b'{"kind": "EVIDENCE"}')
    return f, lambda: s.entries("prj_a")


# ------------------------------------------------------------------------------------------------ money
@row("model-spend ledger", "security/model_routes:load_ledger")
def _(tmp, mp):
    from asmh.security.model_routes import load_ledger
    f = put(tmp / "ledger.json", {"reservations": []})
    return f, lambda: load_ledger(f)


@row("reservation registry", "security/reservation_registry:_read", absent="nothing")
def _(tmp, mp):
    from asmh.security import reservation_registry as RR
    f = put(tmp / "registry.json", {"version": RR.VERSION, "claims": {}})
    return f, lambda: RR._read(f)


@row("reservation witness", "security/reservation_registry:_Witness.read", absent="nothing", names="witness")
def _(tmp, mp):
    from asmh.security import reservation_registry as RR
    w = RR._Witness.__new__(RR._Witness)
    w.root, w._key = tmp, None
    f = RR._witness_file(tmp, "res-1")
    doc = {"format": RR.WITNESS_FORMAT, "reservation": "res-1", "seq": 1, "head": "h", "registry": "r"}
    put(f, {**doc, "mac": w._mac(doc, w.key(create=True))})
    return f, lambda: w.read("res-1")


# ------------------------------------------------------------------------------------------------ the runner's archive
def _seal_key(tmp, mp):
    from asmh.evals import run_archive as RA
    k = tmp / "config" / "seal-key"
    k.parent.mkdir(mode=0o700)
    k.write_bytes(KEY)
    k.chmod(0o600)
    mp.setenv(RA.SEAL_KEY_ENV, str(k))
    mp.setenv(RA.WITNESS_ENV, str(tmp / "witness.json"))
    return RA


def _sealed(RA, body: dict) -> dict:
    body = {**body, "key_id": RA._key_id(KEY)}
    return {**body, "mac": RA._mac(KEY, body)}


def _status(got: dict, good: str) -> Any:
    return told(None if got["status"] == good else got["problems"], got)


@row("seal of an archive", "evals/run_archive:seal_status", names="seal")
def _(tmp, mp):
    RA = _seal_key(tmp, mp)
    d = tmp / "run-1"
    put(d / "archive.json", {"run": "1", "format": RA.FORMAT})
    f = put(d / RA.SEAL, _sealed(RA, {"format": RA.SEAL_FORMAT, "run": "1", "files": {
        n: h for n, h in RA._files_of(d).items() if n != RA.SEAL}}))
    return f, lambda: _status(RA.seal_status(d), RA.SEALED)


@row("retired archive keys", "evals/run_archive:retired_keys", names="retired-keys record")
def _(tmp, mp):
    RA = _seal_key(tmp, mp)
    f = put(tmp / RA.RETIRED_KEYS, _sealed(RA, {"format": RA.RETIRED_KEYS_FORMAT, "archives": {}}))
    return f, lambda: _status(RA.retired_keys(tmp), "VALID")


@row("legacy manifest", "evals/run_archive:legacy_manifest", names="legacy manifest")
def _(tmp, mp):
    RA = _seal_key(tmp, mp)
    f = put(tmp / RA.LEGACY_MANIFEST, _sealed(RA, {"format": RA.LEGACY_MANIFEST_FORMAT, "archives": {}}))
    return f, lambda: _status(RA.legacy_manifest(tmp), "VALID")


@row("archive witness", "evals/run_archive:_read_witness", absent="nothing", names="unreadable")
def _(tmp, mp):
    RA = _seal_key(tmp, mp)
    f = put(RA.witness_path(), {"format": RA.WITNESS_FORMAT})

    def read():
        m = RA._read_witness()
        return told([f"unreadable: {m['unreadable']}"] if m and "unreadable" in m else [], m)
    return f, read


@row("archive inventory", "evals/run_archive:_read_inventory", absent="nothing", names="inventory")
def _(tmp, mp):
    RA = _seal_key(tmp, mp)
    e = {"seq": 0, "prev": RA.INVENTORY_GENESIS_PREV, "op": sorted(RA.INVENTORY_GENESIS_OPS)[0]}
    f = put(RA.inventory_path(), _sealed(RA, {"format": RA.INVENTORY_FORMAT, "entries": [e], "head": {"seq": 0, "hash": RA._entry_hash(e)}}))

    def read():
        got = RA._read_inventory(KEY)
        return None if got["status"] == "ABSENT" else _status(got, "VALID")
    return f, read


@row("head of the archive root", "evals/run_archive:_head_problems", absent="nothing", names="inventory head")
def _(tmp, mp):
    RA = _seal_key(tmp, mp)
    e = {"seq": 0, "prev": RA.INVENTORY_GENESIS_PREV, "op": sorted(RA.INVENTORY_GENESIS_OPS)[0]}
    inv = {"entries": [e], "head": {"seq": 0, "hash": RA._entry_hash(e)}}
    f = put(tmp / RA.INVENTORY_HEAD, _sealed(RA, {"format": RA.INVENTORY_HEAD_FORMAT, "root": RA._root_id(tmp), "seq": 0, "hash": RA._entry_hash(e)}))
    return f, lambda: told(RA._head_problems(tmp, KEY, inv)[0])


@row("list of invalidated results", "evals/run_archive:load_invalidations")
def _(tmp, mp):
    from asmh.evals import run_archive as RA
    f = put(tmp / "invalidations.json", {"format": RA.INVALIDATIONS_FORMAT, "entries": [{"run": "1"}]})
    return f, lambda: RA.load_invalidations(f)


@row("owner's archive checkpoints", "evals/replay_gate:governance_checkpoints", names="checkpoint list")
def _(tmp, mp):
    from asmh.evals import replay_gate as RG
    f = put(tmp / "checkpoints.json", {"format": RG.CHECKPOINTS_FORMAT, "checkpoints": []})

    def read():
        got, why = RG.governance_checkpoints(f, checkout=tmp / "checkout")
        return told(why, got)
    return f, read


@row("dispatch event", "evals/replay_gate:dispatch_reservation", names="event payload", other=())
def _(tmp, mp):
    from asmh.evals import replay_gate as RG
    f = put(tmp / "event.json", {"inputs": {RG.DISPATCH_RESERVATION_INPUT: "res-1"}})
    mp.setenv("GITHUB_EVENT_PATH", str(f))
    mp.delenv(RG.RESERVATION_ENV, raising=False)

    def read():
        got, why = RG.dispatch_reservation()
        return told(why or ([] if got else ["the event payload names no reservation"]), got)
    return f, read


@row("pass of the replay gate", "evals/replay_gate:require_gate_pass", names="record")
def _(tmp, mp):
    RA = _seal_key(tmp, mp)
    from asmh.evals import replay_gate as RG
    mp.setattr(RG, "_require_private_state", lambda *a: None)
    mp.setattr(RG, "checkout_commit", lambda repo: "c" * 40)
    mp.setattr(RG, "_run_id", lambda: "run-1")
    f = put(RG.gate_pass_path(), _sealed(RA, {"format": RG.GATE_PASS_FORMAT, "blocking": 0, "checkpoint": {"id": "c1"}, "commit": "c" * 40,
                                              "github_run": "run-1", "at": NOW.timestamp()}))

    def read():
        try:
            return RG.require_gate_pass(repo=tmp, now=NOW.timestamp() + 1)
        except RG.ReplayGateError as e:
            if "authority" in str(e):                    # the file was taken; what it was recorded under is tested with the gate
                return None
            raise Told(str(e)) from None
    return f, read


# ------------------------------------------------------------------------------------------------ a trial's own state
@row("identity record of a trial", "evals/trial_resume:read_record", names="identity record", raises=(TrialStateError,))
def _(tmp, mp):
    from asmh.evals import trial_resume as TR
    from tests.dev.test_cp20_trial_identity import suspended
    mp.setenv(TR.KEY_ENV, str(tmp / "key" / "trial-state"))
    d = tmp / "state"
    suspended(d)
    return d / TR.IDENTITY_FILE, lambda: TR.read_record(d)


@row("mark or anchor of a store's log", "core/log_anchor:LogAnchor._read", absent="nothing", names="mark")
def _(tmp, mp):
    from asmh.core.log_anchor import LogAnchor
    f = put(tmp / "mark.json", {"a": 1})

    def read():
        doc, why = LogAnchor._read(f, "mark")
        return told([why] if why else [], doc)
    return f, read


@row("journal of an owner decision", "evals/owner_decision:_load_journal", absent="nothing", names="request r1")
def _(tmp, mp):
    from asmh.evals import owner_decision as OD
    f = put(tmp / "r1.used", {"format": OD.JOURNAL_FORMAT, "request_id": "r1"})
    return f, lambda: OD._load_journal(tmp, "r1")


@row("trial register", "evals/trials:TrialRegister.load", raises=(OSError,), other="x", names="trial")
def _(tmp, mp):
    from asmh.core.api import record_digest
    from asmh.evals.trials import TrialRegister
    reg = TrialRegister("b1")
    mp.setattr(TrialRegister, "_check", lambda self, body: None)
    mp.setattr(TrialRegister, "_apply", lambda self, body, h: None)
    f, lines, prev = tmp / "trials.jsonl", [], reg.head
    for i in range(3):
        line = {"prev": prev, "batch_id": "b1", "kind": "x", "n": i}
        prev = record_digest(line)
        lines.append(json.dumps({**line, "hash": prev}))
    f.write_text("\n".join(lines) + "\n")
    return f, lambda: told(None if len(TrialRegister.load("b1", f)._lines) == 3 else "trials.jsonl holds no start line")


# a line without its end was never acknowledged, so a journal cut inside its first line has no trial in it: they all run again
@row("journal of a comparison", "evals/trial_journal:TrialJournal.__init__", absent="nothing", other="x", raises=(OSError,), quiet=("empty", "cut off"))
def _(tmp, mp):
    from asmh.evals.trial_journal import TrialJournal
    f = tmp / "comparison.jsonl"
    TrialJournal(f, {"tasks": 1})._file.close()

    def read():
        j = TrialJournal(f, {"tasks": 1})
        j._file.close()
    return f, read


# ------------------------------------------------------------------------------------------------ data protection
def _dp_doc(tmp) -> dict:
    from asmh.evals.deployment import DATA_PROTECTION_FORMAT, KEY_FILE, MASTER_KEY_FILE, OPERATIONS_PROJECT, PATH_KEYS
    doc = {"format": DATA_PROTECTION_FORMAT, OPERATIONS_PROJECT: "prj_ops", **{k: str(tmp / k) for k in PATH_KEYS}}
    for n in (KEY_FILE, MASTER_KEY_FILE):
        doc[n] = str(tmp / "custody" / n)
    return doc


@row("data-protection file", "evals/deployment:data_protection_config_problems")
def _(tmp, mp):
    from asmh.evals import deployment as D
    f = put(tmp / "dp.json", _dp_doc(tmp))

    def read():
        doc, why = D.data_protection_config_problems(f, checkout=None, key_files="away")
        return told(why if doc is None else [], doc)
    return f, read


@row("data-protection file, by an owner's command that sudo runs", "evals/deployment:leave_root")
def _(tmp, mp):
    from asmh.evals import deployment as D
    f = put(tmp / "dp.json", _dp_doc(tmp))
    mp.setattr(D, "os", SimpleNamespace(geteuid=lambda: 0, fstat=lambda fd: SimpleNamespace(st_uid=0)))            # root's own: only read
    return f, lambda: D.leave_root(f)


@row("demonstration of the key recovery", "evals/key_recovery:_demonstration", "evals/key_recovery:recovery_problems")
def _(tmp, mp):
    from asmh.evals import key_recovery as KR
    mp.setattr(KR, "_fingerprints", lambda doc, keys: {"k": "1"})
    f = put(tmp / KR.DEMONSTRATION_FILE, {"format": KR.DEMONSTRATION_FORMAT, "keys": {"k": "1"}, "at": NOW.timestamp(), "copy": "c", "events": 3,
                                          "evidence": 1, "operations_project": "prj_ops", "away": {"made_at": NOW.timestamp()}, "deletions_applied": {}})

    def read():
        why = KR.recovery_problems(tmp / "dp.json", {KR.OPERATIONS_PROJECT: "prj_ops"}, trust_of=None, now=NOW)
        return told([w for w in why if "no register of the owner's keys is composed" not in w])     # the demonstration was taken
    return f, read


@row("owner's attestation of the key recovery", "evals/key_recovery:recovery_problems")
def _(tmp, mp):
    from asmh.evals import key_recovery as KR
    import asmh.policy.api as PA
    from asmh.core.api import record_digest
    mp.setattr(KR, "_fingerprints", lambda doc, keys: {"k": "1"})
    demo = {"format": KR.DEMONSTRATION_FORMAT, "keys": {"k": "1"}, "at": NOW.timestamp(), "copy": "c", "events": 3, "evidence": 1,
            "operations_project": "prj_ops", "away": {"made_at": NOW.timestamp()}, "deletions_applied": {}}
    put(tmp / KR.DEMONSTRATION_FILE, demo)
    mp.setattr(PA, "verify_attestation", lambda envelope, trust, **k: dict(envelope["said"]))
    f = put(tmp / KR.ATTESTATION_FILE, {"said": {"demonstration": record_digest(demo), "kept": "safe", "backup_kept": "drive",
                                                 "custody_passphrase": KR.OWN_PASSPHRASE, "older_backups": KR.DESTROYED, "granted_at": NOW.timestamp()}})
    return f, lambda: told(KR.recovery_problems(tmp / "dp.json", {KR.OPERATIONS_PROJECT: "prj_ops"}, trust_of=lambda: None, now=NOW))


ROWS["owner's attestation of the key recovery"].names = "attestation of the key recovery"


@row("custodian's copy of the keys", "security/privacy:KmsCustody._open", names="kms-custody", raises=(OSError,))
def _(tmp, mp):
    from asmh.security.privacy import KmsCustody
    c = KmsCustody(tmp / "custody", KEY)
    f = tmp / "custody" / "kms-custody-000000000000001-abcdef.bin"
    f.write_bytes(c._key.seal(json.dumps({"taken_at": 1.0, "dek": [], "kek": []}).encode()))
    return f, lambda: told([f"{n} does not open" for n in c.unreadable()] if f.exists() else [], c._open(f.name))


@row("manifest of a backup, by the drill and the newest-backup rule", "security/restore:_manifest", names="manifest.json")
def _(tmp, mp):
    from asmh.security import restore as RS
    f = put(tmp / "backup-1" / "manifest.json", {"stores": {}})
    return f, lambda: told([] if (m := RS._manifest(f.parent)) else ["manifest.json does not read"], m)


@row("manifest of a backup, by the restore", "security/restore:_restore_files", "security/restore:_still_lost")
def _(tmp, mp):
    from asmh.security import restore as RS
    f = put(tmp / "backup-1" / "manifest.json", {"stores": {}})
    n = iter(range(100))
    return f, lambda: told(RS._restore_files(f.parent, tmp / f"clean-{next(n)}")[1])


def _store(path: Path) -> None:
    from asmh.core.api import SqliteStateStore
    SqliteStateStore(path).close()


@row("manifest of a backup, by the owner's list", "evals/standing_maintenance:backups_in", absent="nothing", names="backup-1")
def _(tmp, mp):
    from asmh.evals.standing_maintenance import backups_in
    f = put(tmp / "backup-1" / "manifest.json", {"stores": {}, "taken_at": 1.0, "events": 3})
    _store(f.parent / "state.db")

    def read():
        got = backups_in({"backups_root": str(tmp)})
        return told([f"{b['backup']}: {b['damaged']}" for b in got if "damaged" in b], got)
    return f, read


# ------------------------------------------------------------------------------------------------ approvals, reviews, qualification
@row("approvals of held-out suites", names="approvals")
def _(tmp, mp):
    from asmh.evals import heldout_approval as H
    f = put(tmp / "approvals.json", {"format": H.APPROVALS_FORMAT, "approvals": [], "revocations": []})
    return f, lambda: H.load_approvals(f)


@row("signed qualification result", "evals/heldout_approval:signed_result", names="qualification result")
def _(tmp, mp):
    from asmh.evals import heldout_approval as H
    approvals = put(tmp / "approvals.json", {"format": H.APPROVALS_FORMAT, "approvals": [], "revocations": []})
    mp.setattr(H, "qualification_status", lambda signed, *a, **k: [] if isinstance(signed, dict) else ["the qualification result is no record"])
    f = put(tmp / "result.json", {"body": {}})
    return f, lambda: told(H.qualification_report(f, approvals, None, None)["problems"])


@row("protected roots", "evals/protected_roots:load", names="inventory")
def _(tmp, mp):
    from asmh.evals import protected_roots as PR
    mp.setattr(PR, "problems", lambda inv: [] if isinstance(inv, dict) and inv.get("roots") is not None else ["it is no inventory"])
    f = put(tmp / "roots.json", {"format": PR.FORMAT, "roots": []})
    return f, lambda: PR.load(f)


@row("verifier suite", "verify/qualification:load_manifest")
def _(tmp, mp):
    from asmh.verify import qualification as Q
    f = put(tmp / "suite.json", {"format": Q.SUITE_FORMAT, "id": "s", "kind": sorted(Q.SUITE_KINDS)[0], "plan": {"criteria": ["AC-1"], "build_command": ["true"]}})
    return f, lambda: Q.load_manifest(tmp)


@row("admissions a candidate declares", "verify/product_deps:declared_closures", absent="nothing", names="asmh.deps.json")
def _(tmp, mp):
    from asmh.verify import product_deps as PD
    f = put(tmp / PD.DEPS_FILE, {"format": PD.DEPS_FORMAT, "dependencies": []})
    return f, lambda: PD.declared_closures(tmp)


@row("relevance record of a task", "evals/validity:relevance_review", absent="nothing", names="relevance")
def _(tmp, mp):
    from asmh.evals import validity as V
    task = SimpleNamespace(root=tmp, id="t1", tests=[])
    f = put(tmp / V.RELEVANCE_RECORD_FILE, {"task_id": "t1", "signer": {}})

    def read():
        got = V.relevance_review(task)
        return told([f"relevance record: {p}" for p in got["problems"]], got)
    return f, read


@row("access log of the sealed store", "evals/sealed:AccessLog.entries", other="x", raises=(OSError,))
def _(tmp, mp):
    from asmh.evals.sealed import AccessLog
    log = AccessLog(tmp / "access.jsonl")
    log.append("a", "read", "r", True)

    def read():
        return told(log.verify() or ([] if log.entries() else ["access.jsonl holds no entry"]))
    return log.path, read


@row("API deployment file", "api/deployment:config_problems")
def _(tmp, mp):
    from asmh.api import deployment as AD
    f = put(tmp / "api.json", {"format": AD.FORMAT})

    def read():
        doc, why = AD.config_problems(f, checkout=None)
        return told(why if doc is None else [], doc)
    return f, read


@row("principals of the API", "api/deployment:principals", raises=(OSError, ValueError), names="")
def _(tmp, mp):
    from asmh.api import deployment as AD
    f = put(tmp / "principals.json", {"olivia": {"subject": "s1"}})
    return f, lambda: AD.principals(f)


@row("profile of the project phase", "core/data_admission:_read_profile", names="phase profile")
def _(tmp, mp):
    from asmh.core import data_admission as DA
    f = tmp / "profile.json"
    shutil.copyfile(DA.PHASE_PROFILE_PATH, f)
    mp.setattr(DA, "PHASE_PROFILE_PATH", str(f))

    def read():
        doc, why = DA._read_profile()
        return told([why] if why else [], doc)
    return f, read


# ------------------------------------------------------------------------------------------------ files a person puts there during a run
def _old(f: Path) -> None:
    if f.exists():
        os.utime(f, (1_700_000_000, 1_700_000_000))             # not just being copied


@row("signed data admission", "evals/data_admission_channel:DataAdmissionChannel._take", absent="nothing")
def _(tmp, mp):
    from asmh.evals import data_admission_channel as C
    from asmh.evals import review_files as RF
    said: list[str] = []
    ch = C.DataAdmissionChannel(tmp, provenance="p", dataset={}, wait_s=0, log=said.append)
    f = put(tmp / C.SIGNED_FILE, {"body": 1})
    RF._SAID.clear()

    def read():
        said.clear()
        _old(f)
        taken = ch._take(SimpleNamespace(admit_project_data=lambda p, s: None), "prj_a", tmp)
        return told(said, taken)
    return f, read


ROWS["signed data admission"].names = ""


@row("signed QA manifest", "evals/qa_review:QaManifestChannel.step", absent="nothing", names="")
def _(tmp, mp):
    from asmh.evals import qa_review as Q
    from asmh.evals import review_files as RF
    RF._SAID.clear()
    said: list[str] = []
    ch = Q.QaManifestChannel.__new__(Q.QaManifestChannel)
    ch.dir, ch.suite, ch.require_use, ch.log, ch.answers = tmp, {"suite": {}, "digest": "sha256:s"}, None, said.append, None
    mp.setattr(Q, "suite_problems", lambda manifest, suite: [])
    pv = SimpleNamespace(qa_packet=lambda p: {"criteria": [], "open_defects": []}, manifest_problems=lambda p: ["none"],
                         register_signed=lambda *a, **k: SimpleNamespace(id="m1"))
    d = ch.folder("prj_a")
    put(d / Q.PACKET_FILE, {"criteria": [], "open_defects": []})
    f = put(d / Q.DECISION_FILE, {"format": Q.ANSWER_FORMAT, "manifest": {}, "signed": {"body": {"acceptance": {"digest": "sha256:s"}, "qa": {"identity": "neha"}}}})

    def read():
        said.clear()
        out = ch.step(pv, "prj_a")
        return told([x for x in [*said, *out] if "refused" in x or "cannot be read" in x], out)
    return f, read


@row("another person's approval of a QA replacement", "evals/qa_review:QaManifestChannel._approval", absent="nothing", names="")
def _(tmp, mp):
    from asmh.evals import qa_review as Q
    from asmh.evals import review_files as RF
    RF._SAID.clear()
    said: list[str] = []
    ch = Q.QaManifestChannel.__new__(Q.QaManifestChannel)
    ch.log = said.append
    f = put(tmp / Q.APPROVAL_FILE, {"body": {}})

    def read():
        said.clear()
        _old(f)
        got = ch._approval(tmp)
        return told(said or ([] if got or not f.exists() else ["it is no approval"]), got)       # {} is refused by what verifies it
    return f, read


@row("signed requirement review", "evals/requirement_review:SignedRequirementReview._read", absent="nothing", names="")
def _(tmp, mp):
    from asmh.evals import requirement_review as RQ
    from asmh.evals import review_files as RF
    RF._SAID.clear()
    said: list[str] = []
    ch = RQ.SignedRequirementReview.__new__(RQ.SignedRequirementReview)
    ch.log = said.append
    f = put(tmp / RQ.DECISION_FILE, {"body": {}})

    def read():
        said.clear()
        got = ch._read(f)
        return told(said or (["it is malformed"] if got and got[0] in ({"malformed": True}, []) else []), got)
    return f, read


@row("sealed log", "security/project_crypto:SealedLog.read", absent="nothing", other="x", quiet=("empty", "cut off"))
def _(tmp, mp):                                                      # cut inside its first line: that line was never acknowledged
    import base64
    from asmh.security.project_crypto import SealedLog
    cipher = SimpleNamespace(scope_of=lambda blob: "s", expired=lambda project, scope: False, open=lambda project, aad, blob: blob)
    log = SealedLog(tmp / "log", cipher)
    f = log.path("prj_a")
    f.write_bytes(base64.b64encode(b'{"n": 1}') + b"\n")
    return f, lambda: list(log.read("prj_a"))


@row("signed QA answer held by the verification service", "verify/controller_acceptance:answer", absent="nothing", names="the signed QA manifest was refused")
def _(tmp, mp):
    from asmh.core.api import record_digest
    from asmh.verify import controller_acceptance as A
    from asmh.verify import controller_product as P
    packet = {"project_id": "prj_a"}
    kept: list = []
    mp.setattr(A, "_suite", lambda service, sha256: {"suite": {"checks": []}, "digest": "sha256:s"})
    mp.setattr(P, "signed_use", lambda *a: None)
    service = SimpleNamespace(acceptance=tmp, ledger=lambda *a: None, qa=SimpleNamespace(read=lambda p: [], append=lambda p, e: kept.append(e)))
    f = put(tmp / "answer-prj_a.json", {"format": A.ANSWER_FORMAT, "manifest": {"checks": []}, "signed": {"signature": "s", "body": {
        "acceptance": {"digest": "sha256:s"}, "packet_digest": record_digest(packet), "manifest_digest": "sha256:m"}}})

    def read():
        got = A.answer(SimpleNamespace(service=service, project="prj_a", id="s1"), packet=packet, sha256="x")
        assert bool(got) == bool(kept)
        return got
    return f, read


# ------------------------------------------------------------------------------------------------ functions that need no row
# ------------------------------------------------------------------------------------------------ phase 2
@row("lock of an admitted dependency", "adapters/experiments:ExperimentWorkspaces._locks")
def _(tmp, mp):
    from asmh.adapters import experiments as X
    f = put(tmp / "deps" / "asmh-deps-1" / X.LOCK_FILE, {"name": "a"})
    return f, lambda: X.ExperimentWorkspaces._locks(None, tmp)


@row("dependency deployment", "evals/deployment_dependencies:dependency_config")
def _(tmp, mp):
    from asmh.evals import deployment_dependencies as DD
    f = put(tmp / "dependencies.json", {"format": DD.FORMAT, "admission_policy": "/p", "wheelhouse": "/w", "registries": {"pypi": {"r": {}}}})

    def read():
        got, why = DD.dependency_config(f, checkout=None)
        return told(why, got)
    return f, read


@row("admission policy of a deployment", "evals/deployment_dependencies:_compose")
def _(tmp, mp):
    from asmh.evals import deployment_dependencies as DD

    def taken(_policy):
        raise EOFError
    mp.setattr(DD, "verified_policy", taken)
    f = put(tmp / "policy.json", {})

    def read():
        try:
            DD._compose(None, None, {"admission_policy": str(f)}, {})
        except EOFError:
            pass
    return f, read


@row("control plane deployment", "evals/deployment_start:_config")
def _(tmp, mp):
    from asmh.evals import deployment_start as DS
    f = put(tmp / "plane.json", {"format": DS.FORMAT, "operations_project": "prj_ops", **{k: f"/{k}" for k in DS.PATHS}})
    return f, lambda: DS._config(f, None)


@row("owner's word on a late recovery", "evals/replay_gate:late_recovery_problems", names="checkpoint list")
def _(tmp, mp):
    from asmh.evals import replay_gate as RG
    f = put(tmp / "checkpoints.json", {"format": RG.CHECKPOINTS_FORMAT, "checkpoints": [], RG.LATE_RECOVERY: RG.LATE_RECOVERY_ACCEPTED})
    def read():
        out = RG.late_recovery_problems(f, checkout=tmp / "checkout")       # and when it is damaged between the two readings:
        with pytest.MonkeyPatch.context() as m:
            m.setattr(RG, "governance_checkpoints", lambda *a, **k: ([], []))
            again = RG.late_recovery_problems(f, checkout=tmp / "checkout")
        assert bool(out) == bool(again)
        return told(out)
    return f, read


def _slice(tmp):
    from asmh.evals import slice_archive as SA
    parts = {x: b"{}" for x in SA.REQUIRED}
    return SA, SA.write(tmp, "1", parts)


@row("manifest of a slice's archive", "evals/slice_archive:_manifest_problems", names="manifest")
def _(tmp, mp):
    SA, d = _slice(tmp)
    return d / SA.MANIFEST, lambda: told(SA._manifest_problems(d)[0])


@row("what is kept of one arm of a pair", "evals/slice_archive:kept", names="full arm")
def _(tmp, mp):
    from asmh.evals import slice_archive as SA
    SA.keep(tmp, "1", "full", {"slice.json": b"{}"})
    return tmp / "arm-1-full" / SA.MANIFEST, lambda: SA.kept(tmp, "1", "full")


@row("human review of a slice", "evals/slice_archive:_review_problems", names="human review")
def _(tmp, mp):
    SA, d = _slice(tmp)
    body = {**dict.fromkeys(SA.REVIEW_KEYS, 1), "reviewed_by": "o", "manifest_digest": "m", "run": "1", "verdict": "ACCEPTED"}
    f = put(d / SA.REVIEW, {"format": SA.REVIEW_FORMAT, "body": body, "signer": {"identity": "o", "key_id": "k"}, "signature": "s"})
    return f, lambda: told(SA._review_problems(d, "m", SimpleNamespace(verify=lambda *a: None)))


@row("content of a slice's archive", "evals/slice_archive:slice_problems", names="")
def _(tmp, mp):
    SA, d = _slice(tmp)
    mp.setattr(SA, "_manifest_problems", lambda _d: ([], "m"))
    mp.setattr(SA, "_review_problems", lambda *a: [])
    mp.setattr(SA, "thread_problems", lambda _r: [])
    arm = {"criteria": ["c"], "suite_digest": "d"}
    f = put(d / "slice.json", {"provenance": {"full": "PROVIDER", "baseline": "PROVIDER"}, "outcome": "DONE", "budget_usd": 5,
                               "grading": {"full": arm, "baseline": arm}, "cost_usd": {"full": 1, "baseline": 1}})
    put(d / "baseline" / "records.json", {"record:arm_trial": [{"data": {"status": "FINISHED", "kind": "STANDALONE", "result": "ELIGIBLE", "budget_usd": 5}}]})
    return f, lambda: told(SA.slice_problems(d))


def _asked_and_refused(at, step):
    """A channel that reads a person's file: what it says of a damaged one, once it is not being copied any more."""
    from asmh.evals import review_files as RF
    RF._SAID.clear()
    said: list[str] = []
    f = put(at, {"n": 1})

    def read():
        if f.is_file():
            os.utime(f, (1, 1))                                               # nobody is writing it
        step(said)
        return told(said)
    return f, read


@row("signed answer to an approval", "evals/approval_review:RunnerApprovalReviewer._take", absent="nothing", names="decision")
def _(tmp, mp):
    from asmh.evals import approval_review as AR
    p = SimpleNamespace(store=SimpleNamespace(read=_view))

    def judged(signed, *_a):
        if not isinstance(signed, dict):
            raise AsmhError("PolicyDenied: not a signed decision")
        return {"verdict": "APPROVE", "reviewer": {"identity": "o"}}
    mp.setattr(AR, "verify_decision", judged)

    def step(said):
        r = AR.RunnerApprovalReviewer(p, None, tmp, None, log=said.append)
        if r._take({"id": "a1"}, {}, lambda *_a: None):
            said.clear()
    return _asked_and_refused(tmp / "a1" / AR.DECISION_FILE, step)


@row("signed research decision", "sched/research_decisions:ResearchDecisions.step", absent="nothing", names="catalog.json")
def _(tmp, mp):
    def step(said):
        _research(mp, tmp, said).step("prj_a")
    return _asked_and_refused(tmp / "prj_a" / "catalog.json", step)


def _view():
    import contextlib
    return contextlib.nullcontext(SimpleNamespace(projections=SimpleNamespace(get=lambda *_a: None, list=lambda *_a: [])))


def _research(mp, tmp, said, applied=None):
    from asmh.sched import research_decisions as RD

    def apply(self, _p, signed):
        if not isinstance(signed, dict):
            raise AsmhError("ValidationError: not a signed research decision")
        (applied if applied is not None else []).append(signed["n"])
        return "APPLIED"
    mp.setattr(RD.ResearchDecisions, "apply", apply)
    mp.setattr(RD.ResearchDecisions, "packet", lambda self, p: {})
    mp.setattr(RD.ResearchDecisions, "directory", lambda self, p: tmp / p)
    d = RD.ResearchDecisions.__new__(RD.ResearchDecisions)
    d.log = said.append
    return d


def test_a_research_decision_that_is_still_being_copied_waits(tmp_path, monkeypatch):
    applied, said = [], []
    d, f = _research(monkeypatch, tmp_path, said, applied), put(tmp_path / "prj_a" / "catalog.json", {"n": 7})
    whole = f.read_bytes()
    f.write_bytes(whole[:4])
    d.step("prj_a")
    assert f.is_file() and applied == said == []                              # it was refused at once, and the owner had to sign again
    f.write_bytes(whole)
    d.step("prj_a")
    assert applied == [7] and not f.exists()


@row("state of a release environment", "release/targets:ContainerTarget._state", absent="nothing")
def _(tmp, mp):
    from asmh.release.targets import ContainerTarget
    t = ContainerTarget(tmp / "target", "prj_01J00000000000000000000001", file=dict().get)
    f = put(tmp / "target" / "staging" / "state.json", {"active": [], "keys": {}})
    return f, lambda: t._state("STAGING")


@row("note of a deletion that broke off", "release/project_end:ProjectEnd._noted", absent="nothing")
def _(tmp, mp):
    from asmh.release.project_end import NOTE, ProjectEnd
    end = ProjectEnd.__new__(ProjectEnd)
    end.state = tmp
    return put(tmp / NOTE, {"places": ["volume x"]}), end._noted


@row("SBOM that the build service kept", "release/build_service:Builder.rescan", names="c" * 64)
def _(tmp, mp):
    from asmh.release.build_service import Builder
    b = Builder.__new__(Builder)
    b.state = tmp
    mp.setattr(Builder, "_project", lambda self, p: None)
    mp.setattr(Builder, "_report", lambda self, sbom: sbom)
    mp.setattr(Builder, "_signed", lambda self, p, name, digest, kind, said: said)
    f = put(tmp / "sboms" / ("c" * 64 + ".json"), {"project_id": "p", "name": "n", "sbom": {}})
    return f, lambda: b.rescan(project_id="p", digest="sha256:" + "c" * 64)


@row("date of the vulnerability database", "release/scanners:database", names="vulnerability database")
def _(tmp, mp):
    from asmh.release.scanners import database
    (tmp / "db").mkdir()
    (tmp / "db" / "trivy.db").write_bytes(b"x")
    f = put(tmp / "db" / "metadata.json", {"UpdatedAt": "2026-12-28T00:00:00.000000000Z"})
    return f, lambda: database(tmp)


@row("answers of the people who label examples", "verify/calibration:main")
def _(tmp, mp):
    from asmh.verify import calibration as C
    content = {"Text": "an example"}
    examples = put(tmp / "examples.json", {"family": "f", "question": "q?", "examples": [{"content": content}]})
    one, two = (put(tmp / f"{n}.json", {"family": "f", "answers": {C.example_digest(content): "PASS"}}) for n in ("one", "two"))
    return two, lambda: C.main(["check", str(examples), str(one), str(two)])


PACKAGED = "a file of the package itself, shipped with the code and covered by its identity (tests/dev/test_execution_identity*.py)"
CLI = "a command a person runs on a file they name: the error is on their screen and nothing decides on it unattended"
CANDIDATE = "the candidate's own text, never a protected file: what cannot be read is a finding against the candidate"
SCREEN = "for the owner's listing only; what counts is read by a function with a row"
DEVELOPMENT_SET = "a set of the repository, compared with the digests of its list: every case is loaded by CI (tests/dev/test_p2_design_eval.py, test_p2_domain_projects.py)"
LOCK = "None is refused by every caller (no lock, no identity): tests/dev/test_cp23_trusted_manifest.py"
ELSEWHERE = {
    "evals/platform_grants:PlatformAdministrators._not_older": "the last order the plane saw; damaged, nobody holds the platform grant "
                                                               "(test_p7_platform_grants.py, test_an_older_valid_register_brings_no_revoked_grant_back)",
    "release/build_service:source_proof": "the trust policy: the shared reader, and verified_trust_policy holds it against its approved digest",
    "release/source_proof:SourceProof._kept": "the shared reader; test_a_state_that_cannot_be_read_builds_nothing (test_source_proof.py): empty, a list, senseless",
    "release/deploy_service:DeployDesk.apply": "the shared reader: from which commit a release file was built; without it nothing is deployed (test_deploy_service.py)",
    "release/deploy_service:DeployDesk._permits": "the shared reader: which approvals were used here; what cannot be read permits nothing "
                                                  "(test_deploy_service.py, test_a_list_of_used_approvals_that_cannot_be_read_deploys_nothing)",
    "release/deploy_service:main": "the configuration of the deployer's program; the shared reader names the file, and without it the program does not start",
    "release/staging_access:main": "the configuration of the way to staging; the shared reader names the file, and without it the program does not start",
    "ops/disposal:WorkFolders.delete": "test_a_damaged_note_of_a_deletion_stops_the_end_and_names_the_file (test_ops_retirement.py)",
    "verify/controller_release:records_of": "the shared reader, and the policy is held against its approved digest at every use (test_controller_release.py)",
    "verify/controller_source:_policy": "the shared reader, and the policy is held against its approved digest at every use (test_source_statements.py)",
    **dict.fromkeys(("verify/controller_release_gates:dependency_policy", "verify/controller_release_gates:_judge", "verify/controller_release_gates:_newest"),
                    "the shared reader, on the service's own code; each policy is held against its approved digest at every use (test_controller_release_gates.py)"),
    "sched/parallel/coordination:_form": "the schema of a notice, a file of the package; without it no notice is written (test_p5_coordination.py)",
    "release/attack:_attacked": "what the scanner wrote in the same call; `documents` refuses one that does not read, so the attack ends without a result",
    "evals/research_slice:rehearsal_files": "the made-up products of the free rehearsal, public files of the repository; nothing counts on them, and one "
                                            "that is damaged stops the rehearsal (tests/dev/test_paper_slice.py)",
    "evals/standing_maintenance:restore": "the manifest of the backup it is about to restore: `restore_in` verifies it and refuses it by name (test_standing_data_protection.py)",
    "evals/current_deletions:statement_file": CLI,
    "verify/controller_records:DeletionRecords._behind": "absent, altered, of another key or older: the records begin anew and cover no earlier backup; tests/dev/test_dec28_current_records.py",
    "evals/key_recovery:_records": "the answer of a process this one has just started, over a pipe",
    "security/signer_deploy:new_keys_sign": "a copy of the register in a folder of the try-out; the reader names the file",
    "evals/key_recovery:older_backups_destroyed": "a file that does not read proves no deletion, so the proofs wait; `recovery_problems` (its rows) names the file",
    "security/broker_zone:_ended": "a line that does not read ends no session, so what was spent since counts: "
                                   "test_what_was_spent_since_the_backup_counts_for_the_trial_that_was_working (test_service_backup.py)",
    "security/broker_zone:SpendBook._names_all": "test_the_books_name_every_reservation_that_had_a_session (test_zones.py): the log can only "
                                                 "add a refusal, and an unreadable line of it is for people",
    **dict.fromkeys(("adapters/middleware:baseline", "core/proposal_kinds:proposal_kinds", "core/proposal_kinds:_overlay", "core/proposal_kinds:added_body_schema", "core/intents:operations", "core/statemachines:guard_predicates",
                     "core/statemachines:k2", "evals/operator:load_rule", "evals/protocol:load_protocol", "gates/catalogue:_overlay_items",
                     "gates/catalogue:core_catalogue", "policy/approvals:gate_items", "policy/authz:openapi",
                     "sched/scheduler:_k2_doc", "security/sandbox:trust_zones", "thread/trace:edge_rules",
                     "verify/jobs:trust_zones", "research/experiment:trust_zones", "release/build_service:workflow"), PACKAGED),
    **dict.fromkeys(("release/bundle:opened", "release/targets:ContainerTarget._start", "release/targets:ContainerTarget.runtime",
                     "release/targets:ContainerTarget.command"),
                    "out of a release file whose bytes were compared with their signed digest a moment before (test_build_service.py)"),
    "release/build_service:_own_name": CANDIDATE,
    "release/attack:_attacked": "the report a container that this process started has just written; without one that reads there is no answer",
    "release/build_service:main": "the configuration that its starter wrote a moment before; without it the service does not start",
    "release/build_service:BuildZone.__init__": "the answer of a process this one has just started; written whole under another name first",
    "release/router:routes": "a program in the door's container: a route that does not read serves 503 (test_release_target.py)",
    "policy/autonomy:load_matrix": "the author's own unsigned source; the signed bundle holds what it compiles to",
    "evals/decision_acks:_read_doc": "names the file in every refusal: tests/dev/test_cp25_offline_import_durable.py",
    "evals/sealed:AccessLog.append": "the last line, under the lock; the whole file is read by AccessLog.entries (its row)",
    "evals/trials:TrialRegister._write": "the last line, under the lock; the whole file is read by TrialRegister.load (its row)",
    "adapters/experiments:ExperimentWorkspaces._metrics": "what an experiment wrote; each fault is the reason why its result is not taken "
                                                          "(tests/dev/test_phase2_experiments.py)",
    "security/project_crypto:ProjectCipher.open_json": "opens a sealed value, no file", "verify/controller_acceptance:give": CLI,
    **dict.fromkeys(("security/signer_deploy:kept_records", "security/signer_deploy:keys_after_a_loss", "security/broker_zone:spent_by_hand"),
                    "a copy out of the sealed backup; test_service_backup.py: a damaged log, books or public register is told by name"),
    "evals/service_backup:as_user": "what a process of this command wrote a moment before; one that ends without a word is a failure by itself",
    "verify/product_vm:saved_configs": "the archive that this machine's engine wrote in the same call",
    "core/documents:read": "test_the_shared_reader, and every row that reads through it",
    "adapters/pi/runtime:main": "a program inside the container, on the spec its own supervisor wrote a moment before",
    "adapters/proposal_tool:_overlay": PACKAGED, "adapters/stages:_schema": PACKAGED,
    "arch/design_eval:load_set": DEVELOPMENT_SET, "arch/domain_projects:load_set": DEVELOPMENT_SET, "arch/domain_projects:load_project": DEVELOPMENT_SET,
    "arch/design_eval:main": CLI, "req/trajectory_replay:main": CLI,
    "evals/approval_review:RunnerApprovalReviewer._withdraw_packets": "test_one_bad_among_three_good_ones[approval packets]",
    "sched/phase2_repo:RepositoryUnderstanding._load": "any fault is a problem by name and the baseline is indexed again (tests/dev/test_phase2_repo.py)",
    "adapters/trial:PiTrial.probe_records": "records a probe wrote in the same call; none is a failed probe",
    "api/cli:main": CLI, "evals/heldout_approval:_main": CLI, "evals/qa_review:_main": CLI, "verify/qa_signers:_main": CLI,
    "verify/recovery_qualification:_main": CLI, "security/signer_deploy:main": CLI,
    "evals/corpus:_load": "the public corpus in the repository: every task is loaded by CI (tests/dev/test_corpus*.py)",
    "evals/execution_identity:bytecode_matches": "any fault is False: the bytecode is not accepted (tests/dev/test_execution_identity*.py)",
    "evals/execution_identity:_locked_packages": LOCK, "evals/trusted_manifest:read_lock": LOCK, "evals/trusted_manifest:_lock_data": LOCK,
    "evals/trusted_manifest:_pyproject": LOCK, "evals/trusted_manifest:_project_scripts": LOCK, "evals/trusted_manifest:_editable_problems": LOCK,
    "verify/controller_bodies:_written": "the service's own packet of tests: one that is absent or not whole is written again",
    "evals/qa_review:QaManifestChannel._answered": "moves aside what was asked, by its bytes; nothing in them is read",
    "evals/requirement_review:SignedRequirementReview._settle": "decisions already recorded in the store; one that does not read is asked again",
    "evals/requirement_review:owner_steps": "test_one_bad_among_three_good_ones[requirement packets]",
    "evals/requirement_review:_answered_asks": "an ingested answer that does not read leaves its ask on the owner's list, and a second answer is a duplicate",
    "evals/run_archive:_seal_key_id": SCREEN, "evals/run_archive:_manifest_claims": SCREEN, "evals/run_archive:_format_of": SCREEN,
    "evals/run_archive:_seal_run": "only of an archive whose seal verified", "evals/run_archive:load": "called by archive_problems, which catches and names",
    "evals/run_archive:record_inventory": "the lost head it names is information in the owner's signed baseline",
    "evals/run_archive:archive_problems": "tests/dev/test_run_archive_replay.py and tests/dev/test_cp21_replay_seal.py: each damaged file is INCOMPLETE by name",
    "evals/source_review:RunnerSourceReviewer.decide": "through review_files.placed (its row: signed requirement review); tests/dev/test_cp19_durable_human_wait.py",
    "evals/test_review_packet:QualificationTestReview.decide": "through review_files.placed; tests/dev/test_cp21_cold_review_*.py",
    "evals/test_review_packet:QualificationTestReview._decision_held": "None is compared with a digest and never equal",
    "evals/test_review_packet:QualificationTestReview._give_packet": "refuses by generation; a cut off packet is written again from the held one",
    "verify/controller_bodies:_written": "the service's own copy: one that is cut off or another is written again; tests/dev/test_controller_retention.py",
    "evals/test_review_packet:QualificationTestReview.packet": "refuses by generation and digest",
    "evals/trial_resume:resume": "the kept state is checked against the digest in the identity record before it is loaded",
    "evals/z6:Z6Ingestor._stored_problem": "every fault is a problem by name: tests/dev/test_z6*.py",
    "evals/z6:Z6Ingestor._load_problem": "every fault is a problem by name: tests/dev/test_z6*.py",
    "evals/z6:Z6Ingestor.admissions": "after load() checked the same manifest against the log",
    "evals/review_files:holds": "False for whatever does not read: the packet is written again",
    "gates/catalogue:read_gate_item_overlay": PACKAGED, "gates/standards:control_records": PACKAGED,
    "gates/profiles:read_bundle": "every file against the digests of the bundle's manifest: tests/dev/test_profiles*.py",
    "policy/approvals:_operator_validator": PACKAGED, "policy/authz:read_k4_overlay": PACKAGED,
    "policy/autonomy:compile_into": "a build step on the author's own unsigned bundle",
    "policy/bundle:PolicyBundleRegistry._load": "parses the output of its own opa run; the bundle's files are checked against the signature",
    "sched/admission:overlay_schema": PACKAGED, "schemas/overlays:read_overlay": PACKAGED, "schemas/overlays:read_core_overlay": PACKAGED,
    "schemas/registry:load_k5_files.walk": PACKAGED, "security/admission:verified_policy": PACKAGED, "security/signer:active_trust_policy": PACKAGED,
    "security/source_statements:_form": "the form of a signed merge, a file of the package; without it nothing is signed or accepted (test_source_statements.py)",
    "security/pep740:_load_root": PACKAGED, "security/tools:ToolRegistry.packaged": PACKAGED, "verify/threat_model:threat_model_schema": PACKAGED,
    "security/agent_vm:probe_store_unreachable": "parses what its own probe printed",
    "security/agent_vm:MicrovmRuntime.rootfs": "a cache: one that does not read is built again",
    "security/dep_controller:_pyproject_problems": CANDIDATE, "security/dep_controller:merge_dependency_problems": CANDIDATE,
    "security/dep_install:install_admitted": "metadata it has just installed from admitted digests",
    "security/signer_deploy:LocalZone.__init__": "written by the service this process has just started, and checked against its pid",
}


def _calls(node: ast.AST):
    todo = list(ast.iter_child_nodes(node))
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(n, ast.Call):
            yield n
        todo += ast.iter_child_nodes(n)


def readers(root: Path) -> set[str]:
    """`<module>:<qualified name>` of every function that itself opens a file and parses it, or reads one through the shared readers."""
    out = set()

    def walk(node, where: str, names: tuple[str, ...], shared: set[str], parsers: set[str]):
        for c in ast.iter_child_nodes(node):
            if not isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                walk(c, where, names, shared, parsers)
                continue
            here = (*names, c.name)
            if not isinstance(c, ast.ClassDef):
                attrs = {(getattr(x.func.value, "id", ""), x.func.attr) for x in _calls(c) if isinstance(x.func, ast.Attribute)}
                plain = {x.func.id for x in _calls(c) if isinstance(x.func, ast.Name)}
                opens = plain & {"open", "fdopen"} or {a for _, a in attrs} & {"open", "fdopen", "read_text", "read_bytes"}
                parses = plain & parsers or {a for _, a in attrs} & {"loads", "load", "safe_load"}
                if opens and parses or {(s, "read") for s in shared} & attrs or "placed" in plain:
                    out.add(f"{where}:{'.'.join(here)}")
            walk(c, where, here, shared, parsers)
    for f in sorted(root.rglob("*.py")):
        rel = f.relative_to(root)
        if not {"probes", "guest"} & set(rel.parts):              # programs of the guest: they read what the controller handed in
            tree = ast.parse(f.read_text(encoding="utf-8"))
            named = [(n, a) for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names]
            walk(tree, rel.with_suffix("").as_posix(), (), {a.asname or a.name for _, a in named if a.name == "documents"},
                 {a.asname or a.name for n, a in named if getattr(n, "module", "") in ("json", "yaml", "tomllib", "pickle") and
                  a.name in ("loads", "load", "safe_load")})
    return out


def test_every_reader_has_a_row_or_a_reason():
    found, listed = readers(ROOT / "asmh"), {k for r in ROWS.values() for k in r.covers} | set(ELSEWHERE)
    assert not found - listed, "a new reader: give it a row in this file, or a reason in ELSEWHERE"
    assert not listed - found, "gone from the package: take its row or reason away"


def test_the_scan_finds_a_planted_reader(tmp_path):
    (tmp_path / "m.py").write_text("class A:\n    def b(self, p):\n        return json.loads(p.read_text())\n"
                                   "def c(p):\n    return documents.read(p, 'x')\ndef d(p):\n    return p.read_text()\n")
    assert readers(tmp_path) == {"m:A.b"}                          # `documents` is nothing here: it is imported by nobody
    for n, text in enumerate(("from asmh.core.api import documents\ndef f(p): return documents.read(p, 'x')", "def f(p): return json.load(p.open())",
                              "from asmh.core.api import documents as D\ndef f(p): return D.read(p, 'x')", "def f(p): return json.loads(os.open(p))",
                              "from json import loads\ndef f(p): return loads(p.read_text())", "def f(p): return json.load(os.fdopen(3))",
                              "from json import loads as L\ndef f(p): return L(open(p).read())")):
        (tmp_path / "m.py").write_text(text)                           # V-YCC-04
        assert readers(tmp_path) == {"m:f"}, text


# ------------------------------------------------------------------------------------------------ the table's test
def _deny(mp, path: Path) -> None:
    """The file is there, and this account may not read it (the tests may run as root, whom no mode stops)."""
    def guard(real):
        def call(name, *a, **k):
            if not isinstance(name, int) and os.path.abspath(os.fspath(name)) == str(path):
                raise PermissionError(13, "Permission denied", str(path))
            return real(name, *a, **k)
        return call
    for mod in (io, builtins, os):
        mp.setattr(mod, "open", guard(mod.open))


DAMAGE = {
    "absent": lambda f, mp, r: f.unlink(),
    "empty": lambda f, mp, r: f.write_bytes(b""),
    "cut off": lambda f, mp, r: f.write_bytes(f.read_bytes()[:-len(f.read_bytes()) // 2]),
    "a folder": lambda f, mp, r: (f.unlink(), f.mkdir()),
    "not readable": lambda f, mp, r: _deny(mp, f),
    "of another kind": lambda f, mp, r: f.write_text(json.dumps([] if r.other == () else r.other) + "\n"),
}


@pytest.mark.parametrize("name", ROWS)
def test_a_good_file_is_taken(name, tmp_path, monkeypatch):
    _, read = ROWS[name].make(tmp_path, monkeypatch)
    read()


@pytest.mark.parametrize("damage", DAMAGE)
@pytest.mark.parametrize("name", ROWS)
def test_a_damaged_file_is_told_by_name(name, damage, tmp_path, monkeypatch):
    r = ROWS[name]
    f, read = r.make(tmp_path, monkeypatch)
    DAMAGE[damage](f, monkeypatch, r)
    if damage == "absent" and r.absent == "nothing" or damage in r.quiet:
        read()                                                   # none is an answer of its own here
        return
    with pytest.raises((AsmhError, Told, *r.raises)) as e:
        read()
    assert (f.name if r.names is None else r.names).lower() in str(e.value).lower()


# ------------------------------------------------------------------------------------------------ one bad item among three good ones
MANY: dict[str, Callable] = {}


def many(name: str):
    return lambda make: MANY.setdefault(name, make)


@many("requirement packets")
def _(tmp, mp):
    from asmh.evals import requirement_review as RQ
    for i in range(4):
        put(tmp / "prj_a" / f"r{i}" / RQ.PACKET_FILE, {"ask": f"a{i}", "review_id": f"r{i}"})
    (tmp / "prj_a" / "r2" / RQ.PACKET_FILE).write_text('{"ask": "a')
    got = RQ.owner_steps(tmp, "prj_a")
    return [s["ask"] for s in got if "problem" not in s] == ["a0", "a1", "a3"], [s["problem"] for s in got if "problem" in s], "r2"


@many("owner operations")
def _(tmp, mp):
    from asmh.sched import owner_operations as OO
    d = tmp / "prj_a"
    for i in range(4):
        put(d / f"op{i}.json", {"n": i})
    ops = OO.OwnerOperations.__new__(OO.OwnerOperations)
    ops.cp, ops.dir, done = SimpleNamespace(data_protection=None), tmp, []
    mp.setattr(OO, "_parse", json.loads)
    mp.setattr(OO.OwnerOperations, "apply", lambda self, p, e: done.append(e["n"]) or "ok")
    mp.setattr(OO.OwnerOperations, "_show_questions", lambda self, p, d: None)
    _deny(mp, d / "op2.json")
    out = ops.step("prj_a")
    return done == [0, 1, 3], [x for x in out if "cannot be read" in x], "op2.json"


@many("signed research decisions")
def _(tmp, mp):
    applied, said = [], []
    d = _research(mp, tmp, said, applied)
    for i in range(4):
        put(tmp / "prj_a" / f"d{i}.json", {"n": i})
    _deny(mp, tmp / "prj_a" / "d2.json")
    d.step("prj_a")
    d.step("prj_a")                                              # said once, however often it is asked for
    return applied == [0, 1, 3], said, "d2.json"


@many("approval packets")
def _(tmp, mp):
    from asmh.evals import approval_review as AR
    said = []
    for i in range(4):
        put(tmp / f"a{i}" / AR.PACKET_FILE, {"project_id": "prj_a" if i != 3 else "prj_b"})
    (tmp / "a1" / AR.PACKET_FILE).write_text('{"project')
    r = AR.RunnerApprovalReviewer(SimpleNamespace(store=SimpleNamespace(read=_view), cp=SimpleNamespace(phase2=None)), None, tmp, None, log=said.append)
    r._withdraw_packets("prj_a")
    return [d.name for d in sorted(tmp.iterdir()) if (d / AR.PACKET_FILE).exists()] == ["a3"], said, "a1"


@many("backups of the owner's list")
def _(tmp, mp):
    from asmh.evals.standing_maintenance import backups_in
    for i in range(4):
        put(tmp / f"backup-{i}" / "manifest.json", {"stores": {}, "taken_at": float(i), "events": i})
        _store(tmp / f"backup-{i}" / "state.db")
    (tmp / "backup-2" / "manifest.json").write_text("{")
    got = backups_in({"backups_root": str(tmp)})
    return {b["backup"] for b in got if "damaged" not in b} == {"backup-0", "backup-1", "backup-3"}, [b["backup"] for b in got if "damaged" in b], "backup-2"


@many("custodian's copies")
def _(tmp, mp):
    from asmh.security.privacy import KmsCustody
    c = KmsCustody(tmp, KEY)
    for i in range(4):
        (tmp / f"kms-custody-00000000000000{i}-abcdef.bin").write_bytes(c._key.seal(json.dumps({"taken_at": float(i), "dek": [], "kek": []}).encode()))
    (tmp / "kms-custody-000000000000002-abcdef.bin").write_bytes(b"")
    return len([*c.readable()]) == 3, c.unreadable(), "kms-custody-000000000000002"


def _whole(read: Callable, *errors: type) -> list[str]:
    """For one signed or chained document: its bad item refuses all of it, and the refusal says which item."""
    with pytest.raises((AsmhError, *errors)) as e:
        read()
    return [str(e.value)]


@many("entries of the reviewer register")
def _(tmp, mp):
    from asmh.evals.reviewers import ReviewerRegister
    doc = _register(4)
    kid = doc["entries"][2]["key_id"]
    doc["entries"][2]["status"] = "PERHAPS"
    f = put(tmp / "register.json", doc)
    return True, _whole(lambda: ReviewerRegister.load(f)), kid


@many("lines of the signature log")
def _(tmp, mp):
    f, read = ROWS["signature log"].make(tmp, mp)
    log = line_log.CountedLines(f)
    good, = log.read()
    for line in (good, b"{}", good):
        log.append(line)
    return True, _whole(read), "line 3"


@many("trials in the broker's books")
def _(tmp, mp):
    from asmh.security.broker_zone import SpendBook
    rows = {f"res-{i}": {"limit": 5.0, "spent": {}, "held": {}} for i in range(4)}
    rows["res-2"]["spent"] = {"s": "much"}
    f = put(tmp / "spend.json", rows)
    return True, _whole(lambda: SpendBook(f, total_usd=8.0)), "res-2"


@many("lines of the access log")
def _(tmp, mp):
    from asmh.evals.sealed import AccessLog
    log = AccessLog(tmp / "access.jsonl")
    for i in range(4):
        log.append("a", "read", f"r{i}", True)
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join([*lines[:2], "7", lines[3]]) + "\n")
    return True, _whole(log.verify), "line 3"


@many("lines of the trial register")
def _(tmp, mp):
    f, read = ROWS["trial register"].make(tmp, mp)
    lines = f.read_text().splitlines()
    f.write_text("\n".join([lines[0], "[]", *lines[1:]]) + "\n")
    return True, _whole(read), "line 2"


@many("entries of the invalidation list")
def _(tmp, mp):
    from asmh.evals import run_archive as RA
    f = put(tmp / "invalidations.json", {"format": RA.INVALIDATIONS_FORMAT, "entries": [{"run": "1"}, {"run": "2"}, "3", {"run": "4"}]})
    return True, _whole(lambda: RA.load_invalidations(f)), "invalidations.json"


@pytest.mark.parametrize("name", MANY)
def test_one_bad_among_three_good_ones(name, tmp_path, monkeypatch):
    good_ones_served, said, bad = MANY[name](tmp_path, monkeypatch)
    assert good_ones_served
    assert len(said) == 1 and bad in said[0]


# ------------------------------------------------------------------------------------------------ dated ahead
AHEAD = 40 * 86400.0


@pytest.mark.parametrize("what", ["away", "attestation"])
def test_a_key_recovery_dated_ahead_does_not_count(what, tmp_path, monkeypatch):
    from asmh.evals import away_backup as AB
    late = NOW.timestamp() + AHEAD
    if what == "away":
        assert AB.age_problem(NOW.timestamp() + 1, NOW) is None            # two clocks of one computer
        assert "has not come yet" in AB.age_problem(late, NOW)
        return
    from asmh.core.api import PolicyDenied
    from asmh.policy import waiver_authority as W
    said = {"operation": "attest", "target": {"kept": "safe"}}
    signed = [NOW]
    monkeypatch.setattr(W, "_verified_operation", lambda envelope, trust: (SimpleNamespace(
        capability=W.KEY_RECOVERY, projects={"prj_ops"}, granted_at=signed[0], decided_by="olivia"), said))
    ask = {"capability": W.KEY_RECOVERY, "project": "prj_ops", "now": NOW}
    assert W.verify_attestation({}, None, **ask)["kept"] == "safe"
    signed[0] = datetime.fromtimestamp(late, timezone.utc)
    with pytest.raises(PolicyDenied, match="future"):
        W.verify_attestation({}, None, **ask)


def test_a_pass_of_the_replay_gate_dated_ahead_is_not_fresh(tmp_path, monkeypatch):
    f, read = ROWS["pass of the replay gate"].make(tmp_path, monkeypatch)
    from asmh.evals import run_archive as RA
    doc = json.loads(f.read_text())
    put(f, _sealed(RA, {**{k: v for k, v in doc.items() if k not in ("mac", "key_id")}, "at": NOW.timestamp() + AHEAD}))
    with pytest.raises(Told, match="not fresh"):
        read()


def test_key_copies_dated_ahead_expire_counted_from_now(tmp_path):
    """Before: a copy made while the clock was 40 days ahead was kept until that date and a window more, and nobody was told."""
    from asmh.security.privacy import Kms, KmsCustody
    now = [1_800_000_000.0]
    kms = Kms(tmp_path / "kms.db", clock=lambda: now[0], backup_window_s=7 * 86400.0)
    kms.custody = custody = KmsCustody(tmp_path / "custody", KEY, clock=lambda: now[0])
    now[0] += AHEAD
    kms.backup()
    custody.export(kms)
    now[0] -= AHEAD
    assert kms.rotate_backups() == 0 and len(custody.backups()) == 1        # nothing is destroyed early
    now[0] += 7 * 86400.0 - 1
    assert kms.rotate_backups() == 0
    now[0] += 2
    assert kms.rotate_backups() == 2 and custody.backups() == []


@pytest.mark.parametrize("row_name", ["signed data admission"])
def test_a_file_whose_own_date_is_ahead_is_judged_by_its_content(row_name, tmp_path, monkeypatch):
    f, read = ROWS[row_name].make(tmp_path, monkeypatch)
    late = datetime.now().timestamp() + AHEAD
    monkeypatch.setitem(globals(), "_old", lambda p: os.utime(p, (late, late)))
    assert read() is True


# ------------------------------------------------------------------------------------------------ gone is not "never was"
def test_services_start_empty_but_never_forget(tmp_path):
    """The first start of signer and broker makes their files; from then on a missing one is a loss that the owner is told, and what
    tools/setup_zones.md says to put there lets the service go on."""
    from asmh.core.api import Unavailable
    from asmh.security.broker_zone import CALL_LOG, SpendBook
    SpendBook(tmp_path / "spend.json", total_usd=8.0).open("res-1", 5.0)
    (tmp_path / CALL_LOG).write_text("{}\n")
    (tmp_path / "spend.json").unlink()
    with pytest.raises(Unavailable, match="spend.json are gone"):
        SpendBook(tmp_path / "spend.json", total_usd=8.0)
    put(tmp_path / "spend.json", {"res-1": {"limit": 5.0, "spent": {"by hand": 1.25}, "held": {}}})
    assert SpendBook(tmp_path / "spend.json", total_usd=8.0).open("res-1", 5.0) == {"limit_usd": 5.0, "spent_usd": 1.25}

    from asmh.security.project_signer import ProjectKeyring
    ring = ProjectKeyring(tmp_path / "new", SimpleNamespace(password=lambda *a, **k: "p"))
    with ring._locked():
        pass
    assert ring.records() == [] and not ring.retired("prj_a") and ring.retired_path.exists()
    ring = _keyring(tmp_path)
    ring.retired_path.unlink()
    with pytest.raises(Unavailable, match="retired-projects.json is gone"):
        ring.retired("prj_old")
    put(ring.retired_path, [])
    assert not ring.retired("prj_a")

    from asmh.security.signer_deploy import SignerSessions
    s = SignerSessions.__new__(SignerSessions)
    s._log_path, s._signed, s.keyring = tmp_path / "signature-log.jsonl", {}, ProjectKeyring(tmp_path / "none", SimpleNamespace())
    s._log_lines = line_log.CountedLines(s._log_path)
    s._read_log()                                                    # the first start: no key yet
    assert s._log_path.exists()
    s.keyring = ring
    s._read_log()
    s._log_path.unlink()
    s._log_lines.count.unlink()
    with pytest.raises(Unavailable, match="signature-log.jsonl or the count beside it is gone"):
        s._read_log()
    s._log_path.touch()
    s._log_lines.recount()                                           # tools/repair_line_log.py --recount
    s._read_log()


def test_a_packet_that_was_cut_off_is_written_again(tmp_path, monkeypatch):
    """Before: the QA channel ended with a JSON error at every round, and the packet of a test review stayed as it was."""
    from asmh.evals import qa_review as Q
    from asmh.evals import test_review_packet as TP
    ROWS["signed QA manifest"].make(tmp_path, monkeypatch)[1]()
    packet = next(tmp_path.rglob(Q.PACKET_FILE + "*"))
    f = packet.with_name(Q.PACKET_FILE)
    f.write_text('{"crit')
    ch = Q.QaManifestChannel.__new__(Q.QaManifestChannel)
    ch.dir, ch.log, ch.answers = tmp_path, lambda line: None, None
    said = ch.step(SimpleNamespace(qa_packet=lambda p: {"criteria": [], "open_defects": []}, manifest_problems=lambda p: ["none"]), "prj_a")
    assert json.loads(f.read_text()) == {"criteria": [], "open_defects": []} and "packet written" in said[0]

    r = TP.QualificationTestReview.__new__(TP.QualificationTestReview)
    r._gen_dir = lambda project, gen: tmp_path
    whole = {"a": 1}
    gen = {"generation": 1, "packet_digest": TP.packet_digest(whole)}
    put(tmp_path / TP._held_name(gen["packet_digest"]), whole)
    (tmp_path / TP.PACKET_FILE).write_text('{"a"')
    r._give_packet("prj_a", gen)
    assert json.loads((tmp_path / TP.PACKET_FILE).read_text()) == whole


def test_the_shared_reader(tmp_path):
    f = put(tmp_path / "a.json", {"a": 1})
    assert documents.read(f, "the file") == {"a": 1}
    with pytest.raises(AsmhError, match="holds a dict, not a list"):
        documents.read(f, "the file", shape=list)
