"""V-RAA-03 (owner choice A, condition 2: "The runner cannot retrieve the wrapping keys"; SEC-09, NFR-PR-04): the two keys are the signer's from their
first byte, also after a loss, and what was under keys of the runner's user is put under them.

Trusts: root's zones.json, the kernel's users, the recovery copy's passphrase. Probes: a renewal cut off at every step; keys kept by the runner; a project key
that never opened; a deployment from before there was a wrapping key; a recovery beside a key of the runner's; a data-protection file that names other
files; a copy of other keys; a closed volume. How setup_zones.py makes the files: test_setup_zones.py."""
from __future__ import annotations

import json
import os
import pwd
import sqlite3
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, new_id
from asmh.evals import deployment as D
from asmh.evals import key_recovery as KR
from asmh.security import privacy
from asmh.security.api import Kms, KmsCustody, ProjectCipher
from tests.dev.as_root import needs_root
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_sec09_key_recovery import PASS, ROOT, _copy, dep  # noqa: F401
from tests.dev.test_ybb_owner_commands import runners  # noqa: F401

NEW = {D.KEY_FILE: b"\x01" * 32, D.MASTER_KEY_FILE: b"\x02" * 32}
DAEMON = pwd.getpwnam("daemon").pw_uid


@pytest.fixture
def deployed(tmp_path):
    """A data-protection file with two keys of the runner's user, a KMS file and two key copies under them."""
    doc = {"format": D.DATA_PROTECTION_FORMAT, D.OPERATIONS_PROJECT: new_id("prj"), **{k: str(tmp_path / k) for k in D.PATH_KEYS},
           "data_root": str(tmp_path / "data"), D.KEY_FILE: str(tmp_path / "kms-custodian.key"), D.MASTER_KEY_FILE: str(tmp_path / "kms-wrapping.key")}
    (tmp_path / "data").mkdir()
    config = tmp_path / "dp.json"
    config.write_text(json.dumps(doc))
    return tmp_path, doc, config


def _fill(doc, master, custodian=b"c" * 32):
    for n, k in ((D.KEY_FILE, custodian), (D.MASTER_KEY_FILE, master)):
        if k is not None:
            Path(doc[n]).write_bytes(k)
            Path(doc[n]).chmod(0o600)
    kms, custody = Kms(Path(doc["data_root"]) / "kms.sqlite", master=master), KmsCustody(doc[KR.CUSTODY_ROOT], custodian, master=master)
    sealed = {}
    for _ in range(2):
        p = new_id("prj")
        sealed[p] = ProjectCipher(kms).seal(p, {}, p.encode())
        custody.export(kms)
    return sealed


def _opens(doc, sealed, tmp_path, keys=NEW):
    """The content opens with the new keys: from the KMS file in use, and from every key copy alone."""
    custody = KmsCustody(doc[KR.CUSTODY_ROOT], keys[D.KEY_FILE], master=keys[D.MASTER_KEY_FILE])
    assert custody.unreadable() == [] and len(custody.backups()) == 2
    live = ProjectCipher(Kms(Path(doc["data_root"]) / "kms.sqlite", master=keys[D.MASTER_KEY_FILE]))
    assert [live.open(p, {}, s) for p, s in sealed.items()] == [p.encode() for p in sealed]
    for i, name in enumerate(custody.backups()):
        back = ProjectCipher(custody.restore(name, tmp_path / f"back-{new_id('art')}.sqlite"))
        assert all(back.open(p, {}, s) == p.encode() for p, s in [*sealed.items()][:i + 1])


@pytest.mark.parametrize("master", [b"m" * 32, None], ids=["two keys", "from before the wrapping key"])
def test_what_was_under_the_runners_keys_is_under_the_new_ones_only(deployed, master):
    tmp_path, doc, config = deployed
    sealed = _fill(doc, master)
    said = KR.renew_keys(config, NEW, checkout=ROOT)
    assert said == {"kms": "renewed", "copies": 2, "unreadable_copies": [], "keys_that_opened_nothing": []}
    _opens(doc, sealed, tmp_path)
    with pytest.raises(PolicyDenied):                                                         # who kept the old ones opens nothing
        Kms(Path(doc["data_root"]) / "kms.sqlite", master=master)
    assert len(KmsCustody(doc[KR.CUSTODY_ROOT], b"c" * 32, master=master).unreadable()) == 2
    assert KR.renew_keys(config, NEW, checkout=ROOT)["copies"] == 0                           # again: nothing left to do
    _opens(doc, sealed, tmp_path)
    with pytest.raises(PolicyDenied, match="is one of the old ones"):
        KR.renew_keys(config, {**NEW, D.MASTER_KEY_FILE: b"c" * 32}, checkout=ROOT)


@pytest.mark.parametrize("at", ["in the KMS file", "after the KMS file", "after one copy"])
def test_a_renewal_that_is_cut_off_ends_at_the_next_run(deployed, monkeypatch, at):
    tmp_path, doc, config = deployed
    sealed, n = _fill(doc, b"m" * 32), []
    stop = lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt)  # noqa: E731
    with monkeypatch.context() as m:
        if at == "in the KMS file":
            m.setattr(privacy.WrappingKeys, "mark", stop)
        elif at == "after the KMS file":
            m.setattr(KmsCustody, "renew", stop)
        else:
            real = KmsCustody._write
            m.setattr(KmsCustody, "_write", lambda self, *a: (n.append(1), stop() if len(n) == 2 else real(self, *a)))
        with pytest.raises(KeyboardInterrupt):
            KR.renew_keys(config, NEW, checkout=ROOT)
    if at == "in the KMS file":                                                               # all or none
        assert ProjectCipher(Kms(Path(doc["data_root"]) / "kms.sqlite", master=b"m" * 32)).open(*[*sealed.items()][0][:1], {}, [*sealed.values()][0])
    KR.renew_keys(config, NEW, checkout=ROOT)
    _opens(doc, sealed, tmp_path)


def test_a_project_key_that_never_opened_stops_no_other(deployed):
    tmp_path, doc, config = deployed
    sealed = _fill(doc, b"m" * 32)
    bad = [*sealed][0]
    with sqlite3.connect(Path(doc["data_root"]) / "kms.sqlite") as c:
        c.execute("UPDATE kek SET key=? WHERE project=?", (b"\x02" + b"x" * 60, bad))
    assert KR.renew_keys(config, NEW, checkout=ROOT)["keys_that_opened_nothing"] == [bad]
    other = [*sealed][1]
    assert ProjectCipher(Kms(Path(doc["data_root"]) / "kms.sqlite", master=NEW[D.MASTER_KEY_FILE])).open(other, {}, sealed[other]) == other.encode()


def test_a_kms_file_under_other_keys_is_not_touched(deployed):
    _tmp, doc, config = deployed
    _fill(doc, b"m" * 32)
    Path(doc[D.MASTER_KEY_FILE]).write_bytes(b"z" * 32)
    before = {p: p.read_bytes() for p in Path(doc[KR.CUSTODY_ROOT]).iterdir()}
    with pytest.raises(PolicyDenied, match="under another master key"):
        KR.renew_keys(config, NEW, checkout=ROOT)
    assert {p: p.read_bytes() for p in Path(doc[KR.CUSTODY_ROOT]).iterdir()} == before


@needs_root
def test_the_step_of_the_owners_command_as_the_runners_user(runners):  # noqa: F811
    """The runner's own two old keys, root's look at the two new ones; the stores stay the runner's."""
    d = runners
    old = {n: Path(d.doc[n]).read_bytes() for n in KR.KEY_FILES}
    paths = D.signers_key_paths(d.zoned)
    assert paths == {n: d.doc[n] for n in KR.KEY_FILES}
    for n in KR.KEY_FILES:
        os.chown(d.doc[n], 65534, 65534)
        new = Path(paths[n] + D.STAGED)
        new.write_bytes(NEW[n])
        new.chmod(0o600)
        os.chown(new, DAEMON, 0)
    del d.zoned["signer"]["key_files"]

    def work():
        new = D.leave_root(d.config, KR.staged_keys)
        return KR.renew_keys(d.config, new, checkout=ROOT), os.getresuid()
    said, (out, uids) = d.fork(work)[1]
    assert said == "ok" and out["kms"] == "renewed" and out["copies"] >= 1 and uids == (65534,) * 3
    live = d.enc / "data" / "kms.sqlite"
    assert live.stat().st_uid == 65534 and {p.stat().st_uid for p in Path(d.doc[KR.CUSTODY_ROOT]).glob("*.bin")} == {65534}
    Kms(live, master=NEW[D.MASTER_KEY_FILE])
    with pytest.raises(PolicyDenied):
        Kms(live, master=old[D.MASTER_KEY_FILE])
    os.chown(paths[D.KEY_FILE] + D.STAGED, 65534, 0)
    assert d.fork(lambda: KR.staged_keys())[1][0] == "PolicyDenied"                            # a new one that is not the signer's


@needs_root
def test_after_a_loss_the_keys_come_back_as_the_signers(runners, monkeypatch):  # noqa: F811
    d = runners
    _copy(d)
    keys = {n: Path(d.doc[n]).read_bytes() for n in KR.KEY_FILES}
    recover = lambda **kw: KR.recover_keys(d.config, d.copy, PASS, checkout=ROOT, encryption_status=kw.get("status", d.status))  # noqa: E731
    for n in KR.KEY_FILES:
        Path(d.doc[n]).unlink()
    there = lambda: {p.name for p in d.key.parent.iterdir() if p.name.startswith(("kms-", "."))}  # noqa: E731
    with pytest.raises(PolicyDenied, match="nothing was written"):
        recover(status=lambda _p: {"encrypted": False, "reason": "closed"})
    config = Path(d.config).read_bytes()
    Path(d.config).write_text(json.dumps({**d.doc, D.KEY_FILE: str(d.enc / "elsewhere.key")}))
    with pytest.raises(PolicyDenied, match="names other key files"):
        recover()
    Path(d.config).write_bytes(config)
    other = d.key.parent / "kms-custodian.key"
    other.write_bytes(b"R" * 32)
    other.chmod(0o600)
    os.chown(other, 65534, 0)
    with pytest.raises(PolicyDenied, match="move both away"):                                # a key of the runner's is never completed
        recover()
    other.unlink()
    assert there() == set()
    assert recover() == dict.fromkeys(KR.KEY_FILES, "written")
    for n, key in keys.items():
        st = Path(d.doc[n]).stat()
        assert (st.st_uid, st.st_mode & 0o777, st.st_nlink) == (DAEMON, 0o600, 1) and Path(d.doc[n]).read_bytes() == key
    assert recover() == dict.fromkeys(KR.KEY_FILES, "kept")
    Path(d.doc[D.KEY_FILE]).unlink()
    assert recover() == {D.KEY_FILE: "written", D.MASTER_KEY_FILE: "kept"}
    monkeypatch.setattr(KR, "_foreign", lambda *_a: [f"looked at by {os.geteuid()}"])             # the runner's files are read with its rights
    with pytest.raises(PolicyDenied, match="looked at by 65534"):
        recover()
    kind, why = d.fork(lambda: (os.setresuid(65534, 65534, 65534), recover()))[1]
    assert kind == "PolicyDenied" and "with sudo from root's copy" in why
