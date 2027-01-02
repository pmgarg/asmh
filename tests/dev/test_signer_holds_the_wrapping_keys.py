"""Owner choice A of 27 December 2026 (SEC-09): the signer's service, under its own user, holds the two wrapping keys of data protection; a trial
and the daily job reach what they need of them through their session with it and nothing else.

Trusts: the service's user (key files, deployment entry `signer.key_files` written by root), the kernel's name of the caller, the session's
certificate. Probes: ABSENT (no key files, no session), OTHER (another project, the controller's session, a session that ended), LOOSE (key
files that others can read), RESTARTED service, and the services' own words, which hold no key. The user is the test's own here."""
from __future__ import annotations

import base64
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, new_id
from asmh.evals import key_recovery as KR
from asmh.security import zones
from asmh.security.api import session_keys
from asmh.security.signer_deploy import deployed_keys
from asmh.security.wrapping import NotWrapped
from tests.dev import protected_composition as PC
from tests.dev import zone_services as Z
from tests.dev.key_recovery_fixture import new_key
from tests.dev.policy_fixtures import ensure_tools
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401 (fixture)
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: the trial key per test)

PRJ, OPS = new_id("prj"), new_id("prj")


@pytest.fixture
def held(tmp_path, monkeypatch):
    ensure_tools()
    d = Path(tempfile.mkdtemp(prefix="wk-"))                 # short: the services' socket paths
    files = {n: str(new_key(tmp_path / n)) for n in KR.KEY_FILES}
    path = Z.with_key_files(Z.deployment(d), files)
    monkeypatch.setattr(zones, "DEPLOYMENT", path)
    monkeypatch.setattr(PC, "operations_project", lambda: OPS)
    s = SimpleNamespace(path=path, files=files, state=d / "s", signer=Z.start_signer(path))
    yield s
    s.signer.close()
    shutil.rmtree(d, ignore_errors=True)


def test_a_trial_wraps_and_opens_the_keys_of_its_own_projects_only(held):
    zone, key = PC.SignerZone(project=PRJ, operations=OPS), os.urandom(32)
    wrapped = zone.keys.wrap(PRJ, key)
    assert zone.keys.unwrap(PRJ, wrapped) == key and zone.keys.is_mark(zone.keys.mark())
    assert zone.keys.serves(OPS) and zone.keys.serves(PRJ) and not zone.keys.serves(new_id("prj"))
    with pytest.raises(NotWrapped):                                        # presented as the key of another of its projects
        zone.keys.unwrap(OPS, wrapped)
    with pytest.raises(PolicyDenied, match="not for project"):
        zone.keys.wrap(new_id("prj"), key)
    raw = [Path(p).read_bytes() for p in held.files.values()]
    said = json.dumps(zone.session.answer) + json.dumps(zone.keys.facts()) + (held.state / "key-log.jsonl").read_text()
    assert not [k for k in (*raw, key) if k.hex() in said or base64.b64encode(k).decode() in said]
    log = [json.loads(x) for x in (held.state / "key-log.jsonl").read_text().splitlines()]
    assert {e["session"] for e in log} == {zone.session.answer["session"]} and [e["result"] for e in log].count("REFUSED") == 1
    ended = session_keys(zone.session)
    zone.close()
    with pytest.raises((PolicyDenied, Unavailable)):
        for _ in range(200):                                               # the service notices the end a moment later
            ended.mark()
            time.sleep(0.05)


def test_the_controllers_session_has_no_wrapping_key(held):
    doc = zones.deployment(held.path)
    session = zones.ServiceSession("signer", {"project": PRJ, "lifecycle": []}, doc=doc)
    trial = zones.ServiceSession("signer", {"project": None, "lifecycle": [OPS]}, doc=doc)
    try:
        assert session.answer["keys"] is None
        with pytest.raises(PolicyDenied, match="does not hold the wrapping keys"):
            session_keys(session)
        (mine,) = session.answer["clients"].values()                       # its certificate at the place of the keys
        stolen = SimpleNamespace(service="signer", answer={**session.answer, "keys": trial.answer["keys"], "clients": {PC.LIFECYCLE: mine}})
        with pytest.raises(PolicyDenied, match="open session of the runner's user"):
            session_keys(stolen).unwrap(PRJ, b"x")
    finally:
        session.close()
        trial.close()


def test_while_a_trial_runs_its_project_keys_are_that_trials_alone(held):
    """V-YAA-03: another program of the trial's account, in a session without a project, had the keys of that trial unwrapped."""
    doc, key = zones.deployment(held.path), os.urandom(32)
    beside = zones.ServiceSession("signer", {"project": None, "lifecycle": sorted([OPS, PRJ])}, doc=doc)
    trial = PC.SignerZone(project=PRJ, operations=OPS)
    try:
        wrapped = trial.keys.wrap(PRJ, key)
        theirs = session_keys(beside)
        for ask, value in ((theirs.unwrap, wrapped), (theirs.wrap, key)):
            with pytest.raises(PolicyDenied, match="another session works with this project now"):
                ask(PRJ, value)
        assert theirs.unwrap(OPS, trial.keys.wrap(OPS, key)) == key          # the operations project is nobody's alone
        trial.close()
        for _ in range(100):                                                 # the service notices the end a moment later
            try:
                assert theirs.unwrap(PRJ, wrapped) == key
                break
            except PolicyDenied:
                time.sleep(0.05)
        else:
            pytest.fail("the ended trial still holds its project")
    finally:
        trial.close()
        beside.close()


def test_a_service_that_was_started_again_goes_on_with_the_keys(held):
    zone, key = PC.SignerZone(project=PRJ, operations=OPS), os.urandom(32)
    wrapped = zone.keys.wrap(PRJ, key)
    held.signer.close()
    held.signer = Z.start_signer(held.path)
    assert zone.keys.unwrap(PRJ, wrapped) == key
    zone.close()


def test_before_a_trial_opens_the_keys_are_asked_in_a_session_of_the_operations_project(held, monkeypatch):
    facts = PC.with_deployed_keys(lambda keys: keys.facts())
    assert facts["projects"] == [OPS] and set(facts["keys"]) == set(KR.KEY_FILES)
    held.signer.close()
    with pytest.raises(Unavailable, match="does not run"):
        PC.with_deployed_keys(lambda keys: keys.facts())
    monkeypatch.setattr(zones, "DEPLOYMENT", held.path.with_name("none.json"))
    assert PC.with_deployed_keys(lambda keys: keys) is None                 # and the paid trial is then refused


def test_key_files_that_are_not_the_services_alone_are_refused(held, tmp_path):
    entry = {"key_files": dict(held.files)}
    assert deployed_keys({}) is None and deployed_keys(entry).wraps
    (one, two) = map(Path, held.files.values())
    one.chmod(0o640)
    with pytest.raises(PolicyDenied, match="not a file of the signer's user alone"):
        deployed_keys(entry)
    one.chmod(0o600)
    (tmp_path / "link").symlink_to(one)
    with pytest.raises(PolicyDenied, match="not a file of the signer's user alone"):
        deployed_keys({"key_files": {**held.files, KR.KEY_FILES[0]: str(tmp_path / "link")}})
    with pytest.raises(ValidationError, match="names kms_master_key_file and"):
        deployed_keys({"key_files": {KR.KEY_FILES[0]: str(one)}})
    two.write_bytes(one.read_bytes())
    with pytest.raises(PolicyDenied, match="two keys"):
        deployed_keys(entry)


def test_the_daily_job_does_everything_with_the_keys_of_the_service(tmp_path, monkeypatch, capsys, lifecycle_signer):  # noqa: F811
    """The whole command: backup, drill and deletion of what is due, while the runner's user can read neither key file."""
    from tests.dev.test_vub_data_protection import _counts, _signed_trial
    from tests.dev.owner_signing import owner_register
    from tools import data_protection_job as T
    ensure_tools()
    t = _signed_trial(tmp_path, lifecycle_signer)
    real, asked = T.SM.maintain, []

    def closed(*_a, **kw):
        asked.append(kw["keys"])
        return []
    monkeypatch.setattr(T.SM, "deployment_problems", closed)
    monkeypatch.setattr(T.SM, "maintain", lambda *a, **k: real(*a, **{**k, "encryption_status": t.dep.status, "owner_trust_of": owner_register,
                                                                       "checkout": None, "now": t.later}))
    monkeypatch.setattr("asmh.evals.deployment.key_bytes", lambda doc: pytest.fail("this process read the key files"))
    with tempfile.TemporaryDirectory(prefix="wk-") as d:
        path = Z.with_key_files(Z.deployment(Path(d)), json.loads(Path(t.dep.config).read_text()))
        monkeypatch.setattr(zones, "DEPLOYMENT", path)
        services = [Z.start_signer(path), Z.start_controller(path)]          # each deletes what is due in its own keeping
        try:
            code = T.main(["run", "--config", str(t.dep.config), "--state-root", str(t.root)])
        finally:
            for service in services:
                service.close()
        said = capsys.readouterr()
        ran = json.loads(said.out)[t.state.name]
        assert code == 0 and ran["backup"] == ran["restore_drill"] == ran["data_lifecycle"] == "RAN" and _counts(t)["content_expiry"] == 2, said
        assert all(k is not None for k in asked)
        with T._signer(SimpleNamespace(signer=None, signer_zone=None, state_root=str(t.root), config=str(t.dep.config))) as (signer, keys, bad):
            assert signer is None and keys is None and "does not run" in bad[0]      # the job then reads the files itself, which are another user's
