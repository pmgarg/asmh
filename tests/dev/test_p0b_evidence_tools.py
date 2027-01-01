"""P0B-01 to P0B-10 (internal review, phase 0): the evidence, signing and requirement tools.

Trusted: the owner register AND this plane's directory (P0B-01), GitHub's job log (02), the author's signed manifest with the
hash-chained access log (07), a report's own digest (10: it finds a careless change; who can write the file can also write the
digest, so the retained reports stay bound by the commit). All records here are synthetic."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id
from asmh.policy.api import PLANE_OPERATIONS
from asmh.policy.waiver_authority import OPERATION_SIGNERS
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_cp23_project_encryption import world  # noqa: F401
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_owner_data_operations import key_authorization, w  # noqa: F401
from tests.dev.test_owner_operations import ops  # noqa: F401
from tests.dev.test_z6_ingestion import SET, env  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import fr_ev04_reconcile as REC  # noqa: E402
import integration_checkpoint as IC  # noqa: E402
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402


# ---------------------------------------------------------------------------------------------------- P0B-01
def _body(clock, cap, op, project, target):
    now = clock.dt()
    return {"capability": cap, "operation": op, "projects": [project], "target": target, "decision_ref": "d", "nonce": new_id("evt"),
            "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat()}


def test_a_registered_key_of_no_owner_of_this_plane_orders_nothing(ops):  # noqa: F811
    stranger = owner_key("other-owner")
    # an operation that takes another key of the owner than the approver's (CR-0170) is signed with that one
    theirs, ours = ({cap: owner_key(who, roles[0]) for cap, roles in OPERATION_SIGNERS.items()} for who in ("other-owner", "olivia-owner"))
    ops.trust = owner_register(*(k[0] for k in (owner_key(), stranger, *theirs.values(), *ours.values())))
    ch, ran = ops.cp.owner_operations, []
    for k in ch.handlers:
        ch.handlers[k] = lambda p, t, g, k=k: ran.append(k) or {"ok": 1}
    for cap, op in list(ch.handlers):
        with pytest.raises(PolicyDenied, match="no human owner of this plane|is no person of this plane's directory"):
            ch.apply(ops.prj, signed_operation(_body(ops.cp.clock, cap, op, ops.prj, {"reason": "r"}), key=theirs.get(cap, stranger)))
    assert ran == []
    people = dict(ops.cp.directory.principals)                        # the owner is an expert too: only an expert decides a replay (CR-0170)
    people["olivia-owner"] = {**people["olivia-owner"], "roles": [*people["olivia-owner"]["roles"], "expert"]}
    object.__setattr__(ops.cp.directory, "principals", people)
    for cap, op in list(ch.handlers):
        ch.apply(ops.prj, signed_operation(_body(ops.cp.clock, cap, op, ops.prj, {"reason": "r"}), key=ours.get(cap)))
    assert ran == list(ch.handlers)


@pytest.mark.parametrize("cap, op", [(c, o) for c, names in PLANE_OPERATIONS.items() for o in names])
def test_an_operation_of_the_plane_needs_an_owner_of_the_plane(w, cap, op):  # noqa: F811
    cp = w.p.cp
    cp.directory = type(cp.directory)({k: v for k, v in cp.directory.principals.items() if "owner" not in cp.directory.human_roles(k)})
    status = w.dp.kms.project_status(w.a)
    with pytest.raises(PolicyDenied, match="no human owner of this plane"):
        if cap == "LEGAL_HOLD":
            target = {"plane": w.ops, "scope": "project", "reason": "r"}
            getattr(cp, f"{op}_legal_hold")(w.a, "project", reason="r",
                                            authorization=key_authorization(w, op, w.a, capability=cap, target=target))
        else:
            method = {"revoke": cp.revoke_project_key, "reinstate": cp.reinstate_project_key, "shred": cp.shred_project}[op]
            method(w.a, reason="r", authorization=key_authorization(w, op, w.a))
    assert w.dp.kms.project_status(w.a) == status and w.dp.store.holds(w.a) == []


@pytest.fixture
def two_owners(w):  # noqa: F811
    """A trial's plane: its directory has everyone the register names, here one person more than the project has owners."""
    from asmh.policy.api import data_protection_authorizer
    trust = owner_register(owner_key("olivia-owner")[0], owner_key("other-owner")[0])
    w.dp.owner_authorizer = data_protection_authorizer(lambda: trust)
    who = w.p.cp.directory
    w.p.cp.directory = type(who)({**who.principals, **{i: {"kind": "human", "roles": ["owner"]} for i in ("olivia-owner", "other-owner")}})

    def order(who, op, project=None, method=None):
        cp, project = w.p.cp, project or w.a
        body = {**_body(cp.clock, "PROJECT_KEY_CONTROL", op, project, {"reason": "r"}), **cp.project_key_binding(project)}
        now = datetime.now(timezone.utc)
        body.update(granted_at=now.isoformat(), expires_at=(now + timedelta(hours=1)).isoformat())
        return (method or getattr(cp, "shred_project" if op == "shred" else f"{op}_project_key"))(
            project, reason="r", authorization=signed_operation(body, key=owner_key(who)))
    w.order = order
    return w


def test_a_registered_owner_who_is_no_owner_of_the_project_orders_nothing(two_owners):
    """V-VD-01: also while the key is revoked and the project's own record cannot be read; its owner can still reinstate it."""
    w, status = two_owners, two_owners.dp.kms.project_status
    for op in ("revoke", "shred"):
        with pytest.raises(PolicyDenied, match="other-owner is not one of the owners"):
            w.order("other-owner", op)
    assert status(w.a) == "ACTIVE" and w.p.cp._key_status_rows() == []
    w.order("olivia-owner", "revoke")
    for op in ("reinstate", "shred"):
        with pytest.raises(PolicyDenied, match="other-owner is not one of the owners"):
            w.order("other-owner", op)
    assert status(w.a) == "REVOKED"
    w.order("olivia-owner", "reinstate")
    assert status(w.a) == "ACTIVE"
    w.order("olivia-owner", "revoke")
    assert w.order("olivia-owner", "shred")["status"] == "SHREDDED"
    assert all(r["project_owners"] == sorted([f"owner-{w.a}", "olivia-owner"]) for r in w.p.cp._key_status_rows())


@pytest.fixture
def before_owners_were_kept(two_owners, monkeypatch):
    """What `order` writes as the code before V-VD-01 did: a key status without `project_owners`."""
    w = two_owners
    engine, order = w.p.cp.engine, w.order

    def old(*a, **k):
        put = engine.put_record
        with monkeypatch.context() as m:
            m.setattr(engine, "put_record", lambda t, i, d, **kw: put(t, i, {x: v for x, v in d.items() if x != "project_owners"}, **kw))
            return order(*a, **k)
    w.old = old
    return w


@pytest.mark.parametrize("revoked_by", ["olivia-owner", "other-owner"])
@pytest.mark.parametrize("reinstated_by", ["olivia-owner", "other-owner"])
def test_a_project_revoked_before_its_owners_were_kept_is_only_reinstated_and_then_its_own_record_decides(
        before_owners_were_kept, monkeypatch, revoked_by, reinstated_by):
    """V-XB-03, V-ZD-05: the project's record cannot be read and its key status names no owners. Who signed that status proves nothing
    (any registered owner could), so nobody destroys the key; it can be reinstated, and then the owners it was created with decide."""
    w = before_owners_were_kept
    with monkeypatch.context() as m:
        m.setattr(type(w.p.cp), "require_project_owner", lambda *a, **k: None)           # the rule in force then
        w.old(revoked_by, "revoke")
    assert "project_owners" not in w.p.cp._key_status_rows()[0] and w.p.cp._recorded_owners(w.a) is None
    for who in ("olivia-owner", "other-owner"):
        with pytest.raises(PolicyDenied, match="reinstate the key first"):
            w.order(who, "shred")
    assert w.dp.kms.project_status(w.a) == "REVOKED"
    w.order(reinstated_by, "reinstate")
    assert w.dp.kms.project_status(w.a) == "ACTIVE"
    owners = w.p.cp._key_status_rows()[-1]["project_owners"]
    assert "olivia-owner" in owners and "other-owner" not in owners
    with pytest.raises(PolicyDenied, match="other-owner is not one of the owners"):
        w.order("other-owner", "shred")
    w.order("olivia-owner", "shred")
    assert w.dp.kms.project_status(w.a) == "SHREDDED"


def test_an_old_shred_order_of_a_stranger_is_not_finished_while_the_key_exists(before_owners_were_kept, monkeypatch):
    """V-ZD-05, the other place: an interrupted shred whose intent names no owners destroys nothing more."""
    w = before_owners_were_kept

    def stop(*a, **k):
        raise RuntimeError("the machine stopped")
    with monkeypatch.context() as m:
        m.setattr(type(w.p.cp), "require_project_owner", lambda *a, **k: None)
        w.old("other-owner", "revoke")
        m.setattr(type(w.dp.kms), "shred_project", stop)
        with pytest.raises(RuntimeError):
            w.old("other-owner", "shred")
    with pytest.raises(PolicyDenied, match="reinstate the key first"):
        w.p.cp.complete_project_shreds()
    assert w.dp.kms.project_status(w.a) == "REVOKED"


def test_a_shred_that_a_stranger_ordered_in_an_old_store_is_refused_while_the_key_is_there(before_owners_were_kept, monkeypatch):
    w = before_owners_were_kept

    def stop(*a, **k):
        raise RuntimeError("the machine stopped")
    with monkeypatch.context() as m:
        m.setattr(type(w.p.cp), "require_project_owner", lambda *a, **k: None)
        m.setattr(type(w.dp.kms), "shred_project", stop)
        with pytest.raises(RuntimeError):
            w.old("other-owner", "shred")
    with pytest.raises(PolicyDenied, match="other-owner is not one of the owners"):
        w.p.cp.complete_project_shreds()
    assert w.dp.kms.project_status(w.a) != "SHREDDED" and not w.dp.cipher.readable(w.a)


@pytest.mark.parametrize("crash", ["kms.shred_project", "store.project_shred_proof"])
def test_a_shred_interrupted_before_the_owners_were_kept_is_finished(before_owners_were_kept, monkeypatch, crash):
    w = before_owners_were_kept
    part, name = crash.split(".")

    def stop(*a, **k):
        raise RuntimeError("the machine stopped")
    with monkeypatch.context() as m:
        m.setattr(type(getattr(w.dp, part)), name, stop)
        with pytest.raises(RuntimeError):
            w.old("olivia-owner", "shred")
    w.p.cp.complete_project_shreds()
    assert w.dp.kms.project_status(w.a) == "SHREDDED" and w.p.cp._key_status_rows()[-1]["status"] == "SHREDDED"


def test_a_key_status_that_kept_no_owner_names_nobody(two_owners):
    """An empty list is an answer, not a status from before: its signer gains nothing by it."""
    w = two_owners
    w.p.cp._recorded_owners = lambda _p: ["olivia-owner"]
    w.order("olivia-owner", "revoke")
    del w.p.cp._recorded_owners
    row = {**w.p.cp._key_status_rows()[0], "project_owners": []}
    w.p.cp._key_status_rows = lambda: [row]
    assert w.p.cp._recorded_owners(w.a) == []


def test_a_project_without_recorded_human_owners_has_nobody_who_signs_for_it(two_owners):
    w = two_owners
    for owners in ([], [{"id": "olivia-owner", "kind": "service"}]):
        project = type("P", (), {"entity_id": w.a, "data": {"owners": owners}})()
        assert w.p.cp._project_owner_ids(project) == set()
    assert w.p.cp._recorded_owners(new_id("prj")) == []
    with pytest.raises(PolicyDenied, match="is not one of the owners"):
        w.p.cp.require_project_owner(new_id("prj"), "olivia-owner", "x")


# ---------------------------------------------------------------------------------------------------- P0B-02
@pytest.mark.parametrize("line, node", [
    ("FAILED tests/dev/test_a.py::test_x - AssertionError", "tests/dev/test_a.py::test_x"), ("FAILED tests/dev/test_a.py::test_x", "tests/dev/test_a.py::test_x"),
    ("FAILED tests/dev/test_a.py::test_x[two words] - assert [1] == [2]", "tests/dev/test_a.py::test_x[two words]"),
    ("ERROR tests/dev/test_a.py::test_x[a - b] - RuntimeError: x", "tests/dev/test_a.py::test_x[a - b]"),
    ("FAILED tests/dev/test_a.py::test_x[l[0] is 1]", "tests/dev/test_a.py::test_x[l[0] is 1]"), ("ERROR tests/dev/test_a.py - ImportError: y", "tests/dev/test_a.py")])
def test_a_failed_case_is_read_with_its_whole_name(line, node):
    log = f"2026-12-20T10:00:00.0Z {line}\n2026-12-20T10:00:00.0Z FAILED tests/dev/test_b.py::test_y - z\n"
    assert RE.failing_nodes(log.encode()) == sorted([node, "tests/dev/test_b.py::test_y"])


@pytest.mark.parametrize("line", ["FAILED tests/dev/test_a.py::test_x[a] - b] - AssertionError", "FAILED tests/dev/test_a.py::test_x[two wor"])
def test_a_line_that_cannot_be_read_leaves_the_failure_to_the_whole_shard(line):
    assert RE.failing_nodes(f"FAILED tests/dev/test_b.py::test_y - z\n{line}\n".encode()) == []


# ---------------------------------------------------------------------------------------------------- P0B-03, 04
@pytest.fixture
def repo(tmp_path):
    g = tmp_path / "r"
    (g / "tests/dev").mkdir(parents=True)
    (g / "tests/dev/test_a.py").write_text("def test_x():\n    assert True\n")
    (g / ".gitignore").write_text("__pycache__/\n")
    subprocess.run("git init -q . && git add -A && git -c user.name=x -c user.email=x@x commit -qm m", shell=True, cwd=g, check=True)
    return g


def test_nothing_recorded_is_nothing_verified(repo):
    out = RE.verify_ci(repo, repo / "none.json", fetch=lambda p: pytest.fail("not asked"))
    assert out["checked"] == 0 and any("nothing was verified" in p for p in out["problems"])


def test_a_run_that_died_records_no_earlier_report(repo, tmp_path):
    failed = []
    assert [set(r["nodes"].values()) for r in RE.run_local(["tests/dev/test_a.py::test_x"], repo, failed=failed)] and failed == []
    dead = tmp_path / "python"
    dead.write_text("#!/bin/sh\nexit 137\n")
    dead.chmod(0o755)
    assert RE.run_local(["tests/dev/test_a.py::test_x"], repo, python=str(dead), failed=failed) == [] and "137" in failed[0]


# ---------------------------------------------------------------------------------------------------- P0B-05
@pytest.mark.parametrize("paths, refused", [(("good.json",), False), (("good.json", "bad.json"), True), (("bad.json",), True), ((), True)])
def test_every_measured_artefact_has_to_be_right(monkeypatch, paths, refused):
    monkeypatch.setattr(RC, "_measured_problem", lambda art, results, root: None if art["path"] == "good.json" else f"{art['path']} was altered")
    at = {"id": "AT-X", "nodes": [], "evidence_kind": "ANALYSIS", "required_level": "COMPONENT", "builder_verdict": "PROVES", "code_paths": ["x"],
          "artefacts": [{"kind": "MEASURED_DATA", "path": p} for p in paths]}
    reasons = [r for r in RC._assess_at(at, {}, {}, False, root=ROOT, composition_roots=[])[1] if "measured data artefact" in r]
    assert bool(reasons) is refused and ("bad.json" in paths) == any("bad.json was altered" in r for r in reasons)


# ---------------------------------------------------------------------------------------------------- P0B-06
@pytest.mark.parametrize("role, kind, ok", [("RELEVANCE_REVIEWER", "RELEVANCE_REVIEW", True), ("HELDOUT_TASK_AUTHOR", "RELEVANCE_REVIEW", False),
                                            ("INDEPENDENT_VERIFIER", "RELEVANCE_REVIEW", False), ("OWNER_APPROVER", "RELEVANCE_REVIEW", False),
                                            ("RELEVANCE_REVIEWER", "OTHER_REVIEW", False)])
def test_only_a_relevance_reviewer_signs_a_relevance_review(role, kind, ok):
    from asmh.evals import reviewers as RV
    from asmh.evals.admission import ReviewerCredential
    reg = {"tasks": [{"task_id": "T1", "task_digest": "sha256:" + "1" * 64, "admitted_tests": ["a", "b"]}]}
    entry, c, _ = owner_key("id-" + role.lower(), role)
    rec = RV.prepare_record(reg, "T1", verdict="RELEVANT_ALL", review_author="x", review_ref="x", signer_identity=c.identity, signer_key_id=c.key_id)
    phrase = RV.confirmation_phrase({**rec, "signer": {**rec["signer"], "role": role}})
    rec["signer"]["role"], rec["kind"] = role, kind
    out = {**rec, "owner_confirmation": {"confirmed": True, "method": "interactive", "phrase": phrase,
                                         "record_body_digest": RV.record_body_digest(rec), "confirmed_at": "2026-12-20T00:00:00Z"}}
    out["owner_confirmation"]["phrase"] = RV.confirmation_phrase(rec)
    att = ReviewerCredential(c.identity, None, role=role, key_id=c.key_id, signer=c.sign).attest(
        rec["task_digest"], ("a", "b"), verdict="RELEVANT_ALL", review_author="x", record_digest=RV.record_digest(out))
    out["attestation"] = {**att.__dict__, "tests": list(att.tests)}
    if ok:
        assert RV.verify_record(out, reg, owner_register(entry)).verdict == "RELEVANT_ALL"
    else:
        with pytest.raises(PolicyDenied, match="RELEVANCE_REVIEWER"):
            RV.verify_record(out, reg, owner_register(entry))


# ---------------------------------------------------------------------------------------------------- P0B-07
@pytest.mark.parametrize("where", ["registry", "log"])
def test_an_ingestion_that_stopped_half_way_is_finished_by_the_same_package(env, monkeypatch, where):  # noqa: F811
    ing = env["ing"]
    target, name = (ing.registry, "register") if where == "registry" else (ing.log, "append")
    with monkeypatch.context() as m:
        m.setattr(target, name, lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
        with pytest.raises(KeyboardInterrupt):
            ing.ingest(env["cred"], env["pkg"])
    with pytest.raises(PolicyDenied, match="not registered and logged"):
        ing.load(env["cred"], SET, "synth-alpha")
    assert ing.ingest(env["cred"], env["pkg"]).tasks == ("synth-alpha", "synth-beta")
    assert env["reg"].get(SET).state == "AVAILABLE" and ing.load(env["cred"], SET, "synth-alpha").id == "synth-alpha"
    assert [e["granted"] for e in env["log"].entries()] == [False, True, True]
    with pytest.raises(ValidationError, match="already ingested"):
        ing.ingest(env["cred"], env["pkg"])


@pytest.mark.parametrize("change", ["altered", "added", "removed", "manifest"])
def test_a_stored_task_that_was_changed_is_not_loaded(env, change):  # noqa: F811
    r = env["ing"].ingest(env["cred"], env["pkg"])
    f = next((r.store_dir / "tasks/synth-alpha/tests/step-1").glob("*.py"))
    if change == "added":
        (f.parent / "test_more.py").write_text("")
    elif change == "removed":
        f.unlink()
    else:
        f.write_text("def test_v():\n    assert True\n")
    if change == "manifest":                             # altered together with the digest the store keeps
        import hashlib
        p = r.store_dir / "package.json"
        m = json.loads(p.read_text())
        next(t for t in m["tasks"] if t["task_id"] == "synth-alpha")["files"][f.relative_to(r.store_dir).as_posix()] = \
            hashlib.sha256(f.read_bytes()).hexdigest()
        p.write_text(json.dumps(m))
    with pytest.raises(PolicyDenied):
        env["ing"].load(env["cred"], SET, "synth-alpha")
    assert env["log"].entries()[-1]["granted"] is False
    assert change == "manifest" or env["ing"].load(env["cred"], SET, "synth-beta").id == "synth-beta"


@pytest.mark.parametrize("manifest", [b"{", b"[]", b'{"set_id": "SEALED-9", "package_id": "p", "author": "holdout-author"}',
                                      b'{"set_id": "../x", "package_id": "p", "author": "holdout-author", "tasks": [{"task_id": "a", "files": {"tasks/a/f": "0"}}]}',
                                      b'{"set_id": "SEALED-9", "package_id": "p", "author": "holdout-author", "tasks": [{"task_id": "a"}]}'])
def test_a_malformed_manifest_is_refused_and_logged(env, manifest):  # noqa: F811
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo("package.json")
        info.size = len(manifest)
        tar.addfile(info, io.BytesIO(manifest))
    with pytest.raises(ValidationError):
        env["ing"].ingest(env["cred"], buf.getvalue())
    assert [e["granted"] for e in env["log"].entries()] == [False] and env["log"].verify() == []


# ---------------------------------------------------------------------------------------------------- P0B-08
@pytest.mark.parametrize("name, ok", [(None, True), (" ", False), ("two words.rego", False), ("a\nb.rego", False), ("sub dir/a.rego", False), ("extra.rego", False)])
def test_the_bundle_check_sees_every_file(tmp_path, name, ok):
    src, b = ROOT / "asmh/policy/bundles/base", tmp_path / "b"
    shutil.copytree(src, b)
    shutil.copy(f"{src}.digest", f"{b}.digest")
    if name:
        (b / name).parent.mkdir(exist_ok=True)
        (b / name).write_text("package evil")
    r = subprocess.run(["sh", str(ROOT / "tools/check_bundle_digest.sh"), str(b)], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    assert (r.returncode == 0) is ok, r.stdout + r.stderr


# ---------------------------------------------------------------------------------------------------- P0B-09
def test_a_ledger_entry_deleted_on_one_side_is_gone():
    base = {"stories": {"S1": {"status": "IMPLEMENTED"}, "S2": {}}}
    merged, problems = IC.merge_ledger(base, json.loads(json.dumps(base)), {"stories": {"S2": {}}}, lambda k: None, None)
    assert merged == {"stories": {"S2": {}}} and problems == []


@pytest.mark.parametrize("ours, theirs, base, status", [
    ("CANDIDATE_READY", "NOT_STARTED", "NOT_STARTED", "CANDIDATE_READY"), ("CANDIDATE_READY", "NOT_STARTED", "IMPLEMENTED", "NOT_STARTED"),
    ("CANDIDATE_READY", "IMPLEMENTED", "IN_PROGRESS", "IMPLEMENTED"), ("IN_PROGRESS", "IMPLEMENTED", "IMPLEMENTED", "IN_PROGRESS")])
def test_the_status_is_that_of_the_side_that_changed_it(ours, theirs, base, status):
    assert IC.merge_requirement({"status": ours}, {"status": theirs}, {"status": base})["status"] == status


# ---------------------------------------------------------------------------------------------------- P0B-10
def test_an_altered_source_report_is_refused(tmp_path, monkeypatch):
    for rel, *_ in REC.SOURCES.values():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    monkeypatch.setattr(REC, "ROOT", tmp_path)
    rel = REC.SOURCES["R1"][0]
    rep = REC._load(rel)
    rep["configurations"][0]["mean"] = 0.99
    (tmp_path / rel).write_text(json.dumps(rep))
    with pytest.raises(SystemExit, match="altered"):
        REC._load(rel)


def test_an_altered_usage_summary_is_refused(tmp_path):
    src = ROOT / "candidates/phase0-exit/usage-R1-48878798478.json"
    u = REC._usage(src)
    (tmp_path / "u.json").write_text(json.dumps({**u, "run": "1"}))
    with pytest.raises(SystemExit, match="altered"):
        REC._usage(tmp_path / "u.json")
