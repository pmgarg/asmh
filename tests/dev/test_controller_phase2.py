"""Phase 2's part of the verification controller's service (asmh/verify/controller_phase2.py, owner decision I of 2026-12-27): a C++ library,
the C++ profile's checks, a repository's own commands and the ABI analyzer run there, and the control plane's process runs none of them.

Trusts: the service's own QA signer register, protected store and ledger. Probes: a calibration that is unsigned, of another key, altered or
handed over after another one bound the candidate; admitted files that are refused, out of reach or leave their folder; a control plane that
names another project; an answer that fails while a job waits for it."""
from __future__ import annotations

import io
import json
import tarfile
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, Conflict, Outage, PolicyDenied, Unavailable, ValidationError, new_id
from asmh.verify import controller_phase2 as C2
from asmh.verify import oracles as OR
from asmh.verify.api import (CONTROLLER, DockerExecutor, ExecutorCommandRunner, Deployed, RemoteAbi, RemoteCommandRunner, RemoteToolchain, RemoteVerifier,
                             discovery_toolchains)
from asmh.verify.controller_phase2_client import handed_over
from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
from asmh.verify.native_verify import NativeToolchain, VerifierEnvironment, native_plan
from asmh.verify.service import ExecutorUnavailable
from tests.dev import test_abi_analyzer as TAA
from tests.dev import test_native_verify as TNV
from tests.dev import test_performance_calibration as TPC
from tests.dev import test_testhost_product as TTH
from tests.dev import test_verify_service as TVS
from tests.dev import signed_approvals as SA
from tests.dev.test_controller_service import OBLIGATIONS, PRJ, TASKS, product, zone  # noqa: F401
from tests.dev.test_native_verify import needs_native


def _pinned(service, phase=2):
    """The verification environment as a plane of this phase composes it for a C++ product (asmh.sched.integration.plane)."""
    env = VerifierEnvironment(service.executor, RemoteToolchain(service), PRJ, lambda _project: {"native": TNV.NATIVE})
    return environment_identity(env, DEFAULT_LOCKFILE, lambda: {**verification_config("0.1.0"), **C2.recorders(phase)})


def _entries(zone, kind):  # noqa: F811
    return [e for e in zone.controller.entries(PRJ) if e["kind"] == kind]


# ------------------------------------------------------------------------------------------------ a C++ library, verified in the service
@pytest.fixture
def library(zone, tmp_path):  # noqa: F811
    store = zone.service.store()
    SA.keep_shown(zone.service, SA.requirement(TVS.REQ), obligations=OBLIGATIONS)
    for crit, body, oid in ((TVS.C1, TNV.MEDIAN, "TO-ADD"), (TVS.C2, TNV.MEAN, "TO-MUL")):
        store.admit(CONTROLLER, {**TNV._record(crit, body, oid), "project_id": PRJ}, body)
    pinned = _pinned(zone.service)

    def verify(name="a", files=None, deployed=None, project=PRJ, **kw):
        (tmp_path / name).mkdir()
        repo, sha = TNV._commit(tmp_path / name, {**TNV.GOOD, **(files or {})})
        plan = TVS.plan(project_id=project, build_command=("sh", "build.sh"), timeout_s=300, native=native_plan(TNV.PRODUCT, 2), **kw)
        v = RemoteVerifier(zone.service, store, lambda: pinned, deployed=deployed or Deployed(2), tasks_of=lambda _project: TASKS)
        return v, repo, sha, plan
    return verify


def _run(v, repo, sha, plan):
    return v.verify(repo=repo, commit=sha, plan=plan, builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v")


@needs_native
def test_a_library_is_built_and_judged_by_the_service(zone, library, monkeypatch):  # noqa: F811
    run = _run(*library())
    assert run.outcome == "PASS" and TNV._l2(run) == {"TO-ADD": ("PASS", None), "TO-MUL": ("PASS", None)}, run.results
    f, old, new = TTH.SEEDED["wrong_result"]
    bad = _run(*library("b", {f: (TTH.SAMPLE / f).read_text().replace(old, new)}))
    assert bad.outcome == "FAIL" and TNV._l2(bad)["TO-ADD"][0] == "FAIL" and TNV._l2(bad)["TO-MUL"][0] == "PASS", bad.results
    assert all(r.detail.startswith("withheld, sha256:") for r in bad.results if r.level == 2 and r.outcome == "FAIL")
    assert [(e["phase"], e["outcome"]) for e in _entries(zone, "RUN")] == [(2, "PASS"), (2, "FAIL")]
    with pytest.raises(ExecutorUnavailable, match="does not compose"):          # a phase without the toolchain verifies no library
        _run(*library("c", deployed=Deployed(1)))


def test_a_verification_of_another_phase_is_of_another_environment(zone, tmp_path):  # noqa: F811
    repo, sha = TVS.make_repo(tmp_path / "r", TVS.GOOD)
    plan, store = TVS.plan(project_id=PRJ), zone.service.store()
    for asked, stated in ((1, 2), (2, 1)):
        env = environment_identity(zone.service.executor, DEFAULT_LOCKFILE, lambda n=stated: {**verification_config("0.1.0"), **C2.recorders(n)})
        with pytest.raises(AsmhError, match="another candidate or environment"):
            _run(RemoteVerifier(zone.service, store, lambda e=env: e, deployed=Deployed(asked)), repo, sha, plan)


def test_the_toolchain_is_named_by_the_service(zone, monkeypatch):  # noqa: F811
    if TNV._image_ready():
        assert RemoteToolchain(zone.service).identity() == NativeToolchain().identity()
    monkeypatch.setattr(C2, "NativeToolchain", lambda **kw: SimpleNamespace(identity=lambda: (_ for _ in ()).throw(ExecutorUnavailable("no image"))))
    with pytest.raises(ExecutorUnavailable, match="no image"):                  # waited out by the plane, never a result
        RemoteToolchain(zone.service).identity()


@needs_native
def test_the_cpp_profiles_checks_run_in_the_service(zone, library):  # noqa: F811
    from asmh.verify.api import cxx_profile
    v, repo, sha, plan = library()
    got = v.profile_checks(repo, sha, plan, None)
    local = cxx_profile.profile_checks(SimpleNamespace(native=NativeToolchain(), store=TNV._store(), workdir=repo.parent), repo, sha, plan, None)
    assert {c: r["outcome"] for c, r in got.items()} == {c: r["outcome"] for c, r in local.items()} and got
    (told,) = _entries(zone, "PROFILE")
    assert told["candidate"] == sha and told["accepted"] is None and told["outcomes"] == {c: r["outcome"] for c, r in got.items()}
    v, repo, sha, plan = library("b", project=new_id("prj"))
    with pytest.raises(PolicyDenied, match="of another project"):
        v.profile_checks(repo, sha, plan, None)


# ------------------------------------------------------------------------------------------------ calibrations that come with a job
ANSWERS = [{"at_once": [2.0] * 20, "delayed": [53.0] * 20}] * 3                                     # the harness adds up to 3 ms


@pytest.fixture
def timed(zone, tmp_path):  # noqa: F811
    """timed(rows) -> what judges a call in the service, over its own register of one development key; .sign makes a signed record."""
    import subprocess

    from asmh.verify.qa_signers import REGISTER_FORMAT, parse_public_key, register_entry
    keys = {}
    for name in ("qa-quinn", "somebody"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / name)], check=True)
        keys[name] = (tmp_path / name, (tmp_path / f"{name}.pub").read_text())
    entry = register_entry(keys["qa-quinn"][1], "qa-quinn", use="DEVELOPMENT", registered_by="owner")
    zone.controller.qa_signers = tmp_path / "qa-signers.json"
    zone.controller.qa_signers.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
    session = SimpleNamespace(service=zone.controller, project=PRJ, id="s1")

    def sign(ratio=0.8, key="qa-quinn", now=TPC.T0, **edit):
        path, pub = keys[key]
        body = TPC.PC.calibration_body(machine={"name": "bench-1", **TPC.MACHINE}, image_id=TPC.IMAGE, workload=TPC.PC.workload_digest(TPC.LIB, TPC.CALL),
                                       baseline_commit="b" * 40, runs=TPC.RUNS, ratio=ratio, now=now, qa_identity="qa-quinn",
                                       key_id=parse_public_key(pub)[1], use="DEVELOPMENT")
        env = TPC.PC.sign_calibration(body, path)
        return {**env, "body": {**env["body"], **edit}}

    def judged(*rows, use=None, candidate="c1", ms=7.9):
        cal = C2._calibrations(session, C2._HandedPerformance, list(rows), use, lambda: TPC.IMAGE)
        cal.machine_of, cal.now = (lambda: TPC.MACHINE), (lambda: TPC.T0 + timedelta(hours=1))
        return TPC.judge(cal, ms, candidate=candidate)

    def answers(key="qa-quinn", runs_in=TPC.PC.PRODUCT_SESSION, worst_ms=None):
        """A calibration of the answers of a web product in its session."""
        from asmh.verify import http_timing as HT
        from asmh.verify import product_timing as PT
        path, pub = keys[key]
        body = HT.calibration_body(machine={"name": "bench-1", **TPC.MACHINE}, executor="sha256:" + "a" * 64, runs=ANSWERS, now=TPC.T0, qa_identity="qa-quinn",
                                   key_id=parse_public_key(pub)[1], use="DEVELOPMENT", harness=PT.harness_digest(), workload=PT.WORKLOAD, runs_in=runs_in)
        return HT.sign_calibration(body if worst_ms is None else {**body, "worst_ms": worst_ms}, path)
    return SimpleNamespace(judged=judged, sign=sign, answers=answers, register=zone.controller.qa_signers)


def test_a_handed_calibration_counts_only_under_the_services_own_register(zone, timed):  # noqa: F811
    good = timed.sign()
    assert timed.judged(good)[0] == "PASS" and timed.judged(good, ms=8.5, candidate="c2")[0] == "FAIL"
    refused = [(), (timed.sign(key="somebody"),), (timed.sign(baseline_commit="c" * 40),)]
    for n, rows in enumerate(refused):
        assert timed.judged(*rows, candidate=f"x{n}")[0] not in ("PASS", "FAIL"), rows
    assert timed.judged(good, use="QUALIFIED", candidate="x9")[0] not in ("PASS", "FAIL")          # a development key where a qualified one is asked for
    assert [(e["candidate"], e["use"]) for e in _entries(zone, "MEASURED")] == [("c1", "DEVELOPMENT"), ("c2", "DEVELOPMENT")]
    zone.controller.qa_signers = None
    assert timed.judged(good, candidate="c3")[0] not in ("PASS", "FAIL")
    zone.controller.qa_signers = timed.register
    timed.register.write_text("{")
    with pytest.raises(Unavailable, match="register .* cannot be read"):       # an unreadable register is an outage, not "no register"
        timed.judged(good, candidate="c4")


def test_a_candidate_keeps_the_first_bound_whatever_is_handed_over_later(zone, timed):  # noqa: F811
    tight, loose = timed.sign(ratio=0.5), timed.sign(ratio=0.9, now=TPC.T0 + timedelta(minutes=5))
    assert timed.judged(tight)[0] == "FAIL"
    assert timed.judged(tight, loose)[0] != "PASS" and timed.judged(loose)[0] != "PASS"        # measured again under a looser one
    assert timed.judged(tight, loose, candidate="c2")[0] == "PASS"
    assert len(_entries(zone, "MEASURED")) == 2


@pytest.mark.parametrize("rows", ["x", [1], [{"body": 1}], [{"body": {"workload": "w"}}]])
def test_what_is_no_calibration_is_refused(rows):
    with pytest.raises(ValidationError, match="its signed record"):
        C2._envelopes(rows)


def test_the_plane_hands_over_what_it_holds_and_nothing_altered():
    def altered():
        raise Conflict("altered")
    cal = TPC.PC.PerformanceCalibrations(None, PRJ, lambda: None, lambda: "", lambda: None, qualified_of=lambda: True,
                                         http=SimpleNamespace(envelopes=altered))
    cal.envelopes = lambda: [{"a": 1}]
    assert Deployed(2, cal).named() == {"phase": 2, "installs": False, "calibrations": [{"a": 1}], "http_calibrations": [], "use": "QUALIFIED"}
    assert Deployed(2).named() == {"phase": 2, "installs": False}
    cal.http = None
    assert cal.handed()["http_calibrations"] is None
    for phase in (0, True, "2", None):
        with pytest.raises(ValidationError, match="names the phase"):
            C2.phase_of({"phase": phase})


# ------------------------------------------------------------------------------------------------ files of admitted dependencies and archives
def _place(port, tmp_path, deployed=None):
    """What the service's port writes for the plane's ``port``, over the questions of a job."""
    told, d = [], deployed or Deployed(2, install=port, source_archive=port)
    job = SimpleNamespace(took=told, ask=lambda kind, **about: d.answer({"kind": kind, "state": "ASKS", "number": 1, **about}))
    C2.handed(job, "source_archive")("adm_1", tmp_path / "target", subject="s")
    return told


def test_the_files_of_an_admission_reach_the_service_as_they_are(tmp_path):
    def port(admission_id, target, subject=None):
        assert (admission_id, subject) == ("adm_1", "s")
        (target / "lib").mkdir(parents=True)
        (target / "lib/a.py").write_bytes(b"x\0\xff")
        (target / "run.sh").write_text("#!/bin/sh\n")
        (target / "run.sh").chmod(0o755)
    (told,) = _place(port, tmp_path)
    got = tmp_path / "target"
    assert (got / "lib/a.py").read_bytes() == b"x\0\xff" and (got / "run.sh").stat().st_mode & 0o100
    assert told["admission"] == "adm_1" and told["files"].startswith("sha256:")


def _raises(e):
    def port(*a, **kw):
        raise e
    return port


@pytest.mark.parametrize("port, error, why", [
    (_raises(PolicyDenied("the admission was revoked")), PolicyDenied, "admission was revoked"),
    (_raises(Outage("the mirror does not answer")), ExecutorUnavailable, "mirror does not answer"),
    (_raises(OSError(28, "No space left on device")), ExecutorUnavailable, "No space left"),
    (None, ValidationError, "has no source_archive")])
def test_a_refusal_and_an_outage_stay_what_they_are(tmp_path, port, error, why):
    with pytest.raises(error, match=why):
        _place(port, tmp_path)


def test_files_that_leave_their_folder_are_refused(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        m = tarfile.TarInfo("../outside")
        m.size = 1
        t.addfile(m, io.BytesIO(b"x"))
    for raw in (buf.getvalue(), b"no archive"):
        job = SimpleNamespace(took=[], ask=lambda kind, **about: {"files": raw})
        with pytest.raises(ValidationError, match="are refused"):
            C2.handed(job, "source_archive")("adm_1", tmp_path / "in" / "target")
        assert job.took == [] and not (tmp_path / "in" / "outside").exists()


def test_a_folder_of_nothing_is_handed_over_as_nothing(tmp_path):
    got = handed_over(lambda admission_id, target: Path(target).mkdir(), {"kind": "source_archive", "state": "ASKS", "number": 1, "admission_id": "a"})
    assert set(got) == {"files"} and tarfile.open(fileobj=io.BytesIO(got["files"])).getnames() == ["."]


# ------------------------------------------------------------------------------------------------ whole-product sessions of phase 2
PLAN = {"explore_budget": None, "native_budget": 40, "withdrawn": [], "replays": []}


def test_a_product_session_is_bound_to_what_it_explores(zone, product, monkeypatch):  # noqa: F811
    from asmh.verify import controller_product as P
    from asmh.verify.phase2_product import session_identity
    from asmh.verify.product_validation import digest
    seen, first = [], P.run_product

    def ran(*a, phase2, dependencies, **kw):
        seen.append((phase2, dependencies))
        return first(*a, **kw)
    monkeypatch.setattr(P, "run_product", ran)

    def run(commit, plan, dependencies=None):
        return product.remote.run(product.repo, commit, product.record, None, packaged=False, replay=False, judge=None, browser=False, phase2=plan,
                                  dependencies=dependencies)
    for c in (product.merge, product.alone):
        run(c, PLAN)
    session, dependencies = seen[0]
    assert session.plan == PLAN and session.project_id == PRJ and dependencies is None and hasattr(session.store, "read_body")   # its own store
    env = {**zone.service.ask("product_environment", browser=False), "phase2": session_identity(product.record["manifest"], PLAN)}
    with pytest.raises(PolicyDenied, match="another environment"):               # as a session that explored nothing
        product.publish()
    with pytest.raises(PolicyDenied, match="another environment"):
        product.publish(environment_digest=digest({**env, "phase2": session_identity(product.record["manifest"], {**PLAN, "withdrawn": ["r1"]})}))
    assert product.kept.get(product.publish(environment_digest=digest(env)))["result"]["outcome"] == "PASS"
    run(product.alone, PLAN, dependencies=lambda *a, **kw: None)
    assert callable(seen[-1][1])
    # CR-0077: a decision that only the control plane speaks of excuses nothing, and the ledger says so
    claimed = {**PLAN, "no_defects": {"sha256:" + "1" * 64: ["RT-1"]}, "decisions": {}}
    run(product.alone, claimed)
    assert seen[-1][0].plan["no_defects"] == {} and "no signed decision" in seen[-1][0].plan["not_counted"]["RT-1"]
    row = [e for e in zone.controller.entries(PRJ) if e["kind"] == "PRODUCT"][-1]
    assert list(row["decisions_not_counted"]) == ["RT-1"] and "no_defects" not in row
    assert row["environment"] == digest({**env, "phase2": session_identity(product.record["manifest"], claimed)})
    # V-WDD-02: a decision counts for the requirements the manifest of the session is signed for, and for no others
    where = {"class": "CONTROL_NO_EFFECT", "where": "save", "steps": [{"op": "ui"}]}
    design = {"id": "art_1", "digest": "sha256:" + "d" * 64, "reviewed_at": "2026-12-28T01:00:00Z", "obligations": ["OBL-other"]}
    signed = {"covers": [where], "for_versions": {"requirements_digest": product.record["requirements_digest"], "design_digest": design["digest"]}}
    monkeypatch.setattr("asmh.evals.api.design_decision", lambda proof, *_a, **_k: dict(design))
    monkeypatch.setattr(C2, "signers", lambda session: object())
    monkeypatch.setattr("asmh.evals.api.no_defect_decision", lambda *_a, **_k: (signed, "OWNER_APPROVER"))
    claimed = {**PLAN, "no_defects": {C2.seen("CONTROL_NO_EFFECT", "save", [{"op": "ui"}]): ["RT-1"]}, "decisions": {"RT-1": {}}}
    run(product.alone, claimed)
    assert seen[-1][0].plan["no_defects"] == claimed["no_defects"]
    # CR-0077: the ledger names the approved design each session was checked against; evidence for an obligation of another design is refused
    run(product.merge, claimed)
    assert [e.get("design") for e in zone.controller.entries(PRJ) if e["kind"] == "PRODUCT"][-2:] == [design, design]
    env = digest({**env, "phase2": session_identity(product.record["manifest"], claimed)})
    with pytest.raises(PolicyDenied, match="which has no obligation"):
        product.publish(environment_digest=env)
    design["obligations"].append("TO-CLI")
    for c in (product.merge, product.alone):
        run(c, claimed)
    assert product.kept.get(product.publish(environment_digest=env))["result"]["outcome"] == "PASS"
    design.update(digest="sha256:" + "c" * 64, reviewed_at="2026-12-28T00:59:59Z")                  # an earlier design, handed over again
    run(product.alone, claimed)
    assert seen[-1][0].plan["no_defects"] == {} and "later than the one that was handed over" in seen[-1][0].plan["not_counted"]["RT-1"]
    design.update(digest="sha256:" + "d" * 64, reviewed_at="2026-12-28T01:00:00Z")
    signed["for_versions"] = {"requirements_digest": "sha256:" + "0" * 64}
    run(product.alone, claimed)
    assert seen[-1][0].plan["no_defects"] == {} and "for other requirements" in seen[-1][0].plan["not_counted"]["RT-1"]


def test_a_product_sessions_time_check_counts_by_the_services_own_records(zone, product, timed, monkeypatch):  # noqa: F811
    """CR-0105: which calibrations are in force and what they judge is found by the service; the plan brings signed records and a claim that counts for nothing."""
    from asmh.verify import controller_product as P
    from asmh.verify import product_timing as PT
    from asmh.verify.product_validation import digest
    from tests.dev import test_p2_product_timing as TPT
    digests = {"calls": "sha256:" + "a" * 64, "answers": "sha256:" + "a" * 64}
    monkeypatch.setattr(C2, "session_digests", lambda session: digests)
    monkeypatch.setattr(P, "signed_use", lambda *_a: None)                                          # the manifest's signature is not the matter here
    first = C2._calibrations

    def here(*a):
        cal = first(*a)
        cal.machine_of, cal.now = (lambda: TPC.MACHINE), (lambda: TPC.T0 + timedelta(hours=1))
        return cal
    monkeypatch.setattr(C2, "_calibrations", here)
    seen = []
    monkeypatch.setattr(P, "run_product", lambda *a, phase2, **kw: seen.append(phase2) or (_ for _ in ()).throw(ValidationError("enough seen")))
    record = {**product.record, "manifest": {**product.record["manifest"], "checks": [{**TPT.WEB, "criteria": [TVS.C1]}]}}
    manifest, session = record["manifest"], SimpleNamespace(service=zone.controller, project=PRJ, id="s1")

    def ran(plan, ms=5.0):
        with pytest.raises(ValidationError, match="enough seen"):
            product.remote.run(product.repo, product.merge, record, None, packaged=False, replay=False, judge=None, browser=False, phase2=plan, dependencies=None)
        phase2 = seen.pop()
        act = lambda a: {"code": 200, "body": {}, "latency_ms": ms}                                 # noqa: E731
        (check,) = OR.run_checks(act, manifest, timing=phase2.timing(SimpleNamespace(digest="sha256:c"), manifest))
        return phase2.plan["timings"], check["verdict"]
    good = timed.answers()
    plan = lambda *rows, use=None: {**PLAN, "timing": {"calibrations": [], "http_calibrations": list(rows), "use": use},                                  # noqa: E731
                                    "timings": {"fast": "sha256:" + "f" * 64}}                      # what the control plane claims to be in force
    assert ran(plan(good)) == ({"fast": good["body_digest"]}, "PASS") and ran(plan(good), ms=900.0)[1] == "FAIL"
    for false in (plan(), plan(timed.answers(key="somebody")), plan(good, use="QUALIFIED"), plan(timed.answers(runs_in=None)), plan(timed.answers(worst_ms=0.1)),
                  {k: v for k, v in plan(good).items() if k != "timing"}):
        assert ran(false) == ({"fast": None}, "UNVERIFIABLE"), false
    digests["answers"] = "sha256:" + "b" * 64                                                       # measured in another sandbox than the service's own
    assert ran(plan(good)) == ({"fast": None}, "UNVERIFIABLE")
    assert C2.product_timings(session, PLAN) is None and PT.none_in_force(manifest) == {"fast": None}
    assert digest(plan(good)) != digest(plan())


def test_an_answer_that_fails_ends_the_job(zone, product):  # noqa: F811
    """The person's review cannot be asked: the caller sees its own error, and the service stops the session that waits for the answer."""
    def judge(check, seen):
        raise Unavailable("the state store is locked")
    with pytest.raises(Unavailable, match="state store is locked"):
        product.run(product.alone, judge=judge)
    (session,) = [s for s in zone.controller._live.values() if getattr(s, "project", None) == PRJ]
    until = time.monotonic() + 20
    while time.monotonic() < until and any(j._end is None for j in session._jobs.values()):
        time.sleep(0.05)
    assert all(j._end is not None for j in session._jobs.values()) and _entries(zone, "PRODUCT") == []
    product.run(product.alone)                                                 # and it takes the next one
    assert len(_entries(zone, "PRODUCT")) == 1


# ------------------------------------------------------------------------------------------------ a repository's own commands
def test_a_repositorys_commands_run_in_the_service_on_the_commits_files(zone, tmp_path):  # noqa: F811
    from tests.dev.test_p2_discovery_deployment import python_image
    python_image()
    repo, sha = TVS.make_repo(tmp_path / "r", TVS.GOOD)
    remote = RemoteCommandRunner(zone.service, lambda: repo)
    local = ExecutorCommandRunner(DockerExecutor(), discovery_toolchains(DockerExecutor(), tmp_path / "local"))
    show = ["python", "-c", "import pathlib, sys; print(sorted(p.name for p in pathlib.Path('.').iterdir())); sys.exit(3)"]
    (repo / "not-committed").write_text("x")
    argvs = [["python", "-c", "pass"], show]
    assert remote.toolchain(argvs, repo) == local.toolchain(argvs, repo) and remote.isolation_for(argvs, repo) == local.isolation_for(argvs, repo)
    kind = remote.toolchain(argvs, repo)["kind"]
    assert remote.content_id(kind) == local.content_id(kind) and remote.content_id(kind)
    got = remote.run_all(argvs, cwd=str(repo), commit=sha, timeout_s=120)
    assert [r.exit_code for r in got] == [0, 3] and "calc" in got[1].log_tail and "not-committed" not in got[1].log_tail, got
    assert remote.run(argvs[1], cwd=str(repo), commit=sha, timeout_s=120).exit_code == 3
    assert [e["exits"] for e in _entries(zone, "COMMANDS")] == [[0, 3], [3]]
    assert remote.content_id("cobol") is None and "unavailable" in remote._named("cobol")["toolchain"]


# ------------------------------------------------------------------------------------------------ the ABI of a library
@TAA.needs_images
def test_the_abi_of_a_library_is_compared_in_the_service(zone, tmp_path):  # noqa: F811
    from asmh.sched.phase2_compat import LocalAbi
    from asmh.verify.api import AbiAnalyzer
    from tests.dev.test_p2_library_compat import Lib
    lib, local, remote = Lib(tmp_path), LocalAbi(AbiAnalyzer()), RemoteAbi(zone.service)
    assert remote.identity() == local.identity()
    old, m = lib.host.head("main"), TTH.manifest()
    for case, verdict in (("function_added", "COMPATIBLE"), ("struct_layout_changed", "BREAKING")):
        new = lib.candidate(TAA.CASES[case][2])["candidate"]
        ask = dict(interface_id="IF-1", at="2026-12-27T00:00:00.000Z")
        got = remote.change(lib.wc, old, new, m, m, **ask)
        want = local.change(lib.wc, old, new, m, m, **ask)
        assert verdict in got["verdict"] and got["report"]["libraries"] == want["report"]["libraries"], got
        assert {k: v for k, v in got.items() if not k.startswith("report")} == {k: v for k, v in want.items() if not k.startswith("report")}
    assert [e["old"] for e in _entries(zone, "LIBRARY_CHANGE")] == [old, old]


# ------------------------------------------------------------------------------------------------ a signed allowance to leave a test out (CR-0080)
def _registered(monkeypatch, controller):
    """Sets whom root's deployment file names, with the same names for both lists."""
    def to(entries):
        monkeypatch.setattr(controller, "_now", lambda: {"controller": {"owners": list(entries), "reviewers": list(entries)}})
    return to


def test_what_is_mandatory_comes_from_the_requirements_that_were_signed(zone, monkeypatch):  # noqa: F811
    """CR-0080 clause 2: the set an allowance is bound to is read from the authenticated current records, not from what the control plane says."""
    from asmh.evals.reviewers import ReviewerRegister
    from asmh.verify import allowed_skips as SK
    store = zone.service.store()
    must, may = SA.requirement(TVS.REQ), SA.requirement("REQ-MAY", priority="OPTIONAL")
    store.inventory(CONTROLLER, purpose="opens the session")
    session = next(iter(zone.controller._live.values()))
    tool = C2.toolchain(session, SimpleNamespace(ask=None), {"phase": 2})
    with pytest.raises(PolicyDenied, match="no signed requirement review"):
        tool.mandatory({TVS.REQ: SK.said(must)})
    SA.show(zone.service, must, may)
    assert tool.mandatory({}) == {TVS.REQ: SK.said(must)}
    first = SK.basis(tool.mandatory({}), [])
    SA.show(zone.service, {**must, "version": 2, "statement": "The library adds, multiplies and divides whole numbers."}, {**may, "priority": "MANDATORY", "version": 2}, day=1)
    now = tool.mandatory({TVS.REQ: SK.said(must)})
    assert sorted(now) == ["REQ-MAY", TVS.REQ] and now[TVS.REQ]["version"] == 2 and SK.basis(now, []) != first
    _registered(monkeypatch, zone.controller)(ReviewerRegister(list(zone.controller.reviewers)).revoke(SA.owner_key()[0]["key_id"], "lost").dump()["entries"])
    with pytest.raises(PolicyDenied, match="no signed requirement review"):
        tool.mandatory({})


def test_an_allowance_counts_only_under_the_services_own_reviewer_register(zone, tmp_path, monkeypatch):  # noqa: F811
    from datetime import date

    from asmh.evals.api import ReviewerRegister
    from asmh.evals.reviewers import INDEPENDENT_VERIFIER, _provision_ssh, load_credential
    from asmh.verify import allowed_skips as SK
    rows = [{"handle": "pt_1", "requirement": {"id": "REQ-1", "version": 1}, "criterion": "REQ-1.AC1", "obligation_id": "OBL-1", "file_digest": "sha256:" + "a" * 64, "stale": False}]
    session = SimpleNamespace(service=zone.controller, project=PRJ, id="s1", store=SimpleNamespace(inventory=lambda _who, purpose: rows))
    tool = C2.toolchain(session, SimpleNamespace(ask=None), {"phase": 2})

    def tool_basis():                                                                # the tests are read from the service's own store
        return SK.basis({}, tool.protected_tests())
    named, to = zone.controller.reviewers, _registered(monkeypatch, zone.controller)
    to(())
    assert tool.skip_trust() is None                                                  # a deployment that names nobody: no allowance counts
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    entry = _provision_ssh(keys / "ivy.json", "ivy", INDEPENDENT_VERIFIER, now=None, passphrase="")
    (tmp_path / "t.cpp").write_bytes(b'TEST(gpu, render) {}\n')
    product = {"build_command": ["sh", "b.sh"], "native": {"artifact": "l.tgz", "install_script": "i.sh", "test_command": ["sh", "t.sh"]}}
    body = SK.allowance(product, test="gpu::render", file="t.cpp", files=["t.cpp"], root=tmp_path, for_basis=tool_basis(), reason="needs a graphics card",
                        why_not_mandatory="no requirement speaks of it", days=9, credential=load_credential(keys / "ivy.json"), today=date.today())
    record = SK.sign(body, load_credential(keys / "ivy.json"), lambda text: text.rsplit("Type exactly: ", 1)[1].strip())

    def refused():
        return SK.refusal(record, trust=tool.skip_trust(), scope=SK.scope_of(product), files=["t.cpp"], root=tmp_path, now=tool_basis())
    to(named)
    assert "is not registered" in refused()
    to((*named, entry))
    assert refused() is None
    rows.append({**rows[0], "handle": "pt_2"})
    assert "have changed since" in refused()
    rows.pop()
    to(ReviewerRegister([entry]).revoke(entry["key_id"], "lost").dump()["entries"])
    assert "is revoked" in refused()


def test_the_service_starts_with_the_reviewers_its_deployment_names(tmp_path):
    from asmh.verify.controller_service import ControllerService
    from tests.dev.zone_services import owners
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    s = ControllerService({"state": str(state), "socket": str(tmp_path / "s.sock"), "reviewers": owners()}, uid=1,
                          open_signer=lambda _p: None, executor=SimpleNamespace(identity=dict))
    try:
        assert list(s.reviewers) == owners() and "asmh/evals/reviewers.py" in s._code          # what reads it is in the named code
    finally:
        s.close()
