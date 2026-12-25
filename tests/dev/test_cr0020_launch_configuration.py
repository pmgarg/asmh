"""CR-0020 (APPROVED 2026-12-16): test-specific product launch configuration for black-box verification (D part).

Negative cases first: an undeclared setting, a value outside its declared constraint, a reserved name (even when the
design declares it), a launch on an IN_PROCESS test, settings that differ from the obligation's launch_settings, a test
whose configuration differs from the obligation's other usable tests, and a test with launch settings but no approved
design configuration are all refused at admission; the TEST_REVIEW binds the launch configuration with the body; the
controller re-checks at launch (a design change after admission refuses the launch: UNVERIFIABLE, never a pass); the
isolation profile admits only the validated names in the candidate container, never a reserved one, a profile variable
or anything in the driver. End to end on the real Docker executor: a test launched with PORT=9000 passes a correct
service and FAILS a vacuous one that ignores PORT; tests of two configurations and the default launch each see only their
own fresh instance; the observation and the CRITERION records bind the exact configuration digest, mixed configurations
for one obligation are refused, and the default launch keeps the record shape it had before CR-0020."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import freeze, PolicyDenied, ValidationError, bytes_digest, record_digest
from asmh.verify import isolation as ISO
from asmh.verify import launch as L
from asmh.verify import service as SVC
from asmh.verify.jobs import CONTROLLER
from asmh.verify.protected_store import ProtectedTestStore
from asmh.verify.service import CheckResult, DockerExecutor, VerifierService
from tests.dev import test_verify_service as TVS
from tests.dev.test_verify_service import needs_grader

C1, C2 = TVS.C1, TVS.C2
PORT = {"name": "PORT", "channel": "ENV", "type": "integer", "range": {"min": 1024, "max": 65535}, "default": "8080",
        "criteria": [C1], "sensitive": False}
MODE = {"name": "MODE", "channel": "ENV", "type": "string", "enum": ["a", "b", "default"], "default": "default",
        "criteria": [C1], "sensitive": False}
CONF = [PORT, MODE]


def ob(oid="TO-PORT", settings=("PORT",), crit=C1):
    return {"id": oid, "criteria": [crit], "contract": {"polarity": "POSITIVE"},
            **({"launch_settings": list(settings)} if settings else {})}


def make_rec(body=b"def test_x():\n    assert True\n", oid="TO-PORT", settings=None, mode="BLACK_BOX", crit=C1):
    r = TVS.ptest(crit, body, oid)
    r["mode"] = mode
    if settings is not None:
        r["launch"] = {"settings": dict(settings)}
    return r


def admit(s, rec, obligation, body=b"def test_x():\n    assert True\n", configuration=CONF, critical=False):
    return s.admit(CONTROLLER, rec, body, obligation=obligation, approved_criteria=[C1, C2], critical=critical,
                   configuration=configuration)


def store():
    return ProtectedTestStore(TVS.PROJECT, lambda: "2026-12-16T12:00:00Z")


# ------------------------------------------------------------------ admission (submission) refusals
@pytest.mark.parametrize("settings,obligation,why", [
    ({"PORT": "9000", "GREETING": "hi"}, ob(), "not a startup setting the approved design declares"),
    ({"PORT": "80"}, ob(), "outside the declared range"),
    ({"PORT": "9k"}, ob(), "not a decimal integer"),
    ({"PORT": "9000\nX=1"}, ob(), "single-line"),
    ({"MODE": "c"}, ob("TO-MODE", ("MODE",)), "not one of the declared values"),
    ({"LD_PRELOAD": "/ws/x.so"}, ob("TO-L", ("LD_PRELOAD",)), "reserved"),
    ({"PYTHONPATH": "/ws"}, ob("TO-L", ("PYTHONPATH",)), "reserved"),
    ({"HOME": "/ws"}, ob("TO-L", ("HOME",)), "reserved"),
    ({"HTTPS_PROXY": "http://evil:3128"}, ob("TO-L", ("HTTPS_PROXY",)), "reserved"),
    ({"API_TOKEN": "x"}, ob("TO-L", ("API_TOKEN",)), "credential-like"),
    ({"ASMH_TARGET": "http://elsewhere"}, ob("TO-L", ("ASMH_TARGET",)), "reserved"),
    ({}, ob(), "launches with settings ['PORT']"),
])
def test_admission_refuses_a_launch_the_design_does_not_allow(settings, obligation, why):
    s = store()
    with pytest.raises((PolicyDenied, ValidationError)) as e:
        admit(s, make_rec(oid=obligation["id"], settings=settings or None), obligation)
    assert why in str(getattr(e.value, "extensions", {}) or "") + str(e.value) + repr(getattr(e.value, "issues", "")), \
        (why, e.value, getattr(e.value, "extensions", None))


def _issues(e):
    return str(e) + repr(getattr(e, "extensions", "")) + repr(getattr(e, "issues", ""))


def test_a_reserved_name_is_refused_even_when_the_design_declares_it():
    s = store()
    bad = dict(PORT, name="LD_PRELOAD", type="string", default="x")
    with pytest.raises(PolicyDenied) as e:
        admit(s, make_rec(oid="TO-L", settings={"LD_PRELOAD": "/ws/x.so"}), ob("TO-L", ("LD_PRELOAD",)),
              configuration=[bad])
    assert "reserved" in _issues(e.value)
    assert any("reserved" in p for p in L.declaration_problems([bad]))


def test_an_in_process_test_may_not_set_launch_settings():
    with pytest.raises((PolicyDenied, ValidationError)) as e:
        admit(store(), make_rec(settings={"PORT": "9000"}, mode="IN_PROCESS"), ob())
    assert "BLACK_BOX" in _issues(e.value)


def test_a_test_with_settings_for_an_obligation_without_launch_settings_is_refused():
    with pytest.raises(PolicyDenied) as e:
        admit(store(), make_rec(oid="TO-DEF", settings={"PORT": "9000"}), ob("TO-DEF", ()))
    assert "default launch" in _issues(e.value)


def test_no_design_configuration_supplied_refuses_any_launch_but_keeps_default_tests():
    s = store()
    with pytest.raises(PolicyDenied) as e:
        admit(s, make_rec(settings={"PORT": "9000"}), ob(), configuration=None)
    assert "not a startup setting" in _issues(e.value)
    assert admit(s, make_rec(oid="TO-DEF"), ob("TO-DEF", ()), configuration=None)


def test_every_test_of_an_obligation_launches_the_same_way():
    s = store()
    admit(s, make_rec(settings={"PORT": "9000"}), ob())
    body = b"def test_y():\n    assert True\n"
    r = make_rec(body=body, settings={"PORT": "9001"})
    r["body"]["content_digest"] = bytes_digest(body)
    with pytest.raises(PolicyDenied) as e:
        admit(s, r, ob(), body=body)
    assert "launches the same way" in _issues(e.value)
    r2 = make_rec(body=body, settings={"PORT": "9000"})
    r2["body"]["content_digest"] = bytes_digest(body)
    assert admit(s, r2, ob(), body=body)                                # same configuration: admitted


def test_a_valid_launch_is_admitted_and_is_part_of_the_test_identity():
    s = store()
    h1 = admit(s, make_rec(settings={"PORT": "9000"}), ob())
    h2 = admit(s, make_rec(oid="TO-DEF"), ob("TO-DEF", ()))
    assert h1 != h2 and s.usable_for_pass(h1)
    assert s.record_of(CONTROLLER, h1, purpose="t")["launch"] == {"settings": {"PORT": "9000"}}


# ------------------------------------------------------------------ TEST_REVIEW binds the launch with the body
def test_a_test_review_binds_the_launch_configuration_with_the_body():
    from asmh.verify.test_jobs import review_binds
    s = ProtectedTestStore(TVS.PROJECT, lambda: "2026-12-16T12:00:00Z", human_roles=lambda p: {"reviewer"})
    h = admit(s, make_rec(settings={"PORT": "9000"}), ob(), critical=True)
    (item,) = s.awaiting_review(CONTROLLER, purpose="t")
    launch = L.launch_configuration_digest({"PORT": "9000"})
    assert item["launch_configuration_digest"] == launch and item["launch"] == {"settings": {"PORT": "9000"}}
    binds = review_binds(item)
    assert binds["artifact_digests"] == [item["body_digest"], launch]
    assert s.review_binds_now(CONTROLLER, h, purpose="t")["artifact_digests"] == binds["artifact_digests"]
    only_body = {"binds": {"artifact_digests": [item["body_digest"]], "requirement_versions": binds["requirement_versions"]}}
    assert any("launch configuration" in p for p in s.review_binding_problems(h, only_body))


def test_test_review_binding_refuses_a_launch_the_current_design_no_longer_declares():
    from types import SimpleNamespace
    from asmh.verify.test_jobs import ProtectedTestJobs
    j = ProtectedTestJobs.__new__(ProtectedTestJobs)
    comp = {"configuration": [MODE], "test_obligations": [ob()]}          # PORT dropped from the design
    import asmh.verify.test_jobs as TJ
    orig = TJ._compilation, TJ.current_design_record
    TJ._compilation, TJ.current_design_record = (lambda rec: (comp, "")), (lambda view, pid: None)
    try:
        class _Ctx:
            def __enter__(self):
                return SimpleNamespace()

            def __exit__(self, *a):
                return False
        j.engine = SimpleNamespace(store=SimpleNamespace(read=lambda: _Ctx()))
        why = j._launch_problems(TVS.PROJECT, {"obligation_id": "TO-PORT", "criterion": C1,
                                              "launch": {"settings": {"PORT": "9000"}}})
    finally:
        TJ._compilation, TJ.current_design_record = orig
    assert any("not a startup setting the approved design declares" in w for w in why)


# ------------------------------------------------------------------ design declarations and overlays
def _design():
    from tests.dev.test_verify_build_jobs import compilation
    c = compilation(TVS.PROJECT, TVS.REQ, [("TO-PORT", 2, [C1])])
    c = c.get("content", c)
    return copy.deepcopy(c)


def test_the_design_overlay_accepts_declared_settings_and_the_frozen_schema_still_validates_old_designs():
    d = _design()
    assert L.validate_design_compilation(d) == []                      # no CR-0020 field: unchanged
    d["configuration"] = [PORT]
    d["test_obligations"][0]["launch_settings"] = ["PORT"]
    assert L.validate_design_compilation(d) == []


@pytest.mark.parametrize("change,why", [
    (lambda s: s.update(sensitive=True), "sensitive"),
    (lambda s: s.update(channel="FILE"), "channel"),
    (lambda s: s.update(required=True), "oneOf"),
    (lambda s: s.update(default="80"), "outside the declared range"),
    (lambda s: s.update(name="AWS_SECRET_KEY"), "reserved"),
    (lambda s: s.update(type="string"), "range but is not an integer"),
    (lambda s: s.pop("criteria"), "criteria"),
])
def test_bad_declarations_are_refused(change, why):
    d = _design()
    s = copy.deepcopy(PORT)
    change(s)
    d["configuration"] = [s]
    errs = L.validate_design_compilation(d)
    assert any(why in e for e in errs) or (why == "oneOf" and errs), errs


def test_overlay_schemas_are_derived_not_edited():
    from asmh.schemas import k5
    ov = L.overlay_schemas()
    assert set(ov) == set(L.OVERLAY_KEYS.values())
    assert "configuration" not in k5().schema("artifacts/design-compilation.schema.json")["properties"]
    assert "launch" not in k5().schema("artifacts/protected-test.schema.json")["properties"]
    assert "launch_configuration_digest" not in k5().schema("entities/verification-evidence.schema.json")["properties"]
    for key, s in ov.items():
        assert s["$id"].endswith(key.split("/")[-1]) and "CR-0020" in s["title"]


# ------------------------------------------------------------------ isolation profile (runtime CHK-12)
TAIL = ["-w", "/ws", "-e", "HOME=/tmp", "img", "timeout", "-s", "KILL", "5", "python", "-I", "/ws/server.py"]


def bb(extra_env=()):
    env = [x for k, v in extra_env for x in ("-e", f"{k}={v}")]
    return ["docker", "run", "-d", "--name", "c", "--network", "asmh-vb-1", *SVC.BLACKBOX_FLAGS, "-v", "/w:/ws:ro",
            *env, *TAIL]


def test_the_candidate_gets_only_validated_launch_names_and_never_a_reserved_one():
    nets = {"asmh-vb-1"}
    assert ISO.problems(bb([("PORT", "9000")]), "candidate_blackbox", internal_networks=nets,
                        launch_names={"PORT"}) == []
    assert ISO.problems(bb([("PORT", "9000")]), "candidate_blackbox", internal_networks=nets) != []   # not validated
    for name in ("LD_PRELOAD", "PATH", "PYTHONPATH", "ASMH_TARGET", "HTTPS_PROXY", "DB_PASSWORD"):
        assert ISO.problems(bb([(name, "x")]), "candidate_blackbox", internal_networks=nets,
                            launch_names={name}) != [], name
    drv = ["docker", "run", "--rm", "--network", "asmh-vb-1", *SVC.BLACKBOX_FLAGS, "-v", "/p:/protected:ro",
           "-e", "PORT=9000", *TAIL]
    assert ISO.problems(drv, "blackbox_driver", internal_networks=nets, launch_names={"PORT"}) != []
    # a launch can never change command, user, mounts or network: those come only from the profile argv
    assert ISO.problems(bb([("PORT", "9000")]) + [], "candidate_blackbox", internal_networks={"other"},
                        launch_names={"PORT"}) != []


def test_launch_env_rechecks_at_launch_time():
    rec = make_rec(settings={"PORT": "9000"})
    assert L.launch_env(rec, CONF, sandbox_names=ISO.ENV_ALLOWED) == {"PORT": "9000"}
    with pytest.raises(ValidationError):
        L.launch_env(rec, [MODE], sandbox_names=ISO.ENV_ALLOWED)             # design changed: PORT no longer declared
    with pytest.raises(ValidationError):
        L.launch_env(rec, [dict(PORT, name="TZ")] + CONF, sandbox_names={"PORT"})   # the profile sets PORT itself


# ------------------------------------------------------------------ observation and signed-record binding
class _Run:
    def __init__(self, results, commit="c" * 40):
        from types import SimpleNamespace
        self.results = tuple(results)
        self.candidate = SimpleNamespace(commit=commit, digest="sha256:" + "1" * 64)
        self.executor = {"image": "x"}
        self.gaps = ()


def r(ob_id, launch=None, outcome="PASS", settings=None):
    settings = settings if settings is not None else ({"PORT": "9000"} if launch else None)
    return CheckResult(2, "t_" + ob_id, outcome, None, "", ob_id, C1, "candidate_blackbox", None, launch, settings)


def test_observations_name_the_launch_configuration_and_mixed_ones_are_refused():
    d9000 = L.launch_configuration_digest({"PORT": "9000"})
    run = SVC.VerificationRun(candidate=_Run([]).candidate, levels=(2,), regression=None,
                              results=(r("TO-PORT", d9000), r("TO-DEF")), gaps=(), executor={}, outcome="PASS")
    obs = {o["obligation_id"]: o for o in run.observations({"TO-PORT": "evd_1", "TO-DEF": "evd_2"})}
    assert obs["TO-PORT"]["launch_configuration_digest"] == d9000
    assert obs["TO-PORT"]["launch_settings"] == {"PORT": "9000"}          # B's coverage check recomputes the digest
    assert "launch_configuration_digest" not in obs["TO-DEF"] and "launch_settings" not in obs["TO-DEF"]
    forged = SVC.VerificationRun(candidate=_Run([]).candidate, levels=(2,), regression=None,
                                 results=(r("TO-PORT", d9000, settings={"PORT": "9001"}),), gaps=(), executor={},
                                 outcome="PASS")
    with pytest.raises(ValidationError):
        forged.observations({"TO-PORT": "evd_1"})
    mixed = SVC.VerificationRun(candidate=_Run([]).candidate, levels=(2,), regression=None,
                                results=(r("TO-PORT", d9000), r("TO-PORT")), gaps=(), executor={}, outcome="PASS")
    with pytest.raises(ValidationError):
        mixed.observations({"TO-PORT": "evd_1"})
    assert L.launch_configuration_digest({"PORT": "9000"}) == record_digest({"PORT": "9000"})   # = B's digest
    assert L.DEFAULT_LAUNCH == record_digest({})


def test_signed_criterion_records_bind_exactly_the_configuration(tmp_path):
    from asmh.verify.signed_evidence import EvidencePublisher
    d9000 = L.launch_configuration_digest({"PORT": "9000"})
    pub = EvidencePublisher(None, None, TVS.PROJECT, lambda: "2026-12-16T12:00:00.000Z",
                            {"version": "1", "digest": "sha256:" + "2" * 64}, "0.1.0")
    run = _Run([r("TO-PORT", d9000), r("TO-DEF")])
    recs = {x["obligation_id"]: x for x in pub.records(run, requirement_versions={TVS.REQ: 1},
                                                         suite={"suite_id": "protected", "digest": "sha256:" + "3" * 64},
                                                         attempt_id="art_01J00000000000000000000001")}
    assert recs["TO-PORT"]["launch_configuration_digest"] == d9000
    assert "launch_configuration_digest" not in recs["TO-DEF"]
    assert L.schema_errors("verification-evidence", recs["TO-PORT"]) == []
    assert L.schema_errors("verification-evidence", recs["TO-DEF"]) == []
    with pytest.raises(ValidationError):
        pub.records(_Run([r("TO-PORT", d9000), r("TO-PORT", L.launch_configuration_digest({"PORT": "9001"}))]),
                    requirement_versions={TVS.REQ: 1}, suite={"suite_id": "protected", "digest": "sha256:" + "3" * 64},
                    attempt_id="art_01J00000000000000000000001")


def test_a_level2_launch_the_current_design_does_not_allow_is_unverifiable_never_run(tmp_path):
    s = store()
    admit(s, make_rec(settings={"PORT": "9000"}), ob())
    calls = []

    class Exec:
        def identity(self):
            return {"image": "x"}

        def blackbox(self, *a, **k):
            calls.append(k)
            raise AssertionError("must not launch")

    svc = VerifierService(Exec(), s, tmp_path)
    plan = TVS.plan(criteria=(C1,), service_command=("python", "-I", "/ws/server.py"), configuration=(MODE,))
    from types import SimpleNamespace
    out = svc._level2(SimpleNamespace(root=tmp_path, files=()), tmp_path, plan, True, set())
    (res,) = [x for x in out if x.obligation_id == "TO-PORT"]
    assert (res.outcome, res.failure_class) == ("UNVERIFIABLE", "LAUNCH_REFUSED") and calls == []


# ------------------------------------------------------------------ end to end on the real Docker executor
SERVER = '''
import http.server, json, os
PORT = int(os.environ.get("PORT", "8080")) if %(honours)s else 8080
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"port": PORT, "mode": os.environ.get("MODE", "default"),
                           "seen": sorted(k for k in os.environ if k in ("PORT", "MODE"))}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
'''
PORT_TEST = (b"import json, os, urllib.request\n\n\n"
             b"def test_answers_on_the_configured_port():\n"
             b"    url = 'http://%s:9000/health' % os.environ['ASMH_TARGET_HOST']\n"
             b"    with urllib.request.urlopen(url, timeout=10) as r:\n"
             b"        assert json.load(r)['port'] == 9000\n")
MODE_TEST = (b"import json, os, urllib.request\n\n\n"
             b"def test_mode_b():\n"
             b"    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/m', timeout=10) as r:\n"
             b"        d = json.load(r)\n"
             b"    assert d['mode'] == 'b' and d['seen'] == ['MODE']\n")
DEFAULT_TEST = (b"import json, os, urllib.request\n\n\n"
                b"def test_default_launch_sees_no_setting():\n"
                b"    with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/m', timeout=10) as r:\n"
                b"        d = json.load(r)\n"
                b"    assert d['mode'] == 'default' and d['seen'] == [] and d['port'] == 8080\n")


def _e2e(tmp_path, honours: bool):
    s = store()
    for body, oid, settings in ((PORT_TEST, "TO-PORT", {"PORT": "9000"}), (MODE_TEST, "TO-MODE", {"MODE": "b"}),
                                (DEFAULT_TEST, "TO-DEF", None)):
        rec = make_rec(body=body, oid=oid, settings=settings)
        rec["body"]["content_digest"] = bytes_digest(body)
        admit(s, rec, ob(oid, tuple(settings or ())), body=body)
    repo, sha = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": SERVER % {"honours": honours}})
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), s, tmp_path / "work")
    run = svc.verify(repo=repo, commit=sha, plan=TVS.plan(criteria=(C1,), service_command=(
        "python", "-I", "/ws/server.py"), service_port=8080, timeout_s=60, configuration=tuple(CONF)),
        builder=TVS.BUILDER, candidate_run="run_a", verifying_run="run_v")
    return {x.obligation_id: x for x in run.results if x.level == 2}, run


@needs_grader
def test_run35_criterion_is_verified_and_each_configuration_gets_its_own_instance(tmp_path):
    res, run = _e2e(tmp_path, honours=True)
    assert {o: (x.outcome, x.failure_class) for o, x in res.items()} == {
        "TO-PORT": ("PASS", None), "TO-MODE": ("PASS", None), "TO-DEF": ("PASS", None)}, \
        {o: x.detail for o, x in res.items()}
    assert res["TO-PORT"].launch == L.launch_configuration_digest({"PORT": "9000"})
    assert res["TO-MODE"].launch == L.launch_configuration_digest({"MODE": "b"}) and res["TO-DEF"].launch == L.DEFAULT_LAUNCH
    obs = {o["obligation_id"]: o for o in run.observations({"TO-PORT": "e1", "TO-MODE": "e2", "TO-DEF": "e3"})}
    assert obs["TO-PORT"]["launch_configuration_digest"] == res["TO-PORT"].launch
    assert obs["TO-PORT"]["launch_settings"] == {"PORT": "9000"} and "launch_configuration_digest" not in obs["TO-DEF"]


@needs_grader
def test_a_vacuous_service_that_ignores_the_setting_fails_the_positive_case(tmp_path):
    res, _ = _e2e(tmp_path, honours=False)
    assert res["TO-PORT"].outcome == "FAIL", (res["TO-PORT"].outcome, res["TO-PORT"].detail)
    assert res["TO-DEF"].outcome == "PASS"


def test_an_unchanged_design_is_judged_once_and_any_other_content_anew(monkeypatch):
    """CI run 51743478241: guards and workers judged the same design hundreds of times, partly under the store's lock, and five permission
    answers in a row came too late, which ends a run. Kept per content: a changed one, also in place, is judged; a caller's list is its own."""
    judged, real = [], L.schema_errors
    monkeypatch.setattr(L, "schema_errors", lambda kind, doc: judged.append(kind) or real(kind, doc))
    L._kept_design_errors.cache_clear()
    doc = {"artifact_type": "design-compilation", "probe": [1, {"a": "b"}]}
    first = L.validate_design_compilation(doc)
    assert first and sorted(first) == sorted(L._design_errors(doc)) and len(judged) == 2
    want = list(first)
    first.clear()                                                        # the caller's copy
    assert L.validate_design_compilation(freeze(doc)) == want and len(judged) == 2
    doc["probe"][1]["a"] = "c"
    doc["configuration"] = [{"name": "HOME", "sensitive": True}]
    changed = L.validate_design_compilation(doc)
    assert len(judged) == 3 and any("HOME must be sensitive: false" in e for e in changed) and changed != want
    assert L.validate_design_compilation({"probe": float("nan")}) and len(judged) == 4      # no canonical form: judged as it is
