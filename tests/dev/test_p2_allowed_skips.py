"""CR-0080 (P2C-09): a registered person, never the builder, may allow one named, nonmandatory test of a library's own suite to skip itself: for one
version of the test, one product configuration and a limited time. The skip is never a pass and changes nothing but level 1."""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.reviewers import (HELDOUT_TASK_AUTHOR, INDEPENDENT_VERIFIER, OWNER_APPROVER, ReviewerRegister, ReviewerTrust, _provision_ssh,
                                  load_credential)
from asmh.verify import allowed_skips as SK
from asmh.verify.native_verify import NativeSession, native_plan, own_tests_skipped

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import reviewer_cli as CLI  # noqa: E402

TODAY = datetime.now(timezone.utc).date()
CASE = '<testcase classname="{0}" name="{1}">{2}</testcase>'
ON_GPU = {"REQ-3": "The library can render a page on a gpu."}
SKIP, FAIL = "<skipped/>", "<failure/>"
FILE, SOURCE = "tests/gpu.cpp", b"TEST(gpu, render) { GTEST_SKIP(); }\n"
RAN = ("math", "add", "")


def product(*skips, **kw):
    return {"build_command": ["sh", "b.sh"], "native": {"artifact": "dist/l.tgz", "install_script": "install.sh", "test_command": ["sh", "t.sh"],
                                                       "allowed_skips": list(skips)} | kw}


@pytest.fixture(scope="module")
def people(tmp_path_factory):
    d = tmp_path_factory.mktemp("keys")
    d.chmod(0o700)
    entries, creds = [], {}
    for who, role in (("prateek-owner", OWNER_APPROVER), ("ivy", INDEPENDENT_VERIFIER), ("tom", HELDOUT_TASK_AUTHOR), ("stranger", OWNER_APPROVER)):
        e = _provision_ssh(d / f"{who}.json", who, role, now=None, passphrase="")
        creds[who] = load_credential(d / f"{who}.json")
        entries += [e] if who != "stranger" else []
    return SimpleNamespace(trust=ReviewerTrust(ReviewerRegister(entries)), creds=creds, dir=d)


def typed(text):
    return text.rsplit("Type exactly: ", 1)[1].strip()


def says(texts):
    return {r: {"version": 1, "says": t} for r, t in (texts or {}).items()}


def traced(handle="pt_1", stale=False, **kw):
    return {"handle": handle, "requirement": {"id": "REQ-3", "version": 1}, "criterion": "REQ-3.AC1", "obligation_id": "OBL-1", "file_digest": "sha256:" + "a" * 64,
            "stale": stale, "mode": "NATIVE", **kw}


def allow(people, who="prateek-owner", test="gpu::render", ago=1, days=30, of=None, content=SOURCE, mandatory=None, tests=(), **kw):
    c = people.creds[who]
    body = SK.allowance(of or product(), test=test, file=FILE, content=content, for_basis=SK.basis(says(mandatory), tests), reason="needs a graphics card", days=days, credential=c,
                        why_not_mandatory="no requirement speaks of rendering", today=TODAY - timedelta(days=ago))
    return SK.sign({**body, **kw}, c, typed)


def suite(tmp_path, people, cases, *skips, trust=True, mandatory=None, tests=(), source=SOURCE, handed=None):
    """The verdict of the real level 1 rule on a suite that reports ``cases``."""
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / FILE).write_bytes(source)
    rep = tmp_path / "junit.xml"
    s = NativeSession.__new__(NativeSession)
    s.native, s.timeout_s, s._check = {**native_plan(product(*skips), 2, says(mandatory)), **(handed or {})}, 9, lambda: None
    s.fc, s.tool = SimpleNamespace(root=tmp_path, files=[FILE]), SimpleNamespace(skip_trust=lambda: people.trust if trust else None, protected_tests=lambda: tests)

    def run(_cmd, **_k):
        rep.write_text("<testsuite>" + "".join(CASE.format(*c) for c in cases) + "</testsuite>")
        return subprocess.CompletedProcess([], 0, b"", b"")
    s._sb = SimpleNamespace(output=lambda _r: rep, run_on_source=run)
    return s.own_tests()


GPU = ("gpu", "render", SKIP)


@pytest.mark.parametrize("cases, listed, outcome, says", [
    ([RAN, GPU], True, "PASS", "1 passed, 1 not run"),
    ([RAN, GPU], False, "UNVERIFIABLE", "were skipped: render"),
    ([RAN, GPU, ("gpu", "blur", SKIP)], True, "UNVERIFIABLE", "gpu::blur"),
    ([RAN], True, "UNVERIFIABLE", "does not have: ['gpu::render']"),
    ([RAN, ("gpu", "render", "")], True, "PASS", "2 passed"),
    ([RAN, ("gpu", "render", FAIL)], True, "FAIL", "render"),
    ([GPU], True, "UNVERIFIABLE", "no test ran"),
    ([RAN, GPU, GPU], True, "UNVERIFIABLE", "names it 2 times"), ([RAN, ("gpu", "render", ""), GPU], True, "UNVERIFIABLE", "names it 2 times")])
def test_only_a_named_skip_is_an_exclusion_and_never_a_pass(tmp_path, people, cases, listed, outcome, says):
    got, cls, why, facts = suite(tmp_path, people, cases, *([allow(people)] if listed else []))
    assert got == outcome and says in why, (got, why)
    out = facts.get("excluded", [])
    assert [e["test"] for e in out] == (["gpu::render"] if listed and cases.count(GPU) == 1 and "2 times" not in says else [])
    assert facts["passed"] == sum(1 for c in cases if c[2] == "")                   # the skip is in no count of what passed
    if out:                                                                         # the signed evidence names all it was bound to
        assert out[0]["file_digest"] == SK.bytes_digest(SOURCE) and out[0]["reviewer"]["identity"] == "prateek-owner" and out[0]["expires"] and \
            out[0]["scope"] == SK.scope_of(product()) and out[0]["reason"] and out[0]["allowance"].startswith("sha256:")
    told = own_tests_skipped([SimpleNamespace(level=1, check="own-tests", outcome=got, failure_class=cls, detail=why, facts=facts)])
    assert bool(told) == ("skipped:" in why)


def test_who_signed_what_version_scope_and_time_decide(tmp_path, people):
    other = product(test_command=["sh", "less.sh"])
    altered = allow(people)
    altered["body"]["reason"] = "because"
    for skip, kw, says in (
            (allow(people, who="ivy"), {}, None),
            (allow(people), {"trust": False}, "no reviewer register"),
            (allow(people, who="stranger"), {}, "signature does not count"),
            (altered, {}, "no confirmation"),
            (allow(people, ago=40, days=39), {}, "in force from"),
            (allow(people, ago=-2), {}, "in force from"),
            (allow(people, of=other), {}, "another product configuration"),
            *((allow(people), {"handed": h}, "another product configuration") for h in (          # V-WDD-04: what runs decides, not what the plan says of it
                {"test_command": ["sh", "less.sh"]}, {"build_command": ["true"]}, {"install_script": "other.sh"}, {"artifact": "other.so"})),
            (allow(people), {"source": SOURCE + b"// changed by the builder\n"}, "not the version of the test"),
            (allow(people), {"mandatory": {"REQ-3": "The library draws; shown by gpu::render."}}, "mandatory requirement REQ-3"),
            *((allow(people), {"mandatory": {"REQ-3": t}}, "mandatory requirement REQ-3") for t in (
                "gpu.render must pass", "covered by GPU::Render", "see gpu/render", "GpuRender runs", "a page appears (gpu render)", "all of tests/gpu.cpp", "GPU.CPP passes",
                "gpurender passes", "the render test passes", "Test render passes")),
            (allow(people, mandatory=ON_GPU), {"mandatory": ON_GPU}, None)):
        got, _cls, why, facts = suite(tmp_path, people, [RAN, GPU], skip, **kw)
        if says is None:
            assert got == "PASS", why
        else:
            assert got == "UNVERIFIABLE" and "excluded" not in facts and says in why and says in facts["allowance_refused"]["gpu::render"], why


def test_an_allowance_ends_when_the_mandatory_requirements_or_the_tests_that_trace_to_them_change(tmp_path, people):
    """CR-0080 as the external review of 28 December asks: before, a new or changed mandatory requirement or protected test left it in force."""
    bound = {"mandatory": ON_GPU, "tests": [traced()]}
    skip = allow(people, **bound)

    def now(**kw):
        got, _cls, why, facts = suite(tmp_path, people, [RAN, GPU], skip, **{**bound, **kw})
        if got != "PASS":
            assert facts["allowance_for"] == SK.basis(says({**bound, **kw}["mandatory"]), {**bound, **kw}["tests"])       # what the person reads who decides again
        return got, why
    assert now()[0] == "PASS" and now(tests=[traced(), traced("pt_0", stale=True)])[0] == "PASS"
    for kw in ({"mandatory": {}}, {"mandatory": {**ON_GPU, "REQ-4": "It is fast."}}, {"mandatory": {"REQ-3": ON_GPU["REQ-3"] + " Always."}},
               {"tests": []}, {"tests": [traced(), traced("pt_2")]}, {"tests": [traced(file_digest="sha256:" + "b" * 64)]},
               {"tests": [traced(obligation_id="OBL-2")]}, {"tests": [traced(criterion="REQ-3.AC2")]}, {"tests": [traced(stale=True)]}):
        got, why = now(**kw)
        assert got == "UNVERIFIABLE" and "have changed since it was signed" in why, (kw, why)
    got, why = now(tests=[traced(requirement={"id": "REQ-3", "version": 2})])          # the verifier's own store against what it was handed
    assert got == "UNVERIFIABLE" and "is not at the version 2 that the protected test pt_1" in why
    with pytest.raises(PolicyDenied, match="REQ-5 names the test"):
        allow(people, mandatory={"REQ-5": "Shown by gpu::render."})


def test_the_bound_file_is_the_one_that_defines_the_test(tmp_path, people):
    """V-UE-06: with another file bound, a changed test would keep its allowance."""
    other = b"int nothing;\n"
    with pytest.raises(ValidationError, match="does not hold the name 'render'"):
        allow(people, content=other)
    moved = allow(people, file_digest=SK.bytes_digest(other))                            # signed by other means than the tool
    got, _cls, why, _facts = suite(tmp_path, people, [RAN, GPU], moved, source=other)
    assert got == "UNVERIFIABLE" and "tests/gpu.cpp does not define gpu::render" in why
    assert SK.defines(b'INSTANTIATE_TEST_SUITE_P(All, Sizes, x);\nTEST_P(Sizes, renders) {}', "All/Sizes.renders/3") and not SK.defines(b"prerendered", "gpu::render")


@pytest.mark.parametrize("name", ["draws[1.5]", "draws[a/b]", "draws[1.5][x::y]", "draws/3", "draws [2.0]"])
def test_a_case_with_parameters_is_allowed_by_its_own_name(tmp_path, people, name):
    """The values of a parameter are no part of the name the file writes, and a requirement that names the case names each of its values."""
    source, full = b'TEST_CASE("draws") {}', f"gpu::{name}"
    skip = allow(people, test=full, content=source)
    got, _cls, why, _facts = suite(tmp_path, people, [RAN, ("gpu", name, SKIP)], skip, source=source)
    assert got == "PASS", why
    got, _cls, why, _facts = suite(tmp_path, people, [RAN, ("gpu", name, SKIP)], skip, source=source, mandatory={"REQ-3": "Shown by gpu::draws."})
    assert got == "UNVERIFIABLE" and "mandatory requirement REQ-3" in why
    assert not SK.defines(b"int nothing;", full)


NAMES = json.loads((Path(__file__).parent / "data/allowed_skip_names_cases.json").read_text())


@pytest.mark.parametrize("test, text, named", [(t, x, n) for k, n in (("named", True), ("not_named", False)) for t, x in NAMES[k]])
def test_a_requirement_names_a_test_in_every_spelling_and_plain_words_name_none(test, text, named):
    """V-YB-04: letters and digits are compared, from the start of a word to the end of one."""
    assert bool(SK._named({"test": test, "file": "t/a.cpp"}, {"REQ-3": text})) is named


def test_no_other_key_and_no_builder_allows_a_skip(people):
    with pytest.raises(PolicyDenied, match="signed|allowed with a key"):
        allow(people, who="tom")
    with pytest.raises(PolicyDenied, match="builder"):
        _provision_ssh(people.dir / "b.json", "claude", OWNER_APPROVER, now=None, passphrase="")
    c = people.creds["prateek-owner"]
    with pytest.raises(PolicyDenied, match="did not confirm"):
        SK.sign(allow(people)["body"], c, lambda _t: "yes")


@pytest.mark.parametrize("bad", [{"expires": str(TODAY + timedelta(days=90))}, {"expires": "soon"}, {"reason": " "}, {"file": "../x.cpp"}, {"by": "me"}, {"basis": "all"},
                                 {"why_not_mandatory": ""}])
def test_a_configuration_with_a_record_that_lacks_something_is_refused(people, bad):
    good = allow(people)
    with pytest.raises(ValidationError, match="allowed_skips"):
        native_plan(product({**good, "body": {**good["body"], **bad}}), 2)


def test_the_list_holds_signed_records_each_for_one_test(people):
    for p in (product(allow(people), allow(people)), product(allow(people), test_command=None), product("gpu::render"),
              product({"test": "gpu::render", "reason": "x", "approved": str(TODAY), "expires": str(TODAY)})):       # the form of the first proposal
        with pytest.raises(ValidationError, match="allowed_skips"):
            native_plan(p, 2)
    assert "allowed_skips" not in native_plan(product(), 2)


def test_the_approver_signs_on_their_own_machine(tmp_path, people, monkeypatch):
    (tmp_path / "tests").mkdir()
    (tmp_path / FILE).write_bytes(SOURCE)
    (tmp_path / "product.json").write_text(json.dumps(product()))
    (tmp_path / "basis.json").write_text(json.dumps(SK.basis(says(ON_GPU), [traced()])))
    out, asked = tmp_path / "allow.json", []
    assert CLI.main(["allow-skip", "--product", str(tmp_path / "product.json"), "--basis", str(tmp_path / "basis.json"), "--repo", str(tmp_path), "--file", FILE, "--test", "gpu::render", "--reason",
                     "needs a graphics card", "--why-not-mandatory", "no requirement speaks of it", "--days", "30", "--credential-file",
                     str(people.dir / "prateek-owner.json"), "--out", str(out)], confirm=lambda t: asked.append(t) or typed(t)) == 0
    assert "REQ-3 version 1: The library can render" in asked[0] and "pt_1 for REQ-3.AC1" in asked[0]               # they read what they sign for
    assert suite(tmp_path, people, [RAN, GPU], json.loads(out.read_text()), mandatory=ON_GPU, tests=[traced()])[0] == "PASS"


def test_the_archives_of_the_suite_are_part_of_the_scope():
    p = product()
    p["native"]["test_archives"] = ["adm_1"]
    assert SK.scope_of(p) != SK.scope_of(product()) and SK.scope_run(p["build_command"], native_plan(p, 2)) == SK.scope_of(p)
