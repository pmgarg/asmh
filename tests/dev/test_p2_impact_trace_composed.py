"""S2.1.2 (FR-RU-02; LLD C08.3; AT-FR-RU-02) on the composed phase 2 plane: a seeded deep chain (configuration, parser, handler,
state machine, service, behaviour) and the requirement it serves are found through the plane's own `impact_of`, and an
APPROXIMATE result runs EXPANDED or FULL_SUITE in the plane's own verifier.

What it trusts: the trace links the independent validator (or a person) VALIDATED, both endpoints current, once the validator
reported on exactly the baseline's commit and tree; the control plane's store holds them and no builder can write that status.
Probed: no report yet (absent), a mapping nobody confirmed (proposed), a report of an older design and one another service wrote
(older copy, altered), a link altered in place, a link of another version, another project's plane (foreign), the default path
without a trace port. None of them names a requirement and none leaves the result COMPLETE."""
from __future__ import annotations

import subprocess
import textwrap

import pytest

from asmh.core.api import new_id, record_digest, thaw
from tests.dev import test_integration_flow as IF
from tests.dev.repo_fixture import DEEP_CHAIN, git, run_tests
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_impact_coverage_composed import _changed
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import needs_grader

# the chain of the component test, its configuration as JSON (the verifier image has no YAML reader)
CHAIN = {k: textwrap.dedent(v).lstrip("\n") for k, v in DEEP_CHAIN.items() if k.startswith(("app/", "tests/"))}
CHAIN["app/settings.py"] = CHAIN["app/settings.py"].replace("import yaml", "import json").replace(
    "yaml.safe_load", "json.load").replace("app.yaml", "app.json")
CHAIN["app/service.py"] = CHAIN["app/service.py"].replace("def process(messages):", "def process(messages: list) -> str:")
CHAIN["config/app.json"] = ('{\n  "parser": {\n    "max_depth": 3,\n    "delimiter": ","\n  },\n  "protocol": {\n    "version": 2\n  },\n'
                            '  "report": {\n    "width": 10\n  }\n}\n')
LINKS = ["app/settings.py::max_depth", "app/parser.py::parse", "app/protocol.py::handle", "app/state.py::Machine.feed",
         "app/service.py::process"]
DEPTH = ("config/app.json", "\"max_depth\": 3", "\"max_depth\": 1")
REPORT_ONLY = ("app/report.py", "rjust", "ljust")


@needs_grader
def test_a_deep_chain_and_its_requirement_are_found_through_the_plane(flow, tmp_path):  # noqa: F811
    f = flow(extra=CHAIN, signature={"symbol": "app.service.process", "parameters": {"messages": "array"}, "returns": "string"})
    job = f.plane.build_job({"subject": {"id": f.task}})
    f.verify()
    f.merge()
    pid, ru, trace = f.p.prj, f.plane.repository, f.p.cp.phase2.trace
    ru.repo_of = lambda _p: f.host.repo
    ru.step(pid)
    base = f.rows("verified_baseline")[-1]
    work = tmp_path / "next"
    subprocess.run(["git", "clone", "-q", str(f.host.repo), str(work)], check=True)
    git(work, "config", "user.name", "n"), git(work, "config", "user.email", "n@x")
    deep = _changed(work, base["commit"], *DEPTH)
    after = run_tests(work)
    broken = {t for t, o in after.items() if o != "passed"}
    assert "tests/test_service.py::test_start_runs" in broken

    def impact(head=deep):
        rep, _comps, why = ru.impact_of("tsk_next", head, work)
        assert why is None and (rep["completeness"] == "COMPLETE" or rep["verification_scope"] in ("EXPANDED", "FULL_SUITE"))
        return rep

    def unknown(rep):
        assert rep["affected"]["requirements"] == [] and rep["completeness"] == "APPROXIMATE", rep
        return " ".join(u["expansion"] for u in rep["uncertainty"] if u["kind"] == "MISSING_COVERAGE")
    # ---- ABSENT: the validator has not reported on this tree yet
    assert "no trace validation report" in unknown(impact())
    # ---- PROPOSED: nobody confirmed that the interface realises the requirement
    f.worker("phase2")
    rep = impact()
    assert "is not validated" in unknown(rep) and {"app/service.py::process"} == {
        u["location"] for u in rep["uncertainty"] if "is not validated" in u["expansion"]}
    (rev,) = [a for a in f.reviews("design_mapping") if a.data["subject"]["id"] == f.design]
    f.p.grant(rev.entity_id, IF.REVIEWER)
    f.worker("phase2")

    # ---- the chain, to its fixpoint, and the requirement with the tests linked to it
    rep = impact()
    a = rep["affected"]
    assert set(LINKS) <= set(a["symbols"]) and "config/app.json#parser.max_depth" in a["config_keys"]
    assert rep["closure"]["fixpoint"] and rep["closure"]["depth_reached"] >= len(LINKS)
    assert broken <= set(a["tests"]) and a["requirements"] == [f.rid]
    links = trace.links_of(pid, base)
    (protected,) = {t for t in links["trace"][f.rid]["verified_by"] if not t.startswith("tests/")}
    assert protected in a["tests"] and {t for t in a["tests"] if t.startswith("tests/test_service.py::")} == {
        f"tests/test_service.py::test_{n}" for n in ("start_runs", "stop_idles", "reset")}
    (rec,) = [r for r in f.rows("impact_analysis") if r["candidate"] == deep and r.get("report") == thaw(rep)]
    assert rec["trace"]["report"] == links["report"] == f.rows("trace_validation_report")[-1]["digest"]
    # ---- a change beside the chain names no requirement and, with every source known, is COMPLETE
    beside = _changed(work, base["commit"], *REPORT_ONLY)
    rep = impact(beside)
    assert rep["affected"]["requirements"] == [] and rep["completeness"] == "COMPLETE", rep["uncertainty"]
    assert [t for t in rep["affected"]["tests"] if not t.startswith("tests/test_report.py")] == []

    # ---- APPROXIMATE runs EXPANDED, FULL_SUITE runs everything: in the plane's own verifier, through its own build job
    everything = {"tests/test_calc.py", "tests/test_parser.py", "tests/test_service.py", "tests/test_report.py"}

    def run(head):
        given = ru.build_job(lambda _r: {**job, "candidate": head, "repo": work})({"subject": {"id": "tsk_next"}})
        out = f.plane.verifier.verify(repo=work, commit=head, plan=given["plan"], builder=given["builder"], candidate_run=new_id("run"),
                                      verifying_run=new_id("run"), impact_report=given["impact_report"],
                                      test_components=given["test_components"])
        return out.regression, {r.check: r.outcome for r in out.results if r.level == 1 and r.check != "build"}
    reg, ran = run(beside)
    assert reg.scope == "SELECTED" and set(ran) == {"tests/test_report.py"}
    held, ru.trace_of = ru.trace_of, None                            # the same change with no trace port: never narrower
    assert "no validated trace links" in unknown(impact(beside))
    reg, ran = run(beside)
    assert reg.scope == "EXPANDED" and set(ran) == everything
    ru.trace_of = held
    ru.safety_critical_of = lambda _p: ("*",)
    reg, ran = run(deep)
    assert reg.scope == "FULL_SUITE" and set(ran) == everything and ran["tests/test_service.py"] == "FAIL"
    ru.safety_critical_of = ru._critical

    # ---- what no longer holds names nothing
    def restated(kind, rec, data, actor=IF.SVC):
        f.p.eng.put_record(kind, rec.entity_id, data, project_id=pid, actor=actor, idempotency_key=new_id("art"),
                           expected_version=rec.version)
    (report,) = f.p.listing("record:trace_validation_report")
    good = thaw(report.data)
    restated("trace_validation_report", report, {**good, "facts": "sha256:" + "0" * 64})                      # OLDER design
    assert "older requirements" in unknown(impact())
    (report,) = f.p.listing("record:trace_validation_report")
    more = {**good["report"], "counts": {**good["report"]["counts"], "links": 999}}
    restated("trace_validation_report", report, {**good, "report": more, "digest": record_digest(more)},      # ALTERED with its digest
             actor={"id": "asmh-trace-deriver", "kind": "service"})
    assert "was not written by" in unknown(impact())
    assert trace.links_of(new_id("prj"), base)["trace"] == {}                                                   # FOREIGN
    assert trace.links_of(pid, {**base, "tree": "0" * 40})["unknown"] == {"*": "the baseline is no integrated, verified product tree"}


@needs_grader
@pytest.mark.parametrize("how", ["writer", "stale"])
def test_an_altered_or_stale_link_is_no_knowledge(flow, how):  # noqa: F811
    f = flow(extra=CHAIN, signature={"symbol": "app.service.process", "parameters": {"messages": "array"}, "returns": "string"})
    f.verify()
    f.merge()
    f.worker("phase2")
    (rev,) = [a for a in f.reviews("design_mapping") if a.data["subject"]["id"] == f.design]
    f.p.grant(rev.entity_id, IF.REVIEWER)
    f.worker("phase2")
    trace, base = f.p.cp.phase2.trace, f.rows("verified_baseline")[-1]
    before = trace.links_of(f.p.prj, base)
    assert before["trace"][f.rid]["implemented_by"] == ["app/service.py::process"] and before["unknown"] == {}
    (link,) = [x for x in f.p.listing("record:trace_link") if x.data["edge"] == "implements" and x.data["from"]["type"] == "CODE_SYMBOL"]
    data = thaw(link.data)
    if how == "stale":
        data["from"]["version"] = "sha256:" + "0" * 64
    f.p.eng.put_record("trace_link", link.entity_id, {**data, "version": data["version"] + 1}, project_id=f.p.prj,
                       actor={"id": "asmh-trace-deriver", "kind": "service"}, idempotency_key="alter", expected_version=link.version)
    after = trace.links_of(f.p.prj, base)
    assert after["trace"] == {} and set(after["unknown"]) == {"*", *(["app/service.py::process"] if how == "writer" else [])}, after


EXTRA = {"calc/extra.py": "def sub(a: int, b: int) -> str:\n    return str(a - b)\n",
         "tests/test_extra.py": "from calc.extra import sub\n\n\ndef test_x():\n    assert str(sub(3, 1)) == \"2\"\n"}
SECOND = ("calc/extra.py", "a - b", "a - b - 0")


@needs_grader
@pytest.mark.parametrize("linked", [True, False])
def test_every_interface_of_the_design_needs_validated_code_before_the_trace_is_complete_knowledge(flow, monkeypatch, tmp_path, linked):  # noqa: F811
    """One criterion, realised by two interfaces. `linked`: calc.extra.sub has the second one's signature, so both have validated code.
    Else it returns another type (a stored REJECTED link): the first interface's code says nothing about where the second is served, and the
    protected test is not known to be affected, so the result says why it is not COMPLETE."""
    real = IF.manual_design

    def two(p, comp, **k):
        if k.get("rid"):
            i = {**comp["interfaces"][0], "name": "sub", "signature": {
                "symbol": "calc.extra.sub", "parameters": {"a": "integer", "b": "integer"}, "returns": "string" if linked else "integer"}}
            comp["interfaces"].append({**i, "id": i["id"] + "-B"})
        return real(p, comp, **k)
    monkeypatch.setattr(IF, "manual_design", two)
    f = flow(extra=EXTRA)
    f.verify()
    f.merge()
    f.worker("phase2")
    for r in f.reviews("design_mapping"):
        f.p.grant(r.entity_id, IF.REVIEWER)
    f.worker("phase2")
    base, trace, ru = f.rows("verified_baseline")[-1], f.p.cp.phase2.trace, f.plane.repository
    report = f.rows("trace_validation_report")[-1]["report"]
    links = trace.links_of(f.p.prj, base)
    ru.repo_of = lambda _p: f.host.repo
    ru.step(f.p.prj)
    work = tmp_path / "next"
    subprocess.run(["git", "clone", "-q", str(f.host.repo), str(work)], check=True)
    git(work, "config", "user.name", "n"), git(work, "config", "user.email", "n@x")
    rep, _comps, why = ru.impact_of("tsk_next", _changed(work, base["commit"], *SECOND), work)
    assert why is None
    protected = {t for t in links["trace"][f.rid]["verified_by"] if not t.startswith("tests/")}
    assert protected and "tests/test_extra.py::test_x" in rep["affected"]["tests"]
    if linked:
        assert report["verdict"] == "COMPLETE" and links["unknown"] == {}, (report, links)
        assert rep["completeness"] == "COMPLETE" and rep["verification_scope"] == "SELECTED", rep["uncertainty"]
        assert rep["affected"]["requirements"] == [f.rid] and protected <= set(rep["affected"]["tests"])
        return
    assert report["verdict"] == "INCOMPLETE" and set(links["unknown"]) == {"*"}, links
    assert "-B of the current design" in links["unknown"]["*"] and "INCOMPLETE" in links["unknown"]["*"]
    assert rep["completeness"] == "APPROXIMATE" and rep["verification_scope"] == "EXPANDED"
    assert [u["expansion"] for u in rep["uncertainty"] if u["location"] == "trace links"][0].startswith("the trace report of this baseline is INCOMPLETE")
