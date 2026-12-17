"""CR-0020 at C's K1 boundaries (run 37): a design compilation declaring startup settings (`configuration`, obligation
`launch_settings`) or a protected test carrying `launch` must reach the control plane, whose committers validate those
fields against workstream D's overlay. The shim's frozen K5 check refused every such compilation in the sandbox
(NOT_SENT: "'configuration' was unexpected"), so the overlay never ran. Now the shim and the run endpoint check the
frozen envelope without exactly the fields workstream A's ProposalPipeline._admit sets aside, plus D's overlay where it
can be imported (the control plane), and any other unknown field is still refused. The agent-visible body schema shows
the overlay. A composed test pins the set-aside to A's _admit (cr0020-composed test in project files)."""
import builtins
import copy
import json
from pathlib import Path

import pytest

from asmh.adapters import proposal_tool as PT
from asmh.adapters import sdk
from asmh.adapters.api import RunEndpoints, Shim, ShimConfig
from asmh.core.api import InMemoryStateStore, ValidationError, new_id
from tests.dev.k1_support import Clock, Decider, Runs, Sink
from tests.dev.test_k1_shim import Wire

ROOT = Path(__file__).resolve().parents[2]


def example(kind: str) -> dict:
    return json.loads((ROOT / f"asmh/schemas/examples/artifacts/{kind}/valid-min.json").read_text())


def compilation(*, settings=True, launch=True, **conf_over) -> dict:
    c = example("design-compilation")
    crit = c["test_obligations"][0]["criteria"][0]
    if settings:
        c["configuration"] = [{"name": "PORT", "channel": "ENV", "type": "integer", "default": "8080",
                               "criteria": [crit], "sensitive": False, **conf_over}]
    if launch:
        c["test_obligations"][0]["launch_settings"] = ["PORT"]
    return c


def test_set_aside_removes_exactly_the_cr0020_fields():
    c = compilation()
    body, found = sdk.set_aside_launch("design_compilation.submit", {"compilation": c})
    assert found and "configuration" not in body["compilation"]
    assert all("launch_settings" not in o for o in body["compilation"]["test_obligations"])
    assert c["configuration"] and c["test_obligations"][0]["launch_settings"] == ["PORT"]     # caller's body untouched
    stripped = copy.deepcopy(c)
    del stripped["configuration"]
    del stripped["test_obligations"][0]["launch_settings"]
    assert body == {"compilation": stripped}
    # only launch_settings on an obligation, or only configuration: each is set aside on its own
    assert sdk.set_aside_launch("design_compilation.submit", {"compilation": compilation(settings=False)})[1]
    assert sdk.set_aside_launch("design_compilation.submit", {"compilation": compilation(launch=False)})[1]
    t = dict(example("protected-test"), launch={"settings": {"PORT": "18081"}})
    body, found = sdk.set_aside_launch("protected_test.submit", {"test": t})
    assert found and "launch" not in body["test"] and t["launch"]
    # CR-0022: a test's controller-observed `disk` expectation is set aside the same way, alone or with `launch`
    disk = {"scope": "working_directory", "start": "empty", "created": [], "changed": [], "removed": []}
    for extra in ({"disk": disk}, {"disk": disk, "launch": {"settings": {"PORT": "1"}}}):
        t = dict(example("protected-test"), **extra)
        body, found = sdk.set_aside_launch("protected_test.submit", {"test": t})
        assert found and body == {"test": example("protected-test")} and t["disk"] == disk
    assert sdk.set_aside_launch("design_compilation.submit", {"compilation": dict(example("design-compilation"),
                                                                                  disk=disk)})[1] is False
    # nothing to set aside, another kind, or a malformed body: unchanged
    plain = {"compilation": example("design-compilation")}
    assert sdk.set_aside_launch("design_compilation.submit", plain) == (plain, False)
    assert sdk.set_aside_launch("memory.propose", {"configuration": []}) == ({"configuration": []}, False)
    assert sdk.set_aside_launch("protected_test.submit", "x") == ("x", False)
    # `launch` on a compilation or `configuration` on a test is no CR-0020 field: never set aside
    assert not sdk.set_aside_launch("protected_test.submit", {"test": dict(example("protected-test"),
                                                                            configuration=[])})[1]


def msg(kind: str, body: dict) -> dict:
    rid = new_id("run")
    return {"proposal_id": new_id("prp"), "run_id": rid, "lease_id": new_id("int"), "fencing_token": 1,
            "idempotency_key": f"{rid}:{new_id('evt')}", "task_id": new_id("tsk"), "kind": kind,
            "target": {"entity": "design_compilation" if kind.startswith("design") else "protected_test"},
            "body": body}


def _schema() -> str:
    return next(o.request for o in sdk.K1_OPERATIONS if o.endpoint == "proposals")


@pytest.fixture
def sandbox(monkeypatch):
    """As in the Pi sandbox: asmh.verify.api cannot be imported (no `cryptography` in the image)."""
    real = builtins.__import__

    def imp(name, *a, **k):
        if name.startswith("asmh.verify"):
            raise ImportError(f"No module named {name!r} (sandbox)")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", imp)


def test_in_the_sandbox_a_compilation_declaring_settings_passes_the_frozen_check_and_other_fields_still_fail(sandbox):
    assert sdk.launch_overlay_errors("design_compilation.submit", {"compilation": compilation()}) is None
    for kind, body in (("design_compilation.submit", {"compilation": compilation()}),
                       ("design_compilation.submit", {"compilation": compilation(settings=False)}),
                       ("protected_test.submit", {"test": dict(example("protected-test"),
                                                               launch={"settings": {"PORT": "18081"}})}),
                       ("protected_test.submit", {"test": dict(example("protected-test"), disk={
                           "scope": "working_directory", "start": "empty", "created": [], "changed": [],
                           "removed": []})})):
        assert sdk.proposal_message_issues(_schema(), msg(kind, body)) == [], kind
        assert sdk.message_issues(_schema(), msg(kind, body)), "the frozen schema alone refuses it (run 37)"
    # any other unknown field is still the frozen schema's refusal, with or without the CR-0020 fields
    c = dict(compilation(), port=8080)
    issues = sdk.proposal_message_issues(_schema(), msg("design_compilation.submit", {"compilation": c}))
    assert any("port" in i["message"] for i in issues) and not any("configuration" in i["message"] for i in issues)
    c = compilation()
    c["test_obligations"][0]["launch"] = ["PORT"]
    assert sdk.proposal_message_issues(_schema(), msg("design_compilation.submit", {"compilation": c}))
    # the frozen envelope is still checked on the rest of the body
    c = compilation()
    del c["interfaces"]
    assert any("interfaces" in i["message"] for i in
               sdk.proposal_message_issues(_schema(), msg("design_compilation.submit", {"compilation": c})))


def test_where_the_overlay_runs_its_errors_refuse_the_message(monkeypatch):
    seen = []

    def overlay(kind, body):
        seen.append(kind)
        return ["configuration/0/name: 'port' does not match '^[A-Z][A-Z0-9_]{0,63}$'"]
    monkeypatch.setattr(sdk, "launch_overlay_errors", overlay)
    issues = sdk.proposal_message_issues(_schema(), msg("design_compilation.submit",
                                                        {"compilation": compilation(name="port")}))
    assert seen == ["design_compilation.submit"]
    assert [i["keyword"] for i in issues] == ["cr-0020"] and "CR-0020 overlay" in issues[0]["message"]
    assert issues[0]["pointer"] == "/body/compilation"
    # a compilation without CR-0020 fields is checked exactly as before (no overlay call)
    seen.clear()
    assert sdk.proposal_message_issues(_schema(), msg("design_compilation.submit",
                                                      {"compilation": example("design-compilation")})) == []
    assert seen == []


@pytest.fixture
def env(tmp_path):
    clock = Clock()
    runs = Runs(clock)
    v = runs.add()
    ep = RunEndpoints(store=InMemoryStateStore(), runs=runs, sink=Sink(), policy=Decider(), clock=clock)
    cfg = ShimConfig(run_id=v.run_id, task_id=v.task_id, project_id=v.project_id, lease_id=v.lease_id,
                     fencing_token=v.fencing_token, workspace=tmp_path, idle_s=60, absolute_s=600,
                     output_cap_tokens=50)
    yield {"v": v, "ep": ep, "shim": Shim(cfg, Wire(ep, f"tok-{v.run_id}"), stop_runtime=lambda: None)}
    ep.close()


def run_msg(v, kind, body):
    return {"proposal_id": new_id("prp"), "run_id": v.run_id, "lease_id": v.lease_id,
            "fencing_token": v.fencing_token, "idempotency_key": f"{v.run_id}:{new_id('evt')}",
            "task_id": v.task_id, "kind": kind, "target": {"entity": "design_compilation"}, "body": body}


def test_shim_sends_and_endpoint_accepts_a_compilation_with_settings_and_the_endpoint_refuses_overlay_errors(
        env, monkeypatch):
    v, ep, shim = env["v"], env["ep"], env["shim"]
    ack = shim.propose("design_compilation.submit", {"entity": "design_compilation"}, {"compilation": compilation()})
    assert ack["status"] == "ACCEPTED", ack
    monkeypatch.setattr(sdk, "launch_overlay_errors", lambda kind, body: ["configuration/0: bad (stub overlay)"])
    bad = run_msg(v, "design_compilation.submit", {"compilation": compilation()})
    r = ep.handle("proposals", v.run_id, token=f"tok-{v.run_id}", idempotency_key=bad["idempotency_key"], body=bad)
    assert r.status == 400 and any(i.get("keyword") == "cr-0020" for i in r.body["issues"]), r.body
    with pytest.raises(ValidationError):
        shim.propose("design_compilation.submit", {"entity": "design_compilation"}, {"compilation": compilation()})


def test_the_agent_visible_body_schema_shows_the_overlay_of_a_referenced_artifact(monkeypatch):
    stub = example("design-compilation")
    over = json.loads(json.dumps(PT.k5().schema("artifacts/design-compilation.schema.json")))
    over["properties"]["configuration"] = {"type": "array"}
    monkeypatch.setattr(PT, "_ref_overlay",
                        lambda key: over if key == "artifacts/design-compilation.schema.json" else None)
    PT._body_schema.cache_clear()
    try:
        s = PT.body_schema("design_compilation.submit")
        assert "configuration" in s["$defs"]["artifacts_design_compilation"]["properties"]
        assert "configuration" not in PT.body_schema("design_compilation.submit", frozen=True)[
            "$defs"]["artifacts_design_compilation"]["properties"]
        from jsonschema import Draft202012Validator
        assert not list(Draft202012Validator(s).iter_errors({"compilation": dict(stub, configuration=[])}))
    finally:
        PT._body_schema.cache_clear()
    assert set(PT.REF_OVERLAYS) == {"artifacts/design-compilation.schema.json", "artifacts/protected-test.schema.json"}


def test_without_d_overlay_the_body_schema_is_the_frozen_one(sandbox):
    assert PT._ref_overlay("artifacts/design-compilation.schema.json") is None
    assert PT._ref_overlay("artifacts/interface-contract.schema.json") is None


@pytest.mark.parametrize("bad", [["design_compilation.submit"], {"k": 1}, 7, None, True])
def test_a_wrong_typed_kind_is_a_k1_issue_at_the_shim_check_and_the_endpoint_never_a_crash(env, bad):
    """STR-02 (composed): `kind` sent as a list made `kind in LAUNCH_OVERLAY_OF` raise TypeError inside the run
    endpoint. Every untrusted field is type-checked before it is used as a key."""
    v, ep = env["v"], env["ep"]
    m = dict(run_msg(v, "design_compilation.submit", {"compilation": compilation()}), kind=bad)
    issues = sdk.proposal_message_issues(_schema(), m)
    assert issues and any("kind" in (i.get("pointer", "") + i["message"]) for i in issues), issues
    r = ep.handle("proposals", v.run_id, token=f"tok-{v.run_id}", idempotency_key=m["idempotency_key"], body=m)
    assert r.status == 400, r.body


def test_agent_typed_values_never_crash_the_in_run_checks():
    with pytest.raises(ValidationError):
        PT.schema_key(["design_compilation.submit"])
    assert PT.output_howto(["protected_test.submit"]) is None
    assert PT.output_field_problems({"k": 1}, {"test": {}}, set()) == []
    kind = next(iter(PT.OUTPUT_FIELDS))
    path = PT.OUTPUT_FIELDS[kind][0]
    for val in (["sha256:" + "0" * 64], {"d": 1}, 5):
        body: dict = {}
        node = body
        for k in path[:-1]:
            node = node.setdefault(k, {})
        node[path[-1]] = val
        (why,) = PT.output_field_problems(kind, body, {"sha256:" + "0" * 64})
        assert "is not the digest of a file" in why
    assert PT.check_call(["x"], ["x"], {}, None) and PT.check_call(["x"], {"a": 1}, [], 3)
