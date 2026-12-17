"""CR-0017 (owner cards 2026-12-15 09:03/09:04 UTC) on the DEVELOPMENT QA stand-in (test_integration_flow.dev_qa_manifest).

Real-model run 11 (actions run 49481603027) had its stand-in manifest refused every round: the agents' design gave the
installer CLI state effects (K07 STATEFUL) and the specification had a prohibition (FR-VR-17). The stand-in now meets
D's unchanged registration rules with the CR-0017 mechanisms, and never decides the prohibition review itself.
"""
from asmh.verify.api import RequirementsView, RuntimeManifestRegistry
from tests.dev.test_integration_flow import dev_qa_manifest

CRIT = ("req_01J00000000000000000000001.AC1", "req_01J00000000000000000000001.AC2")
PR = "req_01J00000000000000000000001.PR1"


def interface(kind, operation, state_effects=(), pure=None):
    sem = {"operation": operation, "postconditions": ["x"], "errors": [], "state_effects": list(state_effects),
           "idempotent": True, "version": "1"}
    if pure is not None:
        sem["pure"] = pure
    return {"id": f"IF-{operation.upper().replace(' ', '-')}", "kind": kind, "semantics": sem}


READ_ONLY = (interface("API_OPERATION", "GET /add"), interface("API_OPERATION", "GET /health"))
INSTALLER = READ_ONLY + (interface("CLI_COMMAND", "install", ["writes TARGET/server.py"]),)


def problems(m, prohibitions=(), interfaces=READ_ONLY):
    req = RequirementsView(digest="sha256:" + "0" * 64, mandatory_criteria=CRIT, known_criteria=frozenset(CRIT),
                           mandatory_prohibitions=tuple(prohibitions), approved_interfaces=tuple(interfaces))
    reg = RuntimeManifestRegistry("prj_01J00000000000000000000001", lambda: "2026-12-15T09:40:00Z")
    errs, _ = reg.problems(m, req, attested=lambda o: True)
    return errs


def test_stateless_design_without_prohibitions_keeps_the_plain_manifest():
    m = dev_qa_manifest(CRIT, interfaces=READ_ONLY)
    assert problems(m) == []
    assert m["journeys"] == [] and m["profile"]["oracles"] == ["EXPECTED_OUTPUT"]
    assert not any(c["oracle"]["type"] == "JUDGED" for c in m["checks"])


def test_run_11_shape_was_refused_and_is_now_registrable():
    old = dev_qa_manifest(CRIT, interfaces=READ_ONLY)                   # what run 11's stand-in registered
    errs = problems(old, prohibitions=[PR], interfaces=INSTALLER)
    assert any("FR-VR-17" in e for e in errs) and any("STATE_MODEL" in e for e in errs), errs
    new = dev_qa_manifest(CRIT, prohibitions=[PR], interfaces=INSTALLER)
    assert problems(new, prohibitions=[PR], interfaces=INSTALLER) == []


def test_installer_state_is_exercised_by_a_declared_cli_command_then_restart_then_file():
    m = dev_qa_manifest(CRIT, interfaces=INSTALLER)
    assert "STATE_MODEL" in m["profile"]["oracles"]
    assert [c["name"] for c in m["interfaces"]["cli"]] == ["install"]
    [j] = m["journeys"]
    assert j["mandatory"] and [s["do"] for s in j["steps"]] == ["cli", "restart", "expect_stored"]
    assert j["steps"][0]["command"] == "install" and j["steps"][2]["file"]["path"] == "server.py"


def test_every_prohibition_is_a_critical_item_of_a_source_review_the_stand_in_never_decides():
    m = dev_qa_manifest(CRIT, prohibitions=[PR, "req_01J00000000000000000000002.PR1"])
    [rv] = [c for c in m["checks"] if c["oracle"]["type"] == "JUDGED"]
    assert rv["mandatory"] and rv["corroborate"] == [{"op": "source"}] and rv["actions"] == []
    assert sorted(i["prohibition"] for i in rv["oracle"]["checklist"]) == sorted([PR, "req_01J00000000000000000000002.PR1"])
    assert all(i["critical"] for i in rv["oracle"]["checklist"])
    assert "verdict" not in str(rv)                     # a human decides through the judged-review approval
    assert "JUDGED" in m["profile"]["oracles"]


def test_a_missing_prohibition_item_is_still_refused_by_d_rule():
    m = dev_qa_manifest(CRIT, prohibitions=[PR])
    errs = problems(m, prohibitions=[PR, "req_01J00000000000000000000003.PR2"])
    assert any("FR-VR-17" in e and "PR2" in e for e in errs), errs


def test_rm44_each_check_names_only_criteria_it_observes():
    """RM-44 (owner review of results resting on unsupported evidence, 2026-12-17): the API checks never name a
    criterion realised only through CLI_COMMAND interfaces, and the install journey names only those, so a passing API
    check is never signed evidence for an install criterion (runs 36/37) and the journey for nothing it never runs."""
    cli_crit = "req_01J00000000000000000000001.AC3"
    install = dict(interface("CLI_COMMAND", "install", ["writes TARGET/server.py"]), realises=[cli_crit])
    api = tuple(dict(i, realises=list(CRIT)) for i in READ_ONLY)
    m = dev_qa_manifest(CRIT + (cli_crit,), interfaces=api + (install,))
    assert all(set(c["criteria"]) == set(CRIT) for c in m["checks"]), m["checks"]
    [j] = m["journeys"]
    assert j["criteria"] == [cli_crit]
    plain = dev_qa_manifest(CRIT, interfaces=api)               # nothing CLI-only: the API checks name every criterion
    assert all(set(c["criteria"]) == set(CRIT) for c in plain["checks"]) and plain["journeys"] == []
