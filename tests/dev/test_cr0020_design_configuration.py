"""CR-0020 (owner 2026-12-16 12:27 UTC): a criterion about behaviour under a startup setting (run 35: "GET /health
answers on $PORT when PORT is set") is verified by a protected test that launches the candidate with that setting. The
design must declare the setting and give the criterion a tier 2 obligation naming it, or P07 and the design committer
refuse it with the reason (the design author is told in run), instead of the gap surfacing as failed builds."""
from __future__ import annotations

from asmh.sched import design_stage as DS


def _comp(**over):
    c = {"interfaces": [{"id": "IF-HEALTH", "kind": "API_OPERATION", "realises": ["R.AC1", "R.AC2"]},
                        {"id": "IF-INSTALL", "kind": "CLI_COMMAND", "realises": ["R.AC3"]}],
         "configuration": [{"name": "PORT", "channel": "ENV", "type": "integer", "default": "8080",
                            "criteria": ["R.AC2"], "sensitive": False}],
         "test_obligations": [{"id": "TO-HEALTH", "tier": 2, "interfaces": ["IF-HEALTH"], "criteria": ["R.AC1"]},
                              {"id": "TO-HEALTH-PORT", "tier": 2, "interfaces": ["IF-HEALTH"], "criteria": ["R.AC2"],
                               "launch_settings": ["PORT"]}]}
    c.update(over)
    return c


def test_a_declared_setting_with_an_obligation_that_launches_it_is_accepted():
    assert DS.configuration_problems(_comp()) == []
    assert DS.configuration_problems({"interfaces": [], "test_obligations": []}) == []     # no settings, no rule


def test_run35_shape_a_setting_criterion_whose_obligation_does_not_launch_it_is_refused():
    c = _comp()
    c["test_obligations"][1].pop("launch_settings")
    (why,) = DS.configuration_problems(c)
    assert "R.AC2" in why and "launch_settings names PORT" in why


def test_an_obligation_cannot_launch_with_an_undeclared_setting():
    c = _comp()
    c["test_obligations"][0]["launch_settings"] = ["DEBUG"]
    assert any("DEBUG" in p and "does not declare" in p for p in DS.configuration_problems(c))


def test_a_tier1_obligation_or_another_criterion_does_not_cover_the_setting():
    c = _comp()
    c["test_obligations"][1]["tier"] = 1
    assert DS.configuration_problems(c)
    c = _comp()
    c["test_obligations"][1]["criteria"] = ["R.AC1"]
    assert DS.configuration_problems(c)


def test_duplicate_settings_settings_without_criteria_and_cli_only_criteria_are_refused():
    c = _comp(configuration=[{"name": "PORT", "criteria": ["R.AC2"]}, {"name": "PORT", "criteria": ["R.AC2"]},
                             {"name": "MODE", "criteria": []}, {"name": "PREFIX", "criteria": ["R.AC3"]}])
    probs = " | ".join(DS.configuration_problems(c))
    assert "declares setting PORT twice" in probs and "MODE names no criterion" in probs
    assert "R.AC3 depends on startup setting PREFIX but only CLI_COMMAND" in probs
