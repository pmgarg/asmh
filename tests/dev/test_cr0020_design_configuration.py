"""CR-0020 (owner 2026-12-16 12:27 UTC): a criterion about behaviour under a startup setting (run 35: "GET /health
answers on $PORT when PORT is set") is verified by a protected test that launches the candidate with that setting. The
design must declare the setting and give the criterion a tier 2 obligation naming it, or P07 and the design committer
refuse it with the reason (the design author is told in run), instead of the gap surfacing as failed builds."""
from __future__ import annotations

from asmh.sched import design_stage as DS
from tests.dev.test_design_stage import World, preds
from tests.dev.test_proposals import wd  # noqa: F401
from tests.dev.test_design_stage import _no_request_in_these_fixtures  # noqa: F401  (autouse: no accepted request here; CR-0021 gates are tested in test_run41_approved_coverage)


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
def test_p07_refuses_a_design_whose_setting_criterion_has_no_launching_obligation():
    w = World()
    g = preds().design_coverage_complete
    (crit,) = list(w.crit)[:1] or [None]
    good = w.compilation()
    bad = dict(good, configuration=[{"name": "PORT", "channel": "ENV", "type": "integer", "default": "8080",
                                     "criteria": [crit], "sensitive": False}])
    rid, p = w.design(bad)
    ok, why = g(w.ctx())
    assert not ok and "CR-0020" in why and "PORT" in why
    obls = [dict(o, launch_settings=["PORT"]) for o in good["test_obligations"]]
    w.design(dict(bad, test_obligations=obls), rid=rid, version=p.version)
    w.sign_methods()
    assert g(w.ctx())[0]


def test_the_design_committer_accepts_a_declared_setting_and_refuses_one_no_obligation_launches(wd):  # noqa: F811
    """In run: the author is told the startup-setting criterion needs a launching obligation; once it has one, the
    compilation (with D's CR-0020 overlay) is stored and the plane's configuration_of port serves the declaration."""
    from tests.dev.test_proposals import compilation, errors, live_run, pipeline, proposal
    run = live_run(wd)
    p = pipeline(wd)
    good = compilation(wd.prj, wd)
    crit = good["test_obligations"][0]["criteria"][0]
    conf = [{"name": "PORT", "channel": "ENV", "type": "integer", "default": "8080", "criteria": [crit],
             "sensitive": False}]
    bad = dict(good, configuration=conf)
    assert "launch_settings names PORT" in errors(p.accept(run, proposal(run, "design_compilation.submit",
                                                                          {"compilation": bad})))
    ok = dict(bad, test_obligations=[dict(o, launch_settings=["PORT"], tier=2) if crit in o.get("criteria", []) else o
                                     for o in good["test_obligations"]])
    ack = p.accept(run, proposal(run, "design_compilation.submit", {"compilation": ok}))
    assert ack["status"] == "ACCEPTED", ack
    from types import SimpleNamespace
    from asmh.sched.composition import ControlPlane
    assert ControlPlane._configuration(SimpleNamespace(store=wd.store), wd.prj) == conf


def test_the_envelope_lets_only_the_cr0020_fields_through_to_the_overlay_checking_committers(wd):  # noqa: F811
    """The frozen proposal envelope would refuse `configuration`, `launch_settings` and a test's `launch` before any
    CR-0020 rule ran (found composing run 36). Only those fields are set aside for the committers, which validate them
    against D's overlay; any other unknown field is still a schema refusal."""
    import copy
    from tests.dev.test_design_stage import example
    from tests.dev.test_proposals import errors, live_run, pipeline, proposal
    run = live_run(wd)
    p = pipeline(wd)
    test = copy.deepcopy(example("artifacts", "protected-test"))
    launched = dict(test, mode="BLACK_BOX", launch={"settings": {"PORT": "18081"}})
    assert not errors(p.accept(run, proposal(run, "protected_test.submit", {"test": launched}))).startswith("schema:")
    assert errors(p.accept(run, proposal(run, "protected_test.submit", {"test": dict(test, foo=1)}))).startswith("schema:")


def test_criterion_text_names_settings_by_dollar_or_environment_variable_wording():
    refs = DS.criterion_setting_refs({
        "R.AC1": {"given": "PORT is set", "when": "GET /health on $PORT", "then": "HTTP 200"},
        "R.AC2": {"given": "the LOG_LEVEL environment variable is debug", "when": "x", "then": "y"},
        "R.AC3": {"given": "environment variable `DATA_DIR` names a directory", "when": "x", "then": "${CACHE_TTL} applies"},
        "R.AC4": {"given": "a missing parameter", "when": "GET /add?a=1", "then": "HTTP 400 and $5 costs nothing"}})
    assert refs == {"R.AC1": {"PORT"}, "R.AC2": {"LOG_LEVEL"}, "R.AC3": {"DATA_DIR", "CACHE_TTL"}}


def test_run36_a_criterion_naming_port_needs_a_declared_setting_before_p07_passes():
    """Run 36: the criterion said "$PORT when set", the design declared no configuration, and the PORT test passed on
    the default launch (vacuous). P07 now names the undeclared setting; declaring it (with a launching obligation)
    passes. Without a declaration that lists the criterion, a declaration of another setting does not help."""
    from tests.dev.test_design_stage import World, preds
    w = World()
    (crit,) = list(w.crit)[:1]
    w.patch("requirement", w.rid, acceptance_criteria=[{"id": c, "given": "the service runs", "when": "GET /health",
                                                         "then": "it answers on $PORT when PORT is set" if c == crit
                                                         else "it answers 200"} for c in w.crit])
    g = preds().design_coverage_complete
    good = w.compilation()
    rid, p = w.design(good)
    ok, why = g(w.ctx())
    assert not ok and f"criterion {crit} names startup setting PORT" in why
    with w.store.read() as u:
        from asmh.core.api import ReadView
        assert DS.setting_reference_problems(ReadView(u), w.prj, dict(good, configuration=[
            {"name": "PORT", "criteria": ["R.OTHER"]}]))
        assert DS.setting_reference_problems(ReadView(u), w.prj, dict(good, configuration=[
            {"name": "PORT", "criteria": [crit]}])) == []
