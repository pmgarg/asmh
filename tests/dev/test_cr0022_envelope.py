"""CR-0022 (owner card 2026-12-17 02:17 UTC, controller view of the candidate's disk), A's part of the proposal path.

The frozen proposal envelope would refuse a protected test's `disk` expectation before D's overlay (the protected
store's validate_protected_test) ever saw it, as it did CR-0020's `launch`. Only `launch` and `disk` are set aside for
D's committer; any other unknown field is still a schema refusal."""
import copy

import pytest

from asmh.core.api import thaw

from tests.dev.test_proposals import wd  # noqa: F401  (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401  (fixtures)
from tests.dev.test_integration_flow import evidence, store  # noqa: F401  (fixtures)
from tests.dev.test_verify_service import needs_grader


def test_the_envelope_sets_aside_the_disk_expectation_for_d_and_nothing_else(wd):  # noqa: F811
    from tests.dev.test_design_stage import example
    from tests.dev.test_proposals import errors, live_run, pipeline, proposal
    run = live_run(wd)
    p = pipeline(wd)
    test = copy.deepcopy(example("artifacts", "protected-test"))
    disk = {"scope": "working_directory", "start": "empty", "created": [], "changed": [], "removed": []}
    with_disk = dict(test, mode="BLACK_BOX", disk=disk)
    assert not errors(p.accept(run, proposal(run, "protected_test.submit", {"test": with_disk}))).startswith("schema:")
    both = dict(with_disk, launch={"settings": {"PORT": "18081"}})
    assert not errors(p.accept(run, proposal(run, "protected_test.submit", {"test": both}))).startswith("schema:")
    assert errors(p.accept(run, proposal(run, "protected_test.submit", {"test": dict(test, disks=disk)}))).startswith("schema:")


@pytest.mark.parametrize("effect, why", [
    ("no new files in the working directory", ("disk", "side_effects")),
    # checkpoint 19 review CP19-03 (D cp65): an effect not scoped to the candidate's working directory (here: no
    # location at all) is a capability gap, never a disk check of the working directory
    # (said for certain, V-P1B-03; by its words alone it goes back to the design's author, see the next test)
    ("BROAD_PERSISTENCE: no new files", ("no verification route can observe",))], ids=["working-directory", "unscoped"])
def test_run43_shape_a_black_box_test_for_a_side_effect_obligation_is_refused_when_written(store, evidence, effect, why):  # noqa: F811
    """Runs 40, 41, 43: a BLACK_BOX test was admitted (and reported PASS) for an obligation whose contract declares
    side effects on the candidate's disk, because A never composed D's compilation_of port. Composed now: the scripted
    trial's design declares expected.side_effects. An effect no route can observe gets no test job at all; else every TEST_AUTHORING
    submit without a CR-0022 `disk` expectation is refused in run naming the missing capability, so no such PASS can be recorded."""
    from tests.dev import test_integration_flow as IF

    def design(p, t):
        comp = IF.compilation(p, kind="API_OPERATION")
        comp["test_obligations"] = [_with_effect(o, effect) for o in comp["test_obligations"]]
        return [("design_compilation.submit", "artifact", {"compilation": comp})] * 2     # CR-0090: told once, then taken as it is

    p, rec, op, agents = IF.trial(store, script={**IF.TRIAL_SCRIPT, "DESIGN": design}, evidence=evidence, rounds=25)       # without evidence no research ends
    refused = [e for k, kind, st, e in agents.acks if kind == "protected_test.submit" and st == "REJECTED"]
    # the design compiler carries the declared effect into every tier 2 obligation; its own tier 1 unit obligation has none
    (d,) = p.listing("record:design_compilation")
    obs = d.data["content"]["test_obligations"]
    free = [o for o in obs if not (o["contract"].get("expected") or {}).get("side_effects")]
    assert len(obs) > len(free) and all(o["tier"] == 1 for o in free)
    if why[0] == "disk":
        assert refused and all(any(w in str(e) for w in why) for e in refused), agents.acks
    else:                                               # no route at all: no author run is paid for a test that could only be refused
        # the orders that remain are for the design compiler's own tier 1 obligations, which declare no effect
        assert not refused and {thaw(t.data)["test_order"]["obligation_id"] for t in p.tasks("VERIFICATION_JOB") if t.data.get("test_order")} <= {
            o["id"] for o in free}, agents.acks
        assert p.listing("record:verifier_capability_gap"), rec.blockers
    assert len([1 for _k, kind, st, _ in agents.acks if kind == "protected_test.submit" and st == "ACCEPTED"]) <= len(free)
    assert rec.outcome != "DONE"


def _with_effect(o, *effects):
    """The obligation of a served operation with these side effects; the one of the shipped scripts is a journey's and has none."""
    return o if o["contract"]["trigger"]["kind"] == "CLI" else dict(o, contract=dict(o["contract"], expected={**(o["contract"].get("expected") or {}), "side_effects": list(effects)}))


@needs_grader
def test_a_design_whose_effect_is_open_is_corrected_in_the_same_run_and_the_owner_is_not_asked(store, evidence, base_registry, tmp_path):  # noqa: F811
    """V-P1B-03: the author is refused with the words to use, says "none", and the trial ends DONE without a capability gap."""
    from tests.dev import test_integration_flow as IF

    def design(p, t):
        comp = IF._trial_design(p, t)[-1][2]["compilation"]                          # phase 2 designs one interface per operation
        return [("design_compilation.submit", "artifact", {"compilation": {**comp, "test_obligations": [
            _with_effect(o, effect) for o in comp["test_obligations"]]}}) for effect in ("no new files", "none")]

    p, rec, op, agents = IF.trial(store, script={**IF.TRIAL_SCRIPT, "DESIGN": design}, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                                  policy_registry=base_registry)
    designs = [(st, str(e)) for k, kind, st, e in agents.acks if kind == "design_compilation.submit"]
    assert [st for st, _ in designs] == ["REJECTED", "ACCEPTED"] and "creates PATH in the working directory" in designs[0][1], designs
    assert not p.listing("record:verifier_capability_gap") and rec.outcome == "DONE", (rec.outcome, rec.blockers)
