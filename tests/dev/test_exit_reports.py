"""S0.3.6 (FR-EV-04, FR-EV-07 mandatory control), S0.3.9 (FR-EV-13) exit reports; review findings IR02, IR05, IR06.
Builder tests (not protected acceptance tests)."""
import copy
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.api import (EvidenceRecord, check_exit_report, expected_obligations, metric_catalogue,
                            phase_exit_decision, template)

ROOT = pathlib.Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
CAND = "sha256:" + "ab" * 32


def test_metric_catalogue_covers_c17_2_and_si01():
    ids = {m["id"] for m in metric_catalogue()["metrics"]}
    assert {"business.cost_per_verified_project_usd", "cost.tokens_per_component", "cost.cache_efficiency",
            "cost.llm_invocations", "cost.retry_overhead", "agent.task_success",
            "multistep.cumulative_regression"} <= ids
    assert {"delivery.deployment_frequency", "delivery.lead_time_for_changes", "delivery.change_failure_rate",
            "delivery.failed_deployment_recovery_time", "delivery.deployment_rework_rate"} <= ids


def test_obligations_and_templates_in_sync_with_inventory():
    subprocess.run([sys.executable, str(ROOT / "tools/gen_exit_templates.py"), "--check"], check=True)
    inv = json.loads((ROOT / "implementation/baseline-inventory.json").read_text())
    for ph in range(9):
        e = expected_obligations(ph)
        reqs = [r for r in inv["requirements"] if int(r["phase"]) == ph]
        assert set(e.mandatory) == {r["req_id"] for r in reqs if r["mc"] == "Yes"}
        assert set(e.functional) == {r["req_id"] for r in reqs if r["mc"] != "Yes" and r["priority"] == "Must"}
        check_exit_report(template(ph))
    assert "FR-EV-01" in expected_obligations(0).mandatory and "FR-EV-03" in expected_obligations(0).functional


def t0():
    return template(0)


# ---------------------------------------------------------------- IR02 obligation completeness
def test_removing_a_mandatory_item_refused():
    t = t0()
    t["mandatory_acceptance"]["items"] = [i for i in t["mandatory_acceptance"]["items"] if i["id"] != "FR-EV-01"]
    with pytest.raises(PolicyDenied) as e:
        check_exit_report(t)
    assert any("missing obligations ['FR-EV-01']" in i for i in e.value.extensions["issues"])


def test_removing_every_item_with_pass_refused():
    t = t0()
    for s in ("mandatory_acceptance", "functional_acceptance"):
        t[s]["items"] = []
        t[s]["verdict"] = "PASS"
    with pytest.raises(PolicyDenied):
        check_exit_report(t)
    with pytest.raises(PolicyDenied):
        phase_exit_decision(t, CAND)


def test_moving_mandatory_item_to_functional_refused():
    t = t0()
    item = next(i for i in t["mandatory_acceptance"]["items"] if i["id"] == "FR-EV-01")
    t["mandatory_acceptance"]["items"].remove(item)
    t["functional_acceptance"]["items"].append(item)
    with pytest.raises(PolicyDenied) as e:
        check_exit_report(t)
    assert any("belong to another section ['FR-EV-01']" in i for i in e.value.extensions["issues"])


def test_duplicate_and_unknown_refused():
    t = t0()
    t["mandatory_acceptance"]["items"].append(copy.deepcopy(t["mandatory_acceptance"]["items"][0]))
    t["functional_acceptance"]["items"].append({"id": "FR-XX-99", "verdict": "PENDING", "evidence": []})
    with pytest.raises(PolicyDenied) as e:
        check_exit_report(t)
    issues = " ".join(e.value.extensions["issues"])
    assert "duplicate obligations" in issues and "unknown obligations ['FR-XX-99']" in issues


def test_phase_and_baseline_must_match():
    t = t0()
    t["phase"] = 1                                     # phase 0 items under phase 1
    with pytest.raises(PolicyDenied):
        check_exit_report(t)
    t = t0()
    t["baseline_version"] = "1.0.0-draft.5"
    with pytest.raises(PolicyDenied, match="refused"):
        check_exit_report(t)
    t = t0()
    t["phase"] = 9
    with pytest.raises(ValidationError):
        check_exit_report(t)


@pytest.mark.parametrize("removable", ["sandbox.network_default_deny", "FR-EV-01", "SEC-1", "audit"])
def test_mandatory_control_cannot_be_listed_removable(removable):
    t = t0()
    t["optimisation_target"]["removable_or_rework"] = [removable]
    with pytest.raises(PolicyDenied):
        check_exit_report(t)


def test_optimisable_capability_may_be_removable():
    t = t0()
    t["optimisation_target"]["removable_or_rework"] = ["best_of_n", "context_strategy"]
    check_exit_report(t)


def test_extra_fields_refused():
    t = t0()
    t["mandatory_acceptance"]["waiver"] = "owner said ok"
    with pytest.raises(ValidationError):
        check_exit_report(t)


# ---------------------------------------------------------------- S0.3.9 / IR05 claims
def comp(md, lo, hi, claimed, p_holm=0.01, n=12, q="ACCEPTANCE", lost=(0, 0), second=None):
    more = {} if lost is None else {"lost_trials": dict(zip(("candidate", "baseline"), lost))}
    if second:
        more["if_lost_passed"] = dict(zip(("mean_difference", "corrected_interval", "p_holm"), second))
    return {**more, "candidate": "asmh", "baseline": "bon", "mean_difference": md, "corrected_interval": [lo, hi],
            "p_value": p_holm, "p_holm": p_holm, "claimed": claimed, "n_tasks": n, "qualification": q}


@pytest.mark.parametrize("c,ok", [
    (comp(0.02, 0.005, 0.035, "BETTER"), False),          # inside the noise band
    (comp(0.02, 0.005, 0.035, "NO_DIFFERENCE"), True),
    (comp(0.06, 0.01, 0.11, "BETTER"), True),
    (comp(0.06, 0.01, 0.11, "BETTER", p_holm=1.0), False),       # interval and test disagree
    (comp(0.06, 0.01, 0.11, "INCONCLUSIVE", p_holm=1.0), True),
    (comp(0.06, 0.01, 0.11, "BETTER", n=1), False),              # one task: not qualified
    (comp(0.06, 0.01, 0.11, "NOT_QUALIFIED", n=1), True),
    (comp(0.06, 0.01, 0.11, "BETTER", q="DESCRIPTIVE"), False),
    # V-SBX-01: a difference that rests on lost trials
    (comp(0.06, 0.01, 0.11, "BETTER", lost=None), False),                                       # not said how many were lost
    (comp(0.06, 0.01, 0.11, "BETTER", lost=(0, 3)), False),                                     # lost, and no second analysis
    (comp(0.06, 0.01, 0.11, "BETTER", lost=(0, 3), second=(0.0, [-0.02, 0.02], 1.0)), False),
    (comp(0.06, 0.01, 0.11, "NOT_ESTABLISHED", lost=(0, 3), second=(0.0, [-0.02, 0.02], 1.0)), True),
    (comp(0.06, 0.01, 0.11, "BETTER", lost=(0, 3), second=(0.05, [0.01, 0.1], 0.02)), True),        # it holds all the same
    (comp(0.06, 0.01, 0.11, "NOT_ESTABLISHED", lost=(0, 3), second=(0.05, [0.01, 0.1], 0.02)), False),
    (comp(0.06, 0.01, 0.11, "BETTER", lost=(0, 3), second=(0.05, [0.01, 0.1], 0.2)), False),        # only the test disagrees
    (comp(0.06, 0.01, 0.11, "BETTER", lost=(0, 3), second=(0.09, [0.05, 0.1], 0.01)), False),       # larger than before: not that analysis
    (comp(0.06, 0.01, 0.11, "BETTER", lost=(0, 3), second=(0.06, [0.01, 0.11], 0.01)), False),      # V-QAA-05: the first figures copied
    (comp(-0.06, -0.11, -0.01, "WORSE", lost=(3, 0), second=(-0.06, [-0.11, -0.01], 0.01)), False),
    (comp(0.06, 0.01, 0.11, "BETTER", lost=(3, 0), second=(0.06, [0.01, 0.11], 0.01)), True),       # only the better side lost some: nothing moves
    (comp(0.06, 0.01, 0.11, "NOT_ESTABLISHED"), False),                                         # nothing was lost
    (comp(-0.06, -0.11, -0.01, "WORSE", lost=(3, 0), second=(0.0, [-0.02, 0.02], 1.0)), False),
    (comp(-0.06, -0.11, -0.01, "NOT_ESTABLISHED", lost=(3, 0), second=(0.0, [-0.02, 0.02], 1.0)), True),
    (comp(0.0, -0.02, 0.02, "NO_DIFFERENCE", lost=(0, 3)), True),
    (comp(0.0, -0.02, 0.02, "NO_DIFFERENCE", lost=None), True),
])
def test_claims_must_match_statistics(c, ok):
    t = t0()
    t["optimisation_target"]["statistics"]["comparisons"] = [c]
    if ok:
        check_exit_report(t)
    else:
        with pytest.raises(PolicyDenied):
            check_exit_report(t)


def test_a_loss_anywhere_in_the_family_asks_every_difference_for_its_second_analysis():
    """The p values are corrected together, so another comparison's lost trials can take a claim away too."""
    t = t0()
    t["optimisation_target"]["statistics"]["comparisons"] = [comp(0.06, 0.01, 0.11, "BETTER"), {**comp(0.0, -0.02, 0.02, "NO_DIFFERENCE", lost=(0, 1)), "baseline": "seq"}]
    with pytest.raises(PolicyDenied) as e:
        check_exit_report(t)
    assert any("asmh vs bon" in x and "if_lost_passed" in x for x in e.value.extensions["issues"])


@pytest.mark.parametrize("lost,rates", [((), {}), (("plain",), {}), (("asmh",), {}), (("plain",), {"plain": 0.0}), ((), {"asmh": 1.0}), (("seq",), {"asmh": 1.0})])
def test_the_exit_report_says_what_the_evaluation_report_says(lost, rates):
    """Composed: the runner's own comparisons, copied into an exit report, are accepted with the runner's verdict and with no other."""
    from tests.dev.test_eval_runner import EQUAL, TASKS, Table, run, spec
    rep = run(spec(purpose="ACCEPTANCE"), Table({**EQUAL, **rates}, infra={(c, t, 1) for c in lost for t in TASKS[:None if not rates else 1]}))
    for x in rep["comparisons"]:
        x = dict(x)
        said, ci = x.pop("verdict"), x.pop("corrected_interval")
        x.pop("mmi")
        for claimed in ("BETTER", "WORSE", "NOT_ESTABLISHED", "NO_DIFFERENCE", "INCONCLUSIVE"):
            t = t0()
            t["optimisation_target"]["statistics"]["comparisons"] = [
                {**{"lost_trials": {"candidate": 0, "baseline": 0}}, **x, "corrected_interval": [ci["low"], ci["high"]], "claimed": claimed}]
            t["optimisation_target"]["statistics"]["mmi"] = rep["mmi"]
            if claimed == said:
                check_exit_report(t)
            else:
                with pytest.raises(PolicyDenied) as e:
                    check_exit_report(t)
                assert all("statistics support" in p for p in e.value.extensions["issues"]), e.value.extensions["issues"]


# ---------------------------------------------------------------- IR06 trusted evidence
def passing(t):
    for s in ("mandatory_acceptance", "functional_acceptance"):
        t[s]["verdict"] = "PASS"
        for i in t[s]["items"]:
            i.update(verdict="PASS", evidence=[f"evd:{i['id']}"])
    return t


class Resolver:
    def __init__(self, **over):
        self.over = over

    def trusted_failures(self, obligation_id, candidate_digest):
        return [f"other:{obligation_id}"] if self.over.get(obligation_id, {}).get("failed_elsewhere") else []

    def resolve(self, ref):
        oid = ref.split(":", 1)[1]
        rec = dict(ref=ref, obligation_id=oid, candidate_digest=CAND, outcome="PASS",
                   verified_at=NOW - timedelta(days=1), verifier="independent-reviewer", trusted=True)
        rec.update(self.over.get(oid, {}))
        return None if rec.get("missing") else EvidenceRecord(**{k: v for k, v in rec.items() if k not in ("missing", "failed_elsewhere")})


def test_arbitrary_evidence_strings_are_unverifiable_without_resolver():
    d = phase_exit_decision(passing(t0()), CAND, resolver=None, now=NOW)
    assert d["status"] == "UNVERIFIABLE"


def test_trusted_evidence_meets_criteria():
    assert phase_exit_decision(passing(t0()), CAND, Resolver(), now=NOW)["status"] == "CRITERIA_MET"


@pytest.mark.parametrize("override,status", [
    ({"trusted": False}, "CRITERIA_NOT_MET"),
    ({"problems": ("CI check python: failure",)}, "CRITERIA_NOT_MET"),
    ({"failed_elsewhere": True}, "CRITERIA_NOT_MET"),
    ({"obligation_id": "FR-EV-02"}, "CRITERIA_NOT_MET"),
    ({"candidate_digest": "sha256:" + "cd" * 32}, "CRITERIA_NOT_MET"),
    ({"outcome": "FAIL"}, "CRITERIA_NOT_MET"),
    ({"verifier": "agent:builder"}, "CRITERIA_NOT_MET"),
    ({"verified_at": NOW - timedelta(days=60)}, "CRITERIA_NOT_MET"),
    ({"missing": True}, "UNVERIFIABLE"),
])
def test_bad_evidence_for_one_mandatory_item(override, status):
    d = phase_exit_decision(passing(t0()), CAND, Resolver(**{"FR-EV-01": override}), now=NOW)
    assert d["status"] == status


def test_pass_without_evidence_not_met():
    t = passing(t0())
    t["mandatory_acceptance"]["items"][0]["evidence"] = []
    assert phase_exit_decision(t, CAND, Resolver(), now=NOW)["status"] == "CRITERIA_NOT_MET"


def test_optimisation_failure_does_not_block_exit_criteria():
    t = passing(t0())
    t["optimisation_target"]["verdict"] = "FAIL"
    t["optimisation_target"]["statistics"]["comparisons"] = [comp(0.0, -0.02, 0.02, "NO_DIFFERENCE")]
    assert phase_exit_decision(t, CAND, Resolver(), now=NOW)["status"] == "CRITERIA_MET"
