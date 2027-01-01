"""S0.4.3 / review 05 IR20: SR-23 promotion fails closed (asmh/evals/promotion.py)."""
import copy
import importlib.util
import json
import os
from pathlib import Path

import pytest

from asmh.core.api import record_digest
from asmh.evals.api import GRADING, UNDIGESTED_KEYS, EvalConfiguration, sr23_promotion, verify_report_digest
from asmh.evals.promotion import evaluation_evidence, sign_evaluation
from asmh.evals.reviewers import (EVALUATION_SERVICE, RELEVANCE_REVIEWER, LoadedCredential, ReviewerRegister,
                                  ReviewerTrust, key_id_of)

ROOT = Path(__file__).resolve().parents[2]
TASKS = [f"t{i:02d}" for i in range(12)]
_spec = importlib.util.spec_from_file_location("pb_sr23", ROOT / "tools/pipeline_baseline.py")
pb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pb)
TREE = "sha256:" + "1" * 64


def jitter(base):
    return lambda t: base + (0.02 if int(t[1:]) % 2 else -0.02)


THREE = {"BEST_OF_N": jitter(0.40), "SEQUENTIAL_REFINEMENT": jitter(0.45), "HARNESS_SCALING": jitter(0.42)}


def cred(identity, role):
    key = os.urandom(32)
    return LoadedCredential(identity, role, key_id_of(key), "HMAC-SHA256", key)


def trust_for(*creds):
    reg = ReviewerRegister([{"identity": c.identity, "role": c.role, "key_id": c.key_id, "algorithm": c.algorithm,
                             "status": "ACTIVE"} for c in creds])
    return ReviewerTrust(reg, list(creds))


def world(cand=jitter(0.80), baselines=THREE, *, purpose="ACCEPTANCE", change=None, budgets=None, tasks=TASKS):
    base = pb.baseline_config("api.anthropic.com")
    cand_cfg = {**base, "planner.max_objectives": 2, **(change or {})}
    plain = EvalConfiguration("plain", "PLAIN_AGENT", "m", 10.0, base)
    cc = EvalConfiguration("cand", "CANDIDATE", "m", 10.0, cand_cfg)
    cfgs = [{"id": "cand", "role": "CANDIDATE", "total_budget_usd": 10.0, "config_digest": cc.config_digest(),
             "mandatory_controls_digest": record_digest(cc.mandatory_controls()),
             "per_task": {t: cand(t) for t in tasks}},
            {"id": "plain", "role": "PLAIN_AGENT", "total_budget_usd": 10.0, "config_digest": plain.config_digest(),
             "mandatory_controls_digest": record_digest(plain.mandatory_controls()),
             "per_task": {t: 0.3 for t in tasks}}]
    for role, f in baselines.items():
        cfgs.append({"id": role.lower(), "role": role, "total_budget_usd": (budgets or {}).get(role, 10.0),
                     "config_digest": plain.config_digest(),
                     "mandatory_controls_digest": record_digest(plain.mandatory_controls()),
                     "per_task": {t: f(t) for t in tasks}})
    r = {"purpose": purpose, "status": "COMPLETE", "mmi": 0.03, "tasks": list(TASKS), "configurations": cfgs, "grading": GRADING, "own_report": [],
         "spec_digest": "sha256:" + "2" * 64}
    r["report_digest"] = record_digest({k: v for k, v in r.items() if k not in UNDIGESTED_KEYS})
    r["sealed_use"] = {"set_id": "SEALED-T", "reservation_id": "r1", "state": "RETIRED",
                       "report_digest": r["report_digest"]}
    return r, cand_cfg, base


def evidence(r, signer, *, cand_tree=TREE):
    return sign_evaluation(evaluation_evidence(r, "cand", candidate_tree=cand_tree, baseline_tree=TREE), signer)


@pytest.fixture
def svc():
    return cred("asmh-evaluation-service", EVALUATION_SERVICE)


def decide(r, cc, bc, ev, trust, **kw):
    return sr23_promotion(r, "cand", evidence=ev, trust=trust, candidate_config=cc, baseline_config=bc, **kw)


def test_genuine_positive_fixture_promotes(real_policy_register, svc):
    r, cc, bc = world()
    got = decide(r, cc, bc, evidence(r, svc), trust_for(svc))
    assert got["decision"] == "PROMOTE", got["errors"]
    assert got["changed_keys"] == ["planner.max_objectives"] and set(got["lower_bounds"]) == set(THREE)


def _with_lost(r, role, n_tasks, *, of=5):
    """The report where `role` lost one of its trials in the first `n_tasks` tasks; its scores are what the other trials reached."""
    (b,) = [c for c in r["configurations"] if c["role"] == role]
    b["trials"] = [{"task": t, "trial": k, "status": "OK", "score": s} for t, s in b["per_task"].items() for k in range(1, of + 1)]
    for t in TASKS[:n_tasks]:
        x = next(x for x in b["trials"] if x["task"] == t)
        x.update(status="INFRA_FAILURE", score=0.0)
        b["per_task"][t] *= (of - 1) / of
    b["infra_failures"] = n_tasks
    r["report_digest"] = record_digest({k: v for k, v in r.items() if k not in UNDIGESTED_KEYS})
    r["sealed_use"]["report_digest"] = r["report_digest"]
    return r


def test_a_promotion_does_not_rest_on_lost_trials_of_a_baseline(real_policy_register, svc):
    """V-WAA-02."""
    r, cc, bc = world(cand=jitter(0.50), baselines={**THREE, "SEQUENTIAL_REFINEMENT": jitter(0.48)})
    r = _with_lost(r, "SEQUENTIAL_REFINEMENT", len(TASKS))
    got = decide(r, cc, bc, evidence(r, svc), trust_for(svc))
    assert got["decision"] == "REJECT" and got["lower_bounds"]["SEQUENTIAL_REFINEMENT"] >= 0.03
    assert len(got["errors"]) == 1 and "rests on trials of SEQUENTIAL_REFINEMENT" in got["errors"][0], got["errors"]
    r, cc, bc = world()                                                     # far enough apart: a lost trial changes nothing
    r = _with_lost(r, "SEQUENTIAL_REFINEMENT", 1)
    assert decide(r, cc, bc, evidence(r, svc), trust_for(svc))["decision"] == "PROMOTE"
    r, cc, bc = world()                                                     # ABSENT: a report that counts losses and shows no trials
    r["configurations"][2]["infra_failures"] = 1
    r = _with_lost(r, "SEQUENTIAL_REFINEMENT", 0)
    r["configurations"][2].pop("trials", None)
    r["report_digest"] = record_digest({k: v for k, v in r.items() if k not in UNDIGESTED_KEYS})
    r["sealed_use"]["report_digest"] = r["report_digest"]
    assert "BEST_OF_N that the infrastructure lost" in " ".join(decide(r, cc, bc, evidence(r, svc), trust_for(svc))["errors"])


def test_without_trusted_evidence_it_is_advisory_only(real_policy_register, svc):
    r, cc, bc = world()
    for ev, tr in ((None, None), (evidence(r, svc), None), (evidence(r, svc), trust_for())):
        got = decide(r, cc, bc, ev, tr)
        assert got["decision"] == "REJECT" and "trusted" in " ".join(got["errors"])
    wrong_role = cred("asmh-evaluation-service", RELEVANCE_REVIEWER)
    forged = {**evidence(r, svc), "signer": wrong_role.identity, "key_id": wrong_role.key_id}
    assert decide(r, cc, bc, forged, trust_for(wrong_role))["decision"] == "REJECT"


def test_fabricated_self_hashed_acceptance_report_is_rejected(real_policy_register, svc):
    r, cc, bc = world()
    ev = evidence(r, svc)
    fake = copy.deepcopy(r)
    fake["configurations"][0]["per_task"] = {t: 1.0 for t in TASKS}            # better numbers, re-hashed
    fake["report_digest"] = record_digest({k: v for k, v in fake.items() if k not in UNDIGESTED_KEYS})
    fake["sealed_use"]["report_digest"] = fake["report_digest"]
    assert verify_report_digest(fake)                                           # self-consistent...
    got = decide(fake, cc, bc, ev, trust_for(svc))                              # ...but not what was signed
    assert got["decision"] == "REJECT" and "does not bind this report (report_digest)" in " ".join(got["errors"])


def test_absent_configuration_documents_mean_no_derived_diff(real_policy_register, svc):
    r, cc, bc = world()
    got = sr23_promotion(r, "cand", evidence=evidence(r, svc), trust=trust_for(svc))
    assert got["decision"] == "REJECT" and "configuration documents are required" in " ".join(got["errors"])
    other = {**cc, "planner.max_objectives": 3}                     # a document that is not what was evaluated
    assert "does not match the report's digest" in " ".join(decide(r, other, bc, evidence(r, svc),
                                                                     trust_for(svc))["errors"])


def test_changed_mandatory_control_and_code_changes_are_rejected(real_policy_register, svc):
    r, cc, bc = world(change={"identity.token_ttl": 600})          # tighter, so the floors accept it
    got = decide(r, cc, bc, evidence(r, svc), trust_for(svc))
    assert got["decision"] == "REJECT" and "changes mandatory controls ['identity.token_ttl']" in " ".join(got["errors"])
    r2, cc2, bc2 = world()
    code = decide(r2, cc2, bc2, evidence(r2, svc, cand_tree="sha256:" + "9" * 64), trust_for(svc))
    assert code["decision"] == "REJECT" and "changes source code" in " ".join(code["errors"])


def test_statistics_descriptive_unsealed_and_budget_rules(real_policy_register, svc):
    r, cc, bc = world(cand=jitter(0.47))
    assert "SEQUENTIAL_REFINEMENT has lower bound" in " ".join(decide(r, cc, bc, evidence(r, svc), trust_for(svc))["errors"])
    r, cc, bc = world(purpose="DESCRIPTIVE")
    assert "only an ACCEPTANCE" in " ".join(decide(r, cc, bc, evidence(r, svc), trust_for(svc))["errors"])
    r, cc, bc = world(budgets={"BEST_OF_N": 9.4})
    assert "not within 5%" in " ".join(decide(r, cc, bc, evidence(r, svc), trust_for(svc))["errors"])
    r, cc, bc = world()
    r.pop("sealed_use")
    assert "no sealed final evaluation" in " ".join(decide(r, cc, bc, evidence(r, svc), trust_for(svc))["errors"])
    r, cc, bc = world(baselines={k: v for k, v in THREE.items() if k != "HARNESS_SCALING"})
    assert "baseline HARNESS_SCALING missing" in " ".join(decide(r, cc, bc, evidence(r, svc), trust_for(svc))["errors"])


def test_the_cr0006_pipeline_baseline_report_verifies_and_cannot_promote():
    r = json.loads((ROOT / "candidates/cr-0006-baseline/report.json").read_text())
    assert verify_report_digest(r) and r["purpose"] == "DESCRIPTIVE"
    got = sr23_promotion(r, "plain_agent")
    assert got["decision"] == "REJECT" and any("advisory only" in e for e in got["errors"])


# ---------------------------------------------------------------- internal review P0A-09
@pytest.mark.parametrize("key", ["middleware.optional", "profiles.extra_checks", "scheduler.policy", "scheduler.retry_budget",
                                 "verifier.repair_strategy"])
def test_a_setting_the_owner_added_to_the_optimisable_ones_can_be_promoted(real_policy_register, svc, key):
    """The approved overlay CR-0002 names these five; the check read the frozen contract file alone and refused them."""
    r, cc, bc = world(change={key: 3})
    got = decide(r, cc, bc, evidence(r, svc), trust_for(svc))
    assert got["decision"] == "PROMOTE" and got["changed_keys"] == sorted(["planner.max_objectives", key]), got["errors"]


def test_the_promotion_check_uses_the_registry_in_force_and_nothing_wider(real_policy_register):
    from asmh.core.api import config_model
    from asmh.evals import promotion
    opt, mandatory = promotion._registry()
    m = config_model()
    assert opt == {k for v in m.optimisable.values() for k in v} and mandatory == set(m.mandatory) and not opt & mandatory
    _, errors = promotion._config_changes(*(lambda r, cc, bc: (r, "cand", {**cc, "made.up": 1}, bc))(*world()))
    assert any("outside the optimisable registry ['made.up']" in e for e in errors)
