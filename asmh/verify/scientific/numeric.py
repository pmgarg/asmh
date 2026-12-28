"""Numeric tolerance comparison and computed reproduction verdict (S5.3.5; LLD C13.17; FR-VR-24; SR-06, SR-00).

PHASE 5 SKELETON: every operation refuses (asmh/verify/_skeleton.py) while runtime phase < 5; then the gated
operations run the ported rules (rules.py). Build plan: candidates/skeletons/phase5/build-plan.md.

compare: mode ABS | REL | ABS_OR_REL (numpy.isclose style) | ABS_AND_REL; REL relative to |paper value|; stochastic
metrics aggregate over seeds_min runs (median or mean); NaN/Inf, overflow and convergence health checks.
derive_reproduction: tolerances, seeds and aggregation come from the FROZEN paper contract, never the replay record;
a contract target without a comparison -> NOT_REPRODUCED; no frozen contract -> never REPRODUCED; UNVERIFIABLE when the
replay did not run cleanly or a dataset is MISSING; REPRODUCED needs every mandatory leaf 1, every comparison pass,
R >= 0.9 and an expert ACCEPT or ACCEPT_WITH_LIMITATIONS; PARTIALLY_REPRODUCED needs every mandatory MODELING leaf
1, R >= 0.5 and expert acceptance. An agent-set verdict is rejected (SR-00). Port asmh_ref semantic.derive_replay,
sr06_replay; cases CX-5a/b/c.
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.verify._skeleton import gate
from asmh.verify.scientific.rules import contract_targets, derive_replay, numeric_pass

PHASE = 5
STORIES = ("S5.3.5",)
RECORDS = ("artifacts/scientific-replay-record.schema.json", "artifacts/paper-contract.schema.json")
RULES = "asmh.verify.scientific.rules"
OPERATIONS = ("compare", "derive_reproduction")


def compare(observed: float, *, metric: str, contract: Mapping[str, Any]) -> bool:
    """Pass flag of one deterministic comparison against the FROZEN contract's target for `metric` (rules.numeric_pass);
    a metric the contract does not name never passes. Gated: refuses below runtime phase 5."""
    gate(__name__, "compare", "S5.3.5", PHASE)
    tg = contract_targets(contract).get(metric) if contract.get("frozen") else None
    return tg is not None and numeric_pass(tg["paper_value"], observed, tg["mode"], tg["abs_tol"], tg["rel_tol"])


def derive_reproduction(record: Mapping[str, Any], *, contract: Mapping[str, Any]) -> Mapping[str, Any]:
    """Computed verdict, stage scores and pass flags of a replay record (SR-06, rules.derive_replay). The record's own
    verdict is ignored. Gated: refuses below runtime phase 5."""
    gate(__name__, "derive_reproduction", "S5.3.5", PHASE)
    return derive_replay(record, contract)
