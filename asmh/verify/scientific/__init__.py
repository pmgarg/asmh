"""C13 scientific-reproduction verification profile (phase 5: S5.2.4, S5.3.4, S5.3.5, S5.4.2; LLD C13.11, C13.17, C13.18; P21 section 3.4).

rules.py    the trusted rules: contract freeze validation (SR-03), numeric comparison and computed verdict (SR-06), repairs (SR-20)
rubric.py   the hierarchical rubric of a replay: its form, the one that follows from a contract, its scoring
numeric.py  one metric of one frozen contract: from what the runs showed to the K5 comparison, and the verdict of a record
package.py  the clean package of a submission, one isolated run of it, and what that run left
runtime.py  the runtime checks of a candidate before its replay
failures.py the diagnosis of a failed candidate: what may be repaired, and what only runs again
replay.py   the clean replay, its record and the expert review

Other modules reach this package as `asmh.verify.api.scientific`. Every service refuses while the runtime phase is below 5.
"""
from __future__ import annotations

from asmh.core.api import record_digest
from asmh.verify.scientific.failures import diagnose
from asmh.verify.scientific.package import DATASETS, OUTPUT_RULES, Dataset, clean_package, run_once
from asmh.verify.scientific.phase import PHASE, require_phase
from asmh.verify.scientific.replay import ScientificReplays, reviewed_by
from asmh.verify.scientific.rubric import draft_rubric, rubric_problems
from asmh.verify.scientific.rules import (ALLOWED_LICENCES, aggregate, contract_targets, derive_replay, derive_reverify, numeric_pass,
                                          sr03_paper_contract, sr06_replay, sr20_repair, validate_before_freeze)
from asmh.verify.scientific.runtime import validate_runtime

__all__ = ["PHASE", "require_phase", "ALLOWED_LICENCES", "DATASETS", "Dataset", "OUTPUT_RULES", "ScientificReplays", "aggregate", "clean_package", "contract_targets", "derive_replay", "derive_reverify", "diagnose", "draft_rubric", "numeric_pass",
           "record_digest", "reviewed_by", "rubric_problems", "run_once", "sr03_paper_contract", "sr06_replay", "sr20_repair", "validate_before_freeze",
           "validate_runtime"]
