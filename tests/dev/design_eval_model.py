"""S2.4.1, S2.4.2: the phase 2 design evaluation set with a REAL model as the designer. Not collected by default, and never run by the
implementation: a paid run needs the owner's budget and goes through whatever gateway its caller composes.

    ASMH_DESIGN_EVAL_COMPLETE=<module>:<factory> ASMH_DESIGN_EVAL_OUT=<folder> [ASMH_DESIGN_EVAL_CASES=id,id] \\
        .venv/bin/python -m pytest -q -s -p no:cacheprovider tests/dev/design_eval_model.py

``<factory>()`` returns ``complete(prompt: str) -> str``, one model call; at most 3 for a case's design and 3 for its plan. The factory
is where the budget, the routing and the usage records belong. The observations and the report are written to the folder and can be
scored again without a model: ``python -m asmh.arch.design_eval score evals/design/phase2-dev <folder>/observations.json``.
With ASMH_DESIGN_EVAL_CASES the report covers fewer cases than the set and therefore does not pass."""
from __future__ import annotations

import importlib
import json
import os
from pathlib import Path

from asmh.arch.design_eval import load_set, score_set
from tests.dev.design_eval_world import SET, ModelDesigner, run_case


def test_the_set_with_the_configured_model(tmp_path, base_registry):
    module, _, name = os.environ["ASMH_DESIGN_EVAL_COMPLETE"].partition(":")
    complete = getattr(importlib.import_module(module), name)()
    out = Path(os.environ["ASMH_DESIGN_EVAL_OUT"])
    out.mkdir(parents=True, exist_ok=True)
    eval_set = load_set(SET)
    chosen = [c for c in os.environ.get("ASMH_DESIGN_EVAL_CASES", "").split(",") if c] or sorted(eval_set["cases"])
    seen = []
    for cid in chosen:                                   # kept after every case: a stopped run loses no paid answer
        seen.append(run_case(eval_set["cases"][cid], ModelDesigner(complete), tmp_path / cid, base_registry))
        (out / "observations.json").write_text(json.dumps(seen, indent=1))
    report = score_set(eval_set, seen)
    (out / "report.json").write_text(json.dumps(report, indent=1))
    print(json.dumps(report["metrics"], indent=1))
    assert report["passed"], json.dumps(report["cases"], indent=1)
