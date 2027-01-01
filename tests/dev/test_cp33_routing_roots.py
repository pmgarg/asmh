"""CR-0069 clause 2 (FR-MR-01): every model call of an evaluation or paid trial goes through routed admission. The trial
binds `routing=` (the routing table), never a fixed `model=` port, which stays a development double for $0 component
tests. Composition roots covered here:

* the composition of the paid trial, the evaluation trial and the E05 $0 run: test_integration_flow.PiRuntime, the
  Pi runtime those three compose through (pi=True); its PiTrial.bind call binds routing= and no model=;
* the production refusal: an evaluation PiTrial (asmh.adapters.trial, evaluation=True, as asmh/evals and
  tools/qualify_slice.py construct it) refuses a fixed model= port before anything is bound.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from tests.dev.test_runtime_boundary import FakeVm, VmBackend, _trial

ROOT = Path(__file__).resolve().parents[2]
# the paid trial, the evaluation trial and the E05 $0 run (tests/dev/kvm_eval_trial.py test 7 drives e05_sdlc)
TRIAL_ROOTS = ("tests/dev/kvm_real_model_trial.py", "tests/dev/kvm_eval_trial.py", "tests/dev/e05_sdlc.py")


def _tree(rel: str) -> ast.Module:
    return ast.parse((ROOT / rel).read_text("utf-8"))


def _bind_calls_of_pi_runtime() -> list[ast.Call]:
    cls = next(n for n in ast.walk(_tree("tests/dev/test_integration_flow.py"))
               if isinstance(n, ast.ClassDef) and n.name == "PiRuntime")
    return [c for c in ast.walk(cls) if isinstance(c, ast.Call) and ast.unparse(c.func) == "self.trial.bind"]


def test_the_pi_runtime_of_every_trial_binds_the_routing_table_never_a_fixed_model_port():
    calls = _bind_calls_of_pi_runtime()
    assert len(calls) == 1, [ast.unparse(c) for c in calls]
    kws = {k.arg for k in calls[0].keywords}
    assert "routing" in kws and "model" not in kws, sorted(k for k in kws if k)


@pytest.mark.parametrize("rel", TRIAL_ROOTS)
def test_the_paid_evaluation_and_e05_compositions_run_on_the_pi_runtime(rel):
    """Each composes its plane with pi=True (keyword or plane dict), so its runs take PiRuntime's routed model port,
    and none binds a PiTrial itself."""
    tree = _tree(rel)
    pi = [k.value for c in ast.walk(tree) if isinstance(c, ast.Call) for k in c.keywords if k.arg == "pi"]
    pi += [v for d in ast.walk(tree) if isinstance(d, ast.Dict)
           for k, v in zip(d.keys, d.values) if isinstance(k, ast.Constant) and k.value == "pi"]
    assert pi and all(isinstance(v, ast.Constant) and v.value is True for v in pi), [ast.unparse(v) for v in pi]
    binds = [ast.unparse(c) for c in ast.walk(tree) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
             and c.func.attr == "bind" and any(k.arg in ("model", "routing") for k in c.keywords)]
    assert binds == []


def _bind_kwargs():
    return {"model_gateway_for": lambda task: None, "run_identity": object(), "policy_bundle": lambda rid: None,
            "profile_document": {}, "gateway_allows": lambda dc: True, "state_dirs": ()}


def test_an_evaluation_trial_refuses_a_fixed_model_port(tmp_path):
    t = _trial(tmp_path / "e", evaluation=True, runtime=FakeVm(), sandbox_backend=VmBackend)
    with pytest.raises(PolicyDenied, match="bind routing=, never a fixed model="):
        t.bind(None, model=lambda task: ("m", "p"), **_bind_kwargs())  # AT-FR-MR-01: NEGATIVE evaluation-trial-refuses-a-fixed-model-port


def test_no_trial_binds_both_or_neither_port(tmp_path):
    from asmh.core.interfaces import ValidationError
    t = _trial(tmp_path / "d", runtime=FakeVm(), sandbox_backend=VmBackend)
    with pytest.raises(ValidationError, match="exactly one of model="):
        t.bind(None, **_bind_kwargs())
    with pytest.raises(ValidationError, match="exactly one of model="):
        t.bind(None, model=lambda task: ("m", "p"), routing={}, **_bind_kwargs())
