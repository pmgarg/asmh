"""Checkpoint 16 CP16-06 (EXIT side): the trial conductor declares an evaluation project's protected inputs only from
authenticated records (C's asmh.context declare_protected_inputs_from_records), before any work, and the declaration
is frozen once the trial's authorization is committed. On main af97e7a the conductor took a caller-supplied collection
of material (`protected_inputs=lambda pid: (qa, grader)`) and declared whatever it was given. Synthetic keys and
synthetic held-out material only."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, thaw
from asmh.evals.conductor import Conductor
from tests.dev.test_integration_flow import store  # noqa: F401
from tests.dev.test_protected_inputs import Fixture, corpus_for


@pytest.fixture
def f(store):  # noqa: F811
    return Fixture(store)


def conductor(f, **kw):
    return Conductor(f.plat.cp, f.plat.prj, human=None, wait=lambda s: None, **kw)


def declared(f):
    p = f.plat.proj("record:protected_inputs", f.plat.prj)
    return None if p is None else (p.version, thaw(p.data))


def test_the_conductor_never_takes_caller_supplied_material():
    with pytest.raises(TypeError):
        Conductor(None, "prj_x", human=None, protected_inputs=lambda pid: (["criterion"], [b"body"]))


def test_the_conductor_declares_from_authenticated_records_before_any_work(f):
    c = conductor(f, protected_sources=f.sources())
    c._declare_protected_inputs()
    v, d = declared(f)
    assert v == 1 and d["format"] == "asmh-protected-inputs/3" and c.protected.digest == d["declaration_digest"]
    assert c.protected.grader_material and "assert c.get" not in str(d)        # material bound, never recorded
    conductor(f, protected_sources=f.sources())._declare_protected_inputs()    # a restart: the same, no new version
    assert declared(f)[0] == 1


@pytest.mark.parametrize("over, needle", [
    (lambda f: {"held_out": lambda t: {**f.corpus[t], "files": {"x.py": b"pass"}}}, "substituted"),
    (lambda f: {"held_out": lambda t: {"files": {}, "criteria": []}}, "empty corpus"),
    (lambda f: {"preregistration": {**f.prereg, "signature": "0" * 64}}, "signature|verif|trial preregistration"),
])
def test_the_conductor_refuses_unauthenticated_or_substituted_material(f, over, needle):
    with pytest.raises(PolicyDenied, match=needle):
        conductor(f, protected_sources=f.sources(**over(f)))._declare_protected_inputs()
    assert declared(f) is None


def test_the_declaration_is_frozen_once_the_trial_authorization_is_committed(f):
    from asmh.core.api import TRIAL_RUNNER
    conductor(f, protected_sources=f.sources())._declare_protected_inputs()
    f.plat.eng.put_record("trial_authorization", f.plat.prj, {"authorization": {"digest": "sha256:" + "1" * 64}},
                          project_id=f.plat.prj, actor=dict(TRIAL_RUNNER), idempotency_key="auth")
    other = corpus_for(f.tasks)
    for t in other:
        other[t]["files"]["step-2/test_more.py"] = b"def test_more():\n    assert True\n"
    f.corpus = other
    f.prereg = f.preregistration(other)
    f.auth = f.authorize(f.prereg)                       # the new preregistration's own authorization (CP17-05)
    with pytest.raises(PolicyDenied, match="frozen once the trial has started"):
        conductor(f, protected_sources=f.sources())._declare_protected_inputs()
    assert declared(f)[0] == 1
