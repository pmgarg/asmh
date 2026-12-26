"""Phase 2 exploration on CORRECT products that are not the sample product (FR-VR-34, FR-VR-38): forms with many fields, pages with
any name, paged lists, answers that are meant to change. Each class has its negative side: a real leak is still refused, real data
loss and real nondeterminism are still found. The products are small programs behind the same ``act()`` contract; the Docker tests
run the repository's sample product and a real C++ command."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore, ValidationError
from asmh.verify import journeys as J
from asmh.verify.explorer_job import ExplorationJob, input_problems, job_inputs
from tests.dev import test_integration_controller as TIC
from tests.dev import test_p2_product_defects as PD
from tests.dev import test_product_validation as TPV
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_worker import job, worker

sys.path.insert(0, str(Path(__file__).resolve().parent))

V1 = "1" * 40
NAMES = ("store", "tests", "code", "state", "journey", "examples", "defects", "source", "context", "check")


@pytest.fixture
def sq(tmp_path):
    s = SqliteStateStore(tmp_path / "p.db")
    yield s
    s.close()


def renamed(x, old, new):
    return json.loads(json.dumps(x).replace(f'"{old}"', f'"{new}"'))


def session(store, monkeypatch, *, spec=TPV.RPV.SAMPLE_PRODUCT, manifest=TPV.SIM_MANIFEST, act=None):
    """One session of the composed phase 2 service on the simulated product (``act``: wraps the product's own)."""
    def run(snapshot, m, packaged, extend=None):
        p = TPV.RPV.SimProduct(spec, set(), packaged=packaged)
        do = p.act if act is None else act(p.act)
        obs = J.validate(m, do)
        if extend is not None:
            extend(obs, do, m)
        return obs, J.derive_product_verdict(obs, m), TPV.SEP, "art:v1", []
    monkeypatch.setattr(PD, "sim", lambda *a, **k: run)
    p = PD.world(store)
    return PD.service(p, {}, manifest=manifest).validate(TPV.Snap(V1), "INCREMENT", PD.REQV, environment=PD.ENV)


# ------------------------------------------------------------------ P2B-02: a page name is the product's word, not an input field
@pytest.mark.parametrize("page", NAMES)
def test_a_page_may_have_any_name(page):
    s = job_inputs(renamed(TPV.SIM_MANIFEST, "expenses", page))
    s["page_views"] = {page: "expense"}
    assert page in s["pages"] and input_problems(s) == []
    r = ExplorationJob(TPV.RPV.SimProduct(TPV.RPV.SAMPLE_PRODUCT, set()).act, s).run()
    assert r["profile"] == "product_explorer"


def test_a_product_with_a_page_called_store_passes_its_session(sq, monkeypatch):
    s = session(sq, monkeypatch, spec=renamed(TPV.RPV.SAMPLE_PRODUCT, "expenses", "store"),
                manifest=renamed(TPV.SIM_MANIFEST, "expenses", "store"))
    assert s.verdict == "PASS", s.record["reasons"]


@pytest.mark.parametrize("leak", [
    {"pages": {"store": {"expected": ["add"]}}}, {"pages": {"store": [{"id": "add", "expected": 3}]}}, {"pages": {"store": "add"}},
    {"pages": ["store"]}, {"page_views": {"store": {"entity": "x", "examples": []}}}, {"page_views": {"store": ["code"]}},
    {"page_views": [{"tests": []}]}, {"tests": {}}, {"code": "x"}, {"store": {}},
    {"api": [{"name": "o", "required": [{"expected": 1}]}]}, {"api": [{"name": "o", "http": {"path": "/", "source": "x"}}]},
    {"api": [{"name": "o", "defects": []}]}, {"api": [{"name": "o", "kind": {"code": "def f(): ..."}}]}])
def test_a_real_leak_is_still_refused(leak):
    s = {"pages": {}, "page_views": {}, "api": [], "channels": ["API"], **leak}
    assert input_problems(s)
    with pytest.raises(ValidationError):
        ExplorationJob(lambda a: {}, s)


def test_a_refused_job_input_is_an_unverifiable_session_with_its_reason(sq, monkeypatch):
    from asmh.verify import phase2_product
    monkeypatch.setattr(phase2_product, "job_inputs", lambda m: dict(job_inputs(m), tests=[]))
    s = session(sq, monkeypatch)
    assert s.verdict == "UNVERIFIABLE" and any("job input refused" in r and "tests" in r for r in s.record["reasons"]), s.record["reasons"]


class Faulty:
    """A product validation that fails for one candidate and says "no manifest yet" for the others."""
    def __init__(self, bad, error):
        self.bad, self.error, self.asked = bad, error, []

    def runtime_interfaces(self, pid):
        return ["UI_VIEW"]

    def manifest_ready(self, pid):
        return True, ""

    def validate_merge_tree(self, pid, host, *, tree, target_revision, candidate):
        self.asked.append(candidate)
        if candidate == self.bad:
            raise self.error
        from asmh.core.api import Unavailable
        raise Unavailable("the environment is not known")


@pytest.mark.parametrize("error", [ValidationError("job input refused"), RuntimeError("the sandbox died")])
def test_one_merge_requests_error_does_not_take_the_turn_of_the_later_ones(tmp_path, monkeypatch, error):
    w = TIC.World(tmp_path)
    reqs = []
    for n, change in (("a", TIC.A), ("b", TIC.B)):
        t = TIC.task()
        c = w.repo.commit(n, change)
        reqs.append((w.request(t, c, n), c))
        w.facts.ok(t, c)
    reqs.sort()                                                                            # the order the worker drives them in
    wk = worker(w, job_of=job)
    wk.product = Faulty(reqs[0][1], error)
    passed = type("IV", (), {"outcome": "PASS", "run_outcome": "PASS", "record": {"tree": "t", "target_revision": w.repo.host.head("main")}})
    for mr, _c in reqs:                                       # both merge trees are verified: only the product session is left
        w.ctl.requests[mr].integration = passed()
    if isinstance(error, ValidationError):
        out = wk.work(TIC.PRJ)
        assert [a["action"] for a in out] == ["WAITING", "WAITING"] and "job input refused" in out[0]["reason"], out
        assert wk._counted(out[0])                                                         # the wait bound asks the owner in the end
    else:
        with pytest.raises(RuntimeError, match="the sandbox died"):                       # an outage stays one, after everybody's turn
            wk.work(TIC.PRJ)
    assert wk.product.asked == [c for _mr, c in reqs]
