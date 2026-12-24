"""S2.7.4 (K06) on the composed verification plane, phase 2: the ABI_API analyzer qualifies on its seeded suite, its verdict on the
real installed libraries of target and merge tree goes through ``compat_analysis`` and ``interface_change``, and the merge check
the integration controller reads answers from the committed record.

TRUST ANCHORS: ``record:library_compat`` / ``record:analyzer_qualification`` as the verification controller committed them.
Probes: ABSENT (no analysis: not mergeable; no qualification: UNKNOWN), OLDER (a record made under another design contract is not
current), ALTERED (a changed projection is refused), FOREIGN PROJECT, an approval of an agent, phase 1 (no such check)."""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

import asmh.sched.phase2_compat as C
from asmh.core.api import Conflict, ReadView, SqliteStateStore, new_id
from asmh.sched.integration.githost import init_bare
from asmh.sched.integration.plane import verification_plane
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_controller import sh
from tests.dev.test_verification_plane import _ports

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_abi_analyzer as TAA  # noqa: E402
import test_testhost_product as TTH  # noqa: E402
from test_abi_analyzer import needs_images  # noqa: E402

QUINN, RITA = {"kind": "human", "id": "quinn"}, {"kind": "human", "id": "rita"}


class Lib:
    """A Git host whose main is the sample C++ library (or an empty product), and candidate branches from it."""

    def __init__(self, tmp: Path, empty=False):
        self.host = init_bare(tmp / "host.git")
        self.wc = tmp / "wc"
        TTH.snapshot(tmp / "seed")
        (tmp / "seed" / "repo").rename(self.wc)
        if empty:
            for f in ("build.sh", "install.sh", "include", "src", "tests"):
                sh(self.wc, "rm", "-q", "-r", f)
            (self.wc / "README").write_text("empty\n")
            self._commit("empty product")
        sh(self.wc, "remote", "add", "origin", str(self.host.repo))
        sh(self.wc, "push", "-q", "origin", "HEAD:refs/heads/main")
        self.n = 0

    def _commit(self, msg):
        sh(self.wc, "add", "-A")
        sh(self.wc, "commit", "-q", "-m", msg)
        return sh(self.wc, "rev-parse", "HEAD")

    def candidate(self, edits=(), files=None) -> dict:
        self.n += 1
        sh(self.wc, "fetch", "-q", "origin")
        sh(self.wc, "checkout", "-q", "-B", f"c{self.n}", "origin/main")
        for f, old, new in edits:
            text = (self.wc / f).read_text()
            assert text.count(old) == 1, (f, old)
            (self.wc / f).write_text(text.replace(old, new))
        for f, text in (files or {}).items():
            (self.wc / f).parent.mkdir(parents=True, exist_ok=True)
            (self.wc / f).write_text(text)
        sha = self._commit(f"candidate {self.n}")
        sh(self.wc, "push", "-q", "origin", f"c{self.n}")
        return {"tree": self.host.tree_of(sha), "target_revision": self.host.head("main"), "candidate": sha}

    def merge(self, c):
        sh(self.wc, "push", "-q", "origin", f"{c['candidate']}:refs/heads/main")


def design(p, version="1.0", policy="NEW_VERSION"):
    comp = IF.compilation(p)
    comp["interfaces"] = [dict(i, kind="LIBRARY_API", signature={"operation": "numlib"},
                               binding={"language": "CPP", "encoding": "BINARY"},
                               semantics=dict(i["semantics"], version=version, breaking_change_policy=policy, pure=True, state_effects=[]))
                          for i in comp["interfaces"]]
    p.eng.put_record("design_compilation", new_id("art"), {"project_id": p.prj, "content": comp}, project_id=p.prj,
                     actor={"id": "designer", "kind": "human"}, idempotency_key=new_id("evt"))
    return comp


@pytest.fixture
def plane(tmp_path, producer, verifier):  # noqa: F811
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "p.db")

    def make(empty=False, phase=2):
        p = IF.Platform(store, evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=phase)
        IF.to_implementation(p)
        design(p)
        lib = Lib(tmp_path / "lib", empty)
        pl = verification_plane(p.cp, p.prj, **_ports(p, ev, tmp_path, host=lib.host))
        m = TTH.manifest()
        m["checks"] = [dict(m["checks"][0], criteria=list(p.criteria()))]
        reg = pl.product.registry(p.prj)
        reg.attest_obligations(m["checks"], QUINN)
        reg.register(m, pl.product.requirements(p.prj), produced_by={"kind": "agent_role", "id": "builder"})
        return p, pl, lib
    yield make
    store.close()
    ev.close()


def tid(p):
    return p.tasks("IMPLEMENTATION")[0].entity_id


def validate(p, pl, c):
    s = pl.product.validate_merge_tree(p.prj, pl.integration.host, **c)
    ok, why, ref = pl.checks.product_validation(tid(p), c["tree"])
    return s, ok, why, ref


@needs_images
def test_the_abi_verdict_decides_the_merge_of_a_cpp_library(plane, tmp_path):
    p, pl, lib = plane()
    edits = {k: v[2] for k, v in TAA.CASES.items()}
    # the first analysed change: no recorded contract or declared API of the target, so an architect decides
    c1 = lib.candidate(edits["implementation_changed"])
    assert pl.checks.product_validation(tid(p), c1["tree"])[0] is False                         # ABSENT: nothing authorises
    s, ok, why, ref = validate(p, pl, c1)
    assert s.verdict == "PASS" and not ok and ref is None and "awaiting an architect" in why and why.code == "PV_NOT_PASS", why
    compat = pl.product.compat
    rid, rec = compat.record(p.prj, c1["tree"])
    assert rec["outcome"] == "UNKNOWN" and any("source compatibility unchecked" in x for x in rec["reasons"])
    assert rec["qualification"] and rec["analyses"][0]["tool"] == "libabigail-abidiff" and "checks" not in rec["manifest"]
    (apr,) = pl.product.awaiting_review(p.prj, s)                                                 # the worker waits for it
    with pytest.raises(Exception):
        p.grant(apr, {"kind": "agent_role", "id": "builder-1"})
    p.grant(apr, RITA)
    assert pl.product.awaiting_review(p.prj, s) == []
    assert pl.checks.product_validation(tid(p), c1["tree"])[0] is True
    lib.merge(c1)
    # an added function: compatible on both sides
    c2 = lib.candidate(edits["function_added"])
    _s, ok, why, ref = validate(p, pl, c2)
    assert ok and ref, why
    r2 = compat.record(p.prj, c2["tree"])[1]
    assert (r2["outcome"], r2["baseline"]) == ("PASS", rec["key"]) and r2["qualification"] == rec["qualification"]
    assert len(compat._records(p.prj, C.QUALIFICATION)) == 1                                      # qualified once
    lib.merge(c2)
    # a changed struct layout under the same interface version: refused, back to planning
    c3 = lib.candidate(edits["struct_layout_changed"])
    _s, ok, why, _r = validate(p, pl, c3)
    assert not ok and why.code == "PV_SESSION_FAILED" and "BREAKING" in why
    # the design raises the interface version: the older record is no longer current, the new one allows the change
    design(p, version="2.0")
    assert compat.record(p.prj, c3["tree"]) is None and compat.merge_check(p.prj, c3["tree"])[0] is False
    m = pl.product.registry(p.prj).current_problems(pl.product.requirements(p.prj))
    assert m == [], m
    _s, ok, why, _r = validate(p, pl, c3)
    r3 = compat.record(p.prj, c3["tree"])[1]
    assert ok and r3["outcome"] == "PASS" and "BREAKING" in next(iter(r3["verdicts"].values())), why
    # a foreign project sees nothing; an altered projection is refused
    assert compat._records("prj_01J0000000000000000000000Z", C.RECORD) == []
    db = sqlite3.connect(tmp_path / "p.db")
    from tests.dev.test_p2_product_defects import _row
    table, idc, col, eid, raw = _row(db, "record:library_compat")
    d = json.loads(raw)
    d["outcome"] = "PASS"
    d["reasons"] = ["forged"]
    db.execute(f"UPDATE {table} SET {col}=? WHERE {idc}=?", (json.dumps(d), eid))
    db.commit()
    db.close()
    with pytest.raises(Conflict):
        compat.merge_check(p.prj, c1["tree"])


@needs_images
def test_an_unqualified_analyzer_decides_nothing_and_a_greenfield_first_library_has_no_consumer(plane, monkeypatch):
    p, pl, lib = plane(empty=True)
    files = {str(f.relative_to(TTH.SAMPLE)): f.read_text() for f in TTH.SAMPLE.rglob("*") if f.is_file()}
    real = C.run_abi_qualification
    monkeypatch.setattr(C, "run_abi_qualification", lambda an, at: {**real(an, at, cases={
        k: v for k, v in _seeds().items() if k in ("function_added",)})})                         # one-sided suite: not qualified
    c1 = lib.candidate(files=files)
    _s, ok, why, _r = validate(p, pl, c1)
    r = pl.product.compat.record(p.prj, c1["tree"])[1]
    assert ok and r["outcome"] == "NO_EARLIER_LIBRARY", (why, r["reasons"])
    lib.merge(c1)
    c2 = lib.candidate(TAA.CASES["implementation_changed"][2])
    _s, ok, why, _r = validate(p, pl, c2)
    r = pl.product.compat.record(p.prj, c2["tree"])[1]
    assert not ok and r["outcome"] == "UNKNOWN" and r["analyses"] == [] and "not qualified" in r["reasons"][-1]


def _seeds():
    from asmh.verify.abi_qualification import CASES
    return CASES


def test_no_valid_design_decides_nothing(plane):
    p, pl, _lib = plane()
    assert len(pl.product.compat.interfaces(p.prj)) == 1
    p.eng.put_record("design_compilation", new_id("art"), {"project_id": p.prj, "content": {"interfaces": []}}, project_id=p.prj,
                     actor={"id": "designer", "kind": "human"}, idempotency_key=new_id("evt"))
    ok, why = pl.product.compat.merge_check(p.prj, "0" * 40)
    assert ok is False and "cannot be decided" in why


def test_phase_1_has_no_compatibility_check(plane):
    p, pl, _lib = plane(phase=1)
    assert pl.product.compat is None and C.SUBJECT not in p.cp.subject_binds
    assert pl.product.runtime_interfaces(p.prj) == []
    with p.store.read() as u:
        assert not list(ReadView(u).projections("record:library_compat"))
