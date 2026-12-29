"""CR-0131 (PROPOSED) on a composed plane that signs itself: the merges of a product that scripted agents built are signed with their exact integration
attempt and all evidence that the plane's own records hold mandatory (asmh.sched.integration.source_signing.own_records). With the verification controller as
a service of its own: test_release_with_service.py.

Real: the control plane, git, the sandbox, keys, evidence store, event log. STAND-INS: those of tests/dev/path_world.py (scripted agents and people, the data
profile and the deploy policy of the later phases) and version 4 of the trust policy (tests/dev/trust_v4.py); the plane's signer is a process of its own that
keeps version 3, so the statements are signed by the same signing service in this process, with keys of its own."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, record_digest, thaw
from asmh.release.statements import BuildRecords
from asmh.security.api import SignerKeyRegister, latest_statement, merge_chain
from asmh.sched.integration.source_signing import FIELDS
from tests.dev import deploy_case as D
from tests.dev import release_world as W
from tests.dev import trust_v4
from tests.dev.path_world import PathWorld
from tests.dev.test_verify_service import needs_grader


@needs_grader
def test_the_merges_of_a_built_product_are_signed_with_their_attempt_and_whole_evidence(tmp_path, monkeypatch, phase4_registry, phase6_data):
    monkeypatch.setattr(W, "TRUST", trust_v4.in_force(monkeypatch))
    monkeypatch.setattr(W, "SOURCE_URI", "https://git.example.test/acme/asmh-product")
    w = PathWorld(tmp_path / "world", policy_registry=phase4_registry, on_github=False)
    try:
        w.product()
        assert w.record.outcome == "DONE", (w.record.blockers, w.record.errors[-5:])
        w.releases()
        with w.p.store.read() as u:
            entries = sorted(((p.entity_id, thaw(p.data)) for p in u.projections.list("record:source_provenance")), key=lambda x: x[1]["at"])
            baseline = u.projections.get("record:project_trust", w.pid)
        assert entries and all(d["integration"]["attempt_id"] and d["task"] for _i, d in entries)
        rid, d = entries[0]
        claim = {**{k: d.get(k) for k in FIELDS}, "repository": d["repo"], "intent_state": "CONFIRMED", "log_record": {"id": rid, "digest": record_digest(d)}}
        for lie, words in (({"attempt_id": "art_01J00000000000000000000009"}, "no own integration attempt"), ({"commit": d["new"]}, "and the merge names")):
            with pytest.raises(PolicyDenied, match=words):
                w.path._sign_merge({**claim, "integration": {**d["integration"], **lie}})
        (tmp_path / "statement-keys").mkdir()
        keys = D.Signers(tmp_path / "statement-keys", W.TRUST)
        keys.ring.ensure(w.pid, D.CONTROLLER_ID)
        w.path.sources.records = records = BuildRecords(W.TRUST, SignerKeyRegister.from_records(keys.ring.records()), require_project_keys=True)
        w.path._signs_itself.signing = SimpleNamespace(sign=lambda who, payload, kind: keys.sign(payload, who=who, project=w.pid))
        said = w.path.sources.work()
        assert [x["action"] for x in said] == ["SOURCE_SIGNED"] * len(entries), said
        with w.p.store.read() as u:
            kept = [thaw(p.data)["envelope"] for p in u.projections.list("record:source_statement")]
        ask = dict(project_id=w.pid, branch="main", repository=W.SOURCE_URI)
        chain = merge_chain(kept, records, commit=entries[-1][1]["new"], baseline=entries[0][1]["old"] if baseline is None else thaw(baseline.data)["record"]["source_baseline"], **ask)
        for r in chain:
            shows = {(m["shows"].partition("#")[0], m["on"]) for m in r["verified"]["mandatory"]}
            assert {("ARC-1", "MERGE"), ("ARC-3", "MERGE"), ("QLT-1", "MERGE"), ("PRODUCT", "MERGE")} < shows, shows
            assert any(on == "CANDIDATE" for _s, on in shows)
        operation = "bld_" + "1" * 32
        got = latest_statement(w.path._signs_itself.latest("main", chain[-1]["observed"]["repository"], operation), records, operation=operation, now=w.p.cp.clock.dt(), **ask)
        assert got["commit"] == entries[-1][1]["new"]
    finally:
        w.close()
