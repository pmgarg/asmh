"""Checkpoint 24 (S1.11.3, FR-GT-05; open integration item "replace D's binds digest in asmh/gates/approvals.py with
asmh.policy.api canonical_binds/binds_digest").

* The binds digest item is STALE: asmh.gates.approvals imports B's asmh.policy.api.binds_digest (canonical_binds)
  since checkpoint 3; proven below on an approval the composed plane granted.
* AT-FR-GT-05 for artifact versions (new here): a record versioned in place (the design compilation a REVIEW approval
  binds) re-offers A04 to the approvals whose subject it is in the SAME transaction as its new version (the plane's
  put_record observer, asmh.sched.composition._restale_subject_of; B's dependency_new_version guard decides).
  Requirement versions: tests/dev/test_spec_approval_stale_composed.py; policy bundle: test_cp22_full_policy.py.

Trust anchors: the approval's recorded binds and binds_digest (written by B's ApprovalService in the plane's store)
and the subject's CURRENT binds, recomputed from committed state by the composed binds provider (never the
approval's or the writer's word). Probes: ABSENT (no live approval on the record: nothing moves), OLDER COPY (the
first version put back after the change: the STALE approval stays STALE), ALTERED WITH ITS METADATA (binds and a
digest computed by another, non-canonical function are refused by the gates' check), ALTERNATE PATH (an unchanged
new version, and another record of the project, leave the approval GRANTED)."""
from __future__ import annotations

import pytest

from asmh.arch.api import design_record_digest
from asmh.core.api import SqliteStateStore, new_id, record_digest, thaw
from asmh.gates import approvals as gate_approvals
from asmh.gates.api import CurrentVersions, binding_problems, binds_digest as gates_binds_digest
from asmh.policy.api import binds_digest as policy_binds_digest, canonical_binds
from tests.dev.test_integration_flow import (DESIGNER, OWNER, Platform, approved_requirement, compilation, manual_design,
                                             to_design, to_requirements)


@pytest.fixture
def designed(tmp_path):
    store = SqliteStateStore(tmp_path / "state.db")
    p = Platform(store)
    req, spec = approved_requirement(p, to_requirements(p))
    p.grant(spec, OWNER)
    p.fire("requirement", req, "Q02")
    to_design(p)
    rid = manual_design(p, signed=False)                                # the design's review alone is looked at here
    (apr,) = [a for a in p.listing("approval") if a.data.get("kind") == "REVIEW"
              and thaw(a.data).get("subject", {}).get("id") == rid]
    yield p, rid, apr.entity_id
    store.close()


def _put(p, rid, content, version):
    return p.eng.put_record("design_compilation", rid, {"project_id": p.prj, "content": content}, project_id=p.prj,
                            actor=DESIGNER, idempotency_key=new_id("evt"), expected_version=version)


def test_at_fr_gt_05_a_new_version_of_a_bound_artifact_marks_its_approval_stale_in_the_same_transaction(designed):
    """Proves AT-FR-GT-05 (artifact versions, composed plane, durable SQLite): changing the artifact version an
    approval binds (a new version of the reviewed design compilation) marks the REVIEW approval STALE in the same
    transaction (the A04 event is caused by the record's version event and committed with it); an unchanged new
    version or a write of another record leaves it GRANTED; putting the old content back never revives it."""
    p, rid, apr = designed
    assert p.state("approval", apr) == "GRANTED"
    cur = p.proj("record:design_compilation", rid)
    same = _put(p, rid, thaw(cur.data)["content"], cur.version)         # ALTERNATE PATH: same content, new version
    assert p.state("approval", apr) == "GRANTED"  # AT-FR-GT-05: POSITIVE unchanged-content-new-version-stays-granted
    manual_design(p, review=False, signed=False)                                   # another record of the project
    assert p.state("approval", apr) == "GRANTED"
    old_content = thaw(same.data)["content"]
    changed = compilation(p, ("IF-APPROVE", "IF-AUDIT"))
    assert changed != old_content
    rec = _put(p, rid, changed, same.version)
    assert p.state("approval", apr) == "STALE"  # AT-FR-GT-05: NEGATIVE changed-artifact-version-marks-approval-stale
    with p.store.read() as u:
        evs = list(u.events.since(0))
    (version_ev,) = [e for e in evs if e.envelope["subject"]["id"] == rid
                     and (e.payload.get("projection") or {}).get("version") == rec.version]
    (stale_ev,) = [e for e in evs if e.envelope["subject"]["id"] == apr and e.envelope.get("transition_id") == "A04"]
    assert stale_ev.envelope.get("causation_id") == version_ev.id                   # caused by the new version ...  # AT-FR-GT-05: NEGATIVE stale-caused-by-the-artifact-version-event
    assert [e.seq for e in evs].index(stale_ev.seq) == [e.seq for e in evs].index(version_ev.seq) + 1   # ... with it  # AT-FR-GT-05: NEGATIVE stale-committed-with-the-artifact-version
    _put(p, rid, old_content, rec.version)                              # OLDER COPY put back
    assert p.state("approval", apr) == "STALE"


def test_the_gates_check_the_planes_approvals_with_bs_one_canonical_binds_digest(designed):
    """The open item (D's own binds digest) is stale: asmh.gates uses B's binds_digest, so the digest B's service
    stored for an approval the composed plane granted is the one the gates' binding check recomputes; binds whose
    digest was computed any other way (unsorted, unknown keys) are refused."""
    p, rid, apr = designed
    assert gate_approvals.binds_digest is policy_binds_digest is gates_binds_digest
    rec = thaw(p.proj("approval", apr).data)
    assert rec["binds_digest"] == gates_binds_digest(rec["binds"]) == record_digest(canonical_binds(rec["binds"]))
    digest = design_record_digest(p.proj("record:design_compilation", rid).data)
    assert binding_problems(rec, CurrentVersions(artifact_digests={digest})) == []
    assert binding_problems(rec, CurrentVersions()) == [f"artifact {digest} is not current"]
    two = {"artifact_digests": [digest, "sha256:" + "0" * 64]}
    forged = {**rec, "binds": two, "binds_digest": record_digest(two)}                   # not B's canonical form
    assert "binds_digest does not match the bound versions" in binding_problems(
        forged, CurrentVersions(artifact_digests={digest, "sha256:" + "0" * 64}))
    with pytest.raises(Exception, match="unknown keys"):
        binding_problems({**rec, "binds": {**rec["binds"], "extra": 1}}, CurrentVersions())
