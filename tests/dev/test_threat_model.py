"""S1.17.4 (FR-VR-28, AT-FR-VR-28): a Web/SaaS product without a current reviewed threat model cannot pass SPEC approval;
security obligations derived from the threat model and the ASVS level appear in the SECURITY gate as mandatory items."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, TransitionEngine, ValidationError, record_digest
from asmh.gates.api import ApplicabilityContext, GateRecords, ItemEvidence, core_catalogue, evaluate_gate
from asmh.verify import threat_model as TM
from tests.dev.k5_fixtures import k5_requirement

PID = "prj_01J00000000000000000000001"
REQS = record_digest({"requirements": ["req_01J00000000000000000000001@1"]})
REQS2 = record_digest({"requirements": ["req_01J00000000000000000000001@2"]})
ALICE, BOB, SEC = {"kind": "human", "id": "alice"}, {"kind": "human", "id": "bob"}, {"kind": "human", "id": "sec-1"}
ROLES = {"alice": {"architect"}, "bob": {"developer"}, "sec-1": {"security"}}
WEB = ("web-saas",)
NOW = "2026-12-12T10:00:00Z"
CTX = ApplicabilityContext("MEDIUM", {"CODE"})


def model(**kw):
    tm = {"artifact_type": "ThreatModel", "schema_version": "1.0.0-draft.6+CR-0008", "project_id": PID, "version": 1,
          "created_at": "2026-12-12T20:00:00Z", "produced_by": {"principal": dict(ALICE)},
          "requirements_digest": REQS, "asvs_level": 2,
          "assets": [{"id": "expense", "name": "expense claims", "sensitivity": "HIGH", "tenant_scoped": True},
                     {"id": "audit", "name": "audit log", "sensitivity": "MEDIUM"}],
          "identities": [{"id": "employee", "kind": "END_USER"}, {"id": "manager", "kind": "END_USER"},
                         {"id": "anon", "kind": "ANONYMOUS"}],
          "trust_boundaries": [{"id": "internet", "name": "internet to API"}],
          "interfaces": [{"id": "api", "kind": "HTTP_API", "exposure": "EXTERNAL"},
                         {"id": "csv", "kind": "FILE_IMPORT", "exposure": "INTERNAL"}],
          "data_flows": [{"id": "submit", "source": "employee", "target": "system", "interface": "api",
                          "assets": ["expense"], "crosses": ["internet"]},
                         {"id": "export", "source": "system", "target": "manager", "interface": "csv",
                          "assets": ["expense", "audit"], "crosses": []}],
          "abuse_cases": [
              {"id": "AC-S", "stride": "SPOOFING", "boundary": "internet", "interface": "api", "asset": "expense",
               "description": "submit as another employee", "mitigation": "authenticated session bound to the employee"},
              {"id": "AC-T", "stride": "TAMPERING", "boundary": "internet", "interface": "api", "asset": "expense",
               "description": "change an approved claim", "mitigation": "approved claims are immutable"},
              {"id": "AC-R", "stride": "REPUDIATION", "boundary": "internet", "asset": "audit",
               "description": "deny approving", "mitigation": "append-only audit entry per decision"},
              {"id": "AC-I", "stride": "INFORMATION_DISCLOSURE", "boundary": "internet", "interface": "api",
               "asset": "expense", "description": "read another tenant's claims", "mitigation": "tenant filter on every query"},
              {"id": "AC-E", "stride": "ELEVATION_OF_PRIVILEGE", "boundary": "internet", "interface": "api",
               "asset": "expense", "description": "employee approves own claim", "mitigation": "manager role and not own claim"}],
          "stride_exclusions": [{"boundary": "internet", "stride": "DENIAL_OF_SERVICE",
                                 "rationale": "rate limiting is provided by the platform gateway, verified in its own gate"}]}
    tm.update(kw)
    return tm


def registry(engine=None):
    return TM.ThreatModelRegistry(PID, lambda: NOW, human_roles=lambda i: ROLES.get(i, set()), engine=engine)


def reviewed(reg, tm=None):
    r = reg.submit(tm or model(), ALICE)
    return reg.review(r.id, SEC)


# ------------------------------------------------------------------ AT-FR-VR-28 part 1: SPEC approval
def test_web_saas_spec_is_blocked_without_a_current_reviewed_threat_model():
    reg = registry()
    assert TM.spec_threat_model_ready(reg, REQS, profiles=WEB) == (False, "no threat model")
    with pytest.raises(PolicyDenied):
        TM.spec_binds(reg, REQS, profiles=WEB)
    r = reg.submit(model(), ALICE)
    assert TM.spec_threat_model_ready(reg, REQS, profiles=WEB)[0] is False           # not reviewed
    reg.review(r.id, SEC)
    assert TM.spec_threat_model_ready(reg, REQS, profiles=WEB) == (True, "")
    assert TM.spec_binds(reg, REQS, profiles=WEB) == {"artifact_digests": [TM.threat_model_digest(model())]}
    ok, why = TM.spec_threat_model_ready(reg, REQS2, profiles=WEB)                    # requirements changed
    assert not ok and "stale" in why
    with pytest.raises(PolicyDenied):
        TM.spec_binds(reg, REQS2, profiles=WEB)


def test_profile_check_also_requires_it_and_other_products_do_not():
    reg = registry()
    assert TM.spec_threat_model_ready(reg, REQS, extra_checks=["asvs-derived-security-requirements"])[0] is False
    assert TM.spec_threat_model_ready(reg, REQS)[0] is True and TM.spec_binds(reg, REQS) == {}
    assert TM.SPEC_GUARDS["threat_model_current"] is TM.spec_threat_model_ready


def test_review_needs_a_different_human_with_a_review_role():
    reg = registry()
    r = reg.submit(model(), ALICE)
    for who in (BOB, {"kind": "agent_role", "id": "sec-1"}, {"kind": "human", "id": "nobody"}):
        with pytest.raises(PolicyDenied):
            reg.review(r.id, who)
    with pytest.raises(PolicyDenied):                                                # architect authored it
        reg.review(r.id, ALICE)
    reg.review(r.id, SEC)
    with pytest.raises(ValidationError):
        reg.review(r.id, SEC)


def test_a_newer_unreviewed_model_replaces_the_reviewed_one():
    reg = registry()
    a = reg.submit(model(), ALICE)
    b = reg.submit(model(version=2, produced_by={"principal": {"kind": "agent_role", "id": "architect-job"}}),
                   {"kind": "agent_role", "id": "architect-job"})
    reg.review(a.id, SEC)                                                             # review of the OLDER model
    ok, why = TM.spec_threat_model_ready(reg, REQS, profiles=WEB)
    assert not ok and "not reviewed" in why
    reg.review(b.id, SEC)
    assert reg.current(REQS)[0].id == b.id


# ------------------------------------------------------------------ model integrity
@pytest.mark.parametrize("change,why", [
    (lambda m: m["abuse_cases"].pop(), "ELEVATION_OF_PRIVILEGE"),                     # STRIDE gap at the boundary
    (lambda m: m.update(stride_exclusions=[]), "DENIAL_OF_SERVICE"),
    (lambda m: m["stride_exclusions"][0].update(rationale="n/a"), "structure"),        # exclusion needs a reason
    (lambda m: m["stride_exclusions"].append({"boundary": "internet", "stride": "SPOOFING",
                                              "rationale": "spoofing handled by the identity provider entirely"}), "both"),
    (lambda m: m["abuse_cases"][0].update(asset="ghost"), "unknown"),
    (lambda m: m["data_flows"][0].update(assets=[]), "without naming"),
    (lambda m: m["data_flows"][0].update(crosses=[]), "crossed by no data flow"),
    (lambda m: m["interfaces"].append({"id": "admin", "kind": "WEB_UI", "exposure": "EXTERNAL"}), "admin has no abuse case"),
    (lambda m: m.update(asvs_level=1), "level 2"),
    (lambda m: m.update(assets=[]), "structure"),
    (lambda m: m.update(abuse_cases=[]), "structure"),
    (lambda m: m["assets"].append(dict(m["assets"][0])), "duplicate"),
    (lambda m: m.update(project_id="proj-1"), "structure"),
])
def test_incomplete_models_are_refused(change, why):
    m = model()
    change(m)
    p = TM.threat_model_problems(m)
    assert any(why in x for x in p), p
    with pytest.raises(ValidationError):
        registry().submit(m, ALICE)


def test_altered_record_is_not_current():
    reg = registry()
    reviewed(reg)
    reg._log[-1].model["abuse_cases"][0]["mitigation"] = "none"        # tampered in place
    assert reg.current(REQS)[0] is None


# ------------------------------------------------------------------ AT-FR-VR-28 part 2: obligations in the gate
def test_derived_obligations_are_mandatory_security_gate_items():
    obl = TM.derive_security_obligations(model())
    src = [o.source for o in obl]
    assert [s for s in src if s.startswith("abuse:")] == ["abuse:AC-E", "abuse:AC-I", "abuse:AC-R", "abuse:AC-S", "abuse:AC-T"]
    assert {"asvs:V1", "asvs:V2", "asvs:V3", "asvs:V4", "asvs:V5", "asvs:V8", "asvs:V9", "asvs:V12", "asvs:V13",
            "asvs:V14"} <= set(src)
    cat = core_catalogue()
    eff = TM.with_threat_model_items(cat, model())
    added = [i for i in eff.items if i.source.startswith("threat-model:")]
    assert [i.id for i in added] == [o.id for o in obl]
    assert all(i.gate == "SECURITY" and i.mandatory and not i.waivable for i in added)
    assert set(cat.items) <= set(eff.items) and eff.digest != cat.digest

    def ev(ids, fail=()):
        return tuple(ItemEvidence(f"evd_{n}", "SECURITY", i, "FAIL" if i in fail else "PASS", "CURRENT", True,
                                  "asmh-verification-controller") for n, i in enumerate(ids))
    core = [i.id for i in cat.items_of("SECURITY")]
    assert evaluate_gate(cat, GateRecords("SECURITY", "PRE_STAGING_CHECKS", CTX, ev(core)), NOW).state == "PASS"
    without = evaluate_gate(eff, GateRecords("SECURITY", "PRE_STAGING_CHECKS", CTX, ev(core)), NOW)
    assert without.state != "PASS"                                     # SAST etc. alone no longer pass the gate
    full = [i.id for i in eff.items_of("SECURITY")]
    assert evaluate_gate(eff, GateRecords("SECURITY", "PRE_STAGING_CHECKS", CTX, ev(full)), NOW).state == "PASS"
    one = evaluate_gate(eff, GateRecords("SECURITY", "PRE_STAGING_CHECKS", CTX, ev(full, fail=(added[0].id,))), NOW)
    assert one.state == "FAIL"


def test_asvs_chapters_follow_the_model():
    small = model(asvs_level=1, assets=[{"id": "expense", "name": "e", "sensitivity": "LOW"},
                                        {"id": "audit", "name": "a", "sensitivity": "LOW"}],
                  identities=[{"id": "employee", "kind": "END_USER"}, {"id": "manager", "kind": "END_USER"}])
    src = {o.source for o in TM.derive_security_obligations(small)}
    assert "asvs:V8" not in src and "asvs:V14" not in src and "asvs:V2" in src and "asvs:V4" not in src
    with pytest.raises(ValidationError):
        TM.derive_security_obligations(model(abuse_cases=[]))


def test_records_persist(tmp_path):
    eng = TransitionEngine(SqliteStateStore(tmp_path / "s.db"), guards={}, effects={})
    reg = registry(eng)
    r = reviewed(reg)
    reg2 = registry(TransitionEngine(SqliteStateStore(tmp_path / "s.db"), guards={}, effects={}))
    cur, _ = reg2.current(REQS)
    assert cur is not None and cur.id == r.id and cur.reviewed_by == "human:sec-1"
    assert copy.deepcopy(cur.model) == model()


def test_spec_binds_compose_with_the_shared_canonical_binds():
    """Checkpoint 3 wiring: the SPEC approval's binds (requirement versions from C, the threat model digest from D) go
    through B's canonical form; a changed threat model changes the binds digest, so the approval is no longer current."""
    from asmh.policy.api import binds_digest, canonical_binds
    reg = registry()
    reviewed(reg)
    req = {"requirement_versions": [{"id": "req_01J00000000000000000000001", "version": 1}]}
    b1 = dict(req, **TM.spec_binds(reg, REQS, profiles=WEB))
    assert canonical_binds(b1)["artifact_digests"] == [TM.threat_model_digest(model())]
    m2 = model(version=2)
    m2["abuse_cases"][0]["mitigation"] = "session bound to the employee and re-checked on approval"
    reviewed(reg, m2)
    b2 = dict(req, **TM.spec_binds(reg, REQS, profiles=WEB))
    assert binds_digest(b1) != binds_digest(b2)


def test_spec_binds_provider_computes_the_project_requirements_digest_from_the_view():
    """Checkpoint 4 seam with B: compose_binds(requirement_binds, provider). The provider derives the requirement-set
    digest itself from the transaction's view; a Web/SaaS project without a current reviewed threat model refuses, a
    requirement change makes the model stale, a project without the profile adds nothing."""
    from asmh.core.api import InMemoryStateStore, ReadView, new_id
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    rid = new_id("req")
    svc = {"id": "asmh-control-plane", "kind": "service"}
    eng.create("requirement", rid, project_id=PID, actor=svc, idempotency_key="c",
               data=k5_requirement(**{"id": rid, "version": 1, "statement": "an employee submits an expense claim", "criteria": []}))
    web = TM.spec_binds_provider(lambda pid: WEB)
    plain = TM.spec_binds_provider(lambda pid: ())

    def view_call(fn, sid=rid):
        with eng.store.read() as u:
            return fn(ReadView(u), sid)
    with eng.store.read() as u:
        digest = TM.requirements_digest(ReadView(u), PID)
    with pytest.raises(PolicyDenied):
        view_call(web)                                         # no threat model yet
    assert view_call(plain) == {} and view_call(web, new_id("req")) is None
    reg = registry(eng)
    r = reviewed(reg, model(requirements_digest=digest))
    assert view_call(web) == {"artifact_digests": [r.digest]}
    p = None
    with eng.store.read() as u:
        p = u.projections.get("requirement", rid)
    eng.record_data("requirement", rid, {"statement": "an employee submits and edits a claim"}, expected_version=p.version,
                    project_id=PID, actor=svc, note="changed")
    with pytest.raises(PolicyDenied, match="stale"):
        view_call(web)



# ------------------------------------------------------------------ CR-0008: the typed K5 artifact
def test_packaged_schema_is_the_approved_cr_0008_text():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    assert (root / "asmh/verify/contracts/threat-model.cr-0008.schema.json").read_bytes() == \
        (root / "governance/change-requests/CR-0008.threat-model.schema.json").read_bytes()
    assert TM.threat_model_schema()["properties"]["schema_version"]["const"] == TM.SCHEMA_VERSION


@pytest.mark.parametrize("change", [
    {"artifact_type": "Model"}, {"schema_version": "1.0.0-draft.6"}, {"created_at": "yesterday"},
    {"produced_by": {}}, {"project_id": "nope"}, {"artifact_type": None}, {"extra": 1}])
def test_the_k5_envelope_is_enforced(change):
    m = model()
    for k, v in change.items():
        if v is None:
            m.pop(k)
        else:
            m[k] = v
    assert TM.threat_model_problems(m)


def test_submitter_must_be_the_author_and_cannot_self_review():
    with pytest.raises(PolicyDenied, match="submitter"):
        registry().submit(model(), BOB)
    with pytest.raises(PolicyDenied, match="review"):
        registry().submit(model(review={"reviewer": dict(SEC), "reviewed_at": "2026-12-12T21:00:00Z"}), ALICE)


def test_a_proposed_change_leaves_the_model_of_an_approved_requirement_in_force():
    """V-TA-03 (CR-0083 clauses 3 and 5): the SPEC approval of an approved requirement keeps the model of the set in force while a
    change is proposed, while the change has its own model, and after it is withdrawn. A real change of the set ends it."""
    from types import SimpleNamespace as NS

    from asmh.core.api import InMemoryStateStore, ReadView
    eng, reqs = TransitionEngine(InMemoryStateStore(), guards={}, effects={}), {}

    def put(rid, state, statement="an employee submits a claim", **more):
        reqs[rid] = NS(entity_id=rid, state=state, data=k5_requirement(**{"id": rid, "project_id": PID, "version": 2 if more else 1,
                                                                        "statement": statement, "criteria": [], **more}))

    def binds(rid):
        with eng.store.read() as u:
            v = ReadView(u)
            view = NS(projections=lambda t: list(reqs.values()) if t == "requirement" else v.projections(t),
                      projection=lambda t, i: reqs.get(i) if t == "requirement" else v.projection(t, i))
            digest = TM.requirements_digest(view, PID)
            try:
                return digest, TM.spec_binds_provider(lambda pid: WEB)(view, rid)
            except PolicyDenied as e:
                return digest, str(e)
    r1, r2, n1 = (f"req_01J0000000000000000000000{i}" for i in (1, 2, 3))
    put(r1, "APPROVED")
    put(r2, "APPROVED", "a manager approves a claim")
    reg = registry(eng)
    first = {"artifact_digests": [reviewed(reg, model(requirements_digest=binds(r1)[0])).digest]}
    assert binds(r1)[1] == binds(r2)[1] == first
    put(n1, "PROPOSED", "an employee submits and edits a claim", supersedes=r1)
    assert binds(r1)[1] == binds(r2)[1] == first and "stale" in binds(n1)[1]        # the change needs its own model
    second = {"artifact_digests": [reviewed(reg, model(requirements_digest=binds(n1)[0], asvs_level=3)).digest]}
    assert binds(n1)[1] == second != first and binds(r1)[1] == binds(r2)[1] == first
    reqs[n1].state = "WITHDRAWN"
    assert binds(r1)[1] == binds(r2)[1] == first
    reqs[n1].state, reqs[r1].state = "APPROVED", "SUPERSEDED"
    assert "stale" in binds(n1)[1] and "stale" in binds(r2)[1]                       # an approved change needs the model made again
    reqs[r1].state = "APPROVED"
    del reqs[n1]
    put(r2, "APPROVED", "a manager approves or rejects a claim")                    # so does changed content of one in force
    assert "stale" in binds(r1)[1] and "stale" in binds(r2)[1]
