"""Checkpoint 30 worker D3, owner decision 5 (FR-VR-28, AT-FR-VR-28): a human sends in and reviews a product threat
model through two K4 operations, composed on the production ControlPlane (tests.dev.test_integration_flow.Platform ->
ControlPlane.api -> asmh.api.build_api -> ApiApp/ApiAuthorizer):

    POST /v1/projects/{projectId}/threat-models              submit (owner, product_owner, contributor, reviewer,
                                                             security_approver)
    POST /v1/projects/{projectId}/threat-models/{id}:review  review (security_approver, reviewer, owner;
                                                             separation_of_duties; expected_digest binds the model)

Before checkpoint 30 only internal code could call ThreatModelRegistry.submit/review: no K4 operation existed (404).
The operations come from the K4 overlay (runtime copy asmh/core/overlays/CR-0040.k4-threat-model-operations.json,
governance copy .../phase1-ws-a/cp30/CR-0040.k4-threat-model-operations.json); the frozen openapi.yaml is unchanged.

TRUST ANCHORS: (1) the K4 operation table = frozen openapi.yaml + the overlay's runtime copy (package file written by a
reviewed commit; the applier checks the frozen document's sha256 and version, adds only human-principal operations on
new paths with x-asmh-permission and their own request schemas, never a run endpoint or an existing path); (2) the
caller's verified token claims (identity provider) for the K4 roles; (3) the plane's trusted Directory (owner-maintained)
for the registry's own role and separation-of-duties checks; (4) committed record:threat_model and requirement
records for the digest binding and staleness. Probes (overlay): ABSENT, EMPTY, OLDER COPY (other base sha256/version),
ALTERED TOGETHER WITH ITS OWN METADATA (an operation re-declared for a run principal / an existing path / without
separation of duties on :review), ALTERNATE PATH (a /v1/runs/ path, a path that shadows a frozen one)."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ReadView, new_id, thaw
from asmh.policy.api import Directory, HumanToken, RunToken
from asmh.verify import threat_model as TM
from tests.dev import test_integration_flow as IF
from tests.dev.test_threat_model import WEB, model

DIR = Directory({**{k: dict(v) for k, v in IF.DIRECTORY.principals.items()},
                 "sam": {"kind": "human", "roles": ["security_approver"]},
                 "carl": {"kind": "human", "roles": ["contributor"]},
                 "ann": {"kind": "human", "roles": ["auditor"]},
                 "rex": {"kind": "human", "roles": ["reviewer", "contributor"]}})
SUBMIT = "/v1/projects/{}/threat-models"
REVIEW = "/v1/projects/{}/threat-models/{}:review"


def _plane():
    p = IF.Platform(InMemoryStateStore(), directory=DIR, profiles_of=lambda pid: WEB)
    IF.to_requirements(p)
    tokens = {f"t-{n}": HumanToken(n, project_roles={p.prj: frozenset(DIR.human_roles(n))})
              for n in ("olivia", "pat", "rita", "sam", "carl", "ann", "rex")}
    # an authentic token claiming the reviewer role for a person the plane's directory does not know
    tokens["t-mallory"] = HumanToken("mallory", project_roles={p.prj: frozenset({"reviewer", "contributor"})})
    tokens["t-run"] = RunToken("run_01J00000000000000000000001", p.prj, 1)
    app = p.cp.api(verify_token=tokens.get)
    return p, app


def _post(app, path, tok, body, key=None):
    headers = {"Idempotency-Key": key or "k-" + new_id("evt")}
    if tok is not None:
        headers["Authorization"] = f"Bearer {tok}"
    return app.handle("POST", path, headers=headers, body=body)


def _draft(p, title="Approve expense"):
    elic = p.task_of("ELICITATION")
    task = {**thaw(elic.data), "id": elic.entity_id}
    return p.req.draft(task, {"title": title, "statement": f"A manager can {title.lower()}.",
                              "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [IF.crit()],
                              "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}],
                              "assumption_ids": []}, idempotency_key="d-" + title)


def _spec(p, rid, key):
    return p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key=key)


def _model(p, author, **kw):
    with p.eng.store.read() as u:
        digest = TM.requirements_digest(ReadView(u), p.prj)
    return model(**{"project_id": p.prj, "requirements_digest": digest,
                    "produced_by": {"principal": {"kind": "human", "id": author}}, **kw})


def _records(p):
    with p.eng.store.read() as u:
        return len([x for x in u.projections.list("record:threat_model") if x.data.get("project_id") == p.prj])


class NoEvidence:                       # B's store with nothing in it: the catalogue items are what is checked
    def snapshot(self, gate, items, inputs, project_id):
        return (), []

    def on_revocation(self, fn):
        pass


# ------------------------------------------------------------------ AT-FR-VR-28 through the K4 API on the composed plane
def test_cp30_vr28_a_human_submits_and_another_reviews_a_threat_model_through_k4_then_spec_binds_it():
    """Proves AT-FR-VR-28 through the K4 API: a contributor submits the model (201), a security approver reviews it with its digest (202); only then can the
    Web/SaaS SPEC approval be requested, and it binds the model's digest; the SECURITY gate then carries the derived
    obligations. Before the review (no model, then a submitted unreviewed model) SPEC is refused."""
    from asmh.gates.api import ApplicabilityContext, GateInputs
    from asmh.thread.api import CurrentVersions
    p, app = _plane()
    rid = _draft(p)
    with pytest.raises(PolicyDenied, match="threat model"):  # AT-FR-VR-28: NEGATIVE web-saas-spec-refused-without-a-k4-reviewed-threat-model
        _spec(p, rid, "s1")
    tm = _model(p, "carl")
    sub = _post(app, SUBMIT.format(p.prj), "t-carl", {"threat_model": tm})
    assert sub.status == 201, sub.body
    assert sub.body["digest"] == TM.threat_model_digest(tm) and sub.body["reviewed_by"] is None
    assert sub.body["author"] == "human:carl"
    with pytest.raises(PolicyDenied, match="not reviewed"):  # AT-FR-VR-28: NEGATIVE submitted-but-unreviewed-model-still-refuses-spec
        _spec(p, rid, "s2")
    rev = _post(app, REVIEW.format(p.prj, sub.body["id"]), "t-sam", {"expected_digest": sub.body["digest"]})
    assert rev.status == 202 and rev.body["reviewed_by"] == "human:sam", rev.body
    assert _spec(p, rid, "s3") == "PROPOSED"
    apr = p.proj("requirement", rid).data["pending_spec_approval"]
    binds = p.approvals.record(apr)["binds"]["artifact_digests"]
    assert sub.body["digest"] in binds  # AT-FR-VR-28: POSITIVE k4-reviewed-threat-model-is-bound-by-the-spec-approval
    current = CurrentVersions(source_commit="c" * 40, artifact_digests=frozenset({"sha256:" + "a" * 64}), suites={},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    inp = GateInputs("PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), current,
                     required_artifacts=("sha256:" + "a" * 64,))
    svc = p.cp.gates(p.prj, inputs=lambda sid: inp, evidence_store=NoEvidence())
    svc.evidence = NoEvidence()
    items = {o.item for o in svc.evaluate("rel_01J00000000000000000000001", "SECURITY").items}
    derived = {o.id for o in TM.derive_security_obligations(tm)}
    assert derived and derived <= items and TM.MISSING_MODEL_ITEM not in items  # AT-FR-VR-28: POSITIVE derived-obligations-of-the-k4-reviewed-model-appear-in-the-gate


def test_cp30_vr28_k4_threat_model_operations_admit_only_the_declared_human_principals():
    """Run tokens, unauthenticated callers, humans without a declared K4 role and a token whose holder the plane's
    directory does not know are refused, and nothing is recorded."""
    p, app = _plane()
    _draft(p)
    tm_by = {n: _model(p, n) for n in ("carl", "ann", "mallory", "olivia")}
    assert _post(app, SUBMIT.format(p.prj), None, {"threat_model": tm_by["carl"]}).status == 401
    assert _post(app, SUBMIT.format(p.prj), "t-run", {"threat_model": tm_by["carl"]}).status == 403
    assert _post(app, SUBMIT.format(p.prj), "t-ann", {"threat_model": tm_by["ann"]}).status == 403    # auditor
    assert _post(app, SUBMIT.format(p.prj), "t-mallory", {"threat_model": tm_by["mallory"]}).status == 403
    assert _records(p) == 0
    sub = _post(app, SUBMIT.format(p.prj), "t-olivia", {"threat_model": tm_by["olivia"]})
    assert sub.status == 201
    path, body = REVIEW.format(p.prj, sub.body["id"]), {"expected_digest": sub.body["digest"]}
    refused = {t: _post(app, path, t, body).status for t in ("t-run", "t-carl", "t-pat", "t-ann", "t-mallory")}
    assert refused == {"t-run": 403, "t-carl": 403, "t-pat": 403, "t-ann": 403, "t-mallory": 403}, refused
    assert _post(app, path, None, body).status == 401
    assert _records(p) == 1                                                  # no review was recorded
    assert _post(app, path, "t-rita", body).status == 202                    # K4 reviewer and directory reviewer


def test_cp30_vr28_the_author_cannot_review_their_own_threat_model():
    """AT-FR-VR-28 (negative): a model reviewed only by its own author through K4 is refused (separation of duties) and
    never becomes the project's current threat model, so SPEC stays blocked; another reviewer can then review it."""
    p, app = _plane()
    _draft(p)
    sub = _post(app, SUBMIT.format(p.prj), "t-rex", {"threat_model": _model(p, "rex")})
    assert sub.status == 201
    own = _post(app, REVIEW.format(p.prj, sub.body["id"]), "t-rex", {"expected_digest": sub.body["digest"]})
    assert own.status == 403 and "separation of duties" in own.body["detail"], own.body
    with p.eng.store.read() as u:
        reg = TM.ThreatModelRegistry.from_view(ReadView(u), p.prj)
        assert reg.current(TM.requirements_digest(ReadView(u), p.prj))[0] is None  # AT-FR-VR-28: NEGATIVE a-self-reviewed-model-never-becomes-current
    assert _post(app, REVIEW.format(p.prj, sub.body["id"]), "t-sam",
                 {"expected_digest": sub.body["digest"]}).status == 202


def test_cp30_vr28_a_review_binds_the_digest_of_the_model_it_reviews():
    p, app = _plane()
    _draft(p)
    sub = _post(app, SUBMIT.format(p.prj), "t-carl", {"threat_model": _model(p, "carl")})
    path = REVIEW.format(p.prj, sub.body["id"])
    wrong = _post(app, path, "t-sam", {"expected_digest": "sha256:" + "0" * 64})
    assert wrong.status == 409 and "digest" in wrong.body["detail"], wrong.body
    assert _post(app, path, "t-sam", {}).status == 400                       # no digest named
    assert _post(app, path, "t-sam", {"expected_digest": "not-a-digest"}).status == 400
    assert _post(app, REVIEW.format(p.prj, "art_01J00000000000000000000099"), "t-sam",
                 {"expected_digest": sub.body["digest"]}).status == 404
    assert _records(p) == 1
    assert _post(app, path, "t-sam", {"expected_digest": sub.body["digest"]}).status == 202


def test_cp30_vr28_stale_threat_models_are_refused_at_submit_and_at_review():
    """A model bound to requirements that are no longer current is refused at submit (409); a review of a model that a
    newer submission replaced, or whose requirements changed since it was submitted, is refused (409)."""
    p, app = _plane()
    _draft(p)
    stale = _post(app, SUBMIT.format(p.prj), "t-carl",
                  {"threat_model": _model(p, "carl", requirements_digest="sha256:" + "1" * 64)})
    assert stale.status == 409 and "stale" in stale.body["detail"], stale.body
    first = _post(app, SUBMIT.format(p.prj), "t-carl", {"threat_model": _model(p, "carl")})
    second = _post(app, SUBMIT.format(p.prj), "t-carl", {"threat_model": _model(p, "carl", version=2)})
    assert first.status == second.status == 201
    old = _post(app, REVIEW.format(p.prj, first.body["id"]), "t-sam", {"expected_digest": first.body["digest"]})
    assert old.status == 409 and "replaced" in old.body["detail"], old.body
    _draft(p, "Reject expense")                                              # the requirements change
    moved = _post(app, REVIEW.format(p.prj, second.body["id"]), "t-sam", {"expected_digest": second.body["digest"]})
    assert moved.status == 409 and "stale" in moved.body["detail"], moved.body
    assert _records(p) == 2                                                  # neither review was recorded


def test_cp30_vr28_submitted_content_is_checked_and_a_retry_is_replayed():
    p, app = _plane()
    _draft(p)
    path = SUBMIT.format(p.prj)
    assert _post(app, path, "t-carl", {"threat_model": _model(p, "pat")}).status == 403   # not the submitter's model
    reviewed = {**_model(p, "carl"), "review": {"by": {"kind": "human", "id": "sam"}, "at": "2026-12-12T09:00:00Z"}}
    assert _post(app, path, "t-carl", {"threat_model": reviewed}).status in (400, 403)  # a review is never submitted
    assert _post(app, path, "t-carl", {"threat_model": _model(p, "carl", project_id=new_id("prj"))}).status == 400
    broken = _model(p, "carl")
    broken["abuse_cases"] = broken["abuse_cases"][1:]                        # SPOOFING left uncovered
    assert _post(app, path, "t-carl", {"threat_model": broken}).status == 400
    assert _post(app, path, "t-carl", {"threat_model": _model(p, "carl"), "extra": 1}).status == 400
    assert _records(p) == 0
    body = {"threat_model": _model(p, "carl")}
    a = _post(app, path, "t-carl", body, key="tm-retry-1")
    b = _post(app, path, "t-carl", body, key="tm-retry-1")
    assert a.status == b.status == 201 and a.body == b.body and b.headers.get("Idempotent-Replay") == "true"
    assert _records(p) == 1


# ------------------------------------------------------------------ the K4 overlay: CHK-03, CLI, trust anchor probes
def test_cp30_vr28_the_enforced_k4_document_passes_chk03_and_every_human_operation_has_a_cli_command():
    import sys

    from asmh.api.cli import COMMANDS
    from asmh.api.server import human_operations
    from asmh.policy.authz import api_request_schema_files, enforced_openapi, openapi, operations, read_k4_overlay
    from tests.dev.test_api_authz import ROOT
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    import validate_contracts as V
    m = V.load_model(str(ROOT / "design/baseline"))
    m["openapi"] = copy.deepcopy(enforced_openapi())
    m["schemas"] = {**m["schemas"], **copy.deepcopy(api_request_schema_files())}
    assert V.chk03(m) == []
    added = {(o.method, o.path) for o in operations()} - {(o.method, o.path) for o in operations(openapi())}
    cr54 = {(m.upper(), p) for name in ("CR-0054.k4-owner-operations.json", "CR-0068.k4-withdraw-regression.json")
            for p, items in read_k4_overlay(name)["add_paths"].items() for m in items}
    assert len(cr54) == 7 and added - cr54 == {("POST", "/v1/projects/{projectId}/threat-models"),
                                               ("POST", "/v1/projects/{projectId}/threat-models/{id}:review")}
    assert {(o.method.upper(), o.path) for o in human_operations()} == set(COMMANDS.values())
    review = next(o for o in operations() if o.path.endswith("threat-models/{id}:review"))
    assert review.separation_of_duties and review.principal == "human" and review.mutating
    assert review.roles == frozenset({"security_approver", "reviewer", "owner"})


def test_cp30_vr28_the_k4_overlay_is_applied_only_as_approved(monkeypatch):
    from asmh.core.api import ValidationError
    from asmh.policy import authz as A
    assert A.K4_OVERLAYS == ("CR-0040.k4-threat-model-operations.json", "CR-0054.k4-owner-operations.json", "CR-0068.k4-withdraw-regression.json")
    ov = A.read_k4_overlay(A.K4_OVERLAYS[0])
    base = A.openapi()
    doc, schemas = A.apply_k4_overlay(base, ov)
    assert set(doc["paths"]) - set(base["paths"]) == set(ov["add_paths"])
    assert {k: v for k, v in doc["paths"].items() if k in base["paths"]} == base["paths"]     # frozen part unchanged
    p_sub, p_rev = "/v1/projects/{projectId}/threat-models", "/v1/projects/{projectId}/threat-models/{id}:review"

    def bad(mutate):
        b = copy.deepcopy(ov)
        mutate(b)
        return b
    probes = {
        "empty": {},
        "older base": {**ov, "base_sha256": "0" * 64},
        "other version": {**ov, "base_version": "1.0.0-draft.2"},
        "run principal": bad(lambda b: b["add_paths"][p_sub]["post"]["x-asmh-permission"].update(principal="run")),
        "no permission": bad(lambda b: b["add_paths"][p_sub]["post"].pop("x-asmh-permission")),
        "review without sod": bad(lambda b: b["add_paths"][p_rev]["post"]["x-asmh-permission"].pop(
            "separation_of_duties")),
        "unknown role": bad(lambda b: b["add_paths"][p_sub]["post"]["x-asmh-permission"].update(roles=["anyone"])),
        "shadows a frozen path": bad(lambda b: b["add_paths"].update(
            {"/v1/projects/{projectId}/approvals/{id}:grant": b["add_paths"][p_rev]})),
        "run path": bad(lambda b: b["add_paths"].update({"/v1/runs/{runId}/threat-models": b["add_paths"][p_sub]})),
        "foreign schema": bad(lambda b: b["add_paths"][p_sub]["post"]["requestBody"]["content"]["application/json"]
                              ["schema"].update({"$ref": "schemas/api/approval-grant.schema.json"})),
        "schema clash": bad(lambda b: b["add_request_schemas"].update(
            {"api/approval-grant.schema.json": {"type": "object"}})),
        "extra field": {**ov, "remove_paths": ["/v1/projects"]},
    }
    for why, b in probes.items():
        with pytest.raises(ValidationError):
            A.apply_k4_overlay(base, b)
    monkeypatch.setitem(A.K4_OVERLAY_SHA256, A.K4_OVERLAYS[0], "0" * 64)   # file altered with its own metadata
    with pytest.raises(ValidationError, match="pinned"):
        A.read_k4_overlay(A.K4_OVERLAYS[0])
    monkeypatch.undo()
    monkeypatch.setattr(A, "K4_OVERLAYS", ("CR-0040.missing.json",))
    A.enforced_cache_clear()
    try:
        with pytest.raises((ValidationError, FileNotFoundError)):            # ABSENT runtime copy: refused
            A.enforced_openapi()
    finally:
        monkeypatch.undo()
        A.enforced_cache_clear()
    assert ("POST", p_rev) in {(o.method, o.path) for o in A.operations()}
