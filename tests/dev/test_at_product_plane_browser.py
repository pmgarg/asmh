"""Checkpoint 24 round 3 (S1.18.3, FR-VR-33 / FR-VR-35): the production composition of product validation uses the browser
adapter by default, and the S1.18.3 acceptance clauses hold on what the verification plane composes.

Open integration items of S1.18.3:
* "compose ProductValidationService with the default browser_image (asmh.verify.api.BROWSER_IMAGE)": STALE. The
  verification plane (asmh.sched.integration.plane.verification_plane, merges=True) composes ProductValidation with no
  browser_image argument, so it takes asmh.verify.api.BROWSER_IMAGE, and ProductValidation.service() builds every
  project's ProductValidationService with it for a product with a UI (or before a design says otherwise). Proven below on
  the plane's own object, with real sessions of the sample product in the Docker product sandbox and the real Chromium
  browser adapter image (never stubbed; ASMH_REQUIRE_GRADER=1 refuses to skip).
* "CI step `bash asmh/verify/images/browser/build.sh` before the python tests": STALE (commit 0a818ed: the python-shard
  job builds the image before the tests). The step was guarded by `if [ -f ... ]` (a missing script would silently skip
  it); /mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp24/ci-browser-image.patch makes it unconditional (protected file:
  patch only).

TRUST ANCHORS: the session record and evidence bundle are written only by the verification controller (ProductEvidenceStore
refuses any other principal); the screenshots are taken by the browser adapter container the controller starts (its image
id is part of the environment identity, docker image inspect, read live: a rebuilt image is another environment); the
manifest is QA-attested by a human of the plane's role records (OPERATOR_DIRECTORY: quinn/qa), never the candidate's word.
Probes: ABSENT (a project whose current design has no UI view gets no browser; a UI product without one cannot PASS:
tests/dev/test_product_browser.py), OLDER COPY / ALTERED (a session of another artifact or another environment does not
count, APV-12/13), ALTERNATE PATH (another requirement set makes the manifest stale, APV-24)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

import asmh.verify.api as VAPI
from asmh.core.api import SqliteStateStore, ValidationError
from asmh.sched.integration.plane import verification_plane
from asmh.verify.manifest import RequirementsView, require_active, runtime_manifest_current
from asmh.verify.product_loop import docker_image_id
from asmh.verify.product_validation import digest
from asmh.verify.service import CONTROLLER
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verification_plane import _ports

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_at_audit_product as TPA  # noqa: E402
from test_product_runtime import SERVICES, needs_grader  # noqa: E402

QA_HUMAN = {"kind": "human", "id": "quinn"}            # a QA human of the plane's directory
REQV, ENV, AGENT = TPA.REQV, TPA.ENV, TPA.AGENT


@pytest.fixture(scope="module")
def composed(tmp_path_factory, producer, verifier):  # noqa: F811
    tmp = tmp_path_factory.mktemp("plane")
    (tmp / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp / "ev")
    store = SqliteStateStore(tmp / "plane.db")
    p = IF.Platform(store, evidence=ev)
    IF.to_requirements(p)
    plane = verification_plane(p.cp, p.prj, **_ports(p, ev, tmp, services_of=lambda pid: SERVICES))
    svc = plane.product.service(p.prj)
    m = TPA.at_manifest()
    svc.registry.attest_obligations(m["journeys"] + m["checks"], QA_HUMAN)
    svc.registry.register(m, REQV, produced_by=AGENT)
    sessions = {}
    for variant in (None, "dead_control"):
        fc = TPA.snapshot(tmp_path_factory.mktemp(f"snap-{variant or 'correct'}"), variant)
        sessions[variant] = (svc.validate(fc, "RELEASE_CANDIDATE", REQV, environment=ENV), fc)
    yield p, plane, svc, sessions
    store.close()
    ev.close()


@needs_grader
def test_the_verification_plane_composes_product_validation_with_the_default_browser_adapter(composed):
    """S1.18.3 open item (stale, proven): the plane's ProductValidation and every ProductValidationService it builds use
    asmh.verify.api.BROWSER_IMAGE (no argument passed by the plane), the environment identity binds the browser image by
    tag and by its live content id, and the service writes into the plane's own state store."""
    p, plane, _svc, _sessions = composed
    pv = plane.product
    assert pv.browser_image == VAPI.BROWSER_IMAGE == "asmh-browser-adapter:dev"
    svc = pv.service(p.prj)
    assert svc.browser_image == VAPI.BROWSER_IMAGE and svc.engine is p.cp.engine
    env = pv.environment(p.prj)
    assert env["browser_image"] == VAPI.BROWSER_IMAGE
    assert env["browser_image_id"] == docker_image_id(VAPI.BROWSER_IMAGE) and env["browser_image_id"].startswith("sha256:")


@needs_grader
def test_at_fr_vr_35_on_the_composed_plane_runtime_evidence_with_screenshots_is_bound_and_nothing_else_is_current(composed):
    """Proves AT-FR-VR-35 on the composed verification plane (its ProductValidation, the real product in the Docker
    sandbox, the default Chromium browser adapter): APV-14 (every rendered page carries a browser screenshot whose digest
    is recorded; action trajectory, logs, API responses and store reads are in the controller's bundle; the binding fields
    artifact, environment, configuration, manifest, requirements digest and session are present); APV-12 (a PASS session
    of another artifact does not count); APV-13 (a changed environment makes it stale); APV-24 (a requirement change makes
    the manifest stale, so the session no longer counts)."""
    p, plane, svc, sessions = composed
    sess, _fc = sessions[None]
    assert svc.browser_image == plane.product.browser_image == VAPI.BROWSER_IMAGE
    r = sess.record
    assert r["verdict"] == "PASS", r["reasons"]
    b = r["binding"]
    assert set(b) == {"artifact", "environment", "configuration", "manifest", "requirements_digest", "session"}
    assert b["session"] == sess.id and b["requirements_digest"] == REQV.digest
    ma = svc.registry.active(REQV.digest)
    assert b["manifest"] == {"artifact_id": ma.id, "digest": ma.digest, "version": ma.version}
    bundle = svc.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    assert digest(bundle) == r["evidence_digest"] and bundle["session"] == sess.id and bundle["subject"] == b["artifact"]
    ops = {o["action"]["op"] for o in bundle["observations"]}
    assert {"build", "install", "start", "api", "page", "click", "db", "restart"} <= ops
    pages = [o for o in bundle["observations"] if o["action"]["op"] == "page" and o["observation"].get("status") == "PASS"]
    assert pages and all((o.get("browser") or {}).get("png") and (o["browser"].get("digest") or "").startswith("sha256:")
                         for o in pages), "every rendered page carries a browser screenshot"
    assert bundle["exploration"]["trajectory"] and isinstance(bundle["logs"], list)
    with p.store.read() as u:                                           # recorded in the plane's durable state store
        recs = [x for x in u.projections.list("record:product_validation_session") if x.data.get("project_id") == p.prj]
    assert recs, "the session is a record of the plane's state store"
    again = plane.product.service(p.prj)                                # a new service of the plane reloads it
    assert again.apv_items(b["artifact"], REQV, ENV)["APV-1"]["outcome"] == "PASS"
    subject = b["artifact"]
    assert svc.apv_items(subject, REQV, ENV)["APV-1"]["outcome"] == "PASS"
    assert svc.apv_items("other-artifact", REQV, ENV)["APV-1"]["outcome"] != "PASS"                          # APV-12
    assert svc.apv_items(subject, REQV, dict(ENV, image="asmh-eval-runner:other"))["APV-1"]["outcome"] == "UNVERIFIABLE"
    changed = RequirementsView("sha256:" + "2" * 64, REQV.mandatory_criteria, REQV.known_criteria)       # APV-24
    assert not runtime_manifest_current(svc.registry, changed.digest)
    with pytest.raises(ValidationError):
        require_active(svc.registry, changed.digest)
    assert svc.apv_items(subject, changed, ENV)["APV-1"]["outcome"] == "UNVERIFIABLE"


@needs_grader
def test_at_fr_vr_33_on_the_composed_plane_a_dead_control_is_caught_by_the_journey_and_by_exploration(composed):
    """Proves AT-FR-VR-33 (APV-02 on the composed plane): a seeded dead control on the real product (the form posts
    nowhere) fails the QA journey and is found by the exploratory job on its own (CONTROL_NO_EFFECT), with the browser
    adapter's screenshots of the page in the evidence; the session FAILS and opens a routed defect ticket.
    APV-03..06, APV-17/19 and K-01/K-02/K-P06: tests/dev/test_at_audit_product.py (same ProductValidationService)."""
    p, plane, svc, sessions = composed
    sess, _fc = sessions["dead_control"]
    r = sess.record
    assert r["verdict"] == "FAIL" and r["journeys"][0]["verdict"] == "FAIL", r["reasons"]  # AT-FR-VR-33: NEGATIVE composed-apv02-dead-control-fails-the-journey
    bundle = svc.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    assert "CONTROL_NO_EFFECT" in {f["class"] for f in bundle["exploration"]["findings"]}  # AT-FR-VR-33: NEGATIVE composed-apv02-dead-control-found-by-exploration
    assert any(x.startswith("exploration finding") for x in r["reasons"])
    assert any((o.get("browser") or {}).get("png") for o in bundle["observations"] if o["action"]["op"] == "page")
    assert r["defect_tickets"]
