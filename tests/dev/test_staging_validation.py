"""S4.2.1, FR-VR-37: the STAGING session runs on the build result inside the release file, not on a new build of its source."""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from asmh.core.api import PolicyDenied
from asmh.verify.product_validation import ReleaseUnderTest
from tests.dev import test_product_validation as P

DIGEST = "sha256:" + "a" * 64


def sample(tmp, variant=None):
    """The sample product without its page: only its interface is asked, so no browser is needed (that has its own tests, test_product_browser.py)."""
    repo = tmp / "repo"
    shutil.copytree(P.SAMPLE / "repo", repo)
    changes = [("expenses_app/logic.py", '"pages": ["expenses"], "routes": {"expenses": "/"}', '"pages": []')]
    for file, old, new in changes + ([P.UI_SEEDED[variant]] if variant else []):
        text = (repo / file).read_text()
        assert old in text
        (repo / file).write_text(text.replace(old, new))
    for words in (["init", "-q"], ["add", "-A"], ["-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "sample"]):
        P.git(repo, *words)
    return P.freeze(repo, P.git(repo, "rev-parse", "HEAD"), tmp / "snap")


def built(tmp_path, variant=None):
    """The build result of the sample product, as a release file holds it."""
    (tmp_path / "other").mkdir()
    source = sample(tmp_path / "other", variant).root
    out = tmp_path / "out"
    out.mkdir()
    subprocess.run(["sh", "build.sh"], cwd=source, env={"PATH": os.environ["PATH"], "ASMH_BUILD_OUT": str(out)}, check=True)
    (file,) = [f for f in out.rglob("*") if f.is_file()]
    return ReleaseUnderTest(DIGEST, file)


def staged(deployed=lambda digest: digest == DIGEST):
    m = P.real_manifest()
    m["profile"]["adapters"] = ["API"]
    m["interfaces"].update(pages={}, page_routes={}, page_views={})
    m["journeys"][0]["steps"][0] = {"do": "api", "op": "create_expense", "body": {"amount": 12.5, "payer": "alice"}}
    reg = P.RuntimeManifestRegistry(P.PROJECT, P.CLOCK, human_roles=lambda i: P.ROLES.get(i, ()))
    reg.attest_obligations(m["journeys"] + m["checks"], P.QA)
    reg.register(m, P.REQV, produced_by=P.AGENT)
    store = P.ProductEvidenceStore(P.PROJECT, P.CLOCK, human_roles=lambda i: P.ROLES.get(i, ()))
    return P.ProductValidationService(P.PROJECT, P.CLOCK, reg, store, P.SERVICES, human_roles=lambda i: P.ROLES.get(i, ()), browser_image=None,
                                      deployed=deployed)


@P.needs_grader
def test_the_release_file_itself_is_validated_on_staging(tmp_path):
    """AT-FR-VR-37, the honest run: the session is about the release's digest and passes."""
    s = staged()
    sess = s.validate(sample(tmp_path), "STAGING", P.REQV, environment=P.ENV, release=built(tmp_path))
    assert sess.record["verdict"] == "PASS", sess.record["reasons"]
    assert sess.record["binding"]["artifact"] == DIGEST and s.validation_ok(DIGEST, "STAGING", P.REQV, P.ENV)


@P.needs_grader
def test_a_faulty_release_fails_although_its_source_is_right(tmp_path):
    """AT-FR-VR-37, negative: a session that built the source again would pass here."""
    s = staged()
    sess = s.validate(sample(tmp_path), "STAGING", P.REQV, environment=P.ENV, release=built(tmp_path, "no_persistence"))
    assert sess.record["verdict"] == "FAIL" and not s.validation_ok(DIGEST, "STAGING", P.REQV, P.ENV)


@P.needs_grader
def test_nothing_is_validated_on_staging_that_does_not_run_there(tmp_path):
    source, release = sample(tmp_path), built(tmp_path)
    for s, about in ((staged(lambda digest: False), release), (staged(lambda digest: None), release), (staged(), None),
                     (staged(), ReleaseUnderTest("sha256:" + "b" * 64, release.artifact))):
        with pytest.raises(PolicyDenied, match="CONFIRMED staging deployment"):
            s.validate(source, "STAGING", P.REQV, environment=P.ENV, release=about)
