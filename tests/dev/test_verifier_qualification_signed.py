"""Review N07 (S1.9.9, K3 section 10): a verifier qualification is K3 signed evidence (typed record, signed by the
verification controller through B's signing service) and qualifies only when authenticated, VALID, measured on the
current verifier version and executor identity, at the required isolation class, on an owner-approved HELD_OUT suite.
The held-out suite here is a SYNTHETIC fixture (the real Z6 suite never reaches builders)."""
from __future__ import annotations

import base64
import copy
import json

import pytest

from asmh.core.api import PolicyDenied, canonical_json
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE
from asmh.verify import qualification as Q
from asmh.verify.typed_records import TYPED_RECORD_PREDICATE, typed_statement, verify_typed_record
from tests.dev.test_evidence import signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verifier_qualification import write_suite
from tests.dev.test_verify_service import needs_grader


@pytest.fixture(scope="module")
def held_out(tmp_path_factory):
    root = write_suite(tmp_path_factory.mktemp("synthetic-z6") / "calc-heldout", kind="HELD_OUT")
    return root, Q.run_suite(root)


class Microvm:
    """An executor that CLAIMS a microVM: its identity differs from the one the qualification was measured on."""
    def __init__(self, inner):
        self.inner = inner

    def identity(self):
        return dict(self.inner.identity(), isolation="MICROVM")


@needs_grader
def test_a_signed_qualification_is_authenticated_and_its_bindings_come_from_the_envelope(held_out, signer, verifier):  # noqa: F811
    root, res = held_out
    env = Q.sign_result(res, signer)
    rep, b, who = verify_typed_record(env, verifier, Q.REPORT_SCHEMA)
    assert who == "asmh-verification-controller" and rep == res["report"] and rep["status"] == "VALID"
    assert b["suite"] == {"id": "calc-dev-1", "kind": "HELD_OUT", "digest": Q.suite_digest(root)}
    assert b["executor"]["isolation"] == "CONTAINER_NOT_MICROVM" and b["verifier_version"] == res["verifier_version"]
    ex, ok = Q.DockerExecutor(), [Q.suite_digest(root)]
    # the container executor never meets the microVM requirement (NFR-SE-01), whatever else holds
    assert Q.qualification_problems(env, ex, ok, verifier) == [
        "the qualification ran under isolation CONTAINER_NOT_MICROVM, MICROVM is required (NFR-SE-01)"]
    assert Q.qualification_problems(env, ex, ok, verifier, required_isolation="CONTAINER_NOT_MICROVM") == []
    assert any("not an owner-approved" in p for p in Q.qualification_problems(env, ex, [], verifier,
                                                                              required_isolation="CONTAINER_NOT_MICROVM"))


@needs_grader
def test_unsigned_tampered_or_relabelled_qualifications_never_qualify(held_out, signer, verifier):  # noqa: F811
    root, res = held_out
    ex, ok, iso = Q.DockerExecutor(), [Q.suite_digest(root)], {"required_isolation": "CONTAINER_NOT_MICROVM"}
    env = Q.sign_result(res, signer)
    assert any("not authenticated" in p for p in Q.qualification_problems(res, ex, ok, verifier, **iso))  # bare result
    st = json.loads(base64.b64decode(env["payload"]))
    for change in (lambda s: s["predicate"]["bindings"]["executor"].update(isolation="MICROVM"),
                   lambda s: s["predicate"]["bindings"]["suite"].update(kind="HELD_OUT", id="other"),
                   lambda s: s["predicate"]["record"].update(status="VALID", verifier_version="x")):
        forged = copy.deepcopy(st)
        change(forged)
        forged["subject"] = typed_statement(Q.REPORT_SCHEMA, forged["predicate"]["record"],
                                            forged["predicate"]["bindings"])["subject"]
        bad = dict(env, payload=base64.b64encode(canonical_json(forged)).decode())
        assert any("not authenticated" in p for p in Q.qualification_problems(bad, ex, ok, verifier, **iso))
    with pytest.raises(PolicyDenied):                               # only the verification controller signs it
        signer.sign("asmh-build-service", canonical_json(typed_statement(
            Q.REPORT_SCHEMA, res["report"], {"suite": res["suite"]})), IN_TOTO_PAYLOAD_TYPE)
    assert TYPED_RECORD_PREDICATE in verifier.record_signers


@needs_grader
def test_a_public_suite_another_executor_or_changed_code_never_qualify(held_out, signer, verifier, monkeypatch,  # noqa: F811
                                                                      tmp_path):
    root, res = held_out
    ex, ok, iso = Q.DockerExecutor(), [Q.suite_digest(root)], {"required_isolation": "CONTAINER_NOT_MICROVM"}
    public = Q.sign_result(dict(res, suite=dict(res["suite"], kind="PUBLIC_DEV")), signer)
    assert any("only a held-out suite" in p for p in Q.qualification_problems(public, ex, ok, verifier, **iso))
    env = Q.sign_result(res, signer)
    probs = Q.qualification_problems(env, Microvm(ex), ok, verifier)          # a relabelled executor
    assert any("another verifier version" in p for p in probs) and any("not the current executor" in p for p in probs)
    import shutil
    fake = tmp_path / "verify"
    shutil.copytree(Q.VERIFY_ROOT, fake, ignore=shutil.ignore_patterns("__pycache__", "images"))
    (fake / "service.py").write_text((fake / "service.py").read_text() + "\n# changed\n")
    monkeypatch.setattr(Q, "VERIFY_ROOT", fake)
    assert any("another verifier version" in p for p in Q.qualification_problems(env, ex, ok, verifier, **iso))
