"""CR-0012 amendment 3 after the checkpoint 12 review (D1-D4): the UNSIGNED pre-attestation format of checkpoint 12 is
gone. Its positive and negative cases moved to D's tests/dev/test_qa_preattestation_signed.py (signed attestation,
SSH-Ed25519 QA signer register); this file keeps the regression that nothing of the old shape is accepted: a record
that only names a QA human (no body/signature pair, or a signature by no registered QA key) registers nothing."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, record_digest
from asmh.verify.api import ProductValidation
from asmh.verify.protected_store import EVAL_OPERATOR
from asmh.verify.qa_signers import QaSignerRegister, template_digests
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV

TEMPLATE = TPV.SIM_MANIFEST
PROTOCOL = "sha256:" + "a" * 64
clock = lambda: "2026-12-13T12:30:00Z"        # noqa: E731


def _old_format():
    """What checkpoint 12 accepted: a dict naming the QA human, digests and criteria, with no signature."""
    d = template_digests(TEMPLATE)
    return {"qa": dict(TPV.QA), "template_digest": d["template_digest"], "obligations": d["obligations"],
            "criteria": {TPV.C1: {"given": "g", "when": "w", "then": "t"}}, "attested_at": clock(),
            "digest": record_digest({"t": d["template_digest"]})}


@pytest.mark.parametrize("given", ["old format", "body without signature", "forged signature"])
def test_an_unsigned_or_forged_preattestation_registers_nothing(given):
    p = IF.Platform(InMemoryStateStore())
    IF.to_implementation(p)
    pv = ProductValidation(p.eng, clock, services_of=lambda pid: {}, qa_signers=lambda: QaSignerRegister([]))
    d = template_digests(TEMPLATE)
    att = {"old format": _old_format(),
           "body without signature": {"body": _old_format()},
           "forged signature": {"body": _old_format(), "signature": "-----BEGIN SSH SIGNATURE-----\nAAAA\n"}}[given]
    with pytest.raises(PolicyDenied):
        pv.register_preattested(p.prj, TEMPLATE, att, registrar=EVAL_OPERATOR,
                                approved_digests={d["template_digest"], *d["obligations"].values()},
                                protocol_digest=PROTOCOL, operator_allowed=lambda pid: True)
    with p.eng.store.read() as u:
        assert not list(u.projections.list("record:runtime_manifest"))
