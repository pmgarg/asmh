"""Run 25: a BLACK_BOX protected test runs in the controller's driver sandbox, so it reaches the product only at the
address the driver's environment names (ASMH_TARGET, ASMH_TARGET_HOST, ASMH_TARGET_PORT). A submitted black-box test
that never reads it (hard-coded localhost, host or port) is refused at protected_test.submit with a message its author
can act on; nothing is admitted. In-process tests are unaffected."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied
from asmh.verify.api import blackbox_target_problem, mode_problem
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_protected_store as PS
from tests.dev.test_verify_proposals import Ports, submit

HARDCODED = (b"import json, urllib.request\n\n\n"
             b"def test_add_over_http():\n"
             b"    with urllib.request.urlopen('http://127.0.0.1:8080/add?a=2&b=3', timeout=10) as r:\n"
             b"        assert json.load(r)['result'] == 5\n")
HOST_PORT = (b"import os, socket\n\n\n"
             b"def test_port_open():\n"
             b"    socket.create_connection((os.environ['ASMH_TARGET_HOST'], int(os.environ['ASMH_TARGET_PORT']))).close()\n")


def bb(body):
    return PS.ptest(mode="BLACK_BOX", body=body)


TIER1 = {"obligation_of": lambda pid, oid: dict(PS.obligation(), tier=1) if oid == "TO-SUBMIT" else None}
TIER2 = {"obligation_of": lambda pid, oid: dict(PS.obligation(), tier=2) if oid == "TO-SUBMIT" else None}


@pytest.mark.parametrize("body", [HARDCODED, b"def test_x():\n    assert True\n",
                                  b"import requests\n\ndef test_x():\n    requests.get('http://localhost:8080/health')\n"])
def test_a_black_box_test_that_never_reads_the_target_is_refused_with_an_actionable_message(body):
    p = Ports()
    with pytest.raises(PolicyDenied) as e:
        submit(p, test=bb(body), body=body, **TIER2)
    msg = str(e.value)
    assert all(v in msg for v in ("ASMH_TARGET", "ASMH_TARGET_HOST", "ASMH_TARGET_PORT")) and "localhost" in msg
    assert not [r for r in p.store.access_log() if r.action == "admit" and r.allowed]


@pytest.mark.parametrize("body", [TVI.BB_TEST, HOST_PORT])
def test_a_black_box_test_reading_the_target_is_admitted(body):
    p = Ports()
    out = submit(p, test=bb(body), body=body, **TIER2)
    assert p.store.status(p.store.handle_of(out["id"])) == "ACCEPTED"


def test_in_process_tests_of_tier_1_obligations_are_not_affected():
    assert blackbox_target_problem(TVI.BB_TEST) is None
    p = Ports()
    out = submit(p, **TIER1)                                     # PS.ptest() is IN_PROCESS, body reads no target
    assert p.store.status(p.store.handle_of(out["id"])) == "ACCEPTED"


def test_a_test_whose_mode_can_never_satisfy_its_obligation_is_refused_naming_black_box():
    """Run 26: an IN_PROCESS test is CANDIDATE_REPORTED; a tier 2 obligation needs controller observation."""
    p = Ports()
    with pytest.raises(PolicyDenied) as e:
        submit(p, **TIER2)
    msg = str(e.value)
    assert "BLACK_BOX" in msg and "TO-SUBMIT" in msg and "controller-observed" in msg and "ASMH_TARGET" in msg
    assert not [r for r in p.store.access_log() if r.action == "admit" and r.allowed]
    assert mode_problem("IN_PROCESS", {"id": "TO-X", "tier": 1}) is None
    assert mode_problem("BLACK_BOX", {"id": "TO-X", "tier": 2}) is None
