"""tools/kvm_phase2_legs.py: a phase 2 KVM artifact says which legs ran, and a partial one is no evidence for the rest (SW4-08)."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from tools import kvm_phase2_legs as L

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/kvm-phase2.yml").read_text()
GOOD = '<testsuites><testsuite><testcase name="test_a"/></testsuite></testsuites>'


def results(tmp_path, *names, **other):
    for n in names:
        (tmp_path / f"{n}.xml").write_text(GOOD)
    for n, text in other.items():
        (tmp_path / f"{n.replace('_', '-')}.xml").write_text(text)
    return tmp_path


def test_a_product_only_job_passes_its_request_and_is_refused_as_evidence_for_every_leg(tmp_path, capsys):
    d = results(tmp_path, *[n for n, product in L.LEGS.items() if product])
    assert L.main(["write", str(d), "--requested", "product"]) == 0
    doc = json.loads((d / "legs.json").read_text())
    assert doc["requested"] == "product" and doc["complete"] is False and doc["legs"]["arm-session"]["ran"] is False
    assert L.main(["check", str(d)]) == 1 and L.main(["write", str(d), "--requested", "all"]) == 1
    assert "arm-session: NOT PASSED" in capsys.readouterr().out


def test_every_leg_passed_is_evidence(tmp_path):
    d = results(tmp_path, *L.LEGS)
    assert L.main(["write", str(d), "--requested", "all"]) == 0 and L.main(["check", str(d)]) == 0


@pytest.mark.parametrize("text", [
    "<testsuites><testsuite/></testsuites>",
    '<testsuites><testsuite><testcase name="a"/><testcase name="b"><skipped/></testcase></testsuite></testsuites>',
    '<testsuites><testsuite><testcase name="a"><failure/></testcase></testsuite></testsuites>',
    '<testsuites><testsuite><testcase name="a"><error/></testcase></testsuite></testsuites>',
    "<testsuites>",
])
def test_an_empty_skipped_failed_or_broken_report_is_no_pass(tmp_path, text):
    d = results(tmp_path, *[n for n in L.LEGS if n != "product-vm"], product_vm=text)
    assert L.main(["check", str(d)]) == 1 and L.main(["write", str(d), "--requested", "product"]) == 1


def test_the_workflow_writes_one_report_for_each_leg_and_no_other():
    assert set(re.findall(r'--junitxml="\$RUNNER_TEMP/kvm-results/([\w-]+)\.xml"', WORKFLOW)) == set(L.LEGS)
    assert "tools/kvm_phase2_legs.py write" in WORKFLOW
