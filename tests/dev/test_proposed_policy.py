"""The policy bundle that CR-0112 proposes lies in `data/proposed-policy-1.2.0`, so that its two signers find exactly the reviewed bytes in their own clone.

Both signed it on 31 December 2026; the tests of the later phases run under it. The product's own bundle stays the one of phase 2 until a later phase is
enabled. policy_fixtures.copy_phase4 builds the same content from that one, for the tests that need another signer."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.policy.api import BundleRefused, PolicyBundleRegistry, PolicyTrust
from tests.dev.policy_fixtures import ROOT, copy_phase4, signed_1_2_0

LIES = ROOT / "tests/dev/data/proposed-policy-1.2.0"
REVIEWED = "sha256:20cc7d6c8520a36fb156e2154bed3471035095ea95a7ba18e370a489d2b4ef57"


def _files(at: Path) -> dict[str, bytes]:
    return {str(p.relative_to(at)): p.read_bytes() for p in at.rglob("*") if p.is_file() and p.parent.name != "signatures"}


def test_what_the_signers_find_is_what_was_reviewed_and_what_the_tests_run_under(tmp_path):
    assert _files(LIES) == _files(copy_phase4(tmp_path / "bundle"))
    assert subprocess.run(["sh", str(ROOT / "tools/bundle_digest.sh"), str(LIES)], capture_output=True, text=True, check=True).stdout.strip() == REVIEWED


def test_it_holds_the_signatures_of_its_two_registered_signers():
    reg = signed_1_2_0()
    on, _ = reg.active()
    assert (on.author, on.reviewer, on.digest, on.version) == ("prateek", "neha", REVIEWED, "1.2.0-phase4.0")
    reg.close()


@pytest.mark.parametrize("change,why", [("a rule", "does not name this bundle's digest"), ("no second signature", "unreviewed")])
def test_with_a_changed_rule_or_one_signature_it_is_refused(tmp_path, change, why):
    at = shutil.copytree(LIES, tmp_path / "bundle")
    if change == "a rule":
        (at / "policy/deploy.rego").write_text((at / "policy/deploy.rego").read_text() + "\n")
    else:
        envelope = json.loads((at / "signatures/bundle.dsse.json").read_text())
        (at / "signatures/bundle.dsse.json").write_text(json.dumps({**envelope, "signatures": envelope["signatures"][:1]}))
    reg = PolicyBundleRegistry(PolicyTrust.from_file(ROOT / "governance/policies/policy-signers.json"))
    with pytest.raises(BundleRefused, match=why):
        reg.load(at)
