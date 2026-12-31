"""The policy bundle that CR-0112 proposes lies in `data/proposed-policy-1.2.0`, so that its two signers find exactly the reviewed bytes in their own clone.

It is not in force: nothing loads it, and it holds no signature. The tests build the same bundle from the one in force (policy_fixtures.copy_phase4)."""
import subprocess
from pathlib import Path

from tests.dev.policy_fixtures import ROOT, copy_phase4

LIES = ROOT / "tests/dev/data/proposed-policy-1.2.0"
REVIEWED = "sha256:20cc7d6c8520a36fb156e2154bed3471035095ea95a7ba18e370a489d2b4ef57"


def _files(at: Path) -> dict[str, bytes]:
    return {str(p.relative_to(at)): p.read_bytes() for p in at.rglob("*") if p.is_file() and p.parent.name != "signatures"}


def test_what_the_signers_find_is_what_was_reviewed_and_what_the_tests_run_under(tmp_path):
    assert _files(LIES) == _files(copy_phase4(tmp_path / "bundle"))
    assert subprocess.run(["sh", str(ROOT / "tools/bundle_digest.sh"), str(LIES)], capture_output=True, text=True, check=True).stdout.strip() == REVIEWED
