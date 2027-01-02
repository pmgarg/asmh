"""The free rehearsal of E07's path: the protected free run (tests/dev/kvm_real_protected_e05.py) through the same private launcher
as the paid trial (tests/dev/kvm_real_e07_trial.py). Its suite is the independent reviewer's rehearsal suite, which is no secret, so the
whole report is published next to the summary.

The same dispatch then runs the data-protection drill on the runner's own encrypted volumes, with synthetic records only
(tests/dev/data_protection_drill.py), and adds its record to the report."""
import json
import os
from pathlib import Path

from tests.dev.acceptance_run import run_private


def test_the_protected_free_run_goes_through_the_private_launcher():
    done = run_private(Path(__file__).resolve(), "kvm_real_protected_e05.py", publish_report=True)
    assert done["exit"] == 0, "the rehearsal did not pass; its log and report are on the runner"


def test_the_data_protection_acceptance_tests_hold_on_this_hosts_volumes(identity_keys):
    from tests.dev import data_protection_drill
    done = data_protection_drill.run(identity_keys, checkout=Path(__file__).resolve().parents[2])
    print(f"DATA PROTECTION DRILL: {json.dumps(done, sort_keys=True)}", flush=True)
    if os.environ.get("ASMH_KVM_REPORT"):
        f = Path(os.environ["ASMH_KVM_REPORT"])
        report = json.loads(f.read_text(encoding="utf-8")) if f.is_file() else {}
        f.write_text(json.dumps({**report, "data_protection_drill": done}, indent=1, sort_keys=True), encoding="utf-8")
