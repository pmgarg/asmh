"""P0C-09: two evidence tools ended 0 with a mismatch printed, or with nothing scanned at all. Runs the real tools, no spend."""
import json
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
INV = ROOT / "implementation/baseline-inventory.json"


def _reconcile(inventory):
    r = subprocess.run([sys.executable, str(ROOT / "tools/reconcile_inventory.py"), str(ROOT / "design/baseline"), str(inventory)],
                       capture_output=True, text=True)
    return r.returncode, json.loads(r.stdout)["differs"]


def test_the_inventory_of_the_kit_agrees_with_the_baseline():
    assert _reconcile(INV) == (0, [])


@pytest.mark.parametrize("change,named", [
    (lambda i: i["requirements"].__delitem__(slice(0, 5)), "requirements.missing_in_inv"),
    (lambda i: i["requirements"][0].update(mc="Yes" if i["requirements"][0]["mc"] == "No" else "No"), "requirements.mc"),
    (lambda i: i["requirements"].append(dict(i["requirements"][0])), "requirements.records"),
    (lambda i: i["stories"][3].update(title="another"), "stories.title_mismatch"),
    (lambda i: i["research_cards"].pop(), "research_cards.missing"),
    (lambda i: i["risks"].pop(), "risks.missing"),
    (lambda i: i["phase_exit_checks"].clear(), "no phase exit checks")])
def test_any_difference_ends_one_and_is_named(tmp_path, change, named):
    inv = json.loads(INV.read_text())
    change(inv)
    p = tmp_path / "inv.json"
    p.write_text(json.dumps(inv))
    rc, differs = _reconcile(p)
    assert rc == 1 and named in differs


TASK = "rate-limiter"                       # a repository task with its own start state: nothing is fetched


def _scan(run, *args):
    r = subprocess.run([sys.executable, str(ROOT / "tools/scan_retained_snapshots.py"), "--run-dir", str(run), "--task", TASK, *args],
                       capture_output=True, text=True, cwd=ROOT)
    return r.returncode, (json.loads(r.stdout) if r.stdout else {}), r.stderr


def _snapshot(tmp_path):
    d = tmp_path / f"run/F/{TASK}/trial-1/sample-1/snapshots/snap/step-1"
    d.mkdir(parents=True)
    (d / "new.py").write_text("import socket\n")
    return tmp_path / "run", d


def test_a_whole_scan_ends_zero_and_shows_what_it_found(tmp_path):
    run, _ = _snapshot(tmp_path)
    rc, out, _ = _scan(run)
    assert rc == 0 and out["not_scanned"] == [] and out["summary"][TASK]["snapshots"] == 1
    assert [m["pattern"] for m in out["matches"]] == ["network"]


@pytest.mark.parametrize("empty", [False, True])
def test_a_run_directory_without_snapshots_is_no_clean_scan(tmp_path, empty):
    if empty:
        (tmp_path / "run").mkdir()
    rc, out, _ = _scan(tmp_path / "run")
    assert rc == 1 and out["not_scanned"] == [{"task": TASK, "why": "no snapshot of this task in the run directory"}]


def test_a_file_too_large_to_scan_is_named(tmp_path):
    run, d = _snapshot(tmp_path)
    (d / "big.txt").write_bytes(b"x" * 2_000_001)
    rc, out, _ = _scan(run)
    assert rc == 1 and [n["file"] for n in out["not_scanned"]] == ["big.txt"] and len(out["matches"]) == 1


def test_a_task_nobody_has_is_refused(tmp_path):
    rc, _, err = _scan(tmp_path, "--task", "rate-limitr")
    assert rc == 2 and "no such task" in err
