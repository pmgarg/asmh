"""tools/requirement_checklist.py (owner standing rule 2026-12-18 19:04 UTC; rebuilt for CP23-01): every requirement of
the phase is a row, the counts add up, and no row is BUILDER_VALIDATED unless every frozen acceptance test (AT) is
explicitly mapped to test functions that passed on the candidate at the required level with identified positive and
negative assertions and a builder verdict; DONE (CP25) = INDEPENDENTLY_VERIFIED, the signed independent verdict. Synthetic fail-closed cases: tests/dev/test_cp24_requirement_map.py."""
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_map as M  # noqa: E402

LV = {lvl: i for i, lvl in enumerate(M.LEVELS)}


def test_every_phase1_requirement_is_a_row_and_done_needs_an_executed_mapped_acceptance_test():
    rows = RC.checklist("1")
    rtm = [r["req_id"] for r in csv.DictReader((ROOT / "design/baseline/07-rtm.csv").open()) if r["phase"].strip() == "1"]
    assert [r["requirement"] for r in rows] == rtm
    assert {r["status"] for r in rows} <= set(RC.STATUSES) and "ACCEPTED" not in RC.STATUSES
    c = RC.counts(rows)
    assert sum(c["all"][s] for s in RC.STATUSES) == len(rows) == 152
    assert c["all"]["DONE"] == c["all"]["INDEPENDENTLY_VERIFIED"]          # CP25: DONE is the independent verdict
    assert c["mandatory"]["total"] == 94
    for r in rows:
        if r["status"] in ("BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED"):
            assert r["reached"] == r["status"] and r["acceptance_tests"], r
            assert r["blocked_on"] == ("REVIEW" if r["status"] == "BUILDER_VALIDATED" else None), r
            for a in r["acceptance_tests"]:
                assert a["nodes"] and not a["unexecuted_nodes"] and a["builder_verdict"] == "PROVES", r
                assert a["positive"] and a["negative"]
                assert {x["node"] for x in a["positive"] + a["negative"]} <= set(a["executed_nodes"])
                assert any(x["scenario"] for x in a["positive"]) and any(x["scenario"] for x in a["negative"]), r
                assert LV[a["provided_level"]] >= LV[a["required_level"]], r
                assert all(e["commit"] and len(e["junit_sha256"]) == 64 for e in a["execution"]), r
                # CP24 (stricter): every mapped node passed in a CI record; a LOCAL-only node never validates
                assert set(a["nodes"]) <= set(a["ci_executed_nodes"]) and not a["local_only_nodes"], r
                assert any(e["source"] == "CI" and e["ci"]["artifact_digest"] for e in a["execution"]), r
                if r["status"] == "INDEPENDENTLY_VERIFIED":
                    assert a["independent_verdict"]["verdict"] == "VERIFIED", r
        else:
            assert r["independent_verdict"] is None
        if any(a["local_only_nodes"] for a in r["acceptance_tests"]):
            assert r["reached"] not in ("EXECUTED", "BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED"), r
        if any(not a["nodes"] for a in r["acceptance_tests"]) or not r["acceptance_tests"]:
            assert r["reached"] not in ("BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED") and \
                any("no executable test" in x or "mapping" in x for x in r["reasons"]), r
        if r["status"] != "INDEPENDENTLY_VERIFIED":
            assert r["blocked_on"] in ("CODE", "KVM", "OWNER", "CR", "PHASE", "REVIEW") and r["reasons"], r


def test_a_row_the_per_at_pass_holds_is_never_done_and_says_what_blocks_it():
    held = json.loads(RC.OPEN.read_text())["rows"]
    rows = {r["requirement"]: r for r in RC.checklist("1")}
    assert held and set(held) <= set(rows)
    for rid, h in held.items():
        assert rows[rid]["reached"] not in ("BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED"), rid
        assert rows[rid]["status"] != "DEFERRED", rid
        assert rows[rid]["blocked_on"] == h["blocked_on"] in {"CODE", "KVM", "OWNER", "CR", "PHASE", "REVIEW"}, rid
        assert any(x.startswith("builder hold (per-AT pass") for x in rows[rid]["reasons"]), rid
    for r in rows.values():
        assert (r["status"] == "INDEPENDENTLY_VERIFIED") == (r["blocked_on"] is None), r["requirement"]


def test_an_at_named_only_in_a_file_header_or_comment_maps_no_function():
    """The real tree: tests/dev/test_identity_tools.py names the NFR-SE-02 AT in its header only; the previous checklist
    counted that as mapped. No function references it, so only a hand-checked node with a reason can map it."""
    at = "AT-NFR-" + "SE-02"                            # spelled apart: this function must not reference it itself
    assert at in (ROOT / "tests/dev/test_identity_tools.py").read_text()
    funcs = M.test_functions(ROOT)
    header_file = "tests/dev/test_identity_tools.py::"
    assert not [n for n, f in funcs.items() if n.startswith(header_file) and at in f["ats"]]
    # checkpoint 30 (L2b) added a composed test that names the AT in its own function, the independent review of 28 December 2026
    # (question 3) a second one: only these two reference it
    assert {n for n, f in funcs.items() if at in f["ats"]} == {
        "tests/dev/test_cp30_at_l2b.py::test_at_nfr_se_02_cross_project_access_fails_for_the_planes_identities_and_stores",
        "tests/dev/test_cp30_at_l2b.py::test_at_nfr_se_02_a_run_never_gets_the_working_folder_of_another_project"}
    row = {r["requirement"]: r for r in M.load(M.MAP)["rows"]}["NFR-SE-02"]
    nodes = row["acceptance_tests"][0]["nodes"]
    header_nodes = [n for n in nodes if n["id"].startswith(header_file)]
    assert header_nodes and all(n["basis"] == "HAND_CHECKED" and n["reason"] for n in header_nodes)
    assert all(n["basis"] == "HAND_CHECKED" and n["reason"] for n in nodes if n["basis"] != "REFERENCES_AT")
    src = (ROOT / "tools/requirement_checklist.py").read_text()
    assert '"grep"' not in src and "DEFERRED_STORIES" not in src


def test_the_report_never_says_complete():
    text = RC.render(RC.checklist("1"), "1")
    assert "DONE" in text and "PARTIAL" in text and not re.search(r"(?<![a-z_])complete\b", text.lower())
