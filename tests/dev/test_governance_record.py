"""SI-02: the required check of PRs into governance/phase1-controls (tools/check_governance_record.py)."""
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("check_governance_record", ROOT / "tools/check_governance_record.py")
cgr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cgr)

KEY = "ssh-ed25519:SHA256:owner"
ENTRY = {"run": "r1", "purpose": "p", "workstream": "A", "reserved_usd": 5.0, "usd": None}
DONE = {**ENTRY, "run": "r0", "usd": 1.0}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")

    class R:
        def git(self, *a):
            return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True,
                                  capture_output=True, text=True).stdout.strip()

        def put(self, path, value):
            p = tmp_path / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(value if isinstance(value, str) else json.dumps(value, indent=1) + "\n")

        def commit(self):
            self.git("add", "-A")
            self.git("commit", "-qm", "x")
            return self.git("rev-parse", "HEAD")

        def ledger(self, entries, **kw):
            self.put(cgr.LEDGER, {"cap_usd": 20.0, "cap_decision": "card", **kw, "entries": entries})

        def checkpoints(self, *cps):
            self.put(cgr.CHECKPOINTS, {"format": "f/1", "checkpoints": list(cps)})

        def errors(self, body=""):
            return cgr.check("base", self.commit(), body)

    r = R()
    r.git("init", "-qb", "base")
    r.ledger([DONE, ENTRY])
    r.checkpoints(cp(1))
    r.put(cgr.REGISTER, {"entries": [{"role": "OWNER_APPROVER", "status": "ACTIVE", "key_id": KEY}]})
    r.put("governance/change-requests/CR-1.md", "one\n")
    r.commit()
    r.git("checkout", "-qb", "pr")
    return r


def cp(gen, key=KEY, sig="s"):
    return {"body": {"generation": gen, "reviewer": {"key_id": key}}, "signature": sig}


def line(sha):
    return f'Intro\r\n\r\nOwner approval: "Approve, up to $5" 2026-12-26 15:42 UTC commit {sha}\r\n'


def test_actual_cost_and_signed_checkpoint_need_no_new_approval(repo):
    repo.ledger([DONE, {**ENTRY, "usd": 2.5, "actions_run": "u", "note": "n"}])
    repo.checkpoints(cp(1), cp(2))
    assert repo.errors() == []


@pytest.mark.parametrize("change", [
    lambda r: r.ledger([DONE, ENTRY, {**ENTRY, "run": "r2"}]),
    lambda r: r.ledger([DONE, ENTRY], cap_usd=30.0, cap_decision="new card"),
    lambda r: r.ledger([DONE, ENTRY], scope="more"),
    lambda r: r.ledger([DONE, {**ENTRY, "purpose": "other"}]),
    lambda r: r.ledger([{**DONE, "note": "rewritten"}, ENTRY]),
    lambda r: r.put("governance/change-requests/CR-1.md", "two\n"),
    lambda r: r.put(cgr.REGISTER, {"entries": []}),
    lambda r: r.put(".github/workflows/x.yml", "x\n")])
def test_everything_else_needs_the_owner_and_passes_with_his_approval(repo, change):
    change(repo)
    assert any(e.startswith("approval:") for e in repo.errors())
    assert cgr.check("base", "pr", line(repo.git("rev-parse", "pr"))) == []


@pytest.mark.parametrize("entries,kw", [
    ([ENTRY], {}), ([{**DONE, "usd": 0.5}, ENTRY], {}), ([DONE, {**ENTRY, "reserved_usd": 6.0}], {}),
    ([DONE, ENTRY], {"cap_usd": 30.0}), ([DONE, {**ENTRY, "usd": 5.5}], {}),
    ([DONE, ENTRY, {**ENTRY, "run": "r2", "reserved_usd": 15.0}], {})])
def test_ledger_history_and_cap_hold_even_with_approval(repo, entries, kw):
    repo.ledger(entries, **kw)
    sha = repo.commit()
    assert any(e.startswith("ledger:") for e in cgr.check("base", sha, line(sha)))


@pytest.mark.parametrize("cps", [[], [cp(9)], [cp(1), cp(2, key="ssh-ed25519:SHA256:other")], [cp(1), cp(2, sig="")]])
def test_checkpoints_are_append_only_and_signed_by_the_owner(repo, cps):
    repo.checkpoints(*cps)
    assert any(e.startswith("checkpoints:") for e in repo.errors())


def test_a_key_added_by_the_same_pr_does_not_make_its_checkpoint_valid(repo):
    repo.checkpoints(cp(1), cp(2, key="new"))
    repo.put(cgr.REGISTER, {"entries": [{"role": "OWNER_APPROVER", "status": "ACTIVE", "key_id": "new"}]})
    sha = repo.commit()
    assert any(e.startswith("checkpoints:") for e in cgr.check("base", sha, line(sha)))


def test_a_change_after_the_approval_voids_it_but_a_base_merge_does_not(repo):
    repo.put("governance/change-requests/CR-2.md", "approved\n")
    ok = repo.commit()
    repo.git("checkout", "-q", "base")
    repo.put("governance/change-requests/CR-1.md", "moved on\n")
    repo.commit()
    repo.git("checkout", "-q", "pr")
    repo.git("merge", "-q", "--no-edit", "base")
    assert cgr.check("base", "pr", line(ok)) == []
    repo.put("governance/change-requests/CR-2.md", "approved, and more\n")
    assert any("no longer the one approved" in e for e in repo.errors(line(ok)))


def test_whitespace_binary_and_mode_changes_void_the_approval(repo):
    repo.put("governance/a.md", "a b\n")
    (Path("blob.bin")).write_bytes(b"\0\1")
    ok = repo.commit()
    for change in (lambda: repo.put("governance/a.md", "a  b\n"), lambda: Path("blob.bin").write_bytes(b"\0\2"),
                   lambda: Path("governance/a.md").chmod(0o755)):
        change()
        assert any("no longer the one approved" in e for e in repo.errors(line(ok)))
        repo.git("reset", "-q", "--hard", ok)


def test_approval_must_be_one_line_and_name_a_commit_of_the_pr(repo):
    repo.put("governance/change-requests/CR-1.md", "two\n")
    sha = repo.commit()
    for body in ("", "Owner approval: yes", line(sha) + line(sha), line(repo.git("rev-parse", "base"))[:-10] + "zz",
                 line("0" * 40)):
        assert any(e.startswith("approval:") for e in cgr.check("base", sha, body)), body
    assert cgr.check("base", sha, line(repo.git("rev-parse", "base"))) != []       # approved nothing yet


def test_malformed_or_removed_records_and_empty_prs_fail(repo):
    assert cgr.check("base", "pr", "") == ["the PR changes nothing"]
    repo.put("governance/x.json", "{")
    repo.git("rm", "-q", cgr.CHECKPOINTS)
    errs = repo.errors()
    assert any("not JSON" in e for e in errs) and any("removed" in e for e in errs)
