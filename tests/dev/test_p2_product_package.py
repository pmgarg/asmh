"""S2.7.7 generated product repository package (FR-DT-08; LLD C18.7; final audit J10).

Acceptance (AT-FR-DT-08): a generated package for a sample project; a hand edit is detected by digest; a protected
test or held-out task never appears in the package. A fresh agent finds constraints, build and test commands and
design decisions from AGENTS.md alone.
"""
from __future__ import annotations

import dataclasses

import pytest

from asmh.core.interfaces import PolicyDenied, new_id
from asmh.thread.product_package import ProtectedSet, Sources, check, generate, own_files

REQ, REQ_SECRET, PRJ, CON = new_id("req"), new_id("req"), new_id("prj"), new_id("con")
HELD = "SEALED-2-task-17"


def sample(**kw):
    s = Sources(project={"id": PRJ, "name": "Expense approvals", "purpose": "Submit and approve expenses."},
                requirements=[{"id": REQ, "version": 2, "title": "Manager approval", "statement": "A manager approves.",
                               "priority": "MANDATORY", "criteria": [{"id": f"{REQ}.AC1", "text": "approve sets APPROVED"}]},
                              {"id": REQ_SECRET, "version": 1, "title": "secret", "data_class": "SECRET"}],
                decisions=[{"id": "ADR-001", "version": 1, "title": "SQLite storage", "status": "ACCEPTED",
                            "context": "small", "decision": "use SQLite", "consequences": "single node"}],
                contracts=[{"id": "IF-APPROVE", "version": 1, "kind": "API_OPERATION", "name": "approve",
                            "signature": {"method": "POST", "path": "/expenses/{id}/approve"}}],
                boundaries=[{"id": "BND-1", "version": 1, "module": "app.api", "may_import": ["app.domain"]}],
                constraints=[{"id": CON, "version": 1, "priority": "MANDATORY", "statement": "no network in tests"}],
                build_and_test={"id": "BT-1", "version": 3, "commands": {"build": "uv sync", "test": "uv run pytest -q"}},
                procedures=[{"id": "OP-1", "version": 1, "title": "Restore", "text": "restore from backup"}],
                knowledge=[{"id": "DK-1", "version": 1, "title": "Approval limits", "text": "over 1000 needs two"}],
                limitations=[{"id": "KL-1", "version": 1, "title": "Single node", "text": "no HA"}],
                protected_paths=["tests/protected/", ".github/"])
    return dataclasses.replace(s, **kw)


PROT = ProtectedSet(ids=frozenset({"TEST-PROT-1", HELD}), digests=frozenset({"sha256:" + "ee" * 32}),
                    markers=frozenset({"EVALUATOR_CONFIG"}))


def test_package_layout_and_agent_entry_point():
    files = generate(sample(), PROT)
    assert {"AGENTS.md", "README.md", f"specs/{REQ}.md", "architecture/decisions/ADR-001.md",
            "architecture/contracts/IF-APPROVE.md", "architecture/boundaries/dependency-rules.md",
            "engineering/build-and-test.md", "engineering/operating-procedures.md", "engineering/domain-knowledge.md",
            "engineering/known-limitations.md"} <= set(files)
    a = files["AGENTS.md"]
    assert "uv run pytest -q" in a and "no network in tests" in a and "ADR-001" in a and "tests/protected/" in a
    assert all(t.startswith("<!-- asmh-generated {") for t in files.values())
    assert "secret" not in "".join(files.values()).lower().replace("secrets", "")      # SECRET data class dropped
    assert generate(sample(), PROT) == files                                           # deterministic


def test_hand_edit_detected_and_becomes_a_proposal():
    files = generate(sample(), PROT)
    disk = dict(files)
    disk["architecture/decisions/ADR-001.md"] = files["architecture/decisions/ADR-001.md"].replace("use SQLite", "use Postgres")
    r = check(disk, sample(), PROT)
    assert r["hand_edited"] == ["architecture/decisions/ADR-001.md"] and r["proposals"][0]["kind"] == "PACKAGE_HAND_EDIT"
    assert check(files, sample(), PROT) == {"stale": [], "hand_edited": [], "missing": [], "extra": [], "proposals": [],
                                            "leaks": []}


def test_stale_when_source_changes():
    files = generate(sample(), PROT)
    s2 = sample(decisions=[{"id": "ADR-001", "version": 2, "title": "SQLite storage", "status": "ACCEPTED",
                            "context": "small", "decision": "use SQLite in WAL mode", "consequences": "single node"}])
    r = check(files, s2, PROT)
    assert "architecture/decisions/ADR-001.md" in r["stale"] and "AGENTS.md" in r["stale"]
    del files["README.md"]
    assert check(files, sample(), PROT)["missing"] == ["README.md"]


def test_protected_items_never_exported():
    s = sample(requirements=[*sample().requirements, {"id": "TEST-PROT-1", "version": 1, "title": "protected test"},
                             {"id": new_id("req"), "version": 1, "title": "held", "held_out": True}])
    files = generate(s, PROT)
    blob = "".join(files.values())
    assert "TEST-PROT-1" not in blob and "held" not in blob.replace("threshold", "")
    leaky = sample(knowledge=[{"id": "DK-2", "version": 1, "title": "Benchmarks", "text": f"see {HELD} for the grader"}])
    with pytest.raises(PolicyDenied, match="protected"):
        generate(leaky, PROT)
    marker = sample(procedures=[{"id": "OP-2", "version": 1, "title": "x", "text": "EVALUATOR_CONFIG lives at /eval"}])
    with pytest.raises(PolicyDenied):
        generate(marker, PROT)
    files["engineering/domain-knowledge.md"] += f"\n{HELD}\n"
    assert check(files, sample(), PROT)["leaks"]


def test_two_ids_never_share_a_file_and_text_after_the_header_is_no_part_of_it():
    """Verifier's notes to V-P2-04: ids that differ only in special signs, and a body with the end of a comment in it."""
    ifaces = [{"id": i, "version": 1, "kind": "API", "name": i} for i in ("IF-a/b", "IF-a b", "IF-a-b", "..", "/", " ")]
    files = generate(sample(contracts=ifaces), PROT)
    made = [p for p in files if p.startswith("architecture/contracts/")]
    assert len(made) == 6 and "architecture/contracts/IF-a-b.md" in made and all(".." not in p for p in made)
    odd = sample(requirements=[{"id": REQ, "version": 2, "title": "t", "statement": "The page keeps {{x}} -->\nand\n<!-- {\"a\":1} -->\nin its head."}])
    assert check(generate(odd, PROT), odd, PROT)["hand_edited"] == []


def test_a_readme_without_the_generated_header_is_the_products_own():
    """P2C-07: a brownfield README, or one a builder wrote, was a hand edit of the package: one escalation to the owner per version of it."""
    files = generate(sample(), PROT)
    own = "# simdjson\nParsing gigabytes of JSON per second\n"
    r = check({**files, "README.md": own}, sample(), PROT)
    assert r == {"stale": [], "hand_edited": [], "missing": [], "extra": [], "proposals": [], "leaks": []} and own_files({"README.md": own}) == {"README.md"}
    assert check({"README.md": own, "src/a.cpp": "int x;"}, sample(), PROT)["proposals"] == []
    # an edit of the generated one still is one, also when it breaks the header, and so is any other package file without a header
    for path, text in (("README.md", files["README.md"] + "\nmore\n"), ("README.md", files["README.md"].replace("{", "", 1)),
                       ("AGENTS.md", "# mine\n"), ("engineering/build-and-test.md", "# mine\n")):
        assert check({**files, path: text}, sample(), PROT)["hand_edited"] == [path], (path, text[:40])
    # what the product put on the package branch itself is compared without the exception, so nothing there is lost unseen
    assert check({**files, "README.md": own}, sample(), PROT, own=())["hand_edited"] == ["README.md"]
    assert check({**files, "README.md": f"{HELD}\n"}, sample(), PROT)["leaks"]
