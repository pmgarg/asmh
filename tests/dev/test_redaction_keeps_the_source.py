"""SEC-06, owner decision 27 (27 December 2026): redaction changes protected copies only. It never reaches the source, the caller's
request or the record that audit needs, and what was replaced is counted. All values are synthetic."""
from __future__ import annotations

import json
import subprocess

import pytest

from asmh.adapters import tools as T
from asmh.adapters.runflow import stored_trajectory_event
from asmh.core.api import TreeRefused
from asmh.security.api import REDACTION_MARK
from asmh.security.model_routes import redact_request, redact_text
from asmh.verify.redaction_marks import RUNTIME_MARK, marks_for_values, require_no_mark_for_a_value

CARD, KEY = "4539 1488 0343 6467", "sk-ant-api03-" + "aB3" * 12
SOURCE = f"CARD = '{CARD}'\nRATE = 1\n"


def _repo(tmp_path, *versions):
    def git(*a):
        return subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com", *a], check=True,
                              capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    for files in versions:
        for name, text in files.items():
            (tmp_path / name).unlink() if text is None else (tmp_path / name).write_text(text)
        git("add", "-A")
        git("commit", "-qm", "v", "--allow-empty")
    return tmp_path, git("rev-parse", "HEAD~1" if len(versions) < 3 else "HEAD~2"), git("rev-parse", "HEAD")


# ------------------------------------------------------------------------------------------------ the agent's file tools
def test_every_mark_is_one_the_guards_know():
    from asmh.adapters.pi.runtime import REDACTED
    assert REDACTED == RUNTIME_MARK and REDACTION_MARK.pattern == T._MARK.pattern
    text = f"{KEY} jane.doe@acme.io {CARD} 536-22-1234 GB33BUKB20201555555555 +49 228 1234567"
    marks = REDACTION_MARK.findall(redact_text(text)[0])
    assert len(set(marks)) == 6 and all(T._MARK.fullmatch(m) for m in marks + [REDACTED])


def test_a_file_written_back_from_the_redacted_view_is_refused_and_stays(tmp_path):
    f = tmp_path / "pay.py"
    f.write_text(SOURCE)
    seen = redact_text(SOURCE)[0]
    assert CARD not in seen
    for call in (("write", {"path": "pay.py", "content": seen.replace("RATE = 1", "RATE = 2")}),
                 ("edit", {"path": "pay.py", "edits": [[1, 2, "CARD = '[REDACTED_CARD]'\nRATE = 2"]]}),
                 ("edit", {"path": "pay.py", "old": "RATE = 1", "new": f"RATE = '{RUNTIME_MARK}'"}),
                 ("write", {"path": "copy.py", "content": seen})):
        r = T.run_tool(tmp_path, *call)
        assert not r["applied"] and "REDACTION_MARK" in r["error"] and f.read_text() == SOURCE, r
    assert not (tmp_path / "copy.py").exists()
    assert T.run_tool(tmp_path, "edit", {"path": "pay.py", "old": "RATE = 1", "new": "RATE = 2"})["applied"]
    assert f.read_text() == SOURCE.replace("RATE = 1", "RATE = 2")


def test_a_file_that_has_such_a_text_already_can_be_edited(tmp_path):
    f = tmp_path / "log.py"
    f.write_text("MARK = '[REDACTED_EMAIL]'\nN = 1\n")
    assert T.run_tool(tmp_path, "write", {"path": "log.py", "content": "N = 2\nMARK = '[REDACTED_EMAIL]'\n"})["applied"]
    assert T.run_tool(tmp_path, "write", {"path": "other.py", "content": "MARK = '[REDACTED]'\n"})["applied"]     # none of ours


# ------------------------------------------------------------------------------------------------ the verifier, for the shell
@pytest.mark.parametrize("before,after,mark", [
    (SOURCE, "CARD = '[REDACTED_CARD]'\nRATE = 2\n", "[REDACTED_CARD]"),
    (f"K = '{KEY}'\n", "K = '[REDACTED_SECRET]'  # key\n", "[REDACTED_SECRET]"),
    (f"K = '{KEY}'\n", f"K = '{RUNTIME_MARK}'\n", RUNTIME_MARK)])
def test_a_mark_in_the_place_of_a_value_is_found_in_the_commits(tmp_path, before, after, mark):
    repo, base, sha = _repo(tmp_path, {"pay.py": before}, {"pay.py": after}, {"other.py": "x = 1\n"})
    assert marks_for_values(repo, base, sha) == [("pay.py", mark)]
    with pytest.raises(TreeRefused, match="pay.py: .*only hidden from you"):
        require_no_mark_for_a_value(repo, base, sha)


@pytest.mark.parametrize("versions", [
    [{"a.py": SOURCE}, {"a.py": "RATE = 2\n"}],                                                 # a value taken out on purpose
    [{"a.py": "M = 1\n"}, {"a.py": "M = '[REDACTED_CARD]'\n"}],                                 # a product that writes such a text
    [{"a.py": SOURCE}, {"a.py": f"CARD = '{CARD}'\nM = '[REDACTED_CARD]'\n"}],                   # both: nothing is lost
    [{"a.py": SOURCE}, {"a.py": "CARD = '[REDACTED_CARD]'\n"}, {"a.py": SOURCE}],               # restored again
    [{"a b\u00e9.py": "M = '[REDACTED_EMAIL]'\n"}, {"a b\u00e9.py": "M = '[REDACTED_EMAIL]'\nX = 1\n"}]])
def test_nothing_else_is_refused(tmp_path, versions):
    repo, base, sha = _repo(tmp_path, *versions)
    assert marks_for_values(repo, base, sha) == []
    require_no_mark_for_a_value(repo, base, sha)


MAIL, MASK = "jane.doe@acme.io", "[REDACTED_EMAIL]"
MASKED = "CARD = '[REDACTED_CARD]'\n"


@pytest.mark.parametrize("before,after", [
    ({"a.py": SOURCE}, [{"a.py": "RATE = 1\n" + MASKED}]),                                        # bad4: the line moved by one
    ({"a.py": SOURCE}, [{"a.py": None, "b.py": MASKED + "RATE = 1\n"}]),                          # bad1: the file was renamed
    ({"a.py": SOURCE}, [{"a.py": None, "b.py": MASKED + "\n".join(f"x{i} = {i}" for i in range(40))}]),     # and mostly rewritten
    ({"a.py": SOURCE}, [{"a.py": "RATE = 1\n"}, {"a.py": MASKED + "RATE = 1\n"}]),               # bad2: in two commits
    ({"a.py": SOURCE}, [{"a.py": 'NUMBER = "[REDACTED_CARD]"\nRATE = 1\n'}]),                     # the line rewritten in its place
    ({"a.py": SOURCE + f"B = '{CARD}'\n"}, [{"a.py": SOURCE + "B = '[REDACTED_CARD]'\n"}]),       # one of two places
    ({"a.py": f"if user == '{MAIL}':\n    x = 1\n"}, [{"a.py": f"if user == '{MASK}':\n    x = 1\n"}]),    # no assertion
    ({"t.py": f"assert login('{MAIL}')\n"}, [{"t.py": f"assert login('{MASK}')\n"}]),              # an input, not the expected value
    ({"t.py": f"assert f('{MAIL}') == '{MAIL}'\n"}, [{"t.py": f"assert f('{MASK}') == '{MASK}'\n"}])])
def test_a_mark_is_found_wherever_the_line_went(tmp_path, before, after):
    repo, _b, sha = _repo(tmp_path, before, *after)
    assert [m for _n, m in marks_for_values(repo, f"HEAD~{len(after)}", sha)]


@pytest.mark.parametrize("earlier,before,after", [
    ([{"a.py": f"A = '{MAIL}'\n"}], {"a.py": f"A = '{MASK}'\n"}, [{"a.py": f"A = '{MASK}'\nB = 1\n"}]),     # ok1: scrubbed by a person before
    ([], {"a.py": f"# contact {MAIL}\ndef clean(s):\n    return s\n"},                            # ok2: the masking function
     [{"a.py": f"def clean(s):\n    return re.sub(r'\\S+@\\S+', '{MASK}', s)\n"}]),
    ([], {"t.py": f"assert clean('x') == '{MAIL}'\n"}, [{"t.py": f"assert clean('x') == '{MASK}'\n"}]),     # ok3
    ([], {"t.py": f"    self.assertEqual(clean(x), '{MAIL}')\n"}, [{"t.py": f"    self.assertEqual(clean(x), '{MASK}')\n"}]),
    ([], {"t.js": f"expect(clean(x)).toBe('{MAIL}');\n"}, [{"t.js": f"expect(clean(x)).toBe('{MASK}');\n"}]),
    ([], {"a.py": SOURCE}, [{"a.py": MASKED + "RATE = 1\n"}, {"a.py": SOURCE + "MASK = '[REDACTED_CARD]'\n"}]),      # ok4: restored
    ([], {"a.py": SOURCE}, [{"a.py": None, "b.py": SOURCE}, {"c.py": MASKED}]),                          # moved; the mark elsewhere
    ([], {"a.py": f"mail = '{MAIL}'\n"}, [{"a.py": "mail = '[REDACTED_' + 'EMAIL]'\n"}])])               # meant: written in two parts
def test_correct_work_is_not_refused(tmp_path, earlier, before, after):
    repo, _b, sha = _repo(tmp_path, *earlier, before, *after)
    assert marks_for_values(repo, f"HEAD~{len(after)}", sha) == []


def test_every_value_is_aligned_with_its_mark():
    from asmh.verify.redaction_marks import _values
    text = f"a = '{MAIL}'; b = '{CARD}'\nx\nK = '{KEY}'\nend {MAIL}"
    got = {(v.mark, v.value) for v in _values(text)}
    assert {(MASK, MAIL), ("[REDACTED_CARD]", CARD), ("[REDACTED_SECRET]", KEY), (RUNTIME_MARK, KEY)} <= got, got
    assert all(v in (MAIL, CARD, KEY) for _m, v in got)


# ------------------------------------------------------------------------------------------------ copies and records
def test_only_the_forwarded_copy_is_changed_and_the_change_is_counted():
    body = json.dumps({"messages": [{"role": "user", "content": SOURCE}]}).encode()
    keep = bytes(body)
    out, n = redact_request(body)
    assert body == keep and out != body and n == 1


def test_a_stored_trajectory_event_says_that_it_was_redacted():
    event = {"seq": 1, "kind": "FILE_WRITE", "value": "pay.py", "content": SOURCE}
    got = stored_trajectory_event(event)
    assert got["redactions"] == 1 and CARD not in got["content"] and event["content"] == SOURCE
    clean = {"seq": 2, "kind": "FILE_WRITE", "value": "a.py", "content": "x"}
    assert stored_trajectory_event(clean) == clean

