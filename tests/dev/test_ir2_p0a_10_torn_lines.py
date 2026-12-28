"""Internal review P0A-10: a line that a crash or a full disk cut off does not make a register unreadable without a word, and its repair
drops that line and nothing else."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.core import line_log
from asmh.core.line_log import TornLine, repair
from asmh.evals.sealed import AccessLog
from asmh.evals.trials import TrialRegister

ROOT = Path(__file__).resolve().parents[2]
MINUTES = {"approval_review": 0, "fallback_qa": 0}


def _register(tmp_path):
    p = tmp_path / "trials.jsonl"
    r = TrialRegister("b", p)
    for n in range(3):
        r.start(f"t{n}", arm="F", task="x", index=n)
        r.finish(f"t{n}", outcome="DONE", score=1.0, human_minutes=MINUTES)
    return p, r


def _repair(path):
    return subprocess.run([sys.executable, str(ROOT / "tools/repair_line_log.py"), str(path)], capture_output=True, text=True, cwd="/")


@pytest.mark.parametrize("left", [1, 60, -1])
def test_a_register_with_a_cut_off_last_line_says_so_and_goes_on_after_the_repair(tmp_path, left):
    """`left` bytes of the last line are on the disk; -1: all of it but its line end."""
    p, r = _register(tmp_path)
    whole = p.read_bytes()
    keep = whole[:-1].rfind(b"\n") + 1
    p.write_bytes(whole[:keep] + whole[keep:][:left])
    with pytest.raises(TornLine, match="repair_line_log.py"):
        TrialRegister.load("b", p)
    with pytest.raises(TornLine):                                   # and nothing is written behind it
        r.start("t9", arm="F", task="x", index=9)
    out = _repair(p)
    assert out.returncode == 0 and "dropped" in out.stdout and p.read_bytes() == whole[:keep]
    assert (tmp_path / "trials.jsonl.torn").read_bytes() == whole[keep:][:left] + b"\n"
    again = TrialRegister.load("b", p)
    assert again.open_trials() == ["t2"]                            # its finish was never acknowledged: it is written again
    again.finish("t2", outcome="DONE", score=1.0, human_minutes=MINUTES)
    assert p.read_bytes() == whole and TrialRegister.load("b", p).scores() == {"F": {"x": [1.0, 1.0, 1.0]}}


def test_a_whole_register_is_not_touched_and_an_altered_one_not_healed(tmp_path):
    p, _ = _register(tmp_path)
    whole = p.read_bytes()
    assert "nothing changed" in _repair(p).stdout and p.read_bytes() == whole and not (tmp_path / "trials.jsonl.torn").exists()
    lines = whole.splitlines(keepends=True)
    for bad in (lines[:2] + lines[3:], lines[:2] + [lines[2][:30] + b"\n"] + lines[3:], [*lines[:-1], b"7\n"]):
        p.write_bytes(b"".join(bad))
        assert repair(p) == b"" and p.read_bytes() == b"".join(bad)
        with pytest.raises(PolicyDenied, match="altered"):
            TrialRegister.load("b", p)


def test_a_write_that_fails_leaves_the_register_as_it_was(tmp_path, monkeypatch):
    p, r = _register(tmp_path)
    whole = p.read_bytes()
    with monkeypatch.context() as m:
        m.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        with pytest.raises(OSError):
            r.start("t3", arm="F", task="x", index=3)
    assert p.read_bytes() == whole
    r.start("t3", arm="F", task="x", index=3)
    assert TrialRegister.load("b", p).open_trials() == ["t3"]


def test_the_access_log_of_the_sealed_store_too(tmp_path):
    log = AccessLog(tmp_path / "access.jsonl")
    log.append("a", "read", "x", True)
    log.append("a", "read", "y", False, "no")
    raw = log.path.read_bytes()
    log.path.write_bytes(raw + b'{"seq": 3, "ts"')
    for use in (log.entries, lambda: log.append("a", "read", "z", True)):
        with pytest.raises(TornLine):
            use()
    assert repair(log.path) == b'{"seq": 3, "ts"' and log.path.read_bytes() == raw
    assert log.append("a", "read", "z", True)["seq"] == 3 and log.verify() == []


def test_a_sealed_project_log_goes_on_behind_a_line_that_was_cut_off(tmp_path):
    from asmh.security.project_crypto import SealedLog

    class Plain:                                                    # what is sealed is not the matter here
        def day_scope(self, tag, _project): return tag
        def scope_of(self, blob): return ""
        def expired(self, project, scope): return False
        def seal(self, project, aad, blob, *, scope): return json.dumps([aad["line"], blob.decode()]).encode()

        def open(self, project, aad, blob):
            line, text = json.loads(blob)
            assert line == aad["line"]
            return text.encode()
    log = SealedLog(tmp_path, Plain())
    assert [log.append("p", {"n": n}) for n in range(3)] == [0, 1, 2]
    with open(log.path("p"), "ab") as f:
        f.write(b"WzMsICJ7")
    assert [r["n"] for r in log.read("p")] == [0, 1, 2]
    assert log.append("p", {"n": 3}) == 3 and [r["n"] for r in log.read("p")] == [0, 1, 2, 3]


def test_a_counted_log_goes_on_after_a_crash_at_every_place_and_tells_a_loss(tmp_path, monkeypatch):
    """V-YCC-05: the count follows its line, so a crash leaves at most one line more than the count."""
    log = line_log.CountedLines(tmp_path / "x.jsonl")
    assert log.read() == []
    log.append(b"1")
    log.append(b"2")
    before = log.count.read_bytes()
    log.append(b"3")
    log.count.write_bytes(before)                                    # killed between line and count
    assert log.read() == [b"1", b"2", b"3"]
    log.path.write_bytes(log.path.read_bytes() + b"to")              # killed in the next line
    assert log.read() == [b"1", b"2", b"3"]
    log.append(b"4")
    assert log.path.read_bytes() == b"1\n2\n3\n4\n" and log.read()[-1] == b"4"

    def full(*_a):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(line_log.os, "replace", full)                      # the count cannot be written: no line either
        with pytest.raises(OSError):
            log.append(b"5")
    assert log.path.read_bytes() == b"1\n2\n3\n4\n" and len(log.read()) == 4
    log.path.write_bytes(b"1\n2\n3\n4\n5\n6\n")                      # lines that nobody counted
    with pytest.raises(line_log.LostLines, match="6 whole lines, but 4"):
        log.append(b"7")
    log.path.write_bytes(b"1\n2\n")
    with pytest.raises(line_log.LostLines, match="2 whole lines, but 4"):
        log.read()
    done = subprocess.run([sys.executable, "tools/repair_line_log.py", "--recount", str(log.path)], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and "2 lines from now on" in done.stdout and log.read() == [b"1", b"2"]


FULL = """
import json, resource, sys
from asmh.core import line_log
path, mode, size = sys.argv[1], sys.argv[2], int(sys.argv[3])
f = open(path, mode)
f.read()
resource.setrlimit(resource.RLIMIT_FSIZE, (size + 4000, resource.RLIM_INFINITY))      # room for a part of the line, as on a disk that fills up
try:
    line_log.append_line(f, json.dumps({"x": "b" * 6000}).encode())
except OSError as e:
    print("refused", e.errno)
f.seek(0, 2)
f.close()
"""


@pytest.mark.parametrize("mode", ["a+b", "r+b"])
def test_a_line_that_did_not_fit_leaves_nothing_behind_not_even_when_the_file_is_closed(tmp_path, mode):
    """FR-01-1: the rest of the line stayed in the file's buffer and came behind the truncation as a whole line that is no record."""
    p, r = _register(tmp_path)
    whole = p.read_bytes()
    out = subprocess.run([sys.executable, "-c", FULL, str(p), mode, str(len(whole))], capture_output=True, text=True, cwd=ROOT)
    assert out.stdout.startswith("refused") and p.read_bytes() == whole, out.stderr
    r.start("t3", arm="F", task="x", index=3)                       # and the register goes on when there is room again
    assert TrialRegister.load("b", p).open_trials() == ["t3"]


def test_a_line_the_system_takes_in_parts_is_whole(tmp_path, monkeypatch):
    write = os.write
    monkeypatch.setattr(line_log.os, "write", lambda fd, data: write(fd, bytes(data[:7])))
    with open(tmp_path / "log", "w+b") as f:
        line_log.append_line(f, b"0123456789" * 3)
        line_log.append_line(f, b"next")
    assert (tmp_path / "log").read_bytes() == b"0123456789" * 3 + b"\nnext\n"
