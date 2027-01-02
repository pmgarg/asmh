"""The signed requirement review binds each requirement's whole content (the set digest), so the packet and the signing
terminal show the reviewer its prohibitions and its quality target too, not only its statement and criteria."""
from __future__ import annotations

import io
import json

from asmh.req.api import review_packet
from tools import reviewer_cli

REVIEW = {"project_id": "prj-1", "set_digest": "sha256:" + "1" * 64, "items": ["R1:clear", "R2:clear"],
          "set": [{"id": "R1", "version": 2}, {"id": "R2", "version": 1}]}
AC = [{"id": "R1.AC1", "given": "g", "when": "w", "then": "t"}]
R1 = {"title": "add", "statement": "s", "kind": "NON_FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": AC,
      "prohibitions": [{"id": "P1", "rule": "write no file"}], "quality_characteristic": "reliability",
      "target": "no lost sum", "approver": {"id": "olivia"}}
R2 = {"title": "plain", "statement": "s", "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": AC}


def _packet():
    return review_packet("rv-1", REVIEW, {"R1": R1, "R2": R2}, "b", ask="apr-1")


def test_the_packet_shows_prohibitions_and_quality_target():
    one, two = _packet()["requirements"]
    assert (one["prohibitions"], one["quality_characteristic"], one["target"]) == (
        R1["prohibitions"], "reliability", "no lost sum")
    assert "approver" not in one and not {"prohibitions", "quality_characteristic", "target"} & set(two)


def test_the_signing_terminal_prints_them(monkeypatch):
    class Terminal(io.StringIO):
        def isatty(self):
            return True
    err = io.StringIO()
    monkeypatch.setattr("sys.stdin", Terminal("PASS\nread it\nPASS\nread it\n"))
    monkeypatch.setattr("sys.stderr", err)
    packet = json.loads(json.dumps(_packet()))
    assert reviewer_cli._ask_requirement_item("R1:clear", packet) == {"verdict": "PASS", "evidence": "read it"}
    assert "Must not: write no file" in err.getvalue() and "reliability, target no lost sum" in err.getvalue()
    err.truncate(0)
    reviewer_cli._ask_requirement_item("R2:clear", packet)
    assert "Must not" not in err.getvalue() and "Quality" not in err.getvalue()
