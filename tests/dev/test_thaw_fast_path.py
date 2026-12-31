"""Reading the event log of a long project costs no repeated deep copies: the fast path of `thaw` and the two readers that use the stored,
immutable envelope itself give what the plain way gives (NFR-PF-01, IR04)."""
from collections import OrderedDict
from collections.abc import Mapping
from types import MappingProxyType, SimpleNamespace as NS

import pytest

from asmh.core.frozen import FrozenDict, freeze, thaw
from asmh.core.transitions import ReadView
from asmh.sched.phase2_constraints import trajectory_evidence


def plain(value):
    if isinstance(value, Mapping):
        return {k: plain(v) for k, v in value.items()}
    return [plain(v) for v in value] if isinstance(value, tuple) else value


class Name(str):
    pass


class Pair(tuple):
    pass


@pytest.mark.parametrize("value", [None, True, 0, 1.5, "x", Name("y"), (), (1, (2, {"a": (3,)})), Pair((1, Pair((2,)))), {"a": (1, {"b": None})}, {},
                                   OrderedDict(a=(1,)), MappingProxyType({"a": FrozenDict({"b": [1, 2]})}), FrozenDict({"a": [1, {"b": [None, True]}], "c": {}}), [1, (2,)]])
def test_a_thawed_value_is_the_one_of_the_plain_way(value):
    a, b = thaw(value), plain(value)
    assert a == b and repr(a) == repr(b) and type(a) is type(b)


def test_a_thawed_copy_can_be_changed_and_the_snapshot_stays():
    snapshot = freeze({"a": [1, {"b": [2]}]})
    copy = thaw(snapshot)
    copy["a"][1]["b"].append(3)
    copy["z"] = 1
    assert thaw(snapshot) == {"a": [1, {"b": [2]}]}


def env(seq, kind, **payload):
    return freeze({"seq": seq, "type": kind, "payload": payload})


def test_the_envelopes_of_a_project_are_immutable_and_not_copied():
    stored = [env(1, "policy.decided", run_id="r"), env(2, "entity.versioned")]
    view = ReadView(NS(events=NS(since=lambda after, project_id: [NS(envelope=e) for e in stored if project_id == "p" and e["seq"] > after])))
    got = view.project_event_envelopes(1, project_id="p")
    assert got == [stored[1]] and got[0] is stored[1] and type(got[0]) is FrozenDict
    with pytest.raises(TypeError):
        got[0]["seq"] = 9


def test_only_admitted_calls_of_the_named_runs_count_as_evidence():
    call = {"action_type": "tool.call", "input_redacted": {"action": {"target": "sh", "params": {"argv": ["curl", "https://a.example/x"]}}}}
    events = [env(1, "policy.decided", run_id="r", decision="ALLOW", **call), env(2, "policy.decided", run_id="r", decision="DENY", **call),
              env(3, "policy.decided", run_id="other", decision="ALLOW", **call), env(4, "entity.versioned", run_id="r", decision="ALLOW", **call),
              env(5, "policy.decided", run_id="r", decision="MODIFY", action_type="net.egress", input_redacted={"action": {"target": "b.example"}})]
    assert trajectory_evidence(events, ["r"]) == ([{"seq": 1, "argv": ["curl", "https://a.example/x"]}],
                                                  [{"seq": 1, "target": "https://a.example/x"}, {"seq": 5, "target": "b.example"}])
