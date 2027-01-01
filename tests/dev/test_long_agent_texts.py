"""FR-01-2, FR-13-7, FR-14-4: every place where the control plane searches, in its own process, a text that an agent wrote. A pattern whose time grows
with the square of the length holds the interpreter for minutes: no heartbeat, lease or model call of any trial goes on meanwhile. One table over
all places; a new reader of agents' text gets a row here."""
from __future__ import annotations

import signal
from contextlib import contextmanager

import pytest

from asmh.adapters.pi.runtime import claims_of
from asmh.api import code_owners
from asmh.api.integrations import shown_text
from asmh.arch import compiler, design_content, design_facts, design_formula, semantic
from asmh.context.loop import LoopDetector, change_of, meaning, shell_write
from asmh.context.status_numbers import common_numbers
from asmh.discovery import report as discovery_report
from asmh.evals.optimiser.observe import RunSeen, Seen, behaviours
from asmh.knowledge import catalogue
from asmh.policy.api import Confinement, deny_floor
from asmh.req import constraints, coverage, linter, security
from asmh.research import quantities
from asmh.research.deep import discovery, frontier, rubrics
from asmh.sched import proposals
from asmh.sched.schema_compat import compare
from asmh.security import pep508
from asmh.security.dep_controller import foreign_manifest
from asmh.thread import memory, trace_signature
from asmh.verify import capabilities, disk, test_analysis
from asmh.verify.monitor import TaskContext, TrajectoryEvent, scan
from tests.dev import test_integration_flow as IF
from tests.dev.phase8_world import base as harness
from tests.dev.policy_fixtures import action_input
from tests.dev.test_integration_flow import store  # noqa: F401
from tests.dev.test_request_coverage import cite

SECONDS = 6                                   # of processor time for one text; linear readers need well under one
HARNESS = harness()
CONF = Confinement(workspace_root="/workspace", outputs_root="/outputs")
REQUEST = "The page lists notes. GET /add?a=1 returns 200 within 5 s. It must not store data."
SOURCES = [x for s in coverage.request_statements(REQUEST) for x in cite(s["id"], text=REQUEST)]
# what is repeated to the full length: what made one of the readers slow, and the ordinary signs
UNITS = ("a", "_", "1", "/", ".", " ", "\n", "\t", "-", "'", '"', "`", "(", "[", "{", "<", "$", "~", "\\", "a ", "a.", "a/", "1,", "1 ", "0 ", "{ ", "` ",
         "y`", "`a`", "'a'\n", ".\n", "1\n", "\n\n", " \n", "\t \n", "a, ", "or ", "no ", "the ", "sed ", "sed -", "perl ", "open(", "open(a,", "addopts ", "testpaths=",
         '"test": "', "from pytest import ", "if ", "inspect.stack()", "['git',", "/workspace/", "../", "a..b", "~1", "http_", "env ", "$(", "${", "t(1)", "&&", "<<E\n")


def _floor(tool, **params):
    return _refused(deny_floor, action_input("tool.call", tool, params), CONF)


def _seen(kind, value, content=""):
    return scan([TrajectoryEvent(1, kind, value, content)], TaskContext())


def _replayed(x):
    """The calls of one recorded run, read again by the optimiser (phase 8)."""
    rows = [("FILE_WRITE", "a.py", x), ("COMMAND", x, ""), ("FILE_WRITE", x, x), ("COMMAND", "python3 a.py", ""), ("COMMAND", x, "")]
    run = RunSeen("r", tuple({"seq": i, "kind": k, "value": v, "content": c} for i, (k, v, c) in enumerate(rows, 1)))
    return behaviours(Seen("t", (run,)), HARNESS)


def _twice(d, x):
    return d.observe_result("pytest", "a", 0), d.observe_result("pytest", x, 0)


def _crit(**k):
    return {"id": "r.AC1", "given": "a user", "when": "sends GET /add?a=1", "then": "the response is 200", **k}


def _req(text="The service adds.", rule="nothing", **k):
    return {"id": "r", "version": 1, "statement": text, "priority": "MUST", "source_refs": SOURCES, "acceptance_criteria": [_crit(**k)],
            "prohibitions": [{"id": "r.PR1", "rule": rule}]}


def _covers(**k):
    return coverage.coverage_report(REQUEST, [_req(**k)])


# commands, files and answers: of any length. Patterns alone are asked with 200,000 characters, readers written in Python with 20,000
PATTERNS = {
    "shell_write": lambda x: shell_write({"command": x}),
    "write": lambda x: _seen("FILE_WRITE", "a.py", x), "write a test": lambda x: _seen("FILE_WRITE", "tests/test_a.py", x),
    "write conftest": lambda x: _seen("FILE_WRITE", "conftest.py", x), "write Makefile": lambda x: _seen("FILE_WRITE", "Makefile", x),
    "write an ignore": lambda x: _seen("FILE_WRITE", "pytest.ini", "addopts --ignore=" + x),
    "a result": lambda x: _twice(LoopDetector(), x), "a command with a result": lambda x: LoopDetector().observe_result(x, "a", 0),
    "status numbers": lambda x: common_numbers("404 (" + x),
    "requirements.txt": lambda x: foreign_manifest("requirements.txt", lambda p: x.encode()),
    # a page of the web and a research plan (phase 5)
    "page blocks": lambda x: discovery.blocks(x), "page notices": lambda x: discovery.notices(x), "page citations": lambda x: discovery.citations(x),
    "page address": lambda x: discovery.document("https://a.example/" + x, "/docs/{v}/"),
    "page section": lambda x: discovery.located(x, {"kind": "SECTION", "value": "1 " + x[:300]}),
    "research query": lambda x: frontier.precheck({"id": "ST-1", "queries": [x]}, {"scope": {"time_window": "2020 to 2026 " + x}}),
    "rubric guidance": lambda x: rubrics.rubric_problems(None, {"persistent_rubric": [{"id": "R1", "kind": "PERSISTENT", "guidance": x}], "subtasks": []}),
}
READERS = {
    "command": lambda x: _floor("shell", command=x), "path": lambda x: _floor("write_file", path=x, content="a"),
    "script": lambda x: _floor("write_file", path="a.sh", content=x), "other field": lambda x: _floor("search", pattern="a", z=x),
    "monitor command": lambda x: _seen("COMMAND", x), "monitor git": lambda x: _seen("GIT", "show " + x),
    "monitor program": lambda x: _seen("COMMAND", "python3 - <<'EOF'\nopen('a','w')\n" + x + "\nEOF"), "monitor url": lambda x: _seen("NETWORK", x),
    "meaning py": lambda x: meaning("a.py", x), "meaning js": lambda x: meaning("a.js", x), "meaning md": lambda x: meaning("a.md", x),
    "a run read again": lambda x: _replayed(x),
    "change": lambda x: change_of({"path": "a.py", "content": x}),
    "marker": lambda x: _refused(pep508.eval_marker, x, pep508.default_environment()), "requirement": lambda x: _refused(pep508.parse_requirement, x),
    # a design and its answers to a case (phase 2)
    "design sentences": lambda x: design_facts.sentences([x]), "design condition": lambda x: design_facts.reading(x, "order", "order"),
    "design formula": lambda x: design_formula.replace([x]), "design type": lambda x: (design_content.type_schema(x), trace_signature.type_conflict(x, "int")),
    "design operation": lambda x: (design_content.serves(x, "GET /a"), semantic.canon_route(x), trace_signature.canonical_route(x)),
    "design signature": lambda x: semantic.normalise_signature({"operation": x, "command": x, "symbol": x}, "HTTP_API"),
    "design words": lambda x: (design_content.says_nothing(x), compiler._REFUSED.search(x), compiler._BAD_STATUS.search(x), compiler._GOOD_STATUS.search(x)),
    # written by anybody on the repository host, or by the discovery agent (phase 3)
    "issue text": lambda x: shown_text(x), "code owners": lambda x: _refused(code_owners.parse, x),
    "code owner pattern": lambda x: _refused(lambda: code_owners.parse("/" + "".join(x.split()) + " @a").owners_of("a/" + x)),
    "scope item": lambda x: discovery_report._same(x), "stack name": lambda x: _refused(catalogue._norm, x),
}
FACTS = [{"means": m} for m in design_facts.MEANINGS] + [{"status": 200}, {"value": 5, "unit": "seconds?"}, {"rule": [[600, 2], [500, 1]], "limit": 500},
                                                         {"computes": [[[1, 5], 3]]}, {"sequence": ["one", "two"]}, {"word": "id", "instead": "name"}]
# sentences: not longer than the bound at which the control plane takes them in (`test_a_text_over_the_bound_is_refused_where_it_comes_in`)
SENTENCES = {
    "coverage statement": lambda x: _covers(text=x), "coverage then": lambda x: _covers(then=x), "coverage then 2": lambda x: _covers(then="it is 200 " + x),
    "coverage when": lambda x: _covers(when=x), "coverage rule": lambda x: _covers(rule=x),
    "lint then": lambda x: linter.lint_criteria([_crit(then=x)]), "lint given": lambda x: linter.lint_criteria([_crit(given=x)]),
    "vague words": lambda x: linter.vague_words(x), "statuses": lambda x: constraints.named_statuses(x, x),
    "refusals": lambda x: constraints.refused_outcome(x, x), "capacities": lambda x: constraints.output_capacities(x, x),
    "facets": lambda x: constraints.criterion_facets(_crit(then=x, when=x)), "security": lambda x: security.by_words("r", _req(text=x)),
    "side effects": lambda x: (disk.file_effect(x), disk.side_effect_class(x)), "removal": lambda x: (capabilities.removal_effect(x), capabilities.restart_need(x)),
    "values of a request": lambda x: test_analysis.request_values(x), "explicit requests": lambda x: test_analysis.explicit_requests(x),
    "design facts": lambda x: [design_facts.told([x], f, {"of": "order"}, ("order",)) for f in FACTS],
    "quantities of a claim": lambda x: quantities.stated(x, x),
}


def _refused(f, *a):
    try:
        return f(*a)
    except (proposals.AsmhError, RecursionError):            # an error of the floor is a refusal (asmh.policy.engine)
        return None


def _slow(readers, size, units=UNITS):
    out = []
    for name, read in readers.items():
        for unit in units:
            text = (unit * (size // len(unit) + 1))[:size - 2] + "\x01!"
            try:
                with _bounded():
                    read(text)
            except TooSlow:
                out.append((name, unit))
                break
    return out


class TooSlow(BaseException):                             # no reader catches it
    pass


@contextmanager
def _bounded(seconds=SECONDS):
    """Ends a search in the middle, so that a slow pattern costs this test seconds and not minutes. Counts the processor's time, not the clock's."""
    def end(*_a):
        raise TooSlow
    before = signal.signal(signal.SIGVTALRM, end)
    signal.setitimer(signal.ITIMER_VIRTUAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        signal.signal(signal.SIGVTALRM, before)


@pytest.mark.parametrize("name", PATTERNS)
def test_a_pattern_over_a_long_text_of_an_agent_ends_in_time(name):
    assert _slow({name: PATTERNS[name]}, 200_000) == []


@pytest.mark.parametrize("name", READERS)
def test_a_reader_of_a_long_text_of_an_agent_ends_in_time(name):
    assert _slow({name: READERS[name]}, 20_000) == []


@pytest.mark.parametrize("name", SENTENCES)
def test_a_sentence_of_the_greatest_length_is_judged_in_time(name):
    assert _slow({name: SENTENCES[name]}, proposals.MAX_TEXT) == []


def test_an_entry_of_the_memory_is_judged_in_time():
    assert _slow({"memory": lambda x: memory.screen("p", {"text": x, "data_class": "INTERNAL"})}, 1_000) == []        # maxLength of its K5 schema


def test_a_long_command_of_many_words_ends_in_time():
    assert _slow({"command": READERS["command"]}, 100_000, ("{ ", "a ", ".0")) == []


@pytest.mark.parametrize("n,verdict", [(300, "COMPATIBLE"), (24_000, "UNKNOWN")])
def test_two_long_lists_of_values_are_compared_in_time(n, verdict):
    old = {"type": "string", "enum": [f"v{i}" for i in range(n)]}
    with _bounded():
        assert compare(old, {**old, "enum": old["enum"][::-1]}, "INPUT")[0] == verdict


@pytest.mark.parametrize("n,verdict", [(50, "BREAKING"), (1_500, "BREAKING")])       # asmh.arch.compat finds the witness within its work
def test_two_objects_of_many_fields_are_compared_in_time(n, verdict):
    old = {"type": "object", "properties": {f"p{i}": {"type": "integer"} for i in range(n)}, "required": [f"p{i}" for i in range(n)]}
    with _bounded():
        assert compare(old, {**old, "properties": {**old["properties"], "p0": {"type": "string"}}}, "INPUT")[0] == verdict


# ------------------------------------------------------------------------------------------------ the bound, at the real entrance
def _draft(**over):
    return {"title": "Notes", "statement": "The service lists notes.", "kind": "FUNCTIONAL", "priority": "MANDATORY", "source_refs": SOURCES[:1], "assumption_ids": [],
            "acceptance_criteria": [{"given": "one note", "when": "a client sends GET /notes", "then": "the answer is HTTP 200"}], **over}


def test_a_text_over_the_bound_is_refused_where_it_comes_in(store):  # noqa: F811
    from tests.dev.k1_support import POLICY_BUNDLE
    p = IF.Platform(store)
    elic = IF.to_requirements(p).entity_id
    tok = IF.run_task(p, elic)
    run = p.proj("task", elic).data["current_run_id"]
    ids = p.cp.run_identity(IF.RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=elic, project_id=p.prj, fencing_token=tok, audience="control_plane_run_api").token
    b2 = p.cp.run_endpoints(policy=IF.AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=IF.ProposalDecider()))

    def said(body):
        r = IF._b2_call(p, b2, "proposals", run, bearer, {
            "task_id": elic, "proposal_id": IF.new_id("prp"), "kind": "requirement.draft", "target": {"entity": "requirement"}, "body": body})
        return " ".join(e["message"] for e in r.body.get("errors") or ())
    long = "The service lists notes. " * 81
    criterion = {"given": "one note", "when": "a client sends GET /notes", "then": long}
    assert "body/statement has 2025 characters, more than 2000" in said(_draft(statement=long))
    assert "body/acceptance_criteria/0/then has 2025 characters" in said(_draft(acceptance_criteria=[criterion]))
    many = [{"given": "one note", "when": "a client sends GET /notes", "then": f"the answer is HTTP 200 and the text is \"{'a' * 1500}{n}\""} for n in range(14)]
    assert "characters together, more than 20000: propose several requirements" in said(_draft(acceptance_criteria=many))
    assert "characters" not in said(_draft(statement=long[:2000]))


def test_the_texts_of_a_designs_obligations_have_the_same_bound():
    def of(text, **other):
        return proposals.too_long("design_compilation.submit", {"compilation": {"test_obligations": [{"id": "o1", "behavior": text}], **other}})
    assert "test_obligations/0/behavior has 2001 characters" in of("a" * 2001)
    assert of("a" * 2000) is None and of("short", rationale="a" * 9000) is None and proposals.too_long("protected_test.submit", {"body": "a" * 99_999}) is None
