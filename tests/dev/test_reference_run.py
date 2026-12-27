"""CR-0024 amendment 1 (V-XAA-01, -02, -04; SW1-01): whether a test sees the bound on an output is decided by running it, against servers of
the controller with and without the bound, never by reading its text.

Trusted: the approved criterion (the bound), the controller's own servers and what they tell of themselves under a nonce. Not trusted:
the test. Limits: asmh/verify/reference_run.py. The table runs in this process; the tests with Docker take the way of a trial."""
from __future__ import annotations

import ast
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

import test_cr0024_test_analysis as A
from asmh.core.api import bytes_digest
from asmh.evals import operator as O
from asmh.req.api import output_capacities
from asmh.verify import reference_run as R
from asmh.verify import test_analysis as TA
from tests.dev.reference_harness import LIST, against, answer, bounds
from tests.dev.test_cp19_02_vacuity import NONE_NEW, DockerExecutor, needs_grader, rec_with

DATA = json.loads((Path(__file__).parent / "data" / "reference_run_cases.json").read_text(encoding="utf-8"))
HEAD = DATA["heads"][1]
MORE = "def test_a():\n    for i in range(%s):\n        s, _ = call('POST', '/notes', {'text': f'note {i}'})\n        assert s == 201\n" \
       "    s, rows = call('GET', '/notes')\n    assert s == 200\n    assert %s\n"


def _source(case):
    return (DATA["heads"][case["head"]] if case["head"] is not None else "") + case["test"]


@pytest.mark.parametrize("case", DATA["cases"], ids=lambda c: c["what"])
def test_a_test_is_judged_by_what_it_does(case, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)                                                   # some of them write a file
    assert answer(_source(case), case["then"]) == case["answer"]


@pytest.mark.parametrize("n, claim, want", [
    (21, "len(rows) == 20", "SEES"), (21, "0 < len(rows) <= 20", "SEES"), (21, "len(rows) <= 20", "OPEN"), (21, "not len(rows) > 20", "OPEN"), (500, "len(rows) == 20", "SEES"),
    (20, "len(rows) == 20", "BLIND"), (21, "len(rows) >= 20", "BLIND"), (21, "len(rows[:20]) == 20", "BLIND"), (21, "rows", "BLIND"),
    (21, "len(rows) <= 21", "BLIND"), (21, "len(rows) == 19", "OPEN")])
def test_the_amount_and_the_claim_decide(n, claim, want):
    assert answer(HEAD + MORE % (n, claim)) == want


@pytest.mark.parametrize("path, want", [
    ("/notes?offset=5", "OPEN"), ("/notes?page=2&limit=5", "SEES"), ("/notes?limit=20", "OPEN"), ("/notes?per_page=20&page=1", "OPEN"), ("/notes?limit=100", "SEES"),
    ("/notes?sort=text", "SEES")])
def test_a_request_that_asks_for_less_is_no_proof_of_the_bound(path, want):
    """25 notes less 5 are 20, also when the product has no bound."""
    assert answer((HEAD + MORE % (25, "len(rows) == 20")).replace("call('GET', '/notes')", f"call('GET', '{path}')")) == want


def test_a_refusal_by_the_product_is_no_proof_of_the_bound():
    careless = (HEAD + MORE % (21, "len(rows) <= 20")).replace("        assert s == 201\n", "")
    found = bounds(careless)
    assert found[0]["status"] == R.OPEN and "assert after each request that it was accepted" in found[0]["detail"]


def test_each_bound_of_a_criterion_is_judged_alone():
    then = "HTTP 200, the list has at most 20 notes and each title in the list is cut to 80 characters"
    body = "def test_a():\n    for i in range(25):\n        s, _ = call('POST', '/notes', {'title': f'{i} ' + 'x' * %s})\n        assert s == 201\n" \
           "    s, rows = call('GET', '/notes')\n    assert len(rows) == 20 and all(len(r['title']) <= 80 for r in rows)\n"
    assert len(output_capacities(then, "")) == 2
    assert [b["status"] for b in bounds(HEAD + body % 100, then)] == [R.SEES, R.SEES]
    assert [b["status"] for b in bounds(HEAD + body % 10, then)] == [R.SEES, R.OPEN]


def test_what_the_servers_do_not_speak_is_a_question_with_the_way_out():
    found, ran = R.reference_runs(output_capacities(LIST, ""), None, against(""))
    assert ran == {} and found[0]["status"] == R.OPEN and "calls functions of the product" in found[0]["detail"]
    page = HEAD + "def test_a():\n    page = urllib.request.urlopen(BASE + '/').read().decode()\n    assert page.count('<li>') == 20\n"
    assert "There every path keeps what is sent to it" in bounds(page)[0]["detail"]


def test_a_test_without_an_end_is_run_once():
    calls = []

    def run(name, _config):
        calls.append(name)
        return "TIMEOUT", set(), ""
    then = "the list has at most 20 notes and each title in the list is cut to 80 characters"
    found, _ran = R.reference_runs(output_capacities(then, ""), ast.parse(HEAD + MORE % (21, "rows")), run)
    assert len(calls) == 1 and [b["status"] for b in found] == [R.OPEN, R.OPEN] and "does not end" in found[0]["detail"]


@pytest.mark.parametrize("outcome", ["UNAVAILABLE: SERVICE_NOT_READY", "UNAVAILABLE: UNPARSEABLE_OUTPUT", "UNVERIFIABLE", "", None])
def test_a_run_without_a_result_is_no_proof_of_the_bound(outcome):
    """Only a test that ran on the server without the bound and failed there has seen it."""
    source = HEAD + MORE % (21, "len(rows) == 20")
    real = against(source)

    def run(name, config):
        return real(name, config) if config["without"] is None else (outcome, set(), "")
    found, _ran = R.reference_runs(output_capacities(LIST, ""), ast.parse(source), run)
    assert [b["status"] for b in found] == [R.OPEN] and "gave no result" in found[0]["detail"]
    assert answer(source) == R.SEES                                                # the same test with its real runs


def test_a_run_without_a_result_is_made_once_more():
    source = HEAD + MORE % (21, "len(rows) == 20")
    real, seen = against(source), set()

    def late(name, config):
        if name not in seen:
            seen.add(name)
            return "UNAVAILABLE: SERVICE_NOT_READY", set(), ""
        return real(name, config)
    assert R.reference_runs(output_capacities(LIST, ""), ast.parse(source), late)[0][0]["status"] == R.SEES

    def cut(name, config):                                                        # the log lost its beginning, and with it perhaps a group
        outcome, told, at = real(name, config)
        return outcome, told - {"READY"}, at
    found = R.reference_runs(output_capacities(LIST, ""), ast.parse(source), cut)[0][0]
    assert found["status"] == R.OPEN and "not complete" in found["detail"]


HIDDEN = "def test_a():\n    for i in range(25):\n        s, _ = call('POST', '/notes', {'text': f'n{i}'%s}%s)\n        assert s == 201\n" \
         "    s, rows = call('GET', '%s'%s)\n    assert s == 200\n    assert len(rows) == 20\n"
USER = ", {'X-User': 'alice'}"


@pytest.mark.parametrize("body, sent, path, read, why", [
    (", 'draft': i < 5", "", "/notes", "", 'the field "draft" is not the same'), (", 'year': i", "", "/notes?max_year=19", "", 'the field "year" is not the same'),
    (", 'kind': 'a' if i < 20 else 'b'", "", "/notes?kind=A", "", 'the field "kind" is not the same'),
    ("", ", {'X-User': 'alice' if i < 20 else 'bob'}", "/notes", ", None" + USER, "not all sent in the same way")])
def test_only_entries_that_are_alike_prove_the_bound(body, sent, path, read, why):
    """V-SAA-06, V-QAA-01: 25 are made and 20 of them shown by a product without the bound. The question says what to make equal."""
    head = DATA["heads"][2]
    found = bounds(head + HIDDEN % (body, sent, path, read))[0]
    assert found["status"] == R.OPEN and why in found["detail"], found
    alike = bounds(head + HIDDEN % (body and ", 'draft': False, 'year': 19, 'kind': 'a'", sent and USER, path.replace("max_year", "year"), read))[0]
    assert alike["status"] == R.SEES, alike


def test_a_test_that_an_empty_list_passes_is_a_question():
    """25 that are alike can be hidden all together: "no more than 20" is then true of a product without the bound."""
    head = DATA["heads"][2] + HIDDEN % (", 'draft': True", "", "/notes", "")
    assert bounds(head)[0]["status"] == R.SEES
    found = bounds(head.replace("len(rows) == 20", "len(rows) <= 20"))[0]
    assert found["status"] == R.OPEN and "assert that the list has exactly 20" in found["detail"]


def test_what_the_server_does_not_say_is_a_question():
    """Certain is only what the server said: silence, a name that was cut or an unknown letter never counts as alike."""
    assert R._unlike({"ALIKE"}) == "" and R._unlike({"MANY", "EXCESS"}) and R._unlike({"ALIKE", "UNLIKESINCEX"})
    assert '"draft"' in R._unlike({"UNLIKEFIELDX" + "draft".encode().hex().upper()}) and '""' in R._unlike({"UNLIKEFIELDXF"})


def test_the_servers_run_alone_with_the_standard_library():
    """In the sandbox there is no asmh: the source is one file, and the bound is what C says."""
    code: dict = {"__name__": "reference"}
    exec(R.server_source({**R._shapes(ast.parse("201"))[0], "names": [], "rich": False, "deep": False, "text_ids": False, "waits": False, "without": None, "mode": "plain", "caps": [{"n": 2, "how": "newest"}], "nonce": "n"}), code)
    server = code["Server"](("127.0.0.1", 0), code["H"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        for i in range(3):
            with urllib.request.urlopen(base + "/things", data=json.dumps({"t": i}).encode()) as r:
                assert r.status == 201
        with urllib.request.urlopen(base + "/things") as r:
            assert len(json.loads(r.read())) == 2
    finally:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------ in the analysis, the vacuity result and the two reviews
def _analysed(body, then=LIST):
    rec = A._rec(body)
    texts = {**A.NEUTRAL_TEXTS, rec["criterion"]: {"given": "a user", "when": "GET /notes is called", "then": then}}
    return TA.analyse(rec, body, A._ob(), A.COMP, polarity=None, values=["20"], criteria_texts=texts)


def test_the_analysis_names_the_bounds_and_leaves_them_to_the_run():
    body = (HEAD + MORE % (21, "len(rows) == 20")).encode()
    a = _analysed(body)
    assert [c["limit"] for c in a["capacities"]] == [20] and a["checks"]["capacity"]["ok"] is None and a["review"] == []
    assert "running the test" in a["checks"]["capacity"]["detail"] and a["checks"]["negative_case"]["ok"] is None
    assert _analysed(body, "HTTP 200 and 20 notes")["capacities"] == []


def _vacuity(body, status, asked=(), caps=None):
    return {"version": TA.ANALYSIS_VERSION, "status": status, "passed_on": [], "runs": {"a": "FAIL"}, "detail": "", "body_digest": bytes_digest(body),
            "capacities": output_capacities(LIST, "") if caps is None else caps, "bounds": [], "reference_runs": {}, "review": list(asked)}


def test_a_result_for_other_bounds_or_without_an_answer_is_no_result():
    body = (HEAD + MORE % (21, "len(rows) == 20")).encode()
    analysis, rec = _analysed(body), rec_with(NONE_NEW, body=body)
    ok = _vacuity(body, "OK")
    assert TA.vacuity_verdict(rec, ok, body, analysis=analysis)[0] is True
    for wrong in ({k: v for k, v in ok.items() if k != "capacities"}, {**ok, "capacities": []}, {**ok, "capacities": output_capacities("the list has at most 50 notes", "")}):
        done, why = TA.vacuity_verdict(rec, wrong, body, analysis=analysis)
        assert not done and why.startswith("NOT_RUN")
    facts = {"mode": "BLACK_BOX", "analysis": analysis}
    assert O._vacuity_problem({**facts, "vacuity": ok}) == ""
    assert "Nobody but a person" in O._vacuity_problem({**facts, "vacuity": _vacuity(body, "OK", ["capacity: is it over the bound?"])})
    assert "does not say" in O._vacuity_problem({**facts, "vacuity": {k: v for k, v in ok.items() if k != "review"}})
    assert O._vacuity_problem({**facts, "vacuity": {**ok, "status": "VACUOUS", "detail": "blind"}})


def _trial(body, tmp, then=LIST):
    tmp.mkdir(exist_ok=True)
    v = TA.null_candidate_runs(DockerExecutor(), rec_with(NONE_NEW, body=body), body, port=8080, workdir=tmp, capacities=output_capacities(then, ""))
    return v["status"], [b["status"] for b in v["bounds"]], v


@needs_grader
def test_in_the_sandbox_a_test_that_sees_the_bound_is_accepted(tmp_path):
    many = MORE.replace("def test_a():", "@pytest.mark.parametrize('n', [20, 25])\ndef test_a(n):") % ("n", "len(rows) == 20")
    status, found, v = _trial((HEAD + "import pytest\n" + many).encode(), tmp_path)
    assert (status, found, v["review"]) == ("OK", ["SEES"], []), v
    in_class = "class TestList:\n" + "".join("    " + x + "\n" for x in (MORE % (21, "len(rows) == 20")).replace("test_a()", "test_a(self)").splitlines())
    assert _trial((HEAD + in_class).encode(), tmp_path / "b")[:2] == ("OK", ["SEES"])


@needs_grader
def test_in_the_sandbox_a_blind_test_is_vacuous_and_a_skipped_one_is_a_question(tmp_path):
    status, found, v = _trial((HEAD + MORE % (21, "len(rows) >= 20")).encode(), tmp_path)
    assert (status, found) == ("VACUOUS", ["BLIND"]) and "server_without_the_bound" in v["passed_on"][0] and "without a limit of your own" in v["detail"], v
    status, found, v = _trial((HEAD + "import pytest\n@pytest.mark.skip\n" + MORE % (21, "len(rows) == 20")).encode(), tmp_path / "b")
    assert (status, found) != ("OK", ["SEES"]) and (status != "OK" or v["review"]), v


@needs_grader
def test_in_the_sandbox_the_entries_and_the_other_shapes_are_tried_too(tmp_path):
    head = DATA["heads"][2]
    status, found, v = _trial((head + HIDDEN % (", 'draft': i < 5", "", "/notes", "")).encode(), tmp_path)
    assert (status, found) == ("OK", ["OPEN"]) and 'the field "draft" is not the same' in v["review"][0], v
    total = (head + HIDDEN % ("", "", "/notes", "")).replace("len(rows) == 20", "len(rows['items']) == 20 and rows['total'] == 25")
    assert _trial(total.encode(), tmp_path / "b")[:2] == ("OK", ["SEES"])


@needs_grader
def test_the_microvm_selftests_cells_about_bounds_hold_in_containers_too(tmp_path):
    """The KVM job asks the same of the microVM executor, whose guest gives back only the end of a server's log."""
    from asmh.verify import microvm_selftest as MS
    cells = MS.bound_cells(DockerExecutor(), tmp_path)
    assert {n: c["ok"] for n, c in cells.items()} == {"bound_seen": True, "bound_missed": True}, cells
