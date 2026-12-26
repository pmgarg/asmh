"""SW1-08, 14, 15, 17, 18 (internal review, Dec 2026): names, ids, numbers and values are compared as what they are, not as pieces
of text. Trusted in each: the approved criterion and design (from the store) and the parsed test body."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cr0024_test_analysis as A  # noqa: E402
from asmh.req.derivation_scope import check  # noqa: E402
from asmh.req.linter import lint_criterion  # noqa: E402
from asmh.sched.design_stage import criterion_setting_refs  # noqa: E402
from asmh.verify import test_analysis as TA  # noqa: E402
from asmh.verify.build_jobs import claims_of  # noqa: E402
from asmh.verify.launch import reserved_launch_name  # noqa: E402

RID = "req_4F6QQEHYMH9W22JQ9XTRRVW030"


# SW1-08 --------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", [
    "PORT", "DATA_DIR", "KEYBOARD_LAYOUT", "MONKEY_COUNT", "TOKENIZER", "MAX_TOKENS", "SESSION_TIMEOUT", "KEYWORD", "SORT_KEY", "TOKEN_TTL",
    "PASSWORD_MIN_LENGTH", "TIMEZONE", "GIT_REPO_NAME", "PYTHON_VERSION_LABEL", "LOG_LEVEL", "AUTHOR", "PRIMARY_KEY", "SECRETARY_NAME"])
def test_an_ordinary_setting_name_may_be_a_launch_setting(name):
    assert reserved_launch_name(name) is None


@pytest.mark.parametrize("name", [
    "API_KEY", "KEY", "TOKEN", "SESSION_SECRET", "GITHUB_TOKEN", "GITHUBTOKEN", "MYAPIKEY", "DB_PASSWORD", "DBPASSWORD", "PASSWD", "ACCESS_KEYS",
    "SIGNING_KEY", "AWS_SECRET_ACCESS_KEY", "SSH_KEY_PATH", "KEY_FILE", "DB_CREDENTIALS", "TOKEN_MAX_KEY", "TZ", "PATH", "PYTHONPATH", "PYTHON",
    "PYTHON_GIL", "GIT_DIR", "GIT_SSH_COMMAND", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "LD_PRELOAD", "ASMH_TARGET", "PIP_INDEX_URL", "path"])
def test_a_credential_or_a_tools_variable_stays_reserved(name):
    assert reserved_launch_name(name)


def test_an_amount_of_money_is_no_setting():
    refs = lambda t: criterion_setting_refs({"c": {"given": t, "when": "w", "then": "t"}}).get("c", set())   # noqa: E731
    assert refs("the price is $EUR 5 and $USD20") == set()
    assert refs("the server runs on $PORT and ${CURRENCY}") == {"PORT", "CURRENCY"} and refs("$EUR is set") == {"EUR"}


# SW1-14 --------------------------------------------------------------------------------------------------------------
def test_a_claim_names_the_whole_id():
    crit = [f"{RID}.AC{n}" for n in range(1, 13)]
    got = claims_of({"claims": [f"{c}: done" for c in crit] + [f"{crit[0]}. Done", f"{crit[0]} and {crit[1]}", "x" + crit[0], "AC1"]}, crit)
    assert [g["criterion"] for g in got] == [*crit, crit[0], None, None, None]


# SW1-15 --------------------------------------------------------------------------------------------------------------
def _derived(parent, child):
    rec = {"acceptance_criteria": [{"id": f"{RID}.AC1", "given": "g", "when": "a client asks", "then": parent}]}
    return check([{"given": "g", "when": "a client asks", "then": child, "parent_criteria": [f"{RID}.AC1"]}], rec)["passed"]


@pytest.mark.parametrize("parent, child", [
    ("the list has at most 20 notes", "the list has at most 20 of the notes"), ("the total is 5 and the count is 2", "the total is 5, and the count is 2"),
    ("the answer has 1 note", "the answer has 1 note in it"), ("the user's list has 3 rows and the owner's 2", "the user's list has 3 rows, the owner's 2")])
def test_the_same_values_in_other_words_are_within_the_parent(parent, child):
    assert _derived(parent, child)


@pytest.mark.parametrize("parent, child", [
    ("the list has at most 20 notes", "the list has at most 21 notes"), ("the list has at most 20 notes", "the list has at least 20 notes"),
    ("the list has at most 20 notes", "the list has at most 20 pages"), ("the wait is 5 ms", "the wait is 5 s"),
    ("the total is 5 and the count is 2", "the total is 5"), ("the label is 'open'", "the label is 'closed'"), ("the total is 5", "the total is 5 percent")])
def test_another_value_limit_or_unit_is_not(parent, child):
    assert not _derived(parent, child)


# SW1-17 --------------------------------------------------------------------------------------------------------------
def _lint(then):
    return lint_criterion({"given": "the service runs", "when": "a user opens it", "then": then})


@pytest.mark.parametrize("then", [
    "the page is nice", "the answer is good enough", "the service has good performance", "the screen is clean and tidy", "the answer is fast for 5 users",
    "HTTP 200 and the page looks nice", "the form is very pretty", "the answer comes quickly", "the page has a professional look and a logo"])
def test_a_judgement_is_no_observable_outcome(then):
    assert _lint(then)


@pytest.mark.parametrize("then", [
    "the page is shown fast, below 200 ms", "the coupon is good until 2026-05-01", 'the state is "good"', "the rating is bad", "the clean build is listed",
    "the better offer of 5 EUR is listed", "HTTP 200 and the field state is good", "the answer comes quickly, in 95% of the calls", "the note disappears",
    "HTTP 200 and the total is 450"])
def test_an_outcome_a_tester_can_look_for_is_kept(then):
    assert _lint(then) == []


# SW1-18 --------------------------------------------------------------------------------------------------------------
def _found(value, line, launch=None):
    body = A.GOOD.replace(b"assert r.status == 201", f"b = r.read().decode()\n    assert r.status == 201 and {line}".encode())
    rec = {**A._rec(body), **({"launch": {"settings": launch}} if launch else {})}
    return TA.analyse(rec, body, A._ob(), A.COMP, values=[value], criteria_texts=A.NEUTRAL_TEXTS)["checks"]["values"]["ok"]


@pytest.mark.parametrize("value, line", [("5", "b == '15'"), ("5", "'http://127.0.0.1:8085/x' in b"), ("5", "int(b) == 7"), ("Ann", "'Annex' in b"),
                                         ("open", "b == 'reopened'"), ("5 EUR", "b == '15 EUR'")])
def test_a_piece_of_another_value_is_not_the_value(value, line):
    assert _found(value, line) is False


@pytest.mark.parametrize("value, line", [("5", "int(b) == 5"), ("5", "b == 'total: 5'"), ("Ann", "'Ann, Bob' in b"), ("total", "'grand_total' in b"),
                                         ("open", "b == 'OPEN'"), ("5 EUR", "b == '5 EUR'"), ("a.b", "'x a.b y' in b")])
def test_the_value_itself_is_found(value, line):
    assert _found(value, line) is True


def test_a_launch_setting_carries_its_own_value_only():
    assert _found("8085", "b", {"PORT": "8085"}) is True and _found("5", "b", {"PORT": "8085"}) is False
