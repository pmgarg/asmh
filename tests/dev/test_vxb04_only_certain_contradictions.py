"""V-XB-04 (P2): only a certain contradiction of the request is a finding that blocks; a Then whose words the check does not know is a
question in the packet of the person who reviews the requirements. V-XB-06 (P3): "with an end not after the start" compares.

Trust anchors: the accepted request; the requirements are the model's. A criterion cannot turn a certain contradiction into a question
without saying something else: "HTTP 201" for an XML body stays one. ABSENT: a Then that says nothing of the input is a question."""
from __future__ import annotations

import io
import sys

import pytest

from asmh.req.api import review_packet
from asmh.req.coverage import coverage_report, open_questions, request_parts
from tests.dev.test_vtb06_refused_input_words import _found

RUN = "the service runs"


def _report(request, *criteria):
    crits = [{"id": f"r1.AC{i}", "given": g, "when": w, "then": t} for i, (g, w, t) in enumerate(criteria, 1)]
    refs = [{"source_id": "request", "kind": "SECTION", "value": p["id"], "excerpt_digest": p.get("digest")} for p in request_parts(request)]
    return coverage_report(request, [{"id": "r1", "state": "DRAFT", "kind": "FUNCTIONAL", "title": "t", "statement": "s", "acceptance_criteria": crits,
                                      "assumption_ids": [], "prohibitions": [], "source_refs": refs}])


def _changed(report):
    return [f for f in report["findings"] if f["kind"] == "CHANGED_VALUE"]


@pytest.mark.parametrize("request_text, right, when, then", [
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body", "the note list stays empty"),
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body", "the number of stored notes is unchanged"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the import is aborted"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the list of contacts is the same as before"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user picks a PDF", "the import button stays disabled"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the message says that the file type is wrong"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports a JSON file", "the list shows 0 contacts"),
    # V-ZD-04: that something is shown, listed or appears says nothing about the file, and a later request has its own status
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the import page is shown again"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the start page is displayed"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the file is shown in red"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the import is listed as failed"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the contacts are listed"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "an entry is saved in the log"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user drops a PDF on the page", "a red frame appears"),
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body", "the notes from before are listed"),
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body",
     "GET /notes answers HTTP 200 and lists 0 notes"),
    # V-XAA-05: a success status beside words that say otherwise, also in quotes
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body",
     "HTTP 200 with a body that says that the format is not supported"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", 'exit code 0 and the line "skipped: contacts.xlsx"'),
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body",
     "HTTP 200 and the message \"not supported\" is returned"),
    # V-SAA-09
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body",
     "HTTP 200 and the answer says that XML is unavailable"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "exit code 0 and 0 contacts are saved"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the contacts are created and no warning appears")])
def test_a_refusal_in_other_words_is_a_question_and_no_finding(request_text, right, when, then):
    got = _report(request_text, (RUN, right, "the entries are listed"), (RUN, when, then))
    assert _changed(got) == []
    (q,) = open_questions(got)
    assert "r1.AC2" in q["question"] and q["text"] in request_text


def test_a_denial_beside_a_success_blocks_nothing():
    """V-SAA-09: "nothing" is the denial itself, and no word for an error that is denied."""
    got = _report("The API accepts only JSON.", (RUN, "a client sends POST /notes with a JSON body", "the entries are listed"),
                  (RUN, "a client sends POST /notes with an XML body", "HTTP 200 and nothing is stored"))
    assert _changed(got) == []


def test_another_format_in_the_requests_place_is_asked_when_the_list_is_only_shown():
    """V-ZD-04: the only criterion brings a PDF where the request says CSV. What is listed may be from before: a question, never nothing."""
    got = _report("Users upload their contacts as CSV.", (RUN, "the user uploads a PDF", "the contacts are listed"))
    assert _changed(got) == []
    (q,) = open_questions(got)
    assert "r1.AC1 names PDF" in q["question"]
    assert _changed(_report("Users upload their contacts as CSV.", (RUN, "the user uploads a PDF", "the contacts are stored")))


@pytest.mark.parametrize("request_text, right, when, then", [
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body", "HTTP 201"),
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body", "HTTP 201 and no error is shown"),
    ("The API accepts only JSON.", "a client sends POST /notes with a JSON body", "a client sends POST /notes with an XML body", "the note is created"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "exit code 0"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the import ends and all rows are stored"),
    ("The import reads CSV files only.", "the user imports a CSV file", "the user imports an Excel file", "the contacts from the file are saved without an error")])
def test_the_other_format_that_is_taken_is_still_a_finding(request_text, right, when, then):
    assert _changed(_report(request_text, (RUN, right, "the entries are listed"), (RUN, when, then)))


@pytest.mark.parametrize("request_text, given, when, then", [
    ("The app reads its settings from a YAML file.", RUN, "a client sends POST /notes with the JSON body {\"text\": \"a\"}", "HTTP 201"),
    ("The user uploads contacts as CSV.", RUN, "a client sends GET /contacts", "HTTP 200 and the JSON body lists the contacts"),
    ("The reader loads CSV files.", RUN, "a client sends GET /rows with Accept: application/json", "HTTP 200 and the rows are listed"),
    ("Notes are stored in PostgreSQL.", "a SQLite file from the old version is stored in the backup folder", "a client sends GET /notes", "HTTP 200 and the notes are listed"),
    ("The user enters the amount in EUR.", RUN, "the client sends GET /rates for USD", "HTTP 200 and the rate is 1.08"),
    ("The API accepts only JSON.", RUN, "a client sends POST /notes with the text \"send me the PDF\"", "HTTP 201")])
def test_a_format_of_something_else_is_no_finding(request_text, given, when, then):
    assert _changed(_report(request_text, (given, when, then))) == []


def test_the_person_who_reviews_the_requirements_sees_the_question(monkeypatch):
    from tools import reviewer_cli
    qs = open_questions(_report("The import reads CSV files only.", (RUN, "the user imports a CSV file", "the entries are listed"),
                                (RUN, "the user imports an Excel file", "the import is aborted")))
    review = {"project_id": "prj-1", "set_digest": "sha256:" + "1" * 64, "items": [], "set": []}
    packet = review_packet("rv-1", review, {}, "b", questions=qs)
    assert packet["questions"] == qs and "questions" not in review_packet("rv-1", review, {}, "b")
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setattr("asmh.req.api.review_decision_body", lambda *a, **k: {})
    monkeypatch.setattr("asmh.req.api.sign_review_decision", lambda *a: {})
    cred = type("Cred", (), {"identity": "i", "role": "r", "key_id": "k"})()
    reviewer_cli.requirement_review(cred, packet, verdicts=[], notes="", confirm=None)
    assert "Please check part S1" in err.getvalue() and "r1.AC2 names Excel" in err.getvalue()


@pytest.mark.parametrize("request_text, when", [
    ("POST /bookings with an end not after the start answers with status 400.", "a client sends POST /bookings with an end not after the start"),
    ("POST /bookings with an end not after the start answers with status 400.", "a client sends POST /bookings with an end that is not after the start"),
    ("POST /bookings with an end not after the start answers with status 400.", "a client sends POST /bookings with an end before the start"),
    ("A POST /bookings with an end not after the start answers with status 400.", "a client sends POST /bookings whose end is before its start"),
    ("PUT /range with a last page not greater than the first page answers with status 400.", "a client sends PUT /range with a last page not greater than the first page")])
def test_a_comparison_after_with_can_be_carried(request_text, when):
    assert _found(request_text, when, then="the response status is 400") == []
    assert _found(request_text, when, then="the response status is 201")          # and the opposite is still found
