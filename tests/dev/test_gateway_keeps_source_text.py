"""SEC-06, SW1-03 (internal review, Dec 2026): the model gateway hands the agent its own source as written. A name made
of words, a published sample value or a matrix product is not a secret and nobody's personal data; real keys and
personal data are removed wherever a request carries text, also under names that are protocol fields elsewhere."""
from __future__ import annotations

import json

import pytest

from asmh.security.model_routes import redact_request, redact_text
from asmh.security.telemetry import DEFAULT, Redactor

KEY = "sk-ant-api03-" + "aB3" * 12


@pytest.mark.parametrize("text", [
    '<li class="task-list-item-completed">', "risk-register-export-2026", "tasks/task-delete-button-label.js",
    "https://shop.test/desk-lamp-with-usb-port", ".sk-loading-placeholder-animation { }", "flask-sqlalchemy-models-v2",
    "alice@example.com", "bob@mail.example.org", "y = x@self.weights", "loss = (A @ B)@model.bias", "z = a@b.mean(axis=0)",
    "git@github.com:org/repo.git", "Co-Authored-By: X <noreply@tool.dev>", "4242424242424242", "4242 4242 4242 4242",
    "N = 4000000000000002", "ORDER = 'AB12CDEF3456GH78'", "DE00 1234 5678 9012 3456 78", "(555) 123-4567",
    "+1 212 555 0123", "SSN = '123-45-6789'", "curl -H 'Authorization: Bearer YOUR_ACCESS_TOKEN_HERE' /notes",
    'headers={"Authorization": "Bearer test-token-for-alice"}', "MARK = '-----BEGIN PRIVATE KEY-----'\nNEXT = 1\n",
    "created_at = 20260101120000", "T = '2026 0101 1200 0000'", "sizes = '24 23 28 20 28 20 16 22 22 29'",
    "AKIAIOSFODNN7EXAMPLE", "DE89 3704 0044 0532 0130 00"])
def test_source_text_reaches_the_model_as_written(text):
    assert redact_text(text) == (text, 0)
    body = json.dumps({"messages": [{"role": "user", "content": text}]}).encode()
    assert redact_request(body) == (body, 0)


@pytest.mark.parametrize("text,secret", [
    (f"key={KEY}", KEY), (f"x-{KEY[3:]} sk-{'a1B2' * 6}", "a1B2a1B2"), ("sk-live-abcdefghijklmnopqrstuv", "abcdefghij"),
    ("mail jane.doe@acme.io", "jane.doe"), ("jane@self-made.de", "jane"), ("jane@example.com.evil.io", "jane"),
    ("owner=jane@acme.io;x", "jane"), ("4539 1488 0343 6467", "4539"), ("pay 4539148803436467 now", "4539"),
    ("4242424242424242 4539148803436467", "4539148803436467"), ("GB33BUKB20201555555555", "BUKB"),
    ("IBAN GB33 BUKB 2020 1555 5555 55 AND MORE", "BUKB"), ("+49 228 1234567", "1234567"), ("(212) 736-5000", "736"),
    ("SSN 536-22-1234", "536-22"), ("Bearer " + "aB3x" * 6, "aB3xaB3x"),
    ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ\n-----END PRIVATE KEY-----", "MIIEvQ"),
    ("k = '-----BEGIN RSA PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQ", "MIIEvQ"),
    ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES,00\n\nMIIEvQIBADANBgkqhkiG9w0", "MIIEvQ"),
    ("AKIAIOSFODNN7EXAMPL9", "AKIAIO")])
def test_real_values_are_still_removed(text, secret):
    out, n = redact_text(text)
    assert secret not in out and n >= 1
    assert secret not in Redactor().text(text)[0]


def test_a_registered_secret_is_removed_even_when_it_looks_like_a_sample():
    DEFAULT.register_secret("task-words-as-a-password")
    DEFAULT.register_secret("svc@example.com")
    out, n = redact_text("a task-words-as-a-password b svc@example.com")
    assert out == "a [REDACTED_SECRET] b [REDACTED_SECRET]" and n == 2


def test_many_kept_values_come_back_in_their_places():
    text = " ".join(f"u{i}@example.com 4242424242424242 jane{i}@acme.io" for i in range(25))
    out, n = redact_text(text)
    assert n == 25 and out == " ".join(f"u{i}@example.com 4242424242424242 [REDACTED_EMAIL]" for i in range(25))


def test_protocol_fields_are_kept_at_their_place_only():
    mail = "jane.doe@acme.io"
    req = {"model": "m", "system": [{"type": "text", "text": KEY, "cache_control": {"type": "ephemeral"}}],
           "tools": [{"name": "write", "description": f"like {KEY}",
                      "input_schema": {"type": "object", "properties": {"data": {"type": "string", "description": mail}}}}],
           "metadata": {"user_id": mail}, "stop_sequences": [KEY],
           "messages": [{"role": "assistant", "content": [
               {"type": "thinking", "thinking": "hm", "signature": KEY},
               {"type": "redacted_thinking", "data": KEY},
               {"type": "tool_use", "id": "toolu_1", "name": "write", "input": {
                   "data": KEY, "name": mail, "id": KEY, "type": KEY, "signature": KEY, mail: 1,
                   "nested": [{"signature": KEY, "role": mail, "media_type": KEY, "cache_control": KEY}]}}]},
               {"role": "user", "content": [
                   {"type": "tool_result", "tool_use_id": "toolu_1", "content": [{"type": "text", "text": mail}]},
                   {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": KEY}},
                   {"type": "document", "title": mail, "source": {"type": "text", "media_type": "text/plain",
                                                                  "data": KEY}}]}]}
    out, n = redact_request(json.dumps(req).encode())
    got = json.loads(out)
    think, hidden, use = got["messages"][0]["content"]
    result, image, doc = got["messages"][1]["content"]
    assert think["signature"] == KEY and hidden["data"] == KEY and image["source"]["data"] == KEY
    assert (use["id"], use["name"], result["tool_use_id"]) == ("toolu_1", "write", "toolu_1")
    assert got["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert got["tools"][0]["name"] == "write" and got["tools"][0]["input_schema"]["type"] == "object"
    for part in (use["input"], got["tools"], got["metadata"], got["stop_sequences"], got["system"], result, doc):
        text = json.dumps(part)
        assert KEY not in text and mail not in text and "[REDACTED_" in text
    assert n == 18
