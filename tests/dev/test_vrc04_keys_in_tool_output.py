"""V-RC-04 and V-H3-03 (round 3 of the internal review): keys as tool output shows them, and values beside a secret-like name.

Trusted: the text of the request only. A short or word-like password nobody registered stays (stated in telemetry.py): the
broker registers what it hands out, and those values are removed exactly."""
from __future__ import annotations

import time

import pytest

from asmh.security.model_routes import redact_text
from asmh.security.telemetry import Redactor

KEY = "sk-ant-api03-" + "aB3dE5fG7hJ9kL1m" * 3
RND = "k7Jq2ZpX9vLm4Tb8Wc3N"
SLACK = "https://hooks.slack" + ".com/services"             # invented addresses; in two parts, so that no scanner takes them for real ones
PEM = ["-----BEGIN RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun",
       "VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK", "-----END RSA PRIVATE KEY-----"]


@pytest.mark.parametrize("text", [
    "KEY=\x1b[01;31m\x1b[K{}\x1b[m", "\x1b[32m{}\x1b[0m", '"out": "KEY:\\n{}"', "a\\t{}", "token%3D{}&x=1", "my_{}", "x-{}", "key{}", "1{}", "task-{}"])
def test_a_key_is_removed_whatever_stands_before_it(text):
    out, n = redact_text(text.format(KEY))
    assert n == 1 and "aB3dE5fG" not in out and out.endswith(text.partition("{}")[2])


@pytest.mark.parametrize("mark", ["-", "+", "> ", "# ", "{i}:", "certs/k.pem:{i}:", "{i}| ", "     {i}\t", "{i}\u2192", "    "])
def test_a_private_key_is_removed_with_a_mark_before_each_line(mark):
    text = "".join(mark.format(i=i) + x + "\n" for i, x in enumerate(PEM, 1))
    for part in (text, "\n".join(text.split("\n")[:3])):
        out, n = redact_text(part)
        assert n == 1 and "MIIEow" not in out and "VTLw7" not in out


@pytest.mark.parametrize("text", [
    f"DB_PASSWORD={RND}", f'"api_key": "{RND}"', f"password: {RND}", f"client_secret='{RND}'", "export DB_PASSWORD=hX9#kq2T", f"postgres://app:{RND}@db/x",
    f"{SLACK}/T02AB3CDE/B04FG5HIJ/{RND}", f"https://discord.com/api/webhooks/123456789012345678/{RND}{RND}",
    f"/x?api_key={RND}&x=1", f"run --token {RND}", f'{{\\"token\\": \\"{RND}\\"}}', f"AccountKey={RND}==;Endpoint=x"])
def test_an_issued_value_beside_a_secret_name_is_removed(text):
    for out, n in (redact_text(text), Redactor().text(text)):
        assert n == 1 and RND not in out and "hX9#kq2T" not in out


@pytest.mark.parametrize("text", [
    'password = request.json["password"]', 'api_key: str = os.environ["API_KEY"]', "token = secrets.token_hex(16)", 'password="Str0ngPassw0rd!"',
    '"token": "abc123def456"', '"token": "3fa85f64-5717-4562-b3fc-2c963f66afa6"', "GET /tasks/task-3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "DB_PASSWORD=postgres", "API_KEY=your-api-key-here", 'password_hash = "5e884898da28047151d0e56f8dc62927"', "SECRET_KEY=$SECRET_KEY",
    "postgres://postgres:postgres1@localhost/db", SLACK + "/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "CACHE_KEY=User:Profile#1", ".desk-a1b2c3d4e5f6a7b8c9d0", "secret = hashlib.sha256(raw).hexdigest()",
    "MARK = '-----BEGIN PRIVATE KEY-----'\n4:validateCertificateChain(x)\n", "z = a@b.mean(axis=0)"])
def test_source_and_test_data_stay_as_written(text):
    assert redact_text(text) == (text, 0)


def test_an_address_before_a_bracket_is_still_an_address():
    assert redact_text("anna.berg@firma.de(work)") == ("[REDACTED_EMAIL](work)", 1)


@pytest.mark.parametrize("text", ids=["task", "dash", "digits", "key", "url", "marker", "name"], argvalues=["task-" * 40000, "a-" * 100000, "1 " * 100000, "-----BEGIN PRIVATE KEY-----\n" + "a/" * 100000, "https://a:" * 20000,
                                  "1:-----BEGIN PRIVATE KEY-----\n2:\n" * 6000, "password " * 20000])
def test_long_text_is_read_quickly(text):
    t0 = time.monotonic()
    redact_text(text)
    assert time.monotonic() - t0 < 5
