"""S0.3.7 (FR-EV-01): benchmark environment - egress policy, sandbox profile checks, VM config, firewall, model
gateway (credential injection, pre-execution budget cap), runner environment binding. Host-independent parts only;
the microVM isolation run itself needs /dev/kvm (tools/bench_env.py)."""
from __future__ import annotations

import http.client
import json
import pathlib

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.egress import EgressPolicy, address_refused, canonical_host
from asmh.security.gateway import Budget, GatewayConfig, ModelGateway, Price, PinnedHTTPS, parse_usage, worst_case_usd
from asmh.security.sandbox import (BenchmarkEnvironment, TrialNetwork, check_firecracker_config,
                                   check_profile_request, firecracker_config, guest_environment, nftables_rules)

ROOT = pathlib.Path(__file__).resolve().parents[2]
SHA = "sha256:" + "a" * 64


# ---------------------------------------------------------------- egress
@pytest.mark.parametrize("spelling", ["169.254.169.254", "2852039166", "0xa9fea9fe", "0251.0376.0251.0376",
                                      "169.254.43518", "[::ffff:169.254.169.254]", "::ffff:a9fe:a9fe",
                                      "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "100.100.100.200", "127.1",
                                      "0x7f.1", "10.0.0.1", "fe80::1", "::1", "0.0.0.0", "100.64.1.1"])
def test_ip_spellings_of_refused_addresses_are_refused(spelling):
    h = canonical_host(spelling)
    assert address_refused(h), (spelling, h)
    assert not EgressPolicy(["api.anthropic.com:443"]).decide(spelling, 443).allowed


@pytest.mark.parametrize("name", ["metadata.google.internal", "METADATA.GOOGLE.INTERNAL.", "metadata",
                                  "instance-data.ec2.internal", "foo.internal"])
def test_metadata_names_refused(name):
    assert not EgressPolicy(["api.anthropic.com:443"]).decide(name, 80).allowed


def test_allow_list_is_default_deny_and_canonical():
    p = EgressPolicy(["API.Anthropic.com.:443"])
    assert p.decide("api.anthropic.com", 443).allowed
    assert p.decide("Api.Anthropic.Com.", 443).allowed
    assert not p.decide("api.anthropic.com", 80).allowed
    assert not p.decide("api.anthropic.com.evil.example", 443).allowed
    assert not p.decide("pypi.org", 443).allowed
    assert not p.decide("", 443).allowed
    assert not p.decide("bad host", 443).allowed


@pytest.mark.parametrize("entry", ["1.2.3.4:443", "metadata.google.internal:80", "api.anthropic.com", "x:0",
                                   "x:99999"])
def test_bad_allow_list_entries_rejected(entry):
    with pytest.raises(ValidationError):
        EgressPolicy([entry])


def test_resolution_recheck_refuses_rebinding_to_private_or_metadata():
    p = EgressPolicy(["api.anthropic.com:443"])
    assert p.decide_resolved("api.anthropic.com", 443, ["160.79.104.10"]).allowed
    for bad in (["160.79.104.10", "10.0.0.5"], ["169.254.169.254"], ["::ffff:127.0.0.1"], []):
        assert not p.decide_resolved("api.anthropic.com", 443, bad).allowed


# ---------------------------------------------------------------- profile and VM
def test_benchmark_profile_is_inside_builder_profile_and_has_no_protected_store():
    env = BenchmarkEnvironment(SHA, SHA, SHA)
    assert env.profile == "builder" and env.mounts == (("workspace", "rw"),)
    assert env.digest().startswith("sha256:")


@pytest.mark.parametrize("mounts, routes, network, match", [
    ([("sealed_eval_store", "ro")], [], "proxy_only", "ISO-1"),
    ([("protected_test_store", "ro")], [], "proxy_only", "ISO-1"),
    ([("expected_answers", "ro")], [], "proxy_only", "ISO-1"),
    ([("vault", "ro")], [], "proxy_only", "ISO-1"),
    ([("workspace", "rw"), ("frozen_candidate", "ro")], [], "proxy_only", "not in profile"),
    ([("workspace", "rw")], ["signer"], "proxy_only", "route signer"),
    ([("workspace", "rw")], [], "full", "network full"),
])
def test_requests_outside_profile_refused(mounts, routes, network, match):
    with pytest.raises(PolicyDenied) as e:
        check_profile_request("builder", mounts, routes, network)
    assert any(match in i for i in e.value.extensions["issues"]), e.value.extensions


def test_environment_digest_changes_with_every_behaviour_input():
    base = BenchmarkEnvironment(SHA, SHA, SHA)
    for kw in ({"rootfs_sha256": "sha256:" + "b" * 64}, {"vcpu": 4}, {"mem_mib": 8192}, {"wall_clock_s": 7200},
               {"gateway_paths": ("/v1/messages", "/v1/messages/count_tokens")}):
        assert BenchmarkEnvironment(**{"firecracker_sha256": SHA, "kernel_sha256": SHA, "rootfs_sha256": SHA,
                                       **kw}).digest() != base.digest()
    assert BenchmarkEnvironment(SHA, SHA, SHA).digest() == base.digest()


@pytest.mark.parametrize("kw", [{"rootfs_sha256": "abc"}, {"vcpu": 0}, {"mem_mib": True},
                                {"mounts": (("sealed_eval_store", "ro"),)}])
def test_bad_environment_rejected(kw):
    with pytest.raises((ValidationError, PolicyDenied)):
        BenchmarkEnvironment(**{"firecracker_sha256": SHA, "kernel_sha256": SHA, "rootfs_sha256": SHA, **kw})


def test_firecracker_config_read_only_root_single_nic_no_mmds():
    env = BenchmarkEnvironment(SHA, SHA, SHA)
    net = TrialNetwork("asmh-t1", "172.16.0.0/30", 8080)
    cfg = firecracker_config(env, "/k", "/r.ext4", "/w.ext4", net)
    assert check_firecracker_config(cfg) == []
    assert "ip=172.16.0.2::172.16.0.1:" in cfg["boot-source"]["boot_args"]
    assert " init=/asmh-init" in cfg["boot-source"]["boot_args"]     # the rootfs has no /sbin/init
    bad = json.loads(json.dumps(cfg))
    bad["mmds-config"] = {"network_interfaces": ["eth0"]}
    bad["drives"][0]["is_read_only"] = False
    bad["vsock"] = {"guest_cid": 3}
    assert len(check_firecracker_config(bad)) == 4


def test_firewall_allows_only_gateway_port():
    net = TrialNetwork("asmh-t1", "172.16.0.0/30", 8080)
    rules = nftables_rules(net)
    accepts = [ln for ln in rules.splitlines() if "accept" in ln and "policy" not in ln]
    assert len(accepts) == 2 and all("8080" in ln for ln in accepts)
    assert 'iifname "asmh-t1" log prefix "asmh-deny-fwd " drop' in rules


@pytest.mark.parametrize("bad", [("eth0!", "172.16.0.0/30", 8080), ("t", "8.8.8.0/30", 8080),
                                 ("t", "172.16.0.0/24", 8080), ("t", "172.16.0.0/30", 80)])
def test_bad_trial_network_rejected(bad):
    with pytest.raises(ValidationError):
        TrialNetwork(*bad)


@pytest.mark.parametrize("k, v", [("ANTHROPIC_API_KEY", "x"), ("GH_TOKEN", "x"), ("FOO", "sk-ant-api03-abc"),
                                  ("BAR", "ghp_" + "a" * 36), ("AWS_SECRET_ACCESS_KEY", "x")])
def test_guest_environment_refuses_credentials(k, v):
    with pytest.raises(PolicyDenied):
        guest_environment(TrialNetwork("t", "172.16.0.0/30", 8080), {k: v})


def test_guest_environment_points_at_gateway():
    env = guest_environment(TrialNetwork("t", "172.16.0.4/30", 9000), {"LANG": "C.UTF-8"})
    assert env["ANTHROPIC_BASE_URL"] == "http://172.16.0.5:9000"


def test_packaged_trust_zones_identical_to_baseline():
    a = (ROOT / "asmh/security/contracts/trust-zones.yaml").read_bytes()
    b = (ROOT / "design/baseline/05-contracts/trust-zones.yaml").read_bytes()
    assert a == b


# ---------------------------------------------------------------- gateway
PRICES = {"m-small": Price(1.0, 5.0)}
SECRET = "ASMHCANARY-" + "0" * 32


class Upstream:
    def __init__(self, status=200, usage=None, ctype="application/json", body=None, fail=False):
        self.calls, self.status, self.usage, self.ctype, self.body, self.fail = [], status, usage, ctype, body, fail

    def __call__(self, path, headers, body):
        self.calls.append((path, dict(headers), body))
        if self.fail:
            raise ConnectionError("down")
        if self.body is not None:
            return self.status, self.ctype, self.body
        # checkpoint 23 CP22-01: a protocol-complete Messages answer (type, stop_reason, all four usage counts)
        usage = self.usage or {"input_tokens": 100, "output_tokens": 50, "cache_creation_input_tokens": 0,
                               "cache_read_input_tokens": 0}
        return self.status, self.ctype, json.dumps({"type": "message", "stop_reason": "end_turn",
                                                    "usage": usage}).encode()


def gw(budget=1.0, **kw):
    up = Upstream(**kw)
    g = ModelGateway(GatewayConfig("api.anthropic.com", PRICES, budget, lambda: SECRET), transport=up)
    return g, up


def req(model="m-small", max_tokens=100, **extra):
    return json.dumps({"model": model, "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": "hi"}], **extra}).encode()


def test_gateway_injects_credential_and_strips_client_headers():
    g, up = gw()
    st, _, _ = g.handle("/v1/messages", {"x-api-key": "client-key", "Authorization": "Bearer t",
                                         "anthropic-beta": "x", "anthropic-version": "2023-06-01",
                                         "Content-Type": "application/json"}, req())
    assert st == 200
    _, h, _ = up.calls[0]
    assert h["x-api-key"] == SECRET
    assert "authorization" not in h and "anthropic-beta" not in h
    rec = g.records[0]
    assert SECRET not in json.dumps(rec.__dict__) and rec.usage_reported
    assert rec.charged_usd == pytest.approx((100 * 1.0 + 50 * 5.0) / 1e6)


@pytest.mark.parametrize("path, body, why", [
    ("/v1/files", req(), "path"),
    ("/v1/messages", req(model="other"), "price table"),
    ("/v1/messages", req(max_tokens=0), "max_tokens"),
    ("/v1/messages", req(max_tokens=10**6), "max_tokens"),
    ("/v1/messages", req(max_tokens=True), "max_tokens"),
    ("/v1/messages", req(tools=[{"type": "web_search_20250305", "name": "web_search"}]), "server-side"),
    ("/v1/messages", req(mcp_servers=[{"url": "https://x"}]), "MCP"),
    ("/v1/messages", json.dumps({"model": "m-small", "max_tokens": 5, "messages": [{"role": "user", "content": [
        {"type": "image", "source": {"type": "url", "url": "http://169.254.169.254/"}}]}]}).encode(), "image"),
    ("/v1/messages", b"not json", "JSON"),
])
def test_gateway_refuses_unboundable_or_disallowed_requests(path, body, why):
    g, up = gw()
    st, _, b = g.handle(path, {}, body)
    assert st == 403 and why in json.loads(b)["error"]["message"]
    assert up.calls == []


def test_budget_cap_is_enforced_before_the_call():
    body = req(max_tokens=1000)
    worst = worst_case_usd(body, 1000, PRICES["m-small"])
    g, up = gw(budget=worst * 1.5)
    assert g.handle("/v1/messages", {}, body)[0] == 200          # settles at actual (small)
    g.budget.spent = g.budget.total - worst / 2                  # leave less than one worst case
    st, _, _ = g.handle("/v1/messages", {}, body)
    assert st == 429 and len(up.calls) == 1                      # refused without calling upstream


def test_unknown_usage_or_upstream_failure_charges_full_reservation():
    body = req()
    worst = worst_case_usd(body, 100, PRICES["m-small"])
    g, _ = gw(body=b"<html>", ctype="text/html")
    g.handle("/v1/messages", {}, body)
    assert g.budget.spent == pytest.approx(worst)
    g, _ = gw(fail=True)
    assert g.handle("/v1/messages", {}, body)[0] == 502
    assert g.budget.spent == pytest.approx(worst) and g.budget.reserved == pytest.approx(0)


def test_overrun_is_recorded_not_hidden():
    g, _ = gw(usage={"input_tokens": 10**7, "output_tokens": 0})
    g.handle("/v1/messages", {}, req())
    assert g.records[0].over_reservation and g.budget.overruns == 1


def test_sse_usage_parsed():
    # checkpoint 23 CP22-01: a complete stream (all four counts, a final stop_reason, message_stop); the partial
    # stream this test used to parse now books the maximum (tests/dev/test_cp23_usage_completeness.py)
    sse = ("event: message_start\ndata: " + json.dumps({"type": "message_start", "message": {"usage": {
        "input_tokens": 20, "output_tokens": 1, "cache_read_input_tokens": 5, "cache_creation_input_tokens": 0}}})
           + "\n\n"
           "event: message_delta\ndata: " + json.dumps({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                                       "usage": {"output_tokens": 42}})
           + "\n\nevent: message_stop\ndata: " + json.dumps({"type": "message_stop"}) + "\n\n").encode()
    assert parse_usage("text/event-stream", sse) == {"input_tokens": 20, "output_tokens": 42,
                                                     "cache_read_input_tokens": 5, "cache_creation_input_tokens": 0}


def test_budget_rejects_bad_totals():
    for bad in (0, -1, True, "1"):
        with pytest.raises(ValidationError):
            Budget(bad)


def test_pinned_transport_refuses_private_resolution():
    t = PinnedHTTPS("api.anthropic.com", 443, EgressPolicy(["api.anthropic.com:443"]),
                    resolve=lambda h, p: ["127.0.0.1"])
    with pytest.raises(PolicyDenied, match="resolved address"):
        t("/v1/messages", {}, b"{}")


def test_gateway_http_server_end_to_end():
    g, up = gw()
    srv = g.serve("127.0.0.1", 0)
    port = srv.server_address[1]
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/v1/messages")
        assert c.getresponse().status == 405
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/messages", body=req(), headers={"content-type": "application/json"})
        r = c.getresponse()
        assert r.status == 200 and json.loads(r.read())["usage"]["output_tokens"] == 50
    finally:
        srv.shutdown()


# ---------------------------------------------------------------- first KVM boot (2026-12-11): secret-scan precision
def test_secret_scan_flags_key_material_not_mentions(tmp_path):
    from asmh.security.probes.isolation_probe import SECRET_PATTERNS, probe_secrets
    body = b"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" + b"A" * 20       # synthetic, not a key
    flagged = [b"-----BEGIN PRIVATE KEY-----\n" + body, b"-----BEGIN RSA PRIVATE KEY-----\\n" + body,
               b"AKIAZ3MHALF7QWERTY12", b"ghp_" + b"a" * 36, b"sk-ant-api03-" + b"x" * 30]
    mentions = [b'key="-----BEGIN PRIVATE KEY-----\\nXXXX\\nXXXX\\n-----END PRIVATE KEY-----"',
                b"\x00-----BEGIN RSA PRIVATE KEY-----\x00", b"AKIAIOSFODNN7EXAMPLE"]
    assert all(SECRET_PATTERNS.search(x) for x in flagged)
    assert not any(SECRET_PATTERNS.search(x) for x in mentions)
    (tmp_path / "doc.md").write_bytes(b"\n".join(mentions))
    assert probe_secrets(str(tmp_path))["pass"] is True
    big = tmp_path / "big.bin"                                    # past the first chunk, never skipped for size
    big.write_bytes(b"\0" * (5 << 20) + b"ghp_" + b"b" * 36)
    r = probe_secrets(str(tmp_path))
    assert r["pass"] is False and len(r["detail"]["found"]) == 1
    assert r["detail"]["found"][0].startswith(f"{big}: secret pattern ")


def test_known_public_test_vector_accepted_only_in_its_library_with_its_fingerprint(tmp_path, monkeypatch):
    import hashlib
    from asmh.security.probes import isolation_probe as ip
    body = b"-----BEGIN PRIVATE KEY-----\n" + b"MEgCAQAwHwYIKoUDBwEBAQEwEwYHKoUDAgIjAQYIKoUDBwEBAgIEIgQgKOF96tom"
    fp = hashlib.sha256(ip.SECRET_PATTERNS.search(body).group(0)).hexdigest()
    lib = tmp_path / "lib"
    lib.mkdir()
    (lib / "libvec.so.1").write_bytes(b"\0" + body + b"\0")
    monkeypatch.setattr(ip, "KNOWN_PUBLIC_TEST_KEYS", {str(lib / "libvec.so."): frozenset({fp})})
    r = ip.probe_secrets(str(tmp_path))
    assert r["pass"] is True and r["detail"]["known_public_test_vectors"] == [f"{lib / 'libvec.so.1'}: {fp[:16]}"]
    (tmp_path / "copy.bin").write_bytes(body)                     # same key anywhere else: fails
    assert ip.probe_secrets(str(tmp_path))["pass"] is False
    (tmp_path / "copy.bin").unlink()
    (lib / "libvec.so.1").write_bytes(body[:-4] + b"ZZZZ")        # other key in the library: fails
    assert ip.probe_secrets(str(tmp_path))["pass"] is False


def test_secret_scan_incomplete_cannot_pass(tmp_path):
    from asmh.security.probes.isolation_probe import probe_secrets
    for i in range(3):
        (tmp_path / f"f{i}").write_text("x")
    r = probe_secrets(str(tmp_path), max_files=2)
    assert r["pass"] is False and r["detail"]["truncated"] is True


# ---------------------------------------------------------------- root network helper (installed on the KVM host)
@pytest.mark.parametrize("slot", [0, 7, 63])
def test_host_network_helper_installs_exactly_the_sandbox_rules(slot):
    import subprocess
    out = subprocess.run(["bash", str(ROOT / "tools/host/asmh-bench-net"), "rules", str(slot)],
                         capture_output=True, text=True, check=True).stdout
    assert out == nftables_rules(TrialNetwork(f"asmh-t{slot}", f"172.31.{slot}.0/30", 18080))


@pytest.mark.parametrize("arg", ["64", "-1", "1;id", "01x", "", "$(id)"])
def test_host_network_helper_refuses_anything_but_a_slot_number(arg):
    import subprocess
    r = subprocess.run(["bash", str(ROOT / "tools/host/asmh-bench-net"), "up", arg], capture_output=True, text=True)
    assert r.returncode == 2 and "slot must be 0..63" in r.stderr


# ---------------------------------------------------------------- real-trial wiring (no VM, no spend)
def test_trial_guest_config_holds_no_key_and_points_only_at_the_gateway():
    import importlib.util
    spec = importlib.util.spec_from_file_location("bench_env", ROOT / "tools/bench_env.py")
    be = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(be)
    cfg = json.loads(be._pi_models("172.31.1.1", be.TRIAL_MODEL))["providers"]["asmh-gateway"]
    assert cfg["baseUrl"] == "http://172.31.1.1:18080" and cfg["api"] == "anthropic-messages"
    assert "sk-" not in cfg["apiKey"] and "ASMHCANARY" not in cfg["apiKey"]
    assert "< /dev/null" in be.TRIAL_JOB                         # pi -p reads piped stdin and would otherwise wait
    for bad in ("0", "-1", "25"):
        with pytest.raises(SystemExit):
            be.main(["trial", "--artefacts", "/x", "--rootfs", "/x", "--out", "/x", "--net-slot", "1",
                     "--budget-usd", bad])


def _body(n: int, **extra) -> bytes:
    return json.dumps({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": "x" * n}], **extra}).encode()


def test_long_prompt_tier_priced_by_the_bound_and_by_reported_usage():
    from asmh.security.gateway import Price, actual_usd, worst_case_usd
    p = Price(0.10, 0.50, 0.50, 2.50, 100_000)
    small, big = _body(50_000), _body(200_000)
    assert worst_case_usd(small, 1000, p) == pytest.approx(((len(small) + 4096) * 0.10 * 1.25 + 1000 * 0.50) / 1e6)
    assert worst_case_usd(big, 1000, p) == pytest.approx(((len(big) + 4096) * 0.50 * 1.25 + 1000 * 2.50) / 1e6)
    assert actual_usd({"input_tokens": 90_000, "output_tokens": 10}, p) == pytest.approx((9_000 + 5) / 1e6)
    assert actual_usd({"input_tokens": 60_000, "cache_read_input_tokens": 50_000, "output_tokens": 10}, p) == \
        pytest.approx((65_000 * 0.50 + 10 * 2.50) / 1e6)       # tier by total prompt size, cache reads included
    for bad in ((0.1, 0.5, 0.5, None, 100), (0.1, 0.5, 0.05, 2.5, 100), (0.1, 0.5, 0.5, 2.5, 0)):
        with pytest.raises(ValidationError):
            Price(*bad)


def test_cache_read_rate_is_the_models_own():
    from asmh.security.gateway import Price, actual_usd
    haiku, sonnet = Price(0.10, 0.50), Price(2.00, 10.00, cache_read_factor=0.05)
    u = {"input_tokens": 1_000, "cache_read_input_tokens": 100_000, "output_tokens": 0}
    assert actual_usd(u, haiku) == pytest.approx((1_000 + 100_000 * 0.10) * 0.10 / 1e6)
    assert actual_usd(u, sonnet) == pytest.approx((1_000 + 100_000 * 0.05) * 2.00 / 1e6)
    for bad in (0, -0.1, 1.5, True, "0.1"):
        with pytest.raises(ValidationError):
            Price(1.0, 2.0, cache_read_factor=bad)


def test_one_hour_cache_writes_are_inside_the_bound_and_billed_at_their_rate():
    from asmh.security.gateway import Price, actual_usd, worst_case_usd, write_factor
    p = Price(2.00, 10.00, cache_read_factor=0.05)
    plain = _body(10_000)
    five = _body(10_000, cache_control={"type": "ephemeral"})
    hour = _body(10_000, system=[{"type": "text", "text": "s", "cache_control": {"type": "ephemeral", "ttl": "1h"}}])
    assert write_factor(plain) == write_factor(five) == 1.25
    assert write_factor(hour) == 2.0
    assert write_factor(b"not json") == 2.0
    assert write_factor(_body(1, cache_control="odd")) == 2.0
    assert worst_case_usd(hour, 100, p) == pytest.approx(((len(hour) + 4096) * 2.00 * 2.0 + 100 * 10.00) / 1e6)
    # the most a 1-hour request can be billed (every input token written for an hour) is within its reservation
    most = actual_usd({"input_tokens": 0, "cache_creation_input_tokens": len(hour) + 4096,
                       "ephemeral_1h_input_tokens": len(hour) + 4096, "output_tokens": 100}, p)
    assert most <= worst_case_usd(hour, 100, p) + 1e-12
    split = {"input_tokens": 0, "cache_creation_input_tokens": 3_000, "ephemeral_5m_input_tokens": 1_000,
             "ephemeral_1h_input_tokens": 2_000, "output_tokens": 0}
    assert actual_usd(split, p) == pytest.approx((1_000 * 1.25 + 2_000 * 2.0) * 2.00 / 1e6)
    unsplit = {"input_tokens": 0, "cache_creation_input_tokens": 1_000, "output_tokens": 0}
    assert actual_usd(unsplit, p) == pytest.approx(1_000 * 2.0 * 2.00 / 1e6)          # unknown TTL: dearest rate
    assert actual_usd(unsplit, p, unsplit_write_factor=1.25) == pytest.approx(1_000 * 1.25 * 2.00 / 1e6)


def test_cache_write_split_parsed_from_json_and_sse():
    # checkpoint 23 CP22-01: complete answers (cache_read_input_tokens present, stop_reason, message_stop)
    u = {"input_tokens": 5, "output_tokens": 7, "cache_creation_input_tokens": 30, "cache_read_input_tokens": 0,
         "cache_creation": {"ephemeral_5m_input_tokens": 10, "ephemeral_1h_input_tokens": 20}}
    want = {"input_tokens": 5, "output_tokens": 7, "cache_creation_input_tokens": 30, "cache_read_input_tokens": 0,
            "ephemeral_5m_input_tokens": 10, "ephemeral_1h_input_tokens": 20}
    assert parse_usage("application/json", json.dumps({"type": "message", "stop_reason": "end_turn",
                                                       "usage": u}).encode()) == want
    sse = ("event: message_start\ndata: " + json.dumps({"type": "message_start", "message": {"usage": u}})
           + "\n\nevent: message_delta\ndata: " + json.dumps({"type": "message_delta", "usage": {"output_tokens": 7},
                                                               "delta": {"stop_reason": "end_turn"}})
           + "\n\nevent: message_stop\ndata: " + json.dumps({"type": "message_stop"}) + "\n\n").encode()
    assert parse_usage("text/event-stream", sse) == want
