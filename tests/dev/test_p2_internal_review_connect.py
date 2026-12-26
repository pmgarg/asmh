"""Internal review of phase 2, P2C-04: a site with an IPv6 address stays reachable on a host without IPv6, from each of the four routes.

DNS answers are the published records of the sites that failed; the sockets are real ones on this host."""
from __future__ import annotations

import errno
import socket
import threading
import time

import pytest

from asmh.core.api import PolicyDenied
from asmh.security import connect as K
from asmh.security.dep_sources import PYPI_ORG, GuardedFetcher
from asmh.security.egress import EgressPolicy
from asmh.security.egress_proxy import EgressProxy
from asmh.security.gateway import PinnedHTTPS
from asmh.security.research_route import ResearchEgress

REC = {"www.sqlite.org": ["2600:3c00::f03c:91ff:fe96:b959", "45.33.6.223"], "www.postgresql.org": ["2001:4800:3e1:1::246", "72.32.157.246", "87.238.57.227"]}
BODY = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok"


@pytest.fixture
def served(monkeypatch):
    """socket.create_connection of this host: IPv6 has no route, IPv4 leads to one local HTTP answer; ``dead`` addresses time out."""
    srv = socket.create_server(("127.0.0.1", 0))
    tried, dead = [], set()

    def answer():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            c.recv(65536)
            c.sendall(BODY)
            c.close()
    threading.Thread(target=answer, daemon=True).start()

    def connect(addr, timeout=None, **_k):
        tried.append((addr[0], timeout))
        if ":" in addr[0]:
            raise OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")
        if addr[0] in dead:
            raise TimeoutError("timed out")
        s = socket.socket()
        s.settimeout(timeout)
        s.connect(srv.getsockname())
        return s
    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, *a, **k: [(0, 0, 0, "", (x, p)) for x in REC[h]])
    yield type("S", (), {"tried": tried, "dead": dead})
    srv.close()


@pytest.mark.parametrize("host", sorted(REC))
def test_research_reads_a_site_whose_ipv6_address_sorts_first(served, host):
    e = ResearchEgress([host], tls=lambda s, _h: s)
    assert e(f"https://{host}/index.html")[0::2] == (200, b"ok")
    v4 = sorted(a for a in REC[host] if ":" not in a)
    assert served.tried[0][0] == v4[0] == e.trail[-1]["address"]                      # the evidence names the address that answered


def test_the_next_address_is_tried_within_one_time_limit(served):
    served.dead.add("72.32.157.246")
    e = ResearchEgress(["www.postgresql.org"], tls=lambda s, _h: s, timeout_s=6)
    assert e("https://www.postgresql.org/")[0] == 200 and e.trail[-1]["address"] == "87.238.57.227"
    assert [a for a, _ in served.tried] == ["72.32.157.246", "87.238.57.227"]
    assert all(t <= 6 for _, t in served.tried) and served.tried[0][1] <= 2.1             # a share, so the others get their turn


def test_when_no_address_answers_the_error_names_each(served):
    served.dead.update({"72.32.157.246", "87.238.57.227"})
    with pytest.raises(OSError) as e:
        K.connect_checked(REC["www.postgresql.org"], 443, 5)
    assert [a for a, _ in served.tried] == ["72.32.157.246", "87.238.57.227", "2001:4800:3e1:1::246"]
    assert "87.238.57.227: TimeoutError" in e.value.__notes__[0]
    spent = []

    def slow(a, _p):
        spent.append(a)
        time.sleep(0.3)
        raise ConnectionRefusedError(a)
    with pytest.raises(OSError):
        K.connect_checked([f"9.9.9.{i}" for i in range(1, 9)], 443, 0.5, slow)
    assert len(spent) == 2                                                             # the limit is of all tries together
    with pytest.raises(OSError):
        K.connect_checked([], 443, 5)


def test_one_address_that_is_not_public_refuses_the_request_before_any_connection(served, monkeypatch):
    """Also when a good IPv4 address would be tried first: the check of every address stays in front of the first connection."""
    for bad in ("10.0.0.7", "::1", "fd00:ec2::254", "169.254.169.254"):
        monkeypatch.setitem(REC, "www.sqlite.org", ["45.33.6.223", bad])
        with pytest.raises(PolicyDenied):
            ResearchEgress(["www.sqlite.org"], tls=lambda s, _h: s)("https://www.sqlite.org/")
    assert served.tried == []


def test_a_name_is_resolved_once_and_only_checked_addresses_are_connected_to(served):
    answers = [["45.33.6.223"], ["10.0.0.7"]]
    asked = []

    def resolve(h, _p):
        asked.append(h)
        return answers[len(asked) - 1]
    served.dead.add("45.33.6.223")
    with pytest.raises(OSError):
        ResearchEgress(["www.sqlite.org"], resolve=resolve, tls=lambda s, _h: s)("https://www.sqlite.org/")
    assert asked == ["www.sqlite.org"] and [a for a, _ in served.tried] == ["45.33.6.223"]        # no second answer is used


def test_the_dependency_fetcher_the_proxy_and_the_gateway_use_the_same_way(served, monkeypatch):
    from asmh.security import egress_proxy, gateway
    monkeypatch.setitem(REC, "pypi.org", ["2a04:4e42::223", "151.101.0.223"])
    f = GuardedFetcher(PYPI_ORG, tls=lambda s, _h: s)
    assert f.get("https://pypi.org/simple/x/", api=True)[:2] == (200, b"ok") and f.trail[-1]["address"] == "151.101.0.223"
    # the proxy: the route holds every checked address, IPv4 first, and the exchange goes through the one helper
    monkeypatch.setattr(egress_proxy, "role_matrix", lambda: {"r": {"network": "proxy_only"}})
    px = EgressProxy(identity=None, run_profile=lambda _r: "r", allowlist=lambda *_a: ["pypi.org:443"], registries=lambda _p: [], log=lambda _e: None)
    r = px.route({"run_id": "run", "project_id": "p"}, "pypi.org", 443)
    assert r.addresses == ("151.101.0.223", "2a04:4e42::223")
    # the provider transport
    monkeypatch.setattr(gateway, "_CALL_TICKET", type("T", (), {"get": staticmethod(lambda: "ticket")}))
    context = type("C", (), {"wrap_socket": staticmethod(lambda s, server_hostname: s), "check_hostname": True, "verify_mode": 2,
                             "post_handshake_auth": None})()
    t = PinnedHTTPS("pypi.org", 443, EgressPolicy(["pypi.org:443"]), context=context, timeout=20)
    assert t("/v1/messages", {}, b"{}")[0::2] == (200, b"ok")
    assert [a for a, _ in served.tried] == ["151.101.0.223"] * 2
