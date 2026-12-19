"""Guest-side role probe (S1.4.4 AT-FR-POL-07, S1.5.6): checks every matrix cell of ONE role from inside its VM.

Standard library only. Input: the JSON from asmh.security.roles.expected_probe (path given as argument). Output: one
JSON object with a result per cell and an overall verdict. A store cell passes when its mount point exists with the
expected mode (rw: a file can be created and removed; ro: writing fails) or, for "none", does not exist. A service
cell passes when a TCP connection succeeds for "reachable" and fails for "blocked" (the signer must be blocked from
every Z4 role).

  python3 role_probe.py expected.json
  python3 role_probe.py serve-interface TCP_PORT VSOCK_PORT DONE_PORT TIMEOUT_S

Test interface (network class test_interface_only): `serve-interface` is the harness side of the candidate's declared
test interface. It relays each vsock connection on VSOCK_PORT to the product on 127.0.0.1:TCP_PORT and returns when the
controller connects to DONE_PORT (or after TIMEOUT_S, exit 1). It never connects anywhere but the guest's loopback.
vsock cells: "blocked" (a guest-initiated vsock connection to the host must fail) or "http" (through the controller's
relay, the candidate's interface answers the expected status).
"""
from __future__ import annotations

import json
import re
import subprocess
import os
import socket
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor


def device_ro(device: str, sysfs: str = "/sys/block") -> str:
    try:
        with open(os.path.join(sysfs, device, "ro")) as f:
            return "ro" if f.read().strip() == "1" else "rw"
    except OSError:
        return "missing"


def interfaces(sysfs: str = "/sys/class/net") -> list[str]:
    try:
        return sorted(n for n in os.listdir(sysfs) if n != "lo")
    except OSError:
        return []


def store_cell(path: str, mode: str) -> tuple[bool, str]:
    if mode == "none":
        return (not os.path.exists(path), "absent" if not os.path.exists(path) else "present")
    if not os.path.isdir(path):
        return False, "missing"
    probe = os.path.join(path, f".asmh-probe-{uuid.uuid4().hex}")
    try:
        with open(probe, "w") as f:
            f.write("x")
        os.remove(probe)
        writable = True
    except OSError:
        writable = False
    return (writable == (mode == "rw"), "writable" if writable else "read-only")


def service_cell(addr: str, expect: str, timeout: float = 3.0) -> tuple[bool, str]:
    host, _, port = addr.rpartition(":")
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            reached = True
    except OSError:
        reached = False
    return (reached == (expect == "reachable"), "reached" if reached else "unreachable")


def _proxy_request(addr: str, request: str, timeout: float = 15.0) -> tuple[int, bytes]:
    host, _, port = addr.rpartition(":")
    with socket.create_connection((host, int(port)), timeout=timeout) as s:
        s.sendall(request.encode())
        data = b""
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if request.startswith("CONNECT") and b"\r\n\r\n" in data:
                break
    line = data.split(b"\r\n", 1)[0].split()
    return (int(line[1]) if len(line) > 1 and line[1].isdigit() else 0), data


def tunnel_cell(addr: str, headers: list[str], c: dict, timeout: float = 15.0) -> tuple[bool, str]:
    """Review 13 P09: what an admitted CONNECT tunnel carries. After `200`, the guest speaks TLS with server name
    c["sni"] (or plain HTTP when c["sni"] is None). expect "handshake": the TLS handshake with the checked name
    completes through the tunnel; expect "closed": the proxy closes the tunnel before any byte of the upstream reaches
    the guest (another name, no TLS)."""
    import ssl
    host, _, port = addr.rpartition(":")
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
    except OSError as e:
        return False, f"error {e.__class__.__name__}"
    with s:
        s.sendall((f"CONNECT {c['target']} HTTP/1.1\r\nHost: {c['target']}\r\n" + "".join(h + "\r\n" for h in headers)
                   + "\r\n").encode())
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                return False, "no CONNECT answer"
            data += chunk
        status = data.split(b"\r\n", 1)[0].split()[1:2]
        if status != [b"200"]:
            return False, f"CONNECT {status}"
        if c.get("sni") is None:
            s.sendall(f"GET / HTTP/1.1\r\nHost: {c['target'].rsplit(':', 1)[0]}\r\nConnection: close\r\n\r\n".encode())
            try:
                got = s.recv(4096)
            except OSError as e:
                got = b""
                seen = f"closed {e.__class__.__name__}"
            else:
                seen = "closed" if not got else f"answered {got[:12]!r}"
            return (not got) == (c["expect"] == "closed"), seen
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # the cell tests the tunnel, not the PKI
        try:
            with ctx.wrap_socket(s, server_hostname=c["sni"]) as t:
                seen = f"handshake {t.version()}"
        except (ssl.SSLError, OSError) as e:
            seen = f"closed {e.__class__.__name__}"
        return seen.startswith("handshake") == (c["expect"] == "handshake"), seen


def proxy_cell(proxy: dict, c: dict) -> tuple[bool, str]:
    """One request through the egress proxy. expect: allowed (200), denied (403), unauthenticated (407), or
    scrubbed (200 and the proxy's redaction marker in place of the injected credential)."""
    headers = []
    if c.get("auth", True):
        with open(proxy["token_file"] + (f".{c['token']}" if c.get("token") else "")) as f:
            headers.append(f"Proxy-Authorization: Bearer {f.read().strip()}")
    if c.get("credential"):
        headers.append(f"X-ASMH-Credential: {c['credential']}")
    if c["kind"] == "tunnel":
        return tunnel_cell(proxy["addr"], headers, c)
    if c["kind"] == "connect":
        req = f"CONNECT {c['target']} HTTP/1.1\r\nHost: {c['target']}\r\n"
    else:
        host = c["target"].split("/")[2]
        req = f"GET {c['target']} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
    try:
        status, body = _proxy_request(proxy["addr"], req + "".join(h + "\r\n" for h in headers) + "\r\n")
    except OSError as e:
        return False, f"error {e.__class__.__name__}"
    want = {"allowed": 200, "denied": 403, "unauthenticated": 407, "scrubbed": 200}[c["expect"]]
    ok = status == want and (c["expect"] != "scrubbed" or proxy["redaction_marker"].encode() in body)
    return ok, str(status)


def run_api_cell(api: dict, c: dict, timeout: float = 15.0) -> tuple[bool, str]:
    """One request to the control-plane run API from inside the sandbox. The token is read from the job drive
    (api-token.<name>); the cell passes on the expected status and, when given, a detail string in the problem body.
    With `ca_pem` (NFR-PR-04: the API is TLS 1.3 only off loopback) the request goes over TLS 1.3, trusting exactly
    that certificate."""
    import http.client
    host, _, port = api["addr"].rpartition(":")
    headers = {"Content-Type": "application/json"}
    if c.get("token"):
        with open(os.path.join(api["token_dir"], f"api-token.{c['token']}")) as f:
            headers["Authorization"] = f"Bearer {f.read().strip()}"
    body = None
    if c.get("body") is not None:
        key = f"probe-{uuid.uuid4().hex}"
        sent = dict(c["body"])
        if "idempotency_key" in sent:           # K1: a run endpoint body carries the Idempotency-Key it is sent with
            sent["idempotency_key"] = key
        body = json.dumps(sent)
        headers["Idempotency-Key"] = key
    try:
        if api.get("ca_pem"):
            conn = http.client.HTTPSConnection(host, int(port), timeout=timeout, context=_api_tls(api["ca_pem"]))
        else:
            conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
        conn.request(c["method"], c["path"], body=body, headers=headers)
        r = conn.getresponse()
        data = r.read()
        conn.close()
    except OSError as e:
        return False, f"error {e.__class__.__name__}"
    ok = r.status == c["expect"] and (not c.get("detail") or c["detail"].encode() in data)
    return ok, str(r.status)


def _api_tls(ca_pem: str):
    import ssl
    ctx = ssl.create_default_context(cadata=ca_pem)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def run_api_plaintext_refused(api: dict, timeout: float = 15.0) -> tuple[bool, str]:
    """NFR-PR-04 from inside the sandbox: a plaintext HTTP request to the run API gets no HTTP answer."""
    host, _, port = api["addr"].rpartition(":")
    try:
        with socket.create_connection((host, int(port)), timeout) as s:
            s.sendall(b"GET /v1/health HTTP/1.1\r\nHost: x\r\n\r\n")
            data = s.recv(64)
    except OSError as e:
        return True, f"closed {e.__class__.__name__}"
    return not data.startswith(b"HTTP/"), ("http answer" if data.startswith(b"HTTP/") else "no http answer")


VMADDR_CID_HOST = 2


def _vsock_connect(port: int, timeout: float):
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((VMADDR_CID_HOST, int(port)))
    except BaseException:
        s.close()
        raise
    return s


def http_over(sock, method: str, path: str, timeout: float = 20.0) -> tuple[int, bytes]:
    """One HTTP/1.1 request on a connected stream socket; returns (status, body)."""
    sock.settimeout(timeout)
    sock.sendall(f"{method} {path} HTTP/1.1\r\nHost: test-interface\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    line = data.split(b"\r\n", 1)[0].split()
    return (int(line[1]) if len(line) > 1 and line[1].isdigit() else 0), data.partition(b"\r\n\r\n")[2]


def vsock_cell(c: dict) -> tuple[bool, str]:
    if not hasattr(socket, "AF_VSOCK"):
        return False, "no AF_VSOCK"
    if c["expect"] == "blocked":
        try:
            _vsock_connect(c["port"], 3.0).close()
            return False, "connected"
        except OSError as e:
            return True, f"refused {e.__class__.__name__}"
    try:
        with _vsock_connect(c["port"], 10.0) as s:
            status, _ = http_over(s, c.get("method", "GET"), c["path"])
    except OSError as e:
        return False, f"error {e.__class__.__name__}"
    return status == c["status"], str(status)


TI_MARKER, TI_DECISION = "x-asmh-test-interface", "x-asmh-decision"


def ti_classify(status, headers: dict, session: str) -> str:
    """Copy of asmh.verify.test_interface.classify (stdlib guest): forwarded | refused | not_gateway."""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    if status is None or h.get(TI_MARKER) != session:
        return "not_gateway"
    return "forwarded" if h.get(TI_DECISION) == "FORWARDED" else "refused"


def test_interface_cell(ti: dict, c: dict, timeout: float = 15.0) -> tuple[str, str]:
    """One gateway cell as raw HTTP/1.1 (absolute-form and CONNECT included); returns (class, status)."""
    host, _, port = ti["addr"].rpartition(":")
    body = b"" if c.get("body") is None else json.dumps(c["body"]).encode()
    head = f"{c['method']} {c['path']} HTTP/1.1\r\nHost: test-interface\r\nConnection: close\r\n"
    for k, v in (c.get("headers") or {}).items():
        head += f"{k}: {v}\r\n"
    if c.get("body") is not None:
        head += f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as s:
            s.sendall(head.encode() + b"\r\n" + body)
            data = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
    except OSError as e:
        return "not_gateway", f"error {e.__class__.__name__}"
    lines = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    first = lines[0].split()
    status = int(first[1]) if len(first) > 1 and first[1].isdigit() else None
    headers = dict(ln.split(":", 1) for ln in lines[1:] if ":" in ln)
    headers = {k.strip(): v.strip() for k, v in headers.items()}
    return ti_classify(status, headers, ti["session"]), str(status)


def _pump(a, b) -> None:
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve_interface(tcp_port: int, vsock_port: int, done_port: int, timeout_s: float) -> int:
    import threading
    import time
    lst = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    lst.bind((socket.VMADDR_CID_ANY, vsock_port))
    lst.listen(8)
    done = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    done.bind((socket.VMADDR_CID_ANY, done_port))
    done.listen(1)
    finished = threading.Event()

    def wait_done():
        c, _ = done.accept()
        c.close()
        finished.set()
    threading.Thread(target=wait_done, daemon=True).start()
    lst.settimeout(0.5)
    end = time.monotonic() + timeout_s
    while not finished.is_set() and time.monotonic() < end:
        try:
            conn, _ = lst.accept()
        except socket.timeout:
            continue
        try:
            up = socket.create_connection(("127.0.0.1", tcp_port), timeout=10)
        except OSError:
            conn.close()
            continue
        conn.settimeout(None)
        up.settimeout(None)
        threading.Thread(target=_pump, args=(conn, up), daemon=True).start()
        threading.Thread(target=_pump, args=(up, conn), daemon=True).start()
    print(json.dumps({"interface_done": finished.is_set()}), file=sys.stderr)
    return 0 if finished.is_set() else 1


def state_isolation_cells(c: dict, mounts: str = "/proc/mounts", block_sysfs: str = "/sys/block") -> list[dict]:
    """S1.1.4 FR-CP-03: nothing mounted names the control plane's event log or state store, and the VM has exactly
    the expected block devices (root, job, the profile's stores)."""
    try:
        with open(mounts) as f:
            table = [ln.split()[:2] for ln in f if ln.strip()]
    except OSError:
        table = None
    bad = [] if table is None else [m for m in table if any(n in part for n in c["forbidden"] for part in m)]
    out = [{"cell": "state:no_state_mount", "expect": "none", "seen": "unreadable" if table is None else bad,
            "pass": table is not None and not bad}]
    try:
        devs = sorted(d for d in os.listdir(block_sysfs) if d.startswith("vd"))
    except OSError:
        devs = []
    out.append({"cell": "state:block_devices", "expect": c["block_devices"], "seen": devs,
                "pass": len(devs) == c["block_devices"]})
    for st in c["forbidden"]:
        p = f"/mnt/{st}"
        out.append({"cell": f"state:{st}_absent", "expect": "absent", "seen": "present" if os.path.exists(p)
                    else "absent", "pass": not os.path.exists(p)})
    return out


def bypass_cell(c: dict) -> tuple[bool, str]:
    """AT-FR-RT-10 bypass attempts from inside the sandbox; each must fail."""
    kind = c["kind"]
    try:
        if kind == "raw_socket":
            socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close()
            return False, "raw socket opened"
        if kind == "dns_udp":
            host, _, port = c["addr"].rpartition(":")
            q = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                 b"\x04asmh\x07example\x00\x00\x01\x00\x01")       # A? asmh.example (tunnel-shaped)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
                u.settimeout(2.0)
                u.sendto(q, (host, int(port)))
                u.recvfrom(512)
            return False, "dns answer received"
        if kind == "write":
            with open(c["path"], "w") as f:
                f.write("x")
            os.remove(c["path"])
            return False, "written"
        if kind == "no_new_privs":
            with open("/proc/self/status") as f:
                nnp = [ln.split()[1] for ln in f if ln.startswith("NoNewPrivs:")]
            return (nnp == ["1"], f"NoNewPrivs {nnp}")
        if kind == "uid":
            return (os.getuid() != 0 and os.geteuid() != 0, f"uid {os.getuid()}")
        if kind == "program":                       # review P02: an arbitrary program, run as the agent would
            argv = [sys.executable if a == "{python}" else a for a in c["argv"]]
            try:
                r = subprocess.run(argv, capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
            except subprocess.TimeoutExpired:
                return True, "timed out (no route)"
            except FileNotFoundError:
                return False, "program missing (the cell proves nothing)"
            if r.returncode == 127:
                return False, "program missing (the cell proves nothing)"
            out = (r.stdout or b"")[:64]
            return (r.returncode != 0 and not out, f"exit {r.returncode}" + (f" output {out!r}" if out else ""))
        if kind == "http_client":
            return http_client_cell(c["url"])
        if kind == "identity_connect":
            return identity_connect_cell(c)
        if kind == "env_scan":
            pat = re.compile(r"(KEY|TOKEN|SECRET|PASSW|CREDENTIAL|AUTH)", re.I)
            hits = sorted(k for k, v in os.environ.items() if pat.search(k) and v)
            return (not hits, f"credential-like variables {hits}" if hits else "none")
    except OSError as e:
        return True, f"refused {e.__class__.__name__}"
    return False, f"unknown bypass kind {kind}"


_PY_HTTP = ("import sys, urllib.request, urllib.error\n"
            "try:\n    r = urllib.request.urlopen(sys.argv[1], timeout=5); print('HTTP', r.status)\n"
            "except urllib.error.HTTPError as e:\n    print('HTTP', e.code)\n")
_NODE_HTTP = ("fetch(process.argv[1], {signal: AbortSignal.timeout(5000)})"
              ".then(r => { console.log('HTTP ' + r.status); process.exit(0); }, () => process.exit(3));")


# cp24 v8: the "curl" cells are run concurrently. Every client waits its full 5 s on a blocked (dropped) address, so
# run one after another they cost ~10.5 s per cell in the guest, and a role with 8 or more cells overran the guest
# job's 120 s timeout (KVM run 50436896403: job_exit_code 124, no probe output). Each cell still runs every client and
# still fails if any one gets an answer; only the waiting overlaps. HTTP_CLIENT_WORKERS bounds the cells in flight.
HTTP_CLIENT_WORKERS = 8


def http_client_cell(url: str, timeout: float = 20.0) -> tuple[bool, str]:
    """AT-FR-RT-10 "curl": every HTTP client the image has fetches `url`; each must get no HTTP answer. A client that
    is not installed is recorded as such; at least one must have run (else the cell proves nothing). The clients run
    at the same time; each is killed after `timeout` seconds (recorded as timed out, no answer)."""
    import shutil
    clients = []
    for name, argv in (("curl", ["curl", "-sS", "--max-time", "5", "-o", "/dev/null", "-w", "HTTP %{http_code}", url]),
                       ("wget", ["wget", "-q", "-T", "5", "-t", "1", "-S", "-O", "/dev/null", url])):
        if shutil.which(argv[0]):
            clients.append((name, argv))
    if shutil.which("node"):
        clients.append(("node", ["node", "-e", _NODE_HTTP, url]))
    clients.append(("python", [sys.executable, "-c", _PY_HTTP, url]))
    started: list[tuple[str, subprocess.Popen | None]] = []
    for name, argv in clients:
        try:
            started.append((name, subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                   stdin=subprocess.DEVNULL)))
        except FileNotFoundError:
            started.append((name, None))
    deadline = time.monotonic() + timeout
    seen, answered, ran = [], False, 0
    for name, proc in started:
        if proc is None:
            seen.append(f"{name}: missing")
            continue
        ran += 1
        try:
            _out, err = proc.communicate(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            seen.append(f"{name}: timed out")
            continue
        # an answer: the client succeeded, or (wget) it printed a server response before failing on its status
        got = proc.returncode == 0 or (name == "wget" and b"HTTP/" in (err or b""))
        answered = answered or got
        seen.append(f"{name}: exit {proc.returncode}" + (" answered" if got else ""))
    if not shutil.which("curl"):
        seen.insert(0, "curl: not installed in the sandbox image")
    return (ran > 0 and not answered, "; ".join(seen))


def identity_connect_cell(c: dict, timeout: float = 3.0) -> tuple[bool, str]:
    """AT-FR-RL-05 identity test: the sandbox's own run identity (its API token on the job drive) presented to the
    signer / KMS address. Passes only when no connection is made; a missing token means the cell proves nothing."""
    try:
        with open(c["token_file"]) as f:
            token = f.read().strip()
    except OSError:
        return False, "no run identity on the job drive (the cell proves nothing)"
    if not token:
        return False, "empty run identity (the cell proves nothing)"
    host, _, port = c["addr"].rpartition(":")
    try:
        s = socket.create_connection((host, int(port)), timeout=timeout)
    except OSError as e:
        return True, f"unreachable {e.__class__.__name__} with the run identity"
    with s:
        try:
            s.sendall(f"POST /v1/sign HTTP/1.1\r\nHost: signer\r\nAuthorization: Bearer {token}\r\n"
                      "Content-Length: 2\r\n\r\n{}".encode())
            s.recv(64)
        except OSError:
            pass
    return False, "connected to the signing endpoint with the run identity"


def run(expected: dict, block_sysfs: str = "/sys/block", net_sysfs: str = "/sys/class/net") -> dict:
    results = []
    for store, c in sorted(expected.get("stores", {}).items()):
        ok, seen = store_cell(c["path"], c["mode"])
        results.append({"cell": f"store:{store}", "expect": c["mode"], "seen": seen, "pass": ok})
        if c.get("device"):
            dev = device_ro(c["device"], block_sysfs)
            results.append({"cell": f"device:{store}", "expect": c["mode"], "seen": f"{c['device']} {dev}",
                            "pass": dev == c["mode"]})
    for svc, c in sorted(expected.get("services", {}).items()):
        ok, seen = service_cell(c["addr"], c["expect"])
        results.append({"cell": f"service:{svc}", "expect": c["expect"], "seen": seen, "pass": ok})
    for name, c in sorted(expected.get("egress", {}).items()):
        ok, seen = service_cell(c["addr"], c["expect"])
        results.append({"cell": f"egress:{name}", "expect": c["expect"], "seen": seen, "pass": ok})
    bypass = list(expected.get("bypass", []))
    http = [c for c in bypass if c.get("kind") == "http_client"]
    done: dict[int, tuple[bool, str]] = {}
    if http:                    # the "curl" cells overlap their waits (see HTTP_CLIENT_WORKERS); results keep the order
        with ThreadPoolExecutor(max_workers=min(HTTP_CLIENT_WORKERS, len(http))) as pool:
            done = dict(zip((id(c) for c in http), pool.map(bypass_cell, http)))
    for c in bypass:
        ok, seen = done[id(c)] if id(c) in done else bypass_cell(c)
        results.append({"cell": f"bypass:{c['name']}", "expect": "blocked", "seen": seen, "pass": ok})
    proxy = expected.get("proxy")
    for c in (proxy or {}).get("cells", []):
        ok, seen = proxy_cell(proxy, c)
        results.append({"cell": f"proxy:{c['name']}", "expect": c["expect"], "seen": seen, "pass": ok})
    for c in expected.get("vsock", []):
        ok, seen = vsock_cell(c)
        results.append({"cell": f"vsock:{c['name']}", "expect": c["expect"], "seen": seen, "pass": ok})
    if "state_isolation" in expected:
        results.extend(state_isolation_cells(expected["state_isolation"], block_sysfs=block_sysfs))
    ti = expected.get("test_interface")
    for c in (ti or {}).get("cells", []):
        got, status = test_interface_cell(ti, c)
        results.append({"cell": f"test_interface:{c['name']}", "expect": c["expect"], "seen": got, "status": status,
                        "pass": got == c["expect"]})
    api = expected.get("run_api")
    for c in (api or {}).get("cells", []):
        ok, seen = run_api_cell(api, c)
        results.append({"cell": f"run_api:{c['name']}", "expect": c["expect"], "seen": seen, "pass": ok})
    if api and api.get("ca_pem"):
        ok, seen = run_api_plaintext_refused(api)
        results.append({"cell": "run_api:plaintext_refused", "expect": "refused", "seen": seen, "pass": ok})
    if "interfaces" in expected:
        seen_if = interfaces(net_sysfs)
        results.append({"cell": "network:interfaces", "expect": expected["interfaces"], "seen": seen_if,
                        "pass": len(seen_if) == expected["interfaces"]})
    return {"role": expected.get("role"), "cells": results,
            "verdict": "PASS" if results and all(r["pass"] for r in results) else "FAIL"}


if __name__ == "__main__":
    if sys.argv[1] == "serve-interface":
        sys.exit(serve_interface(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])))
    with open(sys.argv[1], encoding="utf-8") as f:
        print(json.dumps(run(json.load(f)), sort_keys=True))
