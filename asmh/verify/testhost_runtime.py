"""Test-host runtime for library products (S2.7.4 / vertical slice 2 groundwork; FR-VR-32, FR-VR-36, FR-VR-39; LLD C13.24 item 2
"Runtime adapters (... TEST_HOST ...) launch and drive the product and record trusted observations"; profile LIBRARY, channel
TEST_HOST, public operation ``call``).

A library has no process of its own: it is driven by a host program that calls its public API. :class:`TestHostSandbox` builds that
host itself, from the manifest's declared API only, and drives the INSTALLED library through it behind the same
``act(action) -> observation`` contract as the web and CLI product sandboxes, so the lifecycle, the obligation checks
(:func:`asmh.verify.oracles.run_checks`, channel TEST_HOST) and the session logic run unchanged:

* BUILD and INSTALL are the CLI sandbox's (:class:`asmh.verify.cli_runtime.CliSandbox`): the manifest's build command on a copy of
  the frozen snapshot, then the install script COMMITTED in the frozen revision into an empty prefix, from the package (packaged
  build) or the build tree (development build), all in a digest-pinned toolchain image with no network and no privileges;
* START compiles the controller-generated host against the installed headers (``include/`` under the prefix) and libraries
  (``lib/``) only, never against the source tree, so a header or library the package lacks fails START (a packaging defect);
  a declared ``startup.fn`` call must then return;
* ``call`` runs ONE call ``{"op": "call", "fn": <declared name>, "args": [...]}`` in a fresh container through the measuring runner:
  the call itself is timed inside the host (``latency_ms`` = ``cost_ms``, process start-up never counts), peak memory, crash
  (signal) and timeout are measured by the runner. The observation carries ``outcome`` RETURNED (with ``result``), EXCEPTION (with
  ``exception``, the demangled type, and ``what``), CRASH, TIMEOUT or EXITED (the call ended the process without a report); both
  ``result`` and ``exception`` are always present (``None`` when not applicable) and anything but RETURNED / EXCEPTION is
  ``status: DOWN`` (RUNTIME_ERROR or TIME_LIMIT failure class).

The host is GENERATED, never taken from the product or the candidate's tests: the manifest's ``interfaces.library`` declares the
installed headers, the libraries to link, the language standard and each function as ``{"name", "symbol", "params"}`` with
parameter types from the closed set :data:`PARAM_TYPES`; every string that reaches the generated source is checked against a strict
pattern first (:func:`library_problems`), so the manifest cannot inject code into the host. Arguments are checked against the
declared types before any container starts. Return values may be any boolean, integer, floating-point, string or (nested) vector of
those; a double result keeps its type in JSON (``5.0``, never ``5``) and a non-finite one is ``NaN``/``Infinity``, which a NUMERICAL
oracle treats as UNVERIFIABLE, never PASS.
"""
from __future__ import annotations

import hashlib
import math
import re
import time
from dataclasses import dataclass
from typing import Mapping

from asmh.verify import journeys as J
from asmh.verify.native_explorer import encode
from asmh.verify.cli_runtime import EXCERPT, CliSandbox, cli_isolated
from asmh.verify.service import FrozenCandidate

PARAM_TYPES = {
    "double": "double", "int64": "std::int64_t", "bool": "bool", "string": "std::string",
    "vector<double>": "std::vector<double>", "vector<int64>": "std::vector<std::int64_t>", "vector<string>": "std::vector<std::string>",
}
STANDARDS = ("c++17", "c++20", "c++23")
_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*$")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_HEADER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*(/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*$")
_LIB = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,63}$")
INT64 = (-(2 ** 63), 2 ** 63 - 1)
HOST_TIMEOUT_S = 600

_HOST_PRELUDE = r"""
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cxxabi.h>
#include <exception>
#include <iostream>
#include <string>
#include <type_traits>
#include <typeinfo>
#include <vector>
%(includes)s
namespace asmh_host {
static std::string tok() { std::string t; if (!(std::cin >> t)) { std::fputs("{\"host_error\": \"missing argument\"}\n", stdout); std::exit(121); } return t; }
template <class T> struct rd;
template <> struct rd<double> { static double get() { return std::strtod(tok().c_str(), nullptr); } };
template <> struct rd<std::int64_t> { static std::int64_t get() { return std::strtoll(tok().c_str(), nullptr, 10); } };
template <> struct rd<bool> { static bool get() { return tok() == "1"; } };
template <> struct rd<std::string> { static std::string get() {
  std::string h = tok().substr(1), s; for (std::size_t i = 0; i + 1 < h.size(); i += 2) s.push_back(static_cast<char>(std::strtol(h.substr(i, 2).c_str(), nullptr, 16)));
  return s; } };
template <class T> struct rd<std::vector<T>> { static std::vector<T> get() {
  long n = std::strtol(tok().c_str(), nullptr, 10); std::vector<T> v; v.reserve(n > 0 ? n : 0);
  for (long i = 0; i < n; ++i) v.push_back(rd<T>::get()); return v; } };
static void esc(std::string& o, const std::string& s) {
  o += '"';
  for (unsigned char c : s) {
    if (c == '"' || c == '\\') { o += '\\'; o += static_cast<char>(c); }
    else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%%04x", c); o += b; }
    else o += static_cast<char>(c);
  }
  o += '"';
}
static void emit(std::string& o, bool v) { o += v ? "true" : "false"; }
static void emit(std::string& o, const std::string& v) { esc(o, v); }
static void emit(std::string& o, const char* v) { if (v) esc(o, v); else o += "null"; }
template <class T> static typename std::enable_if<std::is_floating_point<T>::value>::type emit(std::string& o, T v) {
  double d = static_cast<double>(v);
  if (std::isnan(d)) { o += "NaN"; return; }
  if (std::isinf(d)) { o += d > 0 ? "Infinity" : "-Infinity"; return; }
  char b[40]; std::snprintf(b, sizeof b, "%%.17g", d); std::string s(b);
  if (s.find_first_of(".eE") == std::string::npos) s += ".0";
  o += s;
}
template <class T> static typename std::enable_if<std::is_integral<T>::value && !std::is_same<T, bool>::value>::type emit(std::string& o, T v) {
  o += std::is_signed<T>::value ? std::to_string(static_cast<long long>(v)) : std::to_string(static_cast<unsigned long long>(v));
}
template <class T> static void emit(std::string& o, const std::vector<T>& v) {
  o += '['; for (std::size_t i = 0; i < v.size(); ++i) { if (i) o += ", "; emit(o, static_cast<const T&>(v[i])); } o += ']';
}
template <class F> static int run(F f) {
  using R = decltype(f());
  std::string o = "{\"outcome\": \"RETURNED\", \"result\": ";
  auto t0 = std::chrono::steady_clock::now();
  if constexpr (std::is_void<R>::value) {
    f(); auto t1 = std::chrono::steady_clock::now(); o += "null";
    char b[64]; std::snprintf(b, sizeof b, ", \"call_ms\": %%.6f}\n", std::chrono::duration<double, std::milli>(t1 - t0).count()); o += b;
  } else {
    R r = f(); auto t1 = std::chrono::steady_clock::now(); emit(o, r);
    char b[64]; std::snprintf(b, sizeof b, ", \"call_ms\": %%.6f}\n", std::chrono::duration<double, std::milli>(t1 - t0).count()); o += b;
  }
  std::fwrite(o.data(), 1, o.size(), stdout);
  return 0;
}
static int thrown(const char* what) {
  std::string o = "{\"outcome\": \"EXCEPTION\", \"exception\": ";
  std::type_info* t = abi::__cxa_current_exception_type();
  int st = 0; char* dm = t ? abi::__cxa_demangle(t->name(), nullptr, nullptr, &st) : nullptr;
  esc(o, dm ? dm : (t ? t->name() : "unknown")); std::free(dm);
  o += ", \"what\": "; emit(o, what); o += "}\n";
  std::fwrite(o.data(), 1, o.size(), stdout);
  return 0;
}
}  // namespace asmh_host
int main(int argc, char** argv) {
  std::ios::sync_with_stdio(false);
  if (argc != 2) return 120;
  int fn = std::atoi(argv[1]);
  try {
    switch (fn) {
%(cases)s
      default: std::fputs("{\"host_error\": \"unknown function\"}\n", stdout); return 122;
    }
  } catch (const std::exception& e) { return asmh_host::thrown(e.what()); }
  catch (...) { return asmh_host::thrown(nullptr); }
}
"""


def library_spec(manifest: Mapping) -> Mapping:
    lib = (manifest.get("interfaces") or {}).get("library") if isinstance(manifest.get("interfaces"), Mapping) else None
    return lib if isinstance(lib, Mapping) else {}


def library_problems(manifest: Mapping) -> list[str]:
    """Problems with ``interfaces.library`` (empty: the host can be generated from it without any manifest text becoming code)."""
    lib = library_spec(manifest)
    if not lib:
        return ["interfaces.library is not declared"]
    p = []
    headers, link, fns = lib.get("headers"), lib.get("link", []), lib.get("functions")
    if not isinstance(headers, list) or not headers or not all(isinstance(h, str) and _HEADER.match(h) and ".." not in h for h in headers):
        p.append("library.headers must be a non-empty list of relative header paths under include/")
    if not isinstance(link, list) or not all(isinstance(x, str) and _LIB.match(x) for x in link):
        p.append("library.link must be a list of library names")
    if lib.get("std", "c++17") not in STANDARDS:
        p.append(f"library.std must be one of {STANDARDS}")
    if not isinstance(fns, list) or not fns:
        return p + ["library.functions must declare at least one function"]
    seen = set()
    for f in fns:
        if not isinstance(f, Mapping) or not isinstance(f.get("name"), str) or not _NAME.match(f["name"]):
            p.append(f"library function {f!r}: name must be an identifier")
            continue
        if f["name"] in seen:
            p.append(f"library function {f['name']}: declared twice")
        seen.add(f["name"])
        if not isinstance(f.get("symbol"), str) or not _SYMBOL.match(f["symbol"]):
            p.append(f"library function {f['name']}: symbol must be a (qualified) C++ identifier")
        ps = f.get("params")
        if not isinstance(ps, list) or not all(isinstance(t, str) and t in PARAM_TYPES for t in ps):
            p.append(f"library function {f['name']}: params must be types from {sorted(PARAM_TYPES)}")
    return p


def host_source(manifest: Mapping) -> str:
    """The generated host program (call :func:`library_problems` first; this refuses a spec with problems)."""
    probs = library_problems(manifest)
    if probs:
        raise ValueError("; ".join(probs))
    lib = library_spec(manifest)
    includes = "\n".join(f'#include "{h}"' for h in lib["headers"])
    cases = []
    for i, f in enumerate(lib["functions"]):
        reads = "".join(f"        auto a{k} = asmh_host::rd<{PARAM_TYPES[t]}>::get();\n" for k, t in enumerate(f["params"]))
        args = ", ".join(f"a{k}" for k in range(len(f["params"])))
        cases.append(f"      case {i}: {{\n{reads}        return asmh_host::run([&]() {{ return {f['symbol']}({args}); }});\n      }}")
    return _HOST_PRELUDE % {"includes": includes, "cases": "\n".join(cases)}


def _encode(t: str, v) -> list[str] | None:
    """Tokens for one argument of declared type ``t`` (None: the value does not have that type)."""
    if t.startswith("vector<"):
        if not isinstance(v, list):
            return None
        inner = t[len("vector<"):-1]
        out = [str(len(v))]
        for x in v:
            e = _encode(inner, x)
            if e is None:
                return None
            out += e
        return out
    if t == "double":
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return None
        return [repr(float(v)) if math.isfinite(float(v)) else ("nan" if math.isnan(v) else ("inf" if v > 0 else "-inf"))]
    if t == "int64":
        return [str(v)] if isinstance(v, int) and not isinstance(v, bool) and INT64[0] <= v <= INT64[1] else None
    if t == "bool":
        return ["1" if v else "0"] if isinstance(v, bool) else None
    if t == "string":
        return ["x" + v.encode("utf-8").hex()] if isinstance(v, str) else None
    return None


def call_problems(manifest: Mapping, action: Mapping) -> tuple[int | None, list[str] | None, str | None]:
    """(function index, argument tokens, problem) for one ``call`` action against the declared API."""
    fns = library_spec(manifest).get("functions") or []
    idx = next((i for i, f in enumerate(fns) if isinstance(f, Mapping) and f.get("name") == action.get("fn")), None)
    if idx is None:
        return None, None, f"function {action.get('fn')!r} is not declared in interfaces.library"
    params, args = fns[idx]["params"], action.get("args", [])
    if not isinstance(args, list) or len(args) != len(params):
        return None, None, f"{action.get('fn')} takes {len(params)} arguments ({params})"
    tokens: list[str] = []
    for k, (t, v) in enumerate(zip(params, args)):
        e = _encode(t, v)
        if e is None:
            return None, None, f"{action.get('fn')}: argument {k} is not a {t}"
        tokens += e
    return idx, tokens, None


@dataclass
class TestHostSandbox(CliSandbox):
    """One product session of a library product driven through a generated test host (see the module docstring)."""
    __test__ = False                                   # not a pytest test class
    host: str | None = None                            # sha256 of the generated host source once compiled
    _host_problem: str | None = None

    def act(self, action: Mapping) -> dict:
        op = action.get("op")
        handler = {"build": self._build, "install": self._install, "start": self._start, "probe": self._probe,
                   "call": self._call, "cli": self._cli, "restart": lambda a: {"status": "PASS", "stateless": True}, "logs": self._logs,
                   "sitemap": lambda a: {"api": [], "pages": []}}.get(op)
        obs = handler(action) if handler else {"status": "UNKNOWN", "error": f"unknown operation {op!r} for a library product"}
        self.log.append({"action": dict(action), "observation": {k: v for k, v in obs.items() if k != "lines"}})
        return obs

    def _compile_host(self) -> dict:
        if not self._installed:
            return {"status": "DOWN", "error": "product not installed"}
        try:
            src = host_source(self.manifest)
        except ValueError as e:
            self._host_problem = str(e)
            return {"status": "FAIL", "error": f"library API declaration refused: {e}"}
        lib = library_spec(self.manifest)
        (self._work / "tool" / "host.cpp").write_text(src)
        cmd = ["g++", f"-std={lib.get('std', 'c++17')}", "-O2", "-I/opt/product/include", "-o", "/tool/host", "/tool/host.cpp",
               "-L/opt/product/lib", "-Wl,-rpath,/opt/product/lib", *[f"-l{x}" for x in lib.get("link", [])]]
        r = self._run(cmd, [("prefix", "/opt/product", True), ("tool", "/tool", False)], timeout=HOST_TIMEOUT_S)
        if r.returncode != 0 or not (self._work / "tool" / "host").exists():
            self._host_problem = "test host does not build against the installed library"
            return {"status": "FAIL", "error": self._host_problem, "exit_code": r.returncode,
                    "tail": (r.stdout + r.stderr).decode(errors="replace")[-EXCERPT:]}
        self.host = "sha256:" + hashlib.sha256(src.encode()).hexdigest()
        self._host_problem = None
        return {"status": "PASS", "host": self.host}

    def _start(self, _a) -> dict:
        o = self._compile_host()
        s = self._named("startup")
        if o["status"] != "PASS" or not s.get("fn"):
            return o
        c = self._call({"op": "call", "fn": s.get("fn"), "args": s.get("args", [])})
        return dict(c, status="PASS" if c.get("outcome") == "RETURNED" else "FAIL", host=self.host)

    def _probe(self, a) -> dict:
        what = a.get("what")
        if what in ("dependencies", "dependency"):
            return super()._probe(a)
        if self.host is None:
            return {"status": "FAIL", "error": self._host_problem or "test host not built"}
        spec = self._named("readiness") if what == "ready" else self._named("monitoring").get("health")
        if not isinstance(spec, Mapping) or not spec.get("fn"):
            return {"status": "PASS", "host": self.host}
        c = self._call({"op": "call", "fn": spec.get("fn"), "args": spec.get("args", [])})
        return {"status": "PASS" if c.get("outcome") == "RETURNED" else "FAIL", "outcome": c.get("outcome")}

    def _call(self, a) -> dict:
        idx, tokens, problem = call_problems(self.manifest, a)
        if problem:
            return {"status": "FAIL", "error": problem, "outcome": "REFUSED"}
        if self.host is None:
            return {"status": "DOWN", "error": self._host_problem or "test host not built", "outcome": "NOT_RUN"}
        tmo = a.get("timeout_ms") or (self.manifest.get("resource_budgets") or {}).get("call_timeout_ms")
        m = self._measure("/tool/host", [str(idx)], " ".join(tokens) + "\n", tmo)
        if "exit_code" not in m:
            return dict(m, outcome="UNKNOWN")
        # ``result`` and ``exception`` are always present, so an oracle on either decides (FAIL) instead of finding no field
        o = {k: m[k] for k in ("exit_code", "signal", "timed_out", "crash", "mem_mb", "stderr") if k in m}
        o.update(result=None, exception=None)
        o["process_ms"] = m["latency_ms"]
        if m["timed_out"]:
            return dict(o, status="DOWN", outcome="TIMEOUT", latency_ms=m["latency_ms"], cost_ms=m["latency_ms"])
        if m["crash"]:
            return dict(o, status="DOWN", outcome="CRASH", latency_ms=m["latency_ms"], cost_ms=m["latency_ms"])
        rep = m.get("json") if isinstance(m.get("json"), dict) else None
        if rep is None or rep.get("outcome") not in ("RETURNED", "EXCEPTION") or m["exit_code"] != 0:
            # the host produced no report: the process exited on its own (std::exit / abort without a signal) or broke its contract
            return dict(o, status="DOWN", outcome="EXITED", error="the call ended the host process without a result",
                        stdout=(m.get("stdout") or "")[-EXCERPT:])
        o.update(status="PASS", outcome=rep["outcome"])
        if rep["outcome"] == "RETURNED":
            o.update(result=rep.get("result"), latency_ms=rep.get("call_ms"), cost_ms=rep.get("call_ms"))
        else:
            o.update(exception=rep.get("exception"), what=rep.get("what"), latency_ms=m["latency_ms"], cost_ms=m["latency_ms"])
        return o

    def separation(self) -> dict:
        return dict(super().separation(), runtime="TEST_HOST_SANDBOX", host_generated_by="controller", host=self.host)


def testhost_runner(image: str | None = None, judge=None, extend=None):
    """``ProductValidationService(runner=testhost_runner())``: one session of a library product."""
    def run(snapshot: FrozenCandidate, manifest: Mapping, packaged: bool):
        kw = {"image": image} if image else {}
        with TestHostSandbox(snapshot, manifest, packaged=packaged, **kw) as sb:
            t0 = time.monotonic()
            obs = J.validate(manifest, sb.act, judge)
            if extend is not None:                    # phase 2: exploratory job and regression replay on the same product
                extend(obs, sb.act, manifest)
            v = J.derive_product_verdict(obs, manifest)
            sep = dict(sb.separation(), session_s=round(time.monotonic() - t0, 3))
            problems = cli_isolated(sep)
            if problems:
                v = {"verdict": "UNVERIFIABLE" if v["verdict"] == "PASS" else v["verdict"],
                     "reasons": v["reasons"] + [f"test host sandbox separation NOT_RUN: {x}" for x in problems]}
            return obs, v, sep, sb.artifact, encode(list(sb.log))     # boundary inputs (NaN, 2**63) keep a JCS digest
    return run
