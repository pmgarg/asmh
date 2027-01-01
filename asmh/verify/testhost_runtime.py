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

Member functions (owner decision 4 of 2026-12-24, slice 2 task S2-T1). A protected test may also declare ``objects``, made in this
order in every call that needs them, and functions called ``on`` one of them::

    "objects": [{"name": "parser", "type": "json::parser", "params": []},
                {"name": "text", "type": "json::padded", "params": ["string"]},
                {"name": "doc", "on": "parser", "member": "iterate", "params": ["object:text"]}],
    "functions": [{"name": "error", "on": "doc", "member": "error", "params": [], "enumerators": ["json::OK", "json::BAD_PATH"]}]

An object is constructed from declared data, or is what a member function of an earlier object returned; ``object:<name>`` passes an
earlier object. The call gives the data: ``{"op": "call", "fn": "error", "args": [], "objects": {"text": ["{}"]}}``, one entry for
exactly the objects that take data. ``enumerators`` names the values of an enum result (the last part of the symbol is reported, any
other value as its number in a string). An exception while an object is made is the outcome SETUP_EXCEPTION, never the call's own. Only
a protected test declares objects (``members=True``); the runtime manifest of a product may not, because exploration cannot fill them.
"""
from __future__ import annotations

import hashlib
import math
import re
import time
from dataclasses import dataclass
from typing import Mapping

from asmh.verify import journeys as J
from asmh.verify.jcs_values import encode
from asmh.verify.cli_runtime import EXCERPT, CliSandbox, cli_isolated
from asmh.verify.service import FrozenCandidate

PARAM_TYPES = {
    "double": "double", "int64": "std::int64_t", "bool": "bool", "string": "std::string",
    "vector<double>": "std::vector<double>", "vector<int64>": "std::vector<std::int64_t>", "vector<string>": "std::vector<std::string>",
}
STANDARDS = ("c++17", "c++20", "c++23")
_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*\Z")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_HEADER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*(/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*\Z")
_LIB = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,63}\Z")
INT64 = (-(2 ** 63), 2 ** 63 - 1)
HOST_TIMEOUT_S = 600
MAX_OBJECTS = 32
_REF = "object:"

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
template <class T> static typename std::enable_if<std::is_enum<T>::value>::type emit(std::string& o, T v) {
  o += std::to_string(static_cast<long long>(v));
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
static const char* making = nullptr;                 // the declared object being made, null once the call itself runs
static int thrown(const char* what) {
  std::string o = "{\"outcome\": ";
  if (making) { o += "\"SETUP_EXCEPTION\", \"object\": "; esc(o, making); } else o += "\"EXCEPTION\"";
  o += ", \"exception\": ";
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


def library_problems(manifest: Mapping, *, members: bool = False) -> list[str]:
    """Problems with ``interfaces.library`` (empty: the host can be generated from it without any manifest text becoming code).
    ``members``: objects and member functions may be declared (a protected test's body only)."""
    lib = library_spec(manifest)
    if not lib:
        return ["interfaces.library is not declared"]
    p = []
    headers, link, fns = lib.get("headers"), lib.get("link", []), lib.get("functions")
    if not isinstance(headers, list) or not headers or not all(_match(_HEADER, h) and ".." not in h for h in headers):
        p.append("library.headers must be a non-empty list of relative header paths under include/")
    if not isinstance(link, list) or not all(_match(_LIB, x) for x in link):
        p.append("library.link must be a list of library names")
    if lib.get("std", "c++17") not in STANDARDS:
        p.append(f"library.std must be one of {STANDARDS}")
    objects = lib.get("objects", [])
    if not members and ("objects" in lib or any(isinstance(f, Mapping) and set(f) & {"on", "member", "enumerators"}
                                                for f in (fns if isinstance(fns, list) else ()))):
        return p + ["objects and member functions are declared only by a protected test"]
    if not isinstance(objects, list) or len(objects) > MAX_OBJECTS:
        return p + [f"library.objects must be a list of at most {MAX_OBJECTS} objects"]
    made: set[str] = set()
    for o in objects:
        p += _declaration_problems("object", o, made)
        if isinstance(o, Mapping) and isinstance(o.get("name"), str):
            made.add(o["name"])
    if not isinstance(fns, list) or not fns:
        return p + ["library.functions must declare at least one function"]
    seen: set[str] = set()
    for f in fns:
        p += _declaration_problems("function", f, made, seen)
        if isinstance(f, Mapping) and isinstance(f.get("name"), str):
            seen.add(f["name"])
    return p


def _match(rx: re.Pattern, v) -> bool:
    return isinstance(v, str) and rx.fullmatch(v) is not None


def _declaration_problems(kind: str, d, made: set[str], seen: set[str] | None = None) -> list[str]:
    """Problems of one declared object or function; ``made``: the objects declared before it."""
    if not isinstance(d, Mapping) or not _match(_NAME, d.get("name")):
        return [f"library {kind} {d!r}: name must be an identifier"]
    where, p, member = f"library {kind} {d['name']}", [], "on" in d or "member" in d
    if d["name"] in (made if seen is None else seen):
        p.append(f"{where}: declared twice")
    if member:
        if not isinstance(d.get("on"), str) or d["on"] not in made:
            p.append(f"{where}: on must name an object declared before it")
        if not _match(_NAME, d.get("member")):
            p.append(f"{where}: member must be an identifier")
        if "symbol" in d or "type" in d:
            p.append(f"{where}: a member function has no symbol or type of its own")
    else:
        key = "type" if kind == "object" else "symbol"
        if not _match(_SYMBOL, d.get(key)):
            p.append(f"{where}: {key} must be a (qualified) C++ identifier")
    refs = {_REF + n for n in made} if member or kind == "object" else set()
    ps = d.get("params")
    if not isinstance(ps, list) or not all(isinstance(t, str) and (t in PARAM_TYPES or t in refs) for t in ps):
        p.append(f"{where}: params must be types from {sorted(PARAM_TYPES)}" + (
            " or object:<an object declared before it>" if refs else ""))
    en = d.get("enumerators", [])
    if en and kind == "object" or not isinstance(en, list) or not all(_match(_SYMBOL, x) for x in en) \
            or len({x.split("::")[-1] for x in en}) != len(en):
        p.append(f"{where}: enumerators of a function are distinct (qualified) C++ identifiers")
    return p


def object_chain(lib: Mapping, fn: Mapping) -> list[Mapping]:
    """The declared objects a call of ``fn`` makes, in declaration order (empty for a free function)."""
    want: set[str] = set()

    def need(d: Mapping) -> None:
        want.update([d["on"]] if "on" in d else [], (t[len(_REF):] for t in d["params"] if t.startswith(_REF)))
    need(fn)
    for o in reversed(lib.get("objects") or []):               # an object uses earlier ones only
        if o["name"] in want:
            need(o)
    return [o for o in lib.get("objects") or [] if o["name"] in want]


def _data(d: Mapping) -> list[str]:
    """The parameters of a declaration that a call gives as data."""
    return [t for t in d["params"] if not t.startswith(_REF)]


def host_source(manifest: Mapping, *, members: bool = False) -> str:
    """The generated host program (call :func:`library_problems` first; this refuses a spec with problems)."""
    probs = library_problems(manifest, members=members)
    if probs:
        raise ValueError("; ".join(probs))
    lib = library_spec(manifest)
    includes = "\n".join(f'#include "{h}"' for h in lib["headers"])

    def args(prefix: str, d: Mapping) -> str:
        k = iter(range(len(d["params"])))
        return ", ".join(f"obj_{t[len(_REF):]}" if t.startswith(_REF) else f"{prefix}{next(k)}" for t in d["params"])

    def reads(prefix: str, d: Mapping) -> str:
        return "".join(f"        auto {prefix}{k} = asmh_host::rd<{PARAM_TYPES[t]}>::get();\n" for k, t in enumerate(_data(d)))
    cases = []
    for i, f in enumerate(lib["functions"]):
        chain = object_chain(lib, f)
        body = "".join(reads(f"d_{o['name']}_", o) for o in chain) + reads("a", f)      # all data is read before library code runs
        for o in chain:
            given = args(f"d_{o['name']}_", o)
            body += f'        asmh_host::making = "{o["name"]}";\n        ' + (
                f"auto&& obj_{o['name']} = obj_{o['on']}.{o['member']}({given});\n" if "on" in o else
                f"{o['type']} obj_{o['name']}" + (f"({given});\n" if given else "{};\n"))
        if chain:
            body += "        asmh_host::making = nullptr;\n"
        call = (f"obj_{f['on']}.{f['member']}" if "on" in f else f["symbol"]) + f"({args('a', f)})"
        if f.get("enumerators"):
            named = " ".join(f'if (r == {e}) return std::string("{e.split("::")[-1]}");' for e in f["enumerators"])
            run = f"auto r = {call}; {named} return std::to_string(static_cast<long long>(r));"
        else:
            run = f"return {call};"
        cases.append(f"      case {i}: {{\n{body}        return asmh_host::run([&]() {{ {run} }});\n      }}")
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
    fn, given = fns[idx], action.get("objects", {})
    chain = object_chain(library_spec(manifest), fn)
    takes = {o["name"]: _data(o) for o in chain if _data(o)}
    if not isinstance(given, Mapping) or set(given) != set(takes):
        return None, None, f"{action.get('fn')} needs data for exactly the objects {sorted(takes)}"
    tokens: list[str] = []
    for who, params, args in [*((f"object {n}", ts, given[n]) for n, ts in takes.items()),
                              (action.get("fn"), _data(fn), action.get("args", []))]:
        if not isinstance(args, list) or len(args) != len(params):
            return None, None, f"{who} takes {len(params)} arguments ({params})"
        for k, (t, v) in enumerate(zip(params, args)):
            e = _encode(t, v)
            if e is None:
                return None, None, f"{who}: argument {k} is not a {t}"
            tokens += e
    return idx, tokens, None


@dataclass
class TestHostSandbox(CliSandbox):
    """One product session of a library product driven through a generated test host (see the module docstring)."""
    __test__ = False                                   # not a pytest test class
    members: bool = False                              # the API is a protected test's: objects and member functions allowed
    host: str | None = None                            # sha256 of the generated host source once compiled
    _host_problem: str | None = None

    def act(self, action: Mapping) -> dict:
        op = action.get("op")
        handler = {"build": self._build, "install": self._install, "start": self._start, "probe": self._probe,
                   "call": self._call, "restart": lambda a: {"status": "PASS", "stateless": True}, "logs": self._logs,
                   "sitemap": lambda a: {"api": [], "pages": []}}.get(op)
        if op == "cli" and (self.manifest.get("interfaces") or {}).get("cli"):       # a command test (owner decision 3)
            handler = self._cli
        obs = handler(action) if handler else {"status": "UNKNOWN", "error": f"unknown operation {op!r} for a library product"}
        self.log.append({"action": dict(action), "observation": {k: v for k, v in obs.items() if k != "lines"}})
        return obs

    def _compile_host(self) -> dict:
        if not self._installed:
            return {"status": "DOWN", "error": "product not installed"}
        try:
            src = host_source(self.manifest, members=self.members)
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
        if self.host is None:                                  # also: a refused declaration is never read as an API
            return {"status": "DOWN", "error": self._host_problem or "test host not built", "outcome": "NOT_RUN"}
        idx, tokens, problem = call_problems(self.manifest, a)
        if problem:
            return {"status": "FAIL", "error": problem, "outcome": "REFUSED"}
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
        if rep is None or rep.get("outcome") not in ("RETURNED", "EXCEPTION", "SETUP_EXCEPTION") or m["exit_code"] != 0:
            # the host produced no report: the process exited on its own (std::exit / abort without a signal) or broke its contract
            return dict(o, status="DOWN", outcome="EXITED", error="the call ended the host process without a result",
                        stdout=(m.get("stdout") or "")[-EXCERPT:])
        if rep["outcome"] == "SETUP_EXCEPTION":                 # the call itself never ran
            return dict(o, status="DOWN", outcome="SETUP_EXCEPTION", object=rep.get("object"),
                        error=f"making object {rep.get('object')} threw {rep.get('exception')}")
        o.update(status="PASS", outcome=rep["outcome"])
        if rep["outcome"] == "RETURNED":
            o.update(result=rep.get("result"), latency_ms=rep.get("call_ms"), cost_ms=rep.get("call_ms"))
        else:
            o.update(exception=rep.get("exception"), what=rep.get("what"), latency_ms=m["latency_ms"], cost_ms=m["latency_ms"])
        return o

    def separation(self) -> dict:
        return dict(super().separation(), runtime="TEST_HOST_SANDBOX", host_generated_by="controller", host=self.host)


def testhost_runner(image: str | None = None, judge=None, extend=None, engine=None, names=None, timing=None):
    """``ProductValidationService(runner=testhost_runner())``: one session of a library product."""
    def run(snapshot: FrozenCandidate, manifest: Mapping, packaged: bool):
        kw = {**({"image": image} if image else {}), **({"engine": engine} if engine is not None else {})}
        with TestHostSandbox(snapshot, manifest, packaged=packaged, **kw) as sb:
            t0 = time.monotonic()
            obs = J.validate(manifest, sb.act, judge, names=names, timing=None if timing is None else timing(snapshot, manifest))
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
