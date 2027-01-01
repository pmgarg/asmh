"""PEP 440 version/specifier and PEP 508 requirement/marker evaluation for the dependency controller and the
installer (review 15 CP15-07). Deliberately small: only exact versions of the controller's version form are compared,
and any specifier, marker or requirement form it does not understand is refused (fail closed), never guessed."""
from __future__ import annotations

import re
from typing import Mapping

from asmh.core.api import ValidationError


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower()


_VER = re.compile(r"^(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)"
                  r"(?:(?P<pre_l>a|b|rc)(?P<pre_n>[0-9]+))?(?:\.post(?P<post>[0-9]+))?(?:\.dev(?P<dev>[0-9]+))?\Z")
_INF = float("inf")


def version_key(v: str) -> tuple:
    m = _VER.match(v.strip())
    if not m:
        raise ValidationError(f"version {v!r} is outside the exact-version form the controller compares")
    rel = [int(x) for x in m.group("release").split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    pre = (("a", "b", "rc").index(m.group("pre_l")), int(m.group("pre_n"))) if m.group("pre_l") else None
    post = int(m.group("post")) if m.group("post") is not None else None
    dev = int(m.group("dev")) if m.group("dev") is not None else None
    pre_k = (-_INF, 0) if pre is None and post is None and dev is not None else (_INF, 0) if pre is None else pre
    return (int(m.group("epoch") or 0), tuple(rel), pre_k, -_INF if post is None else post,
            _INF if dev is None else dev)


def _release(v: str) -> list[int]:
    m = _VER.match(v.strip())
    if not m:
        raise ValidationError(f"version {v!r} is not comparable")
    return [int(x) for x in m.group("release").split(".")]


def _prefix_match(version: str, prefix: str) -> bool:
    want = [int(x) for x in prefix.split(".")]
    have = _release(version) + [0] * len(want)
    return have[:len(want)] == want


def satisfies(version: str, spec: str) -> bool:
    """`version` against one PEP 440 specifier set (comma separated; ==, !=, <=, >=, <, >, ~=, ===, ==X.*)."""
    for clause in [c.strip() for c in spec.split(",") if c.strip()]:
        m = re.match(r"^(===|==|!=|<=|>=|~=|<|>)\s*(\S+)\Z", clause)
        if not m:
            raise ValidationError(f"specifier {clause!r} is not understood (fail closed)")
        op, want = m.groups()
        if op == "===":
            ok = version == want
        elif want.endswith(".*"):
            if op not in ("==", "!="):
                raise ValidationError(f"wildcard with {op} is not valid")
            ok = _prefix_match(version, want[:-2]) == (op == "==")
        elif op == "~=":
            rel = _release(want)
            if len(rel) < 2:
                raise ValidationError("~= needs at least two release segments")
            ok = version_key(version) >= version_key(want) and _prefix_match(version, ".".join(map(str, rel[:-1])))
        else:
            a, b = version_key(version), version_key(want)
            ok = {"==": a == b, "!=": a != b, "<=": a <= b, ">=": a >= b, "<": a < b, ">": a > b}[op]
        if not ok:
            return False
    return True


# ------------------------------------------------------------------------------------------------ markers
_MARKER_VARS = ("python_version", "python_full_version", "sys_platform", "platform_system", "os_name",
                "platform_machine", "implementation_name", "platform_python_implementation", "extra",
                "platform_release", "platform_version", "implementation_version")
_TOK = re.compile(r"\s*(\(|\)|===|==|!=|<=|>=|~=|<|>|not\s+in\b|in\b|and\b|or\b|'[^']*'|\"[^\"]*\"|[A-Za-z_][A-Za-z0-9_.]*)")


def _tokens(marker: str) -> list[str]:
    out, pos = [], 0
    while pos < len(marker):
        m = _TOK.match(marker, pos)
        if not m:
            if marker[pos:].strip() == "":                  # asked once: before each token it took the square of the length (FR-13-7)
                break
            raise ValidationError(f"marker {marker!r} is not understood (fail closed)")
        out.append(re.sub(r"\s+", " ", m.group(1)))
        pos = m.end()
    return out


def eval_marker(marker: str, env: Mapping[str, str]) -> bool:
    toks, i = _tokens(marker), 0

    def peek():
        return toks[i] if i < len(toks) else None

    def take():
        nonlocal i
        i += 1
        return toks[i - 1]

    def value():
        t = take()
        if t[0] in "'\"":
            return ("lit", t[1:-1])
        if t not in _MARKER_VARS:
            raise ValidationError(f"unknown marker variable {t!r} (fail closed)")
        return ("var", t)

    def compare():
        if peek() == "(":
            take()
            r = disj()
            if take() != ")":
                raise ValidationError("unbalanced marker")
            return r
        lhs, op, rhs = value(), take(), value()
        names = {lhs[1] for lhs in (lhs, rhs) if lhs[0] == "var"}
        a = env.get(lhs[1], "") if lhs[0] == "var" else lhs[1]
        b = env.get(rhs[1], "") if rhs[0] == "var" else rhs[1]
        if op in ("in", "not in"):
            return (a in b) == (op == "in")
        if "extra" in names:
            a, b = _norm(a), _norm(b)
        if names & {"python_version", "python_full_version", "implementation_version", "platform_release"} \
                and op not in ("===",):
            try:
                return satisfies(a, f"{op}{b}")
            except ValidationError:
                pass
        if op == "==":
            return a == b
        if op == "!=":
            return a != b
        raise ValidationError(f"marker comparison {op} on non-versions is not defined (fail closed)")

    def conj():
        r = compare()
        while peek() == "and":
            take()
            r = compare() and r
        return r

    def disj():
        r = conj()
        while peek() == "or":
            take()
            r = conj() or r
        return r

    out = disj()
    if i != len(toks):
        raise ValidationError(f"marker {marker!r} has trailing tokens")
    return out


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(\(([^)]*)\)|([^;]*))?\s*(;\s*(.*))?$")


def parse_requirement(text: str) -> tuple[str, str, str | None]:
    """(normalised name, specifier, marker or None). URL requirements are refused."""
    if "@" in text.split(";")[0]:
        raise ValidationError(f"direct URL requirement {text!r} is refused")
    m = _REQ.match(text)
    if not m:
        raise ValidationError(f"requirement {text!r} is not understood (fail closed)")
    spec = (m.group(4) if m.group(4) is not None else m.group(5) or "").strip()
    return _norm(m.group(1)), spec, (m.group(7) or None)


def requirement_extras(text: str) -> tuple[str, ...]:
    """The normalised extras a requirement asks of its distribution (`uvicorn[standard]>=0.1` -> ("standard",)): that distribution's
    own requirements under the marker `extra == "standard"` are then needed too (SEC-10)."""
    parse_requirement(text)                                    # refuses what is not understood
    return tuple(sorted({_norm(e.strip()) for e in (_REQ.match(text).group(2) or "[]")[1:-1].split(",") if e.strip()}))


def default_environment(python_version: str = "3.12", full: str = "3.12.0") -> dict[str, str]:
    return {"python_version": python_version, "python_full_version": full, "sys_platform": "linux",
            "platform_system": "Linux", "os_name": "posix", "platform_machine": "x86_64",
            "implementation_name": "cpython", "platform_python_implementation": "CPython", "extra": "",
            "implementation_version": full, "platform_release": "", "platform_version": ""}
