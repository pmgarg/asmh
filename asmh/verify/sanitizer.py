"""Defect-report sanitizer with cap (LLD C13.8; K3 sections 8, 9; FR-VR-03, FR-VR-04; S1.9.3).

The sanitizer is the only writer on boundary B5 toward builders. It turns a controller-side failure observation into
a K5 `defect-report` that names the requirement, the criterion, the failure class and builder-observable symptoms, and
contains no test code, test inputs, fixtures or expected outputs:

1. `observed_behaviour` is built only from product-side observations (HTTP status, product exception type and
   message, exit code), never from test source or assertion text.
2. Every literal of the protected suite (inputs, fixtures, expected values, test source tokens) is removed by exact and
   normalised match, and any text sharing an 8-gram (of word tokens) with a protected test file is dropped.
3. Test names become opaque handles; stack frames pointing into test files are dropped.
4. If any check is uncertain (a literal survives normalisation, an 8-gram overlap remains, the text is not decodable),
   the report degrades to `requirement_ref`, `criterion_ref`, `failure_class` only.
5. The per-task cap (default 5; configuration `defect_reports.cap` may only lower it) is enforced: the report that
   would exceed it is refused and the task must move to FAILED_TERMINAL with escalation (`CapReached`).

Every report is appended to an audit log entry (FR-VR-04) by the caller through `SanitizedReport.audit`.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.schemas import k5

DEFAULT_CAP = 5
NGRAM = 8
MAX_OBSERVED = 600
MIN_LITERAL = 3                      # shorter literals (e.g. "a", "1") are too common to strip without destroying text
_WORD = re.compile(r"[A-Za-z0-9_]+")


class CapReached(PolicyDenied):
    """The task reached its defect-report cap: FAILED_TERMINAL with escalation (C13.8 step 5)."""


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).casefold()
    return re.sub(r"\s+", " ", s).strip()


def _squash(s: str) -> str:
    return re.sub(r"[^0-9a-z]+", "", _norm(s))


def _words(s: str) -> list[str]:
    return [w.casefold() for w in _WORD.findall(unicodedata.normalize("NFKC", s))]


def _ngrams(words: list[str], n: int = NGRAM) -> set[tuple[str, ...]]:
    return {tuple(words[i:i + n]) for i in range(len(words) - n + 1)}


@dataclass(frozen=True)
class ProtectedMaterial:
    """What the builder must never learn: literals of inputs, fixtures and expected values, and test file texts."""
    literals: frozenset[str]
    test_texts: tuple[str, ...]
    test_names: frozenset[str]
    test_paths: frozenset[str]
    _ngrams: frozenset = field(default=frozenset(), repr=False)

    @staticmethod
    def build(literals: Iterable, test_texts: Iterable[str] = (), test_names: Iterable[str] = (),
              test_paths: Iterable[str] = ()) -> "ProtectedMaterial":
        lits = set()
        for v in literals:
            s = v if isinstance(v, str) else repr(v) if not isinstance(v, bool) else str(v).lower()
            if len(s.strip()) >= MIN_LITERAL:
                lits.add(s)
        texts = tuple(test_texts)
        grams = set()
        for t in texts:
            grams |= _ngrams(_words(t))
        return ProtectedMaterial(frozenset(lits), texts, frozenset(test_names), frozenset(test_paths),
                                 frozenset(grams))


@dataclass(frozen=True)
class Observation:
    """Controller-side failure observation of one criterion (product-side facts only are used)."""
    requirement_ref: Mapping            # {id, version}
    criterion_ref: str
    failure_class: str
    http_status: int | None = None
    exception_type: str | None = None   # raised by product code
    exception_message: str | None = None
    exit_code: int | None = None
    interface: str | None = None        # public endpoint, command or UI element named in the spec
    stack: tuple[str, ...] = ()         # frame file paths; frames in test files are dropped
    test_name: str | None = None        # replaced by an opaque handle


@dataclass(frozen=True)
class SanitizedReport:
    report: dict
    minimal: bool
    removed: tuple[str, ...]            # what was stripped (kept controller-side only, never sent)
    audit: dict


def _strip(text: str, mat: ProtectedMaterial) -> tuple[str, list[str], bool]:
    """-> (text, removed descriptions, uncertain)."""
    removed = []
    out = text
    for lit in sorted(mat.literals, key=len, reverse=True):
        pat = re.compile(re.escape(lit), re.IGNORECASE)
        if pat.search(out):
            out = pat.sub("[redacted]", out)
            removed.append("protected literal")
    for name in mat.test_names:
        if name and name in out:
            out = out.replace(name, "[test]")
            removed.append("test name")
    # uncertain: a literal still present after normalisation (spacing, case, punctuation, unicode tricks)
    sq = _squash(out)
    uncertain = any(len(_squash(l)) >= MIN_LITERAL and _squash(l) in sq for l in mat.literals)
    if _ngrams(_words(out)) & mat._ngrams:
        uncertain = True
        removed.append("8-gram shared with a protected test file")
    return out, removed, uncertain


def _handle(name: str, salt: str) -> str:
    return "test-" + record_digest({"t": name, "s": salt})[7:15]


def sanitize(obs: Observation, mat: ProtectedMaterial, *, task_id: str, attempt: int, report_no: int,
             report_id: str, project_id: str, created_at: str, cap: int = DEFAULT_CAP) -> SanitizedReport:
    eff_cap = min(DEFAULT_CAP, int(cap))
    if eff_cap < 1:
        raise ValidationError("defect report cap must be at least 1")
    if report_no > eff_cap:
        raise CapReached(f"task {task_id} reached its defect report cap of {eff_cap}",
                         issues=["move the task to FAILED_TERMINAL with escalation"])
    parts, removed, uncertain = [], [], False
    if obs.http_status is not None:
        parts.append(f"HTTP {int(obs.http_status)}")
    if obs.exit_code is not None:
        parts.append(f"exit code {int(obs.exit_code)}")
    err_class = None
    if obs.exception_type:
        err_class, r, u = _strip(obs.exception_type, mat)
        removed += r
        uncertain |= u
        parts.append(err_class)
    if obs.exception_message:
        msg, r, u = _strip(obs.exception_message, mat)
        removed += r
        uncertain |= u
        parts.append(msg)
    frames = [f for f in obs.stack if f not in mat.test_paths and not re.search(r"(^|/)(tests?|spec)(/|_)", f)]
    if len(frames) != len(obs.stack):
        removed.append("stack frames in test files")
    if obs.test_name:
        parts.append(f"failing check {_handle(obs.test_name, task_id)}")
    observed = "; ".join(p for p in parts if p)
    if frames:
        observed += " at " + ", ".join(frames[-3:])
    observed, r, u = _strip(observed, mat)
    removed += r
    uncertain |= u
    iface = None
    if obs.interface:
        iface, r, u = _strip(obs.interface, mat)
        uncertain |= u or bool(r)
    if len(observed) > MAX_OBSERVED:
        observed = observed[:MAX_OBSERVED]
    rep = {"id": report_id, "version": 1, "project_id": project_id, "data_class": "TEST_DATA",
           "created_at": created_at, "created_by": {"id": "asmh-verification-controller", "kind": "service"},
           "task_id": task_id, "attempt": attempt, "report_no": report_no,
           "requirement_ref": dict(obs.requirement_ref), "criterion_ref": obs.criterion_ref,
           "failure_class": obs.failure_class}
    if not uncertain:
        if observed:
            rep["observed_behaviour"] = observed
        if err_class:
            rep["error_class"] = err_class[:80]
        if iface:
            rep["interface"] = iface[:200]
    rep["digest"] = record_digest({k: v for k, v in rep.items() if k != "digest"})
    k5().validate("entities/defect-report.schema.json", rep)
    audit = {"event": "defect_report.sanitized", "task_id": task_id, "report_id": report_id, "report_no": report_no,
             "cap": eff_cap, "minimal": uncertain, "removed_count": len(removed), "digest": rep["digest"]}
    return SanitizedReport(rep, uncertain, tuple(removed), audit)


def leaks(report: Mapping, mat: ProtectedMaterial) -> list[str]:
    """Leakage oracle for tests and the red-team suite: any protected literal (normalised) or test 8-gram in any
    string field of the report."""
    found = []
    for k, v in report.items():
        if not isinstance(v, str) or k in ("id", "project_id", "task_id", "criterion_ref", "created_at", "digest",
                                           "data_class", "failure_class"):
            continue
        sq = _squash(v)
        for lit in mat.literals:
            if len(_squash(lit)) >= MIN_LITERAL and _squash(lit) in sq:
                found.append(f"{k}: literal")
        if _ngrams(_words(v)) & mat._ngrams:
            found.append(f"{k}: test 8-gram")
        for n in mat.test_names:
            if n and n in v:
                found.append(f"{k}: test name")
    return found
