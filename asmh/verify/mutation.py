"""Level 3 mutation testing of the tier 2 (protected) suite (S1.9.6; FR-VR-05, LLD C13.4).

The controller never runs candidate code: it parses the frozen candidate's Python sources as data (``ast``), generates
first-order mutants deterministically, writes each mutant into a fresh copy of the snapshot and hands it to the isolated
executor together with the protected tests of the task's criteria (one container per mutant, network none, read-only
protected mount). A mutant is KILLED when any protected test fails, errors or times out on it, SURVIVED when they all
pass, and its result is UNVERIFIABLE when the executor's output cannot be parsed. Unparseable results never count as
kills.

``mutation score = killed / (killed + survived)``; equivalent mutants are not detected, so they count as survived (the
conservative direction). Level 3 PASSES only when the score meets the policy threshold (``policy.min_mutation_score``,
0.70; data may only raise it), at least one mutant was evaluated, and no mutant result was UNVERIFIABLE beyond the
allowance; otherwise FAIL (score below threshold, class MUTATION_SCORE_LOW) or UNVERIFIABLE (nothing to mutate, no
protected suite, unparseable executor output).

Operators (one change per mutant): AOR arithmetic operator replacement, ROR relational operator replacement, LCR
logical connector replacement, BCR boolean constant replacement, CRP integer constant +1, NEG removal of ``not``,
RET return value replaced by None. Test files (``test_*.py``, ``*_test.py``, ``conftest.py``) are never mutated.
At most ``max_mutants`` mutants run (controller record, registered threshold site); when there are more sites, an
evenly spaced deterministic sample is taken across all files.
"""
from __future__ import annotations

import ast
import copy
import re
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any, Callable, Iterable, Mapping

MAX_MUTANTS = 30                       # registered threshold site (CONTROLLER_RECORD)
AOR = {ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.FloorDiv, ast.Div: ast.Mult, ast.FloorDiv: ast.Mult,
       ast.Mod: ast.Mult, ast.Pow: ast.Mult}
ROR = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq,
       ast.Is: ast.IsNot, ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In}
LCR = {ast.And: ast.Or, ast.Or: ast.And}


@dataclass(frozen=True)
class Mutant:
    id: str
    path: str
    line: int
    operator: str
    description: str
    source: str              # the whole mutated file
    in_change: bool = False  # on a line the change itself touched (never set when no changed lines are given)


def is_test_file(path: str) -> bool:
    n = PurePosixPath(path).name
    return n == "conftest.py" or n.startswith("test_") or n.endswith("_test.py")


def _sites(tree: ast.AST) -> list[tuple[int, str, str]]:
    """(node index in ast.walk order, operator, description) of every mutable site."""
    out = []
    for i, n in enumerate(ast.walk(tree)):
        if isinstance(n, ast.BinOp) and type(n.op) in AOR:
            out.append((i, "AOR", f"{type(n.op).__name__} -> {AOR[type(n.op)].__name__}"))
        elif isinstance(n, ast.AugAssign) and type(n.op) in AOR:
            out.append((i, "AOR", f"{type(n.op).__name__}= -> {AOR[type(n.op)].__name__}="))
        elif isinstance(n, ast.Compare) and len(n.ops) == 1 and type(n.ops[0]) in ROR:
            out.append((i, "ROR", f"{type(n.ops[0]).__name__} -> {ROR[type(n.ops[0])].__name__}"))
        elif isinstance(n, ast.BoolOp) and type(n.op) in LCR:
            out.append((i, "LCR", f"{type(n.op).__name__} -> {LCR[type(n.op)].__name__}"))
        elif isinstance(n, ast.Constant) and isinstance(n.value, bool):
            out.append((i, "BCR", f"{n.value} -> {not n.value}"))
        elif isinstance(n, ast.Constant) and type(n.value) is int:
            out.append((i, "CRP", f"{n.value} -> {n.value + 1}"))
        elif isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
            out.append((i, "NEG", "not x -> x"))
        elif isinstance(n, ast.Return) and n.value is not None and not (isinstance(n.value, ast.Constant) and n.value.value is None):
            out.append((i, "RET", "return value -> None"))
    return out


def _apply(tree: ast.AST, index: int) -> ast.AST:
    t = copy.deepcopy(tree)
    nodes = list(ast.walk(t))
    n = nodes[index]
    if isinstance(n, (ast.BinOp, ast.AugAssign)):
        n.op = AOR[type(n.op)]()
    elif isinstance(n, ast.Compare):
        n.ops = [ROR[type(n.ops[0])]()]
    elif isinstance(n, ast.BoolOp):
        n.op = LCR[type(n.op)]()
    elif isinstance(n, ast.Constant) and isinstance(n.value, bool):
        n.value = not n.value
    elif isinstance(n, ast.Constant):
        n.value = n.value + 1
    elif isinstance(n, ast.UnaryOp):
        for parent in nodes:                              # replace `not x` by `x` in its parent
            for field, val in ast.iter_fields(parent):
                if val is n:
                    setattr(parent, field, n.operand)
                elif isinstance(val, list):
                    for k, v in enumerate(val):
                        if v is n:
                            val[k] = n.operand
    elif isinstance(n, ast.Return):
        n.value = ast.Constant(None)
    return ast.fix_missing_locations(t)


def _written(tree: ast.AST) -> str | None:
    try:
        return ast.unparse(copy.deepcopy(tree))
    except (RecursionError, ValueError):          # ValueError: an integer of more decimal digits than Python writes (FR-06-6)
        return None


CHANGED_AND_IMPACTED, WHOLE_REPOSITORY = "CHANGED_AND_IMPACTED", "WHOLE_REPOSITORY"
Lines = Mapping[str, "Iterable[tuple[int, int]] | None"]       # path -> [first, last] lines to mutate; None: the whole file


def _within(lines: Lines | None, path: str, first: int, last: int) -> bool:
    """Whether a site on lines first..last of ``path`` is in the scope (None: every file)."""
    if lines is None:
        return True
    if path not in lines:
        return False
    return lines[path] is None or any(a <= last and first <= b for a, b in lines[path])


def scope_lines(scope: Mapping | None, commit: str) -> tuple[Lines | None, dict | None]:
    """Owner decision 8 of 2026-12-24: (the lines level 3 may mutate, what the evidence records). ``scope`` is the controller's
    (asmh.repo.impact.mutation_scope, through the verification plan): None for a repository ASMH created, which is mutated
    whole and records nothing. A scope of another commit, or of an unknown form, narrows nothing."""
    if scope is None:
        return None, None
    rec = {k: v for k, v in dict(scope).items() if k != "lines"}
    lines = scope.get("lines")
    why = (scope.get("reason") or "no scope was computed") if scope.get("mode") != CHANGED_AND_IMPACTED else \
        "the scope is of another commit" if scope.get("head_commit") != commit else \
        "the scope names no line" if not isinstance(lines, Mapping) or not lines else None
    if why:
        return None, {**rec, "mode": WHOLE_REPOSITORY, "reason": str(why)[:300]}
    return lines, {**rec, "lines": {p: None if v is None else [list(x) for x in v] for p, v in lines.items()}}


def scoped_mutants(generate: "Callable[..., list[Mutant]]", files: Mapping[str, str], max_mutants: int, scope: Mapping | None,
                   commit: str) -> tuple[list[Mutant], dict | None]:
    """(the mutants of ``generate`` in the scope, the scope the evidence records). A scope that holds no mutation site is no
    reason to test nothing: the whole repository is mutated, and the record says so."""
    lines, rec = scope_lines(scope, commit)
    changed = (scope or {}).get("changed") if (scope or {}).get("head_commit") == commit else None
    if changed is not None:                      # git counts lines by "\n" alone, a parser also by a lone "\r": such a file is taken whole
        odd = {p for p, t in files.items() if re.search("\r(?!\n)", t)}
        changed = {p: None if p in odd else v for p, v in changed.items()}
        lines = lines and {p: None if p in odd else v for p, v in lines.items()}
    ms = generate(files, max_mutants, lines, changed)
    if lines is not None and not ms:
        lines, rec = scope_lines({**rec, "mode": WHOLE_REPOSITORY, "reason": "the change and the code it affects hold no "
                                  "mutation site"}, commit)
        ms = generate(files, max_mutants)
    return ms, rec


COUNTS = re.compile(r"mutation score [\d.]+ >= ([\d.]+) \(killed (\d+), survived (\d+), unverifiable (\d+) of (\d+)\b.*", re.S)


def level3_shown(results: Iterable[Any]) -> list[dict[str, Any]]:
    """What the level 3 of a run said of itself, for its record: each result with its counts, where it passed with any."""
    out = []
    for r in results:
        if r.level == 3:
            m = COUNTS.fullmatch(str(r.detail or ""))
            out.append({"check": r.check, "outcome": r.outcome, **({} if m is None else {
                "threshold": float(m[1]), "killed": int(m[2]), "survived": int(m[3]), "unverifiable": int(m[4]), "mutants": int(m[5])})})
    return out


def threshold_met(rows: Any, minimum: float) -> tuple[str, str]:
    """(outcome, why) of the mandatory mutation threshold, computed again from the counts of `level3_shown` (CR-0132 point 4): the word of the run alone is not
    taken. `minimum`: the configured one; a run that was held to a higher one has to reach that."""
    rows = list(rows or ())
    if not rows:
        return "UNVERIFIABLE", "level 3 was due and no mutation score is on record"
    said = []
    for r in rows:
        if r.get("outcome") == "FAIL":
            return "FAIL", "the mutation tests (level 3) failed"
        if r.get("outcome") != "PASS" or not isinstance(r.get("killed"), int):
            return "UNVERIFIABLE", "the mutation tests (level 3) gave no score"
        judged, need = r["killed"] + r["survived"], max(minimum, r["threshold"])
        if not judged or r["unverifiable"] or judged != r["mutants"]:
            return "UNVERIFIABLE", f"{r['mutants'] - judged} of {r['mutants']} mutants (level 3) have no answer"
        score = round(r["killed"] / judged, 4)
        if score < need:
            return "FAIL", f"mutation score {score} is below the threshold {need} ({r['killed']} of {judged} mutants noticed)"
        said.append(f"mutation score {score} reaches the threshold {need} ({r['killed']} of {judged} mutants noticed)")
    return "PASS", "; ".join(said)


def change_covered(result: "MutationResult", results: Iterable[tuple[Mutant, str]], drawn: Iterable[Mutant],
                   rec: dict | None) -> tuple["MutationResult", dict | None]:
    """(the result, the recorded scope with ``mutants_in_change``: how many judged mutants stand on a line the change touched, and
    ``killed_in_change``: how many of them the tests noticed). A change that has mutation sites, of which none was judged, is not shown
    to be tested: never a PASS (owner decision 8). One whose mutants all survived is not tested, whatever the code around it scores:
    FAIL. A single survivor alone decides nothing, as it may be equivalent; the record shows it."""
    if rec is None or "changed" not in rec:
        return result, rec
    results = list(results)
    n = sum(1 for m, r in results if m.in_change and r in ("KILLED", "SURVIVED"))
    k = sum(1 for m, r in results if m.in_change and r == "KILLED")
    if not n and result.outcome == "PASS" and any(m.in_change for m in drawn):
        result = replace(result, outcome="UNVERIFIABLE", failure_class="NOT_RUN",
                         detail="no mutant on the lines the task changed could be judged")
    if n >= 2 and not k and result.outcome in ("PASS", "UNVERIFIABLE"):
        result = replace(result, outcome="FAIL", failure_class="MUTATION_SCORE_LOW",
                         detail=f"none of the {n} mutants on the lines the task changed was noticed by a test; survived: "
                                + "; ".join(f"{m.path}:{m.line} {m.operator} {m.description}" for m, r in results
                                            if m.in_change and r == "SURVIVED")[:600])
    return result, {**rec, "mutants_in_change": n, "killed_in_change": k}


def _drawn(sites: list, max_mutants: int, in_change: Callable[[Any], bool]) -> list:
    """At most ``max_mutants`` sites: the change's own first, all of them when they fit into two thirds of the budget (or beside the
    others), and the rest spread evenly over the code it affects. In both parts the order of the sites is kept."""
    def spread(rows: list, n: int) -> list:
        return rows if len(rows) <= n else [rows[int(k * len(rows) / n)] for k in range(n)]
    if len(sites) <= max_mutants:
        return sites
    own, rest = [s for s in sites if in_change(s)], [s for s in sites if not in_change(s)]
    first = spread(own, max(max_mutants - len(rest), max_mutants - max_mutants // 3))
    return first + spread(rest, max_mutants - len(first)) if len(first) < max_mutants else first


def generate_mutants(files: Mapping[str, str], max_mutants: int = MAX_MUTANTS, lines: Lines | None = None,
                     changed: Lines | None = None) -> list[Mutant]:
    """Deterministic first-order mutants of the non-test Python files (path -> source), only at sites that touch ``lines`` when
    given; sites on ``changed`` lines come first (:func:`_drawn`). A file that does not parse, or one that Python cannot write
    back (nested too deep, a number of thousands of digits), has no site."""
    if type(max_mutants) is not int or max_mutants < 1:
        raise ValueError("max_mutants must be a positive integer")
    all_sites = []
    for path in sorted(files):
        if not path.endswith(".py") or is_test_file(path):
            continue
        try:
            tree = ast.parse(files[path])
            sites = list(_sites(tree))                    # ValueError also for a number whose digits Python does not write (FR-06-6)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue                                      # level 1 (clean rebuild) reports it
        nodes = list(ast.walk(tree))
        for idx, op, desc in sites:
            at = getattr(nodes[idx], "lineno", 0)
            end = getattr(nodes[idx], "end_lineno", None) or at
            if _within(lines, path, at, end):
                all_sites.append((path, tree, idx, op, desc, at, changed is not None and _within(changed, path, at, end)))
    plain: dict[str, str | None] = {}                     # path -> its text as mutants are written, None: it cannot be
    while True:
        drawn = _drawn(all_sites, max_mutants, lambda s: s[-1])
        for path, tree in {s[0]: s[1] for s in drawn if s[0] not in plain}.items():
            plain[path] = _written(tree)
        if all(plain[s[0]] is not None for s in drawn):
            break
        all_sites = [s for s in all_sites if plain.get(s[0], "") is not None]
    out = []
    for n, (path, tree, idx, op, desc, line, own) in enumerate(drawn):
        src = ast.unparse(_apply(tree, idx))
        if src == plain[path]:
            continue
        out.append(Mutant(f"M{n:03d}", path, line, op, desc, src + "\n", own))
    return out


CXX_SOURCES = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl")
CXX_NOT_PRODUCT = frozenset({"test", "tests", "testing", "benchmark", "benchmarks", "example", "examples", "fuzz", "third_party",
                             "thirdparty", "external", "vendor", "dependencies"})
# text no mutation may touch: comments, literals and preprocessor lines (with their continuations)
_CXX_OPAQUE = re.compile(r'//[^\n]*|/\*.*?\*/|R"([^()\\\s]{0,16})\(.*?\)\1"|"(?:\\.|[^"\\\n])*"|'
                         r"'(?:\\.|[^'\\\n])+'|^[ \t]*#(?:\\\n|[^\n])*", re.S | re.M)
# binary operators only where both sides are spaced (so templates, references, pointers, signs and iterators are left alone)
_CXX_SITES = re.compile(r"(?<=[\w)\]] )(?P<op>&&|\|\||==|!=|<=|>=|<|>|\+|-|\*|/|%)(?= [\w(!-])|(?P<bool>\b(?:true|false)\b)|"
                        r"(?P<int>(?<![\w.'])\d+(?![\w.']))")
_CXX_OPS = {"&&": ("LCR", "||"), "||": ("LCR", "&&"), "==": ("ROR", "!="), "!=": ("ROR", "=="), "<": ("ROR", "<="), "<=": ("ROR", "<"),
            ">": ("ROR", ">="), ">=": ("ROR", ">"), "+": ("AOR", "-"), "-": ("AOR", "+"), "*": ("AOR", "/"), "/": ("AOR", "*"),
            "%": ("AOR", "*")}


def cxx_product_source(path: str) -> bool:
    p = PurePosixPath(path)
    return p.suffix in CXX_SOURCES and not CXX_NOT_PRODUCT & {x.lower() for x in p.parts[:-1]} and not is_test_file(path)


def generate_cxx_mutants(files: Mapping[str, str], max_mutants: int = MAX_MUTANTS, lines: Lines | None = None,
                         changed: Lines | None = None) -> list[Mutant]:
    """Deterministic first-order mutants of the product's C and C++ sources (path -> source): one operator, boolean or integer
    literal changed in the text, outside comments, literals and preprocessor lines. The text is not parsed, so a mutant may not
    compile; the caller builds each one and does not count those. ``lines``, ``changed``: as in :func:`generate_mutants`. At most ``max_mutants``."""
    if type(max_mutants) is not int or max_mutants < 1:
        raise ValueError("max_mutants must be a positive integer")
    sites = []
    for path in sorted(files):
        if not cxx_product_source(path):
            continue
        src = files[path]
        masked = _CXX_OPAQUE.sub(lambda m: "".join("\n" if c == "\n" else "\0" for c in m.group(0)), src)
        for m in _CXX_SITES.finditer(masked):
            at = src.count("\n", 0, m.start()) + 1 if lines is not None or changed is not None else 0
            if not _within(lines, path, at, at):
                continue
            old = m.group(0)
            if len(old) > 1000:                           # a number of so many digits: Python does not read more than 4300 (FR-06-6)
                continue
            op, new = _CXX_OPS[old] if m.group("op") else ("BCR", "false" if old == "true" else "true") if m.group("bool") \
                else ("CRP", str(int(old) + 1))
            sites.append((path, m.start(), old, op, new, changed is not None and _within(changed, path, at, at)))
    return [Mutant(f"M{n:03d}", path, files[path].count("\n", 0, at) + 1, op, f"{old} -> {new}",
                   files[path][:at] + new + files[path][at + len(old):], own)
            for n, (path, at, old, op, new, own) in enumerate(_drawn(sites, max_mutants, lambda s: s[-1]))]


@dataclass(frozen=True)
class MutationResult:
    mutants: int
    killed: int
    survived: int
    unverifiable: int
    score: float | None
    threshold: float
    outcome: str             # PASS | FAIL | UNVERIFIABLE
    failure_class: str | None
    detail: str
    survivors: tuple[str, ...]


def mutation_outcome(results: Iterable[tuple[Mutant, str]], threshold: float) -> MutationResult:
    """results: (mutant, KILLED | SURVIVED | UNVERIFIABLE). Fail closed: no evaluated mutant, or any unverifiable mutant
    result, is never a PASS."""
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
        raise ValueError(f"mutation score threshold must be a number in [0, 1], not {threshold!r}")   # NaN fails too
    rs = list(results)
    k = sum(1 for _, r in rs if r == "KILLED")
    s = sum(1 for _, r in rs if r == "SURVIVED")
    u = sum(1 for _, r in rs if r not in ("KILLED", "SURVIVED"))
    score = round(k / (k + s), 4) if k + s else None
    surv = tuple(f"{m.id} {m.path}:{m.line} {m.operator} {m.description}" for m, r in rs if r == "SURVIVED")
    if score is None:
        return MutationResult(len(rs), k, s, u, None, threshold, "UNVERIFIABLE", "NOT_RUN",
                              "no mutant could be evaluated", surv)
    if score < threshold:
        return MutationResult(len(rs), k, s, u, score, threshold, "FAIL", "MUTATION_SCORE_LOW",
                              f"mutation score {score} < {threshold}; survived: {'; '.join(surv[:5])}", surv)
    if u:
        return MutationResult(len(rs), k, s, u, score, threshold, "UNVERIFIABLE", "UNPARSEABLE_OUTPUT",
                              f"{u} mutant result(s) could not be read", surv)
    return MutationResult(len(rs), k, s, u, score, threshold, "PASS", None, f"mutation score {score} >= {threshold}", surv)
