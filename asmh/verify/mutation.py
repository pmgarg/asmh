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
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Iterable, Mapping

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


def generate_mutants(files: Mapping[str, str], max_mutants: int = MAX_MUTANTS) -> list[Mutant]:
    """Deterministic first-order mutants of the non-test Python files (path -> source). A file that does not parse, or one that
    Python cannot write back (nested too deep, a number of thousands of digits), has no site."""
    if type(max_mutants) is not int or max_mutants < 1:
        raise ValueError("max_mutants must be a positive integer")
    all_sites = []
    for path in sorted(files):
        if not path.endswith(".py") or is_test_file(path):
            continue
        try:
            tree = ast.parse(files[path])
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue                                      # level 1 (clean rebuild) reports it
        if (plain := _written(tree)) is None:
            continue
        nodes = list(ast.walk(tree))
        for idx, op, desc in _sites(tree):
            all_sites.append((path, tree, plain, idx, op, desc, getattr(nodes[idx], "lineno", 0)))
    if len(all_sites) > max_mutants:
        step = len(all_sites) / max_mutants
        all_sites = [all_sites[int(k * step)] for k in range(max_mutants)]
    out = []
    for n, (path, tree, plain, idx, op, desc, line) in enumerate(all_sites):
        src = ast.unparse(_apply(tree, idx))
        if src == plain:
            continue
        out.append(Mutant(f"M{n:03d}", path, line, op, desc, src + "\n"))
    return out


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
