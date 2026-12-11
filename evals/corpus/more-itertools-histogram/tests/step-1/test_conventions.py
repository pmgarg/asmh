"""B5: objective convention checks (not formatting-specific): runnable docstring examples and a matching stub."""
import ast
import doctest
import pathlib

import more_itertools


def test_docstring_examples_run():
    tests = doctest.DocTestFinder().find(more_itertools.histogram, "histogram", globs={"histogram": more_itertools.histogram})
    examples = [e for t in tests for e in t.examples]
    assert examples, "histogram docstring has no doctest example"
    runner = doctest.DocTestRunner(optionflags=doctest.NORMALIZE_WHITESPACE)
    for t in tests:
        runner.run(t)
    assert runner.failures == 0


def test_stub_declares_same_parameters():
    stub = pathlib.Path(more_itertools.__file__).with_name("more.pyi")
    tree = ast.parse(stub.read_text(encoding="utf-8"))
    defs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "histogram"]
    assert len(defs) == 1, "histogram must be declared once in more.pyi"
    a = defs[0].args
    assert [x.arg for x in a.posonlyargs + a.args] == ["iterable", "edges"]
    assert [x.arg for x in a.kwonlyargs] == ["include_outside"] and a.vararg is None and a.kwarg is None
