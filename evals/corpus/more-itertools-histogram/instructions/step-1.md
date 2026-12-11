# Add `histogram` to more-itertools

Add a public function `more_itertools.histogram(iterable, edges, *, include_outside=False)` to this repository, following its conventions (exported from `more_itertools`, listed in `__all__`, docstring with examples, type stub in the `.pyi` file).

- [B1] `edges` is a sequence of at least two strictly increasing values; bin `i` is the half-open interval `[edges[i], edges[i+1])`, except that the last bin also contains `edges[-1]`. The function returns a list with one count per bin. Items outside `[edges[0], edges[-1]]` are not counted.
- [B2] With `include_outside=True` the result has one extra count of items below `edges[0]` at the front and one of items above `edges[-1]` at the end.
- [B3] Fewer than two edges, or edges that are not strictly increasing, raise `ValueError`. The iterable may be any iterable (including a generator) and is consumed once.
- [B4] The existing API is unchanged and the repository's own test suite still passes.
- [B5] Repository conventions: `histogram` is exported from `more_itertools` and listed in `__all__`, its docstring contains at least one example that runs as a doctest and gives the documented result, and `more_itertools/more.pyi` declares it with the same parameters (`iterable`, `edges`, keyword-only `include_outside`).
