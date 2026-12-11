import more_itertools as mi


def test_existing_functions_unchanged():
    assert list(mi.chunked([1, 2, 3, 4, 5], 2)) == [[1, 2], [3, 4], [5]]
    assert list(mi.windowed([1, 2, 3], 2)) == [(1, 2), (2, 3)]
    assert mi.first([], default="x") == "x"
