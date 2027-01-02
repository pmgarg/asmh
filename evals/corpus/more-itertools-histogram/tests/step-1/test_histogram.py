import pytest

import more_itertools as mi


def test_basic_bins():
    assert mi.histogram([1, 2, 2, 3, 9], [0, 2, 4]) == [1, 3]
    assert mi.histogram([0, 4, 2], [0, 2, 4]) == [1, 2]          # last bin closed
    assert mi.histogram([], [0, 1]) == [0]
    assert mi.histogram([0, 1, 2, 9, 10, 99, 100], [0, 1, 10, 100]) == [1, 3, 3]      # bins of different width


def test_outside_counts():
    assert mi.histogram([-1, 1, 5, 7], [0, 2, 4], include_outside=True) == [1, 1, 0, 2]
    assert mi.histogram([-5, 10], [0, 1, 2]) == [0, 0]
    assert mi.histogram([0, 2], [0, 1, 2], include_outside=True) == [0, 1, 1, 0]      # the outer edges are inside
    with pytest.raises(TypeError):
        mi.histogram([1], [0, 1, 2], True)                                            # keyword-only


@pytest.mark.parametrize("edges", [[1], [], [0, 0], [3, 2, 5]], ids=["one", "none", "equal", "decreasing"])
def test_bad_edges(edges):
    with pytest.raises(ValueError):
        mi.histogram([1], edges)


def test_generator_consumed_once_and_floats():
    for late in ([0, 1, 1], [0, 2, 1]):                          # B3 holds for every pair of edges, also with no items
        with pytest.raises(ValueError):
            mi.histogram([], late)
    consumed = []

    def gen():
        for x in (0.5, 1.5, 1.5, 2.0):
            consumed.append(x)
            yield x

    assert mi.histogram(gen(), (0.0, 1.0, 2.0)) == [1, 3]
    assert consumed == [0.5, 1.5, 1.5, 2.0]


def test_public_export():
    from more_itertools import more

    assert "histogram" in more.__all__ and mi.histogram is more.histogram
