import pytest

import more_itertools as mi


def test_basic_bins():
    assert mi.histogram([1, 2, 2, 3, 9], [0, 2, 4]) == [1, 3]
    assert mi.histogram([0, 4, 2], [0, 2, 4]) == [1, 2]          # last bin closed
    assert mi.histogram([], [0, 1]) == [0]


def test_outside_counts():
    assert mi.histogram([-1, 1, 5, 7], [0, 2, 4], include_outside=True) == [1, 1, 0, 2]
    assert mi.histogram([-5, 10], [0, 1, 2]) == [0, 0]


@pytest.mark.parametrize("edges", [[1], [], [0, 0], [3, 2, 5]], ids=["one", "none", "equal", "decreasing"])
def test_bad_edges(edges):
    with pytest.raises(ValueError):
        mi.histogram([1], edges)


def test_generator_consumed_once_and_floats():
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
