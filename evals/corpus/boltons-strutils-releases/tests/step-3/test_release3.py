import pytest

from boltons import strutils


def test_max_items():
    hrl = strutils.human_readable_list
    assert hrl(["a", "b", "c", "d"], max_items=2) == "a, b, and 2 more"
    assert hrl(["a", "b", "c", "d"], max_items=1) == "a and 3 more"
    assert hrl(["a", "b", "c"], max_items=3) == "a, b, and c"
    assert hrl(["a", "b", "c", "d"], max_items=2, oxford=False, conjunction="or") == "a, b or 2 more"
    assert hrl(["a", "b", "c", "d"], delimiter=";", max_items=2) == "a; b; and 2 more"
    assert hrl([], max_items=2) == "" and hrl(["a", "b", "c"], max_items=9) == "a, b, and c"
    with pytest.raises(ValueError):
        hrl(["a"], max_items=0)
    with pytest.raises(ValueError):
        hrl([], max_items=0)


def test_parse_distinct():
    assert strutils.parse_int_list("1,1-3") == [1, 2, 3]
    assert strutils.parse_int_list("1-9:2,3-5") == [1, 3, 4, 5, 7, 9]
    assert strutils.parse_int_list("5,2,5") == [2, 5]
