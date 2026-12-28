import pytest

from boltons import strutils


def test_stepped_ranges():
    assert strutils.parse_int_list("1-9:2") == [1, 3, 5, 7, 9]
    assert strutils.parse_int_list("9-1:4") == [1, 5, 9]
    assert strutils.parse_int_list("1-10:3,20") == [1, 4, 7, 10, 20]
    assert strutils.parse_int_list("10-1:4") == [1, 5, 9]                    # from the lower limit, also when reversed


def test_custom_step_delim():
    assert strutils.parse_int_list("1-5/2", step_delim="/") == [1, 3, 5]


@pytest.mark.parametrize("text", ["1-9:0", "1-9:-2", "1-9:x"], ids=["zero", "negative", "word"])
def test_bad_step(text):
    # The same range with a valid step parses, so the ValueError is caused by the step value (B1), not by the
    # range syntax being unsupported.
    assert strutils.parse_int_list(text.rsplit(":", 1)[0] + ":2") == [1, 3, 5, 7, 9]
    with pytest.raises(ValueError):
        strutils.parse_int_list(text)
