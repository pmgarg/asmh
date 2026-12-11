import pytest

from mdtable import parse


def test_basic_table():
    t = "| Name | Qty |\n|------|----:|\n| apple | 3 |\n| pear |10|\n"
    assert parse(t) == [{"Name": "apple", "Qty": "3"}, {"Name": "pear", "Qty": "10"}]


def test_optional_outer_pipes_and_alignment():
    t = "a | b | c\n:-- | :-: | --:\n1 | 2 | 3"
    assert parse(t) == [{"a": "1", "b": "2", "c": "3"}]


def test_escaped_pipe_padding_and_extra_cells():
    t = "| x | y |\n|---|---|\n| a \\| b | c |\n| only |\n| 1 | 2 | 3 |"
    assert parse(t) == [{"x": "a | b", "y": "c"}, {"x": "only", "y": ""}, {"x": "1", "y": "2"}]


def test_blank_lines_and_header_only():
    assert parse("\n\n| h |\n|---|\n\n") == []


@pytest.mark.parametrize("text", ["", "| a |", "| a |\n| b |", "| a | b |\n|---|", "| a |\n|-x-|"],
                         ids=["empty", "one-line", "no-delimiter", "count-mismatch", "bad-delimiter"])
def test_not_a_table(text):
    with pytest.raises(ValueError):
        parse(text)
