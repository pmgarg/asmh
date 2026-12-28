import pytest

from mdtable import parse


def test_basic_table():
    t = "| Name | Qty |\n|------|----:|\n| apple | 3 |\n| pear |10|\n"
    assert parse(t) == [{"Name": "apple", "Qty": "3"}, {"Name": "pear", "Qty": "10"}]


def test_optional_outer_pipes_and_alignment():
    t = "a | b | c\n:-- | :-: | --:\n1 | 2 | 3"
    assert parse(t) == [{"a": "1", "b": "2", "c": "3"}]
    assert parse("| a | b\n---|---|\n1 | 2 |\n| 3 | 4") == [{"a": "1", "b": "2"}, {"a": "3", "b": "4"}]
    assert parse("| a | b | c |\n|---|---|---|\n| 1 |  | 3 |\n|  | 2 | 3 |") == \
        [{"a": "1", "b": "", "c": "3"}, {"a": "", "b": "2", "c": "3"}]      # an empty cell keeps its place


def test_escaped_pipe_padding_and_extra_cells():
    t = "| x | y |\n|---|---|\n| a \\| b | c |\n| only |\n| 1 | 2 | 3 |"
    assert parse(t) == [{"x": "a | b", "y": "c"}, {"x": "only", "y": ""}, {"x": "1", "y": "2"}]
    # in a header, at the end of a line without an outer pipe, and beside other backslashes
    assert parse("a \\| b | c\n---|---\n1 | 2 \\|\n3 | x\\y") == [{"a | b": "1", "c": "2 |"}, {"a | b": "3", "c": "x\\y"}]


def test_blank_lines_and_header_only():
    assert parse("\n\n| h |\n|---|\n\n") == []
    assert parse("  \n\t\n| h |\n|---|\n| 1 |\n  \n\n") == [{"h": "1"}]
    for delimiter in (":", "::", "-:-", "- -", "---|---"):              # no valid delimiter row for one column
        with pytest.raises(ValueError):
            parse("| h |\n| " + delimiter + " |\n| 1 |")


@pytest.mark.parametrize("text", ["", "| a |", "| a |\n| b |", "| a | b |\n|---|", "| a |\n|-x-|"],
                         ids=["empty", "one-line", "no-delimiter", "count-mismatch", "bad-delimiter"])
def test_not_a_table(text):
    with pytest.raises(ValueError):
        parse(text)
