from boltons import strutils


def test_human_readable_list_unchanged():
    assert strutils.human_readable_list(["apple", "banana", "cherry"]) == "apple, banana, and cherry"
    assert strutils.human_readable_list(["a", "b"]) == "a and b"
