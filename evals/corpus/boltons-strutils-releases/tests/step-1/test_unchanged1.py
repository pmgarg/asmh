from boltons import strutils


def test_existing_parse():
    assert strutils.parse_int_list("1,3,5-8,10-11,15") == [1, 3, 5, 6, 7, 8, 10, 11, 15]
    assert strutils.parse_int_list("8-5") == [5, 6, 7, 8]
    assert strutils.parse_int_list(" 1, 3 ,5-8,") == [1, 3, 5, 6, 7, 8]
