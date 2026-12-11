from boltons import strutils


def test_existing_parse():
    assert strutils.parse_int_list("1,3,5-8,10-11,15") == [1, 3, 5, 6, 7, 8, 10, 11, 15]
    assert strutils.parse_int_list("8-5") == [5, 6, 7, 8]
    assert strutils.parse_int_list(" 1, 3 ,5-8,") == [1, 3, 5, 6, 7, 8]


def test_repetition_preserved_until_release_3():
    # B2 (release 1): order and repetition of results are kept exactly as before. Release 3 replaces this with B6
    # (each integer once); the task declares this oracle superseded at step 3, so it is not replayed there.
    assert strutils.parse_int_list("1,1-3") == [1, 1, 2, 3]
    assert strutils.parse_int_list("5,2,5") == [2, 5, 5]
