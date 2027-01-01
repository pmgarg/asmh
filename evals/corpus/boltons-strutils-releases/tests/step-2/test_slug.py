import pytest

from boltons import strutils


def test_max_len_cuts_at_delimiter():
    assert strutils.slugify("First post! Hi there", max_len=12) == "first_post"
    assert strutils.slugify("First post! Hi there", max_len=10) == "first_post"
    assert strutils.slugify("First post! Hi there", max_len=9) == "first"
    assert strutils.slugify("short", max_len=50) == "short"


def test_long_first_word_and_custom_delim():
    assert strutils.slugify("Supercalifragilistic word", max_len=5) == "super"
    assert strutils.slugify("a b c d", delim="--", max_len=5) == "a--b"
    assert strutils.slugify("a b c d", delim="--", max_len=3) == "a"          # no half delimiter at the end
    assert strutils.slugify("one two three", delim="X", max_len=9) == "onextwo"      # the delimiter is lowered too


def test_ascii_bytes():
    assert strutils.slugify("Kurt Gödel's pretty cool", ascii=True, max_len=12) == b"kurt_goedel"
    assert strutils.slugify("one two three", delim="-", ascii=True, max_len=9) == b"one-two"
    assert strutils.slugify("Gödel", ascii=True, max_len=3) == b"goe"


def test_bad_max_len():
    with pytest.raises(ValueError):
        strutils.slugify("x", max_len=0)
    with pytest.raises(ValueError):
        strutils.slugify("x", max_len=-3)
