from boltons import strutils


def test_slugify_unchanged():
    assert strutils.slugify("First post! Hi!!!!~1    ") == "first_post_hi_1"
    assert strutils.slugify("A B", delim="-", lower=False) == "A-B"
