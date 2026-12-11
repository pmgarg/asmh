import about


def test_about_kept():
    # B0: the existing module keeps working *unchanged*: the original name and version.
    assert about.NAME == "ratelimit" and about.VERSION == "0.1.0"
    assert about.describe() == "ratelimit 0.1.0"
