import about


def test_about_kept():
    # B0: the existing module keeps working *unchanged*: the original name and version, not merely a
    # self-consistent describe().
    assert about.NAME == "expenses" and about.VERSION == "0.1.0"
    assert about.describe() == "expenses 0.1.0"
