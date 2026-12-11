import about


def test_about_kept():
    assert about.describe() == f"{about.NAME} {about.VERSION}" and about.NAME == "ratelimit"
