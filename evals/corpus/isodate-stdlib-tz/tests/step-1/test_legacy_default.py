from datetime import timedelta

import isodate


def test_default_keeps_legacy_classes():
    d = isodate.parse_datetime("2026-12-11T10:15:00+04:00")
    assert isinstance(d.tzinfo, isodate.FixedOffset) and d.utcoffset() == timedelta(hours=4)
    assert isodate.parse_datetime("2026-12-11T10:15:00Z").tzinfo is isodate.UTC
