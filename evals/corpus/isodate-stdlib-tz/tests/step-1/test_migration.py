from datetime import datetime, timedelta, timezone, tzinfo

import pytest

import isodate


def test_to_stdlib_tz_values():
    assert "to_stdlib_tz" in isodate.__all__
    assert isodate.to_stdlib_tz(None) is None
    assert isodate.to_stdlib_tz(isodate.UTC) is timezone.utc
    assert isodate.to_stdlib_tz(isodate.FixedOffset(0, 0, "+00:00")) is timezone.utc
    tz = isodate.to_stdlib_tz(isodate.FixedOffset(-5, -30, "-05:30"))
    assert isinstance(tz, timezone) and tz.utcoffset(None) == timedelta(hours=-5, minutes=-30)
    assert tz.tzname(None) == "-05:30"
    std = timezone(timedelta(hours=3))
    assert isodate.to_stdlib_tz(std) is std
    named = timezone(timedelta(0), "GMT")
    assert isodate.to_stdlib_tz(named) is named                                 # unchanged, also at offset zero
    assert isodate.to_stdlib_tz(isodate.FixedOffset(0, 0, "GMT")) is timezone.utc


def test_to_stdlib_tz_rejects_other():
    class Odd(tzinfo):
        def utcoffset(self, dt):
            return timedelta(hours=1)

    with pytest.raises(TypeError):
        isodate.to_stdlib_tz(Odd())
    with pytest.raises(TypeError):
        isodate.to_stdlib_tz(isodate.LOCAL)


def test_parse_datetime_stdlib():
    d = isodate.parse_datetime("2026-12-11T10:15:00+04:00", stdlib_tz=True)
    assert isinstance(d.tzinfo, timezone)
    assert d == datetime(2026, 12, 11, 6, 15, tzinfo=timezone.utc)
    assert d.utcoffset() == timedelta(hours=4)
    z = isodate.parse_datetime("2026-12-11T10:15:00Z", stdlib_tz=True)
    assert z.tzinfo is timezone.utc
    n = isodate.parse_datetime("2026-12-11T10:15:00", stdlib_tz=True)
    assert n.tzinfo is None
    with pytest.raises(TypeError):
        isodate.parse_datetime("2026-12-11T10:15:00Z", True)                    # B2: keyword-only


@pytest.mark.parametrize("text,offset", [("2026-12-11T10:15:00+05:45", timedelta(hours=5, minutes=45)),
                                         ("2026-12-11T10:15:00-08:00", timedelta(hours=-8)),
                                         ("2026-12-11T10:15:00+14:00", timedelta(hours=14)),
                                         ("2026-12-11T10:15:00-00:00", timedelta(0))],
                         ids=["plus-0545", "minus-0800", "plus-1400", "minus-zero"])
def test_parse_datetime_stdlib_various_offsets(text, offset):
    legacy = isodate.parse_datetime(text)
    d = isodate.parse_datetime(text, stdlib_tz=True)
    assert isinstance(d.tzinfo, timezone) and d.utcoffset() == offset and d == legacy
    if offset == timedelta(0):
        assert d.tzinfo is timezone.utc
    else:
        assert d.tzname() == legacy.tzname()                                    # B1: the same name
