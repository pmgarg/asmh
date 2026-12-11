# Migration path from isodate's legacy time zones

isodate returns its own legacy `tzinfo` classes (`isodate.UTC`, `isodate.FixedOffset`). Applications are moving to the standard library's `datetime.timezone`. Add a migration path without breaking existing users.

- [B1] Add `isodate.to_stdlib_tz(tz)`, exported from `isodate` (in `__all__`): `None` returns `None`; `isodate.UTC` and every zero-offset `FixedOffset` return `datetime.timezone.utc`; any other `FixedOffset` returns `datetime.timezone` with the same offset and the same name; a `datetime.timezone` is returned unchanged; any other `tzinfo` raises `TypeError`.
- [B2] `isodate.parse_datetime` gains a keyword-only argument `stdlib_tz=False`. When true, an aware result carries the migrated `datetime.timezone` (same instant, same offset); naive results stay naive.
- [B3] Default behaviour is unchanged: without `stdlib_tz` results keep the legacy classes, and the repository's own test suite still passes.
