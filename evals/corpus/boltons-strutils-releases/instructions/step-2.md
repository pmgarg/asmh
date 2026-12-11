# Release 2: bounded slugs

Keep release 1. Extend `boltons.strutils.slugify` with a keyword argument `max_len=None`.

- [B3] With `max_len`, the slug is at most `max_len` characters long and is cut at a delimiter, so that it never ends with a partial word or with the delimiter; if the first word alone is longer than `max_len`, it is cut to `max_len` characters. A `max_len` below 1 raises `ValueError`. This also works with a custom `delim` and with `ascii=True` (which returns bytes).
- [B4] Without `max_len`, `slugify` behaves exactly as before.
