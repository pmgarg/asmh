"""An operation of the release path that is not built yet says so by its story's name and does nothing."""
from __future__ import annotations

from typing import NoReturn

from asmh.core.api import Unavailable


def not_built(story: str, what: str) -> NoReturn:
    raise Unavailable(f"C15 {what}: {story} is not built yet", story=story)
