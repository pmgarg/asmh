"""S4.2.1: the release path, one step per call (LLD C15). It proposes the transitions L01 to L17 and nothing else: every state change is the
engine's, every effect on a target an intent. Calling it again after a stop goes on where the records say it stopped."""
from __future__ import annotations

from typing import Mapping

from asmh.release._refuse import not_built
from asmh.release.model import Composition


class ReleasePipeline:
    def create(self, composition: Composition, *, name: str) -> str:
        """Builds, writes the manifest record and the release entity (DRAFT, then L01); the release's id. One composition, one release."""
        not_built("S4.2.1", "release creation")

    def step(self, release_id: str) -> str:
        """The next step the records allow now; the release's state afterwards. A step that waits (a person, an intent, an observation
        window) changes nothing and `waiting` says for what."""
        not_built("S4.2.1", "release step")

    def waiting(self, release_id: str) -> str | None:
        not_built("S4.2.1", "release step")

    def roll_back(self, release_id: str, *, trigger: str, reason: str) -> None:
        """L12 (before DEPLOYED) or L17 (DEPLOYED: its guard wants the open incident). What is restored is the `rollback_to` the
        rollback decision wrote on the release."""
        not_built("S4.2.1", "rollback")

    def abandon(self, release_id: str, *, by: Mapping[str, str]) -> None:
        not_built("S4.2.1", "abandoning a release")
