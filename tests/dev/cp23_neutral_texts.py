"""CP23 (CP22-05) test SETUP helper, not a production path.

Before checkpoint 23 many routing tests passed ``criteria_texts={}`` meaning "no criterion text adds a need". The
independent review found that an empty map routed every obligation (nothing showed its criteria were current, approved
and needless). Routing now refuses an empty or partial map. Those tests keep their intent with this fixture: every
criterion they route is an APPROVED criterion whose given/when/then is neutral (adds no need). It carries no requirement
version binding, so it is only accepted with a compilation that pins no requirement_versions (the schema-light fixtures
of those tests); a schema-valid compilation (which pins versions) refuses it as unbound (NEED_CRITERION_CURRENT)."""
from __future__ import annotations

from collections.abc import Mapping

NEUTRAL = {"given": "a running service", "when": "a client calls the operation", "then": "it answers as specified"}
# checkpoint 23 Fverify-01 setup: a production binding carries the requirement's kind and statement (a FUNCTIONAL
# requirement whose statement adds no need); routing refuses a binding without them
NEUTRAL_REQUIREMENT = {"kind": "FUNCTIONAL", "statement": "The service answers the operation as specified."}


class NeutralTexts(Mapping):
    """Every criterion id (a non-empty string) -> NEUTRAL. Iterates no ids (no criterion id is design vocabulary).
    ``versions`` ({requirement id: version}): bind each text to its criterion's requirement at that version (the
    production shape), for a schema-valid compilation that pins requirement_versions (NeutralTexts.bound(comp))."""

    def __init__(self, versions=None):
        self.versions = dict(versions or {})

    @classmethod
    def bound(cls, compilation):
        return cls({x["id"]: x["version"] for x in compilation.get("requirement_versions") or ()})

    def __getitem__(self, key):
        if isinstance(key, str) and key.strip():
            rid = key.partition(".")[0]
            # Fverify-01 setup: the production binding also carries the requirement's kind and statement (neutral)
            return dict(NEUTRAL, **({"requirement": {"id": rid, "version": self.versions[rid], **NEUTRAL_REQUIREMENT}}
                                    if rid in self.versions else {}))
        raise KeyError(key)

    def __contains__(self, key):
        return isinstance(key, str) and bool(key.strip())

    def __iter__(self):
        return iter(())

    def __len__(self):
        return 1                                   # given (non-empty): routing reads it as "texts are supplied"


NEUTRAL_TEXTS = NeutralTexts()
