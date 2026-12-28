"""Which licence a text is, and whether a text is there for a licence (S4.5.4; FR-AD-05). Only what the text itself shows; no word of anybody about it.

* `licence_of_text`: the licence whose whole standard text this is, word for word, without the copyright lines, the numbers of a list and the name
  of the holder. One more sentence, such as "not for commercial use", makes it another text, and nobody knows its licence.
* `has_text`: whether the texts of a work hold the licence text a licence asks to be delivered: a pointer such as "see the web page", a list
  of authors, an empty file or the text of another licence is none."""
from __future__ import annotations

import re
from hashlib import sha256
from typing import Iterable

NAMED = re.compile(r"(?:^|/)[^/]*(?:licen[cs]e|copying|unlicense)[^/]*$|(?:^|/)licen[cs]es/", re.I)        # the file of a licence text
LEAST = 50                                     # words: the shortest usual licence texts (WTFPL, ISC) have more; a pointer to a text has fewer
# sha256 (16 digits) of the plain words of the standard texts
_STANDARD = {"0cf21bdfd1964a97": "MIT", "f71171bb526ca265": "BSD-3-Clause", "986c3c3199a93b91": "BSD-2-Clause", "9e1ee7e2e4887871": "Apache-2.0",
             "be6fa2ea13e5b7d7": "Apache-2.0", "3258fec074167b75": "Apache-2.0", "5d5870d625a470c0": "Apache-2.0"}       # with and without its last pages
# a phrase that every text of these licences holds
_PHRASE = {"MIT": "permission is hereby granted free of charge", "MIT-0": "permission is hereby granted free of charge",
           "BSD-2-Clause": "redistribution and use in source and binary forms", "BSD-3-Clause": "redistribution and use in source and binary forms",
           "Apache-2.0": "terms and conditions for use reproduction and distribution", "ISC": "permission to use copy modify and or distribute this software",
           "PSF-2.0": "python software foundation license", "Python-2.0": "python software foundation license", "BSL-1.0": "boost software license",
           "MPL-2.0": "mozilla public license", "Zlib": "as is without any express or implied warranty"}
_TITLE = re.compile(r"(?mi)^\W*(?:copyright\b(?! (?:holder|notice|owner)).*|all rights reserved\W*|(?:the )?(?:mit|bsd|isc)\b.{0,40}licen[cs]e.{0,12})$")
_HOLDER = re.compile(r"neither the name of .{1,80}? nor the names of (?:its|other|the) ")


def words(text: str) -> str:
    return " ".join(re.findall(r"[^\W_]+", text)).lower()


def _plain(text: str) -> str:
    said = " ".join(w for w in words(_TITLE.sub("", text)).replace("https", "http").split() if not re.fullmatch(r"\d", w))
    return _HOLDER.sub("neither the name of the holder nor the names of its ", said).replace("copyright owner or contributors", "copyright holder or contributors")


def licence_of_text(text: str) -> str | None:
    return _STANDARD.get(sha256(_plain(text).encode()).hexdigest()[:16])


def holds_phrase(text: str, licence: str) -> bool:
    return licence in _PHRASE and _PHRASE[licence] in words(text)


def has_text(texts: Iterable[tuple[str, str]], licence: str) -> bool:
    phrase = _PHRASE.get(licence)
    return any(len(plain.split()) >= LEAST and (phrase is None or phrase in plain) for name, text in texts if NAMED.search(name) for plain in [words(text)])


__all__ = ["NAMED", "has_text", "holds_phrase", "licence_of_text", "words"]
