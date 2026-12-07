"""The plaintexts and passwords every cell of the matrix is run with.

Non-ASCII text is written with escapes, so this file means the same bytes in
every editor. Every value must be NFC: Java Jasypt normalizes passwords to NFC
while the family uses the bytes as given, so a non-NFC password would test
Unicode normalization instead of encryption.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Value:
    id: str
    text: str
    why: str

    @property
    def is_ascii(self) -> bool:
        return self.text.isascii()


PLAINTEXTS: tuple[Value, ...] = (
    Value("ascii", "hello", "the plain case"),
    Value(
        "punctuation",
        "p@$$w0rd!#%^&*()_+=[]{}|;:'\",.<>/?`~ \\ end",
        "quotes, spaces, '=', backslash and shell metacharacters must survive the argument list",
    ),
    Value("long-200", "0123456789" * 20, "200 characters: several cipher blocks"),
    Value(
        "non-ascii",
        "Selamat pagi, naïve café ☕ こんにちは \U0001f980",
        "Latin-1 letters, a BMP symbol, Japanese and an emoji outside the BMP",
    ),
    Value("zero", "0", "a single '0', which PHPCrypt 1.0.0 treated as empty"),
)

PASSWORDS: tuple[Value, ...] = (
    Value("ascii", "compat-matrix-2026", "an ASCII password"),
    Value(
        "non-ascii",
        "pässwörd-日本語-\U0001f511",
        "Latin-1 letters, Japanese and an emoji; already NFC",
    ),
)

# Used by the transport probes (see matrix.probe_transport), never in a cell.
PROBE_PASSWORD = PASSWORDS[1].text
PROBE_TEXT = PLAINTEXTS[3].text


def _check() -> None:
    for value in PLAINTEXTS + PASSWORDS:
        if not unicodedata.is_normalized("NFC", value.text):
            raise AssertionError(f"input {value.id!r} is not NFC")
        if value.text != value.text.strip() or value.text.startswith("-"):
            # A leading '-' reads as an option; edge whitespace is trimmed by
            # some file commands. Neither is what the matrix is about.
            raise AssertionError(f"input {value.id!r} starts or ends with a character the CLIs treat specially")
    ids = [v.id for v in PLAINTEXTS] + [v.id for v in PASSWORDS]
    if len(set(v.id for v in PLAINTEXTS)) != len(PLAINTEXTS) or len(set(v.id for v in PASSWORDS)) != len(PASSWORDS):
        raise AssertionError(f"duplicate input ids: {ids}")


_check()


def select(values: tuple[Value, ...], ids: list[str] | None) -> tuple[Value, ...]:
    if not ids:
        return values
    known = {v.id: v for v in values}
    unknown = [i for i in ids if i not in known]
    if unknown:
        raise ValueError(f"unknown input id(s) {unknown}; known: {sorted(known)}")
    return tuple(known[i] for i in ids)
