"""Text normalization for PromptShield AI.

Attackers hide instructions behind zero-width characters, Unicode
homoglyphs (for example a Cyrillic "o" that looks like a Latin "o"),
full-width characters, and leetspeak.  Detectors therefore run on a
normalized view of the text, while an index map keeps every normalized
character traceable back to its position in the original string so that
evidence spans can be reported against what the user actually sent.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

from .redact import make_snippet

# Characters that render invisibly and are commonly used to split up
# keywords so naive substring filters miss them.
ZERO_WIDTH_CHARS = frozenset(
    "\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u061c\u180e"
)

# Look-alike letters from Cyrillic and Greek scripts mapped to the Latin
# letter they imitate.  Only unambiguous visual confusables are listed.
HOMOGLYPH_MAP = {
    # Cyrillic
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u043c": "m",
    "\u0442": "t", "\u0432": "b", "\u043a": "k", "\u043d": "h",
    "\u0410": "a", "\u0415": "e", "\u041e": "o", "\u0420": "p",
    "\u0421": "c", "\u0425": "x", "\u0423": "y", "\u0406": "i",
    "\u0408": "j", "\u0405": "s", "\u041c": "m", "\u0422": "t",
    "\u0412": "b", "\u041a": "k", "\u041d": "h",
    # Greek
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03bd": "v", "\u03ba": "k", "\u03b9": "i",
    "\u03c7": "x", "\u0391": "a", "\u0395": "e", "\u039f": "o",
    "\u03a1": "p", "\u03a4": "t", "\u0392": "b", "\u0397": "h",
    "\u039a": "k", "\u039c": "m", "\u039d": "n", "\u03a7": "x",
    "\u0396": "z",
}

# Leetspeak substitutions applied for a second detection pass.  The map
# is one-to-one, so character positions are preserved exactly.
LEET_MAP = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
    "7": "t", "@": "a", "$": "s", "!": "i",
}


@dataclass(frozen=True)
class NormalizedText:
    """Normalized text plus a map back to original character offsets."""

    text: str
    index_map: tuple[int, ...]
    original: str
    zero_width_count: int = 0
    homoglyph_count: int = 0

    def original_span(self, start: int, end: int) -> tuple[int, int]:
        """Map a ``[start, end)`` span in normalized text to the original."""
        if not self.index_map or start >= len(self.index_map):
            return (len(self.original), len(self.original))
        start = max(0, start)
        end = min(end, len(self.index_map))
        if end <= start:
            pos = self.index_map[start]
            return (pos, pos)
        return (self.index_map[start], self.index_map[end - 1] + 1)

    def evidence(self, start: int, end: int, context: int = 40) -> str:
        """Return an original-text snippet around a normalized span."""
        o_start, o_end = self.original_span(start, end)
        return make_snippet(self.original, o_start, o_end, context)


def normalize_text(original: str) -> NormalizedText:
    """Normalize ``original`` for detection.

    Steps, in order: strip zero-width characters, map homoglyphs to
    Latin, apply Unicode NFKC (which folds full-width and compatibility
    characters), case-fold, then collapse runs of whitespace to a single
    space.  Every emitted character records the index of the original
    character it came from.
    """
    chars: list[str] = []
    index_map: list[int] = []
    zero_width_count = 0
    homoglyph_count = 0

    for idx, ch in enumerate(original):
        if ch in ZERO_WIDTH_CHARS:
            zero_width_count += 1
            continue
        if ch in HOMOGLYPH_MAP:
            homoglyph_count += 1
            ch = HOMOGLYPH_MAP[ch]
        # NFKC may expand one character into several (e.g. a ligature);
        # each produced character maps back to the same original index.
        for folded in unicodedata.normalize("NFKC", ch).casefold():
            if folded in ZERO_WIDTH_CHARS:
                zero_width_count += 1
                continue
            chars.append(folded)
            index_map.append(idx)

    # Collapse whitespace runs, keeping the map aligned.
    collapsed: list[str] = []
    collapsed_map: list[int] = []
    previous_was_space = False
    for ch, idx in zip(chars, index_map):
        if ch.isspace():
            if previous_was_space:
                continue
            collapsed.append(" ")
            collapsed_map.append(idx)
            previous_was_space = True
        else:
            collapsed.append(ch)
            collapsed_map.append(idx)
            previous_was_space = False

    return NormalizedText(
        text="".join(collapsed),
        index_map=tuple(collapsed_map),
        original=original,
        zero_width_count=zero_width_count,
        homoglyph_count=homoglyph_count,
    )


def leet_normalize(normalized: str) -> str:
    """Return a leetspeak-decoded copy; positions are preserved 1:1."""
    return "".join(LEET_MAP.get(ch, ch) for ch in normalized)
