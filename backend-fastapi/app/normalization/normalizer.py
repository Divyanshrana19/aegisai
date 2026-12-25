from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

DEFAULT_BASE64_MIN_CHARS = 12
DEFAULT_BASE64_MAX_DECODED_BYTES = 4096

BASE64_TOKEN = re.compile(
    r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=_-])"
)

HOMOGLYPHS: dict[str, str] = {
    "\u0410": "A", "\u0430": "a",  # Cyrillic А/а
    "\u0412": "B", "\u0432": "b",  # Cyrillic В/в
    "\u0421": "C", "\u0441": "c",  # Cyrillic С/с
    "\u0415": "E", "\u0435": "e",  # Cyrillic Е/е
    "\u041D": "H", "\u043D": "h",  # Cyrillic Н/н
    "\u0406": "I", "\u0456": "i",  # Cyrillic І/і
    "\u0408": "J", "\u0458": "j",  # Cyrillic Ј/ј
    "\u041A": "K", "\u043A": "k",  # Cyrillic К/к
    "\u041C": "M", "\u043C": "m",  # Cyrillic М/м
    "\u041E": "O", "\u043E": "o",  # Cyrillic О/о
    "\u0420": "P", "\u0440": "p",  # Cyrillic Р/р
    "\u0405": "S", "\u0455": "s",  # Cyrillic Ѕ/ѕ
    "\u0422": "T", "\u0442": "t",  # Cyrillic Т/т
    "\u0425": "X", "\u0445": "x",  # Cyrillic Х/х
    "\u0423": "Y", "\u0443": "y",  # Cyrillic У/у
    "\u0417": "3",                 # Cyrillic З
    "\u0391": "A", "\u0392": "B",  # Greek Α, Β
    "\u0395": "E", "\u0396": "Z",  # Greek Ε, Ζ
    "\u0397": "H", "\u0399": "I",  # Greek Η, Ι
    "\u039A": "K", "\u039C": "M",  # Greek Κ, Μ
    "\u039D": "N", "\u039F": "O",  # Greek Ν, Ο
    "\u03A1": "P", "\u03A4": "T",  # Greek Ρ, Τ
    "\u03A5": "Y", "\u03A7": "X",  # Greek Υ, Χ
    "\u03BF": "o",                 # Greek ο
}

LEETSPEAK: dict[str, str] = {
    "0": "O",
    "1": "I",
    "3": "E",
    "4": "A",
    "5": "S",
    "7": "T",
    "@": "A",
    "$": "S",
    "!": "I",
}

ZERO_WIDTH_CHARS = frozenset({"\u200B", "\u200C", "\u200D", "\uFEFF", "\u00AD", "\u2060"})
UNICODE_SPACES = frozenset({
    "\u00A0", "\u2000", "\u2001", "\u2002", "\u2003", "\u2007",
    "\u2008", "\u2009", "\u200A", "\u202F", "\u205F", "\u3000",
})
UNICODE_DASHES = frozenset({"\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212"})


@dataclass(frozen=True)
class NormalizationConfig:
    enable_homoglyphs: bool = True
    enable_zero_width_strip: bool = True
    enable_spacing_collapse: bool = True
    enable_leetspeak: bool = True
    enable_base64: bool = True
    base64_min_chars: int = DEFAULT_BASE64_MIN_CHARS
    base64_max_decoded_bytes: int = DEFAULT_BASE64_MAX_DECODED_BYTES

    @classmethod
    def full(cls) -> NormalizationConfig:
        return cls()

    @classmethod
    def disabled(cls) -> NormalizationConfig:
        return cls(
            enable_homoglyphs=False,
            enable_zero_width_strip=False,
            enable_spacing_collapse=False,
            enable_leetspeak=False,
            enable_base64=False,
        )


@dataclass(frozen=True)
class MappedView:
    text: str
    original_starts: list[int]
    original_ends: list[int]
    applied_transforms: list[str]

    def to_original_start(self, norm_start: int) -> int:
        if not self.original_starts or norm_start < 0 or norm_start >= len(self.original_starts):
            return -1
        return self.original_starts[norm_start]

    def to_original_end(self, norm_end_exclusive: int) -> int:
        idx = norm_end_exclusive - 1
        if not self.original_ends or idx < 0 or idx >= len(self.original_ends):
            return -1
        return self.original_ends[idx]

    def evidence_between(self, norm_start: int, norm_end_exclusive: int) -> str:
        tags: list[str] = []
        hi = min(norm_end_exclusive, len(self.applied_transforms))
        lo = max(0, norm_start)
        for i in range(lo, hi):
            t = self.applied_transforms[i]
            if t:
                for part in t.split(","):
                    if part and part not in tags:
                        tags.append(part)
        return ",".join(tags)


@dataclass(frozen=True)
class Base64Candidate:
    original_start: int
    original_end: int
    decoded_text: str


@dataclass(frozen=True)
class NormalizedText:
    original: str
    primary_view: MappedView
    leetspeak_view: MappedView
    base64_candidates: list[Base64Candidate]
    spacing_collapse_enabled: bool


class TextNormalizer:
    """Bounded, deterministic obfuscation normaliser preserving original source offsets."""

    def normalize(self, text: str | None, config: NormalizationConfig) -> NormalizedText:
        safe_input = "" if text is None else text
        primary = self._build_primary_view(safe_input, config)
        leetspeak = self._build_leetspeak_view(primary) if config.enable_leetspeak else primary
        b64 = (
            self._extract_base64_candidates(
                safe_input, config.base64_min_chars, config.base64_max_decoded_bytes
            )
            if config.enable_base64
            else []
        )
        return NormalizedText(
            original=safe_input,
            primary_view=primary,
            leetspeak_view=leetspeak,
            base64_candidates=b64,
            spacing_collapse_enabled=config.enable_spacing_collapse,
        )

    def _build_primary_view(self, text: str, config: NormalizationConfig) -> MappedView:
        chars: list[str] = []
        starts: list[int] = []
        ends: list[int] = []
        tags: list[str] = []
        dropped_zw = False
        pending_zw_start = -1

        for i, ch in enumerate(text):
            if config.enable_zero_width_strip and ch in ZERO_WIDTH_CHARS:
                if not dropped_zw:
                    pending_zw_start = i
                    dropped_zw = True
                continue

            mapped = ch
            tag = ""

            if config.enable_homoglyphs:
                if "\uFF01" <= ch <= "\uFF5E":
                    mapped = chr(ord(ch) - 0xFEE0)
                    tag = "HOMOGLYPH"
                elif ch in HOMOGLYPHS:
                    mapped = HOMOGLYPHS[ch]
                    tag = "HOMOGLYPH"

            if config.enable_spacing_collapse:
                if mapped in UNICODE_DASHES:
                    mapped = "-"
                    tag = _combine_tag(tag, "UNICODE_SPACE_OR_DASH")
                elif mapped in UNICODE_SPACES:
                    mapped = " "
                    tag = _combine_tag(tag, "UNICODE_SPACE_OR_DASH")

            if dropped_zw:
                tag = _combine_tag(tag, "ZERO_WIDTH_STRIPPED")
                if chars and not ch.isspace() and ends[-1] == pending_zw_start:
                    ends[-1] = i
                dropped_zw = False
                pending_zw_start = -1

            chars.append(mapped)
            starts.append(i)
            ends.append(i + 1)
            tags.append(tag)

        if dropped_zw and chars:
            ends[-1] = len(text)
            tags[-1] = _combine_tag(tags[-1], "ZERO_WIDTH_STRIPPED")

        return MappedView("".join(chars), starts, ends, tags)

    def _build_leetspeak_view(self, primary: MappedView) -> MappedView:
        chars: list[str] = []
        tags: list[str] = []
        for i, ch in enumerate(primary.text):
            sub = LEETSPEAK.get(ch)
            if sub is not None:
                chars.append(sub)
                tags.append(_combine_tag(primary.applied_transforms[i], "LEETSPEAK"))
            else:
                chars.append(ch)
                tags.append(primary.applied_transforms[i])
        return MappedView(
            "".join(chars),
            list(primary.original_starts),
            list(primary.original_ends),
            tags,
        )

    def _extract_base64_candidates(
        self, original: str, min_chars: int, max_decoded_bytes: int
    ) -> list[Base64Candidate]:
        results: list[Base64Candidate] = []
        for match in BASE64_TOKEN.finditer(original):
            candidate = match.group(1)
            if len(candidate) < min_chars:
                continue
            approx_bytes = (len(candidate) // 4) * 3
            if approx_bytes > max_decoded_bytes + 3:
                continue
            if len(candidate) % 4 != 0:
                continue
            if candidate.isascii() and candidate.isalpha() and candidate.islower():
                continue
            try:
                decoded = base64.b64decode(candidate, validate=True)
            except (ValueError, binascii.Error):
                continue
            if not decoded or len(decoded) > max_decoded_bytes:
                continue
            decoded_text = _decode_printable_utf8(decoded)
            if not decoded_text or not decoded_text.strip():
                continue
            results.append(Base64Candidate(match.start(1), match.end(1), decoded_text))
        return results


def _decode_printable_utf8(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    printable = sum(1 for c in text if (0x20 <= ord(c) <= 0x7E) or c in "\n\r\t")
    if (printable / len(text)) < 0.90:
        return None
    return text


def _combine_tag(existing: str, addition: str) -> str:
    if not existing:
        return addition
    if addition in existing.split(","):
        return existing
    return f"{existing},{addition}"
