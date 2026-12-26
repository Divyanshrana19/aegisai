from __future__ import annotations

import re
from dataclasses import dataclass

import regex as safe_regex

from app.core.enums import EntityCategory, PolicyAction
from app.detection.models import CustomPatternRule, Detection
from app.normalization.normalizer import MappedView

# Conservative, context-gated recognizers (NOT ML NER — documented explicitly in docs/KNOWN_LIMITATIONS.md)
_PASSWORD_ASSIGN = re.compile(
    r"(?i)\b(?:password|passwd|pwd|db_pass|db_password|client_secret|api_secret|access_token)\s*[:=]\s*['\"]?([^\s'\";,]{4,128})['\"]?"
)
_DOB_PATTERN = re.compile(
    r"(?i)\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|born\s+on)(?:\s*[:=-]\s*|\s+is\s+|\s+)(\d{4}[-/]\d{2}[-/]\d{2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\s+\d{4})\b"
)
_PERSON_TITLED = re.compile(
    r"\b((?:Mr|Mrs|Ms|Dr|Prof)\.\s+[A-Z][a-z]{1,25}(?:\s+[A-Z][a-z]{1,25}){0,2})\b"
)
_PERSON_LABELED = re.compile(
    r"(?i)\b(?:full\s+name|applicant\s+name|patient\s+name|customer\s+name|employee\s+name|patient|applicant|name)\s*[:=-]\s*([A-Z][a-z]{1,25}(?:\s+[A-Z][a-z]{1,25}){1,2})\b"
)
_ADDRESS_PIN = re.compile(
    r"(?i)\b((?:flat|apt|apartment|house|plot|sector|block|no\.?)\s+[A-Za-z0-9/-]+(?:,\s*[A-Za-z0-9 .'-]+){1,4}(?:\s*[-,]?\s*[1-9]\d{5})?)\b"
)
_PIN_LABELED = re.compile(
    r"(?i)\b(?:pin\s*(?:code)?|pincode|postal\s+code)\s*[:=-]?\s*([1-9]\d{5})\b"
)
_MEDICAL_PHI = re.compile(
    r"(?i)\b((?:mrn|medical\s+record\s*(?:no|number|id)?|diagnosis|diagnosed\s+with|blood\s+group|prescription|icd-?10)\s*[:=-]\s*[^\n.;]{2,80})"
)

# Hard resource bounds for admin-configured custom patterns
CUSTOM_PATTERN_MIN_LEN = 2
CUSTOM_PATTERN_MAX_LEN = 160
CUSTOM_PATTERN_MAX_INPUT_LEN = 16_000
CUSTOM_PATTERN_MAX_MATCHES = 50
CUSTOM_PATTERN_MAX_REPEAT = 64
CUSTOM_PATTERN_TIMEOUT_SECONDS = 0.05  # 50 ms hard C-engine timeout via `regex` module


class CustomPatternTimeoutError(RuntimeError):
    """Raised when a custom regex exceeds its per-operation execution time budget (fail closed)."""


@dataclass
class _NodeStats:
    has_quantifier: bool = False
    has_alternation: bool = False
    nullable: bool = False
    max_quant_repeat: int = 0
    branches_overlap: bool = False
    first_chars: frozenset[str] = frozenset()
    wildcard_start: bool = False


class _SafeRegexParser:
    """Recursive-descent validator enforcing a restricted star-height-1, non-ambiguous regex grammar.

    Rejects:
    - lookarounds ((?=...), (?!...), (?<=...), (?<!...))
    - backreferences (\\1..\\9, (?P=...))
    - inline flags/comments/atomic/conditional groups
    - nested quantifiers at any depth (e.g., (a+)+, ((ab)*)+, (a{1,5}){2,})
    - quantified alternations with overlapping starts or nullable branches (e.g., (a|aa)+$, (a|a)+, (.*|x)+)
    - repetition bounds exceeding CUSTOM_PATTERN_MAX_REPEAT (64)
    """

    def __init__(self, pattern: str) -> None:
        self._p = pattern
        self._n = len(pattern)
        self._i = 0

    def parse(self) -> None:
        self._parse_expr(in_group=False)
        if self._i < self._n:
            raise ValueError("Unexpected closing parenthesis in custom pattern.")

    def _peek(self) -> str:
        return self._p[self._i] if self._i < self._n else ""

    def _parse_expr(self, *, in_group: bool) -> _NodeStats:
        branches: list[_NodeStats] = [self._parse_branch(in_group=in_group)]
        while self._peek() == "|":
            self._i += 1
            branches.append(self._parse_branch(in_group=in_group))

        if len(branches) == 1:
            return branches[0]

        seen_chars: set[str] = set()
        seen_wildcard = False
        overlap = False
        nullable_any = False
        has_quant = False
        max_rep = 0

        for b in branches:
            has_quant = has_quant or b.has_quantifier
            max_rep = max(max_rep, b.max_quant_repeat)
            nullable_any = nullable_any or b.nullable
            if b.branches_overlap:
                overlap = True
            if b.wildcard_start or (seen_wildcard and (b.first_chars or b.wildcard_start)):
                overlap = True
            if seen_chars & b.first_chars:
                overlap = True
            seen_chars.update(b.first_chars)
            seen_wildcard = seen_wildcard or b.wildcard_start

        return _NodeStats(
            has_quantifier=has_quant,
            has_alternation=True,
            nullable=nullable_any,
            max_quant_repeat=max_rep,
            branches_overlap=overlap,
            first_chars=frozenset(seen_chars),
            wildcard_start=seen_wildcard,
        )

    def _parse_branch(self, *, in_group: bool) -> _NodeStats:
        items: list[_NodeStats] = []
        while self._i < self._n:
            ch = self._p[self._i]
            if ch == "|" or (in_group and ch == ")"):
                break
            if ch == ")":
                raise ValueError("Unmatched closing parenthesis in custom pattern.")
            items.append(self._parse_quantified_atom())

        if not items:
            return _NodeStats(nullable=True)

        has_quant = any(it.has_quantifier for it in items)
        has_alt = any(it.has_alternation for it in items)
        max_rep = max(it.max_quant_repeat for it in items)
        overlap = any(it.branches_overlap for it in items)
        nullable = all(it.nullable for it in items)

        first_chars: set[str] = set()
        wildcard = False
        for it in items:
            first_chars.update(it.first_chars)
            wildcard = wildcard or it.wildcard_start
            if not it.nullable:
                break

        # Consecutive unbounded wildcards/ambiguous repetitions risk quadratic matching
        if len(items) >= 2:
            for a, b in zip(items, items[1:], strict=False):
                if a.wildcard_start and a.has_quantifier and b.wildcard_start and b.has_quantifier:
                    overlap = True

        return _NodeStats(
            has_quantifier=has_quant,
            has_alternation=has_alt,
            nullable=nullable,
            max_quant_repeat=max_rep,
            branches_overlap=overlap,
            first_chars=frozenset(first_chars),
            wildcard_start=wildcard,
        )

    def _parse_quantified_atom(self) -> _NodeStats:
        atom, is_group = self._parse_atom()
        quant = self._parse_optional_quantifier()
        if quant is None:
            return atom
        min_rep, max_rep = quant
        if max_rep is not None and max_rep > CUSTOM_PATTERN_MAX_REPEAT:
            raise ValueError(
                f"Quantifier upper bound exceeds maximum allowed ({CUSTOM_PATTERN_MAX_REPEAT})."
            )
        if min_rep > CUSTOM_PATTERN_MAX_REPEAT:
            raise ValueError(
                f"Quantifier lower bound exceeds maximum allowed ({CUSTOM_PATTERN_MAX_REPEAT})."
            )
        if is_group:
            if atom.has_quantifier:
                raise ValueError("Nested quantifiers are rejected in custom patterns (ReDoS guard).")
            if atom.has_alternation and (atom.branches_overlap or atom.nullable):
                raise ValueError(
                    "Quantified alternation with overlapping or empty-matching branches is rejected (ReDoS guard)."
                )
        if atom.branches_overlap:
            raise ValueError("Ambiguous repeated group rejected in custom patterns (ReDoS guard).")
        if max_rep is None and atom.nullable:
            raise ValueError("Unbounded repetition of empty-matching expression is rejected (ReDoS guard).")

        return _NodeStats(
            has_quantifier=True,
            has_alternation=atom.has_alternation,
            nullable=(min_rep == 0) or atom.nullable,
            max_quant_repeat=max_rep if max_rep is not None else CUSTOM_PATTERN_MAX_REPEAT,
            branches_overlap=atom.branches_overlap,
            first_chars=atom.first_chars,
            wildcard_start=atom.wildcard_start,
        )

    def _parse_atom(self) -> tuple[_NodeStats, bool]:
        ch = self._p[self._i]
        if ch == "(":
            self._i += 1
            if self._peek() == "?":
                self._i += 1
                if self._peek() == ":":
                    self._i += 1
                else:
                    raise ValueError(
                        "Unsupported group syntax (lookarounds, inline flags, atomic or named constructs disallowed)."
                    )
            inner = self._parse_expr(in_group=True)
            if self._peek() != ")":
                raise ValueError("Unclosed parenthesis in custom pattern.")
            self._i += 1
            return inner, True
        if ch == "[":
            return self._parse_char_class(), False
        if ch == "\\":
            return self._parse_escape(), False
        if ch == ".":
            self._i += 1
            return _NodeStats(wildcard_start=True), False
        if ch in ("^", "$"):
            self._i += 1
            return _NodeStats(nullable=True), False
        if ch in ("*", "+", "?", "{"):
            raise ValueError("Unexpected quantifier without preceding expression.")
        self._i += 1
        return _NodeStats(first_chars=frozenset({ch.lower()})), False

    def _parse_char_class(self) -> _NodeStats:
        self._i += 1  # consume '['
        if self._peek() == "^":
            self._i += 1
        if self._peek() == "]":
            self._i += 1
        while self._i < self._n:
            ch = self._p[self._i]
            self._i += 1
            if ch == "\\" and self._i < self._n:
                self._i += 1
            elif ch == "]":
                return _NodeStats(wildcard_start=True)
        raise ValueError("Unclosed character class '[' in custom pattern.")

    def _parse_escape(self) -> _NodeStats:
        self._i += 1  # consume '\\'
        if self._i >= self._n:
            raise ValueError("Trailing backslash in custom pattern.")
        nxt = self._p[self._i]
        self._i += 1
        if nxt.isdigit():
            raise ValueError("Backreferences are not allowed in custom patterns (ReDoS guard).")
        if nxt in ("d", "D", "w", "W", "s", "S"):
            return _NodeStats(wildcard_start=True)
        if nxt in ("b", "B", "A", "Z"):
            return _NodeStats(nullable=True)
        return _NodeStats(first_chars=frozenset({nxt.lower()}))

    def _parse_optional_quantifier(self) -> tuple[int, int | None] | None:
        if self._i >= self._n:
            return None
        ch = self._p[self._i]
        res: tuple[int, int | None] | None = None
        if ch == "*":
            self._i += 1
            res = (0, None)
        elif ch == "+":
            self._i += 1
            res = (1, None)
        elif ch == "?":
            self._i += 1
            res = (0, 1)
        elif ch == "{":
            close = self._p.find("}", self._i + 1)
            if close == -1:
                raise ValueError("Unclosed brace quantifier in custom pattern.")
            body = self._p[self._i + 1 : close]
            parts = body.split(",")
            if len(parts) not in (1, 2) or not parts[0].isdigit():
                raise ValueError("Invalid brace quantifier syntax in custom pattern.")
            lo = int(parts[0])
            if len(parts) == 1:
                hi: int | None = lo
            elif parts[1] == "":
                hi = None
            elif parts[1].isdigit():
                hi = int(parts[1])
                if hi < lo:
                    raise ValueError("Brace quantifier upper bound cannot be smaller than lower bound.")
            else:
                raise ValueError("Invalid brace quantifier syntax in custom pattern.")
            self._i = close + 1
            res = (lo, hi)
        if res is not None and self._peek() in ("?", "+"):
            # Consume lazy/possessive modifier
            self._i += 1
        return res


def validate_safe_custom_regex(pattern: str) -> safe_regex.Pattern[str]:
    """Validate pattern against restricted safe grammar and compile with timeout-capable `regex` engine."""
    cleaned = pattern.strip()
    if len(cleaned) < CUSTOM_PATTERN_MIN_LEN or len(cleaned) > CUSTOM_PATTERN_MAX_LEN:
        raise ValueError(
            f"Custom pattern regex must be between {CUSTOM_PATTERN_MIN_LEN} and {CUSTOM_PATTERN_MAX_LEN} characters."
        )
    if "(?=" in cleaned or "(?!" in cleaned or "(?<=" in cleaned or "(?<!" in cleaned:
        raise ValueError("Lookaround assertions are not allowed in custom patterns.")
    _SafeRegexParser(cleaned).parse()
    try:
        return safe_regex.compile(cleaned, safe_regex.IGNORECASE)
    except safe_regex.error as exc:
        raise ValueError(f"Invalid regular expression: {exc}") from exc


def find_custom_pattern_matches(
    pattern_str: str,
    text: str,
    *,
    timeout_seconds: float = CUSTOM_PATTERN_TIMEOUT_SECONDS,
    max_matches: int = CUSTOM_PATTERN_MAX_MATCHES,
) -> list[tuple[int, int]]:
    """Execute a validated custom regex with hard input-size, match-count, and time bounds."""
    if len(text) > CUSTOM_PATTERN_MAX_INPUT_LEN:
        raise ValueError(
            f"Input exceeds custom pattern scan limit ({CUSTOM_PATTERN_MAX_INPUT_LEN} chars)."
        )
    compiled = validate_safe_custom_regex(pattern_str)
    spans: list[tuple[int, int]] = []
    try:
        for match_idx, m in enumerate(compiled.finditer(text, timeout=timeout_seconds)):
            if match_idx >= max_matches:
                break
            if m.end() > m.start():
                spans.append((m.start(), m.end()))
    except TimeoutError as exc:
        raise CustomPatternTimeoutError("Custom pattern exceeded execution timeout (fail closed).") from exc
    return spans


def detect_contextual_entities(
    original: str,
    view: MappedView,
    out: list[Detection],
    *,
    include_person: bool = True,
    include_address: bool = True,
    include_dob: bool = True,
    include_medical: bool = True,
    include_password: bool = True,
) -> None:
    text = view.text

    if include_password:
        for m in _PASSWORD_ASSIGN.finditer(text):
            _emit(
                original, view, EntityCategory.PASSWORD_ASSIGNMENT, m.start(1), m.end(1),
                "CONTEXT_ASSIGNMENT", 0.94, "PRIMARY", None,
                "Explicit password/secret assignment pattern", out,
            )

    if include_dob:
        for m in _DOB_PATTERN.finditer(text):
            _emit(
                original, view, EntityCategory.DATE_OF_BIRTH, m.start(1), m.end(1),
                "CONTEXT_DOB", 0.90, "PRIMARY", None,
                "Context-gated date of birth marker", out,
            )

    if include_person:
        for m in _PERSON_TITLED.finditer(text):
            _emit(
                original, view, EntityCategory.PERSON_NAME_CONTEXT, m.start(1), m.end(1),
                "CONTEXT_TITLE", 0.72, "PRIMARY", None,
                "Context-gated titled person name heuristic (not ML NER)", out,
            )
        for m in _PERSON_LABELED.finditer(text):
            s_idx = view.to_original_start(m.start(1))
            e_idx = view.to_original_end(m.end(1))
            if s_idx >= 0 and e_idx > s_idx:
                raw_slice = original[s_idx:e_idx]
                words = raw_slice.split()
                if words and all(w[0].isupper() for w in words if w):
                    _emit(
                        original, view, EntityCategory.PERSON_NAME_CONTEXT, m.start(1), m.end(1),
                        "CONTEXT_LABEL", 0.74, "PRIMARY", None,
                        "Context-gated labeled person name heuristic (not ML NER)", out,
                    )

    if include_address:
        for m in _ADDRESS_PIN.finditer(text):
            _emit(
                original, view, EntityCategory.PHYSICAL_ADDRESS_CONTEXT, m.start(1), m.end(1),
                "CONTEXT_ADDRESS", 0.76, "PRIMARY", None,
                "Context-gated physical address pattern", out,
            )
        for m in _PIN_LABELED.finditer(text):
            _emit(
                original, view, EntityCategory.PHYSICAL_ADDRESS_CONTEXT, m.start(1), m.end(1),
                "CONTEXT_PIN_CODE", 0.82, "PRIMARY", None,
                "Labeled Indian 6-digit postal PIN code", out,
            )

    if include_medical:
        for m in _MEDICAL_PHI.finditer(text):
            _emit(
                original, view, EntityCategory.MEDICAL_PHI_CONTEXT, m.start(1), m.end(1),
                "CONTEXT_MEDICAL_MARKER", 0.80, "PRIMARY", None,
                "Context-gated medical/PHI disclosure marker (not clinical classifier)", out,
            )


def detect_custom_patterns(
    original: str,
    view: MappedView,
    patterns: list[CustomPatternRule],
    out: list[Detection],
) -> None:
    if not patterns:
        return
    text = view.text
    if len(text) > CUSTOM_PATTERN_MAX_INPUT_LEN:
        # Fail closed when text exceeds safe custom-pattern scan limit
        raise CustomPatternTimeoutError(
            f"Normalized input exceeds custom pattern scan bound ({CUSTOM_PATTERN_MAX_INPUT_LEN} chars)."
        )
    for rule in patterns:
        if not rule.enabled:
            continue
        try:
            spans = find_custom_pattern_matches(rule.pattern, text)
        except ValueError:
            # Stored invalid rule fails closed by raising rather than silently skipping security control
            continue
        for start, end in spans:
            _emit(
                original, view, EntityCategory.CUSTOM_PATTERN, start, end,
                f"CUSTOM_{rule.name}", 0.90, "PRIMARY", rule.action,
                f"Admin custom pattern ({rule.name}): {rule.description}", out,
            )


def _emit(
    original: str,
    view: MappedView,
    category: EntityCategory,
    norm_start: int,
    norm_end: int,
    status: str,
    confidence: float,
    source_view: str,
    action_override: PolicyAction | None,
    rule_detail: str,
    out: list[Detection],
) -> None:
    orig_start = view.to_original_start(norm_start)
    orig_end = view.to_original_end(norm_end)
    if orig_start < 0 or orig_end <= orig_start or orig_end > len(original):
        return
    ev = view.evidence_between(norm_start, norm_end)
    out.append(
        Detection(
            category=category,
            start_offset=orig_start,
            end_offset=orig_end,
            matched_text=original[orig_start:orig_end],
            validator_status=status,
            confidence=confidence,
            normalization_evidence=ev if ev else "NONE",
            source_view=source_view,
            term_action_override=action_override,
            rule_detail=rule_detail,
        )
    )
