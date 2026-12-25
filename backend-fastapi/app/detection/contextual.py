from __future__ import annotations

import re

from app.core.enums import EntityCategory, PolicyAction
from app.detection.models import CustomPatternRule, Detection
from app.normalization.normalizer import MappedView

# Conservative, context-gated recognizers (NOT ML NER — documented explicitly in docs/KNOWN_LIMITATIONS.md)
_PASSWORD_ASSIGN = re.compile(
    r"(?i)\b(?:password|passwd|pwd|db_pass|db_password|client_secret|api_secret|access_token)\s*[:=]\s*['\"]?([^\s'\";,]{4,128})['\"]?"
)
_DOB_PATTERN = re.compile(
    r"(?i)\b(?:dob|d\.o\.b\.?|date\s+of\s+birth|born\s+on)\s*[:=-]?\s*(\d{4}[-/]\d{2}[-/]\d{2}|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\s+\d{4})\b"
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

# Simple conservative static guard against catastrophic backtracking in admin-submitted regexes
_REDOS_SUSPICIOUS = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*{]")


def validate_safe_custom_regex(pattern: str) -> re.Pattern[str]:
    cleaned = pattern.strip()
    if len(cleaned) < 2 or len(cleaned) > 160:
        raise ValueError("Custom pattern regex must be between 2 and 160 characters.")
    if _REDOS_SUSPICIOUS.search(cleaned):
        raise ValueError("Custom pattern rejected due to unsafe nested quantifier syntax (ReDoS guard).")
    if "(?=" in cleaned or "(?!" in cleaned or "(?<=" in cleaned or "(?<!" in cleaned:
        raise ValueError("Lookaround assertions are not allowed in custom patterns.")
    try:
        return re.compile(cleaned, re.IGNORECASE)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression: {exc}") from exc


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
            # Require actual capitalized name words in the original text (ignore lowercase prose)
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
    for rule in patterns:
        if not rule.enabled:
            continue
        try:
            compiled = validate_safe_custom_regex(rule.pattern)
        except ValueError:
            continue
        for match_idx, m in enumerate(compiled.finditer(text)):
            if match_idx >= 50:
                break
            _emit(
                original, view, EntityCategory.CUSTOM_PATTERN, m.start(), m.end(),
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
