from __future__ import annotations

import base64
import re

from app.core.enums import EntityCategory, PolicyAction, TermMatchMode
from app.detection.checksums import (
    is_valid_luhn,
    is_valid_verhoeff,
    shannon_entropy,
    strip_separators,
)
from app.detection.models import Detection, DetectionConfig, RestrictedTermRule
from app.normalization.normalizer import MappedView

_AADHAAR_STRICT = re.compile(r"(?<![A-Za-z0-9])([2-9]\d{11})(?![A-Za-z0-9])")
_AADHAAR_SPACED = re.compile(r"(?<![A-Za-z0-9])([2-9](?:[ -]?\d){11})(?![A-Za-z0-9])")
_AADHAAR_SPACED_UNVALIDATED = re.compile(r"(?<![A-Za-z0-9])(\d(?:[ -]?\d){11})(?![A-Za-z0-9])")
_AADHAAR_NAIVE = re.compile(r"(?<![A-Za-z0-9])(\d{4}[ -]?\d{4}[ -]?\d{4})(?![A-Za-z0-9])")

_PAN_STRICT = re.compile(r"(?<![A-Za-z0-9])([A-Z]{5}\d{4}[A-Z])(?![A-Za-z0-9])")
_PAN_SPACED = re.compile(r"(?<![A-Za-z0-9])([A-Z](?:[ -]?[A-Z]){4}(?:[ -]?\d){4}[ -]?[A-Z])(?![A-Za-z0-9])", re.IGNORECASE)
_PAN_NAIVE = re.compile(r"(?<![A-Za-z0-9])([A-Z]{5}\d{4}[A-Z])(?![A-Za-z0-9])", re.IGNORECASE)
_PAN_VALID_4TH = "ABCFGHLJPT"

_CARD_COMPACT = re.compile(r"(?<![A-Za-z0-9])(\d{13,19})(?![A-Za-z0-9])")
_CARD_SPACED = re.compile(
    r"(?<![A-Za-z0-9])("
    r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}"
    r"|\d{4}[ -]?\d{6}[ -]?\d{5}"
    r"|\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,3}"
    r"|\d{13,19}"
    r")(?![A-Za-z0-9])"
)

_MOBILE_STRICT = re.compile(r"(?<![A-Za-z0-9])((?:\+91[ -]?|91[ -]?|0)?[6-9]\d{9})(?![A-Za-z0-9])")
_MOBILE_SPACED = re.compile(
    r"(?<![A-Za-z0-9])("
    r"(?:\+91[ -]?|91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}"
    r"|(?:\+91[ -]?|91[ -]?|0)?[6-9]\d{2}[ -]?\d{3}[ -]?\d{4}"
    r"|(?:\+91[ -]?|91[ -]?|0)?[6-9]\d{9}"
    r")(?![A-Za-z0-9])"
)
_MOBILE_NAIVE = re.compile(r"(?<![A-Za-z0-9])((?:\+91[ -]?|0)?\d{10})(?![A-Za-z0-9])")

_EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9]|[.-][A-Za-z0-9])"
)

_IFSC_STRICT = re.compile(r"(?<![A-Za-z0-9])([A-Z]{4}0[A-Z0-9]{6})(?![A-Za-z0-9])")
_IFSC_SPACED = re.compile(r"(?<![A-Za-z0-9])([A-Z]{4}[ -]?0[ -]?[A-Z0-9]{6})(?![A-Za-z0-9])", re.IGNORECASE)
_IFSC_NAIVE = re.compile(r"(?<![A-Za-z0-9])([A-Z]{4}\d[A-Z0-9]{6})(?![A-Za-z0-9])", re.IGNORECASE)

_UPI_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._-]{1,63}@[A-Za-z][A-Za-z0-9]{1,31})(?![A-Za-z0-9]|\.[A-Za-z0-9])"
)
_KNOWN_UPI_HANDLES = frozenset({
    "upi", "ybl", "ibl", "axl", "okaxis", "okhdfcbank", "okicici", "oksbi",
    "paytm", "apl", "fbl", "sbi", "hdfcbank", "icici", "axisbank", "kotak",
    "pnb", "boi", "barodampay", "jupiteraxis", "slice", "cred", "freecharge",
    "airtel", "jio", "indus", "idfc", "rbl", "yesbank", "unionbank", "cnrb",
    "federal", "hsbc", "citi", "sc", "waaxis", "wahdfcbank", "waicici", "wasbi",
    "naviaxis", "pingpay", "postbank", "fam", "ptsbi", "pthdfc", "pticici", "ptaxis",
    "yapl", "rapl", "ikwik", "hdfc", "mahb", "indianbank", "ubi", "cbin", "dbs",
    "axisb", "icicipay", "kotakbank", "okbizaxis", "okbizicici", "okbizsbi", "okbizhdfc",
})

_API_CREDENTIAL_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9_-])(sk-proj-[A-Za-z0-9_-]{20,120})(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(sk-(?:live|test|ant|svcacct)?-?[A-Za-z0-9_-]{20,120})(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(rk_live_[A-Za-z0-9]{16,80})(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(AKIA[0-9A-Z]{16})(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(gh[pousr]_[A-Za-z0-9]{20,80})(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{30,60})(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(xox[baprs]-[0-9A-Za-z-]{10,80})(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(aegis_key_[A-Za-z0-9_-]{16,80})(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9])(Bearer\s+[A-Za-z0-9._~+/=-]{20,512})(?![A-Za-z0-9._~+/=-])", re.IGNORECASE),
)

_JWT_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{8,512})(?![A-Za-z0-9_-])"
)

_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----[\s\S]{0,4096}?-----END (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----")

_ENTROPY_TOKEN = re.compile(
    r"(?<![A-Za-z0-9!#$%^&*_+~=?:/-])([A-Za-z0-9!#$%^&*_+~=?/-]{20,128})(?![A-Za-z0-9!#$%^&*_+~=?:/-])"
)
_UUID_PATTERN = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DIGITS_ONLY = re.compile(r"^[0-9]+$")
_HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")


def detect_all_structured(
    original: str,
    view: MappedView,
    config: DetectionConfig,
    source_view: str,
    fixed_start: int | None,
    fixed_end: int | None,
    fixed_evidence: str | None,
    out: list[Detection],
) -> None:
    text = view.text
    use_fixed = fixed_start is not None and fixed_end is not None

    _detect_private_key(original, view, text, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_jwt(original, view, text, config, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_api_credentials(original, view, text, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_payment_card(original, view, text, config, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_aadhaar(original, view, text, config, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_pan(original, view, text, config, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_ifsc(original, view, text, config, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_email(original, view, text, config, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_upi(original, view, text, config, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    _detect_mobile(original, view, text, config, source_view, use_fixed, fixed_start, fixed_end, fixed_evidence, out)
    if config.enable_entropy and not use_fixed:
        _detect_high_entropy(original, view, text, config, source_view, out)


def detect_restricted_terms(
    original: str,
    view: MappedView,
    rules: list[RestrictedTermRule],
    source_view: str,
    fixed_start: int | None,
    fixed_end: int | None,
    fixed_evidence: str | None,
    out: list[Detection],
) -> None:
    if not rules:
        return
    text = view.text
    use_fixed = fixed_start is not None and fixed_end is not None
    for rule in rules:
        if not rule.enabled or not rule.term or not rule.term.strip():
            continue
        pattern = re.compile(_build_term_regex(rule.term.strip(), rule.match_mode), re.IGNORECASE)
        for m in pattern.finditer(text):
            _add_detection(
                original, view, EntityCategory.RESTRICTED_TERM, m.start(), m.end(),
                f"TERM_{rule.match_mode.value}", 0.94, source_view,
                use_fixed, fixed_start, fixed_end, fixed_evidence,
                rule.action, f"Restricted term rule ({rule.match_mode.value}): {rule.description}", out,
            )


def _detect_private_key(original, view, text, source_view, use_fixed, fs, fe, fev, out):
    found_block = False
    for m in _PRIVATE_KEY_BLOCK.finditer(text):
        found_block = True
        _add_detection(
            original, view, EntityCategory.PRIVATE_KEY, m.start(), m.end(),
            "PEM_BLOCK_VALIDATED", 0.99, source_view, use_fixed, fs, fe, fev, None,
            "PEM private key block", out,
        )
    if not found_block:
        for m in _PRIVATE_KEY_HEADER.finditer(text):
            _add_detection(
                original, view, EntityCategory.PRIVATE_KEY, m.start(), m.end(),
                "PEM_HEADER_MARKER", 0.95, source_view, use_fixed, fs, fe, fev, None,
                "PEM private key header marker", out,
            )


def _detect_jwt(original, view, text, config: DetectionConfig, source_view, use_fixed, fs, fe, fev, out):
    for m in _JWT_PATTERN.finditer(text):
        candidate = m.group(1)
        status = "FORMAT_MATCH"
        conf = 0.78
        if config.enable_validation:
            if not _has_valid_jwt_header(candidate):
                continue
            status = "HEADER_JSON_VALIDATED"
            conf = 0.95
        _add_detection(
            original, view, EntityCategory.JWT, m.start(1), m.end(1),
            status, conf, source_view, use_fixed, fs, fe, fev, None,
            "Three-segment JWT structure (claims not decoded or trusted)", out,
        )


def _has_valid_jwt_header(token: str) -> bool:
    first_dot = token.find(".")
    if first_dot <= 0:
        return False
    header_b64 = token[:first_dot]
    padded = header_b64 + ("=" * ((4 - len(header_b64) % 4) % 4))
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        header_json = decoded.decode("utf-8", errors="strict").strip()
    except Exception:
        return False
    return (
        header_json.startswith("{")
        and header_json.endswith("}")
        and ('"alg"' in header_json or '"typ"' in header_json)
    )


def _detect_api_credentials(original, view, text, source_view, use_fixed, fs, fe, fev, out):
    for pattern in _API_CREDENTIAL_PATTERNS:
        for m in pattern.finditer(text):
            _add_detection(
                original, view, EntityCategory.API_CREDENTIAL, m.start(1), m.end(1),
                "FORMAT_MATCH", 0.96, source_view, use_fixed, fs, fe, fev, None,
                "Supported credential/token format", out,
            )


def _detect_payment_card(original, view, text, config: DetectionConfig, source_view, use_fixed, fs, fe, fev, out):
    pattern = _CARD_SPACED if config.enable_normalization else _CARD_COMPACT
    for m in pattern.finditer(text):
        digits = strip_separators(m.group(1))
        if len(digits) < 13 or len(digits) > 19 or not digits.isascii() or not digits.isdigit():
            continue
        if _is_extended_by_separator_and_digit(text, m.start(1), m.end(1)):
            continue
        status = "FORMAT_ONLY"
        conf = 0.65
        if config.enable_validation:
            if not is_valid_luhn(digits):
                continue
            status = "LUHN_VALID"
            conf = 0.95
        detail = f"Payment card pattern ({'Luhn verified' if config.enable_validation else 'unvalidated'})"
        _add_detection(
            original, view, EntityCategory.PAYMENT_CARD, m.start(1), m.end(1),
            status, conf, source_view, use_fixed, fs, fe, fev, None, detail, out,
        )


def _detect_aadhaar(original, view, text, config: DetectionConfig, source_view, use_fixed, fs, fe, fev, out):
    if config.enable_normalization:
        pattern = _AADHAAR_SPACED if config.enable_validation else _AADHAAR_SPACED_UNVALIDATED
    elif config.enable_validation:
        pattern = _AADHAAR_STRICT
    else:
        pattern = _AADHAAR_NAIVE
    for m in pattern.finditer(text):
        digits = strip_separators(m.group(1))
        if len(digits) != 12 or not digits.isascii() or not digits.isdigit():
            continue
        if _is_extended_by_separator_and_digit(text, m.start(1), m.end(1)):
            continue
        status = "FORMAT_ONLY"
        conf = 0.55
        if config.enable_validation:
            if digits[0] < "2" or digits[0] > "9" or not is_valid_verhoeff(digits):
                continue
            status = "VERHOEFF_VALID"
            conf = 0.95
        detail = (
            "Aadhaar-like 12-digit format "
            f"({'Verhoeff valid; not identity proof' if config.enable_validation else 'unvalidated'})"
        )
        _add_detection(
            original, view, EntityCategory.AADHAAR_LIKE, m.start(1), m.end(1),
            status, conf, source_view, use_fixed, fs, fe, fev, None, detail, out,
        )


def _detect_pan(original, view, text, config: DetectionConfig, source_view, use_fixed, fs, fe, fev, out):
    if config.enable_normalization:
        pattern = _PAN_SPACED
    elif config.enable_validation:
        pattern = _PAN_STRICT
    else:
        pattern = _PAN_NAIVE
    for m in pattern.finditer(text):
        compact = strip_separators(m.group(1)).upper()
        if len(compact) != 10:
            continue
        status = "FORMAT_ONLY"
        conf = 0.65
        if config.enable_validation:
            if compact[3] not in _PAN_VALID_4TH:
                continue
            status = "PAN_FORMAT_VALID"
            conf = 0.92
        _add_detection(
            original, view, EntityCategory.PAN, m.start(1), m.end(1),
            status, conf, source_view, use_fixed, fs, fe, fev, None,
            "Indian PAN-like format match", out,
        )


def _detect_ifsc(original, view, text, config: DetectionConfig, source_view, use_fixed, fs, fe, fev, out):
    if config.enable_normalization:
        pattern = _IFSC_SPACED
    elif config.enable_validation:
        pattern = _IFSC_STRICT
    else:
        pattern = _IFSC_NAIVE
    for m in pattern.finditer(text):
        compact = strip_separators(m.group(1)).upper()
        if len(compact) != 11:
            continue
        status = "FORMAT_ONLY"
        conf = 0.65
        if config.enable_validation:
            if compact[4] != "0":
                continue
            status = "IFSC_FORMAT_VALID"
            conf = 0.90
        _add_detection(
            original, view, EntityCategory.IFSC, m.start(1), m.end(1),
            status, conf, source_view, use_fixed, fs, fe, fev, None,
            "IFSC format match (not bank-directory verified)", out,
        )


def _detect_email(original, view, text, config: DetectionConfig, source_view, use_fixed, fs, fe, fev, out):
    for m in _EMAIL_PATTERN.finditer(text):
        email = m.group(1)
        status = "FORMAT_ONLY"
        conf = 0.80
        if config.enable_validation:
            if not _is_valid_simple_email(email):
                continue
            status = "EMAIL_FORMAT_VALID"
            conf = 0.93
        _add_detection(
            original, view, EntityCategory.EMAIL, m.start(1), m.end(1),
            status, conf, source_view, use_fixed, fs, fe, fev, None,
            "Simplified email address recogniser", out,
        )


def _is_valid_simple_email(email: str) -> bool:
    at = email.find("@")
    if at <= 0 or at != email.rfind("@"):
        return False
    local = email[:at]
    domain = email[at + 1 :]
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    return all(label and not label.startswith("-") and not label.endswith("-") for label in labels)


def _detect_upi(original, view, text, config: DetectionConfig, source_view, use_fixed, fs, fe, fev, out):
    for m in _UPI_PATTERN.finditer(text):
        candidate = m.group(1)
        at = candidate.find("@")
        if at <= 0:
            continue
        handle = candidate[at + 1 :].lower()
        status = "FORMAT_ONLY"
        conf = 0.55
        if config.enable_validation:
            if handle not in _KNOWN_UPI_HANDLES:
                continue
            status = "UPI_HANDLE_VALID"
            conf = 0.91
        _add_detection(
            original, view, EntityCategory.UPI_ID, m.start(1), m.end(1),
            status, conf, source_view, use_fixed, fs, fe, fev, None,
            "UPI virtual payment address pattern", out,
        )


def _detect_mobile(original, view, text, config: DetectionConfig, source_view, use_fixed, fs, fe, fev, out):
    if config.enable_normalization:
        pattern = _MOBILE_SPACED
    elif config.enable_validation:
        pattern = _MOBILE_STRICT
    else:
        pattern = _MOBILE_NAIVE
    for m in pattern.finditer(text):
        if _is_extended_by_separator_and_digit(text, m.start(1), m.end(1)):
            continue
        digits = strip_separators(m.group(1)).replace("+", "")
        if digits.startswith("91") and len(digits) == 12:
            digits = digits[2:]
        elif digits.startswith("0") and len(digits) == 11:
            digits = digits[1:]
        if len(digits) != 10:
            continue
        status = "FORMAT_ONLY"
        conf = 0.60
        if config.enable_validation:
            if digits[0] < "6" or digits[0] > "9" or len(set(digits)) == 1:
                continue
            status = "MOBILE_FORMAT_VALID"
            conf = 0.88
        _add_detection(
            original, view, EntityCategory.INDIAN_MOBILE, m.start(1), m.end(1),
            status, conf, source_view, use_fixed, fs, fe, fev, None,
            "Normalised Indian 10-digit mobile number pattern", out,
        )


def _detect_high_entropy(original, view, text, config: DetectionConfig, source_view, out):
    for m in _ENTROPY_TOKEN.finditer(text):
        tok = m.group(1)
        if len(tok) < config.entropy_min_length:
            continue
        if (
            "://" in tok
            or tok.startswith("/")
            or ".com/" in tok
            or ".org/" in tok
            or ".gov.in/" in tok
            or _UUID_PATTERN.match(tok)
            or _DIGITS_ONLY.match(tok)
        ):
            continue
        if _character_class_count(tok) < 2:
            continue
        if _HEX_ONLY.match(tok) and len(tok) < 32:
            continue
        entropy = shannon_entropy(tok)
        if entropy > config.entropy_min_bits:
            status = f"ENTROPY_{entropy:.2f}"
            conf = min(0.82, 0.50 + (entropy - config.entropy_min_bits) * 0.25)
            detail = (
                f"Heuristic Shannon entropy candidate (len >= {config.entropy_min_length}, "
                f"H > {config.entropy_min_bits} bits/char; not proof of secret)"
            )
            _add_detection(
                original, view, EntityCategory.HIGH_ENTROPY_CANDIDATE, m.start(1), m.end(1),
                status, conf, source_view, False, None, None, None, None, detail, out,
            )


def _build_term_regex(term: str, mode: TermMatchMode) -> str:
    parts = [re.escape(part) for part in term.split()]
    body = r"\s+".join(parts)
    if mode in (TermMatchMode.EXACT, TermMatchMode.PHRASE):
        return rf"(?<![A-Za-z0-9]){body}(?![A-Za-z0-9])"
    return body


def _is_extended_by_separator_and_digit(text: str, start: int, end: int) -> bool:
    if start >= 2:
        prev, prev2 = text[start - 1], text[start - 2]
        if prev in (" ", "-") and "0" <= prev2 <= "9" and _count_digits_backward(text, start - 2) >= 3:
            return True
    if end + 1 < len(text):
        nxt, nxt2 = text[end], text[end + 1]
        if nxt in (" ", "-") and "0" <= nxt2 <= "9" and _count_digits_forward(text, end + 1) >= 3:
            return True
    return False


def _count_digits_backward(text: str, idx: int) -> int:
    count = 0
    while idx >= 0 and "0" <= text[idx] <= "9":
        count += 1
        idx -= 1
    return count


def _count_digits_forward(text: str, idx: int) -> int:
    count = 0
    while idx < len(text) and "0" <= text[idx] <= "9":
        count += 1
        idx += 1
    return count


def _character_class_count(tok: str) -> int:
    has_l = any("a" <= c <= "z" for c in tok)
    has_u = any("A" <= c <= "Z" for c in tok)
    has_d = any("0" <= c <= "9" for c in tok)
    has_s = any(not (("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9")) for c in tok)
    return int(has_l) + int(has_u) + int(has_d) + int(has_s)


def _add_detection(
    original: str,
    view: MappedView,
    category: EntityCategory,
    norm_start: int,
    norm_end: int,
    status: str,
    confidence: float,
    source_view: str,
    use_fixed: bool,
    fixed_start: int | None,
    fixed_end: int | None,
    fixed_evidence: str | None,
    term_action_override: PolicyAction | None,
    rule_detail: str,
    out: list[Detection],
) -> None:
    if use_fixed and fixed_start is not None and fixed_end is not None:
        orig_start = fixed_start
        orig_end = fixed_end
        evidence = fixed_evidence or "BASE64_WHOLE_TOKEN"
    else:
        orig_start = view.to_original_start(norm_start)
        orig_end = view.to_original_end(norm_end)
        view_ev = view.evidence_between(norm_start, norm_end)
        evidence = view_ev if view_ev else "NONE"
    if orig_start < 0 or orig_end <= orig_start or orig_end > len(original):
        return
    out.append(
        Detection(
            category=category,
            start_offset=orig_start,
            end_offset=orig_end,
            matched_text=original[orig_start:orig_end],
            validator_status=status,
            confidence=confidence,
            normalization_evidence=evidence,
            source_view=source_view,
            term_action_override=term_action_override,
            rule_detail=rule_detail,
        )
    )
