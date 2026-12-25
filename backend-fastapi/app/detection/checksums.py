from __future__ import annotations

import math
from collections import Counter

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def is_valid_verhoeff(digits: str | None) -> bool:
    if not digits:
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        if ch < "0" or ch > "9":
            return False
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][ord(ch) - 48]]
    return c == 0


def compute_verhoeff_check_digit(prefix_digits: str) -> str:
    if not prefix_digits:
        raise ValueError("Prefix digits must not be empty")
    c = 0
    for i, ch in enumerate(reversed(prefix_digits)):
        if ch < "0" or ch > "9":
            raise ValueError("Prefix must contain ASCII digits only")
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_VERHOEFF_INV[c])


def is_valid_luhn(digits: str | None) -> bool:
    if not digits or len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    double_digit = False
    for ch in reversed(digits):
        if ch < "0" or ch > "9":
            return False
        d = ord(ch) - 48
        if double_digit:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double_digit = not double_digit
    return total % 10 == 0


def compute_luhn_check_digit(prefix_digits: str) -> str:
    if not prefix_digits:
        raise ValueError("Prefix digits must not be empty")
    total = 0
    double_digit = True
    for ch in reversed(prefix_digits):
        if ch < "0" or ch > "9":
            raise ValueError("Prefix must contain ASCII digits only")
        d = ord(ch) - 48
        if double_digit:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double_digit = not double_digit
    return str((10 - (total % 10)) % 10)


def shannon_entropy(token: str | None) -> float:
    if not token:
        return 0.0
    length = float(len(token))
    counts = Counter(token)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def strip_separators(value: str) -> str:
    return value.replace(" ", "").replace("-", "").replace("\t", "")
