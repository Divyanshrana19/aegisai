from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    EMPLOYEE = "EMPLOYEE"
    SECURITY_ADMIN = "SECURITY_ADMIN"


class PolicyAction(StrEnum):
    ALLOW = "ALLOW"
    MASK = "MASK"
    BLOCK = "BLOCK"

    @property
    def severity(self) -> int:
        if self is PolicyAction.BLOCK:
            return 3
        if self is PolicyAction.MASK:
            return 2
        return 1

    @classmethod
    def higher_severity(cls, a: PolicyAction, b: PolicyAction) -> PolicyAction:
        return a if a.severity >= b.severity else b


class EntityCategory(StrEnum):
    AADHAAR_LIKE = "AADHAAR_LIKE"
    PAN = "PAN"
    PAYMENT_CARD = "PAYMENT_CARD"
    INDIAN_MOBILE = "INDIAN_MOBILE"
    EMAIL = "EMAIL"
    IFSC = "IFSC"
    UPI_ID = "UPI_ID"
    API_CREDENTIAL = "API_CREDENTIAL"
    JWT = "JWT"
    PRIVATE_KEY = "PRIVATE_KEY"
    HIGH_ENTROPY_CANDIDATE = "HIGH_ENTROPY_CANDIDATE"
    RESTRICTED_TERM = "RESTRICTED_TERM"


class TermMatchMode(StrEnum):
    EXACT = "EXACT"
    PHRASE = "PHRASE"
    KEYWORD = "KEYWORD"


class FixtureMode(StrEnum):
    NORMAL = "NORMAL"
    EXTERNAL_CONTEXT_AADHAAR_LEAK = "EXTERNAL_CONTEXT_AADHAAR_LEAK"
    EXTERNAL_CONTEXT_API_KEY_LEAK = "EXTERNAL_CONTEXT_API_KEY_LEAK"
    EXTERNAL_CONTEXT_UPI_LEAK = "EXTERNAL_CONTEXT_UPI_LEAK"
    FORGED_PLACEHOLDER_IN_RESPONSE = "FORGED_PLACEHOLDER_IN_RESPONSE"
