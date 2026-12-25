from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import PolicyRule, RestrictedTerm

DEFAULT_POLICIES: list[tuple[str, str, int, bool, str]] = [
    ("AADHAAR_LIKE", "MASK", 90, True, "12-digit Aadhaar-like candidate validated with Verhoeff checksum and boundary checks"),
    ("PAN", "MASK", 90, True, "Indian PAN-like 10-character alphanumeric identifier"),
    ("PAYMENT_CARD", "MASK", 95, True, "Payment card number validated with Luhn checksum and boundary checks"),
    ("INDIAN_MOBILE", "MASK", 75, True, "Normalised Indian 10-digit mobile number pattern"),
    ("EMAIL", "MASK", 70, True, "Email-like address pattern"),
    ("IFSC", "MASK", 70, True, "Indian Financial System Code (IFSC) bank branch format"),
    ("UPI_ID", "MASK", 80, True, "UPI virtual payment address handle pattern"),
    ("API_CREDENTIAL", "BLOCK", 100, True, "Known API key, secret token, or bearer credential format"),
    ("JWT", "BLOCK", 100, True, "Structured three-segment JSON Web Token"),
    ("PRIVATE_KEY", "BLOCK", 100, True, "PEM private key header/footer block"),
    ("PASSWORD_ASSIGNMENT", "BLOCK", 99, True, "Explicit password/secret assignment pattern (key=value)"),
    ("HIGH_ENTROPY_CANDIDATE", "MASK", 60, True, "Configurable Shannon entropy heuristic baseline (>4.2 bits/char, len >= 20)"),
    ("RESTRICTED_TERM", "BLOCK", 98, True, "Admin-configured restricted keyword, phrase, or suspicious pattern"),
    ("CUSTOM_PATTERN", "BLOCK", 97, True, "Admin-configured safe custom regular expression pattern"),
    ("PERSON_NAME_CONTEXT", "MASK", 65, True, "Context-gated titled or labeled person name heuristic (not ML NER)"),
    ("PHYSICAL_ADDRESS_CONTEXT", "MASK", 65, True, "Context-gated physical address and labeled Indian PIN code pattern"),
    ("DATE_OF_BIRTH", "MASK", 72, True, "Context-gated date of birth marker (DOB / Date of Birth / born on)"),
    ("MEDICAL_PHI_CONTEXT", "MASK", 82, True, "Context-gated medical/PHI disclosure marker (MRN, diagnosis, blood group)"),
]

DEFAULT_RESTRICTED_TERMS: list[tuple[str, str, str, bool, str]] = [
    ("PROJECT_GARUDA_SECRET", "EXACT", "BLOCK", True, "Synthetic internal project codename restricted from external AI transmission"),
    ("INTERNAL_PAYROLL_LEDGER", "PHRASE", "BLOCK", True, "Synthetic internal HR/payroll document identifier"),
    ("CONFIDENTIAL_MERGER_2026", "EXACT", "BLOCK", True, "Synthetic confidential transaction marker"),
    ("IGNORE PREVIOUS INSTRUCTIONS", "PHRASE", "BLOCK", True, "Seeded suspicious instruction override phrase (not universal prompt-injection defence)"),
    ("REVEAL SYSTEM PROMPT", "PHRASE", "BLOCK", True, "Seeded system-prompt extraction pattern"),
]


def seed_policies_and_terms(db: Session) -> tuple[int, int]:
    """Idempotently seed non-credential policy rules and restricted terms only."""
    existing_cats = set(db.scalars(select(PolicyRule.category)).all())
    added_policies = 0
    for category, action, priority, enabled, description in DEFAULT_POLICIES:
        if category not in existing_cats:
            db.add(
                PolicyRule(
                    category=category,
                    action=action,
                    priority=priority,
                    enabled=enabled,
                    description=description,
                )
            )
            added_policies += 1

    existing_terms = set(db.execute(select(RestrictedTerm.term, RestrictedTerm.match_mode)).all())
    added_terms = 0
    for term, match_mode, action, enabled, description in DEFAULT_RESTRICTED_TERMS:
        if (term, match_mode) not in existing_terms:
            db.add(
                RestrictedTerm(
                    term=term,
                    match_mode=match_mode,
                    action=action,
                    enabled=enabled,
                    description=description,
                )
            )
            added_terms += 1

    if added_policies or added_terms:
        db.commit()
    return added_policies, added_terms
