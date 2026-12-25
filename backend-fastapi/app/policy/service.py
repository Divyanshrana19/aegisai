from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import EntityCategory, PolicyAction, TermMatchMode
from app.db.models import CustomPattern, PolicyRule, RestrictedTerm
from app.detection.models import CustomPatternRule, RestrictedTermRule
from app.policy.models import CategoryPolicy, PolicyRuleSnapshot


class PolicyService:
    """Reads persisted policy rules, restricted terms, and custom regex patterns via SQLAlchemy."""

    def load_current_snapshot(self, db: Session) -> PolicyRuleSnapshot:
        policy_rows = db.scalars(select(PolicyRule).order_by(PolicyRule.priority.desc(), PolicyRule.category)).all()
        term_rows = db.scalars(select(RestrictedTerm).order_by(RestrictedTerm.id)).all()
        pattern_rows = db.scalars(select(CustomPattern).order_by(CustomPattern.id)).all()

        policies: dict[EntityCategory, CategoryPolicy] = {}
        for row in policy_rows:
            try:
                cat = EntityCategory(row.category)
                act = PolicyAction(row.action)
            except ValueError:
                continue
            policies[cat] = CategoryPolicy(
                category=cat,
                action=act,
                priority=row.priority,
                enabled=row.enabled,
                description=row.description,
            )

        terms = [
            RestrictedTermRule(
                id=term_row.id,
                term=term_row.term,
                match_mode=TermMatchMode(term_row.match_mode),
                action=PolicyAction(term_row.action),
                enabled=term_row.enabled,
                description=term_row.description,
            )
            for term_row in term_rows
        ]
        custom = [
            CustomPatternRule(
                id=pat_row.id,
                name=pat_row.name,
                pattern=pat_row.pattern,
                action=PolicyAction(pat_row.action),
                enabled=pat_row.enabled,
                jurisdiction=pat_row.jurisdiction,
                description=pat_row.description,
            )
            for pat_row in pattern_rows
        ]
        return PolicyRuleSnapshot(policies=policies, restricted_terms=terms, custom_patterns=custom)
