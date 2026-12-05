"""Email classification rules engine (ticket workstream, spec 4).

Classification of incoming email is a configurable rules engine —
deterministic, org-owned, and auditable. A rule matches when ALL of
its specified conditions hold (within a list, ANY value matches, all
case-insensitive). The first matching rule in ``priority_order`` wins
and its ``set_fields`` are applied to the ticket. No AI provider is
configured (Phase 5 ``generate`` is an honest 501), so there is no
AI-based classification to fall back to — unmatched mail keeps
``classification = {}`` and a neutral category.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.ticket_workstream import EmailClassificationRule

ALLOWED_SET_FIELDS = {"category", "subcategory", "request_type", "impact", "urgency", "affected_service"}
VALID_IMPACT = {"low", "medium", "high"}
VALID_URGENCY = {"low", "medium", "high"}
VALID_REQUEST_TYPES = {"incident", "service_request", "problem"}


class ClassificationError(ValueError):
    """A business-rule violation (400 to the API caller)."""


def validate_rule_payload(*, match_conditions: dict, set_fields: dict) -> tuple[dict, dict]:
    """Validate a rule's conditions and set fields (400 on bad input)."""
    conditions = dict(match_conditions or {})
    fields = dict(set_fields or {})
    known_conditions = {"subject_contains", "body_contains", "from_domain", "to_address"}
    for key in conditions:
        if key not in known_conditions:
            raise ClassificationError(f"Unknown match condition: {key}")
        value = conditions[key]
        if key in ("subject_contains", "body_contains"):
            if not isinstance(value, list) or not value or not all(isinstance(v, str) and v.strip() for v in value):
                raise ClassificationError(f"{key} must be a non-empty list of strings")
        else:
            if not isinstance(value, str) or not value.strip():
                raise ClassificationError(f"{key} must be a non-empty string")
    for key in fields:
        if key not in ALLOWED_SET_FIELDS:
            raise ClassificationError(f"Cannot set field: {key}")
    if "impact" in fields and fields["impact"] not in VALID_IMPACT:
        raise ClassificationError(f"Invalid impact: {fields['impact']}")
    if "urgency" in fields and fields["urgency"] not in VALID_URGENCY:
        raise ClassificationError(f"Invalid urgency: {fields['urgency']}")
    if "request_type" in fields and fields["request_type"] not in VALID_REQUEST_TYPES:
        raise ClassificationError(f"Invalid request_type: {fields['request_type']}")
    return conditions, fields


def _contains(haystack: str | None, needle: str) -> bool:
    return bool(haystack) and needle.lower() in haystack.lower()


def _matches(rule: EmailClassificationRule, parsed: dict) -> bool:
    conditions = rule.match_conditions or {}
    subjects = conditions.get("subject_contains", [])
    bodies = conditions.get("body_contains", [])
    if subjects and not any(_contains(parsed.get("subject"), s) for s in subjects):
        return False
    if bodies and not any(_contains(parsed.get("body_text"), b) for b in bodies):
        return False
    if conditions.get("from_domain"):
        domain = (parsed.get("from_addr") or "").rsplit("@", 1)[-1].lower()
        if domain != conditions["from_domain"].strip().lower():
            return False
    if conditions.get("to_address"):
        to_list = parsed.get("to_addrs") or []
        wanted = conditions["to_address"].strip().lower()
        if not any(addr.lower() == wanted for addr in to_list):
            return False
    return True


def classify_email(session: Session, org_id: uuid.UUID, parsed: dict) -> dict:
    """First matching active rule wins. Returns a classification dict
    (``{}`` when no rule matches)."""
    rules = list(
        session.execute(
            select(EmailClassificationRule)
            .where(
                EmailClassificationRule.organization_id == org_id,
                EmailClassificationRule.is_active.is_(True),
            )
            .order_by(EmailClassificationRule.priority_order, EmailClassificationRule.created_at)
        ).scalars()
    )
    for rule in rules:
        if _matches(rule, parsed):
            fields = dict(rule.set_fields or {})
            return {
                "rule_id": str(rule.id),
                "rule_name": rule.name,
                "provenance": "rule",
                "fields": fields,
            }
    return {}
