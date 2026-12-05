"""Ticket workstream models (migration 0024).

- ``assignment_groups`` / ``assignment_group_members`` — org-level
  assignment groups (12 defaults seeded at provisioning; configurable
  per org). Groups are the unit tickets are assigned to before a
  technician is picked.
- ``ticket_assignment_history`` — append-only record of every
  assignment transition (group and technician, actor, reason).
- ``ticket_events`` — append-only unified ticket timeline events
  (created, status/priority changes, assignments, escalation,
  resolution, comments). Comments live in ``ticket_comments``; the
  timeline endpoint merges the two chronologically.
- ``ticket_mentions`` — structured @mention records on internal
  notes (comment_id + mentioned user; unique per pair).
- ``email_classification_rules`` — configurable rules that classify
  inbound email into ticket fields (the rules engine is the
  deliverable; AI classification is "where enabled" only and no
  provider is connected).
- ``mailbox_oauth_tokens`` — per-org, per-role Gmail OAuth tokens.
  Refresh tokens are Fernet-encrypted at rest; access tokens are
  Fernet-encrypted too. Never logged, never returned by the API.
- ``gmail_oauth_states`` — ephemeral OAuth authorization states
  (10-minute expiry, single-use). This table carries NO RLS: the
  OAuth callback is an unauthenticated browser redirect from Google,
  so the state lookup must work without a session context. A row holds
  only a random state hash, the org id, the mailbox role, and the
  PKCE/code verifier material — no tokens, no PII beyond the org id.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_col, tz_col, updated_at_col, uuid_pk


def _org_col() -> Mapped[uuid.UUID]:
    return mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )


def _user_col(nullable: bool = True) -> Mapped[uuid.UUID | None]:
    return mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=nullable, index=True)


class AssignmentGroup(Base):
    __tablename__ = "assignment_groups"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_assignment_group_org_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_col()
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    manager_id: Mapped[uuid.UUID | None] = _user_col()
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    # Ticket categories this group supports, e.g. ["Network", "Hardware"].
    supported_categories: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    # Escalation rules, e.g. {"sla_breach_minutes": 240, "escalate_to_group_id": "..."}.
    escalation_config: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()


class AssignmentGroupMember(Base):
    __tablename__ = "assignment_group_members"
    __table_args__ = (
        UniqueConstraint("group_id", "user_id", name="uq_assignment_group_member"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_col()
    group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assignment_groups.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = created_at_col()


class TicketAssignmentHistory(Base):
    """Append-only assignment transitions (SELECT + INSERT at the policy level)."""

    __tablename__ = "ticket_assignment_history"

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_col()
    ticket_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    previous_group_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assignment_groups.id", ondelete="SET NULL"), nullable=True
    )
    new_group_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assignment_groups.id", ondelete="SET NULL"), nullable=True
    )
    previous_assignee_id: Mapped[uuid.UUID | None] = _user_col()
    new_assignee_id: Mapped[uuid.UUID | None] = _user_col()
    assigned_by_id: Mapped[uuid.UUID | None] = _user_col()
    reason: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    note: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    created_at: Mapped[datetime] = created_at_col()


class TicketEvent(Base):
    """Append-only unified timeline events (SELECT + INSERT at the policy level).

    ``event_type``: created | status_changed | priority_changed |
    group_assigned | assigned | returned_to_queue | escalated |
    resolved | reopened | commented | note_added. ``summary`` carries
    the machine-readable transition (old/new values, actor).
    """

    __tablename__ = "ticket_events"

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_col()
    ticket_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    actor_id: Mapped[uuid.UUID | None] = _user_col()
    summary: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    created_at: Mapped[datetime] = created_at_col()


class TicketMention(Base):
    """One structured @mention on an internal note. Unique per
    (comment, mentioned user) — mentioning the same technician twice
    in one note still creates exactly one mention record (and one
    notification). Append-only."""

    __tablename__ = "ticket_mentions"
    __table_args__ = (UniqueConstraint("comment_id", "mentioned_user_id", name="uq_ticket_mention"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_col()
    comment_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ticket_comments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ticket_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tickets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mentioned_user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mentioned_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = created_at_col()


class EmailClassificationRule(Base):
    """One configurable inbound-email classification rule.

    ``match_conditions`` conditions (all must hold; empty match matches everything):
    {"subject_contains": [...], "body_contains": [...],
     "from_domain": "example.com", "to_address": "tickets@..."}.
    ``set_fields`` applied when the rule matches:
    {"category": ..., "subcategory": ..., "request_type": ...,
     "impact": ..., "urgency": ..., "affected_service": ...}.
    Rules are evaluated in ``priority_order`` (lowest first); the first
    matching rule wins. ``is_active`` lets admins disable a rule
    without deleting it.
    """

    __tablename__ = "email_classification_rules"

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_col()
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(String(500), nullable=False, server_default="")
    match_conditions: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    set_fields: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    priority_order: Mapped[int] = mapped_column(Integer, nullable=False, server_default="100")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()


class MailboxOAuthToken(Base):
    """One OAuth token set for one mailbox role in one organization.

    ``role``: support | notifications | tickets. The refresh token
    (and the access token) are Fernet-encrypted with
    ``NULL_FIELD_ENCRYPTION_KEY`` — never plaintext, never logged, never
    returned by the API. A row exists only after the account holder
    completes the Google consent grant; without it the role's provider
    fails closed (no false success).
    """

    __tablename__ = "mailbox_oauth_tokens"
    __table_args__ = (UniqueConstraint("organization_id", "role", name="uq_mailbox_oauth_token_org_role"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_col()
    # support | notifications | tickets
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    refresh_token_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    access_token_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    access_token_expires_at: Mapped[datetime | None] = tz_col()
    scopes: Mapped[list] = mapped_column(JSONB, nullable=False, server_default="[]")
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()


class GmailOAuthState(Base):
    """Ephemeral OAuth authorization state (no RLS — see module docstring).

    Created by the authorize endpoint, consumed once by the callback,
    expired after 10 minutes. ``state_hash`` is the SHA-256 of the
    random state value sent to Google; the raw state is never stored.
    """

    __tablename__ = "gmail_oauth_states"

    id: Mapped[uuid.UUID] = uuid_pk()
    state_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # support | notifications | tickets
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    requested_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    expires_at: Mapped[datetime] = tz_col(nullable=False)
    created_at: Mapped[datetime] = created_at_col()


TICKET_WORKSTREAM_TABLES = [
    AssignmentGroup,
    AssignmentGroupMember,
    TicketAssignmentHistory,
    TicketEvent,
    TicketMention,
    EmailClassificationRule,
    MailboxOAuthToken,
    GmailOAuthState,
]
