"""Phase 5 — NULL Intelligence suggestions (minimal, honest).

An ``ai_suggestion`` is a recorded recommendation — entered by a human
or an integration — that a privileged org user may review. Suggestions
never execute anything on their own: applying one requires human
approval (status ``approved``) and executes only a whitelisted action
through the normal service layer, as the approver, with a full audit
trail. No suggestion generator is connected in Phase 5; the
``generate`` endpoint is an honest 501 until an AI provider is
approved and configured.

``suggestion_type``: ticket.create | change.create | patch.scan |
vulnerability.remediate | other. Only ``ticket.create`` is executable
in Phase 5 (``apply`` for any other type is a 501 naming the gap).
``status``: pending | approved | rejected | applied | expired.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_col, tz_col, updated_at_col, uuid_pk


def _org_fk(nullable: bool = False) -> Mapped[uuid.UUID | None]:
    return mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=nullable,
        index=True,
    )


class AiSuggestion(Base):
    __tablename__ = "ai_suggestions"

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_fk()
    suggestion_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    # Action payload, e.g. {"title": ..., "priority": ..., "category": ...}
    # for ticket.create. Validated at apply time, never trusted blindly.
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    # Where the suggestion came from: "human" | "integration:<name>".
    # No "model" source exists until a provider is approved.
    source: Mapped[str] = mapped_column(String(100), nullable=False, server_default="human")
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default="pending")
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    reviewed_at: Mapped[datetime | None] = tz_col()
    # The resource created by apply (e.g. ticket id), when applicable.
    applied_resource_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()


# Suggestion types apply() knows how to execute (via the normal service
# layer, as the approver, audited). Everything else is an honest 501.
APPLYABLE_SUGGESTION_TYPES = {"ticket.create"}
