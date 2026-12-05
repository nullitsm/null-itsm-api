"""Ticket workstream backend (specs 1-8) — dashboards/visibility, queue,
intake, email-to-ticket, Gmail provider, assignment groups, dynamic
technician assignment, @mentions.

Revision ID: 0024
Revises: 0023
Create Date: 2026-11-26

- New tables: assignment_groups, assignment_group_members,
  ticket_assignment_history, ticket_events, ticket_mentions,
  email_classification_rules, mailbox_oauth_tokens, gmail_oauth_states.
- New columns on tickets (assignment group/state, source, intake
  fields, provenance, original submission, classification),
  memberships (department_id, team_id — drives the view_team tier),
  email_mailboxes (oauth_token_id; password_encrypted becomes
  nullable for OAuth mailboxes), email_messages (review_reason).
- Seeds the new permission codes (dotted ticket/module codes per the
  specs; colon codes stay as legacy aliases) and re-syncs template
  grants (custom roles untouched).
- Backfills the 12 default assignment groups for every existing org.
- RLS follows the 0013/0014 pattern: standard org-scoped ALL policies
  on org tables; assignment history / events / mentions are append-only
  (SELECT + INSERT); gmail_oauth_states carries NO RLS by design — the
  OAuth callback is an unauthenticated browser redirect from Google,
  so the state lookup must work without a session context (rows hold
  only a state hash, org id, role, and expiry; no tokens, no PII).
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op
from app.models.ticket_workstream import (
    AssignmentGroup,
    AssignmentGroupMember,
    EmailClassificationRule,
    GmailOAuthState,
    MailboxOAuthToken,
    TicketAssignmentHistory,
    TicketEvent,
    TicketMention,
)
from app.permissions import (
    PERMISSIONS,
    ROLE_TEMPLATES,
    resolve_template_permissions,
)

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None

TABLES = [
    AssignmentGroup,
    AssignmentGroupMember,
    TicketAssignmentHistory,
    TicketEvent,
    TicketMention,
    EmailClassificationRule,
    MailboxOAuthToken,
    GmailOAuthState,
]

_ORG = "organization_id::text = current_setting('app.current_org_id', true)"

# (table, policy_name, command, using_expr, check_expr)
POLICIES = [
    ("assignment_groups", "assignment_groups_all", "ALL", _ORG, _ORG),
    ("assignment_group_members", "assignment_group_members_all", "ALL", _ORG, _ORG),
    ("ticket_assignment_history", "ticket_assignment_history_select", "SELECT", _ORG, None),
    ("ticket_assignment_history", "ticket_assignment_history_insert", "INSERT", None, _ORG),
    ("ticket_events", "ticket_events_select", "SELECT", _ORG, None),
    ("ticket_events", "ticket_events_insert", "INSERT", None, _ORG),
    ("ticket_mentions", "ticket_mentions_select", "SELECT", _ORG, None),
    ("ticket_mentions", "ticket_mentions_insert", "INSERT", None, _ORG),
    ("email_classification_rules", "email_classification_rules_all", "ALL", _ORG, _ORG),
    ("mailbox_oauth_tokens", "mailbox_oauth_tokens_all", "ALL", _ORG, _ORG),
]

RLS_TABLES = sorted({table for table, _, _, _, _ in POLICIES})

GRANT_SQL = """
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'null_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON '
            'assignment_groups, assignment_group_members, '
            'ticket_assignment_history, ticket_events, ticket_mentions, '
            'email_classification_rules, mailbox_oauth_tokens, '
            'gmail_oauth_states TO null_app';
    EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE null_owner IN SCHEMA public '
            'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO null_app';
    EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE null_owner IN SCHEMA public '
            'GRANT USAGE, SELECT ON SEQUENCES TO null_app';
  END IF;
END $$;
"""

# The 12 default assignment groups (same list as
# app.services.org_service.DEFAULT_ASSIGNMENT_GROUPS — duplicated here
# because migrations are snapshots and must not import service code).
DEFAULT_GROUPS = [
    ("Service Desk", "First-line support, ticket triage, password assistance, general troubleshooting.",
     ["General", "Access & Accounts", "Hardware", "Software"]),
    ("Endpoint Management", "Laptops, desktops, mobile devices, patching, software deployment, endpoint compliance.",
     ["Hardware", "Software", "Patching"]),
    ("Network Operations", "LAN, WAN, Wi-Fi, VPN, firewalls, DNS, DHCP, connectivity.", ["Network"]),
    ("Identity & Access Management", "Active Directory, Entra ID, SSO, MFA, account provisioning, access reviews.",
     ["Access & Accounts"]),
    ("Security Operations", "Security incidents, vulnerability remediation, threat detection, SIEM, endpoint security.",
     ["Security"]),
    ("Systems & Cloud Infrastructure", "Windows/Linux servers, virtualization, cloud platforms, storage, backups.",
     ["Software", "Hardware"]),
    ("Applications & Business Systems", "Enterprise applications, ERP, CRM, integrations, application support.",
     ["Software"]),
    ("Database Administration", "SQL databases, database performance, backups, permissions, recovery.", ["Database"]),
    ("Collaboration & Communications", "Microsoft 365, Exchange, Teams, email, telephony, video conferencing.",
     ["Software", "Access & Accounts"]),
    ("IT Infrastructure", "Data centers, hardware infrastructure, cabling, physical technology.",
     ["Hardware", "Network"]),
    ("IT Operations", "Monitoring, scheduled jobs, operational incidents, service availability.",
     ["General", "Network"]),
    ("Change & Release Management", "Change requests, CAB reviews, deployments, release coordination.", ["Change"]),
]

NEW_ORG_CODES = {
    "tickets.view_assigned",
    "tickets.view_team",
    "tickets.view_organization",
    "tickets.create",
    "tickets.update_assigned",
    "tickets.assign",
    "tickets.escalate",
    "tickets.resolve",
    "tickets.delete",
    "tickets.queue.view",
    "tickets.queue.manage",
    "tickets.assign_group",
    "tickets.reassign",
    "assignment_groups.view",
    "assignment_groups.create",
    "assignment_groups.update",
    "assignment_groups.manage_members",
    "assignment_groups.manage_escalations",
    "vulnerabilities.view",
    "vulnerabilities.view_details",
    "vulnerabilities.create_remediation_ticket",
    "vulnerabilities.run_scan",
    "vulnerabilities.manage",
    "endpoints.view",
    "endpoints.manage",
    "endpoints.execute_commands",
    "patching.view",
    "patching.deploy",
    "assets.view",
}


def _resync_template_grants(bind) -> None:
    """Grant missing template permissions to existing system-template roles.

    Same pattern as migration 0020: only roles whose name matches a
    system template are touched; custom roles keep exactly the grants
    their admin gave them (new codes are opt-in there).
    """
    from sqlalchemy.orm import Session as _Session

    from app.models.rbac import Permission, Role, RolePermission

    session = _Session(bind=bind)
    try:
        perm_by_code = {p.code: p.id for p in session.query(Permission).all()}
        for role in session.query(Role).all():
            template = ROLE_TEMPLATES.get(role.name)
            if template is None:
                continue
            wanted = set(resolve_template_permissions(template, catalog=PERMISSIONS))
            have = {
                pid
                for (pid,) in session.query(RolePermission.permission_id)
                .filter(RolePermission.role_id == role.id)
                .all()
            }
            for code in sorted(wanted):
                pid = perm_by_code.get(code)
                if pid is not None and pid not in have:
                    session.add(
                        RolePermission(
                            role_id=role.id,
                            permission_id=pid,
                            organization_id=role.organization_id,
                        )
                    )
        session.commit()
    finally:
        session.close()


def _add_column_if_missing(table: str, column: sa.Column) -> None:
    bind = op.get_bind()
    existing = {c["name"] for c in sa.inspect(bind).get_columns(table)}
    if column.name not in existing:
        op.add_column(table, column)


def _add_fk_if_missing(table: str, name: str, *args, **kwargs) -> None:
    """Create a foreign-key constraint unless one with this name exists."""
    bind = op.get_bind()
    row = bind.execute(
        sa.text("SELECT 1 FROM pg_constraint WHERE conname = :name"),
        {"name": name},
    ).first()
    if row is None:
        op.create_foreign_key(name, table, *args, **kwargs)


def _add_index_if_missing(table: str, name: str, columns: list[str]) -> None:
    bind = op.get_bind()
    existing = {ix["name"] for ix in sa.inspect(bind).get_indexes(table)}
    if name not in existing:
        op.create_index(name, table, columns)


def upgrade() -> None:
    bind = op.get_bind()
    for model in TABLES:
        model.__table__.create(bind, checkfirst=True)

    # --- New columns on existing tables --------------------------------
    # Idempotency note (same as 0022/0023): migration 0001 bootstraps
    # the schema with Base.metadata.create_all, so on a FRESH install
    # these columns, FKs, and indexes already exist (they are in the
    # live models) before this migration runs. Every add is guarded;
    # on an existing database upgraded from 0023 they are created here.
    _add_column_if_missing("tickets", sa.Column("assignment_group_id", sa.Uuid(), nullable=True))
    _add_fk_if_missing(
        "tickets", "fk_tickets_assignment_group", "assignment_groups",
        ["assignment_group_id"], ["id"], ondelete="SET NULL",
    )
    _add_index_if_missing("tickets", "ix_tickets_assignment_group_id", ["assignment_group_id"])
    _add_column_if_missing(
        "tickets", sa.Column("assignment_state", sa.String(20), nullable=False, server_default="unassigned")
    )
    _add_column_if_missing("tickets", sa.Column("source", sa.String(20), nullable=False, server_default="portal"))
    _add_column_if_missing("tickets", sa.Column("request_type", sa.String(20), nullable=True))
    _add_column_if_missing("tickets", sa.Column("subcategory", sa.String(100), nullable=True))
    _add_column_if_missing("tickets", sa.Column("affected_service", sa.String(255), nullable=True))
    _add_column_if_missing("tickets", sa.Column("affected_asset_id", sa.Uuid(), nullable=True))
    _add_fk_if_missing(
        "tickets", "fk_tickets_affected_asset", "assets",
        ["affected_asset_id"], ["id"], ondelete="SET NULL",
    )
    _add_index_if_missing("tickets", "ix_tickets_affected_asset_id", ["affected_asset_id"])
    _add_column_if_missing("tickets", sa.Column("impact", sa.String(20), nullable=True))
    _add_column_if_missing("tickets", sa.Column("urgency", sa.String(20), nullable=True))
    _add_column_if_missing("tickets", sa.Column("field_provenance", JSONB, nullable=False, server_default="{}"))
    _add_column_if_missing("tickets", sa.Column("original_submission", JSONB, nullable=True))
    _add_column_if_missing("tickets", sa.Column("classification", JSONB, nullable=False, server_default="{}"))

    _add_column_if_missing("memberships", sa.Column("department_id", sa.Uuid(), nullable=True))
    _add_fk_if_missing(
        "memberships", "fk_memberships_department", "departments",
        ["department_id"], ["id"], ondelete="SET NULL",
    )
    _add_index_if_missing("memberships", "ix_memberships_department_id", ["department_id"])
    _add_column_if_missing("memberships", sa.Column("team_id", sa.Uuid(), nullable=True))
    _add_fk_if_missing(
        "memberships", "fk_memberships_team", "teams",
        ["team_id"], ["id"], ondelete="SET NULL",
    )
    _add_index_if_missing("memberships", "ix_memberships_team_id", ["team_id"])

    op.alter_column("email_mailboxes", "password_encrypted", nullable=True)
    _add_column_if_missing("email_mailboxes", sa.Column("oauth_token_id", sa.Uuid(), nullable=True))
    _add_fk_if_missing(
        "email_mailboxes", "fk_email_mailboxes_oauth_token", "mailbox_oauth_tokens",
        ["oauth_token_id"], ["id"], ondelete="SET NULL",
    )
    _add_index_if_missing("email_mailboxes", "ix_email_mailboxes_oauth_token_id", ["oauth_token_id"])

    _add_column_if_missing("email_messages", sa.Column("review_reason", sa.String(100), nullable=True))

    # --- Permission catalog re-seed (idempotent) ------------------------
    for code, module, description in PERMISSIONS:
        bind.execute(
            sa.text(
                "INSERT INTO permissions (id, code, module, description) "
                "VALUES (gen_random_uuid(), :code, :module, :description) "
                "ON CONFLICT (code) DO NOTHING"
            ),
            {"code": code, "module": module, "description": description},
        )
    _resync_template_grants(bind)

    # --- Backfill the 12 default groups for every existing org --------
    import json

    for name, description, categories in DEFAULT_GROUPS:
        bind.execute(
            sa.text(
                "INSERT INTO assignment_groups "
                "(id, organization_id, name, description, supported_categories, escalation_config, is_active) "
                "SELECT gen_random_uuid(), o.id, :name, :description, "
                " CAST(:categories AS jsonb), CAST('{}' AS jsonb), true "
                "FROM organizations o "
                "ON CONFLICT (organization_id, name) DO NOTHING"
            ),
            {"name": name, "description": description, "categories": json.dumps(categories)},
        )

    op.execute(GRANT_SQL)

    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    for table, name, command, using, check in POLICIES:
        sql = f"CREATE POLICY {name} ON {table} FOR {command}"
        if using:
            sql += f" USING ({using})"
        if check:
            sql += f" WITH CHECK ({check})"
        op.execute(sql)


def _drop_column_if_exists(table: str, name: str) -> None:
    bind = op.get_bind()
    existing = {c["name"] for c in sa.inspect(bind).get_columns(table)}
    if name in existing:
        op.drop_column(table, name)


def _drop_constraint_if_exists(table: str, name: str) -> None:
    bind = op.get_bind()
    row = bind.execute(
        sa.text("SELECT 1 FROM pg_constraint WHERE conname = :name"),
        {"name": name},
    ).first()
    if row is not None:
        op.drop_constraint(name, table, type_="foreignkey")


def _drop_index_if_exists(table: str, name: str) -> None:
    bind = op.get_bind()
    existing = {ix["name"] for ix in sa.inspect(bind).get_indexes(table)}
    if name in existing:
        op.drop_index(name, table)


def downgrade() -> None:
    for table in (
        "gmail_oauth_states",
        "mailbox_oauth_tokens",
        "email_classification_rules",
        "ticket_mentions",
        "ticket_events",
        "ticket_assignment_history",
        "assignment_group_members",
        "assignment_groups",
    ):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    _drop_column_if_exists("email_messages", "review_reason")
    _drop_constraint_if_exists("email_mailboxes", "fk_email_mailboxes_oauth_token")
    _drop_index_if_exists("email_mailboxes", "ix_email_mailboxes_oauth_token_id")
    _drop_column_if_exists("email_mailboxes", "oauth_token_id")
    op.alter_column("email_mailboxes", "password_encrypted", nullable=False)
    _drop_constraint_if_exists("memberships", "fk_memberships_team")
    _drop_index_if_exists("memberships", "ix_memberships_team_id")
    _drop_column_if_exists("memberships", "team_id")
    _drop_constraint_if_exists("memberships", "fk_memberships_department")
    _drop_index_if_exists("memberships", "ix_memberships_department_id")
    _drop_column_if_exists("memberships", "department_id")
    # Drop the ticket FKs/indexes BEFORE their columns.
    _drop_constraint_if_exists("tickets", "fk_tickets_affected_asset")
    _drop_index_if_exists("tickets", "ix_tickets_affected_asset_id")
    _drop_constraint_if_exists("tickets", "fk_tickets_assignment_group")
    _drop_index_if_exists("tickets", "ix_tickets_assignment_group_id")
    for col in (
        "classification",
        "original_submission",
        "field_provenance",
        "urgency",
        "impact",
        "affected_asset_id",
        "affected_service",
        "subcategory",
        "request_type",
        "source",
        "assignment_state",
        "assignment_group_id",
    ):
        _drop_column_if_exists("tickets", col)
    # Remove the workstream permission codes (role grants first).
    bind = op.get_bind()
    for code in NEW_ORG_CODES:
        bind.execute(
            sa.text(
                "DELETE FROM role_permissions WHERE permission_id IN "
                "(SELECT id FROM permissions WHERE code = :code)"
            ),
            {"code": code},
        )
        bind.execute(sa.text("DELETE FROM permissions WHERE code = :code"), {"code": code})
