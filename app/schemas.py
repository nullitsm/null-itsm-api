"""Request/response schemas (Pydantic v2)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field

# --- Auth -----------------------------------------------------------------


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1)


class LoginResponse(BaseModel):
    status: str  # ok | mfa_required | org_required | no_org | password_change_required
    access_token: str | None = None
    refresh_token: str | None = None
    mfa_token: str | None = None
    org_select_token: str | None = None
    password_change_token: str | None = None
    user_id: str | None = None
    organizations: list[dict] | None = None


class MfaChallengeRequest(BaseModel):
    mfa_token: str
    code: str = Field(min_length=6, max_length=6)


class RefreshRequest(BaseModel):
    refresh_token: str


class LogoutRequest(BaseModel):
    refresh_token: str


class SelectOrganizationRequest(BaseModel):
    # Called with the org_select_token from a multi-org login; the user id
    # comes from that token, never from the request body.
    organization_id: uuid.UUID


class SwitchOrganizationRequest(BaseModel):
    refresh_token: str
    organization_id: uuid.UUID


class MfaEnrollResponse(BaseModel):
    secret: str
    otpauth_uri: str


class MfaVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str = Field(min_length=12)


class PasswordChangeRequest(BaseModel):
    """Forced password change (Phase 6): the password_change_token comes
    from a login that returned status=password_change_required. It is
    not a session token and authorises exactly this call."""

    password_change_token: str
    new_password: str = Field(min_length=12)


class AcceptInvitationRequest(BaseModel):
    token: str
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=12)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


# --- Organizations --------------------------------------------------------


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    slug: str | None = Field(default=None, max_length=100)


class OrganizationUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=255)


class OrganizationOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    is_active: bool
    is_dev_fixture: bool
    contact_email: str | None = None
    website: str | None = None
    industry: str | None = None
    size: str | None = None
    created_at: datetime


class OrganizationRegisterRequest(BaseModel):
    """Public registration: org profile + first administrator."""

    org_name: str = Field(min_length=1, max_length=255)
    org_email: EmailStr
    website: str | None = Field(default=None, max_length=255)
    industry: str | None = Field(default=None, max_length=100)
    org_size: str | None = Field(default=None, pattern="^(1-10|11-50|51-200|201-1000|1000+)$")
    admin_name: str = Field(min_length=1, max_length=255)
    admin_email: EmailStr
    password: str = Field(min_length=12)


class OrganizationRegisterOut(BaseModel):
    organization: OrganizationOut
    user_id: uuid.UUID
    # The new admin is signed in immediately (same shape as login).
    access_token: str
    refresh_token: str


class PolicyUpdate(BaseModel):
    enforce_least_privilege: bool | None = None
    require_approval_for_elevated: bool | None = None
    periodic_access_review: bool | None = None
    access_expiration: bool | None = None
    access_review_schedule: str | None = None


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    status: str
    is_owner: bool
    expires_at: str | None
    joined_at: str


class MembershipStatusUpdate(BaseModel):
    status: str  # active | suspended
    expires_at: datetime | None = None
    # Team membership for the view_team visibility tier (ticket
    # workstream): department/team assignment, set via the member
    # PATCH. Either may be null to clear it. When the key is absent the
    # field is left unchanged.
    department_id: uuid.UUID | None = None
    team_id: uuid.UUID | None = None


class MemberRemoveRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


class RecoveryTicketOut(BaseModel):
    ticket_id: uuid.UUID
    number: str
    asset_tag: str


class MemberRemoveOut(BaseModel):
    """Removal report: what the Remove action did, for the confirmation
    dialog and the Organization Users row."""

    user_id: uuid.UUID
    email: str
    full_name: str
    membership_status: str  # "deactivated"
    reason: str
    invitations_cancelled: list[uuid.UUID]
    assets_recovered: list[str]
    tickets_created: list[RecoveryTicketOut]
    sessions_revoked: int
    temp_grants_revoked: int


# --- Invitations ----------------------------------------------------------


class InviteRequest(BaseModel):
    email: EmailStr
    role_ids: list[uuid.UUID] = Field(default_factory=list)
    full_name: str = Field(default="", max_length=255)
    department: str = Field(default="", max_length=100)
    team: str = Field(default="", max_length=100)


class DeliveryOut(BaseModel):
    """One email delivery attempt, as reported by the API. Rendered bodies
    are never exposed. ``dev_recorded`` means the message was written to
    the local dev outbox and NOT actually sent."""

    status: str  # sent | failed | dev_recorded
    provider: str  # resend | dev
    provider_message_id: str | None = None
    attempts: int = 0
    last_error: str | None = None
    delivered: bool = False
    dev_recorded: bool = False


class InvitationOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str = ""
    department: str = ""
    team: str = ""
    status: str
    expires_at: datetime
    created_at: datetime
    # Development mode only (no email provider configured): the accept
    # link, returned on create/resend. Never returned when a provider is
    # configured. Never stored; the token itself is never logged.
    accept_url: str | None = None
    # Latest delivery attempt for this invitation, if any.
    delivery: DeliveryOut | None = None


class InvitationLookupOut(BaseModel):
    """Public invitation details for the accept page: name + email are
    pre-filled and locked; the invitee cannot change org or roles."""

    organization_name: str
    organization_slug: str
    email: str
    full_name: str
    department: str
    team: str
    roles: list[str] = []
    status: str
    expires_at: datetime


# --- Departments & teams ---------------------------------------------------


class DepartmentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = ""


class DepartmentOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: str
    created_at: datetime


class TeamCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    department_id: uuid.UUID | None = None
    description: str = ""


class TeamOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    department_id: uuid.UUID | None = None
    name: str
    description: str
    created_at: datetime


# --- Onboarding ------------------------------------------------------------


class OnboardingOut(BaseModel):
    organization_id: uuid.UUID
    current_step: str
    steps: dict[str, str] = {}
    completed_at: datetime | None = None


class OnboardingUpdate(BaseModel):
    step: str
    status: str  # complete | skipped | in_progress
    data: dict = Field(default_factory=dict)


# --- Dev email outbox (local testing only) ---------------------------------


class OutboxOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID | None = None
    scope: str
    to_email: str
    subject: str
    body: str
    created_at: datetime


# --- Platform invitations --------------------------------------------------


class PlatformInviteRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=255)
    role_id: uuid.UUID


class PlatformInvitationAcceptRequest(BaseModel):
    token: str = Field(min_length=1)
    password: str = Field(min_length=12)


class PlatformInvitationOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    role_id: uuid.UUID
    role_name: str = ""
    status: str
    expires_at: datetime
    created_at: datetime
    # Development mode only (no email provider configured): the accept
    # link, returned on create/resend. Never returned when a provider is
    # configured. Never stored; the token itself is never logged.
    accept_url: str | None = None
    # Latest delivery attempt for this invitation, if any.
    delivery: DeliveryOut | None = None


# --- Users & Roles --------------------------------------------------------


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    is_active: bool
    mfa_enabled: bool
    roles: list[str] = []


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: str = ""
    access_level: str = "Least Privilege"
    permission_codes: list[str] = Field(default_factory=list)


class RoleUpdate(BaseModel):
    description: str | None = None
    access_level: str | None = None


class RolePermissionsUpdate(BaseModel):
    permission_codes: list[str]


class RoleOut(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    access_level: str
    is_system: bool
    permissions: list[str] = []


class AssignRoleRequest(BaseModel):
    user_id: uuid.UUID
    role_id: uuid.UUID


class RevokeRoleRequest(BaseModel):
    user_id: uuid.UUID
    role_id: uuid.UUID


class ApprovalDecision(BaseModel):
    approve: bool


class ApprovalOut(BaseModel):
    id: uuid.UUID
    requested_by_id: uuid.UUID
    target_user_id: uuid.UUID
    role_id: uuid.UUID
    status: str
    created_at: datetime


class PermissionOut(BaseModel):
    code: str
    module: str
    description: str


# --- Audit ----------------------------------------------------------------


class AuditLogOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    actor_id: uuid.UUID | None
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    metadata: dict
    created_at: datetime


# --- Tickets (Phase 1 isolation proof) ------------------------------------


class TicketCreate(BaseModel):
    title: str = Field(min_length=1, max_length=255)
    description: str = ""
    priority: str = "medium"
    category: str = "General"


class TicketUpdate(BaseModel):
    status: str | None = None
    priority: str | None = None
    assignee_id: uuid.UUID | None = None


class TicketOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    number: str
    title: str
    description: str
    status: str
    priority: str
    category: str
    requester_id: uuid.UUID | None
    assignee_id: uuid.UUID | None
    # Ticket workstream (migration 0024): assignment lifecycle, intake
    # provenance, and classification.
    assignment_group_id: uuid.UUID | None = None
    assignment_state: str = "unassigned"
    source: str = "portal"
    request_type: str | None = None
    subcategory: str | None = None
    affected_service: str | None = None
    affected_asset_id: uuid.UUID | None = None
    impact: str | None = None
    urgency: str | None = None
    field_provenance: dict = {}
    original_submission: dict | None = None
    classification: dict = {}
    created_at: datetime
    updated_at: datetime
    # SLA state (Phase 2, migration 0005) — None when no policy matches.
    first_response_due_at: datetime | None = None
    resolution_due_at: datetime | None = None
    first_response_at: datetime | None = None
    resolved_at: datetime | None = None
    sla_policy_id: uuid.UUID | None = None
    sla_breached: bool = False


# --- Platform administration ----------------------------------------------
# The platform domain reuses the shared auth request/response schemas
# (LoginRequest, MfaChallengeRequest, RefreshRequest, LogoutRequest,
# MfaVerifyRequest, MfaEnrollResponse, LoginResponse, TokenResponse) and
# the shared role schemas (RoleCreate, RoleUpdate, RolePermissionsUpdate,
# RoleOut) — platform roles use the same shape as org roles, with the
# platform:* permission catalog instead of the org catalog.


class PlatformUserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=12)


class PlatformUserOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    is_active: bool
    mfa_enabled: bool
    source: str
    review_status: str
    roles: list[str] = []
    created_at: datetime


class AssignPlatformRoleRequest(BaseModel):
    role_id: uuid.UUID


class SupportGrantCreate(BaseModel):
    organization_id: uuid.UUID
    purpose: str = Field(min_length=1)
    expires_at: datetime


class SupportGrantOut(BaseModel):
    id: uuid.UUID
    platform_user_id: uuid.UUID
    organization_id: uuid.UUID
    purpose: str
    status: str
    granted_by_id: uuid.UUID | None
    approved_by_id: uuid.UUID | None
    expires_at: datetime
    created_at: datetime


class TenantOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    is_active: bool
    is_dev_fixture: bool
    created_at: datetime


class TenantUserOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    is_active: bool


class PlatformAuditLogOut(BaseModel):
    id: uuid.UUID
    actor_id: uuid.UUID | None
    organization_id: uuid.UUID | None
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    metadata: dict
    created_at: datetime


# --- Phase 5: subscriptions / usage / billing / ops / AI --------------------


class SubscriptionPlanOut(BaseModel):
    id: uuid.UUID
    slug: str
    name: str
    description: str
    seats_limit: int | None
    endpoints_limit: int | None
    tickets_per_month_limit: int | None
    storage_mb_limit: int | None
    features: dict
    price_cents: int | None
    currency: str
    billing_interval: str
    is_active: bool


class OrgSubscriptionOut(BaseModel):
    organization_id: uuid.UUID
    plan: str
    plan_name: str
    status: str
    started_at: datetime
    trial_ends_at: datetime | None
    current_period_start: datetime
    current_period_end: datetime
    cancelled_at: datetime | None


class AssignSubscriptionRequest(BaseModel):
    plan_slug: str
    status: str = "active"


class UsageOut(BaseModel):
    organization_id: uuid.UUID
    plan: str | None
    status: str | None
    trial_ends_at: datetime | None = None
    period_start: str | None = None
    period_end: str | None = None
    usage: dict
    limits: dict
    remaining: dict
    over_limit: dict


class UsageSnapshotOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    period_start: datetime
    period_end: datetime
    seats: int
    endpoints: int
    tickets: int
    storage_mb: int
    limits: dict
    over_limit: dict
    created_at: datetime


class UsageEventOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    dimension: str
    delta: int
    period_start: datetime
    source: str
    metadata: dict
    created_at: datetime


class BillingProviderOut(BaseModel):
    id: uuid.UUID
    name: str
    display_name: str
    status: str
    capabilities: dict
    config: dict


class ConfigureProviderRequest(BaseModel):
    # Non-secret settings only. Secrets are never accepted here.
    config: dict = {}


class CheckoutRequest(BaseModel):
    organization_id: uuid.UUID
    plan_slug: str


class OpsMetricsOut(BaseModel):
    collected_at: str
    uptime_seconds: int
    db_latency_ms: float | None
    redis_latency_ms: float | None
    celery_queue_depth: int | None
    counts: dict


class OpsAlertRuleCreate(BaseModel):
    name: str
    metric: str
    threshold: float
    comparison: str = "gt"
    window_minutes: int = 5
    channel: str = "log"
    webhook_url: str | None = None


class OpsAlertRuleUpdate(BaseModel):
    name: str | None = None
    threshold: float | None = None
    window_minutes: int | None = None
    channel: str | None = None
    webhook_url: str | None = None
    enabled: bool | None = None


class OpsAlertRuleOut(BaseModel):
    id: uuid.UUID
    name: str
    metric: str
    comparison: str
    threshold: float
    window_minutes: int
    channel: str
    webhook_url: str | None
    enabled: bool
    created_at: datetime


class OpsAlertOut(BaseModel):
    id: uuid.UUID
    rule_id: uuid.UUID
    metric: str
    observed_value: float
    threshold: float
    status: str
    detail: dict
    fired_at: datetime
    resolved_at: datetime | None


class TenantHealthOut(BaseModel):
    organization_id: uuid.UUID
    name: str
    slug: str
    is_active: bool
    created_at: str | None
    users: dict
    endpoints: dict
    tickets: dict
    onboarding: dict
    subscription: dict
    storage_mb: int
    last_activity_at: str | None
    sessions_revoked: int | None = None


class TenantUsageOut(BaseModel):
    organization_id: uuid.UUID
    name: str
    slug: str
    is_active: bool
    plan: str | None
    subscription_status: str | None
    usage: dict
    limits: dict
    over_limit: dict


class PlatformProvisionOrgRequest(BaseModel):
    """Platform-side org provisioning (Org Management dashboard).

    Distinct from public self-service registration: a platform admin
    creates the org + its first admin directly. The admin password is
    set here (min 12 chars) and is never returned; the new admin must
    change it on first sign-in (Phase 6 forced-change flow).
    ``plan_slug`` replaces the starter trial when given; otherwise the
    org starts on the 14-day trial.
    """

    org_name: str = Field(min_length=1, max_length=200)
    org_email: EmailStr
    website: str | None = None
    industry: str | None = None
    org_size: str | None = None
    admin_name: str = Field(min_length=1, max_length=200)
    admin_email: EmailStr
    admin_password: str = Field(min_length=12, max_length=200)
    plan_slug: str | None = None


class ProvisionedAdminOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str


class ProvisionedOrgOut(BaseModel):
    organization: TenantOut
    admin: ProvisionedAdminOut
    plan: str | None
    subscription_status: str | None


class TenantAuditOut(BaseModel):
    """One tenant audit-log entry (activity + audit history feed)."""

    id: uuid.UUID
    organization_id: uuid.UUID
    actor_id: uuid.UUID | None
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    metadata: dict
    created_at: datetime


class AiSuggestionCreate(BaseModel):
    suggestion_type: str
    title: str
    summary: str = ""
    payload: dict = {}
    source: str = "human"


class AiSuggestionOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    suggestion_type: str
    title: str
    summary: str
    payload: dict
    source: str
    status: str
    created_by_id: uuid.UUID | None
    reviewed_by_id: uuid.UUID | None
    reviewed_at: datetime | None
    applied_resource_id: str | None
    created_at: datetime


# --- Ticket workstream (assignment groups) ----------------------------------


class AssignmentGroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""
    manager_id: str | None = None
    supported_categories: list[str] = []
    escalation_config: dict = {}


class AssignmentGroupUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    manager_id: str | None = None
    supported_categories: list[str] | None = None
    escalation_config: dict | None = None
    is_active: bool | None = None


class AssignmentGroupOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: str
    manager_id: uuid.UUID | None = None
    is_active: bool
    supported_categories: list
    escalation_config: dict
    created_at: datetime
    updated_at: datetime


class GroupMemberIn(BaseModel):
    user_id: uuid.UUID


class AssignGroupBody(BaseModel):
    group_id: uuid.UUID
    reason: str = ""
    note: str = ""


class AssignTechnicianBody(BaseModel):
    user_id: uuid.UUID
    reason: str = ""
    note: str = ""


class ReturnToQueueBody(BaseModel):
    reason: str = ""


class EligibleTechnicianOut(BaseModel):
    user_id: uuid.UUID
    full_name: str
    email: str
    initials: str
    job_title: str
    roles: list[str]
    groups: list[str]
    status: str


# --- Ticket workstream (intake) ---------------------------------------------


class IntakeCreate(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    description: str = ""
    category: str = "General"
    subcategory: str | None = None
    request_type: str = "incident"
    affected_service: str | None = None
    affected_asset_id: str | None = None
    impact: str = "medium"
    urgency: str = "medium"
    priority: str | None = None
    requester_id: str | None = None
    assignment_group_id: str | None = None


class PriorityMatrixIn(BaseModel):
    matrix: dict[str, str]


# --- Ticket workstream (email classification rules) -------------------------


class ClassificationRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""
    match_conditions: dict
    set_fields: dict
    priority_order: int = 0
    is_active: bool = True


class ClassificationRuleUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    match_conditions: dict | None = None
    set_fields: dict | None = None
    priority_order: int | None = None
    is_active: bool | None = None


class ClassificationRuleOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: str
    match_conditions: dict
    set_fields: dict
    priority_order: int
    is_active: bool
    created_at: datetime
    updated_at: datetime


# --- Ticket workstream (mentions) -------------------------------------------


class MentionAutocompleteOut(BaseModel):
    user_id: uuid.UUID
    full_name: str
    email: str
    initials: str
    job_title: str
    status: str
