# NULL ITSM — Unified Data Model

Status: Phase 1 implemented (migrations 0001–0003) and Phase 2
implemented (migrations 0004–0008, Nov 26, 2026). Later-phase entities
are **designed here so earlier schemas never need rework**; they are
implemented in their phases. Nothing in this document is a promise that
a later-phase table already exists — the "Phase" column says when each
entity lands.

Conventions (apply to every table):
- UUID primary keys (`uuid_pk()`), `created_at` / `updated_at` TIMESTAMPTZ.
- Every tenant-owned row carries `organization_id`; PostgreSQL RLS enforces
  it (see `docs/SECURITY.md`). Never trust a client-supplied org id.
- `organization_id` NULL means "system/global" (permission catalogs,
  platform roles, system role templates).
- Tokens (refresh / invitation / password-reset) are stored ONLY as SHA-256
  hashes. Passwords are Argon2id. TOTP secrets are opaque base32 strings.
- Audit tables are append-only: no UPDATE/DELETE RLS policy, no API.

## Phase 1 — implemented (migrations 0001, 0002)

### Organization domain (`app/models/platform.py`, `rbac.py`, `auth.py`, `audit.py`, `ticket.py`, `access.py`)

| Table | Key columns | Notes |
|---|---|---|
| `organizations` | id, name, slug (unique), settings JSONB, is_active, is_dev_fixture, created_by_id → users | `settings` holds the least-privilege policy + branding. `created_by_id` exists so the creator can read the row back at creation (no membership yet). |
| `users` | id, email (unique), password_hash, full_name, is_active, email_verified, mfa_enabled, mfa_secret, last_login_at | Global identity: one person, many orgs. |
| `memberships` | organization_id, user_id, status (active/invited/suspended/deactivated), is_owner, expires_at | Unique (org, user). The source of truth for membership. `deactivated` = removed by an admin (remove endpoint or PATCH status); the user row and audit history are kept. |
| `email_deliveries` | organization_id (nullable), scope (org/platform), org_invitation_id / platform_invitation_id (nullable, at most one), to_email, subject, template, provider, provider_message_id, status (sent/failed/dev_recorded), attempts, last_error, created_by_id, html_body, text_body | One row per outbound-email attempt batch (migration 0018). Bodies stored so retries re-send identically. RLS: org-scoped for org rows; platform-gated for platform rows. Partial unique indexes enforce at most one pending invitation per (org, email) / per platform email. |
| `permissions` | code (unique), module, description | Org catalog. **No `platform:*` code** (removed in 0002). |
| `roles` | organization_id (NULL = system template), name, description, access_level, is_system | Unique (org, name). Eight templates (see below). |
| `role_permissions` | role_id, permission_id, organization_id | Unique (role, permission). org copied from the role. |
| `user_roles` | organization_id, user_id, role_id, granted_by_id | Unique (org, user, role). |
| `sessions` | user_id, organization_id, refresh_token_hash, expires_at, revoked_at, ip_address, user_agent | Refresh sessions; access tokens are stateless JWTs. |
| `invitations` | organization_id, email, token_hash (unique), invited_by_id, status, expires_at, accepted_at | `invitation_roles` links roles to an invitation. |
| `password_resets` | user_id, token_hash (unique), expires_at, used_at | |
| `audit_logs` | organization_id, actor_id (nullable), action, resource_type, resource_id, outcome, metadata JSONB | Append-only. |
| `tickets` | organization_id, number (per-org INC-000001…), title, description, status, priority, category, requester_id, assignee_id | `ticket_counters` holds the per-org last_number (row-locked). |
| `access_approvals` | organization_id, requested_by_id, target_user_id, role_id, status, decided_by_id, decided_at | Elevated-access approval (org policy `require_approval_for_elevated`). |
| `access_reviews` | organization_id, reviewer_id, status, … | Periodic access review records. |

**Organization roles (seeded per org at provisioning)** — Organization
Administrator (Full Access, `*`), IT Operations (Privileged), Service Desk
Technician (Least Privilege), Endpoint Administrator (Privileged), Security
Analyst (Privileged), Change Manager (Privileged), Auditor (Read-Only),
Employee / Requester (Least Privilege). Plus org-created custom roles
within subscription limits (Phase 5).

### Platform domain (`app/models/platform_admin.py`, migration 0002)

A SEPARATE identity and authorization boundary. Platform users are internal
NULL personnel; they are not organization members and hold no org roles.

| Table | Key columns | Notes |
|---|---|---|
| `platform_users` | id, email (unique), password_hash, full_name, is_active, mfa_enabled, mfa_secret, source (bootstrap/invited/sso), review_status (approved/pending_review), last_login_at | `review_status='pending_review'` flags accounts that could not be classified safely during migration — manual review, never guessed. |
| `platform_permissions` | code (unique), module, description | 17 `platform:*` codes. Separate namespace; never visible to the org domain. |
| `platform_roles` | name (unique, global), description, access_level, is_system | Six templates: Platform Super Admin, Platform Administrator, Platform Support, Security Administrator, Billing Administrator, Platform Auditor. |
| `platform_role_permissions` | role_id, permission_id | Unique (role, permission). |
| `platform_user_roles` | platform_user_id, role_id, granted_by_id | Unique (user, role). |
| `platform_sessions` | platform_user_id, refresh_token_hash, expires_at, revoked_at, ip_address, user_agent, mfa_verified | `mfa_verified` added in migration 0003 (refresh preserves the MFA claim). |
| `platform_access_grants` | platform_user_id, organization_id, purpose, status (pending/active/revoked/expired), granted_by_id, approved_by_id, expires_at | Explicit, time-boxed cross-tenant support access. No grant → no tenant read. |
| `platform_audit_logs` | actor_id (platform user, nullable), organization_id (nullable), action, resource_type, resource_id, outcome, metadata JSONB | Append-only. `organization_id` is set when the event touched a tenant. |

**Platform authorization rules**
- Only Platform Super Admin holds `platform:roles:manage` and may
  grant/revoke the Platform Super Admin role.
- Platform Administrators manage platform users and assign non-Super-Admin roles.
- `*:manage` platform permissions require an MFA-verified token (`mfa: true`);
  `*:read` permissions work with `mfa: false`.
- Tenant reads by a platform admin require an active, unexpired grant and
  are enforced in the database (`platform_support_list_org_users`) and
  written to the platform audit log.
- An org token can never authenticate a platform endpoint and vice versa
  (distinct JWT types: `access` vs `platform_access`).

## Phase 2 — ITSM engine (implemented, migrations 0004–0008, Nov 26, 2026)

`requests` (service requests, linked to catalog items) + per-org
`request_counters` (REQ-000001…), `catalog_items` +
`catalog_categories`, `knowledge_articles` (+ `knowledge_feedback`),
`changes` (+ `change_approvals`, `change_tasks`, `change_counters`
CHG-000001…), `problems` (+ `known_errors`, `problem_counters`
PRB-000001…), `notifications` (in-app + email queue),
`ticket_comments` (internal notes vs public replies) +
`ticket_attachments` (metadata only — file bytes live in the storage
backend when configured, never in the DB) + `ticket_links`
(parent/child/related) + `ticket_templates` + `recurring_tickets` +
`major_incidents` + `surveys` + `survey_responses`, `sla_policies` (+
`business_hours`, `sla_breaches`, `escalation_rules`,
`escalation_events`; tickets carry `first_response_due_at`,
`resolution_due_at`, `first_response_at`, `resolved_at`,
`sla_policy_id`, `sla_breached`), `email_messages` (inbound
email-to-ticket + replies, Celery+IMAP/SMTP) + `email_mailboxes`,
`portal_sessions` (employee self-service; org branding in
`organizations.settings`), `imports`/`import_records`/`exports` (data
portability), `identity_providers` (SAML/OIDC config), `scim_tokens`,
`directory_sync_runs`, `directory_groups` +
`directory_group_memberships`, `service_accounts`, `api_credentials`,
`access_certifications` (+ `certification_items`),
`temporary_access_grants`.

**Asset lifecycle + software licensing were pulled into Phase 2** (Tier
1, per the Phase 2 brief) instead of Phase 3: `assets` (+
`asset_lifecycle_events` append-only, `asset_assignments`),
`purchase_orders`, `vendors`, `warranties`, `licenses` (+
`license_assignments`). Endpoints, patching, vulnerabilities, and CMDB
configuration items stay in Phase 3.

Sweep support: `list_organization_ids()` SECURITY DEFINER function
(migration 0008) lets Celery sweeps enumerate orgs — the app role cannot
read `organizations` without an RLS context. `email_messages` polling
has its own narrower function (`email_list_active_mailbox_orgs`,
migration 0006).

## Registration + onboarding + invitations (implemented, migration 0013, Nov 26, 2026)

`organizations` gains nullable profile columns from registration:
`contact_email`, `website`, `industry`, `size`. `invitations` gains
`full_name`, `department`, `team` (the invite form fields; the invitee
cannot change org or roles at accept time).

- `departments` (`organization_id`, `name` unique per org,
  `description`) + `teams` (`organization_id`, `department_id`
  nullable, `name` unique per org+department, `description`). Both
  carry the standard org-scoped RLS ALL policy. Registration creates
  the three defaults: IT Operations, Service Desk, Security.
- `org_onboarding` (`organization_id` PK, `current_step`,
  `steps` JSONB, `completed_at`). Steps: `profile`, `departments`,
  `invite_technicians`, `service_desk`, `business_hours_sla`,
  `assets_endpoints`, `finish`. Registration marks `profile`
  complete and starts at `departments`. Standard org-scoped RLS.
- `platform_invitations` (the platform domain's invitation table —
  separate from org `invitations`): `email`, `full_name`,
  `token_hash` (unique, SHA-256), `invited_by_id` →
  `platform_users`, `role_id` → `platform_roles`, `status`
  (`pending | accepted | expired | revoked`), `expires_at`,
  `accepted_at`. Gated on a non-empty platform context (like
  `platform_users`); never touches any organization.
- `dev_email_outbox` (`organization_id` nullable, `scope`
  `'org' | 'platform'`, `to_email`, `subject`, `body`): the local
  email sink. When SMTP is unconfigured the backend records the
  invitation email here instead of sending it; SELECT+INSERT only,
  org-scoped for `scope='org'`, platform-gated for `scope='platform'`.

Functions: `auth_get_invitation_by_token` replaced (DROP + CREATE —
CREATE OR REPLACE cannot change the return type) to also return org
name/slug, the pre-filled name/department/team, and the assigned role
names for the public accept page. New: `auth_get_platform_invitation_by_token`
(platform invitations) and `org_slug_exists(p_slug)` — slug
uniqueness must bypass RLS because at registration time the caller
belongs to no org yet and an ORM organizations SELECT sees nothing.

Permission catalog: `users:read` added (view users, departments,
teams); granted to the five staff templates (IT Operations, Service
Desk Technician, Endpoint Administrator, Security Analyst, Change
Manager) and to the Auditor via the computed `READ_PERMISSIONS` set;
Organization Administrator holds it via `*`. `invitation_days` is
now **2** (48-hour invitation expiry) and `app_url` (default
`https://nullitsm.github.io`) builds the accept links.

## Ticket workstream (implemented, migrations 0024–0025, Nov 26, 2026)

New columns on `tickets`: `assignment_group_id` → `assignment_groups`
(SET NULL), `assignment_state` (`unassigned | group_assigned |
technician_assigned`, default `unassigned`), `source`
(`portal | email | technician | api`, default `portal`),
`request_type`, `subcategory`, `affected_service`,
`affected_asset_id` → `assets` (SET NULL), `impact`, `urgency`,
`field_provenance` JSONB (per-field `auto_populated | user_provided |
system_inferred`), `original_submission` JSONB (the request verbatim),
`classification` JSONB (`{rule_id, rule_name, provenance: "rule",
fields}`). New columns on `memberships`: `department_id` →
`departments`, `team_id` → `teams` (both nullable, SET NULL) — team
membership drives the `view_team` visibility tier. `email_mailboxes`
gains nullable `oauth_token_id` → `mailbox_oauth_tokens`, and
`password_encrypted` becomes nullable (OAuth mailboxes have no
password). `email_messages` gains `review_reason` (e.g.
`unknown_sender`). `EmailMailbox.protocol` gains `gmail`.

- `assignment_groups` (`organization_id`, `name` unique per org,
  `description`, `manager_id` → `users`, `is_active`,
  `supported_categories` JSONB, `escalation_config` JSONB) +
  `assignment_group_members` (`group_id`, `user_id`, unique pair).
  Standard org-scoped RLS. 12 defaults seeded at registration and
  backfilled for existing orgs (migration 0024).
- `ticket_assignment_history` (append-only: `ticket_id`,
  `actor_id`, `previous_assignee_id`, `new_assignee_id`,
  `previous_group_id`, `new_group_id`, `action`
  `assigned | group_assigned | reassigned | returned_to_queue`,
  `reason`) + `ticket_events` (append-only unified timeline:
  `ticket_id`, `event_type`, `actor_id`, `summary` JSONB).
- `ticket_mentions` (`comment_id`, `ticket_id`,
  `mentioned_user_id`, `mentioned_by_id`; unique per
  comment+mentioned user; append-only).
- `email_classification_rules` (`organization_id`, `name`,
  `description`, `match_conditions` JSONB, `set_fields` JSONB,
  `priority_order`, `is_active`). First matching active rule wins.
- `mailbox_oauth_tokens` (`organization_id`, `role`
  `support | notifications | tickets` unique per org, `email_address`,
  `access_token_encrypted`, `refresh_token_encrypted`,
  `token_type`, `scope`, `expires_at`) — Fernet-encrypted, never
  returned by the API.
- `gmail_oauth_states` (`organization_id`, `state_hash` SHA-256,
  `role`, `requested_by_id`, `expires_at`) — **no RLS by design**:
  the OAuth callback is an unauthenticated browser redirect from
  Google; rows hold only a state hash, an org id, and a role.
  Single-use, 10-minute expiry.

Functions: `org_priority_matrix_overrides(p_org_id)` (migration
0025, SECURITY DEFINER, `null_app` EXECUTE) returns only the stored
`priority_matrix` overrides from an org's settings — the
organizations SELECT policy requires an active membership, which
unauthenticated email intake has, so the matrix is otherwise
unreachable from the ingest path.

Permission catalog: 142 codes after the workstream (was 117). New
dotted codes (`tickets.view_assigned`, `tickets.view_team`,
`tickets.view_organization`, `tickets.create`,
`tickets.update_assigned`, `tickets.assign`, `tickets.escalate`,
`tickets.resolve`, `tickets.delete`, `tickets.queue.view`,
`tickets.queue.manage`, `tickets.assign_group`, `tickets.reassign`,
`assignment_groups.view/create/update/manage_members/manage_escalations`,
`vulnerabilities.view/view_details/create_remediation_ticket/run_scan/manage`,
`endpoints.view/manage/execute_commands`, `patching.view/deploy`,
`assets.view`); the colon codes stay as legacy aliases and
enforcement accepts either form. Role templates grant both forms.
One pre-existing duplicate `reports:manage` catalog entry was
removed (Phase 4 duplicate, dead row under ON CONFLICT).

## Later phases — designed, not yet built

### Phase 3 — Endpoint + security engine (BUILT, Nov 26, 2026)

Migrations 0009–0012. All org-scoped tables carry the standard RLS ALL
policy; two tables are **global** (public, not tenant data) and have no
RLS: `agent_releases` (release catalog) and `cve_catalog` (CVE/KEV data).

- 0009 agent/endpoints: `enrollment_tokens` (SHA-256 hash, single-use,
  atomic consume), `endpoints` (device token SHA-256 hash; status
  `enrolled | online | offline | stale | unenrolled`),
  `endpoint_inventory` (append-only), `agent_jobs` (at-most-once
  delivery), `agent_releases` (GLOBAL). SECURITY DEFINER functions
  `auth_get_enrollment_token_by_hash`,
  `auth_get_endpoint_by_device_token`.
- 0010 patching: `patches`, `patch_scans`, `patch_findings` (partial
  unique index: one open row per endpoint+patch), `patch_deployments`,
  `patch_deployment_items`.
- 0011 vulnerabilities: `vuln_engines` (password Fernet-encrypted),
  `cve_catalog` (GLOBAL), `vuln_scans`, `scan_results` (append-only raw
  evidence), `vulnerability_findings` (partial unique index: one open
  row per endpoint+CVE), `remediation_tickets` (finding → ticket →
  patch → deployment → verification scan).
- 0012 CMDB/network: `configuration_items`, `ci_relationships`
  (no-self-link CHECK), `network_devices`, `network_interfaces`,
  `topology_links`, `service_dependencies`, `network_metrics`
  (append-only), `network_events`, `certificates`.
- Deferred (Tier 2): `on_call_schedules` + `on_call_rotations`.
  DNS/DHCP and syslog ingestion are not built either.

### Phase 4 — Enterprise operations (migrations 0014–0017) — BUILT Nov 26, 2026
`workflows` (+ `workflow_versions`, `workflow_runs`, `workflow_run_steps`
— execution history, retries, permissions), `automation_rules`
(+ `automation_runs`), `custom_forms` + `custom_fields` + `field_values`,
`dashboards` + `dashboard_widgets`, `reports` + `scheduled_reports`,
`webhooks` + `webhook_deliveries`, `integrations` (+ `integration_credentials`
— framework, not hardcoded vendors; priority Entra ID, Intune, Greenbone,
Defender, Slack, Teams, GitHub, Power BI), `api_keys` (developer portal),
`feature_flags` + `releases`, `status_page_incidents` (customer support +
status page), `grc_controls` (+ `grc_control_mappings` SOC 2 / ISO 27001 /
NIST CSF / CIS, `grc_evidence`, `grc_assessments`, `grc_exceptions`),
`entity_links` (cross-module links; allow-listed entity/link types).
**Honesty rule:** GRC features help customers manage compliance; they do
NOT make NULL certified — never claim certification.

### Phase 5 — Commercial SaaS (BUILT, Nov 26, 2026)

Migration 0020. `subscription_plans` (shared catalog, NO RLS —
same precedent as `permissions`), `org_subscriptions` (one row per
org; status `trialing | active | past_due | suspended | cancelled`),
`usage_events` (append-only metering feed: SELECT + INSERT only),
`usage_snapshots` (monthly rollup, unique org+period),
`billing_providers` (registry; readable by any authenticated identity,
writable by platform identity only), `ops_alert_rules` +
`ops_alerts` (platform identity only; alerts have NO foreign key to
the rule so deleting a rule does not erase history), `ai_suggestions`
(status `pending | approved | rejected | applied | expired`).
SECURITY DEFINER functions: `ops_platform_counts()`,
`platform_tenant_health(uuid)`, `platform_set_org_active(uuid, boolean)`,
`platform_revoke_org_sessions(uuid)`, `platform_usage_feed(uuid, int)`.
New permission codes: org `ai:read` / `ai:manage`; platform
`platform:ops:read` / `platform:ops:manage`. Migration 0020 also
re-syncs template grants for existing system-template roles (see
`docs/DECISIONS.md`).

### Later phases — designed, not yet built (remaining)

`threat_indicators` + `threat_actor_notes` (NULL Threat Intelligence,
building on the live threat map), `backups` + `restore_tests` (the
Phase 5 backup/DR procedures are scripts + a runbook, not tables).

## Cross-module linking (the unified-model promise)
A vulnerability links to its endpoint, its remediation ticket, its patch
deployment, and its verification scan. An asset links to its assigned
employee, its purchase order, its vendor, its warranty, and its licenses.
A change links to its CAB approval, its affected CIs, and its tickets.
No duplicated records, no disconnected modules; every link carries
`organization_id` and is RLS-scoped.
