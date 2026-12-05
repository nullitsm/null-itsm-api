# NULL ITSM API — Security Model

This document states how the backend protects tenants, identities, and
audit data. It is a description of what is implemented and verified, not
an aspiration. Anything marked "gated" is code-only until the named
approval exists.

## 1. Multi-tenancy (the non-negotiable)

- Every tenant-owned row carries `organization_id`.
- PostgreSQL Row-Level Security is enabled on every tenant table
  (migrations 0001–0008). Policies are enforced for the application role
  `null_app`, which owns nothing and has no `BYPASSRLS`.
- RLS is enabled, NOT forced: owner-owned SECURITY DEFINER functions must
  bypass RLS to read a credential row before any context exists (see
  `docs/DECISIONS.md`). The app never connects as the owner.
- Per-request context is `SET LOCAL app.current_org_id` /
  `app.current_user_id` / `app.current_platform_user_id`, set server-side
  from the authenticated session — never from a client-supplied org id
  alone. `SET LOCAL` dies with the transaction, so context cannot leak
  between requests.
- Tenant resolution: the token's org claim or the `X-Organization-Id`
  header is only a *request*; an active membership is the authority.
  Cross-org access returns 404 (never reveals existence) or 403.
- Background jobs are tenant-aware (Celery tasks carry `org_id`).
- Verified by tests: API-level isolation, raw-SQL RLS checks as the app
  role, cross-org insert rejection, no-context invisibility.

## 2. Two administrative domains

Organization users and platform admin users are separate models,
separate sessions, separate roles, separate permission namespaces, and
separate JWT types (`access` vs `platform_access`).

| | Organization domain | Platform domain |
|---|---|---|
| Identity | `users` (+ `memberships`) | `platform_users` |
| Roles | `roles` (per-org) | `platform_roles` (global) |
| Permissions | org catalog (no `platform:*` code) | `platform:*` catalog (17 codes) |
| Sessions | `sessions` | `platform_sessions` (+ `mfa_verified`) |
| Audit | `audit_logs` | `platform_audit_logs` |
| RLS context | `app.current_org_id` + `app.current_user_id` | `app.current_platform_user_id` (no org context) |

Rules enforced in the backend (not navigation visibility):
- Org roles can never grant platform permissions (the org catalog has no
  such code; the org role editor rejects `platform:`-prefixed codes).
- Platform roles cannot be assigned through the org role editor.
- No auto-conversion: an org admin is never a platform admin.
- Only Platform Super Admin holds `platform:roles:manage` and may
  grant/revoke the Platform Super Admin role.
- Platform `*:manage` permissions require an MFA-verified token
  (`mfa: true`); `*:read` works without MFA. Refresh preserves the `mfa`
  claim from the session row, never from the presented token.
- Platform access to tenant data requires an explicit, time-boxed
  `platform_access_grants` row, enforced in the database
  (`platform_support_list_org_users`) and written to the platform audit
  log. Without a grant the tenant-users endpoint returns `[]`.
- A platform session sets no org context, so org tables are invisible to
  it through the ORM; tenant reads go only through the grant-checked
  SECURITY DEFINER functions.

## 3. Authentication

- Passwords: Argon2id (`hash_password` / `verify_password`). Minimum 12
  characters. Never plaintext, never in the repo.
- Refresh / invitation / password-reset tokens: opaque, stored ONLY as
  SHA-256 hashes. Raw tokens are shown once and never persisted.
- Access tokens: JWT HS256 (dev issuer) / RS256 via JWKS when
  `NULL_OIDC_ISSUER` is set (production: AWS Cognito — **gated on
  infrastructure approval**). 15-minute lifetime; refresh tokens 7 days,
  rotated on every use (old token revoked; reuse fails).
- MFA: TOTP (pyotp). Enrollment shows the secret + provisioning URI once.
  Login with MFA enabled returns a short-lived `mfa` token; the access
  token is issued only after the challenge. Privileged platform access
  requires the `mfa` claim (see §2).
- Password reset: always-200, no enumeration (unknown emails get the same
  response). Invitation acceptance creates the user + membership + roles.
- Registration: public `POST /api/v1/auth/register` (5/min) creates the
  org + first admin + owner membership + Organization Administrator
  grant + default departments + onboarding record, then signs the admin
  in. It never creates a platform administrator; an existing admin
  email is refused (409) so nobody can attach an org to someone else's
  account. Invitations are single-use, SHA-256-hashed, bound to email
  + org, and expire after 48 hours (`invitation_days = 2`); resend
  rotates the token. Org and platform invitations are separate tables
  and flows — an org invitation can never create a platform admin.
  With SMTP unconfigured, invitation mail goes to the `dev_email_outbox`
  table (local testing only) and the accept link is returned to the
  inviting admin; the raw token is never logged.
- Sessions expire; logout revokes; login anomalies are audited.
- Rate limiting (slowapi, shared limiter in `app/rate_limit.py`): login
  10/min, MFA challenge 10/min, registration 5/min, password-reset request 5/min. Disabled
  in tests via `limiter.enabled = False` on the one shared instance.

## 4. Authorization

- Permission-based, per organization (org domain) or platform-wide
  (platform domain). Missing permission → 403, audited.
- **Grant-scope rule:** an actor may only grant permissions they hold.
  Enforced on role creation, permission configuration, role assignment,
  and invitation roles (both domains).
- **Self-escalation prevention:** no self role assignment, no
  self-revocation of privileged roles, no self-suspension. Revoking the
  last owner's Organization Administrator role (or the last Platform
  Super Admin's role) is refused.
- **Elevated access:** when the org policy requires approval, assigning a
  Privileged/Full Access role creates a pending `AccessApproval` instead
  of granting; an administrator decides it.
- **Access expiration:** memberships and invitations carry `expires_at`;
  a Celery task suspends expired memberships hourly.
- Failed authorization attempts are audited.

## 5. Audit (append-only)

- Every event records organization, actor, action, resource type,
  resource id, timestamp, outcome, metadata.
- Covered: authentication events, membership changes, invitations, role
  assignments, permission modifications, admin changes, failed
  authorization attempts, sensitive operations, platform tenant reads.
- Append-only by design: the RLS policy set contains NO UPDATE/DELETE
  policy for `audit_logs` / `platform_audit_logs`, and no write API
  exists. PostgreSQL's default-deny updates/deletes zero rows (verified
  by test — see `docs/DECISIONS.md`).

## 6. Secrets and transport

- Secrets only via environment variables (`.env.example`, never real
  secrets in the repo, never secrets in frontend code).
- Production secrets live in AWS Secrets Manager; TOTP secrets are
  encrypted at rest in production (KMS). **Gated on infrastructure
  approval.**
- HTTPS in production (ALB + ACM — **gated**). Local dev is HTTP on
  localhost only.
- CORS: development origins only by default; production sets
  `NULL_CORS_ORIGINS` explicitly.

## 7. Data protection and integrity

- Vulnerability findings: real engines, real CVE/KEV data, real stored
  evidence. Simulated states are clearly labelled. Never invent findings
  or claim simulated commands ran on real devices.
- GRC features help customers manage compliance; they do NOT make NULL
  certified. Never claim certification.
- Backups / DR / RTO/RPO: **planned in Phase 5, gated on infrastructure
  approval**. No backup exists yet; do not claim one does.
- Input validation on every endpoint (Pydantic); request-id logging;
  validation errors return 422 with per-field details.

## 8. Known gaps (Phase 2)

- OIDC production provider (Cognito) not provisioned — local dev JWT
  issuer only. **Gated.**
- No WAF, no centralized SIEM ingestion, no automated security testing
  pipeline yet (Phase 5 / Tier 1).
- Agent command allowlisting and signed agent updates are defined in the
  Phase 3 contract (`docs/API_CONTRACT.md` §9) and implemented on the
  backend side (job types are allowlisted server-side; the agent repo
  itself does not exist yet, so no real device enforces the allowlist
  yet). Update checks return `download_url: null` — no artifact storage
  is configured, so no update is ever offered.
- SAML ACS validates assertions but mints no session (SSO session
  issuance is out of scope for Phase 2); portal login rejects
  MFA-enabled users (no MFA challenge step in the portal).
- Collision detection is not built (Phase 2, Tier 2).
- No sample data: there are no dev fixtures or demo records in the repo
  (removed Nov 26, 2026). A fresh database is empty; tests build their
  own data in the test database via `tests/factories.py`.

## 9. Phase 2 additions (Nov 26, 2026)

- **Third token type:** portal sessions use JWT type `portal_access`
  (60 min, recorded by SHA-256 hash in `portal_sessions`). A portal
  token never authenticates a non-portal endpoint; an org `access`
  token never authenticates a portal endpoint. Portal endpoints scope
  to the caller's own records (another user's ticket/request is 404).
- **SCIM bearer tokens:** `scim_tokens` rows hold only SHA-256 hashes;
  the raw token is shown once at creation. Lookup goes through the
  SECURITY DEFINER function `auth_get_scim_token_by_hash` (exact-hash
  match, at most one row). A token is bound to its org server-side —
  the client never supplies the org id.
- **SAML ACS is unauthenticated by design** (the IdP posts the
  assertion): the provider row is resolved through the SECURITY
  DEFINER function `auth_get_identity_provider_by_id`, which returns
  public config only (never secrets). Assertions are validated with
  `python3-saml`; an unvalidatable assertion is never accepted, and a
  validated assertion mints no session.
- **Field encryption:** per-org mailbox passwords, OIDC client secrets,
  and license keys are Fernet-encrypted at rest (`app/crypto.py`,
  key from `NULL_FIELD_ENCRYPTION_KEY`). Encryption fails closed
  (503) when no key is configured — secrets are never stored plaintext
  as a fallback. Service-account / API-credential secrets are stored
  only as SHA-256 hashes and shown once at creation.
- **Sweep enumeration:** Celery sweeps enumerate organizations through
  the grant-checked SECURITY DEFINER function `list_organization_ids()`
  (migration 0008, ids only) and the narrower
  `email_list_active_mailbox_orgs()` (migration 0006). Per-org work is
  always RLS-scoped to the enumerated id.
- **Offboarding** (`POST /api/v1/assets/offboard`) is one transaction:
  suspend membership, revoke sessions, create recovery tickets,
  return assets, revoke temp grants, audit with the full report.
  Offboarding the org owner is refused.
- **Attachments are metadata only:** file bytes go to the storage
  backend when configured; when storage is unconfigured the upload
  endpoint returns 503 and stores nothing. File content is never
  stored in the database.
- **Append-only additions:** `asset_lifecycle_events` (SELECT+INSERT
  RLS only, like the audit logs) and the same rule for
  `knowledge_feedback` / `survey_responses`.

## 10. Phase 3 additions (Nov 26, 2026)

- **Device authentication:** enrollment tokens and device tokens are
  stored only as SHA-256 hashes; raw values are shown once at creation.
  Pre-auth lookups go through SECURITY DEFINER functions
  (`auth_get_enrollment_token_by_hash`,
  `auth_get_endpoint_by_device_token`) — exact-hash match, at most one
  row. Enrollment tokens are single-use and consumed atomically (a
  concurrent second enroll with the same token gets 401). A device
  token authenticates only its own device's agent endpoints; it
  confers no user permissions and cannot call any user endpoint.
  Revoking an endpoint (or its token) makes every agent call 401.
- **Agent jobs are server-allowlisted by type** (`patch_scan`,
  `patch_deploy`, `vuln_scan`, `inventory_refresh`); the backend never
  sends arbitrary shell strings, and a job is issued only to the device
  it names, only when the issuing user held the relevant permission at
  issue time. Delivery is at-most-once; results are attributable to
  the device that ran them. A failing downstream result handler is
  audited (`agent.job_result_handler_failed`) and swallowed so the
  device's recorded result survives — a device's result is ground
  truth, and the apply functions are idempotent.
- **Vuln engine credentials:** Greenbone (and future engine) passwords
  are Fernet-encrypted at rest (`app/crypto.py`, key from
  `NULL_FIELD_ENCRYPTION_KEY`); storing one with no key configured
  fails closed with 503, never plaintext. Secrets are never returned
  by the API (`has_password` only). SNMP communities are stored
  encrypted the same way and never returned.
- **Global tables without RLS:** `agent_releases` and `cve_catalog`
  are public, non-tenant data (a release catalog and public CVE/KEV
  data). They carry no `organization_id` and no RLS policy — by
  design, not by omission. Everything org-scoped in Phase 3 uses the
  standard RLS ALL policy.
- **Verification flow authorization:** issuing a verification
  `vuln_scan` job is authorized by the verify call's
  `vulnerabilities:manage` permission; the job payload carries only
  the finding id (`verify_finding_id`). A finding can reach
  `remediated` only through the remediate → verify flow (direct PATCH
  to `remediated` is 400), so verification evidence (agent rescan or
  imported rescan) is always attached before a finding can become
  `verified`.
- **No invented findings:** scan results, patch findings, and
  vulnerability findings come only from agent results, engine polls,
  or operator imports. CVE/KEV data comes only from the real NVD API
  and CISA KEV feed; a failed sync leaves the catalog unchanged.

## 11. Phase 4 additions (Nov 26, 2026)

- **API keys:** raw key shown once at creation; only the SHA-256 hash
  is stored; lookups go through the SECURITY DEFINER function
  `auth_get_api_key_by_hash` (exact-hash match). A key authenticates
  only its own org — `X-Organization-Id`, when present, must match
  the key's org (else 403) — and its scopes ARE permission codes, so
  the same `require_permission` gates apply. A present-but-invalid
  Bearer token is a 401 and never falls through to key auth. Endpoints
  that need a user identity (`/auth/me`, logout, MFA, notification
  list/read-all, `/organizations/mine`, change approve/reject) reject
  API keys with 403 (`get_user_principal`). `last_used_at` is stamped
  on successful key auth.
- **Webhook secrets + integration credentials:** Fernet-encrypted at
  rest under `NULL_FIELD_ENCRYPTION_KEY` (same store as vuln engine
  passwords); creation fails closed without a key — there is no
  plaintext fallback. Webhook payloads are HMAC-SHA256 signed
  (`X-NULL-Signature`) with the per-webhook secret; the secret is
  returned once at creation and never again. Delivery rows are
  append-only.
- **Status page public endpoint:** `GET /api/v1/status/public/{slug}`
  needs no auth and returns incidents + updates only (resolved via the
  SECURITY DEFINER `status_page_org_id_by_slug`); no other org data is
  reachable through it.
- **GRC honesty:** control `status` is derived only — an active
  exception → `exception`, the latest assessment outcome →
  `satisfied`/`failed`/`in_progress`, none → `not_assessed`.
  `satisfied` records that an assessment passed; it is not a
  certification claim and must never be presented as one.
- **Automation cannot break writes:** automation rules and webhook
  emission run after the ticket write commits; a failing rule action
  is recorded on the run as failed/partial and never fails the ticket
  write, and `emit_event` never raises into the request.

## 12. Phase 5 additions (Nov 26, 2026)

- **Suspension is enforced at every identity path:** login,
  select/switch-organization, MFA completion, refresh, Bearer <redacted>
  principal resolution, API-key principal resolution, and portal
  principal resolution all refuse a suspended org (403). Suspending
  also revokes every live refresh session for the org. Multi-org users
  keep their other, active orgs.
- **Limit enforcement denies before mutation:** `check_limit` runs
  before the ticket/invite/enroll/attachment write and writes the
  `USAGE_LIMIT_EXCEEDED` audit row (committed before raising) so a
  denied attempt is itself auditable. Denial is 403 with a
  machine-readable detail — never 402.
- **No-subscription orgs are unlimited by design:** the absence of a
  subscription row means no limits, so dev/factory orgs and any org
  created before Phase 5 keep working. A plan is only ever assigned
  explicitly (registration trial, or a platform admin).
- **Billing has no money path:** checkout/invoice are honest 501s; the
  provider registry holds no secrets (`ConfigureProviderRequest` takes
  non-secret settings only); no provider credential is accepted or
  stored anywhere in Phase 5.
- **Security headers:** `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`,
  `Permissions-Policy: camera=(), microphone=(), geolocation=()`;
  `Strict-Transport-Security` only when `NULL_ENV=production`.
- **Rate limits (Phase 5):** a 2000/hour default on the shared limiter
  plus 10/minute on both invitation-send endpoints (org + platform).
  Registration stays 5/minute, login/MFA 10/minute, password-reset
  5/minute.
- **Ops alerting is platform-only:** `ops_alert_rules` / `ops_alerts`
  are readable/writable only under a platform identity; the beat task
  runs under a platform session with the nil UUID as its identity and
  audits with `actor_id=None` (it is not a human — no real platform
  user is impersonated). Webhook delivery from an alert rule is
  best-effort with a 5s timeout and never raises into evaluation.
- **AI suggestions cannot self-execute:** review (approve/reject) and
  apply are separate human steps; apply is whitelisted to
  `ticket.create` only and runs through the normal service layer as
  the approver, with the monthly ticket cap applied. No AI provider is
  connected (`POST /ai/generate` is a 501).
- **Template-grant re-sync (migration 0020):** role permissions are
  materialized rows, so new catalog codes are invisible to
  pre-existing roles until granted. The migration re-applies the
  system templates (`*` for Organization Administrator and Platform
  Super Admin) to existing roles. Custom roles are never touched — new
  codes are opt-in there, so no org's custom role silently gains a
  permission.
- **Org Management dashboard — tenant audit is platform-visible
  (audited read, no support grant):** a platform admin reading a
  tenant's audit history (`GET /tenants/{org_id}/audit`) is the same
  class of read as health aggregates — it is itself audit-logged
  (`PLATFORM_TENANT_AUDIT_READ`) but does not need a time-boxed
  support grant. The per-user PII list (`GET /tenants/{org_id}/users`)
  stays grant-gated (`platform:support:read`): aggregates and audit
  metadata are operationally necessary for platform administration,
  individual user records are not.
- **Platform provisioning uses the one provisioning path:** the
  platform-side `POST /tenants` calls the same
  `registration_service.register_organization` as public registration
  (two entry points, one implementation), so the org, admin,
  membership, roles, departments, trial, and onboarding are created
  identically. The platform-set admin password is never returned in
  any response. **Phase 6:** the new admin must change it on first
  sign-in — see section 13 (forced password change).
- **Registration flushes before returning (Phase 5 fix):** the session
  runs with `autoflush=False`, so `register_organization` now flushes
  before returning, while still scoped to the new org. Without this,
  the `org.registered` audit row only flushed at the caller's commit —
  after a platform caller restored the platform (empty-org) context —
  and the INSERT violated the `audit_logs` RLS policy. The public
  endpoint's explicit flush after registration is now redundant but
  harmless.

## 13. Phase 6 additions (Nov 26, 2026) — production hardening

- **Production config fails closed:** with `NULL_ENV=production` the
  app refuses to boot with a placeholder or short (<32 chars) JWT
  secret, a `CHANGE_ME` database password, a missing/invalid Fernet
  field-encryption key, no explicit `NULL_CORS_ORIGINS`, or debug
  enabled. All problems are reported at once, before serving. Every
  required production variable is documented in `.env.example` and in
  `docs/PRODUCTION_CHECKLIST.md`.
- **CORS lockdown:** production requires at least one explicit
  `NULL_CORS_ORIGINS` entry (fail closed if unset); development
  accepts `development` or `dev` and adds the local frontend origins
  (including :8124). A production boot without an OIDC issuer logs a
  loud warning — Cognito is required by the runbook (see
  `docs/PRODUCTION_CHECKLIST.md`).
- **Forced password change for provisioned accounts:** accounts whose
  password was chosen by someone else (platform provisioning via
  `POST /tenants`, and the platform admin directory) carry
  `must_change_password`. Their first sign-in returns
  `password_change_required` with a short-lived, single-use
  `password_change` token and NO session; the change endpoint clears
  the flag, revokes all sessions, and audits. The token cannot call
  any other endpoint. Public registration and invitation acceptance
  leave the flag clear; a self-service password reset clears it.
- **Per-account login throttle (delays, not lockout):** after 5 free
  failed logins in a rolling 15-minute window, each further attempt
  pays a doubling delay (2s, 4s, 8s, 16s, capped at 30s), applied
  before the password check so the delay leaks nothing about account
  existence. Unknown emails are counted too. The counter clears on
  success and is only recorded while throttling is enabled (a disabled
  throttle accumulates nothing). Redis down fails open; the 10/minute
  IP rate limit still applies. Lockout was deliberately NOT chosen: a
  lockout lets anyone deny a victim their account (see
  `docs/DECISIONS.md`).
- **Refresh-token reuse detection:** sessions carry `revoked_reason`
  (`rotated` | `logged_out` | `revoked`). A ROTATED token presented
  again past the 10-second grace window (`NULL_REFRESH_REUSE_GRACE_SECONDS`)
  is treated as theft: the whole session family is revoked and
  audited (`auth.session_revoked`, `reason=refresh_token_reuse`). A
  replay inside the window is a concurrent-client retry (plain 401,
  family intact); logged-out/admin-revoked tokens never trigger the
  family kill.
- **Portal sign-in matches the main login:** the portal used to reject
  MFA-enabled users outright and its login had no IP limit or
  per-account throttle. It now returns `mfa_required` + `mfa_token`
  and completes MFA at `POST /portal/auth/mfa` (TOTP verified with
  the same primitives as the main flow; the session is minted only
  after the code verifies). Portal login carries the 10/minute IP
  limit and the per-account throttle. The explicit-organization path
  now enforces the Phase 5 rule that suspended organizations are
  invisible to the portal (it previously checked the membership but
  not the suspension).
- **CI security scanning:** `.github/workflows/ci.yml` has a parallel
  `security` job — pip-audit against the locked `requirements.txt`
  (fails on any known vulnerability), bandit `-r app -ll` (fails on
  Medium+), gitleaks over full history with `.gitleaks.toml`. The
  workflow is still untested in GitHub Actions (the Phase 5 push is
  blocked by the GitHub App 403) — the header says so.
- **Dependency audit (Phase 6):** FastAPI 0.116.2 → 0.165.0 and
  Starlette 0.48.0 → 1.10.0, closing 12 vulnerabilities (6 unique
  CVEs, two in reachable paths: `request.form()` and per-request
  `request.url` reconstruction). `defusedxml` replaces `xml.etree` in
  the Greenbone XML parser (B314). Two accepted Medium findings carry
  `# nosec` with written justification (0.0.0.0 dev bind; SNMPv2c
  discovery). `requirements.txt` is the locked 78-pin set CI installs.
  Orphan packages `pgserver` + `psutil` were removed (nothing imports
  them; conftest uses the system PostgreSQL).
- **Audit tamper evidence — assessed, not hash-chained:** `audit_logs`
  / `platform_audit_logs` are append-only (no UPDATE/DELETE RLS
  policy, no mutation path in the app), which stops application-level
  tampering. It does NOT stop a database superuser, and hash-chaining
  would not either without a key held outside the database — the HMAC
  key would live in the same environment until Secrets Manager exists
  (AWS-gated), and a chain head adds a serialization point on every
  audit write. The production control is external: ship audit rows to
  an append-only SIEM store (CloudWatch Logs / SIEM ingestion in the
  runbook) and add HMAC hash-chaining with a Secrets-Manager-held key
  as a post-launch hardening item. See `docs/DECISIONS.md`.
- **Known gap, unchanged (pre-existing):** failed-login and
  failed-MFA audit rows on the main login path are discarded — the
  audit row is added to the session, then the 401 raises and `get_db`
  rolls the transaction back before the row flushes. The portal MFA
  failure audit does NOT have this problem: it sets the RLS org
  context explicitly and commits before raising. Fixing the main-login
  path the same way is deferred (it needs the audit write committed
  independently of the login transaction).
- **Phase 2 gaps, assessed in Phase 6:** SAML ACS still mints no
  session — deferred, needs a product decision on JIT provisioning
  and IdP MFA trust; the current behaviour is the safe default
  (validates the assertion, returns the subject, never accepts an
  unvalidated assertion as a login). Collision detection is still not
  built — deferred, it is a collaboration feature, not a security
  control. Portal MFA is FIXED (see above).

## 14. Ticket workstream additions (Nov 26, 2026)

- **Permission gates must be real checks, not dependency factories:**
  `require_any_permission` is a FastAPI dependency factory — calling
  it inline in an endpoint body returns the dependency and checks
  nothing. All 23 inline call sites in the new routers were no-ops,
  so the new endpoints were effectively ungated until the workstream
  tests caught a requester reaching the queue with a 200. The fix is
  `deps.check_any_permission(principal, {...})`, the plain-function
  form, used at every inline gate. Any future inline gate must use
  it; the factory is only for `Depends(...)`.
- **RLS context dies at commit — one transaction per request:**
  the RLS context is `SET LOCAL` to the transaction. Two failures
  came from this: (a) building a response from an ORM object after
  `session.commit()` — the refresh SELECT runs with no context and
  raises; responses are now built before commit everywhere in the
  new code; (b) mention notifications created after the comment
  commit ran in a fresh transaction with no org context and the
  INSERT violated the notifications policy — notifications are now
  created in the same transaction as the comment (a rollback takes
  them with it, which is also the correct "only on successful save"
  semantics).
- **Ticket visibility tiers + queue rule:** list/detail/comments/
  attachments/links/timeline are filtered server-side by the
  caller's tier (`view_organization` / `view_team` /
  `view_assigned`; legacy `tickets:read` alone = organization tier).
  A caller holding `tickets.queue.view` or `tickets.queue.manage`
  additionally sees UNASSIGNED tickets at any tier. Outside the tier
  a ticket is a 404, never a 403. Internal notes are visible only to
  ticket-working staff — the Employee/Requester role holds
  `tickets:comment` (for its own replies), and that does NOT entitle
  it to read staff internal notes; requesters cannot create internal
  notes either.
- **Mention privacy:** mentions are structured `mentions: [user_id]`
  validated server-side (org member, verified, active, can view the
  ticket); autocomplete returns only mentionable users; access is
  revalidated when a notification is opened; public replies never
  trigger mentions; internal notes are never emailed to requesters;
  mention emails are off by default (`notifications.mention_email`).
  No cross-tenant mentions are possible — the candidate set is
  org-scoped and the ticket check is per-org.
- **Gmail OAuth token storage:** OAuth tokens live server-side only
  in `mailbox_oauth_tokens`, Fernet-encrypted at rest
  (`NULL_FIELD_ENCRYPTION_KEY`, fails closed without it), never
  logged, never returned by the API. The OAuth state row
  (`gmail_oauth_states`) holds only a SHA-256 state hash, an org id,
  and a role — no RLS by design, because the callback is an
  unauthenticated browser redirect from Google; states are
  single-use with a 10-minute expiry. Tokens auto-refresh on use;
  a failed refresh marks the mailbox disconnected (never a false
  success). No app passwords anywhere in the design. **Live Gmail
  verification is deferred** — it needs Miah's OAuth consent grants
  for the three Gmail accounts (the third, nulltickets@gmail.com, is
  still unconfirmed as created).
- **System-context data access:** email intake runs with no
  authenticated user, so the organizations SELECT policy (active
  membership required) hides the org row. Migration 0025 adds the
  least-privilege SECURITY DEFINER function
  `org_priority_matrix_overrides(org_id)`, which returns only that
  org's stored matrix overrides — the same pattern as the 0001
  pre-auth lookup functions. It is the only way the ingest path
  reads org settings.
- **Email ingest hardening:** HTML is sanitized with a stdlib
  HTMLParser stripper (no bleach in deps); attachments are
  metadata-only (10 MB cap, executables blocked); the Gmail provider
  raises loudly on attachments rather than silently dropping them;
  unknown senders are stored with `review_reason: "unknown_sender"`
  and no ticket is created; spoofing protection comes from the
  verified-route org identification (never a sender-provided org id)
  plus the existing SPF/DKIM-aware ingest checks.
- **Known gaps, unchanged from the workstream:** TOTP secrets are
  still plaintext (KMS-gated); no independent penetration test; CI
  untested in GitHub Actions.
