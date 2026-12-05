# Phase 5 — Commercial SaaS readiness (coordinator working notes)

Baseline: 389/389 tests pass (locked script, ~80s). Head 0af6a43. Do NOT push.

## Workstreams
1. **Subscriptions / entitlements / limits / usage** — migration 0020 tables
   (subscription_plans + 3 seeded plans, org_subscriptions, usage_events,
   usage_snapshots), subscription_service (live counts from real tables,
   limit checks, trial assignment at registration), enforcement hooks
   (invite/accept seats, user create seats, ticket create monthly cap,
   endpoint enroll cap, attachment storage cap). Enforcement ONLY when a
   subscription exists AND the plan limit is non-null — factory orgs have
   no subscription, so all 389 existing tests stay green.
2. **Billing architecture ONLY** — billing_providers registry (none +
   stripe not_configured), billing_service, 501s for checkout/invoice/
   provider-configure (except "none"). No payments, no credentials.
3. **Multi-tenant admin** — tenant health + usage overview + suspend/
   reactivate (organizations.is_active), suspension enforced in
   get_principal + _api_key_principal + org login. Sessions (refresh
   tokens) revoked on suspend.
4. **Production readiness** — ops metrics endpoint, alert rules + alerts
   + Celery beat evaluation, security headers middleware, rate-limit
   review (new limits on register/invite/reset), backup/restore scripts
   + test + DR runbook (RTO 4h / RPO 1h TARGETS), OpenAPI completeness
   check + test, perf smoke script, CI workflow (code-only).
5. **NULL Intelligence (minimal, honest)** — ai_suggestions table +
   CRUD + approve/reject + apply for whitelisted type ticket.create only
   (executes via itsm_service after approval, audited). No generator is
   connected; suggestions are human/integration-entered. Generate → 501.

## Files to create
- app/models/subscriptions.py (plans, org_subscriptions, usage_events, usage_snapshots, billing_providers)
- app/models/ops.py (ops_alert_rules, ops_alerts)
- app/models/ai.py (ai_suggestions)
- alembic/versions/0020_phase5_subscriptions_ops.py
- app/services/subscription_service.py, billing_service.py, ops_service.py, tenant_service.py, ai_service.py
- app/routers/subscriptions.py, billing.py, ops.py, ai.py
- app/tasks/ops_tasks.py (alert evaluation, monthly usage snapshot) + beat wiring
- scripts/backup_postgres.sh, restore_postgres.sh, test_backup_restore.sh, check_openapi.py, perf_smoke.py
- docs/DR_RUNBOOK.md, docs/BILLING.md
- tests/test_phase5_subscriptions.py, test_phase5_billing.py, test_phase5_tenants.py, test_phase5_ops.py, test_phase5_ai.py, test_phase5_backup.py, test_phase5_security.py

## Files to modify
- app/permissions.py (ai:read, ai:manage; platform:ops:read, platform:ops:manage; templates)
- app/main.py (routers, security-headers middleware, default rate limit)
- app/rate_limit.py (default_limits)
- app/deps.py (suspension enforcement)
- app/services/auth_service.py (login suspension check)
- app/services/registration_service.py (assign trial subscription)
- app/services/org_service.py (seat checks in invite_technician, accept, remove? no — invite + accept + member create path)
- app/routers/users.py (seat check on create), app/routers/tickets.py or itsm_service (ticket cap), app/services/endpoint_service.py or agents router (endpoint cap), attachment upload (storage cap — check where)
- app/services/platform_service.py (tenant health/usage/suspend) + app/routers/platform.py (endpoints)
- app/tasks/celery_app.py (beat entries)
- app/audit.py (new action constants)
- docs/* (register, contract, data model, security, decisions, frontend integration, README)
- scripts/live_boot_check.py (extend with Phase 5 checks)
- infra/ci-cd + .github/workflows/ci.yml (code-only CI)

## Decisions (record in DECISIONS.md)
- Limit enforcement: 403 + machine-readable detail {code: "limit_exceeded", dimension, limit, current, plan} — NOT 402 (clients treat 402 inconsistently).
- No subscription row = no limits (dev/factory orgs unaffected).
- Seats = active memberships + pending invitations.
- Tickets metered per calendar month; storage = SUM(ticket_attachments.size_bytes).
- Suspension: organizations.is_active=false; enforced at auth (login + principal resolution); refresh tokens revoked on suspend.
- Billing: architecture only; every money-moving endpoint is an honest 501 until a provider is approved + configured.
- AI apply: whitelist ticket.create only; everything else 501.
- RTO 4h / RPO 1h are TARGETS for the reference deployment, not claims about dev.
