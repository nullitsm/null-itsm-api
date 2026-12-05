# NULL ITSM — Billing (Phase 5, architecture only)

## Current state: no billing provider is configured

There is **no payment provider, no production credential, and no way
to charge anyone**. This is deliberate: the user has not approved a
payment provider or production credentials. Everything in this
document describes the framework that a provider will plug into —
not a live billing system.

## What exists today

- **Plan catalog** (`subscription_plans`): three seeded plans.
  - `starter` — 25 seats / 100 endpoints / 1000 tickets per month /
    10240 MB storage, $0.00.
  - `professional` — 50 / 250 / 2500 / 51200 MB, $49.00/month.
  - `enterprise` — all limits `null` (unlimited), price `null`
    (contact sales).
  - Plans are a shared, read-only catalog (no RLS, same precedent as
    the `permissions` table). There is no create-plan endpoint; the
    catalog changes by migration.
- **Per-org subscription** (`org_subscriptions`): one row per org;
  status `trialing | active | past_due | suspended | cancelled`.
  Registration assigns a 14-day starter trial automatically.
- **Usage metering** (`usage_events` append-only feed +
  `usage_snapshots` monthly rollups): seats, endpoints, tickets per
  calendar month, storage in MB. Recorded at the point of the action
  (invite, ticket create, endpoint enroll, attachment upload, member
  removal, endpoint revoke).
- **Provider registry** (`billing_providers`): `none` (configured —
  the "no provider" state) and `stripe` (`not_configured`). The
  registry holds no secrets.
- **Platform endpoints**: providers list, configure (non-secret
  settings only), usage feed per tenant. Checkout and invoice
  creation are honest **501s**.

## What happens when a provider is approved (future work, not built)

1. The provider is added to the registry with its capabilities
   (subscriptions / invoices / metering).
2. Its credentials are stored **server-side only** (environment
   variables / secrets manager), never in frontend code or the repo.
3. Checkout creates a real provider checkout session; invoices are
   created from the `usage_events` feed (the feed is the billing
   source of truth, not a recomputation).
4. Webhook handling for payment events (success, failure, dispute)
   updates `org_subscriptions.status` (`past_due`, `suspended` on
   failed payment after dunning — dunning policy to be defined then).
5. Until then, `billing_configured` stays `false` and the org billing
   view says so explicitly.

## Rules that do not change

- Never charge without an approved provider + production credentials.
- Never store a provider credential in the database, the repo, or the
  frontend. `ConfigureProviderRequest` accepts non-secret settings
  only — this is enforced by design, not by convention.
- Never present a 501 as a success. A failed provider submission is
  reported as a failure, never as "email sent" / "payment processed".
- Usage metering is the billing source of truth; plan limits are
  enforced at the action (403 `limit_exceeded`), not at invoice time.
