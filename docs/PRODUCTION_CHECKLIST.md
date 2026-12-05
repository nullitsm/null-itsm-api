# NULL ITSM API — Production Security Checklist + Deployment Runbook

**Status: code-ready items are done. Nothing in this document provisions
anything — the AWS-gated items are enablement steps only, to be executed
after infrastructure approval. No real customer data until every
`BLOCKER` below is checked.**

How to use this file: work top to bottom. Each item is marked
**CODE-READY** (implemented in this repo — verify it) or **AWS-GATED**
(requires an AWS resource or decision — the steps are written out, the
resource does not exist yet). `BLOCKER` means the service must not hold
real customer data until it is done; `HARDENING` means it should be
done soon after launch.

---

## 0. Preconditions (CODE-READY — verify before anything else)

- [ ] The full locked suite is green on the exact commit being
      deployed: `bash scripts/run_tests_locked.sh -q` (476 tests).
- [ ] `ruff check app tests scripts` passes; `python scripts/check_openapi.py`
      passes; the CI `security` job is green (pip-audit, bandit, gitleaks).
- [ ] The deployed commit is the Phase 6 head (or later) — production
      config fails closed, forced password change, login throttle,
      refresh reuse detection, portal MFA, and the Starlette upgrade
      are all in it. Confirm with `git log --oneline -1` on the host.
- [ ] The GitHub App push 403 for `nullitsm/null-itsm-api` is resolved
      and the Phase 5 + Phase 6 commits are on `main` (parent-owned;
      this repo must not be deployed from an unpushed local head).

## 1. Secrets — BLOCKER (CODE-READY enforcement, AWS-GATED storage)

The app fails closed in production (see `app/config.py`,
`Settings._validate_production`): it refuses to boot with a
placeholder/short JWT secret, a `CHANGE_ME` database password, a
missing/invalid Fernet key, no explicit CORS origins, or debug on.
That enforcement is code; where the values LIVE is still to be done:

- [ ] **AWS-GATED — Secrets Manager:** store every production secret
      in AWS Secrets Manager (one secret per concern, not one blob):
      `NULL_JWT_SECRET` (≥32 chars, generated — `openssl rand -hex 32`),
      database password, `NULL_FIELD_ENCRYPTION_KEY` (Fernet,
      `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`),
      Resend API key, OIDC client secret (if the Cognito app client
      uses one). The application reads them from the environment at
      boot; the task/container definition injects them from Secrets
      Manager — secrets never appear in a task definition, an image,
      git, or a shell history file.
- [ ] **CODE-READY — verify the fail-closed boot:** on the staging host,
      start the app once with `NULL_ENV=production` and a placeholder
      secret and confirm it exits non-zero with the validation report
      (do not "fix" it by weakening the validator).
- [ ] **CODE-READY — no secrets in the repo:** `gitleaks detect`
      is green in CI; the only secret-shaped strings in the repo are
      the documented test/dev placeholders in `.env.example` and the
      test suite (which uses its own test-only values).
- [ ] **HARDENING — key rotation procedure:** document and rehearse
      rotating the JWT secret (issue new, accept old for one overlap
      window — requires code support: dual-secret verification, not
      yet implemented) and the Fernet field key (Fernet supports key
      rotation via `MultiFernet`; the rotation script is not yet
      written). Until then, rotation is a planned maintenance with a
      session invalidation (all refresh sessions revoked).

## 2. Identity — BLOCKER (AWS-GATED: Cognito)

- [ ] **AWS-GATED — Cognito user pool:** create the pool, configure the
      app client (no secret, or a secret stored per §1), and set
      `NULL_OIDC_ISSUER=https://cognito-idp.<region>.amazonaws.com/<pool-id>`.
      The app verifies RS256 tokens against the issuer JWKS
      (`app/security.py`, `OIDCVerifier`); without an issuer it logs a
      loud warning and runs on the HS256 dev issuer, which is NOT
      acceptable for production. Verify: boot in production with the
      issuer set and confirm the warning is gone; present a Cognito
      token to a protected endpoint and confirm it is accepted, and a
      locally-signed HS256 token is rejected.
- [ ] **AWS-GATED — MFA policy in Cognito:** require TOTP MFA for
      platform-privileged users at the IdP level (defence in depth —
      the app enforces MFA for privileged platform actions, but the
      IdP is the outer gate).
- [ ] **CODE-READY — forced password change:** provisioned platform
      admins must change their password on first sign-in
      (`must_change_password`, migration 0022). Verify in staging:
      provision an org, sign in as the new admin, confirm
      `password_change_required` and no session until the change.
- [ ] **CODE-READY — login throttle + reuse detection:** per-account
      progressive delays and refresh-token reuse family revocation are
      implemented and tested. Confirm Redis is reachable from the app
      in production (the throttle fails open without it — acceptable
      degradation, but log it; see §6).

## 3. Network / TLS — BLOCKER (AWS-GATED)

- [ ] **AWS-GATED — ALB + TLS:** terminate TLS at an Application Load
      Balancer with a current ACM certificate (TLS 1.2+ only, no
      TLS 1.0/1.1); the app listens on HTTP behind the ALB only.
      `Strict-Transport-Security` is already sent in production
      (`app/main.py`). Verify with `curl -I https://<host>/` — HSTS
      present, HTTP redirects to HTTPS.
- [ ] **AWS-GATED — security groups:** the database and Redis accept
      traffic ONLY from the application security group (no public
      ports, no 0.0.0.0/0 ingress). The app accepts traffic ONLY from
      the ALB security group.
- [ ] **CODE-READY — CORS:** `NULL_CORS_ORIGINS` must list exactly the
      production frontend origin(s) (e.g.
      `https://nullitsm.github.io`). The app refuses to boot in
      production without it. Verify a cross-origin request from any
      other origin is rejected.
- [ ] **AWS-GATED — WAF:** attach AWS WAF to the ALB with the managed
      rule sets (Core rule set, Known Bad Inputs, SQLi) and rate-based
      rules for the auth endpoints as a second layer behind the app's
      own 10/minute limits. Start in count mode, review, then block.

## 4. Data — BLOCKER (AWS-GATED: managed Postgres/Redis)

- [ ] **AWS-GATED — RDS PostgreSQL 16:** managed instance with
      encryption at rest (KMS), automated backups, and deletion
      protection. Apply migrations with `alembic upgrade head` from a
      one-off task (never from the app boot path). Verify the RLS
      policies are present (migration 0001 + 0022 + 0023).
- [ ] **AWS-GATED — ElastiCache Redis 7 (or MemoryDB):** TLS in
      transit, auth token stored per §1, `NULL_REDIS_URL` pointing at
      it. The login throttle and rate limiter depend on it.
- [ ] **AWS-GATED — KMS:** a customer-managed key for RDS encryption
      and for the Fernet field key's envelope (the TOTP secrets are
      still stored plaintext in `users`/`platform_users` — see §7,
      HARDENING — the Fernet key itself must be KMS-protected at rest
      in Secrets Manager).
- [ ] **CODE-READY — backups:** `scripts/backup_postgres.sh`,
      `scripts/restore_postgres.sh`, `scripts/test_backup_restore.sh`,
      `docs/DR_RUNBOOK.md`. RTO 4h / RPO 1h are TARGETS, not claims.
      **AWS-GATED — schedule them:** automate the backup on a 1-hour
      cadence (EventBridge → backup task, or RDS automated backups
      plus hourly `pg_dump` to S3), and run a restore rehearsal into a
      scratch database before launch, then quarterly.

## 5. Email — BLOCKER for invitations (CODE-READY code, AWS-GATED domain)

- [ ] **CODE-READY — Resend provider:** the backend sends via the
      provider abstraction with keys from env vars only; delivery
      attempts + provider message IDs are recorded; dev mode never
      reports a false success.
- [ ] **AWS-GATED — custom sending domain:** `onboarding@resend.dev`
      can only send to the account owner's address. Verify a domain in
      Resend (SPF/DKIM), set it as the sender, and re-run the live
      invitation test end to end (fresh invite → Yahoo receipt →
      accept → sign in) before launch.

## 6. Observability — BLOCKER (AWS-GATED: SIEM)

- [ ] **AWS-GATED — structured logs to CloudWatch:** ship the app logs
      (JSON) to CloudWatch Logs; alert on 5xx rate, failed-login rate,
      `refresh_token_reuse` revocations, and production-boot warnings
      (missing OIDC issuer, throttle Redis unavailable).
- [ ] **AWS-GATED — audit export (SIEM):** stream `audit_logs` and
      `platform_audit_logs` to an append-only external store
      (CloudWatch Logs / SIEM). This is the tamper-evidence control:
      the tables are append-only in-app, but a database superuser can
      still rewrite them — the external copy is what makes tampering
      detectable. **HARDENING (post-launch):** add HMAC hash-chaining
      to the audit tables with the key in Secrets Manager (see
      `docs/DECISIONS.md` — deferred until the key can live outside
      the DB).
- [ ] **CODE-READY — ops alerts:** the Phase 5 alert rules + beat task
      exist; wire at least one rule (failed-login spike, reuse
      revocation) to a real notification channel before launch.

## 7. Known gaps to close before or just after launch

- [ ] **HARDENING — TOTP secrets at rest:** `users.mfa_secret` and
      `platform_users.mfa_secret` are stored plaintext (KMS-gated per
      `docs/SECURITY.md` §3; the Fernet field key exists but the TOTP
      column is not yet encrypted). Encrypt the column with the Fernet
      field key before holding real MFA users, or accept the risk in
      writing with an expiry date.
- [ ] **HARDENING — main-login failure audits are discarded:** failed
      login / failed MFA audit rows on the main login path are rolled
      back with the 401 (see `docs/DECISIONS.md`). The portal MFA
      failure audit is persisted correctly. Fix the main path the same
      way (commit the audit independently of the login transaction).
- [ ] **DEFERRED (product decision) — SAML ACS mints no session:**
      needs a JIT provisioning policy (see `docs/DECISIONS.md`).
      Do not enable SAML SSO for customers until it is specified.
- [ ] **DEFERRED — collision detection:** not built; a collaboration
      feature, not a security control.
- [ ] **HONEST LIMIT — no independent test yet:** the backend has
      476 automated tests and CI scanning, but no independent
      penetration test. Commission one before holding real customer
      data at scale, and re-run it after any auth/session change.
- [ ] **HONEST LIMIT — CI untested in GitHub Actions:** the workflow
      mirrors local commands; watch the first real run and fix
      drift (runners, service health, gitleaks action version).

## 8. Deployment steps (once §0–§6 are checked)

1. Build the image from the deployed commit (`pip install -r
   requirements.txt` + `pip install -e . --no-deps` — the exact
   locked set; do not install unpinned).
2. Run migrations (`alembic upgrade head`) from a one-off task.
3. Boot with `NULL_ENV=production` and the §1 secrets injected;
   confirm the fail-closed validator passes and the OIDC warning is
   absent.
4. Smoke test: health endpoint, platform sign-in + MFA, org
   registration, invitation send/accept, portal login + MFA,
   suspended-org refusal.
5. Verify the WAF, TLS, and audit-export paths (§3, §6) from outside
   the VPC.
6. Rollback: the previous image tag + a database backup from §4.
   Schema migrations 0022/0023 are additive (new columns); rolling
   back the code without rolling back the schema is safe.

## 9. What "production-ready" does NOT mean yet

- No penetration test (see §7).
- No dual-secret JWT rotation support and no Fernet rotation script
  (see §1).
- No hash-chained audit log (see §6).
- The agent repository does not exist yet, so agent-side enforcement
  is not live; the API enforces server-side, which is what this
  checklist covers.
