# Staging environment values

This directory holds the committed, non-secret variable values for the
staging environment: `terraform.tfvars` (all documented defaults written
out explicitly) and this README (how to deploy, and what is still open).

## Deploy

All steps require explicit infrastructure approval from Miah, plus AWS
access. Nothing here provisions anything by itself.

```bash
cd infra/terraform

# 1. Backend first (once): create an S3 bucket + DynamoDB table for
#    remote state with encryption, then add the backend block to main.tf.
#    The state file contains secret values — never store it locally
#    long-term and never commit it.

# 2. Supply the three deploy-time values as env vars (never in a file):
export TF_VAR_acm_certificate_arn='arn:aws:acm:us-east-1:...'
export TF_VAR_db_password='...'   # strong generated password
export TF_VAR_jwt_secret='...'    # e.g. openssl rand -hex 32

# 3. Initialise (downloads the AWS provider), then review the plan.
terraform init
terraform plan -var-file=envs/staging/terraform.tfvars

# 4. Apply — ONLY with explicit infrastructure approval.
terraform apply -var-file=envs/staging/terraform.tfvars
```

After apply, the outputs give the ALB DNS name (`terraform output
alb_dns_name`), the ECR repository URL, the Cognito pool IDs, and the
Secrets Manager ARNs. Point DNS at the ALB (no Route 53 records are
managed here) and configure the GitHub secrets/vars in
`infra/ci-cd/github-actions.yml` from those outputs before enabling
the deploy workflow.

## What is still open before a deploy can run

- **Domain decision (Miah):** `acm_certificate_arn` and `domain_name`
  are commented out in `terraform.tfvars` until the staging domain is
  chosen and a validated ACM certificate exists in us-east-1.
- **AWS access (Miah):** no credentials are configured here; the
  account, the S3 remote-state backend, and the OIDC role for GitHub
  Actions (`AWS_ROLE_TO_ASSUME`) all wait on her access setup.
- **Alarm email:** `alarm_notification_email` is commented out; set it
  at deploy time to the address that should get CloudWatch alarms.

## Readiness check (Dec 1, 2026, no AWS CLI / no terraform in this VM)

Verified by reading the code — `terraform validate` / `plan` still need
to run on a machine with Terraform before any apply:

- All 32 variables in `variables.tf` are accounted for: 31 are used
  somewhere in the module; `domain_name` is declared but never
  referenced (outputs do not use it — cosmetic, reference-only).
- Every `var.*` reference resolves to a declared variable; all 12
  `.tf` files are brace/bracket/paren balanced.
- Dockerfile exists at the repo root (python:3.12-slim, `pip install
  -e .`, entrypoint runs `alembic upgrade head` then the ECS command);
  the API service runs `uvicorn app.main:app` on 0.0.0.0:8000 with a
  `/health` health check, the worker runs
  `celery -A app.tasks.celery_app worker`. The Terraform README's
  "No Dockerfile exists" note was stale and has been corrected.
- Secrets flow is sound: `db_password` / `jwt_secret` have no defaults
  and are never committed; values land in Secrets Manager and are
  injected as `NULL_JWT_SECRET` / `NULL_DATABASE_URL` (with
  `?sslmode=require`); the app reads them with the `NULL_` prefix.
- `.gitignore` now covers the root `terraform.tfvars` (the copy target
  in the module README) and `*.auto.tfvars`. The example file claimed
  `terraform.tfvars` was git-ignored when it was not — that gap is
  fixed. This directory's `terraform.tfvars` stays committed because it
  holds no secrets; never add one to it.
- CI: `.github/workflows/ci.yml` is the real test pipeline (locked
  pytest suite + ruff + OpenAPI + backup round-trip + Phase 6 security
  scans, with postgres:16 / redis:7 services). It has not run in
  GitHub Actions yet (backend push blocked). `infra/ci-cd/` is a
  separate deploy template, inert until configured.

## Known gaps to fix before enabling the deploy workflow

- `infra/ci-cd/github-actions.yml` runs plain `pytest -q` with no
  service containers in its test job. The suite has real
  order-dependence: give that job the same postgres:16 / redis:7
  services as `ci.yml` and run `bash scripts/run_tests_locked.sh -q`
  instead. (Not changed here — the file is inert until configured,
  and the change cannot be verified without an Actions run.)
- The Docker entrypoint's dev-seeding block referenced
  `scripts.seed_dev`, which was deleted in Phase 4; the block has
  been removed. Staging never sets `NULL_SEED_DEV_FIXTURES`.
- Staging relaxations to flip for production (not staging): single NAT
  gateway, single-node Redis, `deletion_protection = false`,
  `skip_final_snapshot = true`, ECR/S3 `force_delete = true`.
