# NULL ITSM API — staging environment values (non-secret only).
#
# This file is COMMITTED. It holds only the documented staging defaults
# from infra/terraform/variables.tf, written out explicitly so a deploy
# is reproducible: `terraform plan -var-file=envs/staging/terraform.tfvars`
#
# NEVER put secrets in this file. The three values with no default in
# variables.tf are supplied at deploy time as environment variables:
#   export TF_VAR_acm_certificate_arn='arn:aws:acm:us-east-1:...'
#   export TF_VAR_db_password='...'    # strong generated password
#   export TF_VAR_jwt_secret='...'     # e.g. openssl rand -hex 32
# (Terraform also reads terraform.tfvars at the module root, which is
# git-ignored — see terraform.tfvars.example — but env vars are preferred
# so no secret ever touches a file in this repo.)
#
# Still open before a deploy can run (see envs/staging/README.md):
#   - the staging domain decision (acm_certificate_arn + domain_name)
#   - AWS access + the S3 remote-state backend

project     = "null-itsm"
environment = "staging"
aws_region  = "us-east-1"

# --- Networking ---
vpc_cidr = "10.10.0.0/16"
az_count = 2

# --- TLS / domain: supplied at deploy time (domain decision pending) ---
# acm_certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/..."
# domain_name         = "staging.example.com"

# --- Cognito ---
cognito_domain_prefix = "null-itsm-staging"

# --- Container image / sizing ---
api_image_tag      = "latest"
container_port     = 8000
api_cpu            = 512
api_memory         = 1024
api_desired_count  = 1
worker_cpu         = 256
worker_memory      = 512
worker_desired_count = 1

# --- Database (password supplied at deploy time via TF_VAR_db_password) ---
db_name                  = "null_itsm"
db_username              = "null_owner"
db_instance_class        = "db.t4g.micro"
db_allocated_storage     = 20
db_engine_version        = "16"
db_backup_retention_days = 7

# --- Redis ---
redis_node_type      = "cache.t4g.micro"
redis_engine_version = "7.1"

# --- Observability / alarming ---
log_retention_days               = 30
alb_5xx_threshold                = 10
ecs_cpu_threshold                = 80
rds_free_storage_threshold_percent = 20
rds_max_connections              = 80
# alarm_notification_email = "you@example.com"
