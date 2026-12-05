"""Application configuration.

Every secret comes from the environment (or AWS Secrets Manager in
production, injected as environment variables by ECS). Nothing secret is
hardcoded here, and nothing secret is ever sent to a frontend.
"""

from __future__ import annotations

from functools import lru_cache

from cryptography.fernet import Fernet
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Placeholder values that must never reach production. They exist only so
# local development boots without a real secret; the production validator
# below refuses to boot with any of them.
_JWT_PLACEHOLDER = "CHANGE_ME_GENERATE_A_RANDOM_SECRET"
_DB_PLACEHOLDER = "CHANGE_ME"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NULL_", env_file=".env", extra="ignore")

    env: str = "development"
    debug: bool = False
    # B104 triaged: 0.0.0.0 is the deliberate local-dev default
    # (Codespace port forwarding needs it); production runs behind the
    # ALB and the bind address is configurable via NULL_API_HOST.
    api_host: str = "0.0.0.0"  # nosec B104
    api_port: int = 8000

    # --- JWT / tokens ---
    jwt_secret: str = Field(default=_JWT_PLACEHOLDER)
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    mfa_token_minutes: int = 5
    password_reset_minutes: int = 60
    # Invitation links expire after 48 hours (single-use, email-bound).
    invitation_days: int = 2
    # Public base URL used to build invitation accept links. The accept
    # pages themselves live in the frontend track; the link is also
    # returned to the inviting admin and recorded in the dev outbox.
    app_url: str = "https://nullitsm.github.io"

    # --- Database ---
    database_url: str = "postgresql+psycopg://null_app:CHANGE_ME@localhost:5432/null_itsm"
    database_owner_url: str = "postgresql+psycopg://null_owner:CHANGE_ME@localhost:5432/null_itsm"
    db_pool_size: int = 10
    db_max_overflow: int = 10

    # --- Redis / Celery ---
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # --- OIDC (Cognito in production; blank = local dev JWT issuer) ---
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = ""
    cognito_user_pool_id: str = ""

    # --- S3 ---
    s3_bucket: str = ""
    s3_region: str = "us-east-1"
    s3_endpoint_url: str = ""
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""

    # --- Email (dev: logged, never sent) ---
    email_from: str = "no-reply@nullitsm.local"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    # Transactional provider for invitation + system mail ("none" = local
    # dev outbox, never sent; "resend" = Resend API). The API key comes
    # from the environment only (NULL_RESEND_API_KEY), never from code.
    # When "resend" is selected but no key is set, the Muse-hosted
    # surrogate channel is the key source instead (authd + egress proxy,
    # see app/services/resend_surrogate.py); a host with neither fails
    # loudly at send time.
    email_provider: str = "none"
    resend_api_key: str = ""
    # --- Mailbox roles (ticket workstream, spec 5) -------------------------
    # The three mailbox roles, configured by env var so the later move
    # to support@ / notifications@ / tickets@nullitsm.com is config-only.
    # Each role has an address and a provider ("gmail" = Gmail API with
    # OAuth, "resend" = the global provider, "none" = dev outbox).
    # The Gmail addresses below are the real accounts Miah created
    # (Nov 26, 2026); the third is unconfirmed at Google verification.
    mailbox_support_address: str = "nullitsmsupport@gmail.com"
    mailbox_support_provider: str = "gmail"
    mailbox_notifications_address: str = "notificationsnull@gmail.com"
    mailbox_notifications_provider: str = "gmail"
    mailbox_tickets_address: str = "nulltickets@gmail.com"
    mailbox_tickets_provider: str = "gmail"
    # Gmail OAuth client (Google Cloud console). The secret is server-side
    # only and is never logged. No app passwords are used anywhere.
    gmail_client_id: str = ""
    gmail_client_secret: str = ""
    gmail_redirect_uri: str = ""
    # Delivery retries (Celery): max attempts per message, backoff
    # 60s, 120s, ... (60 * 2**(attempts-1)).
    email_retry_max_attempts: int = 3

    # --- Field encryption (per-org mailbox / IdP secrets, Fernet) ---
    # A URL-safe base64-encoded 32-byte key. Empty means field encryption
    # is unavailable: endpoints that store encrypted secrets fail closed.
    field_encryption_key: str = ""

    # --- CORS ---
    # Comma-separated list of explicit origins, e.g.
    # "https://nullitsm.github.io,https://app.nullitsm.example".
    # Production REQUIRES at least one explicit origin (fail closed);
    # development adds the local frontend origins automatically.
    cors_origins: str = ""

    # --- Rate limiting ---
    rate_limit_auth: str = "10/minute"
    # Per-account failed-login throttling (progressive delays, Redis).
    # Disabled in the test suite via conftest; the throttle tests enable
    # it explicitly. See app/services/login_throttle.py.
    login_throttle_enabled: bool = True
    # Refresh-token reuse: a rotated token presented again within this
    # many seconds is treated as a concurrent client retry (plain 401);
    # older than this it is treated as theft and the whole session
    # family is revoked. See app/services/auth_service.refresh.
    refresh_reuse_grace_seconds: int = 10

    @field_validator("email_provider")
    @classmethod
    def _email_provider_must_be_known(cls, v: str) -> str:
        if v not in ("none", "resend"):
            raise ValueError("email_provider must be 'none' or 'resend'")
        return v

    @model_validator(mode="after")
    def _validate_production(self) -> "Settings":
        """Fail closed in production: refuse to boot with placeholder or
        missing secrets. Development/test keep the convenience defaults
        (a local dev server must never hold real data), but production
        must be configured explicitly — a misconfigured production boot
        is worse than a refused one.
        """
        if self.env != "production":
            return self
        problems: list[str] = []
        if not self.jwt_secret or self.jwt_secret == _JWT_PLACEHOLDER or len(self.jwt_secret) < 32:
            problems.append(
                "NULL_JWT_SECRET must be a generated secret of at least 32 characters "
                "(placeholder or short value refused)"
            )
        for name, url in (
            ("NULL_DATABASE_URL", self.database_url),
            ("NULL_DATABASE_OWNER_URL", self.database_owner_url),
        ):
            if _DB_PLACEHOLDER in url:
                problems.append(f"{name} still contains the {_DB_PLACEHOLDER} placeholder password")
        if not self.field_encryption_key:
            problems.append("NULL_FIELD_ENCRYPTION_KEY must be set (a Fernet key)")
        else:
            try:
                Fernet(self.field_encryption_key.encode("utf-8"))
            except Exception:
                problems.append("NULL_FIELD_ENCRYPTION_KEY is not a valid Fernet key")
        if not self.cors_origin_list:
            problems.append("NULL_CORS_ORIGINS must list at least one explicit origin in production")
        if self.debug:
            problems.append("NULL_DEBUG must be false in production")
        if problems:
            raise ValueError(
                "Refusing to boot with unsafe production configuration:\n- " + "\n- ".join(problems)
            )
        return self

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer)

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def is_development(self) -> bool:
        # Local boots use both spellings ("development" in scripts and
        # "dev" in DEV_SETUP.md); both mean the same thing.
        return self.env in ("development", "dev")

    @property
    def cors_origin_list(self) -> list[str]:
        """Parsed NULL_CORS_ORIGINS: comma-separated, stripped, deduped,
        order preserved."""
        seen: set[str] = set()
        origins: list[str] = []
        for raw in self.cors_origins.split(","):
            origin = raw.strip()
            if origin and origin not in seen:
                seen.add(origin)
                origins.append(origin)
        return origins


@lru_cache
def get_settings() -> Settings:
    return Settings()
