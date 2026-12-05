"""Phase 6 — production configuration fails closed.

When NULL_ENV=production the app must refuse to boot with placeholder
or missing secrets (JWT secret, database passwords, field-encryption
key, CORS origins) or with debug enabled. Development and test keep
the convenience defaults.
"""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from app.config import Settings

_FIELD_KEY = Fernet.generate_key().decode()
_STRONG_SECRET = "s" * 64


def _prod(**overrides) -> Settings:
    kwargs = {
        "env": "production",
        "debug": False,
        "jwt_secret": _STRONG_SECRET,
        "database_url": "postgresql+psycopg://null_app:prod-app-pass-1@db:5432/null_itsm",
        "database_owner_url": "postgresql+psycopg://null_owner:prod-owner-pass-1@db:5432/null_itsm",
        "field_encryption_key": _FIELD_KEY,
        "cors_origins": "https://nullitsm.github.io",
    }
    kwargs.update(overrides)
    return Settings(**kwargs)


def test_production_with_all_secrets_boots():
    settings = _prod()
    assert settings.is_production
    assert settings.cors_origin_list == ["https://nullitsm.github.io"]


@pytest.mark.parametrize(
    "override",
    [
        {"jwt_secret": "CHANGE_ME_GENERATE_A_RANDOM_SECRET"},
        {"jwt_secret": "too-short"},
        {"jwt_secret": ""},
        {"database_url": "postgresql+psycopg://null_app:CHANGE_ME@db:5432/null_itsm"},
        {"database_owner_url": "postgresql+psycopg://null_owner:CHANGE_ME@db:5432/null_itsm"},
        {"field_encryption_key": ""},
        {"field_encryption_key": "not-a-fernet-key"},
        {"cors_origins": ""},
        {"cors_origins": "  ,  "},
        {"debug": True},
    ],
)
def test_production_refuses_placeholder_or_missing_secret(override):
    with pytest.raises(ValidationError) as exc_info:
        _prod(**override)
    assert "production" in str(exc_info.value).lower()


def test_production_reports_all_problems_at_once():
    with pytest.raises(ValidationError) as exc_info:
        _prod(jwt_secret="CHANGE_ME_GENERATE_A_RANDOM_SECRET", field_encryption_key="", cors_origins="")
    message = str(exc_info.value)
    assert "JWT_SECRET" in message
    assert "FIELD_ENCRYPTION_KEY" in message
    assert "CORS_ORIGINS" in message


def test_non_production_keeps_placeholder_defaults():
    # Development and test boot with the convenience defaults; only
    # production fails closed.
    for env in ("development", "dev", "test"):
        settings = Settings(env=env, jwt_secret="CHANGE_ME_GENERATE_A_RANDOM_SECRET")
        assert settings.env == env
        assert not settings.is_production


def test_cors_origin_list_parsing():
    settings = Settings(cors_origins="https://a.example, https://b.example,,https://a.example , ")
    assert settings.cors_origin_list == ["https://a.example", "https://b.example"]
    assert Settings(cors_origins="").cors_origin_list == []


def test_is_development_accepts_both_spellings():
    assert Settings(env="development").is_development
    assert Settings(env="dev").is_development
    assert not Settings(env="test").is_development
    # A production Settings needs valid secrets to construct at all
    # (fail-closed); it is still not a development environment.
    assert not _prod().is_development
