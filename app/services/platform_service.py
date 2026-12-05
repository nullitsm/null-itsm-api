"""Platform administration service: auth, roles, audit, and support grants.

This module is the backend for the Platform Admin Console
(``/api/v1/platform``). It operates ONLY on the platform domain
(``app/models/platform_admin.py``) and never on organization users,
roles, or data — except through the explicit, grant-gated
SECURITY DEFINER functions in migration 0002 for tenant reads.

Grant-scope rule (mirrored from the org domain): a platform admin may
only grant permissions they hold, and only a Platform Super Admin may
assign/revoke the Platform Super Admin role or manage platform roles
(``platform:roles:manage``).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.config import get_settings
from app.database import as_uuid, set_rls_context
from app.deps import check_platform_grant_scope
from app.models.platform_admin import (
    PlatformAccessGrant,
    PlatformAuditLog,
    PlatformPermission,
    PlatformRole,
    PlatformRolePermission,
    PlatformSession,
    PlatformUser,
    PlatformUserRole,
)
from app.models.registration import PlatformInvitation
from app.permissions import PLATFORM_PERMISSIONS, PLATFORM_ROLE_TEMPLATES, resolve_template_permissions
from app.security import (
    hash_password,
    hash_token,
    issue_platform_access_token,
    issue_platform_mfa_token,
    issue_platform_password_change_token,
    new_opaque_token,
    new_totp_secret,
    totp_uri,
    verify_password,
    verify_totp,
)
from app.services import email as email_service
from app.services.auth_service import RefreshTokenReuseError

UTC = timezone.utc

SUPER_ADMIN_ROLE_NAME = "Platform Super Admin"
ADMIN_ROLE_NAMES = ("Platform Super Admin", "Platform Administrator")
PRIVILEGED_LEVELS = ("Privileged", "Full Access")
VALID_ACCESS_LEVELS = ("Full Access", "Privileged", "Least Privilege", "Read-Only")


def _now() -> datetime:
    return datetime.now(UTC)


def seed_platform_roles(session: Session) -> dict[str, PlatformRole]:
    """Create the six platform role templates. Idempotent by name: the
    migration already seeds them, so this is a no-op on a migrated DB
    and a safety net for a bare one."""
    perm_by_code = {p.code: p for p in session.execute(select(PlatformPermission)).scalars()}
    created: dict[str, PlatformRole] = {}
    for name, template in PLATFORM_ROLE_TEMPLATES.items():
        existing = session.execute(select(PlatformRole).where(PlatformRole.name == name)).scalar_one_or_none()
        if existing is not None:
            created[name] = existing
            continue
        role = PlatformRole(
            name=name,
            description=template["description"],
            access_level=template["access_level"],
            is_system=True,
        )
        session.add(role)
        session.flush()
        for code in resolve_template_permissions(template, catalog=PLATFORM_PERMISSIONS):
            perm = perm_by_code.get(code)
            if perm is not None:
                session.add(PlatformRolePermission(role_id=role.id, permission_id=perm.id))
        created[name] = role
    return created


def platform_role_permission_codes(session: Session, role_id: uuid.UUID) -> list[str]:
    rows = session.execute(
        select(PlatformPermission.code)
        .join(PlatformRolePermission, PlatformRolePermission.permission_id == PlatformPermission.id)
        .where(PlatformRolePermission.role_id == role_id)
    ).all()
    return [r[0] for r in rows]


def write_platform_audit(
    session: Session,
    actor_id: uuid.UUID | None,
    action: str,
    resource_type: str,
    resource_id: str,
    organization_id: uuid.UUID | None = None,
    outcome: str = "success",
    metadata: dict | None = None,
) -> PlatformAuditLog:
    """Write one append-only platform audit event. There is no update or
    delete path for platform audit records (no RLS policy, no API)."""
    row = PlatformAuditLog(
        actor_id=actor_id,
        organization_id=organization_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        meta=metadata or {},
    )
    session.add(row)
    return row


# --- Lookups (SECURITY DEFINER, pre-auth) ---------------------------------


def _lookup_platform_user_by_email(session: Session, email: str) -> dict | None:
    row = session.execute(text("SELECT * FROM platform_get_user_by_email(:email)"), {"email": email}).mappings().first()
    return dict(row) if row else None


def _lookup_platform_session_by_token(session: Session, refresh_token: str) -> dict | None:
    row = (
        session.execute(text("SELECT * FROM platform_get_session_by_token_hash(:h)"), {"h": hash_token(refresh_token)})
        .mappings()
        .first()
    )
    return dict(row) if row else None


def _set_platform_context(session: Session, platform_user_id: uuid.UUID) -> None:
    """Scope the transaction to a platform identity (before any platform
    table is touched: INSERT ... RETURNING is checked against the SELECT
    policy, which gates on this variable)."""
    set_rls_context(session, None, None, platform_user_id)


# --- Platform auth ----------------------------------------------------------


@dataclass
class PlatformLoginResult:
    status: str  # "ok" | "mfa_required" | "password_change_required"
    access_token: str | None = None
    refresh_token: str | None = None
    mfa_token: str | None = None
    password_change_token: str | None = None
    platform_user_id: str | None = None


def _create_platform_session(
    session: Session,
    platform_user_id: uuid.UUID,
    ip: str | None,
    user_agent: str | None,
    mfa_verified: bool,
) -> tuple[str, PlatformSession]:
    settings = get_settings()
    refresh_token = new_opaque_token()
    row = PlatformSession(
        platform_user_id=platform_user_id,
        refresh_token_hash=hash_token(refresh_token),
        expires_at=_now() + timedelta(days=settings.refresh_token_days),
        mfa_verified=mfa_verified,
        ip_address=ip,
        user_agent=user_agent,
    )
    session.add(row)
    session.flush()
    return refresh_token, row


def _finish_platform_login(session: Session, user: dict, ip: str | None, user_agent: str | None) -> PlatformLoginResult:
    """Issue the token pair for an authenticated platform user.

    Sessions created here always have ``mfa_verified=True``: either the
    user has no MFA to step up from, or MFA was just completed via the
    challenge. A password-only login of an MFA-enabled user never reaches
    this function — it returns an MFA token instead.
    """
    user_id = as_uuid(user["id"])
    _set_platform_context(session, user_id)
    refresh_token, _ = _create_platform_session(session, user_id, ip, user_agent, mfa_verified=True)
    access_token = issue_platform_access_token(user["id"], user["email"], mfa=True)
    platform_user = session.get(PlatformUser, user_id)
    if platform_user is not None:
        platform_user.last_login_at = _now()
    write_platform_audit(
        session,
        actor_id=user_id,
        action=audit_mod.PLATFORM_AUTH_LOGIN,
        resource_type="session",
        resource_id=str(user_id),
        outcome="success",
    )
    return PlatformLoginResult(
        status="ok",
        access_token=access_token,
        refresh_token=refresh_token,
        platform_user_id=str(user["id"]),
    )


def login_platform(
    session: Session,
    email: str,
    password: str,
    ip: str | None,
    user_agent: str | None,
) -> PlatformLoginResult:
    """Authenticate a platform user by email/password.

    Denies inactive or unapproved accounts. MFA-enabled users get a
    short-lived MFA token only — no session is created until the
    challenge succeeds.

    Phase 6: the per-account throttle applies here too (same
    progressive delays as the org login).
    """
    from app.services import login_throttle

    login_throttle.throttle_before_login(email)
    user = _lookup_platform_user_by_email(session, email)
    if (
        user is None
        or not user["is_active"]
        or user["review_status"] != "approved"
        or not verify_password(password, user["password_hash"])
    ):
        login_throttle.record_failed_login(email)
        if user is not None:
            _set_platform_context(session, as_uuid(user["id"]))
            write_platform_audit(
                session,
                actor_id=as_uuid(user["id"]),
                action=audit_mod.PLATFORM_AUTH_LOGIN_FAILED,
                resource_type="session",
                resource_id=str(user["id"]),
                outcome="failure",
                metadata={"reason": "bad credentials or inactive account"},
            )
        raise ValueError("Invalid email or password")
    login_throttle.clear_failed_logins(email)
    if user["mfa_enabled"]:
        return PlatformLoginResult(
            status="mfa_required",
            mfa_token=issue_platform_mfa_token(user["id"], user["email"]),
            platform_user_id=str(user["id"]),
        )
    # Phase 6: provisioned accounts must change their password before any
    # session is minted. No access/refresh token is issued here.
    if user.get("must_change_password"):
        return PlatformLoginResult(
            status="password_change_required",
            password_change_token=issue_platform_password_change_token(user["id"], user["email"]),
            platform_user_id=str(user["id"]),
        )
    return _finish_platform_login(session, user, ip, user_agent)


def complete_platform_mfa(
    session: Session,
    mfa_token: str,
    code: str,
    ip: str | None,
    user_agent: str | None,
) -> PlatformLoginResult:
    """Verify the TOTP code for a pending platform MFA login and finish sign-in."""
    from app.security import decode_local_token

    claims = decode_local_token(mfa_token, expected_type="platform_mfa")
    user = _lookup_platform_user_by_email(session, claims.email)
    if user is None or not user["mfa_secret"] or not verify_totp(user["mfa_secret"], code):
        if user is not None:
            _set_platform_context(session, as_uuid(user["id"]))
            write_platform_audit(
                session,
                actor_id=as_uuid(user["id"]),
                action=audit_mod.PLATFORM_AUTH_MFA_FAILED,
                resource_type="session",
                resource_id=str(user["id"]),
                outcome="failure",
            )
        raise ValueError("Invalid MFA code")
    if not user["is_active"] or user["review_status"] != "approved":
        raise ValueError("Invalid MFA code")
    # Phase 6: the second factor is done; a provisioned password must
    # still be changed before any session is minted.
    if user.get("must_change_password"):
        return PlatformLoginResult(
            status="password_change_required",
            password_change_token=issue_platform_password_change_token(user["id"], user["email"]),
            platform_user_id=str(user["id"]),
        )
    return _finish_platform_login(session, user, ip, user_agent)


def refresh_platform(
    session: Session,
    refresh_token: str,
    ip: str | None,
    user_agent: str | None,
) -> PlatformLoginResult:
    """Rotate a platform refresh token. The old token is revoked; the new
    access token keeps the session's ``mfa_verified`` value (migration
    0003), so a refresh never silently gains or loses MFA standing.

    Phase 6 reuse detection (same as the org domain): a ROTATED token
    presented again past the grace window is treated as theft and the
    whole session family is revoked; a presentation inside the grace
    window is a concurrent client retry (plain 401)."""
    found = _lookup_platform_session_by_token(session, refresh_token)
    if found is None:
        raise ValueError("Invalid or expired refresh token")
    platform_user_id = as_uuid(found["platform_user_id"])
    _set_platform_context(session, platform_user_id)
    row = session.get(PlatformSession, as_uuid(found["id"]))
    if row is None or row.revoked_at is not None or row.expires_at < _now():
        if row is not None and row.revoked_at is not None and row.revoked_reason == "rotated":
            settings = get_settings()
            age_seconds = (_now() - row.revoked_at).total_seconds()
            if age_seconds > settings.refresh_reuse_grace_seconds:
                revoked = revoke_all_platform_sessions(session, row.platform_user_id)
                write_platform_audit(
                    session,
                    actor_id=row.platform_user_id,
                    action=audit_mod.PLATFORM_AUTH_SESSION_REVOKED,
                    resource_type="session",
                    resource_id=str(row.id),
                    outcome="success",
                    metadata={"reason": "refresh_token_reuse", "revoked_sessions": revoked},
                )
                # The family is revoked; raise the dedicated error so
                # the router commits before returning 401 (get_db rolls
                # back on exceptions — a plain ValueError would discard
                # the revocation).
                raise RefreshTokenReuseError("Invalid or expired refresh token")
        raise ValueError("Invalid or expired refresh token")
    mfa_verified = bool(row.mfa_verified)
    row.revoked_at = _now()
    row.revoked_reason = "rotated"
    user = session.get(PlatformUser, row.platform_user_id)
    if user is None or not user.is_active or user.review_status != "approved":
        raise ValueError("Invalid or expired refresh token")
    new_refresh, _ = _create_platform_session(session, row.platform_user_id, ip, user_agent, mfa_verified)
    access_token = issue_platform_access_token(str(row.platform_user_id), user.email, mfa=mfa_verified)
    write_platform_audit(
        session,
        actor_id=row.platform_user_id,
        action=audit_mod.PLATFORM_AUTH_TOKEN_REFRESHED,
        resource_type="session",
        resource_id=str(row.id),
        outcome="success",
    )
    return PlatformLoginResult(
        status="ok",
        access_token=access_token,
        refresh_token=new_refresh,
        platform_user_id=str(row.platform_user_id),
    )


def revoke_all_platform_sessions(session: Session, platform_user_id: uuid.UUID) -> int:
    """Revoke every live platform refresh session for a user. Returns the
    count revoked. Used after a forced password change so a session
    minted with the old password cannot survive it."""
    rows = session.execute(
        select(PlatformSession).where(
            PlatformSession.platform_user_id == platform_user_id, PlatformSession.revoked_at.is_(None)
        )
    ).scalars()
    count = 0
    for row in rows:
        row.revoked_at = _now()
        row.revoked_reason = "revoked"
        count += 1
    return count


def change_platform_password(session: Session, password_change_token: str, new_password: str) -> None:
    """Complete a forced platform password change (Phase 6). Same
    single-use semantics as the org-domain :func:`change_password` in
    ``app.services.auth_service``: the token authorises exactly this
    call, the flag is cleared, and every session is revoked."""
    from app.security import decode_local_token

    claims = decode_local_token(password_change_token, expected_type="platform_password_change")
    user = _lookup_platform_user_by_email(session, claims.email)
    if user is None or str(user["id"]) != claims.sub:
        raise ValueError("Invalid password change token")
    if not user.get("must_change_password"):
        raise ValueError("Password change is not required")
    _set_platform_context(session, as_uuid(user["id"]))
    row = session.get(PlatformUser, as_uuid(user["id"]))
    if row is None:
        raise ValueError("Invalid password change token")
    row.password_hash = hash_password(new_password)
    row.must_change_password = False
    revoke_all_platform_sessions(session, row.id)
    write_platform_audit(
        session,
        actor_id=row.id,
        action=audit_mod.PLATFORM_AUTH_PASSWORD_CHANGED,
        resource_type="platform_user",
        resource_id=str(row.id),
        outcome="success",
    )


def logout_platform(session: Session, refresh_token: str, platform_user_id: uuid.UUID) -> None:
    found = _lookup_platform_session_by_token(session, refresh_token)
    if found is None:
        return
    _set_platform_context(session, platform_user_id)
    row = session.get(PlatformSession, as_uuid(found["id"]))
    if row is not None and row.platform_user_id == platform_user_id:
        row.revoked_at = _now()
        row.revoked_reason = "logged_out"
        write_platform_audit(
            session,
            actor_id=platform_user_id,
            action=audit_mod.PLATFORM_AUTH_LOGOUT,
            resource_type="session",
            resource_id=str(row.id),
            outcome="success",
        )


def enroll_platform_mfa(session: Session, user: PlatformUser) -> tuple[str, str]:
    """Generate a TOTP secret and provisioning URI. MFA is enabled only
    after the user proves possession with ``verify_platform_mfa_enrollment``."""
    secret = new_totp_secret()
    user.mfa_secret = secret
    user.mfa_enabled = False
    return secret, totp_uri(secret, user.email)


def verify_platform_mfa_enrollment(session: Session, user: PlatformUser, code: str) -> bool:
    if not user.mfa_secret or not verify_totp(user.mfa_secret, code):
        return False
    user.mfa_enabled = True
    write_platform_audit(
        session,
        actor_id=user.id,
        action=audit_mod.PLATFORM_AUTH_MFA_ENROLLED,
        resource_type="platform_user",
        resource_id=str(user.id),
        outcome="success",
    )
    return True


# --- Platform users (admin directory) --------------------------------------


def list_platform_users(session: Session) -> list[PlatformUser]:
    return list(session.execute(select(PlatformUser).order_by(PlatformUser.email)).scalars())


def get_platform_user(session: Session, platform_user_id: uuid.UUID) -> PlatformUser | None:
    return session.get(PlatformUser, platform_user_id)


def platform_user_roles(session: Session, platform_user_id: uuid.UUID) -> list[PlatformRole]:
    rows = session.execute(
        select(PlatformRole)
        .join(PlatformUserRole, PlatformUserRole.role_id == PlatformRole.id)
        .where(PlatformUserRole.platform_user_id == platform_user_id)
        .order_by(PlatformRole.name)
    ).scalars()
    return list(rows)


def platform_user_role_names(session: Session, platform_user_id: uuid.UUID) -> list[str]:
    return [r.name for r in platform_user_roles(session, platform_user_id)]


def create_platform_user(
    session: Session, actor, email: str, full_name: str, password: str, must_change_password: bool = False
) -> PlatformUser:
    if _lookup_platform_user_by_email(session, email) is not None:
        raise ValueError(f"Platform user '{email}' already exists")
    user = PlatformUser(
        id=uuid.uuid4(),
        email=email,
        full_name=full_name,
        password_hash=hash_password(password),
        source="invited",
        review_status="approved",
        # Phase 6: when an admin chooses the password (the directory
        # create endpoint), the new admin must change it on first sign-in.
        # Invitation acceptance passes the default False — the invitee
        # chose their own password.
        must_change_password=must_change_password,
    )
    session.add(user)
    session.flush()
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ADMIN_CREATED,
        resource_type="platform_user",
        resource_id=str(user.id),
        outcome="success",
        metadata={"email": email, "full_name": full_name},
    )
    return user


def suspend_platform_user(session: Session, actor, user: PlatformUser) -> PlatformUser:
    if actor.platform_user_id == user.id:
        raise ValueError("Cannot suspend your own platform account")
    user.is_active = False
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ADMIN_SUSPENDED,
        resource_type="platform_user",
        resource_id=str(user.id),
        outcome="success",
        metadata={"email": user.email},
    )
    return user


def reactivate_platform_user(session: Session, actor, user: PlatformUser) -> PlatformUser:
    user.is_active = True
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ADMIN_REACTIVATED,
        resource_type="platform_user",
        resource_id=str(user.id),
        outcome="success",
        metadata={"email": user.email},
    )
    return user


# --- Platform roles ---------------------------------------------------------


def list_platform_roles(session: Session) -> list[PlatformRole]:
    return list(session.execute(select(PlatformRole).order_by(PlatformRole.name)).scalars())


def get_platform_role(session: Session, role_id: uuid.UUID) -> PlatformRole | None:
    return session.get(PlatformRole, role_id)


def _set_platform_role_permissions(session: Session, role: PlatformRole, permission_codes: list[str]) -> None:
    # Defense in depth: platform roles may only hold platform:* codes.
    non_platform = [c for c in permission_codes if not c.startswith("platform:")]
    if non_platform:
        raise ValueError(f"Platform roles cannot grant non-platform permissions: {', '.join(non_platform)}")
    perms = session.execute(select(PlatformPermission).where(PlatformPermission.code.in_(permission_codes))).scalars()
    perm_by_code = {p.code: p for p in perms}
    unknown = [c for c in permission_codes if c not in perm_by_code]
    if unknown:
        raise ValueError(f"Unknown platform permissions: {', '.join(unknown)}")
    session.execute(PlatformRolePermission.__table__.delete().where(PlatformRolePermission.role_id == role.id))
    for code in dict.fromkeys(permission_codes):
        session.add(PlatformRolePermission(role_id=role.id, permission_id=perm_by_code[code].id))


def create_platform_role(
    session: Session,
    actor,
    name: str,
    description: str,
    access_level: str,
    permission_codes: list[str],
) -> PlatformRole:
    if access_level not in VALID_ACCESS_LEVELS:
        raise ValueError("Invalid access_level")
    check_platform_grant_scope(actor, permission_codes)
    existing = session.execute(select(PlatformRole).where(PlatformRole.name == name)).scalar_one_or_none()
    if existing is not None:
        raise ValueError(f"Platform role '{name}' already exists")
    role = PlatformRole(name=name, description=description, access_level=access_level)
    session.add(role)
    session.flush()
    _set_platform_role_permissions(session, role, permission_codes)
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ROLE_CREATED,
        resource_type="platform_role",
        resource_id=str(role.id),
        outcome="success",
        metadata={"name": name, "access_level": access_level, "permissions": permission_codes},
    )
    return role


def update_platform_role(
    session: Session, actor, role: PlatformRole, description: str | None, access_level: str | None
) -> PlatformRole:
    if description is not None:
        role.description = description
    if access_level is not None:
        if access_level not in VALID_ACCESS_LEVELS:
            raise ValueError("Invalid access_level")
        role.access_level = access_level
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ROLE_UPDATED,
        resource_type="platform_role",
        resource_id=str(role.id),
        outcome="success",
        metadata={"name": role.name},
    )
    return role


def delete_platform_role(session: Session, actor, role: PlatformRole) -> None:
    if role.is_system:
        raise ValueError("System roles cannot be deleted")
    assigned = session.execute(select(PlatformUserRole).where(PlatformUserRole.role_id == role.id)).scalars().first()
    if assigned is not None:
        raise ValueError("Role is assigned to users; revoke it first")
    session.delete(role)
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ROLE_DELETED,
        resource_type="platform_role",
        resource_id=str(role.id),
        outcome="success",
        metadata={"name": role.name},
    )


def configure_platform_role_permissions(
    session: Session, actor, role: PlatformRole, permission_codes: list[str]
) -> PlatformRole:
    check_platform_grant_scope(actor, permission_codes)
    _set_platform_role_permissions(session, role, permission_codes)
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ROLE_PERMISSIONS_CHANGED,
        resource_type="platform_role",
        resource_id=str(role.id),
        outcome="success",
        metadata={"role": role.name, "permissions": permission_codes},
    )
    return role


def _check_super_admin_boundary(actor, role: PlatformRole) -> None:
    """Only a holder of platform:roles:manage may touch the
    Platform Super Admin role. Raises PermissionError (mapped to 403)."""
    if role.name == SUPER_ADMIN_ROLE_NAME and not actor.has("platform:roles:manage"):
        raise PermissionError("Only a Platform Super Admin may assign or revoke the Platform Super Admin role")


def assign_platform_role(session: Session, actor, target_user_id: uuid.UUID, role: PlatformRole) -> dict:
    if actor.platform_user_id == target_user_id:
        raise ValueError("Cannot assign a role to yourself")
    target = session.get(PlatformUser, target_user_id)
    if target is None:
        raise ValueError("Platform user not found")
    _check_super_admin_boundary(actor, role)
    check_platform_grant_scope(actor, platform_role_permission_codes(session, role.id))
    existing = session.execute(
        select(PlatformUserRole).where(
            PlatformUserRole.platform_user_id == target_user_id, PlatformUserRole.role_id == role.id
        )
    ).scalar_one_or_none()
    if existing is None:
        session.add(
            PlatformUserRole(platform_user_id=target_user_id, role_id=role.id, granted_by_id=actor.platform_user_id)
        )
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ROLE_ASSIGNED,
        resource_type="platform_user_role",
        resource_id=str(target_user_id),
        outcome="success",
        metadata={"role": role.name},
    )
    return {"status": "assigned"}


def revoke_platform_role(session: Session, actor, target_user_id: uuid.UUID, role: PlatformRole) -> None:
    if actor.platform_user_id == target_user_id and role.access_level in PRIVILEGED_LEVELS:
        raise ValueError("Cannot revoke your own privileged role")
    target = session.get(PlatformUser, target_user_id)
    if target is None:
        raise ValueError("Platform user not found")
    _check_super_admin_boundary(actor, role)
    row = session.execute(
        select(PlatformUserRole).where(
            PlatformUserRole.platform_user_id == target_user_id, PlatformUserRole.role_id == role.id
        )
    ).scalar_one_or_none()
    if row is None:
        raise ValueError("Role is not assigned to this user")
    if role.name == SUPER_ADMIN_ROLE_NAME:
        # Never revoke the last Platform Super Admin's role: the platform
        # would be left with no one able to manage platform roles.
        remaining = (
            session.execute(
                select(PlatformUserRole).where(
                    PlatformUserRole.role_id == role.id, PlatformUserRole.platform_user_id != target_user_id
                )
            )
            .scalars()
            .first()
        )
        if remaining is None:
            raise ValueError("Cannot revoke the last Platform Super Admin role")
    session.delete(row)
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_ROLE_REVOKED,
        resource_type="platform_user_role",
        resource_id=str(target_user_id),
        outcome="success",
        metadata={"role": role.name},
    )


# --- Tenant directory (SECURITY DEFINER reads) ------------------------------


def list_tenants(session: Session) -> list[dict]:
    rows = session.execute(text("SELECT * FROM platform_list_organizations()")).mappings().all()
    return [dict(r) for r in rows]


def get_tenant(session: Session, org_id: uuid.UUID) -> dict | None:
    row = session.execute(text("SELECT * FROM platform_get_organization(:id)"), {"id": org_id}).mappings().first()
    return dict(row) if row else None


def list_tenant_users(session: Session, platform_user_id: uuid.UUID, org_id: uuid.UUID) -> list[dict]:
    """Grant-gated tenant user read. The SECURITY DEFINER function
    enforces the grant in the database: with no active, unexpired
    grant it returns no rows — deliberately indistinguishable from an
    organization with no users. The caller audits every such read."""
    rows = (
        session.execute(
            text("SELECT * FROM platform_support_list_org_users(:org_id, :platform_user_id)"),
            {"org_id": org_id, "platform_user_id": platform_user_id},
        )
        .mappings()
        .all()
    )
    return [dict(r) for r in rows]


# --- Support grants ----------------------------------------------------------


def list_support_grants(session: Session, status: str | None = None) -> list[PlatformAccessGrant]:
    stmt = select(PlatformAccessGrant).order_by(PlatformAccessGrant.created_at.desc())
    if status is not None:
        stmt = stmt.where(PlatformAccessGrant.status == status)
    return list(session.execute(stmt).scalars())


def get_support_grant(session: Session, grant_id: uuid.UUID) -> PlatformAccessGrant | None:
    return session.get(PlatformAccessGrant, grant_id)


def request_support_grant(
    session: Session, actor, org_id: uuid.UUID, purpose: str, expires_at: datetime
) -> PlatformAccessGrant:
    if expires_at <= _now():
        raise ValueError("expires_at must be in the future")
    if get_tenant(session, org_id) is None:
        raise ValueError("Organization not found")
    grant = PlatformAccessGrant(
        platform_user_id=actor.platform_user_id,
        organization_id=org_id,
        purpose=purpose,
        status="pending",
        granted_by_id=actor.platform_user_id,
        expires_at=expires_at,
    )
    session.add(grant)
    session.flush()
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_SUPPORT_GRANT_REQUESTED,
        resource_type="support_grant",
        resource_id=str(grant.id),
        organization_id=org_id,
        outcome="success",
        metadata={"purpose": purpose},
    )
    return grant


def approve_support_grant(session: Session, approver, grant_id: uuid.UUID) -> PlatformAccessGrant:
    grant = session.get(PlatformAccessGrant, grant_id)
    if grant is None:
        raise ValueError("Support grant not found")
    if grant.status != "pending":
        raise ValueError(f"Support grant is already {grant.status}")
    if grant.expires_at <= _now():
        raise ValueError("Support grant has expired")
    if approver.platform_user_id == grant.platform_user_id:
        raise PermissionError("A support grant cannot be approved by its requester")
    if not approver.has("platform:support:manage"):
        raise PermissionError("Approver must hold platform:support:manage")
    approver_roles = set(platform_user_role_names(session, approver.platform_user_id))
    if not approver_roles.intersection(ADMIN_ROLE_NAMES):
        raise PermissionError("Support grants may only be approved by a Platform Super Admin or Platform Administrator")
    grant.status = "active"
    grant.approved_by_id = approver.platform_user_id
    write_platform_audit(
        session,
        actor_id=approver.platform_user_id,
        action=audit_mod.PLATFORM_SUPPORT_GRANT_APPROVED,
        resource_type="support_grant",
        resource_id=str(grant.id),
        organization_id=grant.organization_id,
        outcome="success",
        metadata={"platform_user_id": str(grant.platform_user_id)},
    )
    return grant


def revoke_support_grant(session: Session, actor, grant_id: uuid.UUID) -> PlatformAccessGrant:
    grant = session.get(PlatformAccessGrant, grant_id)
    if grant is None:
        raise ValueError("Support grant not found")
    if grant.status not in ("pending", "active"):
        raise ValueError(f"Support grant is already {grant.status}")
    grant.status = "revoked"
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_SUPPORT_GRANT_REVOKED,
        resource_type="support_grant",
        resource_id=str(grant.id),
        organization_id=grant.organization_id,
        outcome="success",
    )
    return grant


# --- Platform audit (read-only) ---------------------------------------------


def list_platform_audit(
    session: Session,
    action: str | None = None,
    actor_id: uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[PlatformAuditLog]:
    stmt = select(PlatformAuditLog).order_by(PlatformAuditLog.created_at.desc()).limit(limit).offset(offset)
    if action:
        stmt = stmt.where(PlatformAuditLog.action == action)
    if actor_id is not None:
        stmt = stmt.where(PlatformAuditLog.actor_id == actor_id)
    if organization_id is not None:
        stmt = stmt.where(PlatformAuditLog.organization_id == organization_id)
    return list(session.execute(stmt).scalars())


# --- Platform invitations ---------------------------------------------------
# Invitations into the platform administration domain (internal NULL
# personnel only). Separate table, separate flow, separate authorization
# from org invitations: an org invitation can never create a platform
# admin, and a platform invitation never touches an organization.


def _platform_invitation_accept_url(token: str) -> str:
    return f"{get_settings().app_url}/platform/invite/accept?token={token}"


def invite_platform_admin(
    session: Session, actor, email: str, full_name: str, role_id: uuid.UUID
) -> tuple["PlatformInvitation", str, str, "email_service.DeliveryResult"]:
    """Invite internal personnel into platform administration.

    Returns (invitation, raw_token, accept_url, delivery). Single-use, bound to
    this email, expires in 48 hours. Only a Platform Super Admin may
    invite someone to the Platform Super Admin role.
    """
    role = session.get(PlatformRole, role_id)
    if role is None:
        raise ValueError("Platform role not found")
    _check_super_admin_boundary(actor, role)
    email = email.strip().lower()
    # Expire any stale pending invitation for this email first: an expired
    # invitation keeps status 'pending' until something retires it, and the
    # at-most-one-pending invariant (partial unique index, migration 0018)
    # would otherwise block a legitimate re-invite after expiry.
    stale = session.execute(
        select(PlatformInvitation).where(
            PlatformInvitation.email == email,
            PlatformInvitation.status == "pending",
            PlatformInvitation.expires_at <= datetime.now(UTC),
        )
    ).scalar_one_or_none()
    if stale is not None:
        stale.status = "expired"
        session.flush()
        write_platform_audit(
            session,
            actor_id=actor.platform_user_id,
            action=audit_mod.PLATFORM_INVITATION_EXPIRED,
            resource_type="platform_invitation",
            resource_id=str(stale.id),
            outcome="success",
            metadata={"email": email},
        )
    existing = session.execute(
        select(PlatformInvitation).where(
            PlatformInvitation.email == email,
            PlatformInvitation.status == "pending",
            PlatformInvitation.expires_at > datetime.now(UTC),
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ValueError("A pending platform invitation already exists for this email")
    token = new_opaque_token()
    invitation = PlatformInvitation(
        email=email,
        full_name=full_name.strip(),
        token_hash=hash_token(token),
        invited_by_id=actor.platform_user_id,
        role_id=role.id,
        expires_at=datetime.now(UTC) + timedelta(days=get_settings().invitation_days),
    )
    session.add(invitation)
    session.flush()
    accept_url = _platform_invitation_accept_url(token)
    inviter = session.get(PlatformUser, actor.platform_user_id)
    delivery = email_service.send_platform_invitation_email(
        email,
        accept_url,
        session,
        recipient_name=invitation.full_name,
        role_name=role.name,
        inviter_name=inviter.full_name if inviter is not None else "",
        platform_invitation_id=invitation.id,
        created_by_id=actor.platform_user_id,
    )
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_INVITATION_CREATED,
        resource_type="platform_invitation",
        resource_id=str(invitation.id),
        outcome="success",
        metadata={
            "email": email,
            "role": role.name,
            "delivery": {
                "status": "sent" if delivery.delivered else ("dev_recorded" if delivery.dev_recorded else "failed"),
                "provider": delivery.provider,
                "provider_message_id": delivery.provider_message_id,
                "error": delivery.error,
            },
        },
    )
    return invitation, token, accept_url, delivery


def list_platform_invitations(session: Session) -> list["PlatformInvitation"]:

    return list(
        session.execute(
            select(PlatformInvitation).order_by(PlatformInvitation.created_at.desc())
        ).scalars()
    )


def resend_platform_invitation(
    session: Session, actor, invitation_id: uuid.UUID
) -> tuple["PlatformInvitation", str, str, "email_service.DeliveryResult"]:
    """Regenerate a pending platform invitation's token + 48h expiry."""
    invitation = session.get(PlatformInvitation, invitation_id)
    if invitation is None:
        raise ValueError("Platform invitation not found")
    if invitation.status != "pending":
        raise ValueError("Only a pending invitation can be resent")
    token = new_opaque_token()
    invitation.token_hash = hash_token(token)
    invitation.expires_at = datetime.now(UTC) + timedelta(days=get_settings().invitation_days)
    accept_url = _platform_invitation_accept_url(token)
    role = session.get(PlatformRole, invitation.role_id)
    inviter = session.get(PlatformUser, actor.platform_user_id)
    delivery = email_service.send_platform_invitation_email(
        invitation.email,
        accept_url,
        session,
        recipient_name=invitation.full_name,
        role_name=role.name if role is not None else "Platform Administrator",
        inviter_name=inviter.full_name if inviter is not None else "",
        platform_invitation_id=invitation.id,
        created_by_id=actor.platform_user_id,
    )
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_INVITATION_RESENT,
        resource_type="platform_invitation",
        resource_id=str(invitation.id),
        outcome="success",
        metadata={
            "email": invitation.email,
            "delivery": {
                "status": "sent" if delivery.delivered else ("dev_recorded" if delivery.dev_recorded else "failed"),
                "provider": delivery.provider,
                "provider_message_id": delivery.provider_message_id,
                "error": delivery.error,
            },
        },
    )
    return invitation, token, accept_url, delivery


def revoke_platform_invitation(session: Session, actor, invitation_id: uuid.UUID) -> "PlatformInvitation":

    invitation = session.get(PlatformInvitation, invitation_id)
    if invitation is None:
        raise ValueError("Platform invitation not found")
    invitation.status = "revoked"
    write_platform_audit(
        session,
        actor_id=actor.platform_user_id,
        action=audit_mod.PLATFORM_INVITATION_REVOKED,
        resource_type="platform_invitation",
        resource_id=str(invitation.id),
        outcome="success",
        metadata={"email": invitation.email},
    )
    return invitation


def accept_platform_invitation(session: Session, token: str, password: str) -> PlatformUser:
    """Accept a platform invitation: creates the platform admin with the
    invited role. Single-use, email-bound, 48h expiry. The role was
    fixed at invite time; the invitee cannot change it."""

    row = (
        session.execute(
            text("SELECT * FROM auth_get_platform_invitation_by_token(:h)"),
            {"h": hash_token(token)},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise ValueError("Invalid or expired invitation")
    # Scope to the inviter BEFORE the raw table read: the platform
    # invitations SELECT policy gates on a non-empty platform context,
    # and an unauthenticated accept has none yet.
    _set_platform_context(session, as_uuid(row["invited_by_id"]))
    invitation = session.get(PlatformInvitation, as_uuid(row["id"]))
    if invitation is None or invitation.status != "pending" or invitation.expires_at < datetime.now(UTC):
        raise ValueError("Invalid or expired invitation")
    role = session.get(PlatformRole, as_uuid(row["role_id"]))
    if role is None:
        raise ValueError("Invalid or expired invitation")
    from types import SimpleNamespace

    actor = SimpleNamespace(platform_user_id=as_uuid(row["invited_by_id"]))
    user = create_platform_user(session, actor, row["email"], row["full_name"] or row["email"], password)
    session.add(
        PlatformUserRole(
            platform_user_id=user.id, role_id=role.id, granted_by_id=as_uuid(row["invited_by_id"])
        )
    )
    invitation.status = "accepted"
    invitation.accepted_at = datetime.now(UTC)
    write_platform_audit(
        session,
        actor_id=user.id,
        action=audit_mod.PLATFORM_INVITATION_ACCEPTED,
        resource_type="platform_invitation",
        resource_id=str(invitation.id),
        outcome="success",
        metadata={"email": invitation.email, "role": role.name},
    )
    write_platform_audit(
        session,
        actor_id=user.id,
        action=audit_mod.PLATFORM_ROLE_ASSIGNED,
        resource_type="platform_user_role",
        resource_id=str(user.id),
        outcome="success",
        metadata={"role": role.name},
    )
    return user
