"""Gmail provider + OAuth (ticket workstream, spec 5).

Why Gmail API (REST) rather than IMAP XOAUTH2:
- One credential path for send AND poll (a single OAuth grant with
  gmail.send + gmail.modify covers both); IMAP XOAUTH2 would need a
  separate SMTP submission path and its own token handling anyway.
- No new dependencies: direct REST via httpx (the google client
  libraries would add heavy deps for two endpoints).
- The Gmail API returns messages as base64url RFC822, which feeds the
  existing ingest parser unchanged; read/unread is a label operation,
  not a flag dance.

NO app passwords, ever. OAuth tokens live server-side only, Fernet-
encrypted at rest (``mailbox_oauth_tokens``), auto-refreshed, and are
never logged. Account creation and the OAuth consent grants are the
user's steps — this module only provides the authorize/callback
endpoints and the token storage.

Mailbox roles (support / notifications / tickets) are configured by
env var (see Settings), so the move to the nullitsm.com addresses is
config-only.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage as StdEmailMessage
from email.utils import formatdate
from urllib.parse import urlencode

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.crypto import decrypt, encrypt
from app.models.email_portal import EmailMailbox
from app.models.ticket_workstream import GmailOAuthState, MailboxOAuthToken
from app.services import email as email_service
from app.services.email import EmailConfigurationError, EmailDeliveryError, EmailProvider
from app.services.email_ingest import ingest_message

logger = logging.getLogger("null.email.gmail")

UTC = timezone.utc

GMAIL_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GMAIL_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1"
# gmail.send (send) + gmail.modify (read + mark read/unread).
GMAIL_SCOPES = [
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/gmail.modify",
]
OAUTH_STATE_TTL = timedelta(minutes=10)
TOKEN_REFRESH_LEEWAY = timedelta(minutes=5)

MAILBOX_ROLES = ("support", "notifications", "tickets")


class GmailError(EmailDeliveryError):
    """A Gmail API / OAuth failure."""


# --- Mailbox-role configuration ---------------------------------------------


def mailbox_role_config(role: str) -> tuple[str, str]:
    """(address, provider) for a mailbox role, from env config."""
    settings = get_settings()
    mapping = {
        "support": (settings.mailbox_support_address, settings.mailbox_support_provider),
        "notifications": (settings.mailbox_notifications_address, settings.mailbox_notifications_provider),
        "tickets": (settings.mailbox_tickets_address, settings.mailbox_tickets_provider),
    }
    if role not in mapping:
        raise ValueError(f"Unknown mailbox role: {role}")
    return mapping[role]


def resolve_mailbox_provider(session: Session, org_id: uuid.UUID, role: str) -> EmailProvider:
    """The provider for a mailbox role.

    When the role is configured for Gmail and the org's Gmail mailbox
    for that address is connected, the Gmail provider is used (OAuth
    token auto-refreshed). When the role's Gmail mailbox is NOT
    connected yet, the global provider is used instead — the delivery
    row records which provider actually sent it, so this is a visible
    fallback, never a false success. (Failing every reply/ack with
    503 until the OAuth grant is completed would break the product in
    the interim; the role's connected status is visible at
    GET /mailboxes/roles.) Other providers fall through to the global
    provider resolution.
    """
    address, provider = mailbox_role_config(role)
    if provider != "gmail":
        return email_service.resolve_provider()
    mailbox = session.execute(
        select(EmailMailbox).where(
            EmailMailbox.organization_id == org_id,
            EmailMailbox.protocol == "gmail",
            EmailMailbox.username == address,
            EmailMailbox.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if mailbox is None or mailbox.oauth_token_id is None:
        logger.info(
            "Gmail mailbox '%s' (%s) is not connected; using the global email provider",
            address,
            role,
        )
        return email_service.resolve_provider()
    token = session.get(MailboxOAuthToken, mailbox.oauth_token_id)
    if token is None:
        logger.info(
            "Gmail mailbox '%s' (%s) has no stored OAuth token; using the global email provider",
            address,
            role,
        )
        return email_service.resolve_provider()
    return GmailProvider(session, token)


# --- Gmail API provider -----------------------------------------------------


class GmailProvider(EmailProvider):
    """Send via the Gmail API using a stored OAuth token.

    The access token is refreshed on demand (and the refreshed token
    persisted) when it is expired or within the refresh leeway.
    """

    name = "gmail"

    def __init__(self, session: Session, token: MailboxOAuthToken):
        self._session = session
        self._token = token
        self.from_address = token.email_address

    def _access_token(self) -> str:
        return get_access_token(self._session, self._token)

    def send(
        self,
        *,
        to: str,
        subject: str,
        html_body: str,
        text_body: str,
        attachments: list[dict] | None = None,
    ) -> str:
        if attachments:
            # The Gmail API supports attachments (multipart MIME), but
            # this provider sends text-only for now: callers with
            # attachments use the Resend provider. Refusing loudly beats
            # silently dropping an attachment.
            raise EmailDeliveryError("Gmail provider does not send attachments yet")
        message = StdEmailMessage()
        message["From"] = self.from_address
        message["To"] = to
        message["Subject"] = subject
        message["Date"] = formatdate(localtime=True)
        message.set_content(text_body)
        message.add_alternative(html_body, subtype="html")
        raw = base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")
        try:
            response = httpx.post(
                f"{GMAIL_API_BASE}/users/me/messages/send",
                headers={
                    "Authorization": f"Bearer {self._access_token()}",
                    "Content-Type": "application/json",
                },
                json={"raw": raw},
                timeout=30,
            )
        except httpx.HTTPError as exc:
            raise EmailDeliveryError(f"Gmail API request failed: {exc}") from exc
        if response.status_code != 200:
            raise EmailDeliveryError(
                f"Gmail API send failed ({response.status_code}): {response.text[:300]}"
            )
        return response.json().get("id", "")


# --- OAuth flow ---------------------------------------------------------------


def build_authorization_url(state: str) -> str:
    """The Google consent URL for the Gmail grant."""
    settings = get_settings()
    if not settings.gmail_client_id or not settings.gmail_redirect_uri:
        raise EmailConfigurationError(
            "Gmail OAuth is not configured (NULL_GMAIL_CLIENT_ID / NULL_GMAIL_REDIRECT_URI)"
        )
    params = {
        "client_id": settings.gmail_client_id,
        "redirect_uri": settings.gmail_redirect_uri,
        "response_type": "code",
        "scope": " ".join(GMAIL_SCOPES),
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    return f"{GMAIL_AUTH_URL}?{urlencode(params)}"


def create_oauth_state(
    session: Session, org_id: uuid.UUID, role: str, requested_by_id: uuid.UUID | None
) -> str:
    """Create a single-use OAuth state row; returns the state value
    (only its SHA-256 hash is stored)."""
    if requested_by_id is None:
        raise ValueError("OAuth authorize requires a signed-in user")
    state = secrets.token_urlsafe(32)
    row = GmailOAuthState(
        organization_id=org_id,
        state_hash=hashlib.sha256(state.encode()).hexdigest(),
        role=role,
        requested_by_id=requested_by_id,
        expires_at=datetime.now(UTC) + OAUTH_STATE_TTL,
    )
    session.add(row)
    session.flush()
    return state


def consume_oauth_state(session: Session, state: str) -> GmailOAuthState:
    """Validate + consume a returned state value (single-use, 10 min).

    Raises ValueError on an unknown, expired, or already-used state.
    """
    state_hash = hashlib.sha256(state.encode()).hexdigest()
    row = session.execute(
        select(GmailOAuthState).where(GmailOAuthState.state_hash == state_hash)
    ).scalar_one_or_none()
    if row is None:
        raise ValueError("Unknown OAuth state")
    session.delete(row)
    session.flush()
    if row.expires_at is not None and row.expires_at < datetime.now(UTC):
        raise ValueError("OAuth state expired")
    return row


def _token_request(data: dict) -> dict:
    try:
        response = httpx.post(GMAIL_TOKEN_URL, data=data, timeout=30)
    except httpx.HTTPError as exc:
        raise GmailError(f"Google token endpoint unreachable: {exc}") from exc
    if response.status_code != 200:
        raise GmailError(
            f"Google token exchange failed ({response.status_code}): {response.text[:300]}"
        )
    return response.json()


def exchange_code(session: Session, org_id: uuid.UUID, role: str, code: str) -> MailboxOAuthToken:
    """Exchange an authorization code for tokens and store them.

    Also resolves the Gmail address (users/me/profile) and creates or
    updates the org's Gmail mailbox row for that address. The refresh
    token is kept: Google only returns one on the first grant (or when
    prompt=consent is used), so an existing refresh token is preserved
    when a re-grant does not return a new one.
    """
    settings = get_settings()
    if not settings.gmail_client_id or not settings.gmail_client_secret or not settings.gmail_redirect_uri:
        raise EmailConfigurationError(
            "Gmail OAuth is not configured (NULL_GMAIL_CLIENT_ID / NULL_GMAIL_CLIENT_SECRET / NULL_GMAIL_REDIRECT_URI)"
        )
    payload = _token_request(
        {
            "code": code,
            "client_id": settings.gmail_client_id,
            "client_secret": settings.gmail_client_secret,
            "redirect_uri": settings.gmail_redirect_uri,
            "grant_type": "authorization_code",
        }
    )
    access_token = payload.get("access_token")
    if not access_token:
        raise GmailError("Google did not return an access token")
    profile = _gmail_profile(access_token)
    email_address = profile.get("emailAddress", "")
    if not email_address:
        raise GmailError("Google did not return the mailbox address")
    expires_in = int(payload.get("expires_in") or 3600)
    existing = session.execute(
        select(MailboxOAuthToken).where(
            MailboxOAuthToken.organization_id == org_id, MailboxOAuthToken.role == role
        )
    ).scalar_one_or_none()
    refresh_token = payload.get("refresh_token")
    if existing is not None:
        existing.email_address = email_address
        existing.access_token_encrypted = encrypt(access_token)
        if refresh_token:
            existing.refresh_token_encrypted = encrypt(refresh_token)
        existing.token_type = payload.get("token_type", "Bearer")
        existing.scope = payload.get("scope", " ".join(GMAIL_SCOPES))
        existing.expires_at = datetime.now(UTC) + timedelta(seconds=expires_in)
        token = existing
    else:
        token = MailboxOAuthToken(
            organization_id=org_id,
            role=role,
            email_address=email_address,
            access_token_encrypted=encrypt(access_token),
            refresh_token_encrypted=encrypt(refresh_token) if refresh_token else None,
            token_type=payload.get("token_type", "Bearer"),
            scope=payload.get("scope", " ".join(GMAIL_SCOPES)),
            expires_at=datetime.now(UTC) + timedelta(seconds=expires_in),
        )
        session.add(token)
    session.flush()
    # Create or update the mailbox row for this address.
    mailbox = session.execute(
        select(EmailMailbox).where(
            EmailMailbox.organization_id == org_id,
            EmailMailbox.protocol == "gmail",
            EmailMailbox.username == email_address,
        )
    ).scalar_one_or_none()
    if mailbox is None:
        mailbox = EmailMailbox(
            organization_id=org_id,
            name=f"Gmail ({role})",
            protocol="gmail",
            host="gmail.googleapis.com",
            port=443,
            use_tls=True,
            username=email_address,
            password_encrypted=None,
            folder="INBOX",
            is_active=True,
        )
        session.add(mailbox)
        session.flush()
    mailbox.oauth_token_id = token.id
    mailbox.is_active = True
    session.flush()
    return token


def _gmail_profile(access_token: str) -> dict:
    try:
        response = httpx.get(
            f"{GMAIL_API_BASE}/users/me/profile",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=30,
        )
    except httpx.HTTPError as exc:
        raise GmailError(f"Gmail profile request failed: {exc}") from exc
    if response.status_code != 200:
        raise GmailError(f"Gmail profile request failed ({response.status_code})")
    return response.json()


def refresh_access_token(session: Session, token: MailboxOAuthToken) -> str:
    """Refresh an access token and persist the new one. Returns the
    new access token."""
    settings = get_settings()
    if token.refresh_token_encrypted is None:
        raise EmailConfigurationError(
            f"Gmail mailbox '{token.email_address}' has no refresh token — re-grant access"
        )
    payload = _token_request(
        {
            "refresh_token": decrypt(token.refresh_token_encrypted),
            "client_id": settings.gmail_client_id,
            "client_secret": settings.gmail_client_secret,
            "grant_type": "refresh_token",
        }
    )
    access_token = payload.get("access_token")
    if not access_token:
        raise GmailError("Google did not return a refreshed access token")
    token.access_token_encrypted = encrypt(access_token)
    token.expires_at = datetime.now(UTC) + timedelta(seconds=int(payload.get("expires_in") or 3600))
    session.flush()
    return access_token


def get_access_token(session: Session, token: MailboxOAuthToken) -> str:
    """A valid access token for this mailbox (refreshing when expired
    or within the leeway)."""
    if token.access_token_encrypted is None:
        raise EmailConfigurationError(f"Gmail mailbox '{token.email_address}' has no access token")
    if token.expires_at is None or token.expires_at - datetime.now(UTC) <= TOKEN_REFRESH_LEEWAY:
        return refresh_access_token(session, token)
    return decrypt(token.access_token_encrypted)


def revoke_token(session: Session, token: MailboxOAuthToken) -> None:
    """Revoke the stored tokens at Google (best effort) and clear the
    local copies. The mailbox row is left in place, disconnected."""
    if token.access_token_encrypted is not None:
        try:
            httpx.post(
                GMAIL_REVOKE_URL,
                data={"token": decrypt(token.access_token_encrypted)},
                timeout=15,
            )
        except httpx.HTTPError as exc:
            logger.warning("Gmail token revoke failed: %s", exc)
    token.access_token_encrypted = None
    token.refresh_token_encrypted = None
    token.expires_at = None
    session.flush()


# --- Polling ------------------------------------------------------------------


def poll_gmail_mailbox(session: Session, mailbox: EmailMailbox) -> dict:
    """Poll one Gmail mailbox: list unread, ingest each, mark read.

    Returns {"ingested": n, "errors": [...]}. A message is marked read
    only after successful ingest, so a failed message is retried on
    the next poll instead of being lost. Connection/auth failures set
    mailbox.last_error and return without raising.
    """
    ingested = 0
    errors: list[str] = []
    if mailbox.oauth_token_id is None:
        mailbox.last_error = "Gmail mailbox is not connected (no OAuth token)"
        session.flush()
        return {"ingested": 0, "errors": [mailbox.last_error]}
    token = session.get(MailboxOAuthToken, mailbox.oauth_token_id)
    if token is None:
        mailbox.last_error = "Gmail OAuth token not found"
        session.flush()
        return {"ingested": 0, "errors": [mailbox.last_error]}
    try:
        access_token = get_access_token(session, token)
    except (EmailConfigurationError, GmailError) as exc:
        mailbox.last_error = str(exc)[:500]
        session.flush()
        return {"ingested": 0, "errors": [str(exc)]}
    headers = {"Authorization": f"Bearer {access_token}"}
    try:
        response = httpx.get(
            f"{GMAIL_API_BASE}/users/me/messages",
            headers=headers,
            params={"q": "in:inbox is:unread", "maxResults": 50},
            timeout=30,
        )
    except httpx.HTTPError as exc:
        mailbox.last_error = f"Gmail API request failed: {exc}"
        session.flush()
        return {"ingested": 0, "errors": [mailbox.last_error]}
    if response.status_code != 200:
        mailbox.last_error = f"Gmail list failed ({response.status_code})"
        session.flush()
        return {"ingested": 0, "errors": [mailbox.last_error]}
    messages = response.json().get("messages", []) or []
    for entry in messages:
        message_id = entry.get("id")
        if not message_id:
            continue
        try:
            raw_response = httpx.get(
                f"{GMAIL_API_BASE}/users/me/messages/{message_id}",
                headers=headers,
                params={"format": "raw"},
                timeout=30,
            )
            if raw_response.status_code != 200:
                raise GmailError(f"Gmail get failed ({raw_response.status_code})")
            raw_b64 = raw_response.json().get("raw", "")
            raw = base64.urlsafe_b64decode(raw_b64 + "=" * (-len(raw_b64) % 4))
            ingest_message(session, mailbox.organization_id, mailbox.id, raw)
            httpx.post(
                f"{GMAIL_API_BASE}/users/me/messages/{message_id}/modify",
                headers=headers,
                json={"removeLabelIds": ["UNREAD"]},
                timeout=30,
            )
            ingested += 1
        except Exception as exc:  # one bad message must not stop the batch
            errors.append(f"message {message_id}: {exc}")
            logger.warning("Gmail mailbox %s: failed to ingest %s: %s", mailbox.id, message_id, exc)
    session.flush()
    mailbox.last_poll_at = datetime.now(UTC)
    mailbox.last_error = errors[0][:500] if errors else None
    return {"ingested": ingested, "errors": errors}
