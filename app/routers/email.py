"""Email: mailboxes, inbox, replies, triage (email-to-ticket).

Permissions: ``email:read`` for reads, ``email:manage`` for mailbox
configuration, replies, triage, and manual polls. Mailbox passwords
are Fernet-encrypted on write and never returned by the API.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.config import get_settings
from app.crypto import encrypt
from app.deps import Principal, get_db, require_permission
from app.models.email_portal import EmailMailbox, EmailMessage
from app.models.ticket_workstream import EmailClassificationRule, MailboxOAuthToken
from app.schemas import ClassificationRuleCreate, ClassificationRuleOut, ClassificationRuleUpdate
from app.services import classification_service, gmail_service
from app.services import email as email_service
from app.services.classification_service import ClassificationError
from app.services.email import EmailConfigurationError
from app.services.email_ingest import append_public_comment, convert_message_to_ticket
from app.services.gmail_service import GmailError
from app.tasks.email_tasks import poll_mailbox

router = APIRouter(prefix="/api/v1/email", tags=["email"])


# --- Schemas (local: app/schemas.py is owned by another workstream) ------


class MailboxCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    protocol: str = "imap"
    host: str | None = Field(default=None, max_length=255)
    port: int | None = None
    use_tls: bool = True
    username: str = Field(min_length=1, max_length=255)
    # Password is required for IMAP mailboxes and forbidden for Gmail
    # (OAuth): Gmail mailboxes authenticate with the stored OAuth
    # token, never a password.
    password: str | None = None
    folder: str = "INBOX"
    is_active: bool = True


class MailboxUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=100)
    host: str | None = Field(default=None, max_length=255)
    port: int | None = None
    use_tls: bool | None = None
    username: str | None = Field(default=None, max_length=255)
    password: str | None = None
    folder: str | None = Field(default=None, max_length=100)
    is_active: bool | None = None


class MailboxOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    protocol: str
    host: str
    port: int
    use_tls: bool
    username: str
    folder: str
    is_active: bool
    last_poll_at: datetime | None
    last_error: str | None
    has_password: bool
    has_oauth_token: bool = False
    created_at: datetime
    updated_at: datetime


class MessageOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    mailbox_id: uuid.UUID | None
    message_id: str
    from_address: str
    to_addresses: list
    subject: str
    body_text: str
    body_html: str | None
    direction: str
    status: str
    review_reason: str | None = None
    ticket_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class ReplyRequest(BaseModel):
    body: str = Field(min_length=1)


def _mailbox_out(m: EmailMailbox) -> MailboxOut:
    return MailboxOut(
        id=m.id,
        organization_id=m.organization_id,
        name=m.name,
        protocol=m.protocol,
        host=m.host,
        port=m.port,
        use_tls=m.use_tls,
        username=m.username,
        folder=m.folder,
        is_active=m.is_active,
        last_poll_at=m.last_poll_at,
        last_error=m.last_error,
        has_password=bool(m.password_encrypted),
        has_oauth_token=m.oauth_token_id is not None,
        created_at=m.created_at,
        updated_at=m.updated_at,
    )


def _message_out(m: EmailMessage) -> MessageOut:
    return MessageOut(
        id=m.id,
        organization_id=m.organization_id,
        mailbox_id=m.mailbox_id,
        message_id=m.message_id,
        from_address=m.from_address,
        to_addresses=m.to_addresses or [],
        subject=m.subject,
        body_text=m.body_text,
        body_html=m.body_html,
        direction=m.direction,
        status=m.status,
        review_reason=m.review_reason,
        ticket_id=m.ticket_id,
        created_at=m.created_at,
        updated_at=m.updated_at,
    )


def _get_mailbox(session: Session, org_id: uuid.UUID, mailbox_id: uuid.UUID) -> EmailMailbox:
    mailbox = session.get(EmailMailbox, mailbox_id)
    if mailbox is None or mailbox.organization_id != org_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Mailbox not found")
    return mailbox


def _get_message(session: Session, org_id: uuid.UUID, message_id: uuid.UUID) -> EmailMessage:
    message = session.get(EmailMessage, message_id)
    if message is None or message.organization_id != org_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Message not found")
    return message


# --- Mailboxes -------------------------------------------------------------


@router.get("/mailboxes", response_model=list[MailboxOut])
def list_mailboxes(
    session: Session = Depends(get_db), principal: Principal = Depends(require_permission("email:read"))
):
    rows = session.execute(
        select(EmailMailbox)
        .where(EmailMailbox.organization_id == principal.organization_id)
        .order_by(EmailMailbox.created_at)
    ).scalars()
    return [_mailbox_out(m) for m in rows]


@router.post("/mailboxes", response_model=MailboxOut, status_code=status.HTTP_201_CREATED)
def create_mailbox(
    body: MailboxCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    if body.protocol not in ("imap", "gmail"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported protocol")
    if body.protocol == "gmail":
        if body.password is not None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Gmail mailboxes authenticate with OAuth, not a password",
            )
        encrypted = None
        host = body.host or "gmail.googleapis.com"
        port = body.port or 443
    else:
        if not body.password:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Password is required for IMAP mailboxes"
            )
        if not body.host:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Host is required for IMAP mailboxes"
            )
        try:
            encrypted = encrypt(body.password)
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
        host = body.host
        port = body.port or 993
    mailbox = EmailMailbox(
        organization_id=principal.organization_id,
        name=body.name,
        protocol=body.protocol,
        host=host,
        port=port,
        use_tls=body.use_tls,
        username=body.username,
        password_encrypted=encrypted,
        folder=body.folder,
        is_active=body.is_active,
    )
    session.add(mailbox)
    session.flush()
    out = _mailbox_out(mailbox)
    session.commit()
    return out


# --- Gmail OAuth (ticket workstream, spec 5) --------------------------------
# Account creation and the consent grant itself are the user's steps
# (done in Google's own flow, in the browser). These endpoints only
# start the flow (authorize) and receive Google's redirect (callback).
# Tokens are Fernet-encrypted at rest and never returned by the API.


@router.get("/mailboxes/roles", summary="Get the mailbox-role configuration")
def mailbox_roles(
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:read")),
) -> dict:
    """The three mailbox roles (support / notifications / tickets) with
    their configured address + provider and whether the role is
    connected (an active mailbox with a stored OAuth token, for Gmail
    roles). The move to the nullitsm.com addresses is config-only.

    Requires ``email:read``.
    """
    roles = []
    for role in gmail_service.MAILBOX_ROLES:
        address, provider = gmail_service.mailbox_role_config(role)
        mailbox = session.execute(
            select(EmailMailbox).where(
                EmailMailbox.organization_id == principal.organization_id,
                EmailMailbox.protocol == "gmail",
                EmailMailbox.username == address,
                EmailMailbox.is_active.is_(True),
            )
        ).scalar_one_or_none()
        connected = mailbox is not None and mailbox.oauth_token_id is not None
        roles.append(
            {
                "role": role,
                "address": address,
                "provider": provider,
                "connected": connected,
                "mailbox_id": str(mailbox.id) if mailbox is not None else None,
            }
        )
    return {"roles": roles}


@router.get("/mailboxes/gmail/authorize", summary="Start the Gmail OAuth grant")
def gmail_authorize(
    role: str,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
) -> dict:
    """Start the Gmail OAuth grant for a mailbox role. Returns the
    Google consent URL — the admin opens it in a browser and signs in
    as the mailbox's Google account. Google redirects back to the
    callback with a code. The state is single-use, 10 minutes, and
    only its hash is stored.

    Requires ``email:manage``.
    """
    if role not in gmail_service.MAILBOX_ROLES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Unknown mailbox role: {role}")
    try:
        state = gmail_service.create_oauth_state(
            session, principal.organization_id, role, principal.user_id
        )
        url = gmail_service.build_authorization_url(state)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except EmailConfigurationError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    session.commit()
    return {"role": role, "authorization_url": url}


@router.get("/mailboxes/gmail/callback", summary="Gmail OAuth callback", include_in_schema=True)
def gmail_callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    session: Session = Depends(get_db),
):
    """Google's redirect target after consent. This endpoint is
    intentionally unauthenticated — Google redirects the admin's
    browser here with no session. Authorization comes from the
    single-use state value (only its hash was stored).

    On success the tokens are stored Fernet-encrypted and the
    mailbox row is created/updated. The response is a plain HTML page
    (no tokens in it) telling the admin the mailbox is connected.
    """
    from fastapi.responses import HTMLResponse

    if error:
        return HTMLResponse(
            content=f"<html><body><h1>Gmail connection failed</h1><p>Google returned: {error}</p></body></html>",
            status_code=400,
        )
    if not code or not state:
        return HTMLResponse(
            content="<html><body><h1>Gmail connection failed</h1><p>Missing code or state.</p></body></html>",
            status_code=400,
        )
    try:
        state_row = gmail_service.consume_oauth_state(session, state)
    except ValueError as exc:
        return HTMLResponse(
            content=f"<html><body><h1>Gmail connection failed</h1><p>{exc}</p></body></html>",
            status_code=400,
        )
    try:
        token = gmail_service.exchange_code(session, state_row.organization_id, state_row.role, code)
    except (EmailConfigurationError, GmailError) as exc:
        return HTMLResponse(
            content=f"<html><body><h1>Gmail connection failed</h1><p>{exc}</p></body></html>",
            status_code=503,
        )
    audit_mod.write_audit(
        session,
        organization_id=state_row.organization_id,
        actor_id=None,
        action=audit_mod.GMAIL_CONNECTED,
        resource_type="email_mailbox",
        resource_id=str(token.id),
        outcome="success",
        metadata={"role": state_row.role, "email": token.email_address},
    )
    # Capture the display strings BEFORE commit: the RLS context dies
    # at commit, so reading ORM attributes afterwards would fail.
    connected_email = token.email_address
    connected_role = state_row.role
    session.commit()
    return HTMLResponse(
        content=(
            "<html><body><h1>Gmail mailbox connected</h1>"
            f"<p>{connected_email} is now connected as the {connected_role} mailbox. "
            "You can close this window.</p></body></html>"
        )
    )


@router.post("/mailboxes/{mailbox_id}/disconnect", summary="Disconnect a Gmail mailbox")
def gmail_disconnect(
    mailbox_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
) -> dict:
    """Revoke the Gmail OAuth tokens at Google, clear the stored
    tokens, and disconnect the mailbox (the row stays, inactive).
    IMAP mailboxes cannot be disconnected this way (400).

    Requires ``email:manage``.
    """
    mailbox = _get_mailbox(session, principal.organization_id, mailbox_id)
    if mailbox.protocol != "gmail":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Only Gmail mailboxes can be disconnected"
        )
    if mailbox.oauth_token_id is not None:
        token = session.get(MailboxOAuthToken, mailbox.oauth_token_id)
        if token is not None:
            gmail_service.revoke_token(session, token)
            session.delete(token)
        mailbox.oauth_token_id = None
    mailbox.is_active = False
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.GMAIL_DISCONNECTED,
        resource_type="email_mailbox",
        resource_id=str(mailbox.id),
        outcome="success",
        metadata={"username": mailbox.username},
    )
    session.commit()
    return {"status": "disconnected", "id": str(mailbox_id)}


@router.get("/mailboxes/{mailbox_id}", response_model=MailboxOut)
def get_mailbox(
    mailbox_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:read")),
):
    return _mailbox_out(_get_mailbox(session, principal.organization_id, mailbox_id))


@router.patch("/mailboxes/{mailbox_id}", response_model=MailboxOut)
def update_mailbox(
    mailbox_id: uuid.UUID,
    body: MailboxUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    mailbox = _get_mailbox(session, principal.organization_id, mailbox_id)
    if body.name is not None:
        mailbox.name = body.name
    if body.host is not None:
        mailbox.host = body.host
    if body.port is not None:
        mailbox.port = body.port
    if body.use_tls is not None:
        mailbox.use_tls = body.use_tls
    if body.username is not None:
        mailbox.username = body.username
    if body.folder is not None:
        mailbox.folder = body.folder
    if body.is_active is not None:
        mailbox.is_active = body.is_active
    if body.password is not None:
        try:
            mailbox.password_encrypted = encrypt(body.password)
        except RuntimeError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    session.flush()
    out = _mailbox_out(mailbox)
    session.commit()
    return out


@router.delete("/mailboxes/{mailbox_id}")
def delete_mailbox(
    mailbox_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    mailbox = _get_mailbox(session, principal.organization_id, mailbox_id)
    session.delete(mailbox)
    session.commit()
    return {"status": "deleted", "id": str(mailbox_id)}


@router.post("/mailboxes/{mailbox_id}/poll")
def poll_mailbox_now(
    mailbox_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    """Synchronously poll one mailbox (manual trigger; the Celery task
    does the scheduled sweep). Gmail mailboxes poll via the Gmail API;
    IMAP mailboxes via the IMAP poller."""
    mailbox = _get_mailbox(session, principal.organization_id, mailbox_id)
    if mailbox.protocol == "gmail":
        result = gmail_service.poll_gmail_mailbox(session, mailbox)
    else:
        result = poll_mailbox(session, mailbox)
    session.commit()
    return {"mailbox_id": str(mailbox_id), **result}


# --- Messages --------------------------------------------------------------


@router.get("/messages", response_model=list[MessageOut])
def list_messages(
    status_filter: str | None = None,
    mailbox_id: uuid.UUID | None = None,
    direction: str | None = None,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:read")),
):
    query = select(EmailMessage).where(EmailMessage.organization_id == principal.organization_id)
    if status_filter:
        query = query.where(EmailMessage.status == status_filter)
    if mailbox_id:
        query = query.where(EmailMessage.mailbox_id == mailbox_id)
    if direction:
        query = query.where(EmailMessage.direction == direction)
    rows = session.execute(query.order_by(EmailMessage.created_at.desc())).scalars()
    return [_message_out(m) for m in rows]


@router.get("/messages/{message_id}", response_model=MessageOut)
def get_message(
    message_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:read")),
):
    return _message_out(_get_message(session, principal.organization_id, message_id))


@router.post("/messages/{message_id}/reply", response_model=MessageOut, status_code=status.HTTP_201_CREATED)
def reply_to_message(
    message_id: uuid.UUID,
    body: ReplyRequest,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    message = _get_message(session, principal.organization_id, message_id)
    if not message.from_address:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Message has no sender to reply to")
    subject = message.subject or ""
    reply_subject = subject if subject.lower().startswith("re:") else f"Re: {subject}"
    # Public replies go through the provider abstraction (spec 4): the
    # delivery attempt + provider message id are recorded, and a failed
    # send is reported as failed — never a success. The old raw-SMTP
    # path returned False on failure while the caller still recorded
    # the outbound row, which is exactly the false success this
    # replaces. Replies go out from the tickets mailbox role's
    # provider (spec 5) when it is connected, else the global provider
    # (the delivery row records which provider sent it).
    provider = gmail_service.resolve_mailbox_provider(
        session, principal.organization_id, "tickets"
    )
    result = email_service.deliver_email(
        session,
        organization_id=principal.organization_id,
        scope="ticket_reply",
        to=message.from_address,
        subject=reply_subject,
        html_body=f"<p>{body.body}</p>",
        text_body=body.body,
        template="ticket_reply",
        provider=provider,
    )
    outbound = EmailMessage(
        organization_id=principal.organization_id,
        mailbox_id=message.mailbox_id,
        message_id=f"<reply-{uuid.uuid4()}@null.local>",
        from_address=get_settings().email_from,
        to_addresses=[message.from_address],
        subject=reply_subject,
        body_text=body.body,
        body_html=None,
        direction="outbound",
        status="replied",
        ticket_id=message.ticket_id,
    )
    session.add(outbound)
    session.flush()
    if message.ticket_id is not None:
        append_public_comment(session, principal.organization_id, message.ticket_id, principal.user_id, body.body)
    message.status = "replied"
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.EMAIL_REPLY_SENT,
        resource_type="email_message",
        resource_id=str(message.id),
        outcome="success" if (result.delivered or result.dev_recorded) else "failed",
        metadata={
            "to": message.from_address,
            "delivered": result.delivered,
            "dev_recorded": result.dev_recorded,
            "provider": result.provider,
            "provider_message_id": result.provider_message_id,
            "error": result.error,
            "ticket_id": str(message.ticket_id) if message.ticket_id else None,
        },
    )
    session.flush()
    out = _message_out(outbound)
    session.commit()
    return out


@router.post("/messages/{message_id}/convert")
def convert_message(
    message_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    """Triage: convert an unknown-sender message into a ticket."""
    message = _get_message(session, principal.organization_id, message_id)
    if message.ticket_id is not None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Message already has a ticket")
    ticket = convert_message_to_ticket(session, principal.organization_id, message, principal.user_id)
    out = {"ticket_id": str(ticket.id), "ticket_number": ticket.number, "message_id": str(message.id)}
    session.commit()
    return out


# --- Email classification rules (ticket workstream, spec 4) -----------------
# Deterministic, org-owned rules for classifying inbound mail. The
# first matching active rule (by priority_order) wins and its
# set_fields are applied to the ticket. No AI provider is configured,
# so there is no AI fallback — unmatched mail keeps neutral values.


def _rule_out(rule: EmailClassificationRule) -> ClassificationRuleOut:
    return ClassificationRuleOut(
        id=rule.id,
        organization_id=rule.organization_id,
        name=rule.name,
        description=rule.description or "",
        match_conditions=rule.match_conditions or {},
        set_fields=rule.set_fields or {},
        priority_order=rule.priority_order,
        is_active=rule.is_active,
        created_at=rule.created_at,
        updated_at=rule.updated_at,
    )


@router.get(
    "/classification-rules",
    summary="List email classification rules",
    response_model=list[ClassificationRuleOut],
)
def list_classification_rules(
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    """List this org's classification rules in evaluation order.

    Requires ``email:manage``.
    """
    rows = session.execute(
        select(EmailClassificationRule)
        .where(EmailClassificationRule.organization_id == principal.organization_id)
        .order_by(EmailClassificationRule.priority_order, EmailClassificationRule.created_at)
    ).scalars()
    return [_rule_out(r) for r in rows]


@router.post(
    "/classification-rules",
    summary="Create an email classification rule",
    response_model=ClassificationRuleOut,
    status_code=status.HTTP_201_CREATED,
)
def create_classification_rule(
    body: ClassificationRuleCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    """Create a classification rule. Match conditions: subject_contains
    / body_contains (lists — any value matches), from_domain, to_address
    (all specified conditions must hold). Set fields: category,
    subcategory, request_type, impact, urgency, affected_service.

    Requires ``email:manage``.
    """
    try:
        conditions, fields = classification_service.validate_rule_payload(
            match_conditions=body.match_conditions, set_fields=body.set_fields
        )
    except ClassificationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    rule = EmailClassificationRule(
        organization_id=principal.organization_id,
        name=body.name,
        description=body.description,
        match_conditions=conditions,
        set_fields=fields,
        priority_order=body.priority_order,
        is_active=body.is_active,
    )
    session.add(rule)
    session.flush()
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.EMAIL_CLASSIFICATION_RULE_CREATED,
        resource_type="email_classification_rule",
        resource_id=str(rule.id),
        outcome="success",
        metadata={"name": rule.name},
    )
    out = _rule_out(rule)
    session.commit()
    return out


@router.get(
    "/classification-rules/{rule_id}",
    summary="Get an email classification rule",
    response_model=ClassificationRuleOut,
)
def get_classification_rule(
    rule_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    """Get one classification rule.

    Requires ``email:manage``.
    """
    rule = session.get(EmailClassificationRule, rule_id)
    if rule is None or rule.organization_id != principal.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Classification rule not found")
    return _rule_out(rule)


@router.patch(
    "/classification-rules/{rule_id}",
    summary="Update an email classification rule",
    response_model=ClassificationRuleOut,
)
def update_classification_rule(
    rule_id: uuid.UUID,
    body: ClassificationRuleUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    """Update a classification rule.

    Requires ``email:manage``.
    """
    rule = session.get(EmailClassificationRule, rule_id)
    if rule is None or rule.organization_id != principal.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Classification rule not found")
    conditions = rule.match_conditions or {}
    fields = rule.set_fields or {}
    if body.match_conditions is not None or body.set_fields is not None:
        try:
            conditions, fields = classification_service.validate_rule_payload(
                match_conditions=body.match_conditions if body.match_conditions is not None else conditions,
                set_fields=body.set_fields if body.set_fields is not None else fields,
            )
        except ClassificationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        rule.match_conditions = conditions
        rule.set_fields = fields
    if body.name is not None:
        rule.name = body.name
    if body.description is not None:
        rule.description = body.description
    if body.priority_order is not None:
        rule.priority_order = body.priority_order
    if body.is_active is not None:
        rule.is_active = body.is_active
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.EMAIL_CLASSIFICATION_RULE_UPDATED,
        resource_type="email_classification_rule",
        resource_id=str(rule.id),
        outcome="success",
        metadata={"name": rule.name},
    )
    out = _rule_out(rule)
    session.commit()
    return out


@router.delete("/classification-rules/{rule_id}", summary="Delete an email classification rule", status_code=204)
def delete_classification_rule(
    rule_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("email:manage")),
):
    """Delete a classification rule.

    Requires ``email:manage``.
    """
    rule = session.get(EmailClassificationRule, rule_id)
    if rule is None or rule.organization_id != principal.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Classification rule not found")
    # Capture the name BEFORE deleting: reading attributes of a deleted
    # instance raises ObjectDeletedError.
    rule_name = rule.name
    rule_id_str = str(rule.id)
    session.delete(rule)
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.EMAIL_CLASSIFICATION_RULE_DELETED,
        resource_type="email_classification_rule",
        resource_id=rule_id_str,
        outcome="success",
        metadata={"name": rule_name},
    )
    session.commit()
