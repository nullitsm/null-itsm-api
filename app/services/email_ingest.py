"""Email ingest: RFC822 parsing, threading, email-to-ticket.

Standard library only (``email`` + ``imaplib`` in the poller task).
Never auto-create tickets for strangers: mail from an address that is
not an active member of the organization is stored with status
``received`` and no ticket, flagged for manual triage via
``POST /api/v1/email/messages/{id}/convert``.
"""

from __future__ import annotations

import logging
import re
import uuid
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.database import as_uuid
from app.models.email_portal import EmailMessage
from app.models.itsm import TicketComment
from app.models.platform import Membership
from app.models.ticket import Ticket
from app.services import assignment_service, classification_service, intake_service, ticket_service
from app.services import email as email_service
from app.services.subscription_service import LimitExceeded

logger = logging.getLogger("null.email_ingest")

_TICKET_REF_RE = re.compile(r"\[(INC-\d{6})\]", re.IGNORECASE)
_VALID_PRIORITIES = {"low", "medium", "high", "critical"}

# Attachment limits (ticket workstream, spec 4): inbound attachments
# are recorded as metadata only — their bytes are not stored. Anything
# over the size limit or with an executable type is recorded as blocked.
MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024
BLOCKED_ATTACHMENT_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".scr", ".msi", ".sh", ".ps1",
    ".vbs", ".js", ".jar", ".dll", ".sys", ".apk", ".dmg",
}
BLOCKED_ATTACHMENT_TYPES = {
    "application/x-msdownload",
    "application/x-sh",
    "application/x-dosexec",
}


class _TextStripper(HTMLParser):
    """Stdlib HTML -> plain text (no bleach in the dependency set)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in ("p", "br", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6"):
            self.parts.append("\n")

    def text(self) -> str:
        return "".join(self.parts).strip()


def strip_html(html_text: str | None) -> str:
    """Strip HTML tags to plain text. Used for ticket descriptions and
    comments, which are rendered as text — raw HTML from an inbound
    message is never rendered unescaped. The stored ``body_html`` on
    the message row keeps the original; the frontend must treat it as
    untrusted data."""
    if not html_text:
        return ""
    stripper = _TextStripper()
    stripper.feed(html_text)
    stripper.close()
    return stripper.text()


def _header_text(msg: Message, name: str) -> str:
    value = msg.get(name)
    return str(value).strip() if value is not None else ""


def _extract_bodies(msg: Message) -> tuple[str, str | None, list[dict]]:
    """Return (body_text, body_html, attachments) from a parsed message.

    Attachments are metadata only — filename, content type, size, and
    whether they were blocked (oversize or executable). Their bytes
    are not stored: inbound mail has no attachment store.
    """
    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            content_type = part.get_content_type()
            try:
                payload = part.get_payload(decode=True)
            except Exception:
                continue
            if payload is None:
                continue
            try:
                text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
            except Exception:
                text = payload.decode("utf-8", errors="replace")
            if content_type == "text/plain":
                text_parts.append(text)
            elif content_type == "text/html":
                html_parts.append(text)
            else:
                filename = part.get_filename() or ""
                blocked_reason = None
                if len(payload) > MAX_ATTACHMENT_BYTES:
                    blocked_reason = "too_large"
                elif content_type in BLOCKED_ATTACHMENT_TYPES:
                    blocked_reason = "blocked_type"
                elif any(filename.lower().endswith(ext) for ext in BLOCKED_ATTACHMENT_EXTENSIONS):
                    blocked_reason = "blocked_type"
                attachments.append(
                    {
                        "filename": filename,
                        "content_type": content_type,
                        "size_bytes": len(payload),
                        "blocked": blocked_reason is not None,
                        "blocked_reason": blocked_reason,
                    }
                )
    else:
        try:
            payload = msg.get_payload(decode=True)
        except Exception:
            payload = None
        if payload is not None:
            text = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                html_parts.append(text)
            else:
                text_parts.append(text)
    return "\n".join(text_parts).strip(), ("\n".join(html_parts) if html_parts else None), attachments


def parse_message(raw_bytes: bytes) -> dict:
    """Parse RFC822 bytes into a plain dict.

    Keys: from, to (list), subject, message_id, in_reply_to,
    references (list), body_text, body_html.
    """
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    from_addr = parseaddr(_header_text(msg, "From"))[1]
    to_addrs = [parseaddr(a)[1] for a in _header_text(msg, "To").split(",") if a.strip()]
    body_text, body_html, attachments = _extract_bodies(msg)
    references = [r for r in _header_text(msg, "References").split() if r]
    return {
        "from": from_addr,
        "to": to_addrs,
        "subject": _header_text(msg, "Subject"),
        "message_id": _header_text(msg, "Message-ID"),
        "in_reply_to": _header_text(msg, "In-Reply-To"),
        "references": references,
        "body_text": body_text,
        "body_html": body_html,
        "attachments": attachments,
    }


def append_public_comment(
    session: Session, org_id: uuid.UUID, ticket_id: uuid.UUID, author_id: uuid.UUID | None, body: str
) -> TicketComment:
    """Append a public (customer-visible) reply to a ticket."""
    comment = TicketComment(
        organization_id=org_id,
        ticket_id=ticket_id,
        author_id=author_id,
        body=body,
        is_internal=False,
    )
    session.add(comment)
    return comment


def _find_member_id_by_email(session: Session, org_id: uuid.UUID, email: str) -> uuid.UUID | None:
    """The id of the active org member with this email address, if any.

    The user lookup goes through the SECURITY DEFINER function (the
    users SELECT policy hides rows when no user context is set, e.g.
    inside the Celery poller), then the membership is verified under
    the org RLS context. Only the id is returned — reading the full
    User row would need a user context this caller may not have.
    """
    if not email:
        return None
    row = session.execute(text("SELECT * FROM auth_get_user_by_email(:email)"), {"email": email}).mappings().first()
    if row is None:
        return None
    user_id = as_uuid(row["id"])
    membership = session.execute(
        select(Membership).where(
            Membership.organization_id == org_id,
            Membership.user_id == user_id,
            Membership.status == "active",
        )
    ).scalar_one_or_none()
    if membership is None:
        return None
    return user_id


def _find_member_by_email(session: Session, org_id: uuid.UUID, email: str) -> uuid.UUID | None:
    """Backwards-compatible alias: returns the member's id (see above)."""
    return _find_member_id_by_email(session, org_id, email)


def _find_ticket_by_number(session: Session, org_id: uuid.UUID, number: str) -> Ticket | None:
    return session.execute(
        select(Ticket).where(Ticket.organization_id == org_id, Ticket.number == number.upper())
    ).scalar_one_or_none()


def _send_acknowledgment(
    session: Session, org_id: uuid.UUID, ticket: Ticket, to: str
) -> dict:
    """Acknowledge a new email ticket to the sender.

    Sent through the provider abstraction (dev mode records it in the
    outbox, never claims a send). A misconfigured provider must not
    fail ingestion — the ticket already exists — so failures are
    logged and returned, never raised.
    """
    if not to:
        return {"sent": False, "error": "no recipient"}
    subject = f"[{ticket.number}] We've received your request"
    text_body = (
        f"Hi,\n\nWe've received your email and created ticket {ticket.number}: {ticket.title}.\n\n"
        "We'll update you when there's progress. Reply to this email to add more information.\n\nNULL ITSM"
    )
    html_body = (
        f"<p>Hi,</p><p>We've received your email and created ticket "
        f"<strong>{ticket.number}</strong>: {ticket.title}.</p>"
        "<p>We'll update you when there's progress. Reply to this email to add more information.</p>"
        "<p>NULL ITSM</p>"
    )
    try:
        # The acknowledgment goes out from the tickets mailbox role's
        # provider when one is configured (spec 5); otherwise the
        # global provider. A misconfigured role provider is reported
        # in the ack result, never silently sent from another provider.
        from app.services import gmail_service

        provider = gmail_service.resolve_mailbox_provider(session, org_id, "tickets")
        result = email_service.deliver_email(
            session,
            organization_id=org_id,
            scope="ticket",  # EmailDelivery/DevEmailOutbox.scope is varchar(20)
            to=to,
            subject=subject,
            html_body=html_body,
            text_body=text_body,
            template="ticket_acknowledgment",
            provider=provider,
        )
        return {
            "sent": result.delivered,
            "dev_recorded": result.dev_recorded,
            "provider": result.provider,
            "provider_message_id": result.provider_message_id,
            "error": result.error,
        }
    except Exception as exc:  # misconfiguration must not fail ingestion
        logger.warning("Ticket ack for %s failed: %s", ticket.number, exc)
        return {"sent": False, "error": str(exc)[:200]}


def _create_ticket_from_mail(
    session: Session, org_id: uuid.UUID, parsed: dict, requester_id: uuid.UUID | None
) -> tuple[Ticket, dict]:
    """Create a ticket from inbound mail through the shared ticket
    service — the SAME model/DB/queue/assignment/SLA/audit as portal
    tickets (spec 4).

    Enrichment (never invention): the requester's directory profile
    (department/team) and assigned devices from the CMDB, the
    classification rules engine (first matching rule wins; no AI
    provider exists, so unmatched mail keeps neutral values), and the
    org priority matrix when a rule sets impact/urgency. The original
    submission and field provenance are preserved on the ticket.
    Returns (ticket, ack_result).
    """
    classification = classification_service.classify_email(session, org_id, parsed)
    fields = classification.get("fields", {}) if classification else {}
    impact = fields.get("impact")
    urgency = fields.get("urgency")
    priority = "medium"
    if impact is not None and urgency is not None:
        # Matrix lookup by org id, not by org row: intake runs without
        # a user context, so the organizations SELECT policy hides the
        # row (migration 0025 SECURITY DEFINER lookup).
        try:
            priority = intake_service.compute_priority_for_org(session, org_id, impact, urgency)
        except intake_service.IntakeError:
            priority = "medium"
    enrichment: dict = {}
    if requester_id is not None:
        try:
            ctx = intake_service.requester_context(session, org_id, requester_id)
            enrichment = {
                "department": ctx["department"],
                "team": ctx["team"],
                "devices": [d["asset_tag"] for d in ctx["devices"]],
            }
        except Exception:
            enrichment = {}
    description = parsed["body_text"] or strip_html(parsed["body_html"] or "")
    provenance = {
        "requester": "auto_populated",
        "department": "auto_populated",
        "team": "auto_populated",
        "title": "system_inferred",
        "description": "system_inferred",
        "priority": "system_inferred",
        "category": "system_inferred",
        "enrichment": enrichment,
    }
    if classification:
        provenance["classification"] = "system_inferred"
    original = {
        "from": parsed["from"],
        "to": parsed["to"],
        "subject": parsed["subject"],
        "message_id": parsed.get("message_id"),
        "attachments": parsed.get("attachments", []),
        "body": description,
    }
    ticket, _payload = ticket_service.create_ticket_record(
        session,
        organization_id=org_id,
        actor_id=None,
        title=(parsed["subject"] or "(no subject)")[:255],
        description=description,
        priority=priority,
        category=fields.get("category", "General"),
        requester_id=requester_id,
        source="email",
        request_type=fields.get("request_type"),
        subcategory=fields.get("subcategory"),
        affected_service=fields.get("affected_service"),
        impact=impact,
        urgency=urgency,
        field_provenance=provenance,
        original_submission=original,
        classification=classification or {},
    )
    assignment_service.notify_queue_admins(
        session,
        ticket,
        title=f"New ticket {ticket.number} from email",
        body=f"Ticket {ticket.number} — {ticket.title} was created from an email by {parsed['from']}.",
    )
    ack = _send_acknowledgment(session, org_id, ticket, parsed["from"])
    return ticket, ack


def ingest_message(session: Session, org_id: uuid.UUID, mailbox_id: uuid.UUID | None, raw_bytes: bytes) -> EmailMessage:
    """Store an inbound message and thread / triage it.

    Dedupe: a message whose RFC Message-ID is already stored for this
    org is returned as-is (no second ticket, no second comment).
    Threading, in order:
    1. In-Reply-To / References matching a stored OUTBOUND message_id
       for this org (with a ticket) — a reply to our reply.
    2. ``[INC-000123]`` in the subject — a reply referencing a ticket.
    3. Sender is an active org member — a new ticket, requester = member.
    4. Otherwise — stored with status ``received`` and NO ticket
       (unknown sender; manual triage only).
    """
    parsed = parse_message(raw_bytes)
    message_id = parsed["message_id"] or f"<ingest-{uuid.uuid4()}@null.local>"

    if parsed["message_id"]:
        existing = session.execute(
            select(EmailMessage).where(
                EmailMessage.organization_id == org_id, EmailMessage.message_id == parsed["message_id"]
            )
        ).scalar_one_or_none()
        if existing is not None:
            return existing

    row = EmailMessage(
        organization_id=org_id,
        mailbox_id=mailbox_id,
        message_id=message_id,
        from_address=parsed["from"],
        to_addresses=parsed["to"],
        subject=parsed["subject"][:500],
        body_text=parsed["body_text"],
        body_html=parsed["body_html"],
        direction="inbound",
        status="received",
        ticket_id=None,
    )
    session.add(row)
    session.flush()

    ticket: Ticket | None = None
    threaded = False
    ack: dict = {}

    # 1. Reply to one of our outbound messages.
    reply_ids = [r for r in [parsed["in_reply_to"], *parsed["references"]] if r]
    if reply_ids:
        outbound = session.execute(
            select(EmailMessage).where(
                EmailMessage.organization_id == org_id,
                EmailMessage.direction == "outbound",
                EmailMessage.message_id.in_(reply_ids),
                EmailMessage.ticket_id.is_not(None),
            )
        ).scalar_one_or_none()
        if outbound is not None:
            ticket = session.get(Ticket, outbound.ticket_id)
            threaded = ticket is not None

    # 2. [INC-000123] in the subject.
    if ticket is None:
        match = _TICKET_REF_RE.search(parsed["subject"])
        if match:
            ticket = _find_ticket_by_number(session, org_id, match.group(1))
            threaded = ticket is not None

    if ticket is not None:
        row.ticket_id = ticket.id
        row.status = "processed"
        if threaded and (parsed["body_text"] or parsed["body_html"]):
            # Public replies append to the timeline. The comment body is
            # plain text: HTML-only replies are stripped, never rendered
            # raw. INTERNAL NOTES ARE NEVER EMAILED — replies are public
            # comments only.
            reply_body = parsed["body_text"] or strip_html(parsed["body_html"] or "")
            append_public_comment(session, org_id, ticket.id, None, reply_body)
    else:
        # 3. New mail from a member -> new ticket.
        member_id = _find_member_by_email(session, org_id, parsed["from"])
        if member_id is not None:
            try:
                ticket, ack = _create_ticket_from_mail(session, org_id, parsed, member_id)
                row.ticket_id = ticket.id
                row.status = "processed"
            except LimitExceeded:
                # The plan's monthly ticket cap is hit: the message is
                # kept for triage instead of silently dropping the mail.
                row.review_reason = "usage_limit"
        # 4. Unknown sender: stored, no ticket, status stays "received".
        if ticket is None and row.review_reason is None:
            row.review_reason = "unknown_sender"

    audit_mod.write_audit(
        session,
        organization_id=org_id,
        actor_id=None,
        action=audit_mod.EMAIL_MESSAGE_INGESTED,
        resource_type="email_message",
        resource_id=str(row.id),
        outcome="success",
        metadata={
            "message_id": message_id,
            "from": parsed["from"],
            "ticket_id": str(row.ticket_id) if row.ticket_id else None,
            "ticket_number": ticket.number if ticket is not None else None,
            "review_reason": row.review_reason,
            "ack": ack,
        },
    )
    session.flush()
    return row


def convert_message_to_ticket(
    session: Session, org_id: uuid.UUID, message: EmailMessage, actor_id: uuid.UUID
) -> Ticket:
    """Triage: turn a stored (unknown-sender) message into a ticket.

    The requester is the sender when they are an active member, else
    None (the ticket is still created — a human made this call). Uses
    the same shared creation path as fresh intake (classification,
    SLA stamp, timeline, queue notification) so a triaged ticket is
    indistinguishable from one created at intake.
    """
    member_id = _find_member_by_email(session, org_id, message.from_address)
    parsed = {
        "from": message.from_address,
        "to": message.to_addresses or [],
        "subject": message.subject or "",
        "message_id": message.message_id,
        "in_reply_to": "",
        "references": [],
        "body_text": message.body_text or "",
        "body_html": message.body_html,
        "attachments": [],
    }
    classification = classification_service.classify_email(session, org_id, parsed)
    fields = classification.get("fields", {}) if classification else {}
    impact = fields.get("impact")
    urgency = fields.get("urgency")
    priority = "medium"
    if impact is not None and urgency is not None:
        # Matrix lookup by org id (see the fresh-ingest path above):
        # triage also runs without a user context.
        try:
            priority = intake_service.compute_priority_for_org(session, org_id, impact, urgency)
        except intake_service.IntakeError:
            priority = "medium"
    description = message.body_text or strip_html(message.body_html or "")
    ticket, _payload = ticket_service.create_ticket_record(
        session,
        organization_id=org_id,
        actor_id=actor_id,
        title=(message.subject or "(no subject)")[:255],
        description=description,
        priority=priority,
        category=fields.get("category", "General"),
        requester_id=member_id,
        source="email",
        request_type=fields.get("request_type"),
        subcategory=fields.get("subcategory"),
        affected_service=fields.get("affected_service"),
        impact=impact,
        urgency=urgency,
        field_provenance={
            "requester": "auto_populated",
            "title": "system_inferred",
            "description": "system_inferred",
            "priority": "system_inferred",
            "category": "system_inferred",
            "classification": "system_inferred" if classification else "none",
        },
        original_submission={
            "from": message.from_address,
            "to": message.to_addresses or [],
            "subject": message.subject,
            "message_id": message.message_id,
            "body": description,
        },
        classification=classification or {},
    )
    assignment_service.notify_queue_admins(
        session,
        ticket,
        title=f"New ticket {ticket.number} from triaged email",
        body=f"Ticket {ticket.number} — {ticket.title} was created by triaging a stored email.",
    )
    message.ticket_id = ticket.id
    message.status = "processed"
    message.review_reason = None
    audit_mod.write_audit(
        session,
        organization_id=org_id,
        actor_id=actor_id,
        action=audit_mod.EMAIL_TRIAGED,
        resource_type="email_message",
        resource_id=str(message.id),
        outcome="success",
        metadata={"ticket_id": str(ticket.id), "ticket_number": ticket.number},
    )
    session.flush()
    return ticket
