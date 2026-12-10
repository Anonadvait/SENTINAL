import asyncio
import hashlib
import hmac
import re
import secrets
import smtplib
from email.message import EmailMessage
from typing import Tuple
import uuid

from app.config import settings
from app.core.logging import logger


GMAIL_PATTERN = re.compile(r"^[a-z0-9._%+-]+@gmail\.com$")


def is_valid_gmail(email: str) -> bool:
    """Validates that the supplied address is a valid @gmail.com email."""
    if not email:
        return False
    return bool(GMAIL_PATTERN.fullmatch(email.strip().lower()))


def canonicalize_gmail(email: str) -> str:
    """
    Normalizes a Gmail address into its canonical mailbox form so dotted or
    '+alias' variants cannot be reused to register duplicate accounts.
    """
    cleaned = email.strip().lower()
    local, domain = cleaned.split("@", 1)
    if domain == "gmail.com":
        local_base = local.split("+", 1)[0].replace(".", "")
        return f"{local_base}@gmail.com"
    return cleaned


def generate_verification_code() -> str:
    """Generates a cryptographically random 6-digit numeric verification code."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_verification_code(user_id: uuid.UUID, code: str) -> str:
    """Computes a keyed HMAC-SHA256 digest of the verification code."""
    msg = f"{user_id}:{code.strip()}".encode("utf-8")
    return hmac.new(settings.SECRET_KEY.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_code_hash(user_id: uuid.UUID, code: str, expected_hash: str) -> bool:
    """Constant-time verification of a 6-digit code against stored HMAC hash."""
    computed = hash_verification_code(user_id, code)
    return hmac.compare_digest(computed, expected_hash)


def _send_smtp_sync(to_email: str, full_name: str, code: str) -> None:
    """Synchronously sends verification code via configured SMTP server."""
    sender = (settings.SMTP_FROM_EMAIL or settings.SMTP_USERNAME or "").strip()
    smtp_user = (settings.SMTP_USERNAME or "").strip()
    smtp_pass = settings.SMTP_PASSWORD or ""
    # Google App Passwords are often copied with spaces every 4 characters
    if (settings.SMTP_HOST or "").strip().lower() == "smtp.gmail.com":
        smtp_pass = smtp_pass.replace(" ", "")

    msg = EmailMessage()
    msg["Subject"] = "SENTINEL — Your Gmail Verification Code"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(
        f"Hello {full_name},\n\n"
        f"Your SENTINEL account verification code is: {code}\n\n"
        f"This code expires in {settings.VERIFICATION_CODE_EXPIRE_MINUTES} minutes.\n"
        f"If you did not request this account, you can ignore this email.\n"
    )

    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15) as server:
        if settings.SMTP_USE_TLS:
            server.starttls()
        server.login(smtp_user, smtp_pass)
        server.send_message(msg)


async def send_gmail_verification_code(
    to_email: str, full_name: str, code: str
) -> Tuple[bool, str]:
    """
    Attempts live SMTP email delivery if configured.
    Falls back cleanly to local preview mode when no SMTP server is configured.
    """
    smtp_configured = bool(
        (settings.SMTP_HOST or "").strip()
        and (settings.SMTP_USERNAME or "").strip()
        and (settings.SMTP_PASSWORD or "").strip()
    )
    if smtp_configured:
        await asyncio.to_thread(_send_smtp_sync, to_email, full_name, code)
        logger.info(f"Sent Gmail verification email via SMTP to {to_email}")
        return True, "smtp"

    logger.info(
        f"SMTP not configured; generated local Gmail verification code for {to_email}"
    )
    return False, "local_preview"
