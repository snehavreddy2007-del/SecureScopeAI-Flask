import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from typing import Mapping, Optional, Tuple

from flask import current_app

from config import Config
from models import OTPToken, db, utc_now


def _recipient_response_codes(
    recipients: Mapping[str, tuple[int, bytes]],
) -> list[int]:
    return sorted(
        {
            response[0]
            for response in recipients.values()
            if isinstance(response, tuple)
            and response
            and isinstance(response[0], int)
        }
    )


def generate_six_digit_otp() -> str:
    """Generate a cryptographically random 6-digit numeric OTP."""
    return f"{secrets.randbelow(900000) + 100000}"


def send_otp_email(recipient_email: str, username: str, otp_code: str, purpose: str) -> Tuple[bool, Optional[str]]:
    """
    Send the 6-digit OTP via configured SMTP credentials.
    Returns (sent_via_smtp, dev_mode_code_if_applicable).
    """
    logger = current_app.logger
    logger.info("OTP email sender called: purpose=%s", purpose)

    subject = (
        "Secure Scope AI - Verify Your Email Address"
        if purpose == "verify_email"
        else "Secure Scope AI - Password Reset Verification Code"
    )
    body = (
        f"Hello {username},\n\n"
        f"Your 6-digit Secure Scope AI verification code is: {otp_code}\n\n"
        f"This code expires in {Config.OTP_EXPIRY_MINUTES} minutes and can only be used once.\n"
        f"If you did not request this code, please ignore this email.\n\n"
        f"— Secure Scope AI Security Team"
    )

    if Config.smtp_configured():
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = f"{Config.SMTP_FROM_NAME} <{Config.SMTP_FROM_EMAIL}>"
        msg["To"] = recipient_email
        msg.set_content(body)

        with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
            logger.info("OTP SMTP connection succeeded")
            if Config.SMTP_USE_TLS:
                server.starttls()
                logger.info("OTP SMTP STARTTLS succeeded")
            server.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
            logger.info("OTP SMTP authentication succeeded")
            try:
                refused_recipients = server.send_message(msg)
            except smtplib.SMTPRecipientsRefused as exc:
                response_codes = _recipient_response_codes(exc.recipients)
                logger.warning(
                    "OTP send_message returned: returned=false "
                    "recipient_rejected=true response_codes=%s",
                    response_codes,
                )
                raise
            except (smtplib.SMTPException, OSError) as exc:
                logger.error(
                    "OTP send_message returned: returned=false "
                    "exception_type=%s",
                    type(exc).__name__,
                )
                raise

            response_codes = _recipient_response_codes(refused_recipients)
            logger.info(
                "OTP send_message returned: returned=true "
                "recipient_rejected=%s response_codes=%s",
                bool(refused_recipients),
                response_codes,
            )
        return True, None

    if Config.DEV_OTP_MODE:
        # Clearly separated development testing fallback when SMTP is not configured
        return False, otp_code

    raise RuntimeError(
        "SMTP credentials are not configured and DEV_OTP_MODE is disabled."
    )


def issue_otp_for_user(user, purpose: str = "verify_email") -> Tuple[bool, Optional[str]]:
    """Invalidate prior active OTPs for the same purpose and issue a fresh hashed OTP."""
    current_app.logger.info("OTP issuance called: purpose=%s", purpose)

    OTPToken.query.filter_by(user_id=user.id, purpose=purpose, is_used=False).update(
        {"is_used": True}
    )

    code = generate_six_digit_otp()
    token = OTPToken(
        user_id=user.id,
        purpose=purpose,
        expires_at=utc_now() + timedelta(minutes=Config.OTP_EXPIRY_MINUTES),
        max_attempts=Config.OTP_MAX_ATTEMPTS,
    )
    token.set_otp(code)
    db.session.add(token)
    db.session.commit()

    return send_otp_email(user.email, user.username, code, purpose)


def verify_user_otp(user, submitted_code: str, purpose: str = "verify_email") -> Tuple[bool, str]:
    """Validate a submitted 6-digit OTP with attempt limits, expiry, and single-use enforcement."""
    code = (submitted_code or "").strip()
    if len(code) != 6 or not code.isdigit():
        return False, "Please enter a valid 6-digit numeric OTP."

    token = (
        OTPToken.query.filter_by(user_id=user.id, purpose=purpose, is_used=False)
        .order_by(OTPToken.created_at.desc())
        .first()
    )
    if not token:
        return False, "No active verification code found. Please request a new OTP."

    if token.is_expired():
        token.is_used = True
        db.session.commit()
        return False, "This OTP has expired. Please request a new code."

    if token.attempts >= token.max_attempts:
        token.is_used = True
        db.session.commit()
        return False, "Maximum verification attempts exceeded. Please request a new OTP."

    if not token.verify_code(code):
        token.attempts += 1
        remaining = token.max_attempts - token.attempts
        if remaining <= 0:
            token.is_used = True
        db.session.commit()
        if remaining <= 0:
            return False, "Incorrect OTP. Maximum attempts reached; request a new code."
        return False, f"Incorrect OTP. {remaining} attempt(s) remaining."

    token.is_used = True
    db.session.commit()
    return True, "Verification successful."
