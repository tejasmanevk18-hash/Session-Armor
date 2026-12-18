"""Server-side Brevo Transactional Email API client."""
from html import escape
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from flask import current_app

BREVO_TRANSACTIONAL_EMAIL_URL = "https://api.brevo.com/v3/smtp/email"


def _send_transactional_email(
    email_kind: str,
    recipient: str,
    subject: str,
    text_content: str,
    html_content: str | None = None,
) -> bool:
    api_key = current_app.config.get("BREVO_API_KEY", "")
    sender_email = current_app.config.get("BREVO_SENDER_EMAIL", "")
    sender_name = current_app.config.get("BREVO_SENDER_NAME", "")
    if not api_key or not sender_email or not sender_name:
        current_app.logger.error("%s email not sent: Brevo sender configuration is incomplete.", email_kind)
        return False

    payload = {
        "sender": {"name": sender_name, "email": sender_email},
        "to": [{"email": recipient}],
        "subject": subject,
        "textContent": text_content,
    }
    if html_content:
        payload["htmlContent"] = html_content
    request = Request(
        BREVO_TRANSACTIONAL_EMAIL_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "accept": "application/json",
            "api-key": api_key,
            "content-type": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            accepted = 200 <= response.status < 300
            if accepted:
                current_app.logger.info("Brevo accepted %s email.", email_kind)
            else:
                current_app.logger.warning("Brevo did not accept %s email (HTTP %s).",
                                           email_kind, response.status)
            return accepted
    except HTTPError as error:
        current_app.logger.warning("Brevo did not accept %s email (HTTP %s).", email_kind, error.code)
    except (URLError, TimeoutError, OSError) as error:
        current_app.logger.warning("Brevo %s email request failed (%s).", email_kind, type(error).__name__)
    return False


def send_password_reset_otp(recipient: str, otp: str) -> bool:
    """Return True only when Brevo accepts the transactional email request."""
    return _send_transactional_email(
        "password reset",
        recipient,
        "SessionArmor - Session Hijacking Defense System password reset code",
        f"Your SessionArmor - Session Hijacking Defense System password reset code is {otp}.\n\n"
        "This code expires in 5 minutes and can only be used once. "
        "If you did not request a password reset, you can ignore this email.",
    )


def _welcome_email_html(display_name: str, dashboard_url: str, logo_url: str) -> str:
    name = escape(display_name, quote=True)
    safe_dashboard_url = escape(dashboard_url, quote=True)
    safe_logo_url = escape(logo_url, quote=True)
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="margin:0;padding:24px 12px;background-color:#f2f6fc;font-family:Arial,Helvetica,sans-serif;color:#172b4d;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;">
    <tr><td align="center">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"
             style="width:100%;max-width:600px;border-collapse:collapse;background-color:#ffffff;border:1px solid #e2eaf5;">
        <tr><td align="center" style="padding:32px 28px 20px;">
          <img src="{safe_logo_url}" width="52" height="52" alt="SessionArmor"
               style="display:block;width:52px;height:52px;border:0;margin:0 auto 10px;">
          <div style="font-size:20px;font-weight:700;line-height:28px;color:#123b73;">SessionArmor - Session Hijacking Defense System</div>
        </td></tr>
        <tr><td style="padding:8px 32px 32px;font-size:15px;line-height:24px;">
          <p style="margin:0 0 16px;">Hi {name},</p>
          <h1 style="margin:0 0 16px;font-size:25px;line-height:32px;color:#123b73;">Welcome to SessionArmor - Session Hijacking Defense System!</h1>
          <p style="margin:0 0 20px;">Your account has been successfully created. You are now part of our community for a safer and more secure online experience.</p>
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"
                 style="border-collapse:collapse;margin:0 0 24px;">
            <tr><td style="padding:13px 16px;background-color:#edf5ff;border-left:4px solid #1769d2;color:#174b87;font-weight:600;">
              Your account is active and ready to use.
            </td></tr>
          </table>
          <table role="presentation" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;margin:0 auto 24px;">
            <tr><td align="center" bgcolor="#1769d2" style="border-radius:5px;">
              <a href="{safe_dashboard_url}" style="display:inline-block;padding:13px 24px;border:1px solid #1769d2;border-radius:5px;background-color:#1769d2;color:#ffffff;text-decoration:none;font-size:15px;font-weight:700;">
                Go to Dashboard
              </a>
            </td></tr>
          </table>
          <p style="margin:0;">Regards,<br>SessionArmor - Session Hijacking Defense System</p>
        </td></tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""


def send_welcome_email(recipient: str, display_name: str, dashboard_url: str, logo_url: str) -> bool:
    """Send a branded welcome email; return True only when Brevo accepts it."""
    text_content = (
        f"SessionArmor - Session Hijacking Defense System\n\n"
        f"Hi {display_name},\n\n"
        "Welcome to SessionArmor - Session Hijacking Defense System!\n\n"
        "Your account has been successfully created. You are now part of our community for a safer and more "
        "secure online experience.\n\n"
        "Your account is active and ready to use.\n\n"
        f"Go to Dashboard: {dashboard_url}\n\n"
        "Regards,\nSessionArmor - Session Hijacking Defense System"
    )
    return _send_transactional_email(
        "welcome",
        recipient,
        "Welcome to SessionArmor - Session Hijacking Defense System!",
        text_content,
        _welcome_email_html(display_name, dashboard_url, logo_url),
    )
