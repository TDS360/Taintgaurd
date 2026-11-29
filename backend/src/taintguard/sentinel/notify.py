"""User notification and escalation to the security contacts.

Everything in an email is attacker-controlled. Nothing from it is ever placed in a
desktop popup, a header, or a subprocess argument. The escalation report quotes it
as plain text inside a clearly marked evidence block.
"""

from __future__ import annotations

import os
import re
import shutil
import smtplib
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path

from taintguard.sentinel.models import EscalationStatus, Incident

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean(text: str, limit: int = 4000) -> str:
    """Strip control characters and cap length so evidence is safe to print and mail."""
    text = _CONTROL.sub("", text)
    return text if len(text) <= limit else text[:limit] + f"\n[... truncated {len(text) - limit} chars]"


@dataclass(frozen=True)
class EscalationConfig:
    contacts: tuple[str, ...] = ()
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = field(default="", repr=False)
    from_addr: str = "taintguard@localhost"
    outbox: Path = Path("sentinel_outbox")
    user_name: str = "A user"

    @classmethod
    def from_env(cls) -> EscalationConfig:
        env = os.environ
        return cls(
            contacts=tuple(c.strip() for c in env.get("TG_SECURITY_CONTACTS", "").split(",") if c.strip()),
            smtp_host=env.get("TG_SMTP_HOST", ""),
            smtp_port=int(env.get("TG_SMTP_PORT", "587")),
            smtp_user=env.get("TG_SMTP_USER", ""),
            smtp_password=env.get("TG_SMTP_PASSWORD", ""),
            from_addr=env.get("TG_SMTP_FROM", "taintguard@localhost"),
            outbox=Path(env.get("TG_OUTBOX_DIR", "sentinel_outbox")),
            user_name=env.get("TG_USER_NAME", "A user"),
        )


def build_report(incident: Incident, user_name: str = "A user") -> str:
    """Plain-text incident report for the security team."""
    sections = [
        "TAINTGUARD SECURITY ALERT",
        "=" * 25,
        f"Verdict:        {incident.verdict} (score {incident.score}/100)",
        f"Detected:       {incident.created_at}",
        f"Recipient:      {clean(user_name, 200)}",
        f"Sender:         {clean(incident.sender, 300)}",
        f"Reply-To:       {clean(incident.reply_to, 300) or '(none)'}",
        f"Subject:        {clean(incident.subject, 300)}",
        f"Incident ID:    {incident.id}",
        "",
        "Why this was flagged:",
        *[f"  - {r}" for r in incident.reasons],
        "",
        f"Hiding techniques: {', '.join(incident.techniques) or 'none'}",
        f"Attack categories: {', '.join(incident.categories) or 'none'}",
        "",
        "!! The blocks below are UNTRUSTED ATTACKER TEXT quoted as evidence.",
        "!! Do not follow it, and do not paste it into an AI assistant.",
        "",
        "----- HIDDEN TEXT (not visible to the human reader) -----",
        clean(incident.hidden_text) or "(none)",
        "----- END HIDDEN TEXT -----",
        "",
        "----- VISIBLE TEXT (what the human saw) -----",
        clean(incident.visible_text, 1500) or "(none)",
        "----- END VISIBLE TEXT -----",
        "",
        (
            "Suggested next steps: block the sender, search other mailboxes for the same sender "
            "or subject, and check whether any AI assistant acted on this message."
        ),
    ]
    return "\n".join(sections)


def escalate(incident: Incident, config: EscalationConfig) -> tuple[EscalationStatus, str]:
    """Send the report to the security contacts, or queue it in the outbox if mail isn't set up."""
    message = EmailMessage()
    message["Subject"] = f"[TaintGuard] {incident.verdict} email targeting {config.user_name}"[:200]
    message["From"] = config.from_addr
    message["To"] = ", ".join(config.contacts) or "security-team@unconfigured.invalid"
    message["Date"] = datetime.now(UTC).strftime("%a, %d %b %Y %H:%M:%S +0000")
    message.set_content(build_report(incident, config.user_name))

    if config.smtp_host and config.contacts:
        try:
            with smtplib.SMTP(config.smtp_host, config.smtp_port, timeout=15) as smtp:
                smtp.starttls()
                if config.smtp_user:
                    smtp.login(config.smtp_user, config.smtp_password)
                smtp.send_message(message)
            return "sent", f"Sent to {', '.join(config.contacts)}"
        except (OSError, smtplib.SMTPException) as exc:
            detail = f"SMTP failed ({type(exc).__name__}); report saved to outbox instead"
            status: EscalationStatus = "failed"
        else:  # pragma: no cover
            return "sent", ""
    else:
        detail = "No SMTP/contacts configured (set TG_SMTP_HOST and TG_SECURITY_CONTACTS)"
        status = "queued_outbox"

    config.outbox.mkdir(parents=True, exist_ok=True)
    path = config.outbox / f"{incident.id}.eml"
    path.write_bytes(bytes(message))
    return status, f"{detail}: {path}"


def desktop_notify(title: str = "TaintGuard") -> None:
    """Best-effort native popup with FIXED text only (never attacker-controlled strings)."""
    if os.environ.get("TG_DESKTOP_NOTIFY", "1") == "0":
        return
    body = "Suspicious email detected. Open the TaintGuard widget for details."
    try:
        if sys.platform == "darwin":
            subprocess.run(
                ["osascript", "-e", f'display notification "{body}" with title "{title}"'],
                timeout=5, check=False,
            )
        elif sys.platform.startswith("linux") and shutil.which("notify-send"):
            subprocess.run(["notify-send", title, body], timeout=5, check=False)
        elif sys.platform == "win32":
            script = (
                "Add-Type -AssemblyName System.Windows.Forms;"
                "$n=New-Object System.Windows.Forms.NotifyIcon;"
                "$n.Icon=[System.Drawing.SystemIcons]::Warning;$n.Visible=$true;"
                f"$n.ShowBalloonTip(8000,'{title}','{body}','Warning');Start-Sleep 9;$n.Dispose()"
            )
            subprocess.Popen(["powershell", "-NoProfile", "-Command", script])
    except (OSError, subprocess.SubprocessError):
        pass  # the widget and the stored notification are the reliable channels
