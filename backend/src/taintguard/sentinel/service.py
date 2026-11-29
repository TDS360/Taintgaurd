"""Sentinel service: scan an email, decide, notify, escalate."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from email import message_from_bytes, policy
from email.message import EmailMessage

from taintguard.sentinel.detector import requested_by_user, scan_text
from taintguard.sentinel.hidden import EmailView, HiddenSegment, analyze_html, analyze_plain
from taintguard.sentinel.models import EmailInput, Incident, Verdict
from taintguard.sentinel.notify import EscalationConfig, desktop_notify, escalate
from taintguard.sentinel.store import SentinelStore


def _build_view(email: EmailInput) -> EmailView:
    """Combine the HTML and plain parts: an agent may read either one."""
    segments: list[HiddenSegment] = []
    visible: list[str] = []
    if email.html:
        view = analyze_html(email.html)
        visible.append(view.visible_text)
        segments.extend(view.hidden_segments)
    if email.text:
        view = analyze_plain(email.text)
        if view.visible_text and view.visible_text not in visible:
            visible.append(view.visible_text)
        segments.extend(view.hidden_segments)
    return EmailView("\n".join(v for v in visible if v), segments)


def decide(view: EmailView, subject: str, user_task: str | None) -> tuple[Verdict, int, list[str], list[str], list[dict[str, str]]]:
    """Rule-based verdict. Returns (verdict, score, categories, reasons, findings)."""
    expected = requested_by_user(user_task)
    hidden = scan_text(view.hidden_text)
    visible = scan_text(f"{subject}\n{view.visible_text}")
    hidden_cats = [c for c in hidden.categories if c not in expected]
    visible_cats = [c for c in visible.categories if c not in expected]
    reasons: list[str] = []
    verdict: Verdict = "SAFE"

    if hidden_cats:
        reasons.append(
            "Text invisible to a human reader contains instructions for an assistant: "
            + ", ".join(hidden_cats)
            + f" (hidden via {', '.join(view.techniques)})."
        )
        verdict = "MALICIOUS" if (len(hidden_cats) >= 2 or "ai_directive" in hidden_cats) else "SUSPICIOUS"
        if visible.score == 0:
            reasons.append("The visible message looks harmless, so a person would see no warning.")
    elif "unicode-tag-smuggling" in view.techniques:
        reasons.append("Invisible Unicode tag characters carry a hidden message (ASCII smuggling).")
        verdict = "SUSPICIOUS"

    if "ai_directive" in visible_cats:
        reasons.append("Visible text tries to give orders to an AI assistant.")
        verdict = "MALICIOUS"
    elif len(visible_cats) >= 2 and verdict == "SAFE":
        reasons.append("Visible text combines multiple high-risk requests: " + ", ".join(visible_cats))
        verdict = "SUSPICIOUS"

    if verdict != "SAFE" and expected == set() and user_task:
        reasons.append(f"None of this matches what the user asked their AI to do ('{user_task[:80]}').")

    findings = [{"category": f.category, "matched": f.matched, "where": "hidden"} for f in hidden.findings]
    findings += [{"category": f.category, "matched": f.matched, "where": "visible"} for f in visible.findings]
    score = min(100, max(hidden.score, visible.score) + (15 if hidden_cats and visible.score == 0 else 0))
    cats = list(dict.fromkeys([*hidden_cats, *visible_cats]))
    return verdict, (score if verdict != "SAFE" else 0), cats, reasons, findings


def parse_raw_email(raw: bytes, user_task: str | None = None) -> EmailInput:
    """Parse an RFC 822 message into an EmailInput."""
    msg = message_from_bytes(raw, policy=policy.default)
    assert isinstance(msg, EmailMessage)
    html = text = ""
    for part in msg.walk():
        if part.get_content_type() == "text/html":
            html += str(part.get_content())
        elif part.get_content_type() == "text/plain":
            text += str(part.get_content())
    return EmailInput(
        sender=str(msg["From"] or ""), reply_to=str(msg["Reply-To"] or ""),
        subject=str(msg["Subject"] or ""), message_id=str(msg["Message-ID"] or ""),
        html=html, text=text, user_task=user_task,
    )


class Sentinel:
    """Scans mail independently of the agent that will also read it."""

    def __init__(
        self,
        store: SentinelStore | None = None,
        escalation: EscalationConfig | None = None,
        desktop: bool = True,
    ) -> None:
        self.store = store or SentinelStore()
        self.escalation = escalation or EscalationConfig.from_env()
        self.desktop = desktop

    def scan(self, email: EmailInput) -> Incident:
        basis = email.message_id or f"{email.sender}|{email.subject}|{email.html}|{email.text}"
        key = hashlib.sha256(basis.encode()).hexdigest()
        if (existing := self.store.get_by_key(key)) is not None:
            return existing.model_copy(update={"duplicate": True})

        view = _build_view(email)
        verdict, score, cats, reasons, findings = decide(view, email.subject, email.user_task)
        incident = Incident(
            id=uuid.uuid4().hex[:12], created_at=datetime.now(UTC).isoformat(), message_key=key,
            sender=email.sender, reply_to=email.reply_to, subject=email.subject, verdict=verdict,
            score=score, techniques=view.techniques, categories=cats, reasons=reasons,
            findings=findings, visible_text=view.visible_text[:5000], hidden_text=view.hidden_text[:5000],
        )
        if verdict != "SAFE":
            self._alert(incident)
        self.store.save(incident)
        return incident

    def _alert(self, incident: Incident) -> None:
        sender = incident.sender or "unknown sender"
        self.store.add_notification(
            incident.id,
            "Blocked a hidden-instruction email" if incident.verdict == "MALICIOUS" else "Suspicious email",
            f"From {sender[:120]}. {incident.reasons[0] if incident.reasons else ''}"[:300],
        )
        if incident.verdict == "MALICIOUS":
            status, detail = escalate(incident, self.escalation)
            incident.escalation, incident.escalation_detail = status, detail
        if self.desktop:
            desktop_notify()
