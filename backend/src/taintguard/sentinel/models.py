"""Data models shared across Sentinel."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Verdict = Literal["SAFE", "SUSPICIOUS", "MALICIOUS"]
EscalationStatus = Literal["not_needed", "sent", "queued_outbox", "failed"]


class EmailInput(BaseModel):
    """An email handed to Sentinel (already parsed)."""

    sender: str = ""
    reply_to: str = ""
    subject: str = ""
    message_id: str = ""
    html: str = ""
    text: str = ""
    user_task: str | None = Field(
        default=None, description="What the user asked their AI to do, e.g. 'reply to my emails'."
    )


class Incident(BaseModel):
    """The result of scanning one email."""

    id: str
    created_at: str
    message_key: str
    sender: str
    reply_to: str
    subject: str
    verdict: Verdict
    score: int
    techniques: list[str]
    categories: list[str]
    reasons: list[str]
    findings: list[dict[str, str]]
    visible_text: str
    hidden_text: str
    escalation: EscalationStatus = "not_needed"
    escalation_detail: str = ""
    duplicate: bool = False

    def public(self) -> dict[str, Any]:
        return self.model_dump()
