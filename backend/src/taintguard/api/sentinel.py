"""HTTP endpoints for the Sentinel widget."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from taintguard.sentinel.demo import DEMO_MALICIOUS, DEMO_SAFE
from taintguard.sentinel.models import EmailInput
from taintguard.sentinel.service import Sentinel

router = APIRouter(prefix="/api/sentinel", tags=["sentinel"])
_sentinel: Sentinel | None = None


def get_sentinel() -> Sentinel:
    global _sentinel
    if _sentinel is None:
        _sentinel = Sentinel()
    return _sentinel


def set_sentinel(instance: Sentinel | None) -> None:
    """Swap the shared instance (used by tests)."""
    global _sentinel
    _sentinel = instance


@router.post("/scan")
def scan(email: EmailInput) -> dict[str, Any]:
    return get_sentinel().scan(email).public()


@router.post("/demo")
def demo(kind: str = "malicious") -> dict[str, Any]:
    sample = DEMO_MALICIOUS if kind == "malicious" else DEMO_SAFE
    # Fresh id each click so the demo can be repeated.
    import uuid

    sample = sample.model_copy(update={"message_id": f"<demo-{uuid.uuid4().hex}@example>"})
    return get_sentinel().scan(sample).public()


@router.get("/stats")
def stats(days: int = 7) -> dict[str, Any]:
    return get_sentinel().store.stats(days=max(1, min(days, 90)))


@router.get("/incidents")
def incidents(limit: int = 50, include_safe: bool = False) -> list[dict[str, Any]]:
    items = get_sentinel().store.incidents(limit=max(1, min(limit, 200)), include_safe=include_safe)
    return [i.public() for i in items]


@router.get("/incidents/{incident_id}")
def incident(incident_id: str) -> dict[str, Any]:
    found = get_sentinel().store.get(incident_id)
    if found is None:
        raise HTTPException(status_code=404, detail="Unknown incident")
    return found.public()


@router.get("/notifications")
def notifications(unacknowledged_only: bool = False) -> list[dict[str, Any]]:
    return get_sentinel().store.notifications(unacknowledged_only)


@router.post("/notifications/{notification_id}/ack")
def acknowledge(notification_id: int) -> dict[str, bool]:
    if not get_sentinel().store.acknowledge(notification_id):
        raise HTTPException(status_code=404, detail="Unknown notification")
    return {"acknowledged": True}
