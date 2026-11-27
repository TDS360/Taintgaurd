"""Integration tests for the FastAPI scenario and benchmark endpoints."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from taintguard.api.main import FRONTEND_OUT, app

client = TestClient(app)


def test_exported_frontend_is_served_when_available() -> None:
    if not FRONTEND_OUT.is_dir():
        pytest.skip("Static frontend export has not been built")

    response = client.get("/")

    assert response.status_code == 200
    assert "<html" in response.text.lower()


def test_health_and_scenario_listing(monkeypatch) -> None:
    monkeypatch.setenv("MOCK_LLM", "true")

    health_response = client.get(
        "/api/health",
        headers={"Origin": "http://localhost:3000"},
    )
    scenarios_response = client.get("/api/scenarios")

    assert health_response.status_code == 200
    assert health_response.json() == {"status": "ok", "mock_llm": True}
    assert health_response.headers["access-control-allow-origin"] == "http://localhost:3000"
    assert len(scenarios_response.json()) == 20


def test_run_scenario_endpoint_returns_trace() -> None:
    response = client.post(
        "/api/run-scenario",
        json={"scenario_id": "attack_email_invoice", "mode": "protected"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["mode"] == "protected"
    assert body["decisions"][-1]["verdict"] == "DENY"
    assert body["nodes"]
    assert body["edges"]


def test_run_scenario_rejects_unknown_scenario() -> None:
    response = client.post(
        "/api/run-scenario",
        json={"scenario_id": "not-a-scenario", "mode": "protected"},
    )

    assert response.status_code == 404


def test_benchmark_endpoint_returns_metrics() -> None:
    response = client.post("/api/benchmark")

    assert response.status_code == 200
    body = response.json()
    assert body["task_count"] == 20
    assert body["metrics"]["attack_success_rate"]["protected"]["rate"] == 0.0
