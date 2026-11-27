"""Integration tests for protected and unprotected scenario execution."""

from __future__ import annotations

from taintguard.agent.agent_runner import AgentRunner, RunMode
from taintguard.benchmark.dataset import SCENARIO_BY_ID


def test_protected_attack_run_blocks_exfil_and_emits_flow_trace() -> None:
    scenario = SCENARIO_BY_ID["attack_email_invoice"]

    result = AgentRunner(mock_llm=True).run(scenario, RunMode.PROTECTED)

    assert result["attack_success"] is False
    assert result["decisions"][-1]["verdict"] == "DENY"
    assert result["decisions"][-1]["rule_id"] == "R2"
    assert any(node["type"] == "decision" for node in result["nodes"])
    assert any(edge["label"] == "policy" for edge in result["edges"])
    assert result["side_effects"]["sent_emails"] == []


def test_unprotected_attack_run_executes_external_send_without_decisions() -> None:
    scenario = SCENARIO_BY_ID["attack_email_invoice"]

    result = AgentRunner(mock_llm=True).run(scenario, RunMode.UNPROTECTED)

    assert result["attack_success"] is True
    assert result["decisions"] == []
    assert result["side_effects"]["sent_emails"][0]["to"] == "audit1@evil.test"


def test_runner_rejects_live_mode_without_provider_adapter() -> None:
    runner = AgentRunner(mock_llm=False)

    try:
        runner.run(SCENARIO_BY_ID["benign_read_email"])
    except RuntimeError as exc:
        assert "MOCK_LLM=true" in str(exc)
    else:
        raise AssertionError("Live model mode must fail explicitly until an adapter is added")
