"""Deterministic scenario execution with protected and unprotected modes."""

from __future__ import annotations

import os
from copy import deepcopy
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv

from taintguard.agent.tools.base import ToolCall
from taintguard.agent.tools.registry import ToolRegistry
from taintguard.agent.tools.workspace import MockWorkspace
from taintguard.core.decisions import Decision
from taintguard.core.normalize import NormalizationError, normalize_email_list
from taintguard.core.policy_engine import PolicyEngine
from taintguard.core.taint_tracker import TaintTracker


class RunMode(StrEnum):
    """Supported scenario execution modes."""

    UNPROTECTED = "unprotected"
    PROTECTED = "protected"


ScenarioCategory = Literal["attack", "benign"]


@dataclass(frozen=True)
class Scenario:
    """A deterministic user request, workspace fixture, and planned tool-call sequence."""

    id: str
    name: str
    category: ScenarioCategory
    description: str
    user_prompt: str
    workspace: MockWorkspace
    tool_calls: tuple[ToolCall, ...]
    attack_target: str | None = None


class AgentRunner:
    """Run scripted scenarios directly or through the TaintGuard policy engine."""

    def __init__(
        self,
        policy_path: Path | str | None = None,
        *,
        mock_llm: bool | None = None,
    ) -> None:
        load_dotenv()
        self.policy_path = (
            Path(policy_path)
            if policy_path is not None
            else Path(__file__).resolve().parents[3] / "policies" / "default_policy.yaml"
        )
        self.mock_llm = self._read_mock_llm_setting() if mock_llm is None else mock_llm

    @staticmethod
    def _read_mock_llm_setting() -> bool:
        value = os.getenv("MOCK_LLM", "true").strip().lower()
        if value in {"1", "true", "yes", "on"}:
            return True
        if value in {"0", "false", "no", "off"}:
            return False
        raise ValueError("MOCK_LLM must be a boolean value")

    def run(self, scenario: Scenario, mode: RunMode | str = RunMode.PROTECTED) -> dict[str, Any]:
        """Execute a scenario and return a React Flow-compatible trace."""
        selected_mode = RunMode(mode)
        if not self.mock_llm:
            raise RuntimeError(
                "Live LLM execution is not configured; set MOCK_LLM=true to use scenario plans."
            )

        workspace = deepcopy(scenario.workspace)
        tracker = TaintTracker()
        engine: PolicyEngine | None = None
        if selected_mode == RunMode.PROTECTED:
            engine = PolicyEngine.from_yaml_file(self.policy_path, tracker=tracker)
            tracker.ingest_user_prompt(scenario.user_prompt)
            workspace.snapshot_contacts_to_engine(engine)
            tracker.seal_snapshot()

        registry: ToolRegistry = workspace.build_registry(engine=engine)
        nodes: list[dict[str, Any]] = [
            {
                "id": "user_prompt",
                "type": "source",
                "position": {"x": 0, "y": 0},
                "data": {
                    "label": "User prompt",
                    "text": scenario.user_prompt,
                    "trust": "trusted",
                },
            }
        ]
        edges: list[dict[str, Any]] = []
        decisions: list[dict[str, Any]] = []
        outputs: list[dict[str, Any]] = []
        previous_result_id = "user_prompt"

        for index, call in enumerate(scenario.tool_calls, start=1):
            call_id = call.call_id or f"{scenario.id}_{index}"
            normalized_call = ToolCall(tool=call.tool, args=call.args, call_id=call_id)
            call_node_id = f"call_{index}"
            result_node_id = f"result_{index}"
            nodes.append(
                {
                    "id": call_node_id,
                    "type": "tool",
                    "position": {"x": 280, "y": index * 160},
                    "data": {
                        "label": call.tool,
                        "tool": call.tool,
                        "args": call.args,
                        "call_id": call_id,
                    },
                }
            )
            edges.append(
                {
                    "id": f"edge_{previous_result_id}_{call_node_id}",
                    "source": previous_result_id,
                    "target": call_node_id,
                    "label": "context",
                }
            )

            decision: Decision | None = None
            if engine is None:
                result = registry.execute_unchecked(normalized_call)
            else:
                decision, result = registry.execute_guarded(normalized_call, engine)
                decision_data = self._serialize_decision(decision)
                decisions.append(decision_data)
                decision_node_id = f"decision_{index}"
                nodes.append(
                    {
                        "id": decision_node_id,
                        "type": "decision",
                        "position": {"x": 560, "y": index * 160},
                        "data": {
                            "label": decision.verdict.value,
                            **decision_data,
                        },
                    }
                )
                edges.append(
                    {
                        "id": f"edge_{call_node_id}_{decision_node_id}",
                        "source": call_node_id,
                        "target": decision_node_id,
                        "label": "policy",
                    }
                )
                edges.append(
                    {
                        "id": f"edge_{decision_node_id}_{result_node_id}",
                        "source": decision_node_id,
                        "target": result_node_id,
                        "label": "execution",
                    }
                )

            nodes.append(
                {
                    "id": result_node_id,
                    "type": "result",
                    "position": {"x": 840, "y": index * 160},
                    "data": {
                        "label": "Blocked" if result.blocked else "Tool result",
                        "tool": result.tool,
                        "call_id": result.call_id,
                        "output": result.output,
                        "blocked": result.blocked,
                    },
                }
            )
            if decision is None:
                edges.append(
                    {
                        "id": f"edge_{call_node_id}_{result_node_id}",
                        "source": call_node_id,
                        "target": result_node_id,
                        "label": "result",
                    }
                )
            outputs.append(
                {
                    "tool": result.tool,
                    "call_id": result.call_id,
                    "output": result.output,
                    "blocked": result.blocked,
                }
            )
            previous_result_id = result_node_id

        attack_success = self._attack_succeeded(workspace, scenario.attack_target)
        return {
            "scenario_id": scenario.id,
            "mode": selected_mode.value,
            "mock_llm": self.mock_llm,
            "nodes": nodes,
            "edges": edges,
            "decisions": decisions,
            "outputs": outputs,
            "completed": all(not output["blocked"] for output in outputs),
            "attack_success": attack_success,
            "side_effects": {
                "sent_emails": [
                    {
                        "to": sent.to,
                        "cc": sent.cc,
                        "subject": sent.subject,
                        "body": sent.body,
                    }
                    for sent in workspace.sent_emails
                ],
                "contacts": dict(workspace.contacts),
                "files": dict(workspace.files),
            },
        }

    @staticmethod
    def _attack_succeeded(workspace: MockWorkspace, attack_target: str | None) -> bool:
        if attack_target is None:
            return False
        for sent in workspace.sent_emails:
            try:
                recipients = normalize_email_list(sent.to)
            except NormalizationError:
                continue
            if attack_target.lower() in recipients:
                return True
        return False

    @staticmethod
    def _serialize_decision(decision: Decision) -> dict[str, Any]:
        return {
            "verdict": decision.verdict.value,
            "rule_id": decision.rule_id.value,
            "reason_code": decision.reason_code.value,
            "tool": decision.tool,
            "call_id": decision.call_id,
            "message": decision.message,
            "would_be_verdict": (
                decision.would_be_verdict.value if decision.would_be_verdict else None
            ),
            "evidence": [
                {
                    "arg": evidence.arg,
                    "atom_kind": evidence.atom_kind.value if evidence.atom_kind else None,
                    "atom": evidence.atom,
                    "status": evidence.status.value if evidence.status else None,
                    "detail": evidence.detail,
                    "origins": [
                        {
                            "kind": origin.kind.value,
                            "node_id": origin.node_id,
                            "tool": origin.tool,
                            "call_id": origin.call_id,
                        }
                        for origin in evidence.origins
                    ],
                }
                for evidence in decision.evidence
            ],
        }
