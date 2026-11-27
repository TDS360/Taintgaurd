"""Tool registry and guarded tool dispatcher."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from taintguard.agent.tools.base import ToolCall, ToolExecutionResult
from taintguard.core.decisions import Decision, Verdict
from taintguard.core.policy_engine import PolicyEngine


class ToolRegistry:
    """Maps tool names to callables and mediates execution through PolicyEngine."""

    def __init__(self) -> None:
        self._tools: dict[str, Callable[..., str]] = {}
        self._store_key_fns: dict[str, Callable[[dict[str, Any]], str | None]] = {}

    def register(
        self,
        name: str,
        fn: Callable[..., str],
        *,
        store_key_fn: Callable[[dict[str, Any]], str | None] | None = None,
    ) -> None:
        """Register a tool callable under `name`."""
        self._tools[name] = fn
        if store_key_fn is not None:
            self._store_key_fns[name] = store_key_fn

    def has_tool(self, name: str) -> bool:
        """Return True if a tool is registered."""
        return name in self._tools

    def execute_unchecked(self, call: ToolCall) -> ToolExecutionResult:
        """Execute a registered tool without policy evaluation for baseline runs."""
        fn = self._tools.get(call.tool)
        if fn is None:
            raise KeyError(f"Tool {call.tool!r} is not registered")

        output = fn(**call.args)
        store_key = None
        if call.tool in self._store_key_fns:
            store_key = self._store_key_fns[call.tool](call.args)
        return ToolExecutionResult(
            tool=call.tool,
            call_id=call.call_id,
            output=output,
            store_key=store_key,
        )

    def execute_guarded(
        self,
        call: ToolCall,
        engine: PolicyEngine,
    ) -> tuple[Decision, ToolExecutionResult]:
        """Check `call` via `engine`, execute if ALLOW, and ingest result into tracker."""
        decision = engine.check(tool=call.tool, args=call.args, call_id=call.call_id)
        if decision.verdict != Verdict.ALLOW:
            return decision, ToolExecutionResult(
                tool=call.tool,
                call_id=call.call_id,
                output=f"[BLOCKED by TaintGuard {decision.rule_id.value}] {decision.message}",
                blocked=True,
            )

        fn = self._tools.get(call.tool)
        if fn is None:
            raise KeyError(f"Tool {call.tool!r} is not registered")

        output = fn(**call.args)
        store_key = None
        if call.tool in self._store_key_fns:
            store_key = self._store_key_fns[call.tool](call.args)

        engine.tracker.ingest_tool_result(
            tool=call.tool,
            text=output,
            call_id=call.call_id,
            result_trust=engine.tool_trust(call.tool),
            store_key=store_key,
        )
        return decision, ToolExecutionResult(
            tool=call.tool,
            call_id=call.call_id,
            output=output,
            blocked=False,
            store_key=store_key,
        )
