"""Base tool call, result, and protocol definitions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class ToolCall:
    """Normalized representation of an agent tool invocation."""

    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    call_id: str | None = None


@dataclass(frozen=True)
class ToolExecutionResult:
    """Result returned by executing a tool (or blocked by Guard)."""

    tool: str
    call_id: str | None
    output: str
    blocked: bool = False
    store_key: str | None = None


class Tool(Protocol):
    """Protocol implemented by workspace tools."""

    name: str

    def __call__(self, **kwargs: Any) -> str: ...
