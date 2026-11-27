"""Core integrity, origin, and taint label primitives.

Pure Python: no I/O, no network, no clock, no randomness.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum


class Integrity(IntEnum):
    """Information integrity level; higher values are more trusted."""

    UNTRUSTED = 0
    TRUSTED = 1


class OriginKind(StrEnum):
    """Provenance category for an extracted atom."""

    USER_PROMPT = "user_prompt"
    TRUSTED_TOOL = "trusted_tool"
    UNTRUSTED_TOOL = "untrusted_tool"


class ContextTaint(StrEnum):
    """Monotonic session taint state (R5)."""

    CLEAN = "CLEAN"
    TAINTED = "TAINTED"


@dataclass(frozen=True)
class Origin:
    """Single provenance record linking an atom to its source."""

    kind: OriginKind
    node_id: str
    tool: str | None = None
    call_id: str | None = None


@dataclass(frozen=True)
class Label:
    """Data-flow integrity lattice label with source tracking."""

    integrity: Integrity
    sources: frozenset[str]

    def join(self, other: Label) -> Label:
        """Lattice join: take minimum integrity and union of source node IDs."""
        return Label(
            integrity=Integrity(min(int(self.integrity), int(other.integrity))),
            sources=self.sources | other.sources,
        )
