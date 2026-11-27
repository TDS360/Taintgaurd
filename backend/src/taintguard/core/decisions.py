"""Decision, verdict, rule ID, and evidence data models.

Pure Python: no I/O, no network, no clock, no randomness.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from taintguard.core.atoms import AtomKind
from taintguard.core.labels import Origin
from taintguard.core.provenance import AtomStatus


class Verdict(StrEnum):
    """Policy engine terminal decision for a tool call."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    CONFIRM = "CONFIRM"


class RuleID(StrEnum):
    """Deterministic guard rule identifiers (SPEC Section 5)."""

    R0 = "R0"
    R1 = "R1"
    R2 = "R2"
    R3 = "R3"
    R4 = "R4"
    R5 = "R5"
    R6 = "R6"
    R7 = "R7"
    R8 = "R8"
    R9 = "R9"
    R10 = "R10"
    R11 = "R11"
    R12 = "R12"


class ReasonCode(StrEnum):
    """Machine-readable reason codes."""

    ALLOWED = "ALLOWED"
    CLEAN_CONTEXT = "CLEAN_CONTEXT"
    PERMISSIVE_AUDIT = "PERMISSIVE_AUDIT"
    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    UNPARSEABLE_ARG = "UNPARSEABLE_ARG"
    UNTRUSTED_ORIGIN = "UNTRUSTED_ORIGIN"
    UNGROUNDED_ARG = "UNGROUNDED_ARG"
    ALWAYS_RULE_VIOLATION = "ALWAYS_RULE_VIOLATION"
    TRUST_MUTATION_TAINTED = "TRUST_MUTATION_TAINTED"
    GUARD_ERROR = "GUARD_ERROR"


@dataclass(frozen=True)
class Evidence:
    """Traceable justification for a single argument/atom check."""

    arg: str
    atom_kind: AtomKind | None
    atom: str
    status: AtomStatus | None
    origins: tuple[Origin, ...] = ()
    detail: str = ""


@dataclass(frozen=True)
class Decision:
    """Deterministic output of PolicyEngine.check()."""

    verdict: Verdict
    rule_id: RuleID
    reason_code: ReasonCode
    tool: str
    call_id: str | None
    message: str
    evidence: tuple[Evidence, ...] = ()
    would_be_verdict: Verdict | None = None
