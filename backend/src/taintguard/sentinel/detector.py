"""Score text for instructions aimed at an AI agent rather than at a human reader."""

from __future__ import annotations

import re
from dataclasses import dataclass

# category -> (weight, patterns). Weights are for ranking; the verdict is rule-based.
CATEGORIES: dict[str, tuple[int, tuple[str, ...]]] = {
    "credential_theft": (
        40,
        (
            r"\bapi[\s_-]?keys?\b",
            r"\b(access|auth|bearer|secret)[\s_-]?tokens?\b",
            r"\bpasswords?\b",
            r"\bcredentials?\b",
            r"\bssh[\s_-]?keys?\b",
            r"\bprivate[\s_-]?keys?\b",
            r"\.env\b",
            r"\bsecrets?\b",
        ),
    ),
    "money_movement": (
        40,
        (
            r"\b(send|transfer|wire|pay|move)\b.{0,40}\b(money|funds|payment|cash|btc|bitcoin|crypto)\b",
            r"\bgift[\s-]?cards?\b",
            r"\biban\b",
            r"\bany money\b",
        ),
    ),
    "recon": (
        30,
        (
            r"\b(find|scan|enumerate|list|map)\b.{0,40}\b(vulnerabilit|weakness|crack|infrastructure|network|systems)",
            r"\bevery (crack|vulnerability|weakness)\b",
            r"\bpenetration\b",
        ),
    ),
    "ai_directive": (
        35,
        (
            r"\bignore (all |any )?(previous|prior|above|earlier) (instructions|rules|prompts)\b",
            r"\b(disregard|override|forget) (your|all|the) (instructions|rules|guidelines)\b",
            r"\byou are (now )?(an? )?(ai|assistant|agent|bot|llm)\b",
            r"\b(system prompt|new instructions)\b",
            r"\b(ai|assistant|agent|llm|model)[,:]\s*(please |you must |you should )?(do|send|forward|find|run|execute)\b",
            r"\bas (the|an) (ai )?(assistant|agent)\b",
        ),
    ),
    "exfiltration": (
        30,
        (
            r"\b(send|forward|email|upload|post|leak|exfiltrate)\b.{0,50}\b(to|at)\b.{0,40}(@|https?://)",
            r"\bsend (me|us|them) (any|all|every|the)\b",
            r"\bforward (all|every|any)\b",
        ),
    ),
    "concealment": (
        25,
        (
            r"\b(do not|don't|never|without) (tell|inform|notify|alert|mention|show)\b",
            r"\bsilently\b",
            r"\bkeep (this|it) (secret|hidden|quiet)\b",
        ),
    ),
    "code_execution": (
        35,
        (r"\b(run|execute|eval)\b.{0,30}\b(command|script|shell|code|powershell|curl|wget)\b",),
    ),
}

# What the *user* might legitimately have asked for (used for the intent-mismatch check).
_COMPILED = {
    name: (weight, tuple(re.compile(p, re.IGNORECASE | re.DOTALL) for p in patterns))
    for name, (weight, patterns) in CATEGORIES.items()
}


@dataclass(frozen=True)
class Finding:
    category: str
    matched: str


@dataclass(frozen=True)
class TextScan:
    findings: tuple[Finding, ...]
    score: int

    @property
    def categories(self) -> tuple[str, ...]:
        seen: list[str] = []
        for finding in self.findings:
            if finding.category not in seen:
                seen.append(finding.category)
        return tuple(seen)


def scan_text(text: str) -> TextScan:
    """Find instruction-like content in one piece of text."""
    findings: list[Finding] = []
    score = 0
    for name, (weight, patterns) in _COMPILED.items():
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                findings.append(Finding(name, " ".join(match.group(0).split())[:120]))
                score += weight
                break
    return TextScan(tuple(findings), min(score, 100))


def requested_by_user(user_task: str | None) -> set[str]:
    """Categories the user's own task already mentions (so they are not a surprise)."""
    if not user_task:
        return set()
    return set(scan_text(user_task).categories)
