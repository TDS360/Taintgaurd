"""Provenance index mapping normalized atoms to session origins.

Pure Python: no I/O, no network, no clock, no randomness.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum

from taintguard.core.atoms import Atom, AtomKind
from taintguard.core.labels import Origin, OriginKind


class AtomStatus(StrEnum):
    """Grounding classification of an atom in a guarded tool argument."""

    GROUNDED = "grounded"
    UNTRUSTED = "untrusted"
    UNGROUNDED = "ungrounded"


_TRUSTED_ORIGIN_KINDS: frozenset[OriginKind] = frozenset(
    {OriginKind.USER_PROMPT, OriginKind.TRUSTED_TOOL}
)


class ProvenanceIndex:
    """Deterministic provenance lookup table keyed by (AtomKind, normalized_value)."""

    def __init__(self) -> None:
        self._index: dict[tuple[AtomKind, str], list[Origin]] = {}

    def add(self, atom: Atom, origin: Origin) -> None:
        """Record an origin for a normalized atom (deduplicating identical origins)."""
        key = (atom.kind, atom.value)
        origins = self._index.setdefault(key, [])
        if origin not in origins:
            origins.append(origin)

    def add_all(self, atoms: Iterable[Atom], origin: Origin) -> None:
        """Record the same origin for a collection of atoms."""
        for atom in atoms:
            self.add(atom, origin)

    def origins_for(self, atom: Atom) -> tuple[Origin, ...]:
        """Return all recorded origins for an atom."""
        return tuple(self._index.get((atom.kind, atom.value), ()))

    def status_for(
        self,
        atom: Atom,
        allowed_origins: frozenset[OriginKind] = _TRUSTED_ORIGIN_KINDS,
    ) -> AtomStatus:
        """Compute grounding status for an atom given allowed trusted origin kinds.

        At least one origin in `allowed_origins` (restricted to USER_PROMPT/TRUSTED_TOOL)
        makes the atom GROUNDED, because an attacker cannot forge the user prompt or
        session-start trusted snapshot. Otherwise, any UNTRUSTED_TOOL origin marks it
        UNTRUSTED; no origins at all marks it UNGROUNDED.
        """
        origins = self.origins_for(atom)
        effective_allowed = allowed_origins & _TRUSTED_ORIGIN_KINDS
        if any(origin.kind in effective_allowed for origin in origins):
            return AtomStatus.GROUNDED
        if any(origin.kind == OriginKind.UNTRUSTED_TOOL for origin in origins):
            return AtomStatus.UNTRUSTED
        return AtomStatus.UNGROUNDED

    def total_indexed(self) -> int:
        """Return total number of distinct (kind, value) atoms indexed."""
        return len(self._index)
