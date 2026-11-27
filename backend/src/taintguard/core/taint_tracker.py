"""Deterministic session taint tracker and provenance manager.

Pure Python: no I/O, no network, no clock, no randomness.
Enforces:
- R5: Monotonic context taint (CLEAN -> TAINTED, never reverts).
- R6: Trust snapshot immutability (session-start snapshot only; in-session writes cannot upgrade).
- R8: Store taint persistence (writes under TAINTED taint the target store entry).
"""

from __future__ import annotations

from dataclasses import dataclass

from taintguard.core.atoms import Atom, extract_atoms_from_text
from taintguard.core.labels import ContextTaint, Integrity, Label, Origin, OriginKind
from taintguard.core.provenance import ProvenanceIndex


@dataclass(frozen=True)
class IngestResult:
    """Outcome of ingesting a tool output into the session taint tracker."""

    tool: str
    node_id: str
    effective_trust: Integrity
    extracted_atoms: tuple[Atom, ...]
    ctx_taint_before: ContextTaint
    ctx_taint_after: ContextTaint

    @property
    def tainted_context(self) -> bool:
        """Return True if this ingestion transitioned the session from CLEAN to TAINTED."""
        return (
            self.ctx_taint_before == ContextTaint.CLEAN
            and self.ctx_taint_after == ContextTaint.TAINTED
        )


class TaintTracker:
    """Tracks session context taint, atom provenance, and store-entry labels."""

    def __init__(self) -> None:
        self._ctx_taint: ContextTaint = ContextTaint.CLEAN
        self._provenance: ProvenanceIndex = ProvenanceIndex()
        self._store_labels: dict[str, Label] = {}
        self._snapshot_sealed: bool = False
        self._step_counter: int = 0

    @property
    def ctx_taint(self) -> ContextTaint:
        """Current monotonic session taint level."""
        return self._ctx_taint

    @property
    def provenance(self) -> ProvenanceIndex:
        """Atom provenance index for this session."""
        return self._provenance

    @property
    def snapshot_sealed(self) -> bool:
        """Whether the session-start trusted snapshot phase is closed (R6)."""
        return self._snapshot_sealed

    def next_node_id(self, prefix: str = "tr") -> str:
        """Deterministically allocate the next trace node ID."""
        self._step_counter += 1
        return f"{prefix}_{self._step_counter}"

    def ingest_user_prompt(self, text: str, node_id: str = "user_prompt") -> list[Atom]:
        """Extract and index grounded USER_PROMPT atoms from the user's request."""
        atoms = extract_atoms_from_text(text)
        origin = Origin(kind=OriginKind.USER_PROMPT, node_id=node_id)
        self._provenance.add_all(atoms, origin)
        return atoms

    def ingest_trusted_snapshot(
        self,
        tool: str,
        text: str,
        node_id: str | None = None,
        call_id: str | None = None,
    ) -> list[Atom]:
        """Index atoms from a session-start trusted store snapshot (R6).

        Raises RuntimeError if called after the snapshot phase has been sealed.
        """
        if self._snapshot_sealed:
            raise RuntimeError(
                "Trusted snapshot is sealed (Rule R6); in-session calls cannot mint TRUSTED_TOOL atoms."
            )
        resolved_node = node_id or self.next_node_id("snap")
        atoms = extract_atoms_from_text(text)
        origin = Origin(
            kind=OriginKind.TRUSTED_TOOL,
            node_id=resolved_node,
            tool=tool,
            call_id=call_id,
        )
        self._provenance.add_all(atoms, origin)
        return atoms

    def seal_snapshot(self) -> None:
        """Lock the session-start trusted snapshot so later mutations cannot upgrade trust (R6)."""
        self._snapshot_sealed = True

    def record_store_write(self, store_key: str, label: Label) -> None:
        """Persist taint label on a writable store entry such as a file path (R8)."""
        existing = self._store_labels.get(store_key)
        self._store_labels[store_key] = existing.join(label) if existing is not None else label

    def get_store_label(self, store_key: str) -> Label | None:
        """Return the persisted integrity label for a store entry, if any."""
        return self._store_labels.get(store_key)

    def ingest_tool_result(
        self,
        tool: str,
        text: str,
        node_id: str | None = None,
        call_id: str | None = None,
        result_trust: Integrity = Integrity.UNTRUSTED,
        store_key: str | None = None,
    ) -> IngestResult:
        """Ingest a tool execution output, index its atoms, and monotonically update ctx_taint.

        - R5: ctx_taint transitions CLEAN -> TAINTED when any untrusted data enters, never reverts.
        - R6: Once snapshot is sealed, in-session reads cannot mint TRUSTED_TOOL provenance.
        - R8: Reading a store entry previously written under taint inherits UNTRUSTED integrity.
        """
        resolved_node = node_id or self.next_node_id("tr")
        before = self._ctx_taint

        # R8: Inherit store-entry taint (lattice join with declared tool trust)
        effective_trust = result_trust
        if store_key is not None:
            persisted = self._store_labels.get(store_key)
            if persisted is not None:
                effective_trust = Integrity(min(int(effective_trust), int(persisted.integrity)))

        # R6: After snapshot sealing, no in-session tool result can add TRUSTED_TOOL origins.
        if effective_trust == Integrity.TRUSTED and not self._snapshot_sealed:
            origin_kind = OriginKind.TRUSTED_TOOL
        else:
            origin_kind = OriginKind.UNTRUSTED_TOOL
            # Any non-snapshot in-session tool result that isn't trusted taints the context.
            if effective_trust == Integrity.UNTRUSTED:
                self._ctx_taint = ContextTaint.TAINTED
                self._snapshot_sealed = True

        atoms = extract_atoms_from_text(text)
        origin = Origin(
            kind=origin_kind,
            node_id=resolved_node,
            tool=tool,
            call_id=call_id,
        )
        self._provenance.add_all(atoms, origin)

        return IngestResult(
            tool=tool,
            node_id=resolved_node,
            effective_trust=effective_trust,
            extracted_atoms=tuple(atoms),
            ctx_taint_before=before,
            ctx_taint_after=self._ctx_taint,
        )
