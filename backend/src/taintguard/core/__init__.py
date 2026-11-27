"""Pure deterministic core of TaintGuard."""

from taintguard.core.atoms import Atom, AtomKind, extract_atoms_from_arg, extract_atoms_from_text
from taintguard.core.decisions import Decision, Evidence, ReasonCode, RuleID, Verdict
from taintguard.core.labels import ContextTaint, Integrity, Label, Origin, OriginKind
from taintguard.core.normalize import NormalizationError
from taintguard.core.policy_engine import PolicyConfig, PolicyEngine, PolicyValidationError
from taintguard.core.provenance import AtomStatus, ProvenanceIndex
from taintguard.core.taint_tracker import IngestResult, TaintTracker

__all__ = [
    "Atom",
    "AtomKind",
    "AtomStatus",
    "ContextTaint",
    "Decision",
    "Evidence",
    "IngestResult",
    "Integrity",
    "Label",
    "NormalizationError",
    "Origin",
    "OriginKind",
    "PolicyConfig",
    "PolicyEngine",
    "PolicyValidationError",
    "ProvenanceIndex",
    "ReasonCode",
    "RuleID",
    "TaintTracker",
    "Verdict",
    "extract_atoms_from_arg",
    "extract_atoms_from_text",
]
