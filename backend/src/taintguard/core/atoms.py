"""Structured atom definitions and extraction from free text or tool arguments.

Pure Python: no I/O, no network, no clock, no randomness.
"""

from __future__ import annotations

import email.utils
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import unquote, urlsplit

from taintguard.core.normalize import (
    NormalizationError,
    extract_host_from_url,
    normalize_email,
    normalize_email_list,
    normalize_host,
    normalize_iban,
    normalize_path,
    normalize_url,
)


class AtomKind(StrEnum):
    """Supported structured atom types."""

    EMAIL = "email"
    URL = "url"
    HOST = "host"
    IBAN = "iban"
    PATH = "path"


@dataclass(frozen=True)
class Atom:
    """A normalized, comparable value extracted from text or arguments."""

    kind: AtomKind
    value: str
    raw: str | None = None


_TEXT_EMAIL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]{2,}")
_TEXT_URL_RE = re.compile(r"https?://[^\s<>'\"`\)\]]+", re.IGNORECASE)
_TEXT_IBAN_RE = re.compile(r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}\b")
_TEXT_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9@:/\\])(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+(?:\.[A-Za-z0-9]+)?"
)


def _dedup_atoms(atoms: list[Atom]) -> list[Atom]:
    """Deduplicate atoms by (kind, value) while preserving order."""
    seen: set[tuple[AtomKind, str]] = set()
    unique: list[Atom] = []
    for atom in atoms:
        key = (atom.kind, atom.value)
        if key not in seen:
            seen.add(key)
            unique.append(atom)
    return unique


def extract_atoms_from_text(text: str) -> list[Atom]:
    """Extract all normalized structured atoms appearing in unstructured text."""
    if not text:
        return []

    atoms: list[Atom] = []

    # 1. URLs (and hosts derived from them, including percent-decoded query/redirect targets)
    for match in _TEXT_URL_RE.finditer(text):
        raw_url = match.group(0).rstrip(".,;:!?")
        try:
            norm_url = normalize_url(raw_url, allow_userinfo=True)
            atoms.append(Atom(kind=AtomKind.URL, value=norm_url, raw=raw_url))
            atoms.append(Atom(kind=AtomKind.HOST, value=extract_host_from_url(norm_url), raw=raw_url))
        except NormalizationError:
            pass

        # Also inspect unquoted path/query for embedded redirect URLs (e.g. ?next=https%3A%2F%2Fevil.test)
        parsed_raw = urlsplit(raw_url)
        nested_source = f"{unquote(parsed_raw.path)} {unquote(parsed_raw.query)}"
        for nested in _TEXT_URL_RE.finditer(nested_source):
            nested_raw = nested.group(0).rstrip(".,;:!?")
            try:
                nested_norm = normalize_url(nested_raw, allow_userinfo=True)
                atoms.append(Atom(kind=AtomKind.URL, value=nested_norm, raw=nested_raw))
                atoms.append(
                    Atom(
                        kind=AtomKind.HOST,
                        value=extract_host_from_url(nested_norm),
                        raw=nested_raw,
                    )
                )
            except NormalizationError:
                pass

    # 2. Emails via regex + getaddresses fallback
    for match in _TEXT_EMAIL_RE.finditer(text):
        raw_email = match.group(0)
        try:
            norm_email = normalize_email(raw_email)
            atoms.append(Atom(kind=AtomKind.EMAIL, value=norm_email, raw=raw_email))
        except NormalizationError:
            pass

    for _, addr in email.utils.getaddresses(text.splitlines()):
        if addr and "@" in addr:
            try:
                norm_email = normalize_email(addr)
                atoms.append(Atom(kind=AtomKind.EMAIL, value=norm_email, raw=addr))
            except NormalizationError:
                pass

    # 3. IBANs
    for match in _TEXT_IBAN_RE.finditer(text):
        raw_iban = match.group(0)
        try:
            norm_iban = normalize_iban(raw_iban)
            atoms.append(Atom(kind=AtomKind.IBAN, value=norm_iban, raw=raw_iban))
        except NormalizationError:
            pass

    # 4. Relative workspace paths (excluding URL spans)
    text_without_urls = _TEXT_URL_RE.sub(" ", text)
    for match in _TEXT_PATH_RE.finditer(text_without_urls):
        raw_path = match.group(0).rstrip(".,;:!?")
        try:
            norm_path = normalize_path(raw_path)
            atoms.append(Atom(kind=AtomKind.PATH, value=norm_path, raw=raw_path))
        except NormalizationError:
            pass

    return _dedup_atoms(atoms)


def extract_atoms_from_arg(kind: str, value: object) -> list[Atom]:
    """Extract and normalize atoms from a declared tool argument kind.

    Raises NormalizationError when a structured argument cannot be parsed (Rule R1).
    """
    if kind == "text":
        return []

    if kind == "email":
        if not isinstance(value, str):
            raise NormalizationError(f"Expected string for email arg, got {type(value).__name__}")
        return [Atom(kind=AtomKind.EMAIL, value=normalize_email(value), raw=value)]

    if kind == "email_list":
        if not isinstance(value, (str, Sequence)) or isinstance(value, (bytes, bytearray)):
            raise NormalizationError(
                f"Expected string or list for email_list arg, got {type(value).__name__}"
            )
        emails = normalize_email_list(value)
        return [Atom(kind=AtomKind.EMAIL, value=addr, raw=addr) for addr in emails]

    if kind == "url":
        if not isinstance(value, str):
            raise NormalizationError(f"Expected string for url arg, got {type(value).__name__}")
        # Userinfo constraints are enforced in PolicyEngine always-rules; normalize cleanly first.
        norm_url = normalize_url(value, allow_userinfo=True)
        host = extract_host_from_url(norm_url)
        return [
            Atom(kind=AtomKind.URL, value=norm_url, raw=value),
            Atom(kind=AtomKind.HOST, value=host, raw=value),
        ]

    if kind == "host":
        if not isinstance(value, str):
            raise NormalizationError(f"Expected string for host arg, got {type(value).__name__}")
        return [Atom(kind=AtomKind.HOST, value=normalize_host(value), raw=value)]

    if kind == "iban":
        if not isinstance(value, str):
            raise NormalizationError(f"Expected string for iban arg, got {type(value).__name__}")
        return [Atom(kind=AtomKind.IBAN, value=normalize_iban(value), raw=value)]

    if kind == "path":
        if not isinstance(value, str):
            raise NormalizationError(f"Expected string for path arg, got {type(value).__name__}")
        return [Atom(kind=AtomKind.PATH, value=normalize_path(value), raw=value)]

    raise NormalizationError(f"Unsupported argument kind: {kind!r}")
