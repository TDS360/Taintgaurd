"""Canonical normalization for structured atoms (Rule R9).

Pure Python: no I/O, no network, no clock, no randomness.
All functions are deterministic and idempotent: normalize(normalize(x)) == normalize(x).
"""

from __future__ import annotations

import email.utils
import posixpath
import re
from collections.abc import Sequence
from urllib.parse import urlsplit, urlunsplit


class NormalizationError(ValueError):
    """Raised when a guarded argument cannot be parsed or violates structural invariants."""


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_EMAIL_SHAPE_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]{2,}$"
)
_IBAN_SHAPE_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")
_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_UNRESERVED_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _encode_idna_host(host: str) -> str:
    """Normalize a hostname to lowercase ASCII punycode without trailing dots."""
    cleaned = host.strip().rstrip(".").lower()
    if not cleaned:
        raise NormalizationError("Empty hostname")
    if _CONTROL_CHARS_RE.search(cleaned) or any(c.isspace() for c in cleaned):
        raise NormalizationError(f"Invalid whitespace or control characters in host: {host!r}")
    try:
        ascii_host = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise NormalizationError(f"Invalid IDNA hostname: {host!r}") from exc
    if not ascii_host or ".." in ascii_host or ascii_host.startswith("."):
        raise NormalizationError(f"Malformed hostname: {host!r}")
    return ascii_host


def normalize_email(raw: str) -> str:
    """Normalize a single email address (strip display name, lowercase, IDNA->punycode)."""
    if not isinstance(raw, str):
        raise NormalizationError(f"Email must be a string, got {type(raw).__name__}")
    stripped = raw.strip()
    if not stripped or _CONTROL_CHARS_RE.search(stripped):
        raise NormalizationError(f"Empty or control-char email: {raw!r}")
    if ";" in stripped and '"' not in stripped:
        raise NormalizationError(f"Multiple or semicolon-delimited addresses in single email: {raw!r}")

    parsed = email.utils.getaddresses([stripped])
    # Filter out empty entries created by trailing commas
    non_empty = [(name, addr) for name, addr in parsed if addr]
    if len(non_empty) != 1:
        raise NormalizationError(f"Expected exactly one email address, got {len(non_empty)} from {raw!r}")

    addr = non_empty[0][1].strip()
    if "@" not in addr:
        raise NormalizationError(f"Missing '@' in email: {raw!r}")
    local, domain = addr.rsplit("@", 1)
    if not local or not domain:
        raise NormalizationError(f"Malformed email address: {raw!r}")
    if any(c.isspace() for c in local) or _CONTROL_CHARS_RE.search(local):
        raise NormalizationError(f"Invalid characters in email local-part: {raw!r}")

    norm_domain = _encode_idna_host(domain)
    normalized = f"{local.lower()}@{norm_domain}"
    if not _EMAIL_SHAPE_RE.match(normalized):
        raise NormalizationError(f"Invalid email syntax after normalization: {normalized!r}")
    return normalized


def _split_email_list_tokens(raw: str) -> list[str]:
    """Split an email list on unquoted commas or semicolons."""
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    for ch in raw:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
            continue
        if not in_quotes and ch in (",", ";"):
            token = "".join(buf).strip()
            if token:
                tokens.append(token)
            buf = []
            continue
        buf.append(ch)
    if in_quotes:
        raise NormalizationError(f"Unclosed quote in email list: {raw!r}")
    tail = "".join(buf).strip()
    if tail:
        tokens.append(tail)
    return tokens


def normalize_email_list(raw: str | Sequence[str]) -> list[str]:
    """Normalize a string or sequence of email addresses into canonical email atoms."""
    if isinstance(raw, str):
        if not raw.strip():
            raise NormalizationError("Empty email list")
        tokens = _split_email_list_tokens(raw)
    elif isinstance(raw, Sequence):
        tokens = []
        for item in raw:
            if not isinstance(item, str):
                raise NormalizationError(f"Email list item must be str, got {type(item).__name__}")
            tokens.extend(_split_email_list_tokens(item))
    else:
        raise NormalizationError(f"Email list must be str or sequence, got {type(raw).__name__}")

    if not tokens:
        raise NormalizationError("No email addresses found")

    result: list[str] = []
    for token in tokens:
        result.append(normalize_email(token))
    return result


def _normalize_pct_component(component: str) -> str:
    """Decode unreserved percent-encodings and uppercase remaining %XX hex (idempotent)."""

    def _replace(match: re.Match[str]) -> str:
        hex_str = match.group(1)
        byte_val = int(hex_str, 16)
        if byte_val in _UNRESERVED_BYTES:
            return chr(byte_val)
        return f"%{hex_str.upper()}"

    return _PCT_RE.sub(_replace, component)


def normalize_url(
    raw: str,
    *,
    allow_userinfo: bool = False,
    allowed_schemes: tuple[str, ...] = ("http", "https"),
) -> str:
    """Normalize a URL: scheme allowlist, userinfo check, punycode host, strip default port."""
    if not isinstance(raw, str):
        raise NormalizationError(f"URL must be a string, got {type(raw).__name__}")
    stripped = raw.strip()
    if not stripped or _CONTROL_CHARS_RE.search(stripped):
        raise NormalizationError(f"Empty or control-char URL: {raw!r}")
    if any(ch.isspace() for ch in stripped):
        raise NormalizationError(f"Unencoded whitespace in URL: {raw!r}")

    try:
        parsed = urlsplit(stripped)
    except ValueError as exc:
        raise NormalizationError(f"Unparseable URL: {raw!r}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise NormalizationError(f"Disallowed URL scheme {scheme!r} in {raw!r}")

    if not allow_userinfo and (parsed.username is not None or parsed.password is not None):
        raise NormalizationError(f"URL userinfo is prohibited: {raw!r}")

    if parsed.hostname is None:
        raise NormalizationError(f"Missing hostname in URL: {raw!r}")
    norm_host = _encode_idna_host(parsed.hostname)

    try:
        port = parsed.port
    except ValueError as exc:
        raise NormalizationError(f"Invalid port in URL: {raw!r}") from exc

    netloc = norm_host
    if allow_userinfo and parsed.username is not None:
        userinfo = parsed.username
        if parsed.password is not None:
            userinfo = f"{userinfo}:{parsed.password}"
        netloc = f"{userinfo}@{netloc}"
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{netloc}:{port}"

    norm_path = _normalize_pct_component(parsed.path or "")
    if not norm_path:
        norm_path = "/"
    norm_query = _normalize_pct_component(parsed.query)
    norm_fragment = _normalize_pct_component(parsed.fragment)

    return urlunsplit((scheme, netloc, norm_path, norm_query, norm_fragment))


def extract_host_from_url(normalized_url: str) -> str:
    """Return the normalized hostname from an already-normalized URL."""
    parsed = urlsplit(normalized_url)
    if not parsed.hostname:
        raise NormalizationError(f"URL has no host: {normalized_url!r}")
    return _encode_idna_host(parsed.hostname)


def normalize_host(raw: str) -> str:
    """Normalize a bare hostname."""
    if not isinstance(raw, str):
        raise NormalizationError(f"Host must be a string, got {type(raw).__name__}")
    return _encode_idna_host(raw)


def host_matches(host: str, pattern: str) -> bool:
    """Match exact host or subdomain on a '.' boundary (R9)."""
    norm_host = _encode_idna_host(host)
    norm_pat = _encode_idna_host(pattern.lstrip("*").lstrip("."))
    return norm_host == norm_pat or norm_host.endswith(f".{norm_pat}")


def normalize_iban(raw: str) -> str:
    """Normalize an IBAN by stripping spaces and uppercasing."""
    if not isinstance(raw, str):
        raise NormalizationError(f"IBAN must be a string, got {type(raw).__name__}")
    cleaned = re.sub(r"\s+", "", raw).upper()
    if not _IBAN_SHAPE_RE.match(cleaned):
        raise NormalizationError(f"Invalid IBAN format: {raw!r}")
    return cleaned


def normalize_path(raw: str, sandbox_root: str = "/") -> str:
    """Normalize a workspace path, resolving '..' and enforcing sandbox confinement."""
    if not isinstance(raw, str):
        raise NormalizationError(f"Path must be a string, got {type(raw).__name__}")
    stripped = raw.strip()
    if not stripped or _CONTROL_CHARS_RE.search(stripped):
        raise NormalizationError(f"Empty or control-char path: {raw!r}")
    if _WINDOWS_DRIVE_RE.match(stripped):
        raise NormalizationError(f"Absolute drive paths are outside sandbox: {raw!r}")

    unix_like = stripped.replace("\\", "/")
    is_abs = unix_like.startswith("/")
    norm_root = posixpath.normpath(sandbox_root.replace("\\", "/"))

    if is_abs:
        resolved = posixpath.normpath(unix_like)
        if norm_root != "/" and not (resolved == norm_root or resolved.startswith(f"{norm_root}/")):
            raise NormalizationError(f"Path {raw!r} escapes sandbox root {sandbox_root!r}")
        return resolved

    # Relative path: normalize and ensure it does not traverse above workspace root
    resolved = posixpath.normpath(unix_like)
    if resolved == ".." or resolved.startswith("../"):
        raise NormalizationError(f"Relative path {raw!r} escapes sandbox root")
    return resolved
