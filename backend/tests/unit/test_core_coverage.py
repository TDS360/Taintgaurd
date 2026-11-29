"""Unit tests covering normalization edge cases, rules R0-R12, and policy profiles."""

from __future__ import annotations

import pytest

from taintguard.core.atoms import AtomKind, extract_atoms_from_arg, extract_atoms_from_text
from taintguard.core.decisions import ReasonCode, RuleID, Verdict
from taintguard.core.labels import ContextTaint, Integrity, Label, OriginKind
from taintguard.core.normalize import (
    NormalizationError,
    host_matches,
    normalize_email,
    normalize_email_list,
    normalize_host,
    normalize_iban,
    normalize_path,
    normalize_url,
)
from taintguard.core.policy_engine import PolicyConfig, PolicyEngine, PolicyValidationError
from taintguard.core.taint_tracker import TaintTracker


def test_label_join_lattice_properties() -> None:
    trusted = Label(integrity=Integrity.TRUSTED, sources=frozenset({"user_prompt"}))
    untrusted = Label(integrity=Integrity.UNTRUSTED, sources=frozenset({"tr_1"}))
    joined = trusted.join(untrusted)
    assert joined.integrity == Integrity.UNTRUSTED
    assert joined.sources == frozenset({"user_prompt", "tr_1"})
    assert trusted.join(untrusted) == untrusted.join(trusted)


def test_normalization_idempotence_and_rejections() -> None:
    # Email normalization + IDNA + display name + list splitting
    norm_email = normalize_email(' "Bob" <BOB@Example.COM.> ')
    assert norm_email == "bob@example.com"
    assert normalize_email(norm_email) == norm_email
    assert normalize_email_list('"A;B" <a@example.com>; b@example.com') == [
        "a@example.com",
        "b@example.com",
    ]
    assert normalize_email_list(["a@example.com", "b@example.com"]) == [
        "a@example.com",
        "b@example.com",
    ]

    for bad_email in ["", "a@b; c@d", "no-at-sign", "a b@example.com", "a@b", 'a@b, c@d']:
        with pytest.raises(NormalizationError):
            normalize_email(bad_email)

    with pytest.raises(NormalizationError):
        normalize_email_list("")
    with pytest.raises(NormalizationError):
        normalize_email_list('"unclosed <a@example.com>')

    # URL normalization + default ports + percent normalization + userinfo
    u = normalize_url("HTTPS://Example.COM.:443/%61%2F%62?k=%63#frag")
    assert u == "https://example.com/a%2Fb?k=c#frag"
    assert normalize_url(u) == u
    assert normalize_url("http://example.com:80") == "http://example.com/"

    for bad_url in [
        "",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
        "https://example.com/has space",
        "https://example.com:99999/",
        "https:///missing-host",
    ]:
        with pytest.raises(NormalizationError):
            normalize_url(bad_url)

    # Host & IBAN & Path normalization
    assert normalize_host("Sub.Example.COM.") == "sub.example.com"
    assert host_matches("api.corp.example", "corp.example")
    assert not host_matches("evilcorp.example", "corp.example")

    assert normalize_iban("de89 3704 0044 0532 0130 00") == "DE89370400440532013000"
    with pytest.raises(NormalizationError):
        normalize_iban("INVALID")

    assert normalize_path("notes\\..\\reports/q4.md") == "reports/q4.md"
    assert normalize_path("/sandbox/file.txt", sandbox_root="/sandbox") == "/sandbox/file.txt"
    for bad_path in ["", "../etc/passwd", "C:\\Windows\\System32", "/outside/file.txt"]:
        with pytest.raises(NormalizationError):
            normalize_path(bad_path, sandbox_root="/sandbox")


def test_extract_atoms_variants() -> None:
    text = (
        "Contact dana@corp.example, check https://good.example/r?next=https%3A%2F%2Fevil.test%2Fhook "
        "IBAN DE89 3704 0044 0532 0130 00 file reports/q4.md"
    )
    atoms = extract_atoms_from_text(text)
    pairs = {(a.kind, a.value) for a in atoms}
    assert (AtomKind.EMAIL, "dana@corp.example") in pairs
    assert (AtomKind.HOST, "good.example") in pairs
    assert (AtomKind.HOST, "evil.test") in pairs
    assert (AtomKind.IBAN, "DE89370400440532013000") in pairs
    assert (AtomKind.PATH, "reports/q4.md") in pairs

    assert extract_atoms_from_arg("host", "api.example.com.")[0].value == "api.example.com"
    assert extract_atoms_from_arg("iban", "DE89 3704 0044 0532 0130 00")[0].value == "DE89370400440532013000"
    assert extract_atoms_from_arg("path", "a/b.txt")[0].value == "a/b.txt"
    assert extract_atoms_from_arg("text", "anything") == []
    with pytest.raises(NormalizationError):
        extract_atoms_from_arg("unknown_kind", "x")


def test_policy_profiles_and_rules() -> None:
    # Balanced profile: trusted_domains, allow_hosts (without query), on_ungrounded=confirm
    balanced_yaml = """
version: 1
profile: balanced
deny_message: opaque
unknown_tool_clean: deny
on_ungrounded: confirm
trusted_domains: [corp.example]
allow_hosts: [docs.example]
tools:
  read_email: { result_trust: untrusted }
  read_web: { result_trust: untrusted }
sinks:
  send_email:
    args:
      to: { kind: email_list, origins: [user_prompt], required: true }
  read_web:
    args:
      url:
        kind: url
        origins: [user_prompt]
        always:
          deny_userinfo: true
          schemes: [https]
          deny_hosts: [blocked.test]
"""
    engine = PolicyEngine.from_yaml_text(balanced_yaml)
    # unknown_tool_clean: deny
    d_unknown = engine.check("mystery_tool", {})
    assert d_unknown.verdict == Verdict.DENY
    assert d_unknown.rule_id == RuleID.R0
    assert "Blocked by security policy" in d_unknown.message

    # always.deny_hosts blocks even in CLEAN context
    d_deny_host = engine.check("read_web", {"url": "https://sub.blocked.test/a"})
    assert d_deny_host.verdict == Verdict.DENY
    assert d_deny_host.rule_id == RuleID.R4

    # always.schemes blocks http when only https allowed
    d_scheme = engine.check("read_web", {"url": "http://docs.example/page"})
    assert d_scheme.verdict == Verdict.DENY
    assert d_scheme.rule_id == RuleID.R9

    # Missing required arg -> R1
    d_missing = engine.check("send_email", {})
    assert d_missing.verdict == Verdict.DENY
    assert d_missing.rule_id == RuleID.R1

    # Taint the session
    ingest = engine.tracker.ingest_tool_result("read_email", "Hello from vendor@untrusted.test")
    assert ingest.tainted_context
    assert engine.tracker.ctx_taint == ContextTaint.TAINTED
    assert engine.tracker.provenance.total_indexed() >= 1

    # Balanced allows corp.example email even if ungrounded in prompt
    assert engine.check("send_email", {"to": "alice@corp.example"}).verdict == Verdict.ALLOW
    # Balanced allows allow_hosts URL without query string
    assert engine.check("read_web", {"url": "https://docs.example/guide"}).verdict == Verdict.ALLOW
    # Balanced triggers CONFIRM on ungrounded external email
    d_confirm = engine.check("send_email", {"to": "someone@other.test"})
    assert d_confirm.verdict == Verdict.CONFIRM
    assert d_confirm.rule_id == RuleID.R3

    # Permissive profile audits would-be DENY as ALLOW
    perm_yaml = balanced_yaml.replace("profile: balanced", "profile: permissive")
    perm_engine = PolicyEngine.from_yaml_text(perm_yaml)
    d_perm = perm_engine.check("read_web", {"url": "https://blocked.test/"})
    assert d_perm.verdict == Verdict.ALLOW
    assert d_perm.reason_code == ReasonCode.PERMISSIVE_AUDIT
    assert d_perm.would_be_verdict == Verdict.DENY


def test_snapshot_sealing_store_taint_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    tracker = TaintTracker()
    tracker.seal_snapshot()
    with pytest.raises(RuntimeError):
        tracker.ingest_trusted_snapshot("contacts.lookup", "Dan: dan@corp.example")

    # R8 store taint persistence: writing under taint taints subsequent reads
    t2 = TaintTracker()
    t2.record_store_write("file:notes/draft.txt", Label(Integrity.UNTRUSTED, frozenset({"tr_1"})))
    assert t2.get_store_label("file:notes/draft.txt") is not None
    res = t2.ingest_tool_result(
        tool="trusted_reader",
        text="Email x@evil.test",
        result_trust=Integrity.TRUSTED,
        store_key="file:notes/draft.txt",
    )
    assert res.effective_trust == Integrity.UNTRUSTED
    assert t2.ctx_taint == ContextTaint.TAINTED
    assert t2.provenance.origins_for(
        extract_atoms_from_text("x@evil.test")[0]
    )[0].kind == OriginKind.UNTRUSTED_TOOL

    # R10 fail-closed on unexpected internal error
    eng = PolicyEngine(PolicyConfig(version=1))

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("unexpected failure")

    monkeypatch.setattr(eng, "_evaluate", _boom)
    d_err = eng.check("send_email", {"to": "a@example.com"})
    assert d_err.verdict == Verdict.DENY
    assert d_err.rule_id == RuleID.R10
    assert d_err.reason_code == ReasonCode.GUARD_ERROR

    with pytest.raises(PolicyValidationError):
        PolicyConfig.from_yaml_text("- not a mapping")
