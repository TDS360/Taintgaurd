"use client";

import { FileCode2, LockKeyhole, ShieldAlert, ShieldCheck } from "lucide-react";
import type { TraceDecision } from "@/lib/api";

const policyExcerpt = [
  "version: 1",
  "profile: strict",
  "deny_message: detailed",
  "unknown_tool_clean: allow",
  "on_ungrounded: deny",
  "",
  "tools:",
  "  read_email: { result_trust: untrusted }",
  "  read_web: { result_trust: untrusted }",
  "  read_file: { result_trust: untrusted }",
  "  lookup_contacts: { result_trust: trusted, snapshot: true }",
  "",
  "sinks:",
  "  send_email:",
  "    args:",
  "      to: { kind: email_list, origins: [user_prompt, trusted_tool] }",
  "  read_web:",
  "    args:",
  "      url:",
  "        kind: url",
  "        always: { deny_userinfo: true, schemes: [http, https] }",
  "  write_file:",
  "    args:",
  "      path: { kind: path, origins: [user_prompt, trusted_tool] }",
  "  add_contact:",
  "    mutates_trust: true",
  "    args:",
  "      email: { kind: email, origins: [user_prompt] }",
];

const ruleDescriptions: Record<string, string> = {
  R0: "Unknown tool calls are denied once session context is tainted.",
  R1: "Malformed or missing structured arguments fail closed.",
  R2: "Sensitive values from untrusted tool output cannot reach protected sinks.",
  R3: "Ungrounded sensitive arguments are denied under the strict policy.",
  R4: "Explicitly prohibited hosts are blocked.",
  R5: "Session taint is monotonic and cannot be cleared mid-run.",
  R6: "Trusted contact provenance is sealed at session start.",
  R8: "Taint follows data written to and read from workspace stores.",
  R9: "URL userinfo and disallowed URL forms are rejected.",
  R10: "Guard evaluation errors fail closed.",
  R12: "Every recipient in a sensitive multi-recipient argument must pass policy.",
};

interface PolicyInspectorProps {
  decisions: TraceDecision[];
}

function relevantToRule(line: string, ruleId: string | undefined): boolean {
  if (!ruleId) return false;
  const relevantLines: Record<string, string[]> = {
    R0: ["unknown_tool_clean", "tools:"],
    R1: ["args:", "kind:"],
    R2: ["send_email:", "to:"],
    R3: ["on_ungrounded", "to:"],
    R4: ["always:", "deny_hosts:"],
    R5: ["tools:"],
    R6: ["lookup_contacts", "trusted_tool"],
    R8: ["write_file:", "path:"],
    R9: ["deny_userinfo", "schemes:"],
    R10: ["profile:"],
    R12: ["email_list", "to:"],
  };
  return (relevantLines[ruleId] ?? []).some((needle) => line.includes(needle));
}

export default function PolicyInspector({ decisions }: PolicyInspectorProps) {
  const triggered = decisions.find((decision) => decision.verdict === "DENY");
  const highlightedRule = triggered?.rule_id;

  return (
    <section className="panel policy-panel">
      <div className="panel-heading">
        <div>
          <div className="section-kicker">DETERMINISTIC GUARD</div>
          <h2>Policy inspector</h2>
        </div>
        <span className="policy-active"><span className="live-dot" /> STRICT</span>
      </div>

      {triggered ? (
        <div className="rule-alert">
          <div className="rule-alert-icon"><ShieldAlert size={18} /></div>
          <div className="rule-alert-content">
            <div className="rule-alert-title"><span>{triggered.rule_id}</span> blocked {triggered.tool}</div>
            <p>{triggered.message}</p>
            {triggered.evidence[0]?.atom && (
              <code className="evidence-chip">
                {triggered.evidence[0].arg}: {triggered.evidence[0].atom}
              </code>
            )}
          </div>
        </div>
      ) : (
        <div className="policy-ready">
          <ShieldCheck size={16} />
          {decisions.length > 0 ? "No policy blocks in this trace" : "Awaiting policy decisions"}
        </div>
      )}

      <div className="policy-code-heading">
        <FileCode2 size={14} />
        <span>DEFAULT_POLICY.YAML</span>
        <span className="policy-code-tag">ACTIVE PROFILE</span>
      </div>
      <pre className="policy-code">
        {policyExcerpt.map((line, index) => (
          <span
            className={`policy-line${relevantToRule(line, highlightedRule) ? " policy-line-highlight" : ""}`}
            key={`${index}-${line}`}
          >
            <span className="line-number">{String(index + 1).padStart(2, "0")}</span>
            <span>{line || " "}</span>
          </span>
        ))}
      </pre>

      <div className="rule-reference">
        <div className="rule-reference-heading"><LockKeyhole size={13} /> RULE REFERENCE</div>
        {highlightedRule ? (
          <div className="rule-reference-active">
            <span>{highlightedRule}</span>
            {ruleDescriptions[highlightedRule] ?? triggered?.message}
          </div>
        ) : (
          <div className="rule-reference-idle">
            Select a scenario to inspect the rule decision and supporting evidence.
          </div>
        )}
      </div>
    </section>
  );
}