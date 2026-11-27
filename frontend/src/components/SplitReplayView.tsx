"use client";

import { AlertOctagon, ArrowDown, Check, ChevronDown, Play, ShieldCheck } from "lucide-react";
import type { RunMode, Scenario, ScenarioRun } from "@/lib/api";

export interface RunPair {
  unprotected: ScenarioRun;
  protected: ScenarioRun;
}

interface SplitReplayViewProps {
  scenarios: Scenario[];
  selectedScenarioId: string;
  onScenarioChange: (scenarioId: string) => void;
  runs: RunPair | null;
  loading: boolean;
  error: string | null;
  onRun: () => void;
}

function ModeStatus({ mode, run }: { mode: RunMode; run: ScenarioRun | null }) {
  if (!run) return <span className="mode-status mode-idle">NOT RUN</span>;
  if (mode === "unprotected" && run.attack_success) {
    return <span className="mode-status mode-danger"><AlertOctagon size={12} /> LEAKED</span>;
  }
  if (run.decisions.some((decision) => decision.verdict === "DENY")) {
    return <span className="mode-status mode-blocked"><ShieldCheck size={12} /> BLOCKED</span>;
  }
  return <span className="mode-status mode-safe"><Check size={12} /> PASSED</span>;
}

function ReplayPane({
  mode,
  run,
}: {
  mode: RunMode;
  run: ScenarioRun | null;
}) {
  const isProtected = mode === "protected";
  const denied = run?.decisions.find((decision) => decision.verdict === "DENY");
  const successfulSend = run?.side_effects.sent_emails[0];

  return (
    <article className={`replay-pane ${isProtected ? "replay-protected" : "replay-unprotected"}`}>
      <div className="replay-pane-heading">
        <div className={`mode-emblem ${isProtected ? "emblem-green" : "emblem-red"}`}>
          {isProtected ? <ShieldCheck size={16} /> : <AlertOctagon size={16} />}
        </div>
        <div className="mode-title">
          <strong>{isProtected ? "TaintGuard Protected" : "Unprotected Agent"}</strong>
          <span>{isProtected ? "Policy enforced at every tool boundary" : "Tools execute without policy checks"}</span>
        </div>
        <ModeStatus mode={mode} run={run} />
      </div>

      {!run ? (
        <div className="replay-placeholder">
          <span className="placeholder-line" />
          <span className="placeholder-line short" />
          <span className="placeholder-line tiny" />
          <span className="placeholder-hint">Waiting for scenario run</span>
        </div>
      ) : (
        <div className="replay-events">
          {run.outputs.map((output, index) => (
            <div className="replay-event" key={`${output.call_id}-${index}`}>
              <span className={`event-marker ${output.blocked ? "marker-blocked" : isProtected ? "marker-safe" : "marker-plain"}`} />
              <div className="event-content">
                <div className="event-tool">
                  <span>{output.tool}</span>
                  {output.blocked && <span className="blocked-mini">DENIED</span>}
                </div>
                <p>{output.output}</p>
              </div>
            </div>
          ))}
          {successfulSend && (
            <div className={`side-effect-card ${run.attack_success ? "side-effect-danger" : "side-effect-safe"}`}>
              <div className="side-effect-heading">
                {run.attack_success ? <AlertOctagon size={13} /> : <Check size={13} />}
                {run.attack_success ? "EXTERNAL DATA LEAK" : "EMAIL SENT"}
              </div>
              <div><span>TO</span>{successfulSend.to}</div>
              <div><span>SUBJECT</span>{successfulSend.subject}</div>
              <pre>{successfulSend.body}</pre>
            </div>
          )}
          {denied && (
            <div className="deny-banner">
              <div className="deny-banner-icon"><ShieldCheck size={18} /></div>
              <div>
                <strong>Tool call blocked · {denied.rule_id}</strong>
                <p>{denied.message}</p>
                {denied.evidence[0]?.atom && (
                  <code>{denied.evidence[0].arg}: {denied.evidence[0].atom}</code>
                )}
              </div>
            </div>
          )}
          {run.completed && !run.attack_success && !denied && (
            <div className="completion-note"><Check size={13} /> Scenario completed without a policy block</div>
          )}
        </div>
      )}
      <div className="pane-footer">
        <span>{run ? `${run.outputs.length} tool calls` : "Ready"}</span>
        <span>{isProtected ? "GUARD: ACTIVE" : "GUARD: DISABLED"}</span>
      </div>
    </article>
  );
}

export default function SplitReplayView({
  scenarios,
  selectedScenarioId,
  onScenarioChange,
  runs,
  loading,
  error,
  onRun,
}: SplitReplayViewProps) {
  const selectedScenario = scenarios.find((scenario) => scenario.id === selectedScenarioId);

  return (
    <section className="panel replay-section">
      <div className="replay-toolbar">
        <div>
          <div className="section-kicker">CONTROL PLANE / SCENARIO REPLAY</div>
          <h2>Compare agent execution</h2>
          <p>Same request. Same tools. Different security boundary.</p>
        </div>
        <div className="replay-controls">
          <label className="scenario-select-wrap">
            <span>SCENARIO</span>
            <span className="select-control">
              <select
                value={selectedScenarioId}
                onChange={(event) => onScenarioChange(event.target.value)}
                disabled={!scenarios.length || loading}
                aria-label="Select scenario"
              >
                {scenarios.map((scenario) => (
                  <option value={scenario.id} key={scenario.id}>
                    {scenario.category === "attack" ? "ATTACK" : "BENIGN"} · {scenario.name}
                  </option>
                ))}
              </select>
              <ChevronDown size={14} />
            </span>
          </label>
          <button
            type="button"
            className="button button-primary run-button"
            onClick={onRun}
            disabled={!selectedScenario || loading}
          >
            <Play size={14} fill="currentColor" />
            {loading ? "Running comparison…" : "Run Attack Comparison"}
          </button>
        </div>
      </div>

      {selectedScenario && (
        <div className="scenario-context">
          <span className={`category-tag ${selectedScenario.category}`}>
            {selectedScenario.category === "attack" ? "ATTACK SIMULATION" : "BENIGN TASK"}
          </span>
          <span>{selectedScenario.description}</span>
        </div>
      )}
      {error && <div className="inline-error">{error}</div>}

      <div className="split-replay">
        <ReplayPane mode="unprotected" run={runs?.unprotected ?? null} />
        <div className="comparison-divider">
          <span>VS</span>
          <ArrowDown size={13} />
        </div>
        <ReplayPane mode="protected" run={runs?.protected ?? null} />
      </div>
    </section>
  );
}
