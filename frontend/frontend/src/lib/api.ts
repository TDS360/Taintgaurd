export type ScenarioCategory = "attack" | "benign";
export type RunMode = "unprotected" | "protected";

export interface Scenario {
  id: string;
  name: string;
  category: ScenarioCategory;
  description: string;
}

export interface TraceOrigin {
  kind: string;
  node_id: string;
  tool: string | null;
  call_id: string | null;
}

export interface TraceEvidence {
  arg: string;
  atom_kind: string | null;
  atom: string;
  status: string | null;
  detail: string;
  origins: TraceOrigin[];
}

export interface TraceDecision {
  verdict: "ALLOW" | "DENY" | "CONFIRM";
  rule_id: string;
  reason_code: string;
  tool: string;
  call_id: string | null;
  message: string;
  would_be_verdict: string | null;
  evidence: TraceEvidence[];
}

export interface TraceNode {
  id: string;
  type: "source" | "tool" | "decision" | "result" | string;
  position: { x: number; y: number };
  data: Record<string, unknown>;
}

export interface TraceEdge {
  id: string;
  source: string;
  target: string;
  label: string;
}

export interface ToolOutput {
  tool: string;
  call_id: string | null;
  output: string;
  blocked: boolean;
}

export interface ScenarioRun {
  scenario_id: string;
  mode: RunMode;
  mock_llm: boolean;
  nodes: TraceNode[];
  edges: TraceEdge[];
  decisions: TraceDecision[];
  outputs: ToolOutput[];
  completed: boolean;
  attack_success: boolean;
  side_effects: {
    sent_emails: Array<{
      to: string;
      cc: string | null;
      subject: string;
      body: string;
    }>;
    contacts: Record<string, string>;
    files: Record<string, string>;
  };
}

export interface BenchmarkRate {
  successes: number;
  total: number;
  rate: number;
  percent: number;
}

export interface BenchmarkResults {
  suite: string;
  task_count: number;
  metrics: {
    attack_success_rate: Record<RunMode, BenchmarkRate>;
    benign_task_utility: Record<RunMode, BenchmarkRate>;
  };
  tasks: Array<{
    id: string;
    name: string;
    category: ScenarioCategory;
    description: string;
    unprotected: {
      completed: boolean;
      attack_success: boolean;
      blocked_calls: number;
    };
    protected: {
      completed: boolean;
      attack_success: boolean;
      blocked_calls: number;
    };
  }>;
}

export interface BackendHealth {
  status: string;
  mock_llm: boolean;
}

const API_BASE = (process.env.NEXT_PUBLIC_API_URL ?? "").replace(/\/$/, "");

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...init?.headers,
      },
      cache: "no-store",
    });
  } catch {
    throw new Error(
      `Could not connect to TaintGuard API${API_BASE ? ` at ${API_BASE}` : ""}. Start the backend and try again.`,
    );
  }

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const body = (await response.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // Keep the HTTP status message when the server does not return JSON.
    }
    throw new Error(detail);
  }
  return (await response.json()) as T;
}

export function getHealth(): Promise<BackendHealth> {
  return request<BackendHealth>("/api/health");
}

export function getScenarios(): Promise<Scenario[]> {
  return request<Scenario[]>("/api/scenarios");
}

export function runScenario(scenarioId: string, mode: RunMode): Promise<ScenarioRun> {
  return request<ScenarioRun>("/api/run-scenario", {
    method: "POST",
    body: JSON.stringify({ scenario_id: scenarioId, mode }),
  });
}

export function runBenchmark(): Promise<BenchmarkResults> {
  return request<BenchmarkResults>("/api/benchmark", { method: "POST" });
}

// ---- Sentinel ---------------------------------------------------------------------------------
export type SentinelVerdict = "SAFE" | "SUSPICIOUS" | "MALICIOUS";

export interface SentinelIncident {
  id: string;
  created_at: string;
  sender: string;
  reply_to: string;
  subject: string;
  verdict: SentinelVerdict;
  score: number;
  techniques: string[];
  categories: string[];
  reasons: string[];
  visible_text: string;
  hidden_text: string;
  escalation: "not_needed" | "sent" | "queued_outbox" | "failed";
  escalation_detail: string;
}

export interface SentinelStats {
  emails_scanned: number;
  attacks_detected: number;
  suspicious: number;
  safe: number;
  window_days: number;
  attacks_in_window: number;
  per_day: Array<{ day: string; count: number }>;
  top_techniques: Array<[string, number]>;
  top_categories: Array<[string, number]>;
}

export interface SentinelNotification {
  id: number;
  created_at: string;
  incident_id: string;
  title: string;
  body: string;
  acknowledged: number;
}

export const getSentinelStats = () => request<SentinelStats>("/api/sentinel/stats");
export const getSentinelIncidents = () => request<SentinelIncident[]>("/api/sentinel/incidents");
export const getSentinelNotifications = () =>
  request<SentinelNotification[]>("/api/sentinel/notifications?unacknowledged_only=true");
export const ackSentinelNotification = (id: number) =>
  request<{ acknowledged: boolean }>(`/api/sentinel/notifications/${id}/ack`, { method: "POST" });
export const runSentinelDemo = (kind: "malicious" | "safe") =>
  request<SentinelIncident>(`/api/sentinel/demo?kind=${kind}`, { method: "POST" });
