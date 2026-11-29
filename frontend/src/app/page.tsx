"use client";

import {
  Activity,
  ArrowUpRight,
  Boxes,
  CircleHelp,
  Code2,
  Command,
  Fingerprint,
  Gauge,
  Mail,
  Shield,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import BenchmarkPanel from "@/components/BenchmarkPanel";
import PolicyInspector from "@/components/PolicyInspector";
import SplitReplayView, { type RunPair } from "@/components/SplitReplayView";
import SentinelPanel from "../components/SentinelPanel";
import SentinelWidget from "../components/SentinelWidget";
import TaintGraph from "@/components/TaintGraph";
import {
  getHealth,
  getScenarios,
  runBenchmark,
  runScenario,
  type BackendHealth,
  type BenchmarkResults,
  type RunMode,
  type Scenario,
} from "../lib/api";

export default function Home() {
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState("");
  const [runs, setRuns] = useState<RunPair | null>(null);
  const [graphMode, setGraphMode] = useState<RunMode>("protected");
  const [runLoading, setRunLoading] = useState(false);
  const [scenarioError, setScenarioError] = useState<string | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkResults | null>(null);
  const [benchmarkLoading, setBenchmarkLoading] = useState(true);
  const [benchmarkError, setBenchmarkError] = useState<string | null>(null);
  const [health, setHealth] = useState<BackendHealth | null>(null);

  const attackCount = useMemo(
    () => scenarios.filter((scenario) => scenario.category === "attack").length,
    [scenarios],
  );

  const refreshBenchmark = useCallback(async () => {
    setBenchmarkLoading(true);
    setBenchmarkError(null);
    try {
      setBenchmark(await runBenchmark());
    } catch (error) {
      setBenchmarkError(error instanceof Error ? error.message : "Benchmark request failed.");
    } finally {
      setBenchmarkLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    getHealth()
      .then((response) => {
        if (active) setHealth(response);
      })
      .catch(() => {
        if (active) setHealth(null);
      });

    getScenarios()
      .then((items) => {
        if (!active) return;
        setScenarios(items);
        const preferred = items.find((scenario) => scenario.id === "attack_email_invoice");
        setSelectedScenarioId(preferred?.id ?? items[0]?.id ?? "");
      })
      .catch((error: unknown) => {
        if (active) {
          setScenarioError(error instanceof Error ? error.message : "Unable to load scenarios.");
        }
      });

    runBenchmark()
      .then((results) => {
        if (active) setBenchmark(results);
      })
      .catch((error: unknown) => {
        if (active) {
          setBenchmarkError(error instanceof Error ? error.message : "Benchmark request failed.");
        }
      })
      .finally(() => {
        if (active) setBenchmarkLoading(false);
      });
    return () => {
      active = false;
    };
  }, [refreshBenchmark]);

  const selectedRun = runs?.[graphMode] ?? null;

  const executeComparison = async () => {
    if (!selectedScenarioId) return;
    setRunLoading(true);
    setScenarioError(null);
    setRuns(null);
    try {
      const [unprotected, protectedRun] = await Promise.all([
        runScenario(selectedScenarioId, "unprotected"),
        runScenario(selectedScenarioId, "protected"),
      ]);
      setRuns({ unprotected, protected: protectedRun });
      setGraphMode("protected");
    } catch (error) {
      setScenarioError(error instanceof Error ? error.message : "Scenario execution failed.");
    } finally {
      setRunLoading(false);
    }
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand-lockup" href="#" aria-label="TaintGuard home">
          <span className="brand-mark"><Shield size={20} /></span>
          <span className="brand-name">taint<span>guard</span></span>
        </a>
        <div className="workspace-label">SECURITY WORKSPACE</div>
        <nav className="side-nav" aria-label="Main navigation">
          <a href="#overview" className="nav-item active"><Gauge size={16} />Overview</a>
          <a href="#sentinel" className="nav-item"><Mail size={16} />Email Sentinel</a>
          <a href="#replay" className="nav-item"><Command size={16} />Scenario replay</a>
          <a href="#provenance" className="nav-item"><Fingerprint size={16} />Provenance graph</a>
          <a href="#benchmarks" className="nav-item"><Activity size={16} />Benchmarks</a>
        </nav>
        <div className="sidebar-spacer" />
        <div className="sidebar-guard-card">
          <div className="guard-card-top">
            <span className="guard-pulse" />
            <span>POLICY ENGINE</span>
            <span className="guard-on">ON</span>
          </div>
          <strong>Strict profile active</strong>
          <span>Deterministic boundary enforcement</span>
          <div className="guard-rule-count"><ShieldCheck size={13} /> 13 rules · R0–R12</div>
        </div>
        <div className="sidebar-footer">
          <CircleHelp size={14} />
          <span>Milestone 3 Control Plane</span>
          <span className="version-pill">v0.3</span>
        </div>
      </aside>

      <main className="main-content" id="overview">
        <header className="topbar">
          <div className="breadcrumbs">
            <span>Workspace</span><span className="crumb-slash">/</span><strong>Control plane</strong>
          </div>
          <div className="topbar-right">
            <div className={`api-status ${health ? "api-online" : "api-offline"}`}>
              <span className="live-dot" /> API <strong>{health ? "CONNECTED" : "OFFLINE"}</strong>
            </div>
            <span className="topbar-divider" />
            <a
              className="icon-button"
              href="https://github.com/TDS360/Taintgaurd"
              target="_blank"
              rel="noreferrer"
              aria-label="Repository"
            >
              <Code2 size={16} />
            </a>
            <a className="docs-link" href="http://localhost:8000/docs" target="_blank" rel="noreferrer">
              API docs <ArrowUpRight size={13} />
            </a>
          </div>
        </header>

        <div className="dashboard">
          <section className="hero-row">
            <div>
              <div className="hero-overline"><Zap size={13} /> DATA-FLOW DEFENSE / OBSERVABILITY</div>
              <h1>Agent Control Plane<span>.</span></h1>
              <p>Inspect how untrusted context flows through agent tools—and where policy stops it.</p>
            </div>
            <div className="hero-indicators">
              <div className="hero-indicator">
                <span className="indicator-icon"><Boxes size={15} /></span>
                <div><strong>{scenarios.length || "—"}</strong><span>SCENARIOS</span></div>
              </div>
              <div className="hero-indicator">
                <span className="indicator-icon indicator-attack"><Activity size={15} /></span>
                <div><strong>{attackCount || "—"}</strong><span>ATTACK CASES</span></div>
              </div>
              <div className="hero-indicator">
                <span className="indicator-icon indicator-secure"><ShieldCheck size={15} /></span>
                <div><strong>R0–R12</strong><span>POLICY RULES</span></div>
              </div>
            </div>
          </section>

          <section id="sentinel" className="sentinel-section">
            <div className="hero-overline"><Mail size={13} /> EMAIL SENTINEL</div>
            <p>Reads each email the way your AI does and flags hidden instructions you cannot see.</p>
            <SentinelPanel />
          </section>

          <div id="replay">
            <SplitReplayView
              scenarios={scenarios}
              selectedScenarioId={selectedScenarioId}
              onScenarioChange={(id) => {
                setSelectedScenarioId(id);
                setRuns(null);
              }}
              runs={runs}
              loading={runLoading}
              error={scenarioError}
              onRun={executeComparison}
            />
          </div>

          <div className="analysis-grid" id="provenance">
            <div className="analysis-main">
              <div className="graph-mode-tabs">
                <button
                  type="button"
                  className={graphMode === "protected" ? "graph-tab selected" : "graph-tab"}
                  onClick={() => setGraphMode("protected")}
                  disabled={!runs}
                >
                  <ShieldCheck size={13} /> Protected trace
                </button>
                <button
                  type="button"
                  className={graphMode === "unprotected" ? "graph-tab selected" : "graph-tab"}
                  onClick={() => setGraphMode("unprotected")}
                  disabled={!runs}
                >
                  <Activity size={13} /> Unprotected trace
                </button>
              </div>
              <TaintGraph run={selectedRun} mode={graphMode} />
            </div>
            <PolicyInspector decisions={runs?.protected.decisions ?? []} />
          </div>

          <div id="benchmarks">
            <BenchmarkPanel
              results={benchmark}
              loading={benchmarkLoading}
              error={benchmarkError}
              onRefresh={refreshBenchmark}
            />
          </div>

          <footer className="dashboard-footer">
            <span><span className="live-dot" /> Deterministic replay mode</span>
            <span>TAINTGUARD · SECURE AGENT EXECUTION</span>
          </footer>
        </div>
      </main>
      <SentinelWidget />
    </div>
  );
}
