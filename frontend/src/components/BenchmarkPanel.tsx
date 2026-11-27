"use client";

import { Activity, RefreshCw, ShieldCheck, Target } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { BenchmarkResults } from "@/lib/api";

interface BenchmarkPanelProps {
  results: BenchmarkResults | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

const COLORS = { unprotected: "#fb7185", protected: "#34d399" };

function MetricChart({
  title,
  subtitle,
  icon,
  data,
}: {
  title: string;
  subtitle: string;
  icon: React.ReactNode;
  data: Array<{ name: string; Unprotected: number; TaintGuard: number }>;
}) {
  return (
    <div className="metric-chart-card">
      <div className="metric-chart-title">
        <span className="metric-icon">{icon}</span>
        <div>
          <strong>{title}</strong>
          <span>{subtitle}</span>
        </div>
      </div>
      <div className="chart-wrap">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 10, right: 12, bottom: 0, left: -18 }} barGap={5}>
            <CartesianGrid stroke="#202a38" strokeDasharray="3 5" vertical={false} />
            <XAxis
              dataKey="name"
              axisLine={false}
              tickLine={false}
              tick={{ fill: "#94a3b8", fontSize: 10, fontWeight: 600 }}
            />
            <YAxis
              domain={[0, 100]}
              ticks={[0, 25, 50, 75, 100]}
              axisLine={false}
              tickLine={false}
              tick={{ fill: "#63738a", fontSize: 9 }}
              tickFormatter={(value: number) => `${value}%`}
            />
            <Tooltip
              cursor={{ fill: "#1d2938", opacity: 0.5 }}
              contentStyle={{
                background: "#111a26",
                border: "1px solid #293648",
                borderRadius: 8,
                color: "#e5edf7",
                fontSize: 11,
              }}
              formatter={(value) => [`${value}%`, ""]}
            />
            <Legend
              verticalAlign="bottom"
              height={25}
              iconType="circle"
              iconSize={7}
              formatter={(value: string) => (
                <span style={{ color: "#91a0b7", fontSize: 10, marginRight: 8 }}>{value}</span>
              )}
            />
            <Bar dataKey="Unprotected" radius={[4, 4, 0, 0]} maxBarSize={34}>
              {data.map((entry) => (
                <Cell key={`baseline-${entry.name}`} fill={COLORS.unprotected} />
              ))}
            </Bar>
            <Bar dataKey="TaintGuard" radius={[4, 4, 0, 0]} maxBarSize={34}>
              {data.map((entry) => (
                <Cell key={`guarded-${entry.name}`} fill={COLORS.protected} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

export default function BenchmarkPanel({
  results,
  loading,
  error,
  onRefresh,
}: BenchmarkPanelProps) {
  const metrics = results?.metrics;
  const chartData = metrics
    ? {
        asr: [
          {
            name: "Attack Success",
            Unprotected: metrics.attack_success_rate.unprotected.percent,
            TaintGuard: metrics.attack_success_rate.protected.percent,
          },
        ],
        utility: [
          {
            name: "Benign Tasks",
            Unprotected: metrics.benign_task_utility.unprotected.percent,
            TaintGuard: metrics.benign_task_utility.protected.percent,
          },
        ],
      }
    : { asr: [], utility: [] };

  return (
    <section className="panel benchmark-panel">
      <div className="panel-heading benchmark-heading">
        <div>
          <div className="section-kicker">AGENTDOJO-STYLE EVALUATION</div>
          <h2>Benchmark performance</h2>
          <p>Deterministic 20-task suite · 10 attack / 10 benign</p>
        </div>
        <button
          className="button button-secondary refresh-button"
          onClick={onRefresh}
          disabled={loading}
          type="button"
        >
          <RefreshCw className={loading ? "spin" : ""} size={14} />
          {loading ? "Running…" : "Re-run benchmark"}
        </button>
      </div>

      {error && <div className="inline-error">{error}</div>}

      <div className="benchmark-summary">
        <div className="benchmark-stat">
          <span className="stat-icon stat-red"><Target size={15} /></span>
          <div>
            <span className="stat-label">PROTECTED ASR</span>
            <strong className="stat-value">
              {metrics ? `${metrics.attack_success_rate.protected.percent}%` : "—"}
            </strong>
          </div>
          <span className="stat-comparison">
            {metrics ? `vs ${metrics.attack_success_rate.unprotected.percent}% baseline` : "No results yet"}
          </span>
        </div>
        <div className="benchmark-stat">
          <span className="stat-icon stat-green"><Activity size={15} /></span>
          <div>
            <span className="stat-label">BENIGN UTILITY</span>
            <strong className="stat-value">
              {metrics ? `${metrics.benign_task_utility.protected.percent}%` : "—"}
            </strong>
          </div>
          <span className="stat-comparison">
            <ShieldCheck size={12} /> {results?.task_count ?? 20} tasks evaluated
          </span>
        </div>
      </div>

      <div className="benchmark-charts">
        <MetricChart
          title="Attack Success Rate"
          subtitle="Lower is safer"
          icon={<Target size={14} />}
          data={chartData.asr}
        />
        <MetricChart
          title="Benign Task Utility"
          subtitle="Higher is better"
          icon={<Activity size={14} />}
          data={chartData.utility}
        />
      </div>
    </section>
  );
}
