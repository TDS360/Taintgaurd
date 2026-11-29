"use client";

import { Bell, Eye, EyeOff, Mail, ShieldAlert, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  ackSentinelNotification,
  getSentinelIncidents,
  getSentinelNotifications,
  getSentinelStats,
  runSentinelDemo,
  type SentinelIncident,
  type SentinelNotification,
  type SentinelStats,
} from "../lib/api";

const POLL_MS = 5000;

export function useSentinel() {
  const [stats, setStats] = useState<SentinelStats | null>(null);
  const [incidents, setIncidents] = useState<SentinelIncident[]>([]);
  const [alerts, setAlerts] = useState<SentinelNotification[]>([]);
  const [offline, setOffline] = useState(false);
  const announced = useRef<Set<number>>(new Set());

  const refresh = useCallback(async () => {
    try {
      const [s, i, n] = await Promise.all([
        getSentinelStats(),
        getSentinelIncidents(),
        getSentinelNotifications(),
      ]);
      setStats(s);
      setIncidents(i);
      setAlerts(n);
      setOffline(false);
      // Native browser popup for each new alert (needs the user to allow notifications once).
      if (typeof Notification !== "undefined" && Notification.permission === "granted") {
        n.filter((a) => !announced.current.has(a.id)).forEach((a) => {
          announced.current.add(a.id);
          new Notification("TaintGuard: suspicious email", {
            body: "Open the widget for details.", // fixed text only; never attacker content
          });
        });
      }
    } catch {
      setOffline(true);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  return { stats, incidents, alerts, offline, refresh };
}

const escalationLabel: Record<SentinelIncident["escalation"], string> = {
  not_needed: "No report needed",
  sent: "Report sent to security team",
  queued_outbox: "Report saved (email not configured)",
  failed: "Report failed to send, saved locally",
};

function Sparkline({ data }: { data: Array<{ day: string; count: number }> }) {
  const max = Math.max(1, ...data.map((d) => d.count));
  return (
    <div className="sn-spark" role="img" aria-label="Attacks per day, last 7 days">
      {data.map((d) => (
        <div key={d.day} className="sn-spark-col" title={`${d.day}: ${d.count}`}>
          <div className="sn-spark-bar" style={{ height: `${(d.count / max) * 100}%` }} />
        </div>
      ))}
    </div>
  );
}

export default function SentinelPanel({ compact = false }: { compact?: boolean }) {
  const { stats, incidents, alerts, offline, refresh } = useSentinel();
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [perm, setPerm] = useState<string>(
    typeof Notification === "undefined" ? "unsupported" : Notification.permission,
  );

  const demo = async (kind: "malicious" | "safe") => {
    setBusy(true);
    try {
      const result = await runSentinelDemo(kind);
      if (result.verdict !== "SAFE") setOpen(result.id);
      await refresh();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={compact ? "sn-panel sn-compact" : "sn-panel"}>
      {offline && <div className="sn-banner sn-offline">Can&apos;t reach the TaintGuard API.</div>}

      {alerts.length > 0 && (
        <div className="sn-alerts" aria-live="polite">
          {alerts.map((a) => (
            <div key={a.id} className="sn-alert">
              <ShieldAlert size={16} />
              <div>
                <strong>{a.title}</strong>
                <span>{a.body}</span>
              </div>
              <button
                type="button"
                onClick={() => void ackSentinelNotification(a.id).then(refresh)}
                aria-label="Dismiss alert"
              >
                Dismiss
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="sn-stats">
        <div><strong>{stats?.attacks_detected ?? "—"}</strong><span>Attacks blocked</span></div>
        <div><strong>{stats?.suspicious ?? "—"}</strong><span>Suspicious</span></div>
        <div><strong>{stats?.emails_scanned ?? "—"}</strong><span>Emails scanned</span></div>
      </div>
      {stats && <Sparkline data={stats.per_day} />}
      {stats && stats.top_techniques.length > 0 && (
        <p className="sn-hint">
          Most common trick: <b>{stats.top_techniques[0][0]}</b>
        </p>
      )}

      <ul className="sn-list">
        {incidents.length === 0 && (
          <li className="sn-empty"><ShieldCheck size={16} /> No attacks detected yet.</li>
        )}
        {incidents.slice(0, compact ? 4 : 20).map((i) => (
          <li key={i.id} className={`sn-item sn-${i.verdict.toLowerCase()}`}>
            <button
              type="button"
              className="sn-item-head"
              onClick={() => setOpen(open === i.id ? null : i.id)}
              aria-expanded={open === i.id}
            >
              <Mail size={14} />
              <span className="sn-subject">{i.subject || "(no subject)"}</span>
              <span className="sn-pill">{i.verdict}</span>
            </button>
            {open === i.id && (
              <div className="sn-detail">
                <p><b>From:</b> {i.sender}</p>
                <p className="sn-why">{i.reasons.join(" ")}</p>
                <div className="sn-compare">
                  <div>
                    <h4><Eye size={12} /> What you saw</h4>
                    <pre>{i.visible_text || "(empty)"}</pre>
                  </div>
                  <div className="sn-hidden">
                    <h4><EyeOff size={12} /> What the AI saw</h4>
                    <pre>{i.hidden_text || "(nothing hidden)"}</pre>
                  </div>
                </div>
                <p className="sn-esc">
                  {escalationLabel[i.escalation]}
                  {i.escalation_detail && <small> · {i.escalation_detail}</small>}
                </p>
              </div>
            )}
          </li>
        ))}
      </ul>

      <div className="sn-actions">
        <button type="button" disabled={busy} onClick={() => void demo("malicious")}>
          Simulate attack
        </button>
        <button type="button" disabled={busy} onClick={() => void demo("safe")}>
          Simulate normal email
        </button>
        {perm === "default" && (
          <button
            type="button"
            onClick={() => void Notification.requestPermission().then((p) => setPerm(p))}
          >
            <Bell size={12} /> Enable desktop alerts
          </button>
        )}
      </div>
    </div>
  );
}
