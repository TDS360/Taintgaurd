"use client";

import { Shield, X } from "lucide-react";
import { useState } from "react";
import SentinelPanel, { useSentinel } from "./SentinelPanel";

/** Floating, Grammarly-style badge: shows the attack count, expands into the full panel. */
export default function SentinelWidget() {
  const [open, setOpen] = useState(false);
  const { stats, alerts } = useSentinel();
  const attention = alerts.length > 0;

  return (
    <div className="sn-widget">
      {open && (
        <div className="sn-widget-card" role="dialog" aria-label="TaintGuard Sentinel">
          <header>
            <span><Shield size={14} /> Sentinel</span>
            <button type="button" onClick={() => setOpen(false)} aria-label="Close widget">
              <X size={14} />
            </button>
          </header>
          <SentinelPanel compact />
        </div>
      )}
      <button
        type="button"
        className={attention ? "sn-fab sn-fab-alert" : "sn-fab"}
        onClick={() => setOpen((v) => !v)}
        aria-label={`Open Sentinel. ${stats?.attacks_detected ?? 0} attacks blocked`}
      >
        <Shield size={20} />
        <span className="sn-fab-count">{stats?.attacks_detected ?? 0}</span>
      </button>
    </div>
  );
}
