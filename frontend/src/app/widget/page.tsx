"use client";

import { Shield } from "lucide-react";
import SentinelPanel from "../../components/SentinelPanel";

/** Standalone side-panel view. Open /widget in a small, always-on-top window. */
export default function WidgetPage() {
  return (
    <main className="sn-standalone">
      <h1><Shield size={16} /> taintguard Sentinel</h1>
      <SentinelPanel compact />
    </main>
  );
}
