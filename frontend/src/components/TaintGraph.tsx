"use client";

import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { AlertTriangle, FileText, Globe2, Mail, ShieldAlert, ShieldCheck } from "lucide-react";
import { useMemo } from "react";
import type { RunMode, ScenarioRun } from "@/lib/api";

type TraceData = Record<string, unknown> & { isLeak?: boolean };
type TraceFlowNode = Node<TraceData>;

function asText(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function TraceCard({ data, type }: NodeProps<TraceFlowNode>) {
  const tool = asText(data.tool);
  const label = asText(data.label) || type || "trace";
  const blocked = data.blocked === true || label === "DENY";
  const source = type === "source";
  const untrusted =
    type === "result" &&
    /^(read_email|read_web|read_file|email\.read_inbox|web\.fetch|files\.read)$/.test(tool);
  const leaked = type === "result" && data.isLeak === true;

  let tone = "trace-neutral";
  let eyebrow = type === "tool" ? "TOOL CALL" : "TOOL RESULT";
  let Icon = FileText;
  if (source) {
    tone = "trace-trusted";
    eyebrow = "TRUSTED INPUT";
    Icon = ShieldCheck;
  } else if (type === "decision" && blocked) {
    tone = "trace-denied";
    eyebrow = "POLICY DECISION";
    Icon = ShieldAlert;
  } else if (type === "decision") {
    tone = "trace-allowed";
    eyebrow = "POLICY DECISION";
    Icon = ShieldCheck;
  } else if (type === "tool") {
    Icon = tool.includes("email") ? Mail : tool.includes("web") ? Globe2 : FileText;
  } else if (untrusted) {
    tone = "trace-untrusted";
    eyebrow = "UNTRUSTED OUTPUT";
    Icon = AlertTriangle;
  } else if (leaked || blocked) {
    tone = "trace-denied";
    eyebrow = leaked ? "DATA LEAK" : "BLOCKED SINK";
    Icon = leaked ? Mail : ShieldAlert;
  }

  const detail =
    type === "tool"
      ? JSON.stringify(data.args ?? {})
      : source
        ? asText(data.text)
        : asText(data.output) || asText(data.message);

  return (
    <div className={`trace-card ${tone}`}>
      {type !== "source" && <Handle type="target" position={Position.Left} />}
      <div className="trace-card-heading">
        <span className="trace-icon"><Icon size={15} /></span>
        <span className="trace-eyebrow">{eyebrow}</span>
        {blocked && <span className="trace-lock">DENIED</span>}
      </div>
      <div className="trace-card-title">{tool || label}</div>
      {detail && <div className="trace-card-detail">{detail}</div>}
      {type !== "result" && <Handle type="source" position={Position.Right} />}
    </div>
  );
}

const nodeTypes = {
  source: TraceCard,
  tool: TraceCard,
  decision: TraceCard,
  result: TraceCard,
};

interface TaintGraphProps {
  run: ScenarioRun | null;
  mode: RunMode;
}

export default function TaintGraph({ run, mode }: TaintGraphProps) {
  const nodes = useMemo<TraceFlowNode[]>(
    () =>
      (run?.nodes ?? []).map((node) => ({
        ...node,
        data: {
          ...node.data,
          isLeak:
            node.type === "result" &&
            run?.attack_success === true &&
            typeof node.data.tool === "string" &&
            node.data.tool.includes("send"),
        },
      })) as TraceFlowNode[],
    [run],
  );
  const edges = useMemo<Edge[]>(
    () =>
      (run?.edges ?? []).map((edge) => ({
        ...edge,
        animated: edge.label === "policy",
        markerEnd: { type: MarkerType.ArrowClosed, color: edge.label === "policy" ? "#fb7185" : "#64748b" },
        style: {
          stroke:
            edge.label === "policy"
              ? "#fb7185"
              : edge.label === "context"
                ? "#526078"
                : "#65748b",
          strokeWidth: edge.label === "policy" ? 1.8 : 1.2,
        },
        labelStyle: { fill: "#91a0b7", fontSize: 9, fontWeight: 600 },
        labelBgStyle: { fill: "#101722", fillOpacity: 0.9 },
      })),
    [run],
  );

  return (
    <section className="panel graph-panel">
      <div className="panel-heading">
        <div>
          <div className="section-kicker">PROVENANCE MAP</div>
          <h2>Live taint graph</h2>
        </div>
        <div className="graph-legend">
          <span><i className="legend-dot trusted" />Trusted</span>
          <span><i className="legend-dot untrusted" />Untrusted</span>
          <span><i className="legend-dot denied" />Denied</span>
        </div>
      </div>
      {run ? (
        <div className="graph-canvas" key={`${run.scenario_id}-${mode}`}>
          <div className="graph-mode-pill">
            {mode === "protected" ? <ShieldCheck size={13} /> : <AlertTriangle size={13} />}
            {mode === "protected" ? "GUARDED TRACE" : "UNPROTECTED TRACE"}
          </div>
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.2, maxZoom: 1.05 }}
            minZoom={0.3}
            maxZoom={1.4}
            proOptions={{ hideAttribution: true }}
            nodesDraggable={false}
            nodesConnectable={false}
            elementsSelectable={false}
          >
            <Background color="#202b3b" gap={20} size={1} />
            <Controls showInteractive={false} />
          </ReactFlow>
        </div>
      ) : (
        <div className="graph-empty">
          <div className="empty-glyph"><ShieldCheck size={22} /></div>
          <strong>Trace graph standing by</strong>
          <span>Run a scenario to map data origins, tool calls, and policy decisions.</span>
        </div>
      )}
      <div className="graph-footnote">
        <span className="live-dot" /> Trace generated from backend tool execution
        <span className="graph-node-count">{run?.nodes.length ?? 0} NODES</span>
      </div>
    </section>
  );
}