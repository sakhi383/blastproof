import { useMemo, useState } from "react";
import {
  Background,
  Controls,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import type { ApiDiffResponse } from "../types/ir";

interface Props {
  diff: ApiDiffResponse | null;
}

type ViewMode = "diff" | "before" | "after";

function nodeBorder(risk: string): string {
  if (risk === "VIOLATION" || risk === "UNSHADOWS_DANGEROUS_RULE") return "#f43f5e";
  if (risk === "BLOCKS_ACTIVE_TRAFFIC") return "#f59e0b";
  if (risk === "EXPANDS_EXPOSURE") return "#fb7185";
  return "#334155";
}

export function ReachabilityGraph({ diff }: Props) {
  const [view, setView] = useState<ViewMode>("diff");

  const { nodes, edges } = useMemo<{ nodes: Node[]; edges: Edge[] }>(() => {
    if (!diff) return { nodes: [], edges: [] };
    const sources = diff.graph.nodes.filter((n) => n.kind === "source");
    const groupsRaw = diff.graph.nodes.filter((n) => n.kind === "group");

    // Put active/changed/violated groups first so horizontal edges stay parallel and readable.
    const connectedGroupIds = new Set(diff.graph.edges.map((e) => e.target));
    const groups = [...groupsRaw].sort((a, b) => {
      const aConn = connectedGroupIds.has(a.id) ? 0 : 1;
      const bConn = connectedGroupIds.has(b.id) ? 0 : 1;
      if (aConn !== bConn) return aConn - bConn;
      return a.label.localeCompare(b.label);
    });

    const filteredEdges = diff.graph.edges.filter((e) => {
      if (view === "before") return e.status === "newly_blocked" || e.status === "unchanged";
      if (view === "after") {
        return e.status === "newly_allowed" || e.status === "violation" || e.status === "unchanged";
      }
      return true;
    });

    // Order sources by the average Y index of their connected groups to minimize crossings.
    const groupRank = new Map(groups.map((g, idx) => [g.id, idx]));
    const orderedSources = [...sources].sort((a, b) => {
      const avgRank = (srcId: string): number => {
        const targets = diff.graph.edges
          .filter((e) => e.source === srcId)
          .map((e) => groupRank.get(e.target) ?? 99);
        if (targets.length === 0) return 99;
        return targets.reduce((acc, v) => acc + v, 0) / targets.length;
      };
      return avgRank(a.id) - avgRank(b.id);
    });

    const flowNodes: Node[] = [];
    const totalRows = Math.max(orderedSources.length, groups.length);
    const rowStep = 104;
    const srcStartY = 30 + ((totalRows - orderedSources.length) * rowStep) / 2;

    orderedSources.forEach((n, i) => {
      flowNodes.push({
        id: n.id,
        position: { x: 20, y: srcStartY + i * rowStep },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: { label: `${n.label}\n(source)` },
        style: {
          background: "#0f172a",
          color: "#f8fafc",
          border: `1.5px solid ${nodeBorder(n.risk)}`,
          borderRadius: "10px",
          padding: "10px 14px",
          fontSize: "12px",
          fontFamily: "JetBrains Mono, monospace",
          whiteSpace: "pre-line",
          width: 200,
          textAlign: "center",
        },
      });
    });

    groups.forEach((n, i) => {
      const modeLabel =
        n.mode === "union_of_allows_implicit_deny" ? "union-allow" : "first-match";
      const ruleWord = n.rule_count === 1 ? "rule" : "rules";
      flowNodes.push({
        id: n.id,
        position: { x: 560, y: 24 + i * rowStep },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: `${n.label}\n${modeLabel} · ${n.rule_count} ${ruleWord}`,
        },
        style: {
          background: n.risk === "VIOLATION" ? "#2a0f18" : "#0b1220",
          color: "#e2e8f0",
          border: `2px solid ${nodeBorder(n.risk)}`,
          borderRadius: "12px",
          padding: "10px 16px",
          fontSize: "12px",
          fontFamily: "JetBrains Mono, monospace",
          whiteSpace: "pre-line",
          width: 280,
          textAlign: "center",
        },
      });
    });

    const flowEdges: Edge[] = filteredEdges.map((e) => {
      const color =
        e.status === "violation"
          ? "#f43f5e"
          : e.status === "newly_allowed"
            ? "#fb7185"
            : e.status === "newly_blocked"
              ? "#f59e0b"
              : "#38bdf8";
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        type: "smoothstep",
        label: e.label,
        animated: e.status === "violation" || e.status === "newly_allowed",
        style: {
          stroke: color,
          strokeWidth: e.status === "violation" ? 2.6 : 2,
          strokeDasharray: e.status === "newly_blocked" ? "6 4" : undefined,
        },
        labelShowBg: true,
        labelBgPadding: [6, 3],
        labelBgBorderRadius: 4,
        labelStyle: { fill: color, fontSize: 10.5, fontFamily: "JetBrains Mono, monospace", fontWeight: 600 },
        labelBgStyle: { fill: "#070b14", fillOpacity: 0.95, stroke: color, strokeWidth: 0.6 },
        markerEnd: { type: MarkerType.ArrowClosed, color },
      };
    });

    return { nodes: flowNodes, edges: flowEdges };
  }, [diff, view]);

  return (
    <div className="flex h-[490px] flex-col rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Before / After Reachability Graph</h2>
          <p className="text-xs text-slate-400">
            Z3-proven delta edges between source IPs and policy groups
          </p>
        </div>
        <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-xs">
          {(["before", "diff", "after"] as ViewMode[]).map((m) => (
            <button
              key={m}
              onClick={() => setView(m)}
              className={`rounded-md px-3 py-1 font-medium capitalize transition ${
                view === m ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {m}
            </button>
          ))}
        </div>
      </div>

      <div className="relative flex-1">
        {nodes.length === 0 ? (
          <div className="flex h-full items-center justify-center text-sm text-slate-500">
            No reachability differences detected.
          </div>
        ) : (
          <ReactFlow nodes={nodes} edges={edges} fitView colorMode="dark">
            <Background color="#1e293b" gap={22} />
            <Controls />
          </ReactFlow>
        )}
      </div>

      <div className="flex flex-wrap gap-4 border-t border-slate-800 px-4 py-2 text-[11px] text-slate-400">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-rose-500" /> Invariant Violation
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-rose-400" /> Newly Allowed (+exposure)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-amber-500" /> Newly Blocked (-removed)
        </span>
      </div>
    </div>
  );
}
