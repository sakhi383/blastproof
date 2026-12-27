import { useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  MarkerType,
  Position,
  ReactFlow,
  ReactFlowProvider,
  getSmoothStepPath,
  useReactFlow,
  type Edge,
  type EdgeProps,
  type Node,
} from "@xyflow/react";
import { Maximize2 } from "lucide-react";
import type { ApiDiffResponse } from "../types/ir";

interface Props {
  diff: ApiDiffResponse | null;
}

type ViewMode = "before" | "diff" | "after";

interface FlowEdgeData {
  label: string;
  color: string;
  centerX: number;
  labelX: number;
  labelY: number;
  dashed: boolean;
  strokeWidth: number;
  [key: string]: unknown;
}

function CleanEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  data,
}: EdgeProps<Edge<FlowEdgeData>>) {
  const d = data!;
  const [edgePath] = getSmoothStepPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
    borderRadius: 8,
    centerX: d.centerX,
  });

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke: d.color,
          strokeWidth: d.strokeWidth,
          strokeDasharray: d.dashed ? "5 4" : undefined,
          opacity: 0.92,
        }}
      />
      <EdgeLabelRenderer>
        <div
          className="nodrag nopan pointer-events-none absolute z-20 -translate-x-1/2 -translate-y-1/2 rounded-[4px] border bg-[#0f1115] px-1.5 py-[2px] font-mono text-[10.5px] font-medium leading-none tabular-nums whitespace-nowrap"
          style={{
            left: d.labelX,
            top: d.labelY,
            borderColor: `${d.color}88`,
            color: d.color,
          }}
        >
          {d.label}
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

const edgeTypes = { clean: CleanEdge };

function nodeBorder(risk: string): string {
  if (risk === "VIOLATION" || risk === "UNSHADOWS_DANGEROUS_RULE") return "#e05d5d";
  if (risk === "BLOCKS_ACTIVE_TRAFFIC" || risk === "EXPANDS_EXPOSURE") return "#e09b3d";
  if (risk === "SAFE_COVERED_EQUIVALENT") return "#4ea1d3";
  return "#282e39";
}

function nodeBg(risk: string): string {
  if (risk === "VIOLATION" || risk === "UNSHADOWS_DANGEROUS_RULE") return "#1e1618";
  if (risk === "BLOCKS_ACTIVE_TRAFFIC" || risk === "EXPANDS_EXPOSURE") return "#1d1a15";
  return "#15181e";
}

function FitButton({ onFit }: { onFit: () => void }) {
  const { fitView } = useReactFlow();
  return (
    <button
      type="button"
      onClick={() => {
        onFit();
        fitView({ padding: 0.14 });
      }}
      title="Fit view"
      className="inline-flex h-7 items-center gap-1 rounded-md border border-[#282e39] bg-[#15181e] px-2 font-sans text-[12px] text-[#9ba3b2] transition-colors hover:bg-[#1c2028] hover:text-[#edf0f5] focus:outline-none focus-visible:ring-1 focus-visible:ring-[#e09b3d]/70"
    >
      <Maximize2 className="h-3.5 w-3.5" />
      <span>Fit</span>
    </button>
  );
}

function ReachabilityGraphInner({ diff }: Props) {
  const [view, setView] = useState<ViewMode>("diff");
  const containerRef = useRef<HTMLDivElement | null>(null);
  const userInteractedRef = useRef(false);
  const { fitView } = useReactFlow();

  // Reset auto-fit whenever scenario diff or view mode changes.
  useEffect(() => {
    userInteractedRef.current = false;
    const raf = requestAnimationFrame(() => {
      fitView({ padding: 0.14 });
    });
    return () => cancelAnimationFrame(raf);
  }, [diff, view, fitView]);

  // Keep graph fitted cleanly on container/viewport resize until user pans or zooms manually.
  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    let raf = 0;
    const observer = new ResizeObserver(() => {
      if (userInteractedRef.current) return;
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(() => {
        if (!userInteractedRef.current) {
          fitView({ padding: 0.14 });
        }
      });
    });
    observer.observe(el);
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
    };
  }, [fitView]);

  const { nodes, edges } = useMemo<{ nodes: Node[]; edges: Edge<FlowEdgeData>[] }>(() => {
    if (!diff) return { nodes: [], edges: [] };

    const sources = diff.graph.nodes.filter((n) => n.kind === "source");
    const groupsRaw = diff.graph.nodes.filter((n) => n.kind === "group");

    const filteredEdges = diff.graph.edges.filter((e) => {
      if (view === "before") return e.status === "newly_blocked" || e.status === "unchanged";
      if (view === "after") {
        return e.status === "newly_allowed" || e.status === "violation" || e.status === "unchanged";
      }
      return true;
    });

    // Order target groups by degree (highest first, violating first) so active targets sit at top.
    const targetWeight = new Map<string, number>();
    for (const g of groupsRaw) {
      const incident = diff.graph.edges.filter((e) => e.target === g.id);
      const hasViol = incident.some((e) => e.status === "violation") ? 100 : 0;
      targetWeight.set(g.id, hasViol + incident.length * 10);
    }
    const groups = [...groupsRaw].sort((a, b) => {
      const diffW = (targetWeight.get(b.id) ?? 0) - (targetWeight.get(a.id) ?? 0);
      return diffW !== 0 ? diffW : a.label.localeCompare(b.label);
    });

    // Place sources opposite their barycenter target row (violation pairs first / closest).
    const groupRank = new Map(groups.map((g, i) => [g.id, i]));
    const orderedSources = [...sources].sort((a, b) => {
      const score = (srcId: string): number => {
        const inc = diff.graph.edges.filter((e) => e.source === srcId);
        if (inc.length === 0) return 99;
        const avg = inc.reduce((sum, e) => sum + (groupRank.get(e.target) ?? 99), 0) / inc.length;
        // Put single-target edges to row 0 slightly above multi-target crossing edges.
        return avg + (inc.length === 1 ? -0.15 : 0.15);
      };
      return score(a.id) - score(b.id);
    });

    const rowStep = 76;
    const srcX = 0;
    const srcW = 190;
    const grpX = 680;
    const grpW = 260;

    // Align source stack smoothly to the active target cluster (top-aligned when fewer sources).
    const activeGroupCount = Math.max(
      1,
      groups.filter((g) => diff.graph.edges.some((e) => e.target === g.id)).length
    );
    const srcSpan = Math.max(0, orderedSources.length - 1) * rowStep;
    const activeSpan = Math.max(0, activeGroupCount - 1) * rowStep;
    const srcStartY = Math.max(0, Math.round((activeSpan - srcSpan) / 2));

    const nodeCenterY = new Map<string, number>();
    const flowNodes: Node[] = [];

    orderedSources.forEach((n, i) => {
      const y = srcStartY + i * rowStep;
      nodeCenterY.set(n.id, y + 28);
      flowNodes.push({
        id: n.id,
        position: { x: srcX, y },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div className="text-left">
              <div className="font-mono text-[12px] font-medium tabular-nums text-[#edf0f5]">
                {n.label}
              </div>
              <div className="mt-0.5 font-sans text-[11px] text-[#6e7787]">
                {n.risk === "VIOLATION" ? "Witness · external" : "Z3 witness src"}
              </div>
            </div>
          ),
        },
        style: {
          background: nodeBg(n.risk),
          border: `1px solid ${nodeBorder(n.risk)}`,
          borderRadius: "6px",
          padding: "9px 13px",
          width: srcW,
        },
      });
    });

    groups.forEach((n, i) => {
      const y = i * rowStep;
      nodeCenterY.set(n.id, y + 28);
      const modeLabel =
        n.mode === "union_of_allows_implicit_deny" ? "Union allow" : "First-match";
      const ruleWord = n.rule_count === 1 ? "rule" : "rules";
      flowNodes.push({
        id: n.id,
        position: { x: grpX, y },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div className="text-left">
              <div className="truncate font-mono text-[12px] font-medium text-[#edf0f5]">
                {n.label}
              </div>
              <div className="mt-0.5 font-sans text-[11px] text-[#9ba3b2]">
                {modeLabel} · <span className="tabular-nums">{n.rule_count}</span> {ruleWord}
              </div>
            </div>
          ),
        },
        style: {
          background: nodeBg(n.risk),
          border: `1px solid ${nodeBorder(n.risk)}`,
          borderRadius: "6px",
          padding: "9px 14px",
          width: grpW,
        },
      });
    });

    // Sort edges by target then source so spine offsets naturally uncross.
    const sortedEdges = [...filteredEdges].sort((a, b) => {
      const ta = nodeCenterY.get(a.target) ?? 0;
      const tb = nodeCenterY.get(b.target) ?? 0;
      if (ta !== tb) return ta - tb;
      return (nodeCenterY.get(a.source) ?? 0) - (nodeCenterY.get(b.source) ?? 0);
    });

    const gutterLeft = srcX + srcW + 76; // 266
    const gutterRight = grpX - 110; // 570
    const placed: Array<{ x: number; y: number; w: number; h: number }> = [];
    const count = Math.max(1, sortedEdges.length);

    const flowEdges: Edge<FlowEdgeData>[] = sortedEdges.map((e, idx) => {
      const color =
        e.status === "violation"
          ? "#e05d5d"
          : e.status === "newly_allowed"
            ? "#e09b3d"
            : e.status === "newly_blocked"
              ? "#4ea1d3"
              : "#6e7787";

      const spineT = count === 1 ? 0.5 : idx / (count - 1);
      const centerX = Math.round(gutterLeft + spineT * (gutterRight - gutterLeft));
      const sy = nodeCenterY.get(e.source) ?? 80;
      const ty = nodeCenterY.get(e.target) ?? 80;
      const estW = Math.max(76, e.label.length * 6.9 + 20);
      const estH = 20;
      const clampX = (x: number) =>
        Math.min(grpX - estW / 2 - 24, Math.max(srcX + srcW + estW / 2 + 24, x));

      const candidates = [
        { x: clampX((centerX + grpX) / 2), y: ty },
        { x: clampX((srcX + srcW + centerX) / 2), y: sy },
        { x: clampX(centerX), y: (sy + ty) / 2 },
        { x: clampX(centerX), y: ty },
        { x: clampX(centerX), y: sy },
      ];

      const collides = (x: number, y: number) =>
        placed.some(
          (p) => Math.abs(p.x - x) < (p.w + estW) / 2 + 8 && Math.abs(p.y - y) < (p.h + estH) / 2 + 6
        );

      let chosen = candidates.find((c) => !collides(c.x, c.y));
      if (!chosen) {
        let best = candidates[0];
        for (let step = 1; step <= 14; step++) {
          const up = { x: best.x, y: best.y - step * 24 };
          const dn = { x: best.x, y: best.y + step * 24 };
          if (!collides(up.x, up.y)) {
            best = up;
            break;
          }
          if (!collides(dn.x, dn.y)) {
            best = dn;
            break;
          }
        }
        chosen = best;
      }

      placed.push({ x: chosen.x, y: chosen.y, w: estW, h: estH });

      return {
        id: e.id,
        source: e.source,
        target: e.target,
        type: "clean",
        markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12, color },
        data: {
          label: e.label,
          color,
          centerX,
          labelX: chosen.x,
          labelY: chosen.y,
          dashed: e.status === "newly_blocked",
          strokeWidth: e.status === "violation" ? 2 : 1.5,
        },
      };
    });

    return { nodes: flowNodes, edges: flowEdges };
  }, [diff, view]);

  return (
    <section className="flex h-[390px] flex-col overflow-hidden rounded-lg border border-[#282e39] bg-[#15181e]">
      <div className="flex h-11 shrink-0 items-center justify-between border-b border-[#282e39] px-4">
        <div className="flex min-w-0 items-center gap-3">
          <h2 className="whitespace-nowrap font-sans text-[13px] font-semibold text-[#edf0f5]">
            Reachability Diff
          </h2>
          {diff && (
            <span className="hidden truncate font-mono text-[11px] text-[#6e7787] md:inline">
              {diff.before_name} → {diff.after_name}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <div className="inline-flex overflow-hidden rounded-md border border-[#282e39] bg-[#0f1115] p-0.5">
            {(["before", "diff", "after"] as ViewMode[]).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setView(m)}
                className={`rounded-[4px] px-2.5 py-0.5 font-sans text-[12px] font-medium capitalize transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-[#e09b3d]/70 ${
                  view === m
                    ? "bg-[#1c2028] text-[#edf0f5]"
                    : "text-[#6e7787] hover:text-[#edf0f5]"
                }`}
              >
                {m}
              </button>
            ))}
          </div>
          <FitButton
            onFit={() => {
              userInteractedRef.current = false;
            }}
          />
        </div>
      </div>

      <div ref={containerRef} className="relative flex-1 bg-[#0f1115]">
        {nodes.length === 0 ? (
          <div className="flex h-full items-center justify-center font-sans text-[13px] text-[#6e7787]">
            No reachability differences detected.
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            edgeTypes={edgeTypes}
            fitView
            fitViewOptions={{ padding: 0.14 }}
            nodesDraggable={false}
            nodesConnectable={false}
            onMoveStart={(event) => {
              if (event) userInteractedRef.current = true;
            }}
          >
            <Background variant={BackgroundVariant.Dots} color="#222730" gap={20} size={1.1} />
            <Controls showInteractive={false} />
          </ReactFlow>
        )}
      </div>

      <div className="flex h-8 shrink-0 items-center gap-5 border-t border-[#282e39] px-4 font-sans text-[11px] text-[#9ba3b2]">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#e05d5d]" />
          Invariant violation
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#e09b3d]" />
          Newly allowed
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#4ea1d3]" />
          Newly blocked (dashed)
        </span>
      </div>
    </section>
  );
}

export function ReachabilityGraph(props: Props) {
  return (
    <ReactFlowProvider>
      <ReachabilityGraphInner {...props} />
    </ReactFlowProvider>
  );
}
