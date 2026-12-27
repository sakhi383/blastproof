import { ShieldAlert, CheckCircle2, Activity } from "lucide-react";
import type { ApiDiffResponse, PacketWitness } from "../types/ir";

interface Props {
  diff: ApiDiffResponse | null;
}

const RISK_BADGE: Record<string, string> = {
  UNSHADOWS_DANGEROUS_RULE: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  BLOCKS_ACTIVE_TRAFFIC: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  EXPANDS_EXPOSURE: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  SAFE_COVERED_EQUIVALENT: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
  SAFE_ZERO_OBSERVED_IMPACT: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
};

function fmtPkt(w: PacketWitness): string {
  if (w.protocol_number === 1) {
    return `ICMP ${w.src_ip} → ${w.dst_ip} (type=${w.icmp_type ?? "*"}/code=${w.icmp_code ?? "*"})`;
  }
  return `${w.protocol.toUpperCase()} ${w.src_ip}:${w.src_port ?? "*"} → ${w.dst_ip}:${w.dst_port ?? "*"}`;
}

export function CounterexamplePanel({ diff }: Props) {
  if (!diff) return null;

  const invResults = diff.invariants?.results ?? [];
  const corrRows = diff.correlations.flatMap((c) => c.assessments);
  const deltaWitnesses = diff.diffs.flatMap((d) => [
    ...d.newly_allowed.map((w) => ({ scope: d.scope, kind: "newly_allowed", w })),
    ...d.newly_blocked.map((w) => ({ scope: d.scope, kind: "newly_blocked", w })),
  ]);

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <div className="mb-3 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-rose-400" />
          <h2 className="text-sm font-semibold text-slate-100">Invariants & Counterexample Witnesses</h2>
        </div>

        {invResults.length > 0 && (
          <div className="mb-4 space-y-2">
            {invResults.map((inv) => (
              <div
                key={inv.invariant_id}
                className={`rounded-lg border p-3 ${
                  inv.passed
                    ? "border-emerald-500/20 bg-emerald-950/15"
                    : "border-rose-500/40 bg-rose-950/25"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {inv.passed ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    ) : (
                      <ShieldAlert className="h-4 w-4 text-rose-400" />
                    )}
                    <span className="font-mono text-xs font-semibold text-slate-100">{inv.invariant_id}</span>
                    <span className="text-[11px] text-slate-400">{inv.target}</span>
                  </div>
                  <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${inv.passed ? "text-emerald-300" : "text-rose-300"}`}>
                    {inv.passed ? "PASS" : "FAIL"}
                  </span>
                </div>
                {inv.violation_witness && (
                  <div className="mt-2 rounded bg-slate-950/80 px-2.5 py-1.5 font-mono text-[11px] text-rose-200">
                    Witness: {fmtPkt(inv.violation_witness)} ({inv.violation_witness.direction})
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        <div className="max-h-56 space-y-2 overflow-auto">
          {deltaWitnesses.length === 0 ? (
            <p className="text-xs text-slate-500">Policies are mathematically equivalent — no counterexample packets.</p>
          ) : (
            deltaWitnesses.map((item, i) => (
              <div key={i} className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 font-mono text-[11px]">
                <div className="flex items-center justify-between">
                  <span className={item.kind === "newly_allowed" ? "text-rose-300" : "text-amber-300"}>
                    {item.kind === "newly_allowed" ? "+ NEWLY ALLOWED" : "- NEWLY BLOCKED"}
                  </span>
                  <span className="text-slate-500">{item.scope}</span>
                </div>
                <div className="mt-1 text-slate-100">{fmtPkt(item.w)}</div>
                <div className="mt-0.5 text-slate-400">
                  {item.w.before_rule_id ?? "none"} → {item.w.after_rule_id ?? "none"}
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {corrRows.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="mb-3 flex items-center gap-2">
            <Activity className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">Observed-Traffic Risk Correlation</h2>
          </div>
          <div className="max-h-60 space-y-2 overflow-auto">
            {corrRows.map((a, i) => (
              <div key={i} className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-slate-200">{a.rule_id}</span>
                  <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${RISK_BADGE[a.classification] ?? ""}`}>
                    {a.classification}
                  </span>
                </div>
                <div className="mt-1 text-[11px] text-slate-400">
                  {a.group_id} · {a.change_kind} · <span className="text-slate-200">{a.total_hits} hits</span>
                </div>
                <div className="mt-1 text-[11px] text-slate-300">{a.reasons.join("; ")}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
