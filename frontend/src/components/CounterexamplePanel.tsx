import type { ApiDiffResponse, PacketWitness } from "../types/ir";

interface Props {
  diff: ApiDiffResponse | null;
  mode: "findings" | "traffic";
}

const RISK_META: Record<string, { label: string; color: string }> = {
  UNSHADOWS_DANGEROUS_RULE: { label: "Unshadows dangerous rule", color: "#e05d5d" },
  BLOCKS_ACTIVE_TRAFFIC: { label: "Blocks active traffic", color: "#e09b3d" },
  EXPANDS_EXPOSURE: { label: "Expands exposure", color: "#e09b3d" },
  SAFE_COVERED_EQUIVALENT: { label: "Safe (covered equivalent)", color: "#4ea1d3" },
  SAFE_ZERO_OBSERVED_IMPACT: { label: "Safe (0 observed hits)", color: "#4ab07a" },
};

function fmtPkt(w: PacketWitness): string {
  if (w.protocol_number === 1) {
    return `ICMP ${w.src_ip} → ${w.dst_ip} (type ${w.icmp_type ?? "*"}/${w.icmp_code ?? "*"})`;
  }
  return `${w.protocol.toUpperCase()} ${w.src_ip}:${w.src_port ?? "*"} → ${w.dst_ip}:${w.dst_port ?? "*"}`;
}

export function CounterexamplePanel({ diff, mode }: Props) {
  if (!diff) return null;

  if (mode === "traffic") {
    const corrRows = diff.correlations.flatMap((c) => c.assessments);
    if (corrRows.length === 0) {
      return (
        <div className="px-4 py-6 font-sans text-[13px] text-[#6e7787]">
          No observed telemetry log attached to this scenario. Upload a PCAP, Zeek conn.log, or VPC
          Flow Log to correlate active traffic.
        </div>
      );
    }

    return (
      <div className="w-full overflow-x-auto">
        <table className="w-full min-w-[920px] border-collapse text-left">
          <thead className="border-b border-[#282e39] bg-[#0f1115] font-sans text-[11px] font-medium text-[#6e7787]">
            <tr>
              <th className="px-4 py-2">Rule ID</th>
              <th className="px-3 py-2">Group</th>
              <th className="px-3 py-2">Change</th>
              <th className="px-3 py-2 text-right">Observed Hits</th>
              <th className="px-3 py-2">Classification</th>
              <th className="px-3 py-2">Evidence</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#282e39]/70 text-[12px]">
            {corrRows.map((a, idx) => {
              const meta = RISK_META[a.classification] ?? {
                label: a.classification,
                color: "#9ba3b2",
              };
              return (
                <tr key={idx} className="transition-colors hover:bg-[#1c2028]">
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11.5px] text-[#edf0f5]">
                    {a.rule_id}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] text-[#9ba3b2]">
                    {a.group_id}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-sans capitalize text-[#9ba3b2]">
                    {a.change_kind}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono text-[12px] tabular-nums text-[#edf0f5]">
                    {a.total_hits}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <span
                      className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-sans text-[11px] font-medium"
                      style={{
                        color: meta.color,
                        borderColor: `${meta.color}44`,
                        backgroundColor: `${meta.color}12`,
                      }}
                    >
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: meta.color }}
                      />
                      {meta.label}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-sans text-[12px] text-[#9ba3b2]">
                    {a.reasons.join("; ")}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    );
  }

  const invResults = diff.invariants?.results ?? [];
  const deltaWitnesses = diff.diffs.flatMap((d) => [
    ...d.newly_allowed.map((w) => ({ scope: d.scope, kind: "allow" as const, w })),
    ...d.newly_blocked.map((w) => ({ scope: d.scope, kind: "block" as const, w })),
  ]);

  return (
    <div className="w-full overflow-x-auto">
      <table className="w-full min-w-[920px] border-collapse text-left">
        <thead className="border-b border-[#282e39] bg-[#0f1115] font-sans text-[11px] font-medium text-[#6e7787]">
          <tr>
            <th className="whitespace-nowrap px-4 py-2">Status</th>
            <th className="whitespace-nowrap px-3 py-2">Type</th>
            <th className="whitespace-nowrap px-3 py-2">Scope / Rule</th>
            <th className="whitespace-nowrap px-3 py-2">Concrete Z3 Witness Packet</th>
            <th className="whitespace-nowrap px-3 py-2">Rule Transition</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-[#282e39]/70 text-[12px]">
          {invResults.map((inv) => (
            <tr
              key={inv.invariant_id}
              className="transition-colors hover:bg-[#1c2028]"
              style={{
                borderLeft: `2px solid ${inv.passed ? "#4ab07a" : "#e05d5d"}`,
              }}
            >
              <td className="whitespace-nowrap px-4 py-2.5">
                <span
                  className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-sans text-[11px] font-medium"
                  style={{
                    color: inv.passed ? "#4ab07a" : "#e05d5d",
                    borderColor: inv.passed ? "#4ab07a44" : "#e05d5d44",
                    backgroundColor: inv.passed ? "#4ab07a12" : "#e05d5d12",
                  }}
                >
                  {inv.passed ? "Pass" : "Fail"}
                </span>
              </td>
              <td className="whitespace-nowrap px-3 py-2.5 font-sans text-[#9ba3b2]">Invariant</td>
              <td className="whitespace-nowrap px-3 py-2.5">
                <div className="font-mono text-[11.5px] text-[#edf0f5]">{inv.invariant_id}</div>
                <div className="font-mono text-[11px] text-[#6e7787]">{inv.target}</div>
              </td>
              <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] tabular-nums text-[#e05d5d]">
                {inv.violation_witness ? `${fmtPkt(inv.violation_witness)} (${inv.violation_witness.direction})` : "—"}
              </td>
              <td className="whitespace-nowrap px-3 py-2.5 font-sans text-[11.5px] text-[#9ba3b2]">
                {inv.kind === "must_block" ? "Must block" : "Must allow"}
              </td>
            </tr>
          ))}

          {deltaWitnesses.map((item, i) => {
            const isAdd = item.kind === "allow";
            const color = isAdd ? "#e09b3d" : "#4ea1d3";
            return (
              <tr
                key={i}
                className="transition-colors hover:bg-[#1c2028]"
                style={{ borderLeft: `2px solid ${color}` }}
              >
                <td className="whitespace-nowrap px-4 py-2.5">
                  <span
                    className="inline-flex items-center rounded-md border px-2 py-0.5 font-sans text-[11px] font-medium"
                    style={{
                      color,
                      borderColor: `${color}44`,
                      backgroundColor: `${color}12`,
                    }}
                  >
                    {isAdd ? "Newly allowed" : "Newly blocked"}
                  </span>
                </td>
                <td className="whitespace-nowrap px-3 py-2.5 font-sans text-[#9ba3b2]">
                  Policy diff
                </td>
                <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] text-[#9ba3b2]">
                  {item.scope}
                </td>
                <td
                  className="whitespace-nowrap px-3 py-2.5 font-mono text-[11.5px] tabular-nums"
                  style={{ color: "#edf0f5" }}
                >
                  {fmtPkt(item.w)}
                </td>
                <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-[#6e7787]">
                  {item.w.before_rule_id ?? "none"} → {item.w.after_rule_id ?? "none"}
                </td>
              </tr>
            );
          })}

          {invResults.length === 0 && deltaWitnesses.length === 0 && (
            <tr>
              <td colSpan={5} className="px-4 py-6 font-sans text-[13px] text-[#4ab07a]">
                Policies are mathematically equivalent — no violations or counterexample packets.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
