import { useState } from "react";
import { AlertTriangle, ChevronDown, ChevronRight } from "lucide-react";
import type { ApiAuditResponse } from "../types/ir";

interface Props {
  audit: ApiAuditResponse | null;
}

const STATUS_STYLE: Record<string, string> = {
  shadowed: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  partially_shadowed: "bg-yellow-500/15 text-yellow-200 border-yellow-500/30",
  redundant: "bg-slate-700/40 text-slate-300 border-slate-600/40",
  active: "bg-emerald-500/10 text-emerald-300 border-emerald-500/20",
  disabled: "bg-slate-800 text-slate-500 border-slate-700",
};

export function ShadowCascadeTable({ audit }: Props) {
  const [onlyFindings, setOnlyFindings] = useState(true);
  const [expanded, setExpanded] = useState<string | null>(null);

  if (!audit) return null;

  const rows = audit.audits.flatMap((grp) =>
    grp.entries
      .filter((e) => !onlyFindings || e.status !== "active" || e.unshadow_traps.length > 0)
      .map((entry) => ({ groupId: grp.group_id, meta: audit.rule_meta[grp.group_id]?.[entry.rule_id], entry }))
  );

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Shadowed-Rule Cascade & Unshadow Traps</h2>
          <p className="text-xs text-slate-400">
            {audit.summary.shadowed} shadowed · {audit.summary.unshadow_traps} unshadow-on-delete traps ·{" "}
            {audit.summary.asymmetry_findings} asymmetry findings
          </p>
        </div>
        <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={onlyFindings}
            onChange={(e) => setOnlyFindings(e.target.checked)}
            className="rounded border-slate-700 bg-slate-950 text-cyan-500"
          />
          Findings only
        </label>
      </div>

      <div className="max-h-[420px] overflow-auto">
        {rows.length === 0 ? (
          <div className="p-6 text-center text-sm text-slate-400">No shadowed rules or unshadow traps detected.</div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-slate-950 text-slate-400">
              <tr>
                <th className="w-8 px-3 py-2" />
                <th className="px-3 py-2">Group</th>
                <th className="px-3 py-2">Rule / Source</th>
                <th className="px-3 py-2">Prio</th>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2">Status</th>
                <th className="px-3 py-2">Shadowed By / Traps</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {rows.map(({ groupId, meta, entry }) => {
                const key = `${groupId}:${entry.rule_id}`;
                const hasTraps = entry.unshadow_traps.length > 0;
                const isOpen = expanded === key;
                return (
                  <>
                    <tr
                      key={key}
                      onClick={() => hasTraps && setExpanded(isOpen ? null : key)}
                      className={`hover:bg-slate-800/40 ${hasTraps ? "cursor-pointer" : ""}`}
                    >
                      <td className="px-3 py-2 text-slate-500">
                        {hasTraps ? (isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />) : null}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">{groupId}</td>
                      <td className="px-3 py-2">
                        <div className="font-mono text-slate-100">{entry.rule_id}</div>
                        {meta && <div className="font-mono text-[11px] text-slate-400">{meta.summary}</div>}
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-300">{entry.priority}</td>
                      <td className="px-3 py-2">
                        <span className={entry.action === "allow" ? "text-emerald-300" : "text-rose-300"}>
                          {entry.action.toUpperCase()}
                        </span>
                      </td>
                      <td className="px-3 py-2">
                        <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase ${STATUS_STYLE[entry.status] ?? ""}`}>
                          {entry.status.replaceAll("_", " ")}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-300">
                        {entry.shadowed_by.length > 0 && <div>by: {entry.shadowed_by.join(", ")}</div>}
                        {hasTraps && (
                          <div className="inline-flex items-center gap-1 text-rose-400">
                            <AlertTriangle className="h-3 w-3" /> {entry.unshadow_traps.length} trap(s)
                          </div>
                        )}
                      </td>
                    </tr>
                    {isOpen && (
                      <tr key={`${key}-traps`} className="bg-rose-950/20">
                        <td colSpan={7} className="px-6 py-3">
                          <div className="space-y-2">
                            {entry.unshadow_traps.map((t, idx) => (
                              <div key={idx} className="rounded-lg border border-rose-500/30 bg-slate-950/80 p-2.5 font-mono text-[11px]">
                                <span className="text-rose-300">DELETE {t.removed_rule_id} ({t.removed_action})</span>
                                {" → EXPOSES "}
                                <span className="text-amber-300">{t.exposed_rule_id} ({t.exposed_action})</span>
                                <div className="mt-1 text-slate-400">
                                  Z3 Witness: {t.witness.protocol.toUpperCase()} {t.witness.src_ip}:{t.witness.src_port ?? "*"} →{" "}
                                  {t.witness.dst_ip}:{t.witness.dst_port ?? "*"} ({t.witness.direction})
                                </div>
                              </div>
                            ))}
                          </div>
                        </td>
                      </tr>
                    )}
                  </>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
