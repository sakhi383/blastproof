import { Fragment, useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { ApiAuditResponse } from "../types/ir";

interface Props {
  audit: ApiAuditResponse | null;
}

const STATUS_STYLE: Record<string, { color: string; label: string }> = {
  shadowed: { color: "#e09b3d", label: "Shadowed" },
  partially_shadowed: { color: "#e09b3d", label: "Partial" },
  redundant: { color: "#9ba3b2", label: "Redundant" },
  active: { color: "#4ab07a", label: "Active" },
  disabled: { color: "#6e7787", label: "Disabled" },
};

export function ShadowCascadeTable({ audit }: Props) {
  const [onlyFindings, setOnlyFindings] = useState(true);
  const [expanded, setExpanded] = useState<string | null>(
    "aws-nacl-acl-prod-app:nacl-acl-prod-app-in-1000e08c1433"
  );

  if (!audit) return null;

  const rows = audit.audits.flatMap((grp) =>
    grp.entries
      .filter((e) => !onlyFindings || e.status !== "active" || e.unshadow_traps.length > 0)
      .map((entry) => ({
        groupId: grp.group_id,
        meta: audit.rule_meta[grp.group_id]?.[entry.rule_id],
        entry,
      }))
  );

  return (
    <div>
      <div className="flex items-center justify-between border-b border-[#282e39] px-4 py-2">
        <span className="font-sans text-[12px] text-[#9ba3b2]">
          <span className="font-mono tabular-nums text-[#edf0f5]">{audit.summary.shadowed}</span>{" "}
          shadowed ·{" "}
          <span className="font-mono tabular-nums text-[#e05d5d]">
            {audit.summary.unshadow_traps}
          </span>{" "}
          unshadow traps ·{" "}
          <span className="font-mono tabular-nums text-[#edf0f5]">
            {audit.summary.asymmetry_findings}
          </span>{" "}
          asymmetry findings
        </span>
        <label className="inline-flex cursor-pointer items-center gap-1.5 font-sans text-[12px] text-[#9ba3b2]">
          <input
            type="checkbox"
            checked={onlyFindings}
            onChange={(e) => setOnlyFindings(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-[#282e39] bg-[#0f1115] accent-[#e09b3d]"
          />
          Findings only
        </label>
      </div>

      {rows.length === 0 ? (
        <div className="px-4 py-6 font-sans text-[13px] text-[#4ab07a]">
          No shadowed rules or unshadow-on-delete traps found.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead className="border-b border-[#282e39] bg-[#0f1115] font-sans text-[11px] font-medium text-[#6e7787]">
              <tr>
                <th className="w-8 px-3 py-2" />
                <th className="px-3 py-2">Policy Group</th>
                <th className="px-3 py-2">Rule & Match</th>
                <th className="px-3 py-2 text-right">Priority</th>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2">Status</th>
                <th className="px-3 py-2">Cascade Impact</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#282e39]/70 text-[12px]">
              {rows.map(({ groupId, meta, entry }) => {
                const key = `${groupId}:${entry.rule_id}`;
                const hasTraps = entry.unshadow_traps.length > 0;
                const isOpen = expanded === key;
                const st = STATUS_STYLE[entry.status] ?? { color: "#9ba3b2", label: entry.status };

                return (
                  <Fragment key={key}>
                    <tr
                      onClick={() => hasTraps && setExpanded(isOpen ? null : key)}
                      className={`transition-colors hover:bg-[#1c2028] ${hasTraps ? "cursor-pointer" : ""}`}
                      style={{
                        borderLeft: hasTraps ? "2px solid #e05d5d" : "2px solid transparent",
                      }}
                    >
                      <td className="px-3 py-2 text-[#6e7787]">
                        {hasTraps ? (
                          isOpen ? (
                            <ChevronDown className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5" />
                          )
                        ) : null}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-[11.5px] text-[#9ba3b2]">
                        {groupId}
                      </td>
                      <td className="px-3 py-2">
                        <div className="font-mono text-[12px] text-[#edf0f5]">{entry.rule_id}</div>
                        {meta && (
                          <div className="font-mono text-[11px] text-[#6e7787]">{meta.summary}</div>
                        )}
                      </td>
                      <td className="px-3 py-2 text-right font-mono text-[12px] tabular-nums text-[#9ba3b2]">
                        {entry.priority}
                      </td>
                      <td className="px-3 py-2 font-sans text-[12px] font-medium capitalize">
                        <span style={{ color: entry.action === "allow" ? "#4ab07a" : "#e05d5d" }}>
                          {entry.action}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-sans text-[12px]">
                        <span className="inline-flex items-center gap-1.5" style={{ color: st.color }}>
                          <span
                            className="h-1.5 w-1.5 rounded-full"
                            style={{ backgroundColor: st.color }}
                          />
                          {st.label}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-[12px] text-[#9ba3b2]">
                        {entry.shadowed_by.length > 0 && (
                          <div className="font-mono text-[11px] text-[#6e7787]">
                            Shadowed by {entry.shadowed_by.join(", ")}
                          </div>
                        )}
                        {hasTraps && (
                          <span className="font-sans font-medium text-[#e05d5d]">
                            {entry.unshadow_traps.length} unshadow{" "}
                            {entry.unshadow_traps.length === 1 ? "trap" : "traps"}
                          </span>
                        )}
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="bg-[#0f1115]">
                        <td colSpan={7} className="border-l-2 border-[#e05d5d] px-8 py-2.5">
                          <div className="space-y-1.5">
                            {entry.unshadow_traps.map((t, idx) => (
                              <div
                                key={idx}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#282e39] bg-[#15181e] px-3 py-2 text-[11.5px]"
                              >
                                <div className="font-sans text-[#9ba3b2]">
                                  Removing{" "}
                                  <span className="font-mono text-[#e05d5d]">
                                    {t.removed_rule_id}
                                  </span>{" "}
                                  ({t.removed_action}) exposes{" "}
                                  <span className="font-mono text-[#e09b3d]">
                                    {t.exposed_rule_id}
                                  </span>{" "}
                                  ({t.exposed_action})
                                </div>
                                <span className="font-mono text-[11px] tabular-nums text-[#edf0f5]">
                                  {t.witness.protocol.toUpperCase()} {t.witness.src_ip}:
                                  {t.witness.src_port ?? "*"} → {t.witness.dst_ip}:
                                  {t.witness.dst_port ?? "*"} ({t.witness.direction})
                                </span>
                              </div>
                            ))}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
