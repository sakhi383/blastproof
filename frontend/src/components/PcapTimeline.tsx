import { useState } from "react";
import { Upload } from "lucide-react";
import type { DiagnosticReport } from "../types/ir";

interface Props {
  pcaps: string[];
  hasDemoCa: boolean;
  report: DiagnosticReport | null;
  loading: boolean;
  onRunDiagnose: (params: {
    pcapName?: string;
    pcapFile?: File | null;
    trustedCa?: File | null;
    useDemoCa?: boolean;
  }) => void;
}

const SEV_COLOR: Record<string, string> = {
  critical: "#e05d5d",
  high: "#e09b3d",
  medium: "#e09b3d",
  low: "#4ea1d3",
  info: "#4ea1d3",
};

export function PcapTimeline({ pcaps, hasDemoCa, report, loading, onRunDiagnose }: Props) {
  const [selectedPcap, setSelectedPcap] = useState(
    pcaps.includes("pmtud_black_hole.pcap") ? "pmtud_black_hole.pcap" : (pcaps[0] ?? "")
  );
  const [useDemoCa, setUseDemoCa] = useState(true);
  const [pcapFile, setPcapFile] = useState<File | null>(null);
  const [caFile, setCaFile] = useState<File | null>(null);

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#282e39] px-4 py-2">
        <div className="flex items-center gap-3">
          <select
            aria-label="PCAP capture"
            value={selectedPcap}
            onChange={(e) => {
              setSelectedPcap(e.target.value);
              setPcapFile(null);
              onRunDiagnose({ pcapName: e.target.value, useDemoCa: useDemoCa && hasDemoCa });
            }}
            className="h-7 rounded-md border border-[#282e39] bg-[#0f1115] px-2.5 font-mono text-[11.5px] text-[#edf0f5] focus:border-[#4ea1d3] focus:outline-none"
          >
            {pcaps.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
          {report && (
            <span className="font-sans text-[12px] text-[#6e7787]">
              <span className="font-mono tabular-nums text-[#9ba3b2]">{report.packets_analyzed}</span>{" "}
              IPv4 packets · skipped{" "}
              <span className="font-mono tabular-nums">{report.skipped_non_ipv4}</span> IPv6 /{" "}
              <span className="font-mono tabular-nums">{report.skipped_non_ip}</span> non-IP
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          {hasDemoCa && (
            <label className="inline-flex cursor-pointer items-center gap-1.5 font-sans text-[12px] text-[#9ba3b2]">
              <input
                type="checkbox"
                checked={useDemoCa}
                onChange={(e) => {
                  setUseDemoCa(e.target.checked);
                  onRunDiagnose({
                    pcapName: pcapFile ? undefined : selectedPcap,
                    pcapFile,
                    trustedCa: caFile,
                    useDemoCa: e.target.checked && !caFile,
                  });
                }}
                className="h-3.5 w-3.5 rounded border-[#282e39] bg-[#0f1115] accent-[#e09b3d]"
              />
              Check Demo CA
            </label>
          )}

          <label className="inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-md border border-[#282e39] bg-[#0f1115] px-2.5 font-sans text-[12px] text-[#9ba3b2] transition-colors hover:bg-[#1c2028] hover:text-[#edf0f5]">
            <Upload className="h-3.5 w-3.5" />
            Upload PCAP
            <input
              type="file"
              accept=".pcap,.pcapng"
              className="sr-only"
              onChange={(e) => {
                const f = e.target.files?.[0] ?? null;
                setPcapFile(f);
                if (f) {
                  onRunDiagnose({
                    pcapFile: f,
                    trustedCa: caFile,
                    useDemoCa: !caFile && useDemoCa && hasDemoCa,
                  });
                }
              }}
            />
          </label>

          <label className="inline-flex h-7 cursor-pointer items-center rounded-md border border-[#282e39] bg-[#0f1115] px-2.5 font-sans text-[12px] text-[#9ba3b2] transition-colors hover:bg-[#1c2028] hover:text-[#edf0f5]">
            {caFile ? caFile.name : "Custom CA"}
            <input
              type="file"
              accept=".pem,.crt,.cer"
              className="sr-only"
              onChange={(e) => setCaFile(e.target.files?.[0] ?? null)}
            />
          </label>
        </div>
      </div>

      {loading && (
        <div className="px-4 py-6 font-sans text-[13px] text-[#6e7787]">
          Streaming capture via PcapReader…
        </div>
      )}

      {!loading && report && (
        <div className="divide-y divide-[#282e39]">
          {report.findings.length === 0 ? (
            <div className="px-4 py-5 font-sans text-[13px] text-[#4ab07a]">
              No deterministic faults detected in <span className="font-mono">{report.pcap_path}</span>.
            </div>
          ) : (
            <div className="divide-y divide-[#282e39]/70">
              {report.findings.map((f, i) => {
                const color = SEV_COLOR[f.severity] ?? "#9ba3b2";
                return (
                  <div
                    key={i}
                    className="px-4 py-2.5"
                    style={{ borderLeft: `2px solid ${color}` }}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-sans text-[13px] font-medium text-[#edf0f5]">
                          {f.title}
                        </span>
                        <span className="font-mono text-[11px] text-[#6e7787]">{f.category}</span>
                      </div>
                      <span
                        className="rounded-md border px-2 py-0.5 font-sans text-[11px] font-medium capitalize"
                        style={{
                          color,
                          borderColor: `${color}44`,
                          backgroundColor: `${color}12`,
                        }}
                      >
                        {f.severity}
                      </span>
                    </div>
                    <p className="mt-1 font-sans text-[12px] leading-relaxed text-[#9ba3b2]">
                      {f.detail}
                    </p>
                  </div>
                );
              })}
            </div>
          )}

          {report.timeline.length > 0 && (
            <div className="bg-[#0f1115] px-4 py-3">
              <div className="mb-2 font-sans text-[11px] font-medium text-[#6e7787]">
                Chronological Wire Events
              </div>
              <div className="space-y-1.5 border-l border-[#282e39] pl-3.5">
                {report.timeline.map((ev, i) => (
                  <div key={i} className="relative flex flex-wrap items-baseline gap-x-3 text-[12px]">
                    <span className="absolute -left-[18px] top-[6px] h-1.5 w-1.5 rounded-full bg-[#6e7787]" />
                    <span className="font-mono text-[11px] tabular-nums text-[#6e7787]">
                      {new Date(ev.timestamp * 1000).toISOString()}
                    </span>
                    <span className="font-mono text-[11px] font-medium text-[#e09b3d]">
                      {ev.protocol}
                    </span>
                    <span className="font-mono text-[11px] text-[#9ba3b2]">
                      {ev.src} → {ev.dst}
                    </span>
                    <span className="font-sans text-[#edf0f5]">{ev.summary}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
