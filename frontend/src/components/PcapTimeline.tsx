import { useState } from "react";
import { Radio, Info, Upload } from "lucide-react";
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

const SEV_STYLE: Record<string, string> = {
  critical: "bg-rose-500/20 text-rose-300 border-rose-500/40",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
  low: "bg-cyan-500/20 text-cyan-300 border-cyan-500/40",
  info: "bg-slate-700/40 text-sky-300 border-sky-500/30",
};

export function PcapTimeline({ pcaps, hasDemoCa, report, loading, onRunDiagnose }: Props) {
  const [selectedPcap, setSelectedPcap] = useState(pcaps[0] ?? "pmtud_black_hole.pcap");
  const [useDemoCa, setUseDemoCa] = useState(true);
  const [pcapFile, setPcapFile] = useState<File | null>(null);
  const [caFile, setCaFile] = useState<File | null>(null);

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <Radio className="h-4 w-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-slate-100">PCAP Root-Cause Timeline</h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedPcap}
            onChange={(e) => {
              setSelectedPcap(e.target.value);
              setPcapFile(null);
              onRunDiagnose({ pcapName: e.target.value, useDemoCa: useDemoCa && hasDemoCa });
            }}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            {pcaps.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>

          <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:border-cyan-500">
            <Upload className="h-3 w-3" />
            Upload PCAP
            <input
              type="file"
              accept=".pcap,.pcapng"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0] ?? null;
                setPcapFile(f);
                if (f) onRunDiagnose({ pcapFile: f, trustedCa: caFile, useDemoCa: !caFile && useDemoCa && hasDemoCa });
              }}
            />
          </label>

          {hasDemoCa && (
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-300">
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
                className="rounded border-slate-700 bg-slate-950"
              />
              Check Demo CA
            </label>
          )}
          <label className="inline-flex cursor-pointer items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300">
            +CA PEM
            <input
              type="file"
              accept=".pem,.crt,.cer"
              className="hidden"
              onChange={(e) => setCaFile(e.target.files?.[0] ?? null)}
            />
          </label>
        </div>
      </div>

      {loading && <div className="py-6 text-center text-xs text-slate-400">Streaming PCAP…</div>}

      {!loading && report && (
        <div className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
            <span>
              File: <strong className="font-mono text-slate-200">{report.pcap_path}</strong>
            </span>
            <span>IPv4 packets: {report.packets_analyzed}</span>
            <span>Skipped IPv6: {report.skipped_non_ipv4}</span>
            <span>Skipped non-IP: {report.skipped_non_ip}</span>
          </div>

          {report.findings.length === 0 ? (
            <div className="rounded-lg border border-emerald-500/20 bg-emerald-950/15 p-4 text-xs text-emerald-300">
              No deterministic faults detected in this capture.
            </div>
          ) : (
            <div className="space-y-2">
              {report.findings.map((f, i) => {
                const isTls13 = f.category === "tls_13_encrypted_cert_notice";
                return (
                  <div
                    key={i}
                    className={`rounded-lg border p-3 ${
                      isTls13
                        ? "border-sky-500/30 bg-sky-950/20"
                        : "border-slate-800 bg-slate-950/80"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {isTls13 && <Info className="h-4 w-4 text-sky-400" />}
                        <span className="text-xs font-semibold text-slate-100">{f.title}</span>
                      </div>
                      <span className={`rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${SEV_STYLE[f.severity] ?? ""}`}>
                        {f.severity}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-300">{f.detail}</p>
                  </div>
                );
              })}
            </div>
          )}

          {report.timeline.length > 0 && (
            <div className="border-t border-slate-800 pt-3">
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-400">
                Chronological Wire Timeline
              </h3>
              <div className="space-y-2 border-l border-slate-700 pl-4">
                {report.timeline.map((ev, i) => (
                  <div key={i} className="relative text-xs">
                    <span className="absolute -left-[21px] top-1.5 h-2.5 w-2.5 rounded-full border border-cyan-400 bg-slate-950" />
                    <div className="font-mono text-[11px] text-slate-400">
                      {new Date(ev.timestamp * 1000).toISOString()} · {ev.protocol} · {ev.src} → {ev.dst}
                    </div>
                    <div className="text-slate-200">{ev.summary}</div>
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
