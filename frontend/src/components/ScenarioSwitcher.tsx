import { useState } from "react";
import { Upload, Layers, Play } from "lucide-react";
import type { ScenarioInfo } from "../types/ir";

interface Props {
  scenarios: ScenarioInfo[];
  selectedId: string;
  loading: boolean;
  onSelectScenario: (id: string) => void;
  onUploadDiff: (files: {
    before: File;
    after: File;
    inventory?: File | null;
    invariants?: File | null;
    traffic?: File | null;
  }) => void;
}

export function ScenarioSwitcher({
  scenarios,
  selectedId,
  loading,
  onSelectScenario,
  onUploadDiff,
}: Props) {
  const [showUpload, setShowUpload] = useState(false);
  const [before, setBefore] = useState<File | null>(null);
  const [after, setAfter] = useState<File | null>(null);
  const [inventory, setInventory] = useState<File | null>(null);
  const [invariants, setInvariants] = useState<File | null>(null);
  const [traffic, setTraffic] = useState<File | null>(null);

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Layers className="h-4 w-4 text-cyan-400" />
          <span className="text-sm font-semibold text-slate-200">Scenario</span>
          <select
            value={selectedId}
            disabled={loading}
            onChange={(e) => onSelectScenario(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            {scenarios.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </div>
        <button
          onClick={() => setShowUpload((v) => !v)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500 hover:text-cyan-300"
        >
          <Upload className="h-3.5 w-3.5" />
          {showUpload ? "Hide Upload" : "Upload Custom Policies"}
        </button>
      </div>

      {showUpload && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (before && after) {
              onUploadDiff({ before, after, inventory, invariants, traffic });
            }
          }}
          className="mt-4 grid grid-cols-1 gap-3 border-t border-slate-800 pt-4 md:grid-cols-5"
        >
          <label className="text-xs text-slate-400">
            Before *
            <input
              type="file"
              required
              onChange={(e) => setBefore(e.target.files?.[0] ?? null)}
              className="mt-1 block w-full text-xs text-slate-300 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-xs file:text-cyan-300"
            />
          </label>
          <label className="text-xs text-slate-400">
            After *
            <input
              type="file"
              required
              onChange={(e) => setAfter(e.target.files?.[0] ?? null)}
              className="mt-1 block w-full text-xs text-slate-300 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-xs file:text-cyan-300"
            />
          </label>
          <label className="text-xs text-slate-400">
            Inventory (optional)
            <input
              type="file"
              onChange={(e) => setInventory(e.target.files?.[0] ?? null)}
              className="mt-1 block w-full text-xs text-slate-300 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-xs file:text-slate-200"
            />
          </label>
          <label className="text-xs text-slate-400">
            Invariants YAML
            <input
              type="file"
              onChange={(e) => setInvariants(e.target.files?.[0] ?? null)}
              className="mt-1 block w-full text-xs text-slate-300 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-xs file:text-slate-200"
            />
          </label>
          <div className="flex flex-col justify-between">
            <label className="text-xs text-slate-400">
              Traffic log/PCAP
              <input
                type="file"
                onChange={(e) => setTraffic(e.target.files?.[0] ?? null)}
                className="mt-1 block w-full text-xs text-slate-300 file:mr-2 file:rounded file:border-0 file:bg-slate-800 file:px-2 file:py-1 file:text-xs file:text-slate-200"
              />
            </label>
            <button
              type="submit"
              disabled={!before || !after || loading}
              className="mt-2 inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-cyan-500 disabled:opacity-40"
            >
              <Play className="h-3.5 w-3.5" />
              Verify with Z3
            </button>
          </div>
        </form>
      )}
    </div>
  );
}
