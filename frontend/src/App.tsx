import { useEffect, useState } from "react";
import { ShieldCheck, Cpu, AlertCircle } from "lucide-react";
import {
  fetchHealth,
  fetchScenarios,
  runAuditScenario,
  runAuditUpload,
  runDiagnose,
  runDiffScenario,
  runDiffUpload,
} from "./api/client";
import { CounterexamplePanel } from "./components/CounterexamplePanel";
import { PcapTimeline } from "./components/PcapTimeline";
import { ReachabilityGraph } from "./components/ReachabilityGraph";
import { ScenarioSwitcher } from "./components/ScenarioSwitcher";
import { ShadowCascadeTable } from "./components/ShadowCascadeTable";
import type {
  ApiAuditResponse,
  ApiDiffResponse,
  DiagnosticReport,
  HealthResponse,
  ScenariosResponse,
} from "./types/ir";

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [catalog, setCatalog] = useState<ScenariosResponse | null>(null);
  const [selectedScenario, setSelectedScenario] = useState("enterprise-terraform");
  const [audit, setAudit] = useState<ApiAuditResponse | null>(null);
  const [diff, setDiff] = useState<ApiDiffResponse | null>(null);
  const [diag, setDiag] = useState<DiagnosticReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [diagLoading, setDiagLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadScenario(id: string) {
    setSelectedScenario(id);
    setLoading(true);
    setError(null);
    try {
      const [a, d] = await Promise.all([runAuditScenario(id), runDiffScenario(id)]);
      setAudit(a);
      setDiff(d);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    (async () => {
      try {
        const [h, sc] = await Promise.all([fetchHealth(), fetchScenarios()]);
        setHealth(h);
        setCatalog(sc);
        const initialId = sc.scenarios[0]?.id ?? "enterprise-terraform";
        await loadScenario(initialId);
        if (sc.diagnose_pcaps.length > 0) {
          setDiagLoading(true);
          try {
            const rep = await runDiagnose({
              pcapName: sc.diagnose_pcaps.includes("pmtud_black_hole.pcap")
                ? "pmtud_black_hole.pcap"
                : sc.diagnose_pcaps[0],
              useDemoCa: sc.has_trusted_ca,
            });
            setDiag(rep);
          } finally {
            setDiagLoading(false);
          }
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    })();
  }, []);

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-[#070b14]/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-6 py-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">BlastProof</h1>
              <p className="text-[11px] text-slate-400">Z3-Verified Firewall & Network-Policy Blast-Radius Analyzer</p>
            </div>
          </div>
          {health && (
            <div className="inline-flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900 px-3 py-1 font-mono text-[11px] text-slate-300">
              <Cpu className="h-3.5 w-3.5 text-emerald-400" />
              Z3 {health.z3_version} · v{health.version}
            </div>
          )}
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-6 py-5">
        {error && (
          <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-sm text-rose-200">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {catalog && (
          <ScenarioSwitcher
            scenarios={catalog.scenarios}
            selectedId={selectedScenario}
            loading={loading}
            onSelectScenario={loadScenario}
            onUploadDiff={async (files) => {
              setLoading(true);
              setError(null);
              try {
                const [a, d] = await Promise.all([
                  runAuditUpload(files.before, files.inventory),
                  runDiffUpload(files),
                ]);
                setAudit(a);
                setDiff(d);
              } catch (err) {
                setError(err instanceof Error ? err.message : String(err));
              } finally {
                setLoading(false);
              }
            }}
          />
        )}

        {diff && (
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <div className="text-[11px] text-slate-400">Newly Allowed</div>
              <div className="mt-1 font-mono text-2xl font-bold text-rose-400">
                +{diff.summary.newly_allowed_classes}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <div className="text-[11px] text-slate-400">Newly Blocked</div>
              <div className="mt-1 font-mono text-2xl font-bold text-amber-400">
                -{diff.summary.newly_blocked_classes}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <div className="text-[11px] text-slate-400">Invariants</div>
              <div className={`mt-1 font-mono text-lg font-bold ${diff.summary.invariants_passed === false ? "text-rose-400" : "text-emerald-400"}`}>
                {diff.summary.invariants_passed === null ? "N/A" : diff.summary.invariants_passed ? "ALL PASS" : "VIOLATED"}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <div className="text-[11px] text-slate-400">Shadowed / Traps</div>
              <div className="mt-1 font-mono text-lg font-bold text-amber-300">
                {audit?.summary.shadowed ?? 0} / {audit?.summary.unshadow_traps ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3">
              <div className="text-[11px] text-slate-400">Highest Flow Risk</div>
              <div className="mt-1 break-all font-mono text-[11px] font-bold leading-snug text-rose-300">
                {diff.summary.highest_risk ?? "NONE"}
              </div>
            </div>
          </div>
        )}

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <ReachabilityGraph diff={diff} />
          </div>
          <div>
            <CounterexamplePanel diff={diff} />
          </div>
        </div>

        <ShadowCascadeTable audit={audit} />

        {catalog && (
          <PcapTimeline
            pcaps={catalog.diagnose_pcaps}
            hasDemoCa={catalog.has_trusted_ca}
            report={diag}
            loading={diagLoading}
            onRunDiagnose={async (params) => {
              setDiagLoading(true);
              setError(null);
              try {
                setDiag(await runDiagnose(params));
              } catch (err) {
                setError(err instanceof Error ? err.message : String(err));
              } finally {
                setDiagLoading(false);
              }
            }}
          />
        )}
      </main>
    </div>
  );
}
