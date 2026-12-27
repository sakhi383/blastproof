import { useEffect, useState } from "react";
import { Upload } from "lucide-react";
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
import { Logo } from "./components/Logo";
import { PcapTimeline } from "./components/PcapTimeline";
import { ReachabilityGraph } from "./components/ReachabilityGraph";
import { ShadowCascadeTable } from "./components/ShadowCascadeTable";
import { UploadModal } from "./components/UploadModal";
import type {
  ApiAuditResponse,
  ApiDiffResponse,
  DiagnosticReport,
  HealthResponse,
  ScenariosResponse,
} from "./types/ir";

type InspectorTab = "findings" | "traps" | "traffic" | "pcap";

const SCENARIO_LABELS: Record<string, string> = {
  "enterprise-terraform": "Enterprise Terraform",
  "enterprise-k8s": "Enterprise Kubernetes",
  "enterprise-iptables": "Host iptables",
  "enterprise-nftables": "Host nftables",
};

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [catalog, setCatalog] = useState<ScenariosResponse | null>(null);
  const [selectedScenario, setSelectedScenario] = useState("enterprise-terraform");
  const [activeTab, setActiveTab] = useState<InspectorTab>("findings");
  const [uploadOpen, setUploadOpen] = useState(false);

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

  const totalSolveMs = diff
    ? diff.diffs.reduce((sum, d) => sum + d.solve_time_ms, 0) +
      (diff.invariants?.solve_time_ms ?? 0)
    : 0;

  const findingsCount =
    (diff?.invariants?.results.length ?? 0) +
    (diff?.summary.newly_allowed_classes ?? 0) +
    (diff?.summary.newly_blocked_classes ?? 0);
  const trapsCount = audit?.summary.unshadow_traps ?? 0;
  const corrCount = diff ? diff.correlations.reduce((n, c) => n + c.assessments.length, 0) : 0;

  const tabs: Array<{ id: InspectorTab; label: string; count?: number }> = [
    { id: "findings", label: "Findings & Invariants", count: findingsCount },
    { id: "traps", label: "Shadow Traps", count: trapsCount },
    { id: "traffic", label: "Traffic Correlation", count: corrCount },
    { id: "pcap", label: "PCAP Debugger", count: diag?.findings.length ?? 0 },
  ];

  return (
    <div className="min-h-screen bg-[#0f1115] text-[#edf0f5]">
      {/* Clean single-line 52px top bar — zero wrapping at 1440px and 1024px */}
      <header className="sticky top-0 z-20 flex h-[52px] items-center border-b border-[#282e39] bg-[#15181e] px-4">
        <div className="mx-auto flex w-full max-w-[1440px] items-center justify-between gap-4">
          <div className="flex min-w-0 items-center gap-3">
            <Logo />
            <span className="h-4 w-px shrink-0 bg-[#282e39]" aria-hidden="true" />
            {catalog && (
              <select
                aria-label="Scenario"
                value={selectedScenario}
                disabled={loading}
                onChange={(e) => loadScenario(e.target.value)}
                className="h-8 shrink-0 whitespace-nowrap rounded-md border border-[#282e39] bg-[#0f1115] px-2.5 font-sans text-[12.5px] font-medium text-[#edf0f5] focus:outline-none focus-visible:border-[#4ea1d3]"
              >
                {catalog.scenarios.map((s) => (
                  <option key={s.id} value={s.id}>
                    {SCENARIO_LABELS[s.id] ?? s.name}
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setUploadOpen(true)}
              className="inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-[#282e39] bg-[#0f1115] px-3 font-sans text-[12.5px] font-medium text-[#edf0f5] transition-colors hover:bg-[#1c2028] focus:outline-none focus-visible:ring-1 focus-visible:ring-[#e09b3d]/70"
            >
              <Upload className="h-3.5 w-3.5 text-[#9ba3b2]" />
              Upload
            </button>

            <span className="inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-[#282e39] bg-[#0f1115] px-2.5 font-mono text-[11.5px] tabular-nums text-[#9ba3b2]">
              <span
                className="h-1.5 w-1.5 shrink-0 rounded-full"
                style={{ backgroundColor: health ? "#4ab07a" : "#6e7787" }}
              />
              {health ? `Z3 ${health.z3_version}` : "Connecting"}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] space-y-3 px-4 py-3">
        {error && (
          <div className="rounded-md border border-[#e05d5d]/50 bg-[#1e1618] px-3.5 py-2 font-sans text-[12.5px] text-[#e05d5d]">
            {error}
          </div>
        )}

        {/* Compact 36px context & summary bar */}
        {diff && (
          <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 rounded-lg border border-[#282e39] bg-[#15181e] px-4 py-2 text-[12px]">
            <div className="flex items-center gap-4">
              <span className="font-sans text-[#9ba3b2]">
                <span className="font-mono font-medium tabular-nums text-[#e09b3d]">
                  +{diff.summary.newly_allowed_classes}
                </span>{" "}
                allowed
              </span>
              <span className="font-sans text-[#9ba3b2]">
                <span className="font-mono font-medium tabular-nums text-[#4ea1d3]">
                  -{diff.summary.newly_blocked_classes}
                </span>{" "}
                blocked
              </span>
              <span className="h-3.5 w-px bg-[#282e39]" aria-hidden="true" />
              <span className="font-sans text-[#9ba3b2]">
                Invariants:{" "}
                <span
                  className="font-medium"
                  style={{
                    color:
                      diff.summary.invariants_passed === false
                        ? "#e05d5d"
                        : diff.summary.invariants_passed === true
                          ? "#4ab07a"
                          : "#6e7787",
                  }}
                >
                  {diff.summary.invariants_passed === null
                    ? "N/A"
                    : diff.summary.invariants_passed
                      ? "Passed"
                      : "Failed"}
                </span>
              </span>
              <span className="font-sans text-[#9ba3b2]">
                Shadowed:{" "}
                <span className="font-mono tabular-nums text-[#edf0f5]">
                  {audit?.summary.shadowed ?? 0}
                </span>
              </span>
              <span className="font-sans text-[#9ba3b2]">
                Traps:{" "}
                <span
                  className="font-mono tabular-nums"
                  style={{ color: trapsCount > 0 ? "#e05d5d" : "#edf0f5" }}
                >
                  {trapsCount}
                </span>
              </span>
            </div>

            <div className="flex items-center gap-3 font-sans text-[#6e7787]">
              {diff.summary.highest_risk && (
                <span className="inline-flex items-center gap-1.5 rounded-md border border-[#e05d5d]/35 bg-[#e05d5d]/10 px-2 py-0.5 font-mono text-[11px] font-medium text-[#e05d5d]">
                  {diff.summary.highest_risk}
                </span>
              )}
              <span className="whitespace-nowrap font-mono text-[11.5px] tabular-nums text-[#9ba3b2]">
                {totalSolveMs.toFixed(1)} ms
              </span>
            </div>
          </div>
        )}

        {/* Primary interactive reachability graph */}
        <ReachabilityGraph diff={diff} />

        {/* Tabbed workbench inspector — visible above the fold at 1440x900 */}
        <section className="overflow-hidden rounded-lg border border-[#282e39] bg-[#15181e]">
          <div className="flex items-center gap-1 overflow-x-auto border-b border-[#282e39] px-3">
            {tabs.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex shrink-0 items-center gap-2 whitespace-nowrap border-b-2 px-3 py-2.5 font-sans text-[12.5px] font-medium transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[#e09b3d]/70 ${
                    isActive
                      ? "border-[#e09b3d] text-[#edf0f5]"
                      : "border-transparent text-[#9ba3b2] hover:text-[#edf0f5]"
                  }`}
                >
                  <span>{tab.label}</span>
                  {typeof tab.count === "number" && (
                    <span
                      className={`rounded px-1.5 py-[1px] font-mono text-[10.5px] tabular-nums ${
                        isActive
                          ? "bg-[#1c2028] text-[#edf0f5]"
                          : "bg-[#0f1115] text-[#6e7787]"
                      }`}
                    >
                      {tab.count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="min-h-[240px]">
            {activeTab === "findings" && <CounterexamplePanel diff={diff} mode="findings" />}
            {activeTab === "traps" && <ShadowCascadeTable audit={audit} />}
            {activeTab === "traffic" && <CounterexamplePanel diff={diff} mode="traffic" />}
            {activeTab === "pcap" && catalog && (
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
          </div>
        </section>
      </main>

      <UploadModal
        open={uploadOpen}
        loading={loading}
        onClose={() => setUploadOpen(false)}
        onSubmit={async (files) => {
          setLoading(true);
          setError(null);
          try {
            const [a, d] = await Promise.all([
              runAuditUpload(files.before, files.inventory),
              runDiffUpload(files),
            ]);
            setAudit(a);
            setDiff(d);
            setActiveTab("findings");
          } catch (err) {
            setError(err instanceof Error ? err.message : String(err));
          } finally {
            setLoading(false);
          }
        }}
      />
    </div>
  );
}
