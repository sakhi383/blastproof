import type {
  ApiAuditResponse,
  ApiDiffResponse,
  DiagnosticReport,
  HealthResponse,
  ScenariosResponse,
} from "../types/ir";

async function handleJson<T>(resp: Response): Promise<T> {
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    try {
      const err = await resp.json();
      if (err?.detail) msg = String(err.detail);
    } catch {
      /* ignore parse failure */
    }
    throw new Error(msg);
  }
  return (await resp.json()) as T;
}

export async function fetchHealth(): Promise<HealthResponse> {
  return handleJson<HealthResponse>(await fetch("/api/health"));
}

export async function fetchScenarios(): Promise<ScenariosResponse> {
  return handleJson<ScenariosResponse>(await fetch("/api/scenarios"));
}

export async function runAuditScenario(scenarioId: string): Promise<ApiAuditResponse> {
  const fd = new FormData();
  fd.append("scenario_id", scenarioId);
  return handleJson<ApiAuditResponse>(await fetch("/api/audit", { method: "POST", body: fd }));
}

export async function runAuditUpload(policy: File, inventory?: File | null): Promise<ApiAuditResponse> {
  const fd = new FormData();
  fd.append("policy", policy);
  if (inventory) fd.append("inventory", inventory);
  return handleJson<ApiAuditResponse>(await fetch("/api/audit", { method: "POST", body: fd }));
}

export async function runDiffScenario(scenarioId: string): Promise<ApiDiffResponse> {
  const fd = new FormData();
  fd.append("scenario_id", scenarioId);
  return handleJson<ApiDiffResponse>(await fetch("/api/diff", { method: "POST", body: fd }));
}

export async function runDiffUpload(params: {
  before: File;
  after: File;
  inventory?: File | null;
  invariants?: File | null;
  traffic?: File | null;
}): Promise<ApiDiffResponse> {
  const fd = new FormData();
  fd.append("before", params.before);
  fd.append("after", params.after);
  if (params.inventory) fd.append("inventory", params.inventory);
  if (params.invariants) fd.append("invariants", params.invariants);
  if (params.traffic) fd.append("traffic", params.traffic);
  return handleJson<ApiDiffResponse>(await fetch("/api/diff", { method: "POST", body: fd }));
}

export async function runDiagnose(params: {
  pcapName?: string;
  pcapFile?: File | null;
  trustedCa?: File | null;
  useDemoCa?: boolean;
}): Promise<DiagnosticReport> {
  const fd = new FormData();
  if (params.pcapFile) {
    fd.append("pcap", params.pcapFile);
  } else if (params.pcapName) {
    fd.append("pcap_name", params.pcapName);
  }
  if (params.trustedCa) fd.append("trusted_ca", params.trustedCa);
  if (params.useDemoCa) fd.append("use_demo_ca", "true");
  return handleJson<DiagnosticReport>(await fetch("/api/diagnose", { method: "POST", body: fd }));
}
