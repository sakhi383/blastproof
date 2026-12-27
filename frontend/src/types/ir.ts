export interface HealthResponse {
  status: string;
  version: string;
  z3_version: string;
  pydantic_version: string;
  scenario_count: number;
  diagnose_pcap_count: number;
}

export interface ScenarioInfo {
  id: string;
  name: string;
  format: string;
  description: string;
  has_inventory: boolean;
  has_invariants: boolean;
  has_traffic: boolean;
}

export interface ScenariosResponse {
  scenarios: ScenarioInfo[];
  diagnose_pcaps: string[];
  has_trusted_ca: boolean;
}

export interface PacketWitness {
  src_ip: string;
  dst_ip: string;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  protocol_number: number;
  direction: string;
  is_reply: boolean;
  icmp_type: number | null;
  icmp_code: number | null;
  before_rule_id: string | null;
  after_rule_id: string | null;
  summary: string;
}

export interface UnshadowTrap {
  removed_rule_id: string;
  exposed_rule_id: string;
  removed_action: string;
  exposed_action: string;
  witness: PacketWitness;
}

export interface RuleAuditEntry {
  rule_id: string;
  order: number;
  priority: number;
  action: string;
  status: string;
  shadowed_by: string[];
  unshadow_traps: UnshadowTrap[];
  witness: PacketWitness | null;
  unknown: boolean;
}

export interface AuditResult {
  group_id: string;
  group_name: string;
  evaluation_mode: string;
  entries: RuleAuditEntry[];
  truncated: boolean;
  unknown_queries: number;
  solve_time_ms: number;
}

export interface AuditRuleMeta {
  id: string;
  priority: number;
  action: string;
  direction: string;
  protocol: string;
  summary: string;
  source_ref: string;
}

export interface AsymmetryFinding {
  kind: string;
  scope: string;
  description: string;
  forward_witness: PacketWitness;
  blocked_return_witness: PacketWitness;
}

export interface AsymmetryResult {
  scope: string;
  findings: AsymmetryFinding[];
  solve_time_ms: number;
}

export interface ApiAuditResponse {
  scenario_id: string | null;
  source_name: string;
  audits: AuditResult[];
  asymmetries: AsymmetryResult[];
  rule_meta: Record<string, Record<string, AuditRuleMeta>>;
  warnings: string[];
  summary: {
    groups: number;
    shadowed: number;
    partially_shadowed: number;
    redundant: number;
    unshadow_traps: number;
    asymmetry_findings: number;
  };
}

export interface DiffResult {
  scope: string;
  newly_allowed: PacketWitness[];
  newly_blocked: PacketWitness[];
  truncated: boolean;
  unknown_queries: number;
  solve_time_ms: number;
}

export interface InvariantResult {
  invariant_id: string;
  description: string;
  kind: string;
  target: string;
  passed: boolean;
  unknown: boolean;
  violation_witness: PacketWitness | null;
  solve_time_ms: number;
}

export interface InvariantReport {
  results: InvariantResult[];
  unknown_queries: number;
  solve_time_ms: number;
}

export interface RuleChangeAssessment {
  rule_id: string;
  group_id: string;
  change_kind: string;
  classification: string;
  reasons: string[];
  total_hits: number;
  unshadowed_rule_ids: string[];
  witnesses: PacketWitness[];
}

export interface CorrelationReport {
  scope: string;
  overall_classification: string;
  assessments: RuleChangeAssessment[];
  total_observed_flows: number;
  total_matched_hits: number;
}

export interface GraphNodeData {
  id: string;
  label: string;
  kind: string;
  mode: string | null;
  rule_count: number;
  risk: string;
}

export interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  label: string;
  status: string;
  witness: string | null;
}

export interface ApiDiffResponse {
  scenario_id: string | null;
  before_name: string;
  after_name: string;
  diffs: DiffResult[];
  invariants: InvariantReport | null;
  correlations: CorrelationReport[];
  graph: {
    nodes: GraphNodeData[];
    edges: GraphEdgeData[];
  };
  markdown: string;
  warnings: string[];
  summary: {
    groups_diffed: number;
    newly_allowed_classes: number;
    newly_blocked_classes: number;
    invariants_passed: boolean | null;
    highest_risk: string | null;
  };
}

export interface DiagnosisFinding {
  category: string;
  severity: string;
  title: string;
  detail: string;
  evidence: Record<string, unknown>;
  rule_ref: string | null;
  timestamp: number | null;
}

export interface TimelineEvent {
  timestamp: number;
  src: string;
  dst: string;
  protocol: string;
  summary: string;
  category: string;
}

export interface DiagnosticReport {
  pcap_path: string;
  findings: DiagnosisFinding[];
  timeline: TimelineEvent[];
  packets_analyzed: number;
  skipped_non_ipv4: number;
  skipped_non_ip: number;
  warnings: string[];
}
