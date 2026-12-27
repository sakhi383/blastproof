"""FastAPI request/response Pydantic models."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str = "ok"
    version: str
    z3_version: str
    pydantic_version: str
    scenario_count: int
    diagnose_pcap_count: int


class ScenarioInfo(BaseModel):
    id: str
    name: str
    format: str
    description: str
    has_inventory: bool
    has_invariants: bool
    has_traffic: bool


class ScenariosResponse(BaseModel):
    scenarios: list[ScenarioInfo]
    diagnose_pcaps: list[str]
    has_trusted_ca: bool


class GraphNode(BaseModel):
    id: str
    label: str
    kind: str
    mode: str | None = None
    rule_count: int = 0
    risk: str = "neutral"


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    status: str  # "unchanged" | "newly_allowed" | "newly_blocked" | "violation"
    witness: str | None = None


class ReachabilityGraphData(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class AuditRuleMeta(BaseModel):
    id: str
    priority: int
    action: str
    direction: str
    protocol: str
    summary: str
    source_ref: str


class ApiAuditResponse(BaseModel):
    scenario_id: str | None = None
    source_name: str
    audits: list[dict[str, Any]]
    asymmetries: list[dict[str, Any]]
    rule_meta: dict[str, dict[str, AuditRuleMeta]]
    warnings: list[str]
    summary: dict[str, Any]


class ApiDiffResponse(BaseModel):
    scenario_id: str | None = None
    before_name: str
    after_name: str
    diffs: list[dict[str, Any]]
    invariants: dict[str, Any] | None
    correlations: list[dict[str, Any]]
    graph: ReachabilityGraphData
    markdown: str
    warnings: list[str]
    summary: dict[str, Any]
