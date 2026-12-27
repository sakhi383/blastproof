"""Pydantic v2 models for observed traffic flows and correlation risk classifications."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from blastproof.engine.models import PacketWitness
from blastproof.ir.models import Direction


class FlowRecord(BaseModel):
    """Aggregated 5-tuple observed traffic record."""

    model_config = ConfigDict(frozen=True)

    src_ip: str
    dst_ip: str
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol_number: int = Field(ge=0, le=255)
    protocol: str
    direction: Direction | None = None
    initiator_is_src: bool = True
    hits: int = Field(ge=1)
    bytes: int = Field(default=0, ge=0)
    first_seen: float = 0.0
    last_seen: float = 0.0
    actions: tuple[str, ...] = ()
    conn_states: tuple[str, ...] = ()
    source: Literal["pcap", "zeek", "vpc_flow"]


class FlowParseResult(BaseModel):
    """Aggregated result of parsing a telemetry file with explicit skip counters."""

    model_config = ConfigDict(frozen=True)

    source: Literal["pcap", "zeek", "vpc_flow"]
    flows: tuple[FlowRecord, ...] = ()
    total_records_read: int = 0
    skipped_non_ipv4: int = 0
    skipped_non_ip: int = 0
    skipped_nodata: int = 0
    skipped_malformed: int = 0
    warnings: tuple[str, ...] = ()


class CorrelationClass(StrEnum):
    """Risk classification ordered from highest severity to lowest."""

    UNSHADOWS_DANGEROUS_RULE = "UNSHADOWS_DANGEROUS_RULE"
    BLOCKS_ACTIVE_TRAFFIC = "BLOCKS_ACTIVE_TRAFFIC"
    EXPANDS_EXPOSURE = "EXPANDS_EXPOSURE"
    SAFE_COVERED_EQUIVALENT = "SAFE_COVERED_EQUIVALENT"
    SAFE_ZERO_OBSERVED_IMPACT = "SAFE_ZERO_OBSERVED_IMPACT"


# Strict precedence: smaller index = higher severity (ALWAYS overrides lower severity).
RISK_PRECEDENCE: dict[CorrelationClass, int] = {
    CorrelationClass.UNSHADOWS_DANGEROUS_RULE: 0,
    CorrelationClass.BLOCKS_ACTIVE_TRAFFIC: 1,
    CorrelationClass.EXPANDS_EXPOSURE: 2,
    CorrelationClass.SAFE_COVERED_EQUIVALENT: 3,
    CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT: 4,
}


def higher_risk(a: CorrelationClass, b: CorrelationClass) -> CorrelationClass:
    """Return the higher-severity CorrelationClass."""
    return a if RISK_PRECEDENCE[a] <= RISK_PRECEDENCE[b] else b


class RuleChangeAssessment(BaseModel):
    """Risk classification for a single removed, added, or modified rule."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    group_id: str
    change_kind: Literal["removed", "added", "modified"]
    classification: CorrelationClass
    reasons: tuple[str, ...] = ()
    total_hits: int = 0
    matched_flows: tuple[FlowRecord, ...] = ()
    unshadowed_rule_ids: tuple[str, ...] = ()
    witnesses: tuple[PacketWitness, ...] = ()


class CorrelationReport(BaseModel):
    """Full traffic-correlation report for a policy group or set change."""

    model_config = ConfigDict(frozen=True)

    scope: str
    overall_classification: CorrelationClass
    assessments: tuple[RuleChangeAssessment, ...] = ()
    total_observed_flows: int = 0
    total_matched_hits: int = 0
    newly_allowed_witnesses: tuple[PacketWitness, ...] = ()
    newly_blocked_witnesses: tuple[PacketWitness, ...] = ()
    warnings: tuple[str, ...] = ()
