"""Pydantic v2 models for wire-level PCAP root-cause diagnostics."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DiagnosisCategory(StrEnum):
    """Deterministic wire-level fault categories."""

    POLICY_DROP = "policy_drop"
    ASYMMETRIC_RETURN = "asymmetric_return"
    PMTUD_BLACK_HOLE = "pmtud_black_hole"
    TLS_SNI_RESET = "possible_sni_reset"
    TLS_ALERT = "tls_alert"
    TLS_CERT_UNTRUSTED = "tls_cert_untrusted"
    TLS_13_ENCRYPTED_CERT = "tls_13_encrypted_cert_notice"
    DNS_TIMEOUT = "dns_timeout"
    DNS_NXDOMAIN = "dns_nxdomain"
    DNS_SERVFAIL = "dns_servfail"
    DNS_SPLIT_HORIZON = "dns_split_horizon"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TimelineEvent(BaseModel):
    """Single chronological event surfaced in the PCAP Root-Cause Timeline."""

    model_config = ConfigDict(frozen=True)

    timestamp: float
    src: str
    dst: str
    protocol: str
    summary: str
    category: str


class DiagnosisFinding(BaseModel):
    """Concrete deterministic root-cause finding backed by wire evidence."""

    model_config = ConfigDict(frozen=True)

    category: DiagnosisCategory
    severity: Severity
    title: str
    detail: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    rule_ref: str | None = None
    timestamp: float | None = None


class DiagnosticReport(BaseModel):
    """Full root-cause diagnostic report for a PCAP capture."""

    model_config = ConfigDict(frozen=True)

    pcap_path: str
    findings: tuple[DiagnosisFinding, ...] = ()
    timeline: tuple[TimelineEvent, ...] = ()
    packets_analyzed: int = 0
    skipped_non_ipv4: int = 0
    skipped_non_ip: int = 0
    warnings: tuple[str, ...] = ()
