"""Pydantic v2 configuration and result models for the Z3 verification engine."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator

from blastproof.ir.models import Action, Direction, Protocol
from blastproof.ir.semantics import DEFAULT_EPHEMERAL_RANGE


class EngineConfig(BaseModel):
    """Solver resource limits and evaluation parameters."""

    model_config = ConfigDict(frozen=True)

    timeout_ms: int = Field(default=5000, ge=50, le=300_000)
    max_witnesses_per_pair: int = Field(default=8, ge=1, le=256)
    total_witness_cap: int = Field(default=128, ge=1, le=4096)
    ephemeral_port_range: tuple[int, int] = DEFAULT_EPHEMERAL_RANGE
    check_unshadow_traps: bool = True

    @model_validator(mode="after")
    def _validate_ephemeral_range(self) -> EngineConfig:
        lo, hi = self.ephemeral_port_range
        if not (0 <= lo <= hi <= 65535):
            raise ValueError(f"Invalid ephemeral_port_range: {self.ephemeral_port_range}")
        return self


class PacketWitness(BaseModel):
    """Concrete counterexample packet produced by a Z3 satisfying model."""

    model_config = ConfigDict(frozen=True)

    src_ip: str
    dst_ip: str
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str
    protocol_number: int = Field(ge=0, le=255)
    direction: Direction
    is_reply: bool = False
    icmp_type: int | None = None
    icmp_code: int | None = None
    before_rule_id: str | None = None
    after_rule_id: str | None = None
    summary: str = ""

    def format_short(self) -> str:
        if self.protocol_number == 1:
            icmp = (
                f"type={self.icmp_type}/code={self.icmp_code}"
                if self.icmp_type is not None
                else "icmp"
            )
            return f"{self.protocol.upper()} {self.src_ip} -> {self.dst_ip} ({icmp}, {self.direction.value})"
        src = f"{self.src_ip}:{self.src_port}" if self.src_port is not None else self.src_ip
        dst = f"{self.dst_ip}:{self.dst_port}" if self.dst_port is not None else self.dst_ip
        return f"{self.protocol.upper()} {src} -> {dst} ({self.direction.value})"


class DiffResult(BaseModel):
    """Result of proving semantic differences between two policy snapshots."""

    model_config = ConfigDict(frozen=True)

    scope: str
    newly_allowed: tuple[PacketWitness, ...] = ()
    newly_blocked: tuple[PacketWitness, ...] = ()
    truncated: bool = False
    unknown_queries: int = 0
    solve_time_ms: float = 0.0
    stats: dict[str, int] = Field(default_factory=dict)

    @property
    def is_equivalent(self) -> bool:
        return (
            not self.newly_allowed
            and not self.newly_blocked
            and self.unknown_queries == 0
            and not self.truncated
        )


class RuleAuditStatus(StrEnum):
    """Classification of an individual rule within a PolicyGroup."""

    ACTIVE = "active"
    SHADOWED = "shadowed"
    PARTIALLY_SHADOWED = "partially_shadowed"
    REDUNDANT = "redundant"
    DISABLED = "disabled"


class UnshadowTrap(BaseModel):
    """Concrete proof that deleting one rule exposes a lower rule with opposite action."""

    model_config = ConfigDict(frozen=True)

    removed_rule_id: str
    exposed_rule_id: str
    removed_action: Action
    exposed_action: Action
    witness: PacketWitness


class RuleAuditEntry(BaseModel):
    """Per-rule audit verdict backed by Z3."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    order: int
    priority: int
    action: Action
    status: RuleAuditStatus
    shadowed_by: tuple[str, ...] = ()
    unshadow_traps: tuple[UnshadowTrap, ...] = ()
    witness: PacketWitness | None = None
    unknown: bool = False


class AuditResult(BaseModel):
    """Full Z3 audit report for a PolicyGroup."""

    model_config = ConfigDict(frozen=True)

    group_id: str
    group_name: str
    evaluation_mode: str
    entries: tuple[RuleAuditEntry, ...] = ()
    truncated: bool = False
    unknown_queries: int = 0
    solve_time_ms: float = 0.0

    @property
    def shadowed_rules(self) -> tuple[RuleAuditEntry, ...]:
        return tuple(e for e in self.entries if e.status is RuleAuditStatus.SHADOWED)

    @property
    def partially_shadowed_rules(self) -> tuple[RuleAuditEntry, ...]:
        return tuple(e for e in self.entries if e.status is RuleAuditStatus.PARTIALLY_SHADOWED)

    @property
    def redundant_rules(self) -> tuple[RuleAuditEntry, ...]:
        return tuple(e for e in self.entries if e.status is RuleAuditStatus.REDUNDANT)

    @property
    def unshadow_traps(self) -> tuple[UnshadowTrap, ...]:
        return tuple(trap for entry in self.entries for trap in entry.unshadow_traps)


class AsymmetryKind(StrEnum):
    """Type of stateful/stateless return-path asymmetry."""

    OUTBOUND_INITIATED = "outbound_initiated"
    INBOUND_INITIATED = "inbound_initiated"
    ICMP_ECHO = "icmp_echo"
    ICMP_PMTUD = "icmp_pmtud"


class AsymmetryFinding(BaseModel):
    """Proof of a forward-allowed flow whose return packet is blocked."""

    model_config = ConfigDict(frozen=True)

    kind: AsymmetryKind
    scope: str
    description: str
    forward_witness: PacketWitness
    blocked_return_witness: PacketWitness


class AsymmetryResult(BaseModel):
    """Aggregated asymmetry check results."""

    model_config = ConfigDict(frozen=True)

    scope: str
    findings: tuple[AsymmetryFinding, ...] = ()
    truncated: bool = False
    unknown_queries: int = 0
    solve_time_ms: float = 0.0


class InvariantKind(StrEnum):
    """Invariant polarity."""

    MUST_BLOCK = "must_block"
    MUST_ALLOW = "must_allow"


class InvariantSpec(BaseModel):
    """Declarative reachability invariant verified by Z3."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    description: str = ""
    kind: InvariantKind
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: str | int | None = None
    dst_port: str | int | None = None
    protocol: Protocol = Protocol.ANY
    direction: Direction | None = None
    icmp_type: int | None = Field(default=None, ge=0, le=255)
    icmp_code: int | None = Field(default=None, ge=0, le=255)
    target_group_id: str | None = None
    target_path_id: str | None = None

    @model_validator(mode="after")
    def _validate_target(self) -> InvariantSpec:
        if not self.target_group_id and not self.target_path_id:
            raise ValueError(
                f"Invariant '{self.id}' must specify either target_group_id or target_path_id"
            )
        if self.target_group_id and self.target_path_id:
            raise ValueError(
                f"Invariant '{self.id}' cannot specify both target_group_id and target_path_id"
            )
        if self.icmp_code is not None and self.icmp_type is None:
            raise ValueError(f"Invariant '{self.id}': icmp_code requires icmp_type")
        return self


class InvariantSet(BaseModel):
    """Collection of invariants loaded from YAML."""

    model_config = ConfigDict(frozen=True)

    version: str = "1.0"
    invariants: tuple[InvariantSpec, ...] = ()


class InvariantResult(BaseModel):
    """Verification outcome for a single invariant."""

    model_config = ConfigDict(frozen=True)

    invariant_id: str
    description: str
    kind: InvariantKind
    target: str
    passed: bool
    unknown: bool = False
    violation_witness: PacketWitness | None = None
    solve_time_ms: float = 0.0


class InvariantReport(BaseModel):
    """Aggregated invariant verification report."""

    model_config = ConfigDict(frozen=True)

    results: tuple[InvariantResult, ...] = ()
    truncated: bool = False
    unknown_queries: int = 0
    solve_time_ms: float = 0.0

    @property
    def all_passed(self) -> bool:
        return all(r.passed for r in self.results) and self.unknown_queries == 0
