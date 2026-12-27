"""Pydantic v2 schema for BlastProof's normalized packet-space IR."""

from __future__ import annotations

import ipaddress
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

IPV4_MIN = 0
IPV4_MAX = 0xFFFFFFFF
PORT_MIN = 0
PORT_MAX = 65535


class EvaluationMode(StrEnum):
    """Rule evaluation semantics for a PolicyGroup."""

    FIRST_MATCH_WINS = "first_match_wins"
    UNION_OF_ALLOWS = "union_of_allows_implicit_deny"


class Direction(StrEnum):
    """Packet flow direction relative to the protected resource."""

    INGRESS = "ingress"
    EGRESS = "egress"


class Action(StrEnum):
    """Terminal decision for a rule or group default."""

    ALLOW = "allow"
    DENY = "deny"


class Protocol(StrEnum):
    """Canonical L4 protocol selector."""

    ANY = "any"
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"

    @property
    def number(self) -> int | None:
        if self is Protocol.TCP:
            return 6
        if self is Protocol.UDP:
            return 17
        if self is Protocol.ICMP:
            return 1
        return None


class ConnectionState(StrEnum):
    """Connection-tracking state requirement (for conntrack-aware rules)."""

    ANY = "any"
    NEW = "new"
    ESTABLISHED_RELATED = "established_related"


class IPv4Interval(BaseModel):
    """Canonical inclusive IPv4 address interval [start, end] as uint32."""

    model_config = ConfigDict(frozen=True)

    start: int = Field(ge=IPV4_MIN, le=IPV4_MAX)
    end: int = Field(ge=IPV4_MIN, le=IPV4_MAX)

    @model_validator(mode="after")
    def _validate_bounds(self) -> IPv4Interval:
        if self.start > self.end:
            raise ValueError(f"IPv4Interval start ({self.start}) must be <= end ({self.end})")
        return self

    @classmethod
    def from_cidr(cls, cidr: str) -> IPv4Interval:
        net = ipaddress.IPv4Network(cidr, strict=False)
        return cls(start=int(net.network_address), end=int(net.broadcast_address))

    @classmethod
    def any(cls) -> IPv4Interval:
        return cls(start=IPV4_MIN, end=IPV4_MAX)

    def as_cidr_if_aligned(self) -> tuple[int, int] | None:
        """Return (network_int, mask_int) if this interval is an exact CIDR block."""
        span = self.end - self.start + 1
        if span <= 0 or (span & (span - 1)) != 0:
            return None
        if (self.start & (span - 1)) != 0:
            return None
        mask = IPV4_MAX ^ (span - 1)
        return (self.start, mask)

    def to_cidrs(self) -> list[str]:
        start_addr = ipaddress.IPv4Address(self.start)
        end_addr = ipaddress.IPv4Address(self.end)
        return [str(net) for net in ipaddress.summarize_address_range(start_addr, end_addr)]

    def contains_ip(self, ip: int) -> bool:
        return self.start <= ip <= self.end

    def overlaps(self, other: IPv4Interval) -> bool:
        return self.start <= other.end and other.start <= self.end

    def __str__(self) -> str:
        cidrs = self.to_cidrs()
        if len(cidrs) == 1:
            return cidrs[0]
        return f"{ipaddress.IPv4Address(self.start)}-{ipaddress.IPv4Address(self.end)}"


class IPSelector(BaseModel):
    """Set of IPv4 intervals with optional negation or wildcard ANY."""

    model_config = ConfigDict(frozen=True)

    intervals: tuple[IPv4Interval, ...] = ()
    negated: bool = False
    match_any: bool = False

    @model_validator(mode="after")
    def _validate_selector(self) -> IPSelector:
        if self.negated and self.match_any:
            raise ValueError("IPSelector cannot have both negated=True and match_any=True")
        if not self.match_any and len(self.intervals) == 0:
            raise ValueError("IPSelector must specify at least one interval when match_any=False")
        return self

    @classmethod
    def any(cls) -> IPSelector:
        return cls(intervals=(), negated=False, match_any=True)


class PortRange(BaseModel):
    """Canonical inclusive L4 port range [start, end]."""

    model_config = ConfigDict(frozen=True)

    start: int = Field(ge=PORT_MIN, le=PORT_MAX)
    end: int = Field(ge=PORT_MIN, le=PORT_MAX)

    @model_validator(mode="after")
    def _validate_bounds(self) -> PortRange:
        if self.start > self.end:
            raise ValueError(f"PortRange start ({self.start}) must be <= end ({self.end})")
        return self

    def contains(self, port: int) -> bool:
        return self.start <= port <= self.end

    def overlaps(self, other: PortRange) -> bool:
        return self.start <= other.end and other.start <= self.end

    def __str__(self) -> str:
        if self.start == self.end:
            return str(self.start)
        return f"{self.start}-{self.end}"


class PortSelector(BaseModel):
    """Set of L4 port ranges with optional negation or wildcard ANY."""

    model_config = ConfigDict(frozen=True)

    ranges: tuple[PortRange, ...] = ()
    negated: bool = False
    match_any: bool = False

    @model_validator(mode="after")
    def _validate_selector(self) -> PortSelector:
        if self.negated and self.match_any:
            raise ValueError("PortSelector cannot have both negated=True and match_any=True")
        if not self.match_any and len(self.ranges) == 0:
            raise ValueError("PortSelector must specify at least one port range when match_any=False")
        return self

    @classmethod
    def any(cls) -> PortSelector:
        return cls(ranges=(), negated=False, match_any=True)


class ZoneSelector(BaseModel):
    """Logical scope for SGs, NACLs, K8s pods/namespaces, chains, or interfaces."""

    model_config = ConfigDict(frozen=True)

    kind: Literal["global", "subnet", "security_group", "k8s_pod", "interface", "chain"]
    id: str = Field(min_length=1)
    resolved_cidrs: tuple[IPv4Interval, ...] = ()
    labels: dict[str, str] = Field(default_factory=dict)


class SourceRef(BaseModel):
    """Provenance pointing back to the original vendor policy line or resource."""

    model_config = ConfigDict(frozen=True)

    file: str
    line: int | None = Field(default=None, ge=1)
    rule_id: str | None = None
    parser: Literal["iptables", "nftables", "terraform", "kubernetes", "synthetic"]
    raw: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedRule(BaseModel):
    """Single normalized firewall/network-policy rule in packet-space IR."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    order: int = Field(ge=0)
    priority: int = 0
    direction: Direction
    action: Action
    stateful: bool = False
    conn_state: ConnectionState = ConnectionState.ANY

    src_ip: IPSelector = Field(default_factory=IPSelector.any)
    dst_ip: IPSelector = Field(default_factory=IPSelector.any)
    src_port: PortSelector = Field(default_factory=PortSelector.any)
    dst_port: PortSelector = Field(default_factory=PortSelector.any)
    protocol: Protocol = Protocol.ANY
    protocol_number: int | None = Field(default=None, ge=0, le=255)
    protocol_negated: bool = False

    src_zone: ZoneSelector | None = None
    dst_zone: ZoneSelector | None = None
    target_zone: ZoneSelector | None = None

    icmp_type: int | None = Field(default=None, ge=0, le=255)
    icmp_code: int | None = Field(default=None, ge=0, le=255)
    tcp_flags_required: tuple[str, ...] = ()
    enabled: bool = True

    source_ref: SourceRef

    @model_validator(mode="after")
    def _validate_protocol_and_icmp(self) -> NormalizedRule:
        if self.protocol_number is not None and self.protocol is not Protocol.ANY:
            expected = self.protocol.number
            if expected is not None and self.protocol_number != expected:
                raise ValueError(
                    f"protocol_number ({self.protocol_number}) conflicts with protocol={self.protocol.value}"
                )
        if self.protocol_negated and self.protocol is Protocol.ANY and self.protocol_number is None:
            raise ValueError("Cannot set protocol_negated=True when protocol is ANY and protocol_number is None")
        if self.icmp_code is not None and self.icmp_type is None:
            raise ValueError("icmp_code requires icmp_type to be set")
        if (self.icmp_type is not None or self.icmp_code is not None) and self.protocol not in (
            Protocol.ICMP,
            Protocol.ANY,
        ):
            raise ValueError("icmp_type/icmp_code are only valid for ICMP or ANY protocol rules")
        return self

    @property
    def effective_protocol_number(self) -> int | None:
        if self.protocol_number is not None:
            return self.protocol_number
        return self.protocol.number


class PolicyGroup(BaseModel):
    """Atomic evaluation unit sharing one EvaluationMode and default action."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    evaluation_mode: EvaluationMode
    default_action: Action = Action.DENY
    stateful: bool = False
    direction: Direction | None = None
    isolated_cidrs: tuple[IPv4Interval, ...] = ()
    rules: tuple[NormalizedRule, ...] = ()

    @model_validator(mode="after")
    def _validate_group(self) -> PolicyGroup:
        seen_ids: set[str] = set()
        for rule in self.rules:
            if rule.id in seen_ids:
                raise ValueError(f"Duplicate rule id '{rule.id}' in PolicyGroup '{self.id}'")
            seen_ids.add(rule.id)

        if self.evaluation_mode is EvaluationMode.UNION_OF_ALLOWS:
            if self.default_action is not Action.DENY:
                raise ValueError(
                    f"PolicyGroup '{self.id}' in UNION_OF_ALLOWS mode must have default_action=DENY"
                )
            for rule in self.rules:
                if rule.action is Action.DENY:
                    raise ValueError(
                        f"PolicyGroup '{self.id}' in UNION_OF_ALLOWS mode cannot contain DENY rule '{rule.id}'"
                    )
        return self

    @property
    def ordered_rules(self) -> tuple[NormalizedRule, ...]:
        """Return enabled rules in deterministic ascending (priority, order) order."""
        return tuple(sorted((r for r in self.rules if r.enabled), key=lambda r: (r.priority, r.order)))


class PolicyPath(BaseModel):
    """Ordered multi-layer evaluation path across policy groups (e.g. NACL -> SG -> iptables).

    When ``dual_endpoint`` is True (e.g. Kubernetes pod-to-pod), traffic must satisfy
    all ``src_group_ids`` (typically egress), all ``group_ids`` (shared/transit layers),
    and all ``dst_group_ids`` (typically ingress).
    """

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    group_ids: tuple[str, ...] = ()
    src_group_ids: tuple[str, ...] = ()
    dst_group_ids: tuple[str, ...] = ()
    dual_endpoint: bool = False
    description: str = ""

    @model_validator(mode="after")
    def _validate_path(self) -> PolicyPath:
        if not self.group_ids and not self.src_group_ids and not self.dst_group_ids:
            raise ValueError(f"PolicyPath '{self.id}' must reference at least one PolicyGroup")
        if self.dual_endpoint and (not self.src_group_ids or not self.dst_group_ids):
            raise ValueError(
                f"PolicyPath '{self.id}' with dual_endpoint=True must set both src_group_ids and dst_group_ids"
            )
        return self

    @property
    def all_group_ids(self) -> tuple[str, ...]:
        """Return all referenced group IDs preserving order (deduplicated)."""
        ordered: list[str] = []
        for gid in (*self.src_group_ids, *self.group_ids, *self.dst_group_ids):
            if gid not in ordered:
                ordered.append(gid)
        return tuple(ordered)


class PolicySet(BaseModel):
    """Top-level normalized policy snapshot passed to the Z3 verification engine."""

    model_config = ConfigDict(frozen=True)

    schema_version: str = "1.0.0"
    name: str = Field(min_length=1)
    groups: tuple[PolicyGroup, ...] = ()
    paths: tuple[PolicyPath, ...] = ()
    inventory: dict[str, ZoneSelector] = Field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _validate_references(self) -> PolicySet:
        group_ids: set[str] = set()
        for group in self.groups:
            if group.id in group_ids:
                raise ValueError(f"Duplicate PolicyGroup id '{group.id}' in PolicySet '{self.name}'")
            group_ids.add(group.id)

        path_ids: set[str] = set()
        for path in self.paths:
            if path.id in path_ids:
                raise ValueError(f"Duplicate PolicyPath id '{path.id}' in PolicySet '{self.name}'")
            path_ids.add(path.id)
            for gid in path.all_group_ids:
                if gid not in group_ids:
                    raise ValueError(
                        f"PolicyPath '{path.id}' references unknown PolicyGroup '{gid}'"
                    )
        return self

    def get_group(self, group_id: str) -> PolicyGroup:
        for group in self.groups:
            if group.id == group_id:
                return group
        raise KeyError(f"PolicyGroup '{group_id}' not found in PolicySet '{self.name}'")

    def get_path(self, path_id: str) -> PolicyPath:
        for path in self.paths:
            if path.id == path_id:
                return path
        raise KeyError(f"PolicyPath '{path_id}' not found in PolicySet '{self.name}'")
