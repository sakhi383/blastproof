"""Z3 BitVec packet-space encoder with TCP/UDP-guarded port constraints."""

from __future__ import annotations

from dataclasses import dataclass

import z3

from blastproof.engine.models import PacketWitness
from blastproof.ir.models import (
    IPV4_MAX,
    Direction,
    IPSelector,
    IPv4Interval,
    NormalizedRule,
    PortRange,
    PortSelector,
    Protocol,
)
from blastproof.ir.normalize import format_ipv4
from blastproof.ir.semantics import PROTO_ICMP, PROTO_TCP, PROTO_UDP

_PROTO_NAMES: dict[int, str] = {
    1: "icmp",
    6: "tcp",
    17: "udp",
    47: "gre",
    50: "esp",
    51: "ah",
    58: "icmpv6",
    89: "ospf",
    132: "sctp",
}


def proto_number_to_name(num: int) -> str:
    return _PROTO_NAMES.get(num, f"proto-{num}")


@dataclass(frozen=True)
class PacketVars:
    """Symbolic Z3 BitVec variables representing a single IPv4 packet."""

    src_ip: z3.BitVecRef
    dst_ip: z3.BitVecRef
    src_port: z3.BitVecRef
    dst_port: z3.BitVecRef
    proto: z3.BitVecRef
    direction: z3.BitVecRef
    is_reply: z3.BoolRef
    icmp_type: z3.BitVecRef
    icmp_code: z3.BitVecRef


def make_packet_vars(prefix: str = "pkt") -> PacketVars:
    """Allocate a fresh symbolic packet variable tuple."""
    return PacketVars(
        src_ip=z3.BitVec(f"{prefix}_src_ip", 32),
        dst_ip=z3.BitVec(f"{prefix}_dst_ip", 32),
        src_port=z3.BitVec(f"{prefix}_src_port", 16),
        dst_port=z3.BitVec(f"{prefix}_dst_port", 16),
        proto=z3.BitVec(f"{prefix}_proto", 8),
        direction=z3.BitVec(f"{prefix}_dir", 1),
        is_reply=z3.Bool(f"{prefix}_is_reply"),
        icmp_type=z3.BitVec(f"{prefix}_icmp_type", 8),
        icmp_code=z3.BitVec(f"{prefix}_icmp_code", 8),
    )


def make_solver(timeout_ms: int) -> z3.Solver:
    """Create a Z3 solver configured with an explicit per-query timeout."""
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    return solver


def direction_val(direction: Direction) -> z3.BitVecNumRef:
    return z3.BitVecVal(0 if direction is Direction.INGRESS else 1, 1)


def is_tcp_or_udp(pvars: PacketVars) -> z3.BoolRef:
    """Return Z3 predicate asserting protocol is TCP (6) or UDP (17)."""
    return z3.Or(
        pvars.proto == z3.BitVecVal(PROTO_TCP, 8),
        pvars.proto == z3.BitVecVal(PROTO_UDP, 8),
    )


def encode_ip_interval(var: z3.BitVecRef, iv: IPv4Interval) -> z3.BoolRef:
    """Encode an IPv4 interval, using a bitmask check for aligned CIDRs."""
    aligned = iv.as_cidr_if_aligned()
    if aligned is not None:
        net, mask = aligned
        if mask == 0:
            return z3.BoolVal(True)
        if mask == IPV4_MAX:
            return var == z3.BitVecVal(net, 32)
        return (var & z3.BitVecVal(mask, 32)) == z3.BitVecVal(net, 32)
    return z3.And(
        z3.UGE(var, z3.BitVecVal(iv.start, 32)),
        z3.ULE(var, z3.BitVecVal(iv.end, 32)),
    )


def encode_ip_intervals(var: z3.BitVecRef, intervals: tuple[IPv4Interval, ...]) -> z3.BoolRef:
    if not intervals:
        return z3.BoolVal(False)
    if len(intervals) == 1:
        return encode_ip_interval(var, intervals[0])
    return z3.Or(*(encode_ip_interval(var, iv) for iv in intervals))


def encode_ip_selector(var: z3.BitVecRef, selector: IPSelector) -> z3.BoolRef:
    if selector.match_any:
        return z3.BoolVal(True)
    expr = encode_ip_intervals(var, selector.intervals)
    return z3.Not(expr) if selector.negated else expr


def encode_port_range(var: z3.BitVecRef, pr: PortRange) -> z3.BoolRef:
    if pr.start == pr.end:
        return var == z3.BitVecVal(pr.start, 16)
    return z3.And(
        z3.UGE(var, z3.BitVecVal(pr.start, 16)),
        z3.ULE(var, z3.BitVecVal(pr.end, 16)),
    )


def encode_port_selector(
    pvars: PacketVars,
    var: z3.BitVecRef,
    selector: PortSelector,
    *,
    rule_proto_num: int | None,
    rule_proto_negated: bool,
) -> z3.BoolRef:
    """Encode an L4 port selector guarded so it only constrains TCP (6) and UDP (17)."""
    if selector.match_any:
        return z3.BoolVal(True)

    # Non-TCP/UDP exact protocol (e.g. ICMP): L4 ports do not exist, skip port constraint.
    if (
        rule_proto_num is not None
        and not rule_proto_negated
        and rule_proto_num not in (PROTO_TCP, PROTO_UDP)
    ):
        return z3.BoolVal(True)

    raw = (
        encode_port_range(var, selector.ranges[0])
        if len(selector.ranges) == 1
        else z3.Or(*(encode_port_range(var, pr) for pr in selector.ranges))
    )

    # Exact TCP or UDP protocol: protocol constraint is already enforced elsewhere.
    if rule_proto_num in (PROTO_TCP, PROTO_UDP) and not rule_proto_negated:
        return z3.Not(raw) if selector.negated else raw

    # Protocol is ANY (or negated, e.g. !ICMP): guard port matching to TCP/UDP only.
    tcp_udp = is_tcp_or_udp(pvars)
    if selector.negated:
        return z3.Implies(tcp_udp, z3.Not(raw))
    return z3.And(tcp_udp, raw)


def encode_protocol(pvars: PacketVars, rule: NormalizedRule) -> z3.BoolRef:
    pnum = rule.effective_protocol_number
    if pnum is None:
        return z3.BoolVal(True)
    expr = pvars.proto == z3.BitVecVal(pnum, 8)
    return z3.Not(expr) if rule.protocol_negated else expr


def encode_icmp(pvars: PacketVars, rule: NormalizedRule) -> z3.BoolRef:
    if rule.icmp_type is None:
        return z3.BoolVal(True)
    cond: z3.BoolRef = pvars.icmp_type == z3.BitVecVal(rule.icmp_type, 8)
    if rule.icmp_code is not None:
        cond = z3.And(cond, pvars.icmp_code == z3.BitVecVal(rule.icmp_code, 8))
    if rule.protocol is Protocol.ICMP and not rule.protocol_negated:
        return cond
    return z3.And(pvars.proto == z3.BitVecVal(PROTO_ICMP, 8), cond)


def encode_rule_match(
    pvars: PacketVars,
    rule: NormalizedRule,
    *,
    check_direction: bool = True,
    check_state: bool = True,
) -> z3.BoolRef:
    """Encode the full match predicate of a single NormalizedRule."""
    if not rule.enabled:
        return z3.BoolVal(False)

    clauses: list[z3.BoolRef] = []

    if check_direction:
        clauses.append(pvars.direction == direction_val(rule.direction))

    if check_state:
        if rule.conn_state.value == "new":
            clauses.append(z3.Not(pvars.is_reply))
        elif rule.conn_state.value == "established_related":
            clauses.append(pvars.is_reply)

    proto_expr = encode_protocol(pvars, rule)
    if not z3.is_true(proto_expr):
        clauses.append(proto_expr)

    src_ip_expr = encode_ip_selector(pvars.src_ip, rule.src_ip)
    if not z3.is_true(src_ip_expr):
        clauses.append(src_ip_expr)

    dst_ip_expr = encode_ip_selector(pvars.dst_ip, rule.dst_ip)
    if not z3.is_true(dst_ip_expr):
        clauses.append(dst_ip_expr)

    pnum = rule.effective_protocol_number
    src_port_expr = encode_port_selector(
        pvars,
        pvars.src_port,
        rule.src_port,
        rule_proto_num=pnum,
        rule_proto_negated=rule.protocol_negated,
    )
    if not z3.is_true(src_port_expr):
        clauses.append(src_port_expr)

    dst_port_expr = encode_port_selector(
        pvars,
        pvars.dst_port,
        rule.dst_port,
        rule_proto_num=pnum,
        rule_proto_negated=rule.protocol_negated,
    )
    if not z3.is_true(dst_port_expr):
        clauses.append(dst_port_expr)

    icmp_expr = encode_icmp(pvars, rule)
    if not z3.is_true(icmp_expr):
        clauses.append(icmp_expr)

    if not clauses:
        return z3.BoolVal(True)
    if len(clauses) == 1:
        return clauses[0]
    return z3.And(*clauses)


def _eval_bv(model: z3.ModelRef, var: z3.BitVecRef, default: int = 0) -> int:
    val = model.eval(var, model_completion=True)
    if isinstance(val, z3.BitVecNumRef):
        return int(val.as_long())
    return default


def _eval_bool(model: z3.ModelRef, var: z3.BoolRef, default: bool = False) -> bool:
    val = model.eval(var, model_completion=True)
    if z3.is_true(val):
        return True
    if z3.is_false(val):
        return False
    return default


def extract_witness(
    model: z3.ModelRef,
    pvars: PacketVars,
    *,
    before_rule_id: str | None = None,
    after_rule_id: str | None = None,
    summary: str = "",
) -> PacketWitness:
    """Materialize a concrete PacketWitness from a Z3 model."""
    src_ip_int = _eval_bv(model, pvars.src_ip)
    dst_ip_int = _eval_bv(model, pvars.dst_ip)
    proto_num = _eval_bv(model, pvars.proto)
    dir_bit = _eval_bv(model, pvars.direction)
    reply_flag = _eval_bool(model, pvars.is_reply)

    is_l4_port = proto_num in (PROTO_TCP, PROTO_UDP)
    src_port = _eval_bv(model, pvars.src_port) if is_l4_port else None
    dst_port = _eval_bv(model, pvars.dst_port) if is_l4_port else None

    is_icmp = proto_num == PROTO_ICMP
    icmp_type = _eval_bv(model, pvars.icmp_type) if is_icmp else None
    icmp_code = _eval_bv(model, pvars.icmp_code) if is_icmp else None

    return PacketWitness(
        src_ip=format_ipv4(src_ip_int),
        dst_ip=format_ipv4(dst_ip_int),
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto_number_to_name(proto_num),
        protocol_number=proto_num,
        direction=Direction.INGRESS if dir_bit == 0 else Direction.EGRESS,
        is_reply=reply_flag,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        before_rule_id=before_rule_id,
        after_rule_id=after_rule_id,
        summary=summary,
    )
