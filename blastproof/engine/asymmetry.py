"""Return-path asymmetry checker (outbound, inbound, ICMP Echo 8/0, and PMTUD 3/4).

Uses a single reused Z3 solver with ``push()``/``pop()`` and sound
``(direction, protocol)`` rule slicing (always retaining ``protocol=ANY`` and
``protocol_negated=True`` rules) to eliminate redundant AST re-encoding.
"""

from __future__ import annotations

import time

import z3

from blastproof.engine.encoder import (
    PacketVars,
    direction_val,
    extract_witness,
    is_tcp_or_udp,
    make_packet_vars,
    make_solver,
)
from blastproof.engine.models import (
    AsymmetryFinding,
    AsymmetryKind,
    AsymmetryResult,
    EngineConfig,
)
from blastproof.engine.semantics_z3 import encode_group
from blastproof.ir.models import Direction, PolicyGroup, PolicyPath, PolicySet
from blastproof.ir.semantics import (
    ICMP_DEST_UNREACHABLE,
    ICMP_ECHO_REPLY,
    ICMP_ECHO_REQUEST,
    ICMP_FRAG_NEEDED_CODE,
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    reverse_direction,
)

_TCP_UDP_PROTOS = frozenset({PROTO_TCP, PROTO_UDP})
_TCP_ONLY_PROTOS = frozenset({PROTO_TCP})
_ICMP_ONLY_PROTOS = frozenset({PROTO_ICMP})


def _slice_group(
    group: PolicyGroup,
    *,
    direction: Direction,
    allowed_protos: frozenset[int],
    icmp_type: int | None = None,
    icmp_code: int | None = None,
) -> PolicyGroup:
    """Conservatively keep only rules that can match (direction, protocol[, icmp]).

    Always preserves ``protocol=ANY`` and ``protocol_negated=True`` rules so
    evaluation semantics over the target packet slice remain 100% identical.
    """
    kept = []
    for rule in group.ordered_rules:
        if rule.direction is not direction:
            continue
        pnum = rule.effective_protocol_number
        if pnum is not None and not rule.protocol_negated:
            if pnum not in allowed_protos:
                continue
            if (
                pnum == PROTO_ICMP
                and icmp_type is not None
                and rule.icmp_type is not None
                and rule.icmp_type != icmp_type
            ):
                continue
            if (
                pnum == PROTO_ICMP
                and icmp_code is not None
                and rule.icmp_code is not None
                and rule.icmp_code != icmp_code
            ):
                continue
        kept.append(rule)
    return group.model_copy(update={"rules": tuple(kept)})


def _reverse_l4_vars(fwd: PacketVars, rev_dir: Direction) -> PacketVars:
    """Swap src/dst IPs and TCP/UDP ports for the return packet."""
    return PacketVars(
        src_ip=fwd.dst_ip,
        dst_ip=fwd.src_ip,
        src_port=fwd.dst_port,
        dst_port=fwd.src_port,
        proto=fwd.proto,
        direction=direction_val(rev_dir),
        is_reply=z3.BoolVal(True),
        icmp_type=fwd.icmp_type,
        icmp_code=fwd.icmp_code,
    )


def _reverse_icmp_vars(
    fwd: PacketVars,
    rev_dir: Direction,
    *,
    reply_type: int,
    reply_code: int,
) -> PacketVars:
    """Swap src/dst IPs for ICMP return packet (NO port swapping)."""
    return PacketVars(
        src_ip=fwd.dst_ip,
        dst_ip=fwd.src_ip,
        src_port=z3.BitVecVal(0, 16),
        dst_port=z3.BitVecVal(0, 16),
        proto=z3.BitVecVal(PROTO_ICMP, 8),
        direction=direction_val(rev_dir),
        is_reply=z3.BoolVal(True),
        icmp_type=z3.BitVecVal(reply_type, 8),
        icmp_code=z3.BitVecVal(reply_code, 8),
    )


def _encode_layer_pair(
    groups: tuple[PolicyGroup, ...],
    fwd_pvars: PacketVars,
    rev_pvars: PacketVars,
    *,
    fwd_dir: Direction,
    rev_dir: Direction,
    fwd_protos: frozenset[int],
    rev_protos: frozenset[int],
    fwd_icmp_type: int | None = None,
    fwd_icmp_code: int | None = None,
    rev_icmp_type: int | None = None,
    rev_icmp_code: int | None = None,
    ns: str,
) -> tuple[z3.BoolRef, z3.BoolRef, list[z3.BoolRef]]:
    """Encode sliced forward-allow and return-allow across a sequence of policy groups.

    Stateful groups automatically permit established/related return traffic when
    forward traffic is permitted; stateless groups strictly evaluate `rev_pvars`.
    """
    aux: list[z3.BoolRef] = []
    fwd_terms: list[z3.BoolRef] = []
    rev_terms: list[z3.BoolRef] = []

    for idx, grp in enumerate(groups):
        f_grp = _slice_group(
            grp,
            direction=fwd_dir,
            allowed_protos=fwd_protos,
            icmp_type=fwd_icmp_type,
            icmp_code=fwd_icmp_code,
        )
        f_enc = encode_group(
            f_grp, fwd_pvars, ns=f"{ns}_f_{idx}", check_direction=True, check_state=True
        )
        aux.extend(f_enc.aux_constraints)
        fwd_terms.append(f_enc.allow_expr)

        if grp.stateful:
            rev_terms.append(f_enc.allow_expr)
        else:
            r_grp = _slice_group(
                grp,
                direction=rev_dir,
                allowed_protos=rev_protos,
                icmp_type=rev_icmp_type,
                icmp_code=rev_icmp_code,
            )
            r_enc = encode_group(
                r_grp, rev_pvars, ns=f"{ns}_r_{idx}", check_direction=True, check_state=True
            )
            aux.extend(r_enc.aux_constraints)
            rev_terms.append(r_enc.allow_expr)

    fwd_all = z3.And(*fwd_terms) if len(fwd_terms) > 1 else fwd_terms[0]
    rev_all = z3.And(*rev_terms) if len(rev_terms) > 1 else rev_terms[0]
    return fwd_all, rev_all, aux


def _check_tcp_udp_direction(
    solver: z3.Solver,
    groups: tuple[PolicyGroup, ...],
    *,
    fwd_dir: Direction,
    kind: AsymmetryKind,
    scope: str,
    cfg: EngineConfig,
    remaining_budget: int,
) -> tuple[list[AsymmetryFinding], bool, int]:
    if remaining_budget <= 0:
        return [], True, 0

    rev_dir = reverse_direction(fwd_dir)
    fwd = make_packet_vars(f"asym_{kind.value}")
    rev = _reverse_l4_vars(fwd, rev_dir)

    fwd_all, rev_all, aux = _encode_layer_pair(
        groups,
        fwd,
        rev,
        fwd_dir=fwd_dir,
        rev_dir=rev_dir,
        fwd_protos=_TCP_UDP_PROTOS,
        rev_protos=_TCP_UDP_PROTOS,
        ns=f"asym_{kind.value}",
    )

    findings: list[AsymmetryFinding] = []
    truncated = False
    unknowns = 0
    cap = min(cfg.max_witnesses_per_pair, remaining_budget)

    solver.push()
    try:
        solver.add(*aux)
        solver.add(fwd.direction == direction_val(fwd_dir))
        solver.add(z3.Not(fwd.is_reply))
        solver.add(is_tcp_or_udp(fwd))

        ephem_lo, ephem_hi = cfg.ephemeral_port_range
        solver.add(z3.UGE(fwd.src_port, z3.BitVecVal(ephem_lo, 16)))
        solver.add(z3.ULE(fwd.src_port, z3.BitVecVal(ephem_hi, 16)))
        solver.add(z3.And(fwd_all, z3.Not(rev_all)))

        while True:
            if len(findings) >= cap:
                chk = solver.check()
                if chk == z3.unknown:
                    unknowns += 1
                elif chk == z3.sat:
                    truncated = True
                break

            status = solver.check()
            if status == z3.unsat:
                break
            if status == z3.unknown:
                unknowns += 1
                break

            model = solver.model()
            fwd_w = extract_witness(model, fwd, summary=f"{kind.value} forward allowed")
            rev_w = extract_witness(model, rev, summary=f"{kind.value} return blocked")
            findings.append(
                AsymmetryFinding(
                    kind=kind,
                    scope=scope,
                    description=(
                        f"{kind.value}: {fwd_w.format_short()} is allowed, "
                        f"but return {rev_w.format_short()} is blocked on stateless path"
                    ),
                    forward_witness=fwd_w,
                    blocked_return_witness=rev_w,
                )
            )

            if fwd_w.dst_port is not None:
                solver.add(
                    z3.Not(
                        z3.And(
                            fwd.proto == z3.BitVecVal(fwd_w.protocol_number, 8),
                            fwd.dst_port == z3.BitVecVal(fwd_w.dst_port, 16),
                        )
                    )
                )
            else:
                solver.add(fwd.proto != z3.BitVecVal(fwd_w.protocol_number, 8))
    finally:
        solver.pop()

    return findings, truncated, unknowns


def _check_icmp_echo(
    solver: z3.Solver,
    groups: tuple[PolicyGroup, ...],
    *,
    fwd_dir: Direction,
    scope: str,
    remaining_budget: int,
) -> tuple[AsymmetryFinding | None, bool, int]:
    if remaining_budget <= 0:
        return None, True, 0

    rev_dir = reverse_direction(fwd_dir)
    fwd = make_packet_vars(f"echo_{fwd_dir.value}")
    rev = _reverse_icmp_vars(fwd, rev_dir, reply_type=ICMP_ECHO_REPLY, reply_code=0)

    fwd_all, rev_all, aux = _encode_layer_pair(
        groups,
        fwd,
        rev,
        fwd_dir=fwd_dir,
        rev_dir=rev_dir,
        fwd_protos=_ICMP_ONLY_PROTOS,
        rev_protos=_ICMP_ONLY_PROTOS,
        fwd_icmp_type=ICMP_ECHO_REQUEST,
        fwd_icmp_code=0,
        rev_icmp_type=ICMP_ECHO_REPLY,
        rev_icmp_code=0,
        ns=f"echo_{fwd_dir.value}",
    )

    solver.push()
    try:
        solver.add(*aux)
        solver.add(fwd.direction == direction_val(fwd_dir))
        solver.add(z3.Not(fwd.is_reply))
        solver.add(fwd.proto == z3.BitVecVal(PROTO_ICMP, 8))
        solver.add(fwd.icmp_type == z3.BitVecVal(ICMP_ECHO_REQUEST, 8))
        solver.add(fwd.icmp_code == z3.BitVecVal(0, 8))
        solver.add(z3.And(fwd_all, z3.Not(rev_all)))

        status = solver.check()
        if status == z3.unknown:
            return None, False, 1
        if status == z3.unsat:
            return None, False, 0

        model = solver.model()
        fwd_w = extract_witness(model, fwd, summary=f"ICMP Echo Request ({fwd_dir.value}) allowed")
        rev_w = extract_witness(model, rev, summary=f"ICMP Echo Reply ({rev_dir.value}) blocked")
        finding = AsymmetryFinding(
            kind=AsymmetryKind.ICMP_ECHO,
            scope=scope,
            description=(
                f"ICMP Echo asymmetry ({fwd_dir.value}): Echo Request (8/0) {fwd_w.src_ip} -> "
                f"{fwd_w.dst_ip} allowed, but Echo Reply (0/0) {rev_w.src_ip} -> {rev_w.dst_ip} blocked"
            ),
            forward_witness=fwd_w,
            blocked_return_witness=rev_w,
        )
        return finding, False, 0
    finally:
        solver.pop()


def _check_icmp_pmtud(
    solver: z3.Solver,
    groups: tuple[PolicyGroup, ...],
    *,
    fwd_dir: Direction,
    scope: str,
    remaining_budget: int,
) -> tuple[AsymmetryFinding | None, bool, int]:
    """Check whether allowed TCP flows lack ICMP Frag Needed (Type 3, Code 4) return path."""
    if remaining_budget <= 0:
        return None, True, 0

    rev_dir = reverse_direction(fwd_dir)
    fwd = make_packet_vars(f"pmtud_{fwd_dir.value}")
    rev = _reverse_icmp_vars(
        fwd,
        rev_dir,
        reply_type=ICMP_DEST_UNREACHABLE,
        reply_code=ICMP_FRAG_NEEDED_CODE,
    )

    fwd_all, rev_all, aux = _encode_layer_pair(
        groups,
        fwd,
        rev,
        fwd_dir=fwd_dir,
        rev_dir=rev_dir,
        fwd_protos=_TCP_ONLY_PROTOS,
        rev_protos=_ICMP_ONLY_PROTOS,
        rev_icmp_type=ICMP_DEST_UNREACHABLE,
        rev_icmp_code=ICMP_FRAG_NEEDED_CODE,
        ns=f"pmtud_{fwd_dir.value}",
    )

    solver.push()
    try:
        solver.add(*aux)
        solver.add(fwd.direction == direction_val(fwd_dir))
        solver.add(z3.Not(fwd.is_reply))
        solver.add(fwd.proto == z3.BitVecVal(PROTO_TCP, 8))
        solver.add(z3.And(fwd_all, z3.Not(rev_all)))

        status = solver.check()
        if status == z3.unknown:
            return None, False, 1
        if status == z3.unsat:
            return None, False, 0

        model = solver.model()
        fwd_w = extract_witness(model, fwd, summary=f"TCP ({fwd_dir.value}) allowed")
        rev_w = extract_witness(
            model,
            rev,
            summary=f"ICMP Frag Needed 3/4 ({rev_dir.value}) blocked (PMTUD black hole risk)",
        )
        finding = AsymmetryFinding(
            kind=AsymmetryKind.ICMP_PMTUD,
            scope=scope,
            description=(
                f"PMTUD black-hole risk ({fwd_dir.value}): TCP {fwd_w.format_short()} allowed, "
                f"but ICMP Type 3 Code 4 from {rev_w.src_ip} -> {rev_w.dst_ip} is blocked on {rev_dir.value}"
            ),
            forward_witness=fwd_w,
            blocked_return_witness=rev_w,
        )
        return finding, False, 0
    finally:
        solver.pop()


def _run_asymmetry_checks(
    groups: tuple[PolicyGroup, ...],
    *,
    scope: str,
    config: EngineConfig | None,
) -> AsymmetryResult:
    cfg = config or EngineConfig()
    start = time.perf_counter()

    # If every layer in the path is stateful, conntrack permits all valid return traffic.
    if all(g.stateful for g in groups):
        return AsymmetryResult(
            scope=scope,
            findings=(),
            truncated=False,
            unknown_queries=0,
            solve_time_ms=round((time.perf_counter() - start) * 1000.0, 3),
        )

    solver = make_solver(cfg.timeout_ms)
    findings: list[AsymmetryFinding] = []
    truncated = False
    unknowns = 0

    # 1. Outbound-initiated TCP/UDP asymmetry
    f_out, t_out, u_out = _check_tcp_udp_direction(
        solver,
        groups,
        fwd_dir=Direction.EGRESS,
        kind=AsymmetryKind.OUTBOUND_INITIATED,
        scope=scope,
        cfg=cfg,
        remaining_budget=cfg.total_witness_cap - len(findings),
    )
    findings.extend(f_out)
    truncated = truncated or t_out
    unknowns += u_out

    # 2. Inbound-initiated TCP/UDP asymmetry
    f_in, t_in, u_in = _check_tcp_udp_direction(
        solver,
        groups,
        fwd_dir=Direction.INGRESS,
        kind=AsymmetryKind.INBOUND_INITIATED,
        scope=scope,
        cfg=cfg,
        remaining_budget=cfg.total_witness_cap - len(findings),
    )
    findings.extend(f_in)
    truncated = truncated or t_in
    unknowns += u_in

    # 3. ICMP Echo Request (8/0) -> Echo Reply (0/0) for both directions
    for fwd_dir in (Direction.EGRESS, Direction.INGRESS):
        f_echo, t_echo, u_echo = _check_icmp_echo(
            solver,
            groups,
            fwd_dir=fwd_dir,
            scope=scope,
            remaining_budget=cfg.total_witness_cap - len(findings),
        )
        if f_echo is not None:
            findings.append(f_echo)
        truncated = truncated or t_echo
        unknowns += u_echo

    # 4. ICMP PMTUD (Type 3 Code 4) return path for allowed TCP flows
    for fwd_dir in (Direction.EGRESS, Direction.INGRESS):
        f_pmtud, t_pmtud, u_pmtud = _check_icmp_pmtud(
            solver,
            groups,
            fwd_dir=fwd_dir,
            scope=scope,
            remaining_budget=cfg.total_witness_cap - len(findings),
        )
        if f_pmtud is not None:
            findings.append(f_pmtud)
        truncated = truncated or t_pmtud
        unknowns += u_pmtud

    return AsymmetryResult(
        scope=scope,
        findings=tuple(findings),
        truncated=truncated,
        unknown_queries=unknowns,
        solve_time_ms=round((time.perf_counter() - start) * 1000.0, 3),
    )


def check_asymmetry(
    group: PolicyGroup,
    config: EngineConfig | None = None,
) -> AsymmetryResult:
    """Check a single PolicyGroup for outbound, inbound, ICMP Echo, and PMTUD asymmetry."""
    return _run_asymmetry_checks((group,), scope=group.id, config=config)


def check_path_asymmetry(
    policy_set: PolicySet,
    path: PolicyPath,
    config: EngineConfig | None = None,
) -> AsymmetryResult:
    """Check an ordered multi-layer PolicyPath for return-path asymmetry."""
    groups = tuple(policy_set.get_group(gid) for gid in path.all_group_ids)
    return _run_asymmetry_checks(groups, scope=f"path:{path.id}", config=config)
