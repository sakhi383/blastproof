"""Declarative security & reachability invariants verified by Z3."""

from __future__ import annotations

import time
from pathlib import Path

import yaml
import z3

from blastproof.engine.encoder import (
    PacketVars,
    direction_val,
    encode_ip_selector,
    encode_port_selector,
    extract_witness,
    make_packet_vars,
    make_solver,
)
from blastproof.engine.models import (
    EngineConfig,
    InvariantKind,
    InvariantReport,
    InvariantResult,
    InvariantSet,
    InvariantSpec,
)
from blastproof.engine.semantics_z3 import encode_group, encode_policy_path
from blastproof.ir.models import PolicySet, Protocol
from blastproof.ir.normalize import make_ip_selector, make_port_selector
from blastproof.ir.semantics import PROTO_ICMP


def load_invariants_yaml(source: str | Path) -> InvariantSet:
    """Load and validate invariants from a YAML file path or raw YAML string."""
    if isinstance(source, Path) or ("\n" not in source and Path(source).exists()):
        raw = Path(source).read_text(encoding="utf-8")
    else:
        raw = source
    data = yaml.safe_load(raw)
    if data is None:
        return InvariantSet()
    return InvariantSet.model_validate(data)


def _encode_invariant_match(pvars: PacketVars, spec: InvariantSpec) -> z3.BoolRef:
    clauses: list[z3.BoolRef] = []

    if spec.direction is not None:
        clauses.append(pvars.direction == direction_val(spec.direction))

    pnum = spec.protocol.number
    if pnum is not None:
        clauses.append(pvars.proto == z3.BitVecVal(pnum, 8))

    if spec.src_ip is not None:
        src_sel = make_ip_selector([c.strip() for c in spec.src_ip.split(",") if c.strip()])
        clauses.append(encode_ip_selector(pvars.src_ip, src_sel))

    if spec.dst_ip is not None:
        dst_sel = make_ip_selector([c.strip() for c in spec.dst_ip.split(",") if c.strip()])
        clauses.append(encode_ip_selector(pvars.dst_ip, dst_sel))

    if spec.src_port is not None:
        src_ports: list[int | tuple[int, int] | str] = (
            [spec.src_port]
            if isinstance(spec.src_port, int)
            else [p.strip() for p in spec.src_port.split(",") if p.strip()]
        )
        clauses.append(
            encode_port_selector(
                pvars,
                pvars.src_port,
                make_port_selector(src_ports),
                rule_proto_num=pnum,
                rule_proto_negated=False,
            )
        )

    if spec.dst_port is not None:
        dst_ports: list[int | tuple[int, int] | str] = (
            [spec.dst_port]
            if isinstance(spec.dst_port, int)
            else [p.strip() for p in spec.dst_port.split(",") if p.strip()]
        )
        clauses.append(
            encode_port_selector(
                pvars,
                pvars.dst_port,
                make_port_selector(dst_ports),
                rule_proto_num=pnum,
                rule_proto_negated=False,
            )
        )

    if spec.icmp_type is not None:
        clauses.append(pvars.proto == z3.BitVecVal(PROTO_ICMP, 8))
        clauses.append(pvars.icmp_type == z3.BitVecVal(spec.icmp_type, 8))
        if spec.icmp_code is not None:
            clauses.append(pvars.icmp_code == z3.BitVecVal(spec.icmp_code, 8))

    # Avoid treating ICMP-only invariants as matching non-ICMP if protocol left ANY.
    if spec.protocol is Protocol.ICMP:
        clauses.append(pvars.proto == z3.BitVecVal(PROTO_ICMP, 8))

    if not clauses:
        return z3.BoolVal(True)
    if len(clauses) == 1:
        return clauses[0]
    return z3.And(*clauses)


def verify_invariants(
    policy_set: PolicySet,
    invariants: InvariantSet | str | Path,
    config: EngineConfig | None = None,
) -> InvariantReport:
    """Verify every invariant against its target PolicyGroup or PolicyPath using Z3."""
    cfg = config or EngineConfig()
    inv_set = (
        invariants if isinstance(invariants, InvariantSet) else load_invariants_yaml(invariants)
    )
    overall_start = time.perf_counter()
    results: list[InvariantResult] = []
    unknown_queries = 0

    for spec in inv_set.invariants:
        t0 = time.perf_counter()
        pvars = make_packet_vars(f"inv_{spec.id}")
        inv_match = _encode_invariant_match(pvars, spec)

        if spec.target_path_id is not None:
            path = policy_set.get_path(spec.target_path_id)
            penc = encode_policy_path(
                policy_set,
                path,
                pvars,
                ns=f"invp_{spec.id}",
                check_direction=True,
                check_state=True,
            )
            allow_expr = penc.allow_expr
            aux = penc.aux_constraints
            target = f"path:{spec.target_path_id}"
        else:
            assert spec.target_group_id is not None
            grp = policy_set.get_group(spec.target_group_id)
            genc = encode_group(
                grp,
                pvars,
                ns=f"invg_{spec.id}",
                check_direction=True,
                check_state=True,
            )
            allow_expr = genc.allow_expr
            aux = genc.aux_constraints
            target = f"group:{spec.target_group_id}"

        solver = make_solver(cfg.timeout_ms)
        solver.add(*aux)
        solver.add(z3.Not(pvars.is_reply))
        solver.add(inv_match)

        if spec.kind is InvariantKind.MUST_BLOCK:
            # Violation exists iff some matching packet is ALLOWED.
            solver.add(allow_expr)
            summary = f"Invariant {spec.id} violated: traffic must be blocked"
        else:
            # Violation exists iff some matching packet is DENIED.
            solver.add(z3.Not(allow_expr))
            summary = f"Invariant {spec.id} violated: traffic must be allowed"

        status = solver.check()
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        if status == z3.unsat:
            results.append(
                InvariantResult(
                    invariant_id=spec.id,
                    description=spec.description,
                    kind=spec.kind,
                    target=target,
                    passed=True,
                    solve_time_ms=elapsed_ms,
                )
            )
        elif status == z3.sat:
            witness = extract_witness(solver.model(), pvars, summary=summary)
            results.append(
                InvariantResult(
                    invariant_id=spec.id,
                    description=spec.description,
                    kind=spec.kind,
                    target=target,
                    passed=False,
                    violation_witness=witness,
                    solve_time_ms=elapsed_ms,
                )
            )
        else:
            unknown_queries += 1
            results.append(
                InvariantResult(
                    invariant_id=spec.id,
                    description=spec.description,
                    kind=spec.kind,
                    target=target,
                    passed=False,
                    unknown=True,
                    solve_time_ms=elapsed_ms,
                )
            )

    return InvariantReport(
        results=tuple(results),
        truncated=False,
        unknown_queries=unknown_queries,
        solve_time_ms=round((time.perf_counter() - overall_start) * 1000.0, 3),
    )
