"""Disjoint equivalence-class counterexample enumerator with witness caps."""

from __future__ import annotations

from dataclasses import dataclass

import z3

from blastproof.engine.encoder import PacketVars, extract_witness
from blastproof.engine.models import EngineConfig, PacketWitness
from blastproof.engine.semantics_z3 import GroupEncoding
from blastproof.ir.semantics import PROTO_ICMP, PROTO_TCP, PROTO_UDP


@dataclass
class EnumerationResult:
    witnesses: list[PacketWitness]
    truncated: bool
    unknown_queries: int


def _active_rule_signature(
    model: z3.ModelRef,
    enc: GroupEncoding,
) -> tuple[str, z3.BoolRef]:
    """Identify the rule (or default) responsible for the decision in `model`."""
    for rule, f_var in zip(enc.ordered_rules, enc.fire_vars, strict=True):
        val = model.eval(f_var, model_completion=True)
        if z3.is_true(val):
            return rule.id, f_var
    if enc.default_fire_var is not None:
        return f"default:{enc.group.id}", enc.default_fire_var
    return f"default:{enc.group.id}", z3.BoolVal(True)


def _cell_blocking_clause(
    model: z3.ModelRef,
    pvars: PacketVars,
    pair_cond: z3.BoolRef,
    seen_protos_for_pair: set[int],
) -> tuple[z3.BoolRef, bool]:
    """Build a blocking clause for the current equivalence class.

    Returns (clause, blocked_entire_pair). First separates distinct protocol
    classes within a rule pair; then separates distinct destination ports (TCP/UDP)
    or ICMP types so witnesses cover disjoint behavioral slices rather than adjacent IPs.
    """
    proto_val = model.eval(pvars.proto, model_completion=True)
    proto_num = int(proto_val.as_long()) if isinstance(proto_val, z3.BitVecNumRef) else -1

    if proto_num >= 0 and proto_num not in seen_protos_for_pair:
        seen_protos_for_pair.add(proto_num)
        return z3.Not(z3.And(pair_cond, pvars.proto == z3.BitVecVal(proto_num, 8))), False

    if proto_num in (PROTO_TCP, PROTO_UDP):
        dport_val = model.eval(pvars.dst_port, model_completion=True)
        if isinstance(dport_val, z3.BitVecNumRef):
            dport = int(dport_val.as_long())
            return (
                z3.Not(
                    z3.And(
                        pair_cond,
                        pvars.proto == z3.BitVecVal(proto_num, 8),
                        pvars.dst_port == z3.BitVecVal(dport, 16),
                    )
                ),
                False,
            )
    elif proto_num == PROTO_ICMP:
        t_val = model.eval(pvars.icmp_type, model_completion=True)
        if isinstance(t_val, z3.BitVecNumRef):
            itype = int(t_val.as_long())
            return (
                z3.Not(
                    z3.And(
                        pair_cond,
                        pvars.proto == z3.BitVecVal(PROTO_ICMP, 8),
                        pvars.icmp_type == z3.BitVecVal(itype, 8),
                    )
                ),
                False,
            )

    return z3.Not(pair_cond), True


def enumerate_diff_witnesses(
    solver: z3.Solver,
    pvars: PacketVars,
    before_enc: GroupEncoding | None,
    after_enc: GroupEncoding | None,
    *,
    config: EngineConfig,
    summary_prefix: str,
    remaining_total_budget: int,
) -> EnumerationResult:
    """Enumerate disjoint equivalence-class witnesses for the formula loaded in `solver`.

    Caller must manage outer `push()`/`pop()` if the solver is reused across queries.
    """
    witnesses: list[PacketWitness] = []
    truncated = False
    unknown_queries = 0

    pair_counts: dict[tuple[str | None, str | None], int] = {}
    pair_protos: dict[tuple[str | None, str | None], set[int]] = {}
    blocked_pairs: set[tuple[str | None, str | None]] = set()

    if remaining_total_budget <= 0:
        check = solver.check()
        if check == z3.unknown:
            unknown_queries += 1
        elif check == z3.sat:
            truncated = True
        return EnumerationResult(witnesses, truncated, unknown_queries)

    while True:
        if len(witnesses) >= remaining_total_budget:
            check_more = solver.check()
            if check_more == z3.unknown:
                unknown_queries += 1
            elif check_more == z3.sat:
                truncated = True
            break

        status = solver.check()
        if status == z3.unsat:
            break
        if status == z3.unknown:
            unknown_queries += 1
            break

        model = solver.model()
        before_id: str | None = None
        after_id: str | None = None
        pair_terms: list[z3.BoolRef] = []

        if before_enc is not None:
            before_id, b_cond = _active_rule_signature(model, before_enc)
            pair_terms.append(b_cond)
        if after_enc is not None:
            after_id, a_cond = _active_rule_signature(model, after_enc)
            pair_terms.append(a_cond)

        pair_key = (before_id, after_id)
        pair_cond: z3.BoolRef = (
            z3.And(*pair_terms) if len(pair_terms) > 1 else (pair_terms[0] if pair_terms else z3.BoolVal(True))
        )

        witness = extract_witness(
            model,
            pvars,
            before_rule_id=before_id,
            after_rule_id=after_id,
            summary=f"{summary_prefix} ({before_id or 'none'} -> {after_id or 'none'})",
        )
        witnesses.append(witness)

        count = pair_counts.get(pair_key, 0) + 1
        pair_counts[pair_key] = count

        if pair_key in blocked_pairs or count >= config.max_witnesses_per_pair:
            if count >= config.max_witnesses_per_pair:
                truncated = True
            blocked_pairs.add(pair_key)
            solver.add(z3.Not(pair_cond))
            # If there is no rule signature to block (single anonymous formula), avoid infinite loop.
            if not pair_terms:
                truncated = True
                break
        else:
            seen_protos = pair_protos.setdefault(pair_key, set())
            block_clause, blocked_all = _cell_blocking_clause(model, pvars, pair_cond, seen_protos)
            if blocked_all:
                blocked_pairs.add(pair_key)
            solver.add(block_clause)

    return EnumerationResult(witnesses, truncated, unknown_queries)


def enumerate_path_witnesses(
    solver: z3.Solver,
    pvars: PacketVars,
    *,
    config: EngineConfig,
    summary_prefix: str,
    remaining_total_budget: int,
) -> EnumerationResult:
    """Enumerate disjoint witnesses for multi-layer PolicyPath diffs."""
    witnesses: list[PacketWitness] = []
    truncated = False
    unknown_queries = 0

    while True:
        if len(witnesses) >= remaining_total_budget:
            more = solver.check()
            if more == z3.unknown:
                unknown_queries += 1
            elif more == z3.sat:
                truncated = True
            break

        status = solver.check()
        if status == z3.unsat:
            break
        if status == z3.unknown:
            unknown_queries += 1
            break

        model = solver.model()
        witness = extract_witness(model, pvars, summary=summary_prefix)
        witnesses.append(witness)

        proto_num = witness.protocol_number
        if proto_num in (PROTO_TCP, PROTO_UDP) and witness.dst_port is not None:
            solver.add(
                z3.Not(
                    z3.And(
                        pvars.proto == z3.BitVecVal(proto_num, 8),
                        pvars.dst_port == z3.BitVecVal(witness.dst_port, 16),
                    )
                )
            )
        elif proto_num == PROTO_ICMP and witness.icmp_type is not None:
            solver.add(
                z3.Not(
                    z3.And(
                        pvars.proto == z3.BitVecVal(PROTO_ICMP, 8),
                        pvars.icmp_type == z3.BitVecVal(witness.icmp_type, 8),
                    )
                )
            )
        else:
            solver.add(pvars.proto != z3.BitVecVal(proto_num, 8))

    return EnumerationResult(witnesses, truncated, unknown_queries)
