"""Z3 semantic diff between policy groups, multi-layer paths, and policy sets."""

from __future__ import annotations

import time

import z3

from blastproof.engine.encoder import make_packet_vars, make_solver
from blastproof.engine.equivalence import enumerate_diff_witnesses, enumerate_path_witnesses
from blastproof.engine.models import DiffResult, EngineConfig
from blastproof.engine.semantics_z3 import encode_group, encode_policy_path
from blastproof.ir.models import Action, EvaluationMode, PolicyGroup, PolicySet


def _empty_deny_like(group: PolicyGroup) -> PolicyGroup:
    mode = group.evaluation_mode
    return PolicyGroup(
        id=group.id,
        name=f"{group.name} (absent)",
        evaluation_mode=mode,
        default_action=Action.DENY,
        stateful=group.stateful,
        direction=group.direction,
        isolated_cidrs=group.isolated_cidrs if mode is EvaluationMode.UNION_OF_ALLOWS else (),
        rules=(),
    )


def diff_groups(
    before: PolicyGroup,
    after: PolicyGroup,
    config: EngineConfig | None = None,
    *,
    check_direction: bool = True,
    check_state: bool = True,
) -> DiffResult:
    """Prove newly allowed and newly blocked packet classes between two PolicyGroups."""
    cfg = config or EngineConfig()
    start = time.perf_counter()

    pvars = make_packet_vars("diff")
    before_enc = encode_group(
        before, pvars, ns="bef", check_direction=check_direction, check_state=check_state
    )
    after_enc = encode_group(
        after, pvars, ns="aft", check_direction=check_direction, check_state=check_state
    )

    solver = make_solver(cfg.timeout_ms)
    solver.add(*before_enc.aux_constraints)
    solver.add(*after_enc.aux_constraints)

    # Newly allowed: allowed by AFTER and denied by BEFORE
    solver.push()
    solver.add(z3.And(after_enc.allow_expr, z3.Not(before_enc.allow_expr)))
    allowed_enum = enumerate_diff_witnesses(
        solver,
        pvars,
        before_enc,
        after_enc,
        config=cfg,
        summary_prefix="newly_allowed",
        remaining_total_budget=cfg.total_witness_cap,
    )
    solver.pop()

    remaining_budget = max(0, cfg.total_witness_cap - len(allowed_enum.witnesses))

    # Newly blocked: allowed by BEFORE and denied by AFTER
    solver.push()
    solver.add(z3.And(before_enc.allow_expr, z3.Not(after_enc.allow_expr)))
    blocked_enum = enumerate_diff_witnesses(
        solver,
        pvars,
        before_enc,
        after_enc,
        config=cfg,
        summary_prefix="newly_blocked",
        remaining_total_budget=remaining_budget,
    )
    solver.pop()

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return DiffResult(
        scope=before.id,
        newly_allowed=tuple(allowed_enum.witnesses),
        newly_blocked=tuple(blocked_enum.witnesses),
        truncated=allowed_enum.truncated or blocked_enum.truncated,
        unknown_queries=allowed_enum.unknown_queries + blocked_enum.unknown_queries,
        solve_time_ms=round(elapsed_ms, 3),
        stats={
            "before_rules": len(before.ordered_rules),
            "after_rules": len(after.ordered_rules),
            "newly_allowed_classes": len(allowed_enum.witnesses),
            "newly_blocked_classes": len(blocked_enum.witnesses),
        },
    )


def diff_policy_paths(
    before_set: PolicySet,
    after_set: PolicySet,
    path_id: str,
    config: EngineConfig | None = None,
    *,
    check_direction: bool = True,
    check_state: bool = True,
) -> DiffResult:
    """Prove end-to-end semantic diff across a multi-layer PolicyPath."""
    cfg = config or EngineConfig()
    start = time.perf_counter()

    before_path = before_set.get_path(path_id)
    after_path = after_set.get_path(path_id)

    pvars = make_packet_vars("pdiff")
    before_enc = encode_policy_path(
        before_set,
        before_path,
        pvars,
        ns="pbef",
        check_direction=check_direction,
        check_state=check_state,
    )
    after_enc = encode_policy_path(
        after_set,
        after_path,
        pvars,
        ns="paft",
        check_direction=check_direction,
        check_state=check_state,
    )

    solver = make_solver(cfg.timeout_ms)
    solver.add(*before_enc.aux_constraints)
    solver.add(*after_enc.aux_constraints)

    solver.push()
    solver.add(z3.And(after_enc.allow_expr, z3.Not(before_enc.allow_expr)))
    allowed_enum = enumerate_path_witnesses(
        solver,
        pvars,
        config=cfg,
        summary_prefix=f"path:{path_id}:newly_allowed",
        remaining_total_budget=cfg.total_witness_cap,
    )
    solver.pop()

    remaining_budget = max(0, cfg.total_witness_cap - len(allowed_enum.witnesses))

    solver.push()
    solver.add(z3.And(before_enc.allow_expr, z3.Not(after_enc.allow_expr)))
    blocked_enum = enumerate_path_witnesses(
        solver,
        pvars,
        config=cfg,
        summary_prefix=f"path:{path_id}:newly_blocked",
        remaining_total_budget=remaining_budget,
    )
    solver.pop()

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return DiffResult(
        scope=f"path:{path_id}",
        newly_allowed=tuple(allowed_enum.witnesses),
        newly_blocked=tuple(blocked_enum.witnesses),
        truncated=allowed_enum.truncated or blocked_enum.truncated,
        unknown_queries=allowed_enum.unknown_queries + blocked_enum.unknown_queries,
        solve_time_ms=round(elapsed_ms, 3),
        stats={
            "before_layers": len(before_enc.group_encodings),
            "after_layers": len(after_enc.group_encodings),
            "newly_allowed_classes": len(allowed_enum.witnesses),
            "newly_blocked_classes": len(blocked_enum.witnesses),
        },
    )


def diff_policy_sets(
    before: PolicySet,
    after: PolicySet,
    config: EngineConfig | None = None,
) -> list[DiffResult]:
    """Diff every PolicyGroup across two PolicySets by matching group id."""
    cfg = config or EngineConfig()
    before_map = {g.id: g for g in before.groups}
    after_map = {g.id: g for g in after.groups}
    all_ids = sorted(set(before_map) | set(after_map))

    results: list[DiffResult] = []
    for gid in all_ids:
        b_grp = before_map.get(gid) or _empty_deny_like(after_map[gid])
        a_grp = after_map.get(gid) or _empty_deny_like(before_map[gid])
        results.append(diff_groups(b_grp, a_grp, config=cfg))
    return results
