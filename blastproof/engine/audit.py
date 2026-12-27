"""Z3 rule auditor: shadowing, partial shadowing, redundancy, and unshadow-on-delete.

Uses a single reused Z3 solver with ``push()``/``pop()`` and sound overlap-slice
filtering so each rule query only encodes rules that can conservatively overlap it.
"""

from __future__ import annotations

import time

import z3

from blastproof.engine.encoder import (
    encode_rule_match,
    extract_witness,
    make_packet_vars,
    make_solver,
)
from blastproof.engine.models import (
    AuditResult,
    EngineConfig,
    RuleAuditEntry,
    RuleAuditStatus,
    UnshadowTrap,
)
from blastproof.ir.models import (
    Action,
    EvaluationMode,
    IPSelector,
    NormalizedRule,
    PolicyGroup,
    PolicySet,
    PortSelector,
)
from blastproof.ir.semantics import PROTO_ICMP, PROTO_TCP, PROTO_UDP


def _ip_selectors_may_overlap(a: IPSelector, b: IPSelector) -> bool:
    if a.match_any or b.match_any or a.negated or b.negated:
        return True
    return any(iv_a.overlaps(iv_b) for iv_a in a.intervals for iv_b in b.intervals)


def _port_selectors_may_overlap(a: PortSelector, b: PortSelector) -> bool:
    if a.match_any or b.match_any or a.negated or b.negated:
        return True
    return any(pr_a.overlaps(pr_b) for pr_a in a.ranges for pr_b in b.ranges)


def _rules_may_overlap(a: NormalizedRule, b: NormalizedRule) -> bool:
    """Conservative Python overlap pre-filter; never returns False when rules can co-match."""
    if a.direction is not b.direction:
        return False
    p_a = a.effective_protocol_number
    p_b = b.effective_protocol_number
    if (
        p_a is not None
        and p_b is not None
        and not a.protocol_negated
        and not b.protocol_negated
        and p_a != p_b
    ):
        return False
    if (
        p_a == PROTO_ICMP
        and p_b == PROTO_ICMP
        and not a.protocol_negated
        and not b.protocol_negated
    ):
        if a.icmp_type is not None and b.icmp_type is not None and a.icmp_type != b.icmp_type:
            return False
        if a.icmp_code is not None and b.icmp_code is not None and a.icmp_code != b.icmp_code:
            return False
    if not _ip_selectors_may_overlap(a.src_ip, b.src_ip):
        return False
    if not _ip_selectors_may_overlap(a.dst_ip, b.dst_ip):
        return False
    both_tcp_udp = (
        p_a in (PROTO_TCP, PROTO_UDP)
        and p_b in (PROTO_TCP, PROTO_UDP)
        and not a.protocol_negated
        and not b.protocol_negated
    )
    if both_tcp_udp:
        if not _port_selectors_may_overlap(a.src_port, b.src_port):
            return False
        if not _port_selectors_may_overlap(a.dst_port, b.dst_port):
            return False
    return True


def _audit_first_match_wins(group: PolicyGroup, cfg: EngineConfig) -> AuditResult:
    start = time.perf_counter()
    pvars = make_packet_vars("aud")
    rules = group.ordered_rules
    n = len(rules)
    default_allow = group.default_action is Action.ALLOW

    # Build match expressions once (no monolithic global Tseitin chain inside solver root).
    match_exprs = [encode_rule_match(pvars, rule, check_direction=True, check_state=True) for rule in rules]

    # Single reused Z3 solver across every audit and unshadow-on-delete query via push()/pop().
    solver = make_solver(cfg.timeout_ms)

    unknown_queries = 0
    truncated = False
    total_traps = 0
    entries: list[RuleAuditEntry] = []

    for i, rule in enumerate(rules):
        m_i = match_exprs[i]
        earlier = [j for j in range(i) if _rules_may_overlap(rules[j], rule)]
        later = [k for k in range(i + 1, n) if _rules_may_overlap(rule, rules[k])]
        entry_unknown = False

        # 1. Can rule i ever fire (is it shadowed)?
        solver.push()
        solver.add(m_i)
        for j in earlier:
            solver.add(z3.Not(match_exprs[j]))
        res_fire = solver.check()
        witness = None
        if res_fire == z3.sat:
            witness = extract_witness(solver.model(), pvars, after_rule_id=rule.id)
        elif res_fire == z3.unknown:
            unknown_queries += 1
            entry_unknown = True
        solver.pop()

        if res_fire == z3.unsat:
            shadowers: list[str] = []
            for j in earlier:
                if len(shadowers) >= cfg.max_witnesses_per_pair:
                    truncated = True
                    break
                solver.push()
                solver.add(match_exprs[j])
                solver.add(m_i)
                rj = solver.check()
                if rj == z3.sat:
                    shadowers.append(rules[j].id)
                elif rj == z3.unknown:
                    unknown_queries += 1
                solver.pop()

            entries.append(
                RuleAuditEntry(
                    rule_id=rule.id,
                    order=rule.order,
                    priority=rule.priority,
                    action=rule.action,
                    status=RuleAuditStatus.SHADOWED,
                    shadowed_by=tuple(shadowers),
                    unknown=entry_unknown,
                )
            )
            continue

        # 2. Is rule i redundant (removing it changes no packet decision)?
        rule_allow_bool = rule.action is Action.ALLOW
        suffix_dec: z3.BoolRef = z3.BoolVal(default_allow)
        for k in reversed(later):
            suffix_dec = z3.If(
                match_exprs[k],
                z3.BoolVal(rules[k].action is Action.ALLOW),
                suffix_dec,
            )

        solver.push()
        solver.add(m_i)
        for j in earlier:
            solver.add(z3.Not(match_exprs[j]))
        solver.add(suffix_dec != z3.BoolVal(rule_allow_bool))
        res_eff = solver.check()
        solver.pop()
        if res_eff == z3.unknown:
            unknown_queries += 1
            entry_unknown = True

        # 3. Is rule i partially shadowed (some matching packet is caught by an earlier rule)?
        shadowers = []
        partial = False
        if earlier:
            solver.push()
            solver.add(m_i)
            solver.add(z3.Or(*(match_exprs[j] for j in earlier)))
            res_part = solver.check()
            solver.pop()
            if res_part == z3.sat:
                partial = True
                for idx_j, j in enumerate(earlier):
                    if len(shadowers) >= cfg.max_witnesses_per_pair:
                        truncated = True
                        break
                    solver.push()
                    solver.add(m_i)
                    solver.add(match_exprs[j])
                    for p in earlier[:idx_j]:
                        solver.add(z3.Not(match_exprs[p]))
                    rj = solver.check()
                    if rj == z3.sat:
                        shadowers.append(rules[j].id)
                    elif rj == z3.unknown:
                        unknown_queries += 1
                    solver.pop()
            elif res_part == z3.unknown:
                unknown_queries += 1
                entry_unknown = True

        # 4. Unshadow-on-delete traps: deleting rule i exposes lower rule k with opposite action.
        traps: list[UnshadowTrap] = []
        if cfg.check_unshadow_traps and res_eff == z3.sat:
            for idx_k, k in enumerate(later):
                if total_traps >= cfg.total_witness_cap:
                    truncated = True
                    break
                if rules[k].action is rule.action:
                    continue
                solver.push()
                solver.add(m_i)
                solver.add(match_exprs[k])
                for j in earlier:
                    solver.add(z3.Not(match_exprs[j]))
                for mid in later[:idx_k]:
                    if _rules_may_overlap(rules[mid], rules[k]):
                        solver.add(z3.Not(match_exprs[mid]))
                rk = solver.check()
                if rk == z3.sat:
                    trap_witness = extract_witness(
                        solver.model(),
                        pvars,
                        before_rule_id=rule.id,
                        after_rule_id=rules[k].id,
                        summary=f"deleting {rule.id} exposes {rules[k].id}",
                    )
                    traps.append(
                        UnshadowTrap(
                            removed_rule_id=rule.id,
                            exposed_rule_id=rules[k].id,
                            removed_action=rule.action,
                            exposed_action=rules[k].action,
                            witness=trap_witness,
                        )
                    )
                    total_traps += 1
                elif rk == z3.unknown:
                    unknown_queries += 1
                    entry_unknown = True
                solver.pop()

        if res_eff == z3.unsat:
            status = RuleAuditStatus.REDUNDANT
        elif partial:
            status = RuleAuditStatus.PARTIALLY_SHADOWED
        else:
            status = RuleAuditStatus.ACTIVE

        entries.append(
            RuleAuditEntry(
                rule_id=rule.id,
                order=rule.order,
                priority=rule.priority,
                action=rule.action,
                status=status,
                shadowed_by=tuple(shadowers),
                unshadow_traps=tuple(traps),
                witness=witness,
                unknown=entry_unknown,
            )
        )

    for rule in group.rules:
        if not rule.enabled:
            entries.append(
                RuleAuditEntry(
                    rule_id=rule.id,
                    order=rule.order,
                    priority=rule.priority,
                    action=rule.action,
                    status=RuleAuditStatus.DISABLED,
                )
            )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return AuditResult(
        group_id=group.id,
        group_name=group.name,
        evaluation_mode=group.evaluation_mode.value,
        entries=tuple(entries),
        truncated=truncated,
        unknown_queries=unknown_queries,
        solve_time_ms=round(elapsed_ms, 3),
    )


def _audit_union_of_allows(group: PolicyGroup, cfg: EngineConfig) -> AuditResult:
    start = time.perf_counter()
    pvars = make_packet_vars("audu")
    rules = group.ordered_rules
    match_exprs = [encode_rule_match(pvars, rule, check_direction=True, check_state=True) for rule in rules]

    solver = make_solver(cfg.timeout_ms)
    unknown_queries = 0
    truncated = False
    entries: list[RuleAuditEntry] = []

    for i, rule in enumerate(rules):
        m_i = match_exprs[i]
        others = [j for j in range(len(rules)) if j != i and _rules_may_overlap(rules[j], rule)]
        entry_unknown = False

        solver.push()
        solver.add(m_i)
        for j in others:
            solver.add(z3.Not(match_exprs[j]))
        res_unique = solver.check()
        witness = None
        if res_unique == z3.sat:
            witness = extract_witness(solver.model(), pvars, after_rule_id=rule.id)
        elif res_unique == z3.unknown:
            unknown_queries += 1
            entry_unknown = True
        solver.pop()

        if res_unique == z3.unsat:
            covered_by: list[str] = []
            for j in others:
                if len(covered_by) >= cfg.max_witnesses_per_pair:
                    truncated = True
                    break
                solver.push()
                solver.add(match_exprs[j])
                solver.add(m_i)
                rj = solver.check()
                if rj == z3.sat:
                    covered_by.append(rules[j].id)
                elif rj == z3.unknown:
                    unknown_queries += 1
                solver.pop()
            status = RuleAuditStatus.REDUNDANT
            shadowed_by = tuple(covered_by)
        else:
            status = RuleAuditStatus.ACTIVE
            shadowed_by = ()

        entries.append(
            RuleAuditEntry(
                rule_id=rule.id,
                order=rule.order,
                priority=rule.priority,
                action=rule.action,
                status=status,
                shadowed_by=shadowed_by,
                witness=witness,
                unknown=entry_unknown,
            )
        )

    for rule in group.rules:
        if not rule.enabled:
            entries.append(
                RuleAuditEntry(
                    rule_id=rule.id,
                    order=rule.order,
                    priority=rule.priority,
                    action=rule.action,
                    status=RuleAuditStatus.DISABLED,
                )
            )

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return AuditResult(
        group_id=group.id,
        group_name=group.name,
        evaluation_mode=group.evaluation_mode.value,
        entries=tuple(entries),
        truncated=truncated,
        unknown_queries=unknown_queries,
        solve_time_ms=round(elapsed_ms, 3),
    )


def audit_group(group: PolicyGroup, config: EngineConfig | None = None) -> AuditResult:
    """Audit a single PolicyGroup for shadowing, redundancy, and unshadow-on-delete traps."""
    cfg = config or EngineConfig()
    if group.evaluation_mode is EvaluationMode.FIRST_MATCH_WINS:
        return _audit_first_match_wins(group, cfg)
    return _audit_union_of_allows(group, cfg)


def audit_policy_set(
    policy_set: PolicySet,
    config: EngineConfig | None = None,
) -> list[AuditResult]:
    """Audit every PolicyGroup in a PolicySet."""
    cfg = config or EngineConfig()
    return [audit_group(g, config=cfg) for g in policy_set.groups]
