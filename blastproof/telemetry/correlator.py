"""Correlates observed telemetry flows with Z3 diffs and unshadow-on-delete audits.

Enforces strict risk precedence so UNSHADOWS_DANGEROUS_RULE, BLOCKS_ACTIVE_TRAFFIC,
and EXPANDS_EXPOSURE ALWAYS override SAFE_ZERO_OBSERVED_IMPACT.
"""

from __future__ import annotations

from collections.abc import Sequence

from blastproof.engine.audit import audit_group
from blastproof.engine.diff import diff_groups
from blastproof.engine.models import EngineConfig
from blastproof.ir.models import (
    Action,
    Direction,
    EvaluationMode,
    IPSelector,
    NormalizedRule,
    PolicyGroup,
    PolicySet,
    PortSelector,
)
from blastproof.ir.normalize import parse_ipv4_int
from blastproof.ir.semantics import PROTO_TCP, PROTO_UDP
from blastproof.telemetry.models import (
    CorrelationClass,
    CorrelationReport,
    FlowRecord,
    RuleChangeAssessment,
    higher_risk,
)


def _ip_matches(ip_int: int, sel: IPSelector) -> bool:
    if sel.match_any:
        return True
    hit = any(iv.contains_ip(ip_int) for iv in sel.intervals)
    return (not hit) if sel.negated else hit


def _port_matches(port: int | None, sel: PortSelector, *, proto_num: int) -> bool:
    if sel.match_any:
        return True
    if proto_num not in (PROTO_TCP, PROTO_UDP):
        # Guarded: non-TCP/UDP packets do not have L4 ports.
        return sel.negated
    if port is None:
        return False
    hit = any(pr.contains(port) for pr in sel.ranges)
    return (not hit) if sel.negated else hit


def flow_matches_rule(flow: FlowRecord, rule: NormalizedRule, *, check_direction: bool = True) -> bool:
    """Return True if an observed FlowRecord matches a NormalizedRule's 5-tuple & direction."""
    if not rule.enabled:
        return False
    if check_direction and flow.direction is not None and flow.direction is not rule.direction:
        return False

    pnum = rule.effective_protocol_number
    if pnum is not None:
        eq = flow.protocol_number == pnum
        if rule.protocol_negated and eq:
            return False
        if not rule.protocol_negated and not eq:
            return False

    src_int = parse_ipv4_int(flow.src_ip)
    dst_int = parse_ipv4_int(flow.dst_ip)
    if not _ip_matches(src_int, rule.src_ip):
        return False
    if not _ip_matches(dst_int, rule.dst_ip):
        return False
    if not _port_matches(flow.src_port, rule.src_port, proto_num=flow.protocol_number):
        return False
    return _port_matches(flow.dst_port, rule.dst_port, proto_num=flow.protocol_number)


def evaluate_flow_decision(
    flow: FlowRecord,
    group: PolicyGroup,
    *,
    direction: Direction | None = None,
) -> tuple[Action, str | None]:
    """Evaluate a flow against a PolicyGroup, returning (action, matching_rule_id_or_default)."""
    effective_dir = direction or flow.direction
    rules = group.ordered_rules

    if group.evaluation_mode is EvaluationMode.FIRST_MATCH_WINS:
        for rule in rules:
            if effective_dir is not None and rule.direction is not effective_dir:
                continue
            if flow_matches_rule(flow, rule, check_direction=False):
                return rule.action, rule.id
        return group.default_action, f"default:{group.id}"

    # UNION_OF_ALLOWS (if isolated_cidrs is set, non-isolated targets default allow).
    if group.isolated_cidrs:
        target_ip = (
            parse_ipv4_int(flow.dst_ip)
            if (effective_dir or group.direction) is Direction.INGRESS
            else parse_ipv4_int(flow.src_ip)
        )
        if not any(iv.contains_ip(target_ip) for iv in group.isolated_cidrs):
            return Action.ALLOW, f"unisolated:{group.id}"

    for rule in rules:
        if effective_dir is not None and rule.direction is not effective_dir:
            continue
        if flow_matches_rule(flow, rule, check_direction=False):
            return Action.ALLOW, rule.id
    return Action.DENY, f"implicit-deny:{group.id}"


def _rule_fingerprint(rule: NormalizedRule, *, include_priority: bool = True) -> tuple[object, ...]:
    base: tuple[object, ...] = (
        rule.direction.value,
        rule.action.value,
        rule.protocol.value,
        rule.protocol_number,
        rule.protocol_negated,
        rule.src_ip.model_dump_json(),
        rule.dst_ip.model_dump_json(),
        rule.src_port.model_dump_json(),
        rule.dst_port.model_dump_json(),
        rule.icmp_type,
        rule.icmp_code,
    )
    if include_priority:
        return (rule.priority, *base)
    return base


def correlate_group_change(
    before: PolicyGroup,
    after: PolicyGroup,
    flows: Sequence[FlowRecord],
    *,
    config: EngineConfig | None = None,
) -> CorrelationReport:
    """Intersect Z3 diff + Z3 audit traps with observed flows using strict risk precedence."""
    cfg = config or EngineConfig()
    diff = diff_groups(before, after, config=cfg)
    audit = audit_group(before, config=cfg)

    trap_by_removed: dict[str, list[tuple[str, Action, object]]] = {}
    for trap in audit.unshadow_traps:
        trap_by_removed.setdefault(trap.removed_rule_id, []).append(
            (trap.exposed_rule_id, trap.exposed_action, trap.witness)
        )

    include_prio = before.evaluation_mode is EvaluationMode.FIRST_MATCH_WINS
    before_by_id = {r.id: r for r in before.rules}
    after_by_id = {r.id: r for r in after.rules}
    before_fps = {_rule_fingerprint(r, include_priority=include_prio): r for r in before.rules}
    after_fps = {_rule_fingerprint(r, include_priority=include_prio): r for r in after.rules}

    assessments: list[RuleChangeAssessment] = []
    overall = CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT
    total_matched_hits = 0

    # Track removed/modified rules from `before`
    for b_rule in before.ordered_rules:
        same_id = after_by_id.get(b_rule.id)
        if (
            same_id is not None
            and _rule_fingerprint(same_id, include_priority=include_prio)
            == _rule_fingerprint(b_rule, include_priority=include_prio)
            and same_id.enabled
        ):
            continue
        if same_id is None and _rule_fingerprint(b_rule, include_priority=include_prio) in after_fps:
            continue
        change_kind = "removed" if (same_id is None or not same_id.enabled) else "modified"

        matched_flows = [f for f in flows if flow_matches_rule(f, b_rule)]
        hits = sum(f.hits for f in matched_flows)
        total_matched_hits += hits

        # Check active flows that are allowed before and newly blocked after
        blocked_active = [
            f
            for f in matched_flows
            if evaluate_flow_decision(f, before, direction=b_rule.direction)[0] is Action.ALLOW
            and evaluate_flow_decision(f, after, direction=b_rule.direction)[0] is Action.DENY
        ]

        reasons: list[str] = []
        cls = CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT
        unshadowed_ids: list[str] = []
        witnesses = []

        # 1. UNSHADOWS_DANGEROUS_RULE (HIGHEST — overrides 0-hit!)
        traps = trap_by_removed.get(b_rule.id, [])
        dangerous_traps = [t for t in traps if b_rule.action is Action.DENY and t[1] is Action.ALLOW]
        if dangerous_traps:
            cls = higher_risk(cls, CorrelationClass.UNSHADOWS_DANGEROUS_RULE)
            for exp_id, exp_act, wit in dangerous_traps:
                unshadowed_ids.append(exp_id)
                witnesses.append(wit)
                reasons.append(
                    f"Removing {b_rule.id} (DENY) unshadows {exp_id} ({exp_act.value.upper()})"
                )

        # 2. BLOCKS_ACTIVE_TRAFFIC
        if blocked_active:
            cls = higher_risk(cls, CorrelationClass.BLOCKS_ACTIVE_TRAFFIC)
            blocked_hits = sum(f.hits for f in blocked_active)
            reasons.append(
                f"{change_kind.title()} rule blocks {len(blocked_active)} active flow(s) ({blocked_hits} hits)"
            )

        # 3. EXPANDS_EXPOSURE (if rule change contributed to newly allowed packets)
        if b_rule.id in {w.before_rule_id for w in diff.newly_allowed}:
            cls = higher_risk(cls, CorrelationClass.EXPANDS_EXPOSURE)
            for w in diff.newly_allowed:
                if w.before_rule_id == b_rule.id:
                    witnesses.append(w)
            reasons.append("Change widens effective reachability (Z3-proven newly allowed packets)")

        # 4. Safe classification: strictly distinguish 0-hit vs >0-hit covered by equivalent rules
        if cls is CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT:
            if hits == 0:
                reasons.append("Zero observed hits, no unshadow traps, and no expanded exposure")
            else:
                cls = CorrelationClass.SAFE_COVERED_EQUIVALENT
                reasons.append(
                    f"{hits} observed hit(s) remain covered by equivalent downstream/broader rule(s)"
                )

        overall = higher_risk(overall, cls)
        assessments.append(
            RuleChangeAssessment(
                rule_id=b_rule.id,
                group_id=before.id,
                change_kind=change_kind,
                classification=cls,
                reasons=tuple(reasons),
                total_hits=hits,
                matched_flows=tuple(matched_flows),
                unshadowed_rule_ids=tuple(unshadowed_ids),
                witnesses=tuple(witnesses),
            )
        )

    # Track newly added rules in `after`
    for a_rule in after.ordered_rules:
        if (
            a_rule.id in before_by_id
            or _rule_fingerprint(a_rule, include_priority=include_prio) in before_fps
        ):
            continue
        newly_allowed_for_rule = [w for w in diff.newly_allowed if w.after_rule_id == a_rule.id]
        matched_flows = [f for f in flows if flow_matches_rule(f, a_rule)]
        hits = sum(f.hits for f in matched_flows)
        if newly_allowed_for_rule:
            cls = CorrelationClass.EXPANDS_EXPOSURE
            reasons = [f"Added rule newly allows {len(newly_allowed_for_rule)} equivalence class(es)"]
        elif hits > 0:
            cls = CorrelationClass.SAFE_COVERED_EQUIVALENT
            reasons = [
                f"Added rule does not expand reachability ({hits} observed hit(s) already covered)"
            ]
        else:
            cls = CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT
            reasons = ["Added rule does not expand reachability (shadowed or redundant, 0 hits)"]
        overall = higher_risk(overall, cls)
        assessments.append(
            RuleChangeAssessment(
                rule_id=a_rule.id,
                group_id=after.id,
                change_kind="added",
                classification=cls,
                reasons=tuple(reasons),
                total_hits=hits,
                matched_flows=tuple(matched_flows),
                witnesses=tuple(newly_allowed_for_rule),
            )
        )

    # Also ensure global diff expansions/blocks govern overall_classification.
    if diff.newly_allowed:
        overall = higher_risk(overall, CorrelationClass.EXPANDS_EXPOSURE)

    return CorrelationReport(
        scope=before.id,
        overall_classification=overall,
        assessments=tuple(assessments),
        total_observed_flows=len(flows),
        total_matched_hits=total_matched_hits,
        newly_allowed_witnesses=diff.newly_allowed,
        newly_blocked_witnesses=diff.newly_blocked,
    )


def correlate_policy_change(
    before_set: PolicySet,
    after_set: PolicySet,
    flows: Sequence[FlowRecord],
    *,
    config: EngineConfig | None = None,
) -> list[CorrelationReport]:
    """Correlate every common PolicyGroup between two PolicySets."""
    after_map = {g.id: g for g in after_set.groups}
    reports: list[CorrelationReport] = []
    for b_grp in before_set.groups:
        a_grp = after_map.get(b_grp.id)
        if a_grp is not None:
            reports.append(correlate_group_change(b_grp, a_grp, flows, config=config))
    return reports
