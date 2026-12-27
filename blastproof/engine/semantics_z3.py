"""Linear-size Z3 encodings for FIRST_MATCH_WINS, UNION_OF_ALLOWS, and PolicyPath."""

from __future__ import annotations

from dataclasses import dataclass

import z3

from blastproof.engine.encoder import (
    PacketVars,
    direction_val,
    encode_ip_intervals,
    encode_rule_match,
)
from blastproof.ir.models import (
    Action,
    Direction,
    EvaluationMode,
    NormalizedRule,
    PolicyGroup,
    PolicyPath,
    PolicySet,
)


@dataclass(frozen=True)
class GroupEncoding:
    """Linear O(n) Z3 encoding of a PolicyGroup."""

    group: PolicyGroup
    ns: str
    ordered_rules: tuple[NormalizedRule, ...]
    allow_expr: z3.BoolRef
    match_vars: tuple[z3.BoolRef, ...]
    unmatched_before_vars: tuple[z3.BoolRef, ...]
    fire_vars: tuple[z3.BoolRef, ...]
    default_fire_var: z3.BoolRef | None
    aux_constraints: tuple[z3.BoolRef, ...]


@dataclass(frozen=True)
class PathEncoding:
    """Z3 encoding of a multi-layer PolicyPath (optionally dual-endpoint)."""

    path_id: str
    allow_expr: z3.BoolRef
    group_encodings: tuple[GroupEncoding, ...]
    aux_constraints: tuple[z3.BoolRef, ...]


def encode_group(
    group: PolicyGroup,
    pvars: PacketVars,
    *,
    ns: str,
    check_direction: bool = True,
    check_state: bool = True,
    enforce_isolation: bool = True,
) -> GroupEncoding:
    """Encode a PolicyGroup into linear-size Z3 constraints using Tseitin booleans."""
    rules = group.ordered_rules
    aux: list[z3.BoolRef] = []
    match_vars: list[z3.BoolRef] = []

    for i, rule in enumerate(rules):
        m_var = z3.Bool(f"{ns}_m_{i}")
        aux.append(m_var == encode_rule_match(pvars, rule, check_direction=check_direction, check_state=check_state))
        match_vars.append(m_var)

    if group.evaluation_mode is EvaluationMode.FIRST_MATCH_WINS:
        unmatched_vars: list[z3.BoolRef] = []
        fire_vars: list[z3.BoolRef] = []
        allow_terms: list[z3.BoolRef] = []

        prev_unmatched: z3.BoolRef = z3.BoolVal(True)
        for i, rule in enumerate(rules):
            u_var = z3.Bool(f"{ns}_u_{i}")
            aux.append(u_var == prev_unmatched)
            unmatched_vars.append(u_var)

            f_var = z3.Bool(f"{ns}_f_{i}")
            aux.append(f_var == z3.And(u_var, match_vars[i]))
            fire_vars.append(f_var)

            if rule.action is Action.ALLOW:
                allow_terms.append(f_var)

            next_u = z3.Bool(f"{ns}_u_{i + 1}")
            aux.append(next_u == z3.And(u_var, z3.Not(match_vars[i])))
            prev_unmatched = next_u

        default_fire = prev_unmatched
        if group.default_action is Action.ALLOW:
            allow_terms.append(default_fire)

        allow_var = z3.Bool(f"{ns}_allow")
        if not allow_terms:
            aux.append(allow_var == z3.BoolVal(False))
        elif len(allow_terms) == 1:
            aux.append(allow_var == allow_terms[0])
        else:
            aux.append(allow_var == z3.Or(*allow_terms))

        return GroupEncoding(
            group=group,
            ns=ns,
            ordered_rules=rules,
            allow_expr=allow_var,
            match_vars=tuple(match_vars),
            unmatched_before_vars=tuple(unmatched_vars),
            fire_vars=tuple(fire_vars),
            default_fire_var=default_fire,
            aux_constraints=tuple(aux),
        )

    # UNION_OF_ALLOWS (AWS SG, K8s NetworkPolicy)
    union_var = z3.Bool(f"{ns}_union")
    if not match_vars:
        aux.append(union_var == z3.BoolVal(False))
    elif len(match_vars) == 1:
        aux.append(union_var == match_vars[0])
    else:
        aux.append(union_var == z3.Or(*match_vars))

    allow_var = z3.Bool(f"{ns}_allow")
    if enforce_isolation and group.isolated_cidrs:
        if group.direction is Direction.INGRESS:
            iso_expr = encode_ip_intervals(pvars.dst_ip, group.isolated_cidrs)
        elif group.direction is Direction.EGRESS:
            iso_expr = encode_ip_intervals(pvars.src_ip, group.isolated_cidrs)
        else:
            iso_expr = z3.If(
                pvars.direction == direction_val(Direction.INGRESS),
                encode_ip_intervals(pvars.dst_ip, group.isolated_cidrs),
                encode_ip_intervals(pvars.src_ip, group.isolated_cidrs),
            )
        aux.append(allow_var == z3.If(iso_expr, union_var, z3.BoolVal(True)))
    else:
        aux.append(allow_var == union_var)

    return GroupEncoding(
        group=group,
        ns=ns,
        ordered_rules=rules,
        allow_expr=allow_var,
        match_vars=tuple(match_vars),
        unmatched_before_vars=(),
        fire_vars=tuple(match_vars),
        default_fire_var=z3.Not(union_var),
        aux_constraints=tuple(aux),
    )


def _with_direction(pvars: PacketVars, direction: Direction) -> PacketVars:
    return PacketVars(
        src_ip=pvars.src_ip,
        dst_ip=pvars.dst_ip,
        src_port=pvars.src_port,
        dst_port=pvars.dst_port,
        proto=pvars.proto,
        direction=direction_val(direction),
        is_reply=pvars.is_reply,
        icmp_type=pvars.icmp_type,
        icmp_code=pvars.icmp_code,
    )


def encode_dual_endpoint_k8s(
    src_egress_groups: tuple[PolicyGroup, ...],
    dst_ingress_groups: tuple[PolicyGroup, ...],
    pvars: PacketVars,
    *,
    ns: str,
    path_id: str = "k8s_dual_endpoint",
    check_state: bool = True,
) -> PathEncoding:
    """Encode Kubernetes dual-endpoint pod-to-pod evaluation (src egress AND dst ingress)."""
    src_pvars = _with_direction(pvars, Direction.EGRESS)
    dst_pvars = _with_direction(pvars, Direction.INGRESS)

    encodings: list[GroupEncoding] = []
    aux: list[z3.BoolRef] = []
    allow_terms: list[z3.BoolRef] = []

    for i, grp in enumerate(src_egress_groups):
        enc = encode_group(
            grp,
            src_pvars,
            ns=f"{ns}_src_{i}",
            check_direction=True,
            check_state=check_state,
            enforce_isolation=True,
        )
        encodings.append(enc)
        aux.extend(enc.aux_constraints)
        allow_terms.append(enc.allow_expr)

    for i, grp in enumerate(dst_ingress_groups):
        enc = encode_group(
            grp,
            dst_pvars,
            ns=f"{ns}_dst_{i}",
            check_direction=True,
            check_state=check_state,
            enforce_isolation=True,
        )
        encodings.append(enc)
        aux.extend(enc.aux_constraints)
        allow_terms.append(enc.allow_expr)

    allow_expr: z3.BoolRef = z3.And(*allow_terms) if len(allow_terms) > 1 else (
        allow_terms[0] if allow_terms else z3.BoolVal(True)
    )
    return PathEncoding(
        path_id=path_id,
        allow_expr=allow_expr,
        group_encodings=tuple(encodings),
        aux_constraints=tuple(aux),
    )


def encode_policy_path(
    policy_set: PolicySet,
    path: PolicyPath,
    pvars: PacketVars,
    *,
    ns: str,
    check_direction: bool = True,
    check_state: bool = True,
) -> PathEncoding:
    """Encode an ordered multi-layer PolicyPath (and optional dual-endpoint layers)."""
    encodings: list[GroupEncoding] = []
    aux: list[z3.BoolRef] = []
    allow_terms: list[z3.BoolRef] = []

    if path.dual_endpoint:
        src_pvars = _with_direction(pvars, Direction.EGRESS)
        dst_pvars = _with_direction(pvars, Direction.INGRESS)
        for i, gid in enumerate(path.src_group_ids):
            grp = policy_set.get_group(gid)
            enc = encode_group(
                grp, src_pvars, ns=f"{ns}_src_{i}", check_direction=True, check_state=check_state
            )
            encodings.append(enc)
            aux.extend(enc.aux_constraints)
            allow_terms.append(enc.allow_expr)
        for i, gid in enumerate(path.dst_group_ids):
            grp = policy_set.get_group(gid)
            enc = encode_group(
                grp, dst_pvars, ns=f"{ns}_dst_{i}", check_direction=True, check_state=check_state
            )
            encodings.append(enc)
            aux.extend(enc.aux_constraints)
            allow_terms.append(enc.allow_expr)

    for i, gid in enumerate(path.group_ids):
        grp = policy_set.get_group(gid)
        enc = encode_group(
            grp,
            pvars,
            ns=f"{ns}_g_{i}",
            check_direction=check_direction,
            check_state=check_state,
        )
        encodings.append(enc)
        aux.extend(enc.aux_constraints)
        allow_terms.append(enc.allow_expr)

    allow_expr: z3.BoolRef = z3.And(*allow_terms) if len(allow_terms) > 1 else (
        allow_terms[0] if allow_terms else z3.BoolVal(True)
    )
    return PathEncoding(
        path_id=path.id,
        allow_expr=allow_expr,
        group_encodings=tuple(encodings),
        aux_constraints=tuple(aux),
    )
