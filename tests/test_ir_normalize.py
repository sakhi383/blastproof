"""Tests for IR Pydantic v2 validators, canonicalization, and K8s policyTypes inference."""

from __future__ import annotations

import pytest
from blastproof.ir import (
    Action,
    Direction,
    EvaluationMode,
    IPSelector,
    IPv4Interval,
    NormalizedRule,
    PolicyGroup,
    PolicyPath,
    PolicySet,
    PortRange,
    PortSelector,
    Protocol,
    SourceRef,
    canonicalize_group,
    cidr_to_interval,
    infer_k8s_policy_types,
    intersect_ipv4_intervals,
    make_ip_selector,
    make_port_selector,
    merge_ipv4_intervals,
    merge_port_ranges,
    subtract_ipv4_intervals,
    subtract_port_ranges,
)
from pydantic import ValidationError


def _src() -> SourceRef:
    return SourceRef(file="test", line=1, parser="synthetic")


def test_interval_and_port_bound_validators() -> None:
    with pytest.raises(ValidationError, match="must be <= end"):
        IPv4Interval(start=100, end=50)
    with pytest.raises(ValidationError, match="must be <= end"):
        PortRange(start=443, end=80)


def test_selector_negated_and_any_rejected() -> None:
    with pytest.raises(ValidationError, match="negated=True and match_any=True"):
        IPSelector(intervals=(), negated=True, match_any=True)
    with pytest.raises(ValidationError, match="negated=True and match_any=True"):
        PortSelector(ranges=(), negated=True, match_any=True)
    with pytest.raises(ValidationError, match="at least one interval"):
        IPSelector(intervals=(), negated=False, match_any=False)
    with pytest.raises(ValidationError, match="at least one port range"):
        PortSelector(ranges=(), negated=False, match_any=False)


def test_union_of_allows_rejects_deny_rule() -> None:
    deny_rule = NormalizedRule(
        id="r1",
        order=0,
        direction=Direction.INGRESS,
        action=Action.DENY,
        source_ref=_src(),
    )
    with pytest.raises(ValidationError, match="cannot contain DENY rule"):
        PolicyGroup(
            id="sg-1",
            name="sg-1",
            evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
            rules=(deny_rule,),
        )
    with pytest.raises(ValidationError, match="default_action=DENY"):
        PolicyGroup(
            id="sg-2",
            name="sg-2",
            evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
            default_action=Action.ALLOW,
            rules=(),
        )


def test_rule_protocol_and_icmp_validators() -> None:
    with pytest.raises(ValidationError, match="conflicts with protocol"):
        NormalizedRule(
            id="r1",
            order=0,
            direction=Direction.INGRESS,
            action=Action.ALLOW,
            protocol=Protocol.TCP,
            protocol_number=17,
            source_ref=_src(),
        )
    with pytest.raises(ValidationError, match="icmp_code requires icmp_type"):
        NormalizedRule(
            id="r2",
            order=0,
            direction=Direction.INGRESS,
            action=Action.ALLOW,
            protocol=Protocol.ICMP,
            icmp_code=4,
            source_ref=_src(),
        )
    with pytest.raises(ValidationError, match="only valid for ICMP or ANY"):
        NormalizedRule(
            id="r3",
            order=0,
            direction=Direction.INGRESS,
            action=Action.ALLOW,
            protocol=Protocol.TCP,
            icmp_type=8,
            source_ref=_src(),
        )
    with pytest.raises(ValidationError, match="protocol_negated=True"):
        NormalizedRule(
            id="r4",
            order=0,
            direction=Direction.INGRESS,
            action=Action.ALLOW,
            protocol=Protocol.ANY,
            protocol_negated=True,
            source_ref=_src(),
        )


def test_policy_path_and_set_reference_validators() -> None:
    with pytest.raises(ValidationError, match="at least one PolicyGroup"):
        PolicyPath(id="p1", name="empty")
    with pytest.raises(ValidationError, match="both src_group_ids and dst_group_ids"):
        PolicyPath(id="p2", name="half-dual", src_group_ids=("g1",), dual_endpoint=True)

    g1 = PolicyGroup(
        id="g1",
        name="g1",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
    )
    with pytest.raises(ValidationError, match="unknown PolicyGroup 'missing'"):
        PolicySet(
            name="ps",
            groups=(g1,),
            paths=(PolicyPath(id="p3", name="bad", group_ids=("g1", "missing")),),
        )


def test_interval_merge_subtract_intersect_and_cidr_alignment() -> None:
    a = cidr_to_interval("10.0.0.0/24")
    b = cidr_to_interval("10.0.1.0/24")
    merged = merge_ipv4_intervals([a, b])
    assert len(merged) == 1
    assert merged[0].to_cidrs() == ["10.0.0.0/23"]
    assert merged[0].as_cidr_if_aligned() is not None

    # Subtract a /26 inside 10.0.0.0/24
    diff = subtract_ipv4_intervals([a], [cidr_to_interval("10.0.0.64/26")])
    assert len(diff) == 2
    assert diff[0].to_cidrs() == ["10.0.0.0/26"]
    assert diff[1].to_cidrs() == ["10.0.0.128/25"]

    inter = intersect_ipv4_intervals([cidr_to_interval("10.0.0.0/23")], [cidr_to_interval("10.0.1.128/25")])
    assert len(inter) == 1
    assert inter[0].to_cidrs() == ["10.0.1.128/25"]

    non_aligned = IPv4Interval(start=cidr_to_interval("10.0.0.10").start, end=cidr_to_interval("10.0.0.20").end)
    assert non_aligned.as_cidr_if_aligned() is None


def test_port_merge_subtract_and_selectors() -> None:
    merged = merge_port_ranges([PortRange(start=80, end=80), PortRange(start=81, end=85), PortRange(start=443, end=443)])
    assert [(r.start, r.end) for r in merged] == [(80, 85), (443, 443)]

    rem = subtract_port_ranges([PortRange(start=1, end=100)], [PortRange(start=22, end=22)])
    assert [(r.start, r.end) for r in rem] == [(1, 21), (23, 100)]

    assert make_ip_selector(["0.0.0.0/0"]).match_any is True
    assert make_port_selector(["0-65535"]).match_any is True
    excl = make_ip_selector(["0.0.0.0/0"], except_cidrs=["10.0.0.0/8"])
    assert excl.match_any is False
    assert len(excl.intervals) == 2


def test_canonicalize_group_sorts_and_normalizes() -> None:
    r1 = NormalizedRule(
        id="r-low-prio",
        order=0,
        priority=20,
        direction=Direction.INGRESS,
        action=Action.DENY,
        dst_port=make_port_selector([80, 81]),
        protocol=Protocol.TCP,
        source_ref=_src(),
    )
    r2 = NormalizedRule(
        id="r-high-prio",
        order=1,
        priority=10,
        direction=Direction.INGRESS,
        action=Action.ALLOW,
        src_ip=make_ip_selector(["10.0.0.0/24", "10.0.1.0/24"]),
        protocol=Protocol.TCP,
        source_ref=_src(),
    )
    grp = PolicyGroup(
        id="g",
        name="g",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(r1, r2),
    )
    canon = canonicalize_group(grp)
    assert [r.id for r in canon.rules] == ["r-high-prio", "r-low-prio"]
    assert [r.order for r in canon.rules] == [0, 1]
    assert len(canon.rules[0].src_ip.intervals) == 1
    assert canon.rules[1].dst_port.ranges == (PortRange(start=80, end=81),)


def test_infer_k8s_policy_types_exact_spec() -> None:
    assert infer_k8s_policy_types(None, has_egress_field=False) == (Direction.INGRESS,)
    assert infer_k8s_policy_types(None, has_egress_field=True) == (
        Direction.INGRESS,
        Direction.EGRESS,
    )
    assert infer_k8s_policy_types(["Egress"], has_egress_field=False) == (Direction.EGRESS,)
    assert infer_k8s_policy_types(["Egress", "Ingress"], has_egress_field=True) == (
        Direction.EGRESS,
        Direction.INGRESS,
    )
    assert infer_k8s_policy_types([], has_egress_field=True) == (
        Direction.INGRESS,
        Direction.EGRESS,
    )
