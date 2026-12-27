"""Edge-case tests: CIDR boundaries, port guards, negation, reordering, and stateful semantics."""

from __future__ import annotations

from blastproof.engine import diff_groups
from blastproof.ir import (
    Action,
    Direction,
    EvaluationMode,
    IPv4Interval,
    NormalizedRule,
    PolicyGroup,
    PortRange,
    PortSelector,
    Protocol,
    SourceRef,
    make_ip_selector,
    make_port_selector,
)


def _src() -> SourceRef:
    return SourceRef(file="edge", line=1, parser="synthetic")


def test_port_guard_prevents_icmp_matching_port_rule() -> None:
    """An ANY-protocol rule specifying dst_port=443 must NOT match ICMP packets."""
    before = PolicyGroup(
        id="g",
        name="g",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(),
    )
    after = PolicyGroup(
        id="g",
        name="g",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(
            NormalizedRule(
                id="any-443",
                order=0,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                protocol=Protocol.ANY,
                dst_port=make_port_selector([443]),
                source_ref=_src(),
            ),
        ),
    )
    diff = diff_groups(before, after)
    assert diff.newly_allowed
    # Every newly allowed packet must be TCP or UDP (never ICMP or other proto).
    assert all(w.protocol_number in (6, 17) for w in diff.newly_allowed)


def test_negated_port_on_any_protocol_still_allows_icmp() -> None:
    """An ANY-protocol rule with `! dst_port=22` must still allow ICMP packets."""
    before = PolicyGroup(
        id="g",
        name="g",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(),
    )
    after = PolicyGroup(
        id="g",
        name="g",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(
            NormalizedRule(
                id="not-22",
                order=0,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                protocol=Protocol.ANY,
                dst_port=make_port_selector([22], negated=True),
                source_ref=_src(),
            ),
        ),
    )
    # Restrict compare to ICMP only by placing a preceding TCP/UDP deny in both.
    tcp_udp_deny = [
        NormalizedRule(
            id="deny-tcp",
            order=0,
            direction=Direction.INGRESS,
            action=Action.DENY,
            protocol=Protocol.TCP,
            source_ref=_src(),
        ),
        NormalizedRule(
            id="deny-udp",
            order=1,
            direction=Direction.INGRESS,
            action=Action.DENY,
            protocol=Protocol.UDP,
            source_ref=_src(),
        ),
    ]
    b_icmp = before.model_copy(update={"rules": tuple(tcp_udp_deny)})
    a_icmp = after.model_copy(
        update={
            "rules": (
                *tcp_udp_deny,
                after.rules[0].model_copy(update={"order": 2}),
            )
        }
    )
    diff = diff_groups(b_icmp, a_icmp)
    assert diff.newly_allowed
    assert all(w.protocol_number not in (6, 17) for w in diff.newly_allowed)


def test_cidr_boundaries_and_non_aligned_ranges() -> None:
    before = PolicyGroup(
        id="b",
        name="b",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(
            NormalizedRule(
                id="exact",
                order=0,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.0.0.10/32"]),
                dst_ip=make_ip_selector(["10.0.0.255/32"]),
                protocol=Protocol.TCP,
                dst_port=make_port_selector([0, 65535]),
                source_ref=_src(),
            ),
        ),
    )
    after = PolicyGroup(
        id="b",
        name="b",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(
            NormalizedRule(
                id="range",
                order=0,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.0.0.10/32"]),
                dst_ip=make_ip_selector(["10.0.0.255/32"]),
                protocol=Protocol.TCP,
                dst_port=PortSelector(ranges=(PortRange(start=0, end=0), PortRange(start=65535, end=65535))),
                source_ref=_src(),
            ).model_copy(
                update={
                    "src_ip": make_ip_selector(["10.0.0.10/32", "10.0.0.11/32"]),
                }
            ),
        ),
    )
    # Use a non-aligned IPv4Interval [10.0.0.10, 10.0.0.12]
    iv_non_aligned = IPv4Interval.from_cidr("10.0.0.10/32")
    iv_end = IPv4Interval.from_cidr("10.0.0.12/32")
    after_range = after.model_copy(
        update={
            "rules": (
                after.rules[0].model_copy(
                    update={
                        "src_ip": after.rules[0].src_ip.model_copy(
                            update={"intervals": (IPv4Interval(start=iv_non_aligned.start, end=iv_end.end),)}
                        )
                    }
                ),
            )
        }
    )
    diff = diff_groups(before, after_range)
    assert diff.newly_allowed
    assert not diff.newly_blocked
    assert diff.newly_allowed[0].src_ip in ("10.0.0.11", "10.0.0.12")
    assert diff.newly_allowed[0].dst_port in (0, 65535)


def test_negated_ip_and_protocol_rules() -> None:
    before = PolicyGroup(
        id="neg",
        name="neg",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(
            NormalizedRule(
                id="allow-non-internal",
                order=0,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.0.0.0/8"], negated=True),
                protocol=Protocol.ICMP,
                protocol_negated=True,
                source_ref=_src(),
            ),
        ),
    )
    after = PolicyGroup(
        id="neg",
        name="neg",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(
            NormalizedRule(
                id="allow-all-non-icmp",
                order=0,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                protocol=Protocol.ICMP,
                protocol_negated=True,
                source_ref=_src(),
            ),
        ),
    )
    diff = diff_groups(before, after)
    assert diff.newly_allowed
    assert not diff.newly_blocked
    assert all(w.src_ip.startswith("10.") for w in diff.newly_allowed)
    assert all(w.protocol_number != 1 for w in diff.newly_allowed)


def test_rule_reordering_changes_semantics() -> None:
    r_allow = NormalizedRule(
        id="allow-web",
        order=0,
        priority=10,
        direction=Direction.INGRESS,
        action=Action.ALLOW,
        src_ip=make_ip_selector(["10.0.0.0/24"]),
        dst_port=make_port_selector([443]),
        protocol=Protocol.TCP,
        source_ref=_src(),
    )
    r_deny = NormalizedRule(
        id="deny-all-web",
        order=1,
        priority=20,
        direction=Direction.INGRESS,
        action=Action.DENY,
        src_ip=make_ip_selector(["0.0.0.0/0"]),
        dst_port=make_port_selector([443]),
        protocol=Protocol.TCP,
        source_ref=_src(),
    )
    before = PolicyGroup(
        id="order",
        name="order",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(r_allow, r_deny),
    )
    after = PolicyGroup(
        id="order",
        name="order",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(
            r_deny.model_copy(update={"order": 0, "priority": 10}),
            r_allow.model_copy(update={"order": 1, "priority": 20}),
        ),
    )
    diff = diff_groups(before, after)
    assert not diff.newly_allowed
    assert len(diff.newly_blocked) == 1
    assert diff.newly_blocked[0].src_ip.startswith("10.0.0.")
    assert diff.newly_blocked[0].dst_port == 443


def test_equivalent_policies_with_different_representations() -> None:
    # One /23 vs two adjacent /24s must be proven mathematically identical!
    before = PolicyGroup(
        id="eq",
        name="eq",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        rules=(
            NormalizedRule(
                id="r-23",
                order=0,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.5.0.0/23"]),
                dst_port=make_port_selector([443]),
                protocol=Protocol.TCP,
                source_ref=_src(),
            ),
        ),
    )
    after = PolicyGroup(
        id="eq",
        name="eq",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        rules=(
            NormalizedRule(
                id="r-24a",
                order=0,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.5.0.0/24"]),
                dst_port=make_port_selector([443]),
                protocol=Protocol.TCP,
                source_ref=_src(),
            ),
            NormalizedRule(
                id="r-24b",
                order=1,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.5.1.0/24"]),
                dst_port=make_port_selector([443]),
                protocol=Protocol.TCP,
                source_ref=_src(),
            ),
        ),
    )
    diff = diff_groups(before, after)
    assert diff.is_equivalent is True


def test_audit_negated_ip_shadows_and_creates_unshadow_trap() -> None:
    """A negated IP DENY (! 192.168.0.0/16) must shadow 10.1.0.0/24 ALLOW and trigger trap."""
    from blastproof.engine import RuleAuditStatus, audit_group

    grp = PolicyGroup(
        id="neg-ip-audit",
        name="neg-ip-audit",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            NormalizedRule(
                id="deny-not-192",
                order=0,
                direction=Direction.INGRESS,
                action=Action.DENY,
                src_ip=make_ip_selector(["192.168.0.0/16"], negated=True),
                dst_port=make_port_selector([5432]),
                protocol=Protocol.TCP,
                source_ref=_src(),
            ),
            NormalizedRule(
                id="allow-10-1",
                order=1,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.1.0.0/24"]),
                dst_port=make_port_selector([5432]),
                protocol=Protocol.TCP,
                source_ref=_src(),
            ),
        ),
    )
    res = audit_group(grp)
    by_id = {e.rule_id: e for e in res.entries}
    assert by_id["allow-10-1"].status is RuleAuditStatus.SHADOWED
    assert "deny-not-192" in by_id["allow-10-1"].shadowed_by
    traps = by_id["deny-not-192"].unshadow_traps
    assert any(t.exposed_rule_id == "allow-10-1" and t.exposed_action is Action.ALLOW for t in traps)
    trap_w = next(t.witness for t in traps if t.exposed_rule_id == "allow-10-1")
    assert trap_w.src_ip.startswith("10.1.0.") and trap_w.dst_port == 5432


def test_audit_negated_port_shadows_lower_rule() -> None:
    """A negated port DENY (! dst_port=22) must shadow a dst_port=443 ALLOW below it."""
    from blastproof.engine import RuleAuditStatus, audit_group

    grp = PolicyGroup(
        id="neg-port-audit",
        name="neg-port-audit",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            NormalizedRule(
                id="deny-not-ssh",
                order=0,
                direction=Direction.INGRESS,
                action=Action.DENY,
                dst_port=make_port_selector([22], negated=True),
                protocol=Protocol.TCP,
                source_ref=_src(),
            ),
            NormalizedRule(
                id="allow-https",
                order=1,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                dst_port=make_port_selector([443]),
                protocol=Protocol.TCP,
                source_ref=_src(),
            ),
        ),
    )
    res = audit_group(grp)
    by_id = {e.rule_id: e for e in res.entries}
    assert by_id["allow-https"].status is RuleAuditStatus.SHADOWED
    assert "deny-not-ssh" in by_id["allow-https"].shadowed_by


def test_audit_negated_protocol_shadows_lower_rule() -> None:
    """A negated protocol DENY (! icmp) must shadow a TCP:5432 ALLOW below it."""
    from blastproof.engine import RuleAuditStatus, audit_group

    grp = PolicyGroup(
        id="neg-proto-audit",
        name="neg-proto-audit",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            NormalizedRule(
                id="deny-not-icmp",
                order=0,
                direction=Direction.INGRESS,
                action=Action.DENY,
                protocol=Protocol.ICMP,
                protocol_negated=True,
                source_ref=_src(),
            ),
            NormalizedRule(
                id="allow-db",
                order=1,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                dst_port=make_port_selector([5432]),
                protocol=Protocol.TCP,
                source_ref=_src(),
            ),
        ),
    )
    res = audit_group(grp)
    by_id = {e.rule_id: e for e in res.entries}
    assert by_id["allow-db"].status is RuleAuditStatus.SHADOWED
    assert "deny-not-icmp" in by_id["allow-db"].shadowed_by
