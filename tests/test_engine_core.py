"""Real Z3 verification tests for diff, audit, asymmetry, invariants, and PolicyPath."""

from __future__ import annotations

from blastproof.engine import (
    AsymmetryKind,
    EngineConfig,
    InvariantKind,
    InvariantSet,
    InvariantSpec,
    RuleAuditStatus,
    audit_group,
    check_asymmetry,
    check_path_asymmetry,
    diff_groups,
    diff_policy_paths,
    diff_policy_sets,
    load_invariants_yaml,
    verify_invariants,
)
from blastproof.ir import (
    Action,
    Direction,
    EvaluationMode,
    NormalizedRule,
    PolicyGroup,
    PolicyPath,
    PolicySet,
    Protocol,
    SourceRef,
    cidr_to_interval,
    make_ip_selector,
    make_port_selector,
)


def _rule(
    rid: str,
    order: int,
    *,
    action: Action = Action.ALLOW,
    direction: Direction = Direction.INGRESS,
    src: str | None = None,
    dst: str | None = None,
    sport: int | tuple[int, int] | None = None,
    dport: int | tuple[int, int] | None = None,
    proto: Protocol = Protocol.TCP,
    stateful: bool = False,
    icmp_type: int | None = None,
    icmp_code: int | None = None,
    enabled: bool = True,
) -> NormalizedRule:
    return NormalizedRule(
        id=rid,
        order=order,
        priority=(order + 1) * 10,
        direction=direction,
        action=action,
        stateful=stateful,
        src_ip=make_ip_selector([src]) if src else make_ip_selector(None),
        dst_ip=make_ip_selector([dst]) if dst else make_ip_selector(None),
        src_port=make_port_selector([sport]) if sport is not None else make_port_selector(None),
        dst_port=make_port_selector([dport]) if dport is not None else make_port_selector(None),
        protocol=proto,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        enabled=enabled,
        source_ref=SourceRef(file="test", line=order + 1, parser="synthetic"),
    )


def test_diff_detects_newly_allowed_and_blocked_classes() -> None:
    before = PolicyGroup(
        id="fw",
        name="fw",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            _rule("allow-https", 0, src="10.0.0.0/24", dst="10.1.0.10/32", dport=443),
            _rule("deny-db", 1, action=Action.DENY, dst="10.1.0.20/32", dport=5432),
        ),
    )
    after = PolicyGroup(
        id="fw",
        name="fw",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            # Narrow HTTPS -> blocks 10.0.0.128/25
            _rule("allow-https", 0, src="10.0.0.0/25", dst="10.1.0.10/32", dport=443),
            # Accidentally allow DB TCP & UDP
            _rule("allow-db-any", 1, action=Action.ALLOW, dst="10.1.0.20/32", dport=5432, proto=Protocol.ANY),
        ),
    )

    res = diff_groups(before, after, config=EngineConfig(max_witnesses_per_pair=4))
    assert not res.is_equivalent
    assert res.unknown_queries == 0
    assert len(res.newly_allowed) >= 2
    protos = {w.protocol for w in res.newly_allowed}
    assert "tcp" in protos and "udp" in protos
    assert all(w.dst_ip == "10.1.0.20" and w.dst_port == 5432 for w in res.newly_allowed)

    assert len(res.newly_blocked) >= 1
    bw = res.newly_blocked[0]
    assert bw.dst_ip == "10.1.0.10"
    assert bw.dst_port == 443
    assert bw.src_ip.startswith("10.0.0.")


def test_diff_witness_cap_sets_truncated() -> None:
    before = PolicyGroup(
        id="empty",
        name="empty",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(),
    )
    after = PolicyGroup(
        id="empty",
        name="empty",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(_rule("wide", 0, proto=Protocol.ANY),),
    )
    res = diff_groups(before, after, config=EngineConfig(max_witnesses_per_pair=2, total_witness_cap=2))
    assert res.truncated is True
    assert len(res.newly_allowed) == 2


def test_diff_policy_sets_handles_added_and_removed_groups() -> None:
    g_old = PolicyGroup(
        id="removed",
        name="removed",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        rules=(_rule("r1", 0, dport=8080),),
    )
    g_new = PolicyGroup(
        id="added",
        name="added",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        rules=(_rule("r2", 0, dport=9090),),
    )
    results = diff_policy_sets(
        PolicySet(name="b", groups=(g_old,)),
        PolicySet(name="a", groups=(g_new,)),
    )
    by_id = {r.scope: r for r in results}
    assert by_id["removed"].newly_blocked
    assert by_id["added"].newly_allowed


def test_audit_shadowed_partial_redundant_and_unshadow_trap() -> None:
    grp = PolicyGroup(
        id="acl",
        name="acl",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            # r0 blocks 10.0.0.0/16 -> DB:5432
            _rule("r0-deny-db-block", 0, action=Action.DENY, src="10.0.0.0/16", dst="10.2.0.10/32", dport=5432),
            # r1 completely shadowed by r0
            _rule("r1-shadowed-allow", 1, action=Action.ALLOW, src="10.0.1.0/24", dst="10.2.0.10/32", dport=5432),
            # r2 partially shadowed by r0 (10.0.0.0/16 blocked, rest of 10.0.0.0/8 allowed)
            _rule("r2-partial-allow", 2, action=Action.ALLOW, src="10.0.0.0/8", dst="10.2.0.10/32", dport=5432),
            # r3 redundant deny (default is already DENY and nothing below matches)
            _rule("r3-redundant-deny", 3, action=Action.DENY, src="192.168.0.0/16", dst="10.2.0.10/32", dport=5432),
            # r4 disabled
            _rule("r4-disabled", 4, action=Action.ALLOW, enabled=False),
        ),
    )

    res = audit_group(grp)
    assert res.unknown_queries == 0
    by_id = {e.rule_id: e for e in res.entries}

    assert by_id["r0-deny-db-block"].status is RuleAuditStatus.ACTIVE
    assert by_id["r1-shadowed-allow"].status is RuleAuditStatus.SHADOWED
    assert "r0-deny-db-block" in by_id["r1-shadowed-allow"].shadowed_by
    assert by_id["r2-partial-allow"].status is RuleAuditStatus.PARTIALLY_SHADOWED
    assert by_id["r3-redundant-deny"].status is RuleAuditStatus.REDUNDANT
    assert by_id["r4-disabled"].status is RuleAuditStatus.DISABLED

    # Deleting r0 must prove an unshadow-on-delete trap exposing r1 (ALLOW)!
    traps = by_id["r0-deny-db-block"].unshadow_traps
    assert any(t.exposed_rule_id == "r1-shadowed-allow" and t.exposed_action is Action.ALLOW for t in traps)
    r1_trap = next(t for t in traps if t.exposed_rule_id == "r1-shadowed-allow")
    assert r1_trap.witness.dst_ip == "10.2.0.10"
    assert r1_trap.witness.dst_port == 5432


def test_audit_unshadow_skips_intervening_rule() -> None:
    grp = PolicyGroup(
        id="trap",
        name="trap",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            _rule("r0-deny-all-5432", 0, action=Action.DENY, src="10.0.0.0/16", dport=5432),
            _rule("r1-deny-sub", 1, action=Action.DENY, src="10.0.1.0/24", dport=5432),
            _rule("r2-allow-all-5432", 2, action=Action.ALLOW, src="10.0.0.0/16", dport=5432),
        ),
    )
    res = audit_group(grp)
    traps = res.unshadow_traps
    r2_traps = [t for t in traps if t.removed_rule_id == "r0-deny-all-5432" and t.exposed_rule_id == "r2-allow-all-5432"]
    assert len(r2_traps) == 1
    # Witness must NOT be inside 10.0.1.0/24 because r1 would still catch it.
    assert not r2_traps[0].witness.src_ip.startswith("10.0.1.")


def test_audit_union_of_allows_redundancy() -> None:
    sg = PolicyGroup(
        id="sg",
        name="sg",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        rules=(
            _rule("wide", 0, src="10.0.0.0/16", dport=443),
            _rule("narrow", 1, src="10.0.5.0/24", dport=443),
            _rule("unique", 2, src="172.16.0.0/16", dport=443),
        ),
    )
    res = audit_group(sg)
    by_id = {e.rule_id: e for e in res.entries}
    assert by_id["wide"].status is RuleAuditStatus.ACTIVE
    assert by_id["unique"].status is RuleAuditStatus.ACTIVE
    assert by_id["narrow"].status is RuleAuditStatus.REDUNDANT
    assert "wide" in by_id["narrow"].shadowed_by


def test_asymmetry_outbound_inbound_icmp_echo_and_pmtud() -> None:
    nacl = PolicyGroup(
        id="nacl-broken",
        name="nacl-broken",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        stateful=False,
        rules=(
            # Outbound HTTPS allowed, NO ephemeral ingress return rule!
            _rule("eg-https", 0, direction=Direction.EGRESS, dport=443, proto=Protocol.TCP),
            # Inbound SSH allowed, NO ephemeral egress return rule!
            _rule("in-ssh", 1, direction=Direction.INGRESS, dport=22, proto=Protocol.TCP),
            # Outbound ICMP Echo Request allowed, NO Echo Reply ingress!
            _rule("eg-echo", 2, direction=Direction.EGRESS, proto=Protocol.ICMP, icmp_type=8, icmp_code=0),
        ),
    )

    res = check_asymmetry(nacl)
    kinds = {f.kind for f in res.findings}
    assert AsymmetryKind.OUTBOUND_INITIATED in kinds
    assert AsymmetryKind.INBOUND_INITIATED in kinds
    assert AsymmetryKind.ICMP_ECHO in kinds
    assert AsymmetryKind.ICMP_PMTUD in kinds

    echo_f = next(f for f in res.findings if f.kind is AsymmetryKind.ICMP_ECHO)
    assert echo_f.forward_witness.src_port is None
    assert echo_f.forward_witness.icmp_type == 8
    assert echo_f.blocked_return_witness.icmp_type == 0
    assert echo_f.blocked_return_witness.icmp_code == 0

    pmtud_f = next(f for f in res.findings if f.kind is AsymmetryKind.ICMP_PMTUD)
    assert pmtud_f.blocked_return_witness.icmp_type == 3
    assert pmtud_f.blocked_return_witness.icmp_code == 4


def test_stateful_group_has_zero_asymmetry() -> None:
    sg = PolicyGroup(
        id="sg-stateful",
        name="sg-stateful",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        stateful=True,
        rules=(_rule("eg-443", 0, direction=Direction.EGRESS, dport=443),),
    )
    res = check_asymmetry(sg)
    assert res.findings == ()


def test_mixed_path_asymmetry_detects_stateless_nacl_layer() -> None:
    nacl = PolicyGroup(
        id="nacl",
        name="nacl",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        stateful=False,
        rules=(_rule("eg-443", 0, direction=Direction.EGRESS, dport=443),),
    )
    sg = PolicyGroup(
        id="sg",
        name="sg",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        stateful=True,
        rules=(_rule("sg-eg-443", 0, direction=Direction.EGRESS, dport=443),),
    )
    path = PolicyPath(id="app-out", name="app-out", group_ids=("nacl", "sg"))
    ps = PolicySet(name="mixed", groups=(nacl, sg), paths=(path,))
    res = check_path_asymmetry(ps, path)
    assert any(f.kind is AsymmetryKind.OUTBOUND_INITIATED for f in res.findings)


def test_dual_endpoint_k8s_path_diff() -> None:
    # Before: src egress allows DB 5432, dst ingress isolates DB pods and allows only payments.
    src_eg_before = PolicyGroup(
        id="src-eg",
        name="src-eg",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        direction=Direction.EGRESS,
        stateful=True,
        isolated_cidrs=(cidr_to_interval("10.40.0.0/24"),),
        rules=(_rule("eg-db", 0, direction=Direction.EGRESS, dst="10.50.0.0/24", dport=5432),),
    )
    dst_in_before = PolicyGroup(
        id="dst-in",
        name="dst-in",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        direction=Direction.INGRESS,
        stateful=True,
        isolated_cidrs=(cidr_to_interval("10.50.0.0/24"),),
        rules=(_rule("in-pay", 0, direction=Direction.INGRESS, src="10.40.0.10/32", dst="10.50.0.0/24", dport=5432),),
    )
    # After: dst ingress adds a broader allow for 10.40.0.0/24.
    dst_in_after = dst_in_before.model_copy(
        update={
            "rules": (
                *dst_in_before.rules,
                _rule("in-all-pay", 1, direction=Direction.INGRESS, src="10.40.0.0/24", dst="10.50.0.0/24", dport=5432),
            )
        }
    )
    path = PolicyPath(
        id="pod-to-db",
        name="pod-to-db",
        src_group_ids=("src-eg",),
        dst_group_ids=("dst-in",),
        dual_endpoint=True,
    )
    b_set = PolicySet(name="b", groups=(src_eg_before, dst_in_before), paths=(path,))
    a_set = PolicySet(name="a", groups=(src_eg_before, dst_in_after), paths=(path,))

    diff = diff_policy_paths(b_set, a_set, "pod-to-db")
    assert diff.newly_allowed
    assert not diff.newly_blocked
    # Newly allowed packet must come from 10.40.0.0/24 (not .10) to 10.50.0.0/24:5432
    w = diff.newly_allowed[0]
    assert w.src_ip.startswith("10.40.0.") and w.src_ip != "10.40.0.10"
    assert w.dst_ip.startswith("10.50.0.") and w.dst_port == 5432


def test_invariants_yaml_and_path_verification() -> None:
    nacl = PolicyGroup(
        id="nacl",
        name="nacl",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        rules=(
            _rule("allow-vault", 0, direction=Direction.EGRESS, src="10.1.0.5/32", dst="10.9.0.5/32", dport=8200),
            _rule("bad-inet-db", 1, direction=Direction.INGRESS, src="0.0.0.0/0", dst="10.2.0.9/32", dport=5432),
        ),
    )
    sg = PolicyGroup(
        id="sg",
        name="sg",
        evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
        stateful=True,
        rules=(
            _rule("sg-vault", 0, direction=Direction.EGRESS, src="10.1.0.5/32", dst="10.9.0.5/32", dport=8200),
            _rule("sg-db", 1, direction=Direction.INGRESS, src="0.0.0.0/0", dst="10.2.0.9/32", dport=5432),
        ),
    )
    path = PolicyPath(id="edge-to-core", name="edge-to-core", group_ids=("nacl", "sg"))
    ps = PolicySet(name="prod", groups=(nacl, sg), paths=(path,))

    raw_yaml = """
version: "1.0"
invariants:
  - id: no-inet-db
    description: No internet access to PostgreSQL
    kind: must_block
    src_ip: 0.0.0.0/0
    dst_ip: 10.2.0.9/32
    dst_port: 5432
    protocol: tcp
    direction: ingress
    target_path_id: edge-to-core
  - id: payments-to-vault
    description: Payments service must reach Vault 8200
    kind: must_allow
    src_ip: 10.1.0.5/32
    dst_ip: 10.9.0.5/32
    dst_port: 8200
    protocol: tcp
    direction: egress
    target_path_id: edge-to-core
"""
    inv_set = load_invariants_yaml(raw_yaml)
    assert isinstance(inv_set, InvariantSet)
    report = verify_invariants(ps, inv_set)
    assert not report.all_passed
    by_id = {r.invariant_id: r for r in report.results}
    assert by_id["no-inet-db"].passed is False
    assert by_id["no-inet-db"].violation_witness is not None
    assert by_id["no-inet-db"].violation_witness.dst_port == 5432
    assert by_id["payments-to-vault"].passed is True

    # Confirm group-targeted invariant too
    ok_set = InvariantSet(
        invariants=(
            InvariantSpec(
                id="no-ssh",
                kind=InvariantKind.MUST_BLOCK,
                dst_port=22,
                protocol=Protocol.TCP,
                direction=Direction.INGRESS,
                target_group_id="nacl",
            ),
        )
    )
    ok_report = verify_invariants(ps, ok_set)
    assert ok_report.all_passed is True
