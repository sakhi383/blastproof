"""Parser tests covering iptables, nftables, Terraform, Kubernetes, and enterprise fixture recall."""

from __future__ import annotations

import json
from pathlib import Path

from blastproof.engine import (
    AsymmetryKind,
    audit_group,
    check_asymmetry,
    diff_groups,
    load_invariants_yaml,
    verify_invariants,
)
from blastproof.ir import Action, ConnectionState, Direction, Protocol, parse_ipv4_int
from blastproof.parsers import (
    parse_file,
    parse_iptables_save,
    parse_kubernetes_yaml,
    parse_nftables_json,
    parse_terraform_plan,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def test_iptables_chains_goto_return_log_reject_and_conntrack() -> None:
    rules = """
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080
COMMIT
*filter
:INPUT DROP [0:0]
:OUTPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:USER_ALLOW - [0:0]
:GOTO_CHAIN - [0:0]
:CYCLE_A - [0:0]
:CYCLE_B - [0:0]
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -p tcp --dport 22 -j LOG --log-prefix "ssh "
-A INPUT -p tcp --dport 22 -j USER_ALLOW
-A INPUT -p tcp --dport 22 -j REJECT --reject-with tcp-reset
-A INPUT -s 10.20.0.0/24 -g GOTO_CHAIN
-A INPUT -s 10.20.0.5/32 -j ACCEPT
-A INPUT -p udp --dport 5353 -j CYCLE_A
-A USER_ALLOW -s 10.0.0.5/32 -j ACCEPT
-A USER_ALLOW -j RETURN
-A GOTO_CHAIN -p tcp --dport 8443 -j ACCEPT
-A GOTO_CHAIN -j RETURN
-A CYCLE_A -j CYCLE_B
-A CYCLE_B -j CYCLE_A
-A OUTPUT -p tcp --dport 443 -j ACCEPT
-A FORWARD -s 10.1.0.0/24 -d 10.2.0.0/24 -j ACCEPT
COMMIT
"""
    ps = parse_iptables_save(rules, source_file="test.rules")
    group_ids = {g.id for g in ps.groups}
    assert group_ids == {"iptables-input", "iptables-output", "iptables-forward"}

    # Warnings emitted for skipped *nat, non-terminating LOG, and cycle
    warn_text = "\n".join(ps.warnings)
    assert "*nat" in warn_text
    assert "LOG" in warn_text
    assert "cycle detected" in warn_text.lower()

    inp = ps.get_group("iptables-input")
    # First rule keeps ESTABLISHED,RELATED conntrack scope
    assert inp.rules[0].conn_state is ConnectionState.ESTABLISHED_RELATED
    assert inp.rules[0].stateful is True
    assert inp.rules[0].action is Action.ALLOW

    # USER_ALLOW ACCEPT precedes REJECT (which maps to DENY with metadata)
    ssh_accept = next(r for r in inp.rules if r.action is Action.ALLOW and "USER_ALLOW" in (r.source_ref.rule_id or ""))
    ssh_reject = next(r for r in inp.rules if r.source_ref.metadata.get("original_target") == "REJECT")
    assert ssh_accept.order < ssh_reject.order
    assert ssh_reject.action is Action.DENY
    assert "preceded_by_log" in ssh_accept.source_ref.metadata or "preceded_by_log" in ssh_reject.source_ref.metadata


def test_nftables_json_parser() -> None:
    payload = {
        "nftables": [
            {"chain": {"family": "inet", "table": "filter", "name": "input", "hook": "input", "policy": "drop"}},
            {
                "rule": {
                    "family": "inet",
                    "table": "filter",
                    "chain": "input",
                    "handle": 7,
                    "expr": [
                        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "10.0.0.0", "len": 8}}}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"range": [8000, 8080]}}},
                        {"counter": {}},
                        {"accept": None},
                    ],
                }
            },
            {
                "rule": {
                    "family": "inet",
                    "table": "filter",
                    "chain": "input",
                    "handle": 8,
                    "expr": [
                        {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "192.168.1.1"}},
                        {"log": {"prefix": "drop"}},
                        {"reject": None},
                    ],
                }
            },
        ]
    }
    ps = parse_nftables_json(json.dumps(payload))
    g = ps.get_group("nft-inet-filter-input")
    assert g.default_action is Action.DENY
    assert len(g.rules) == 2
    assert g.rules[0].action is Action.ALLOW
    assert g.rules[0].dst_port.ranges[0].start == 8000
    assert g.rules[0].dst_port.ranges[0].end == 8080
    assert g.rules[1].action is Action.DENY
    assert g.rules[1].src_ip.negated is True
    assert any("log" in w.lower() for w in ps.warnings)


def test_terraform_sg_variants_sg_refs_and_icmp_mapping() -> None:
    plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_security_group.db",
                        "type": "aws_security_group",
                        "name": "db",
                        "values": {
                            "id": "sg-db",
                            "name": "db-sg",
                            "ingress": [
                                {"protocol": "icmp", "from_port": 8, "to_port": 0, "cidr_blocks": ["10.0.0.0/8"]},
                                {"protocol": "icmp", "from_port": -1, "to_port": -1, "cidr_blocks": ["10.60.0.0/24"]},
                            ],
                            "egress": [],
                        },
                    },
                    {
                        "address": "aws_security_group_rule.app_to_db",
                        "type": "aws_security_group_rule",
                        "name": "app_to_db",
                        "values": {
                            "security_group_id": "sg-db",
                            "type": "ingress",
                            "protocol": "tcp",
                            "from_port": 5432,
                            "to_port": 5432,
                            "source_security_group_id": "sg-app",
                        },
                    },
                    {
                        "address": "aws_vpc_security_group_ingress_rule.mon",
                        "type": "aws_vpc_security_group_ingress_rule",
                        "name": "mon",
                        "values": {
                            "security_group_id": "sg-db",
                            "ip_protocol": "tcp",
                            "from_port": 9100,
                            "to_port": 9100,
                            "referenced_security_group_id": "sg-missing",
                        },
                    },
                ]
            }
        }
    }
    ps = parse_terraform_plan(plan, sg_inventory={"sg-app": ["10.20.0.0/24"]})
    sg = ps.get_group("aws-sg-sg-db")
    icmp_rules = [r for r in sg.rules if r.protocol is Protocol.ICMP]
    assert len(icmp_rules) == 2
    assert icmp_rules[0].icmp_type == 8 and icmp_rules[0].icmp_code == 0
    assert icmp_rules[0].dst_port.match_any is True
    assert icmp_rules[1].icmp_type is None and icmp_rules[1].icmp_code is None
    # Unresolved SG-to-SG reference emits explicit warning
    assert any("sg-missing" in w for w in ps.warnings)
    # Resolved SG-to-SG rule maps to 10.20.0.0/24:5432
    assert any(r.dst_port.ranges and r.dst_port.ranges[0].start == 5432 for r in sg.rules)


def test_kubernetes_exact_semantics_and_endport_except() -> None:
    inv_yaml = """
namespaces:
  app: {env: prod}
  other: {env: prod}
  dev: {env: dev}
pods:
  - {name: api, namespace: app, ip: 10.1.0.10, labels: {role: api}}
  - {name: web-prod, namespace: app, ip: 10.1.0.20, labels: {role: web}}
  - {name: web-other, namespace: other, ip: 10.2.0.20, labels: {role: web}}
  - {name: other-role, namespace: other, ip: 10.2.0.30, labels: {role: batch}}
  - {name: web-dev, namespace: dev, ip: 10.3.0.20, labels: {role: web}}
"""
    pol_yaml = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-netpol
  namespace: app
spec:
  podSelector:
    matchLabels: {role: api}
  ingress:
    - from:
        # ANDed: must be role=web AND env=prod (matches web-prod AND web-other, NOT other-role or web-dev)
        - namespaceSelector: {matchLabels: {env: prod}}
          podSelector: {matchLabels: {role: web}}
        # ORed separate item, omitted namespaceSelector -> own ns (app) only
        - podSelector: {matchLabels: {role: web}}
        # ipBlock with except subtraction
        - ipBlock:
            cidr: 198.51.100.0/24
            except: [198.51.100.128/25]
      ports:
        - protocol: TCP
          port: 8000
          endPort: 8005
  egress: []
"""
    ps = parse_kubernetes_yaml(pol_yaml, inventory_yaml=inv_yaml)
    # Omitted policyTypes with egress key present => BOTH Ingress & Egress groups created!
    in_grp = ps.get_group("k8s-app-ingress")
    eg_grp = ps.get_group("k8s-app-egress")
    assert eg_grp.rules == ()  # egress: [] denies all egress for isolated pod
    assert len(eg_grp.isolated_cidrs) == 1

    # Check endPort 8000-8005
    assert all(r.dst_port.ranges[0].start == 8000 and r.dst_port.ranges[0].end == 8005 for r in in_grp.rules)
    # Check ANDed peer matches web-prod (10.1.0.20) and web-other (10.2.0.20) ONLY
    first_peer = in_grp.rules[0]
    assert any(iv.contains_ip(parse_ipv4_int("10.1.0.20")) for iv in first_peer.src_ip.intervals)
    assert any(iv.contains_ip(parse_ipv4_int("10.2.0.20")) for iv in first_peer.src_ip.intervals)
    assert not any(iv.contains_ip(parse_ipv4_int("10.2.0.30")) for iv in first_peer.src_ip.intervals)
    assert not any(iv.contains_ip(parse_ipv4_int("10.3.0.20")) for iv in first_peer.src_ip.intervals)
    # Check ipBlock.except subtracted 198.51.100.128/25
    ipb_rule = in_grp.rules[2]
    assert any(iv.contains_ip(parse_ipv4_int("198.51.100.10")) for iv in ipb_rule.src_ip.intervals)
    assert not any(iv.contains_ip(parse_ipv4_int("198.51.100.200")) for iv in ipb_rule.src_ip.intervals)
    # Dual-endpoint PolicyPath created
    assert ps.get_path("k8s-pod-to-pod").dual_endpoint is True


def test_enterprise_fixture_ground_truth_recall() -> None:
    """Assert 100% recall on every planted bug in fixtures/ground_truth.json via real Z3."""
    gt = json.loads((FIXTURES / "ground_truth.json").read_text(encoding="utf-8"))
    bugs = gt["planted_bugs"]

    # 1. Terraform NACL & SG before/after
    tf_before = parse_file(
        FIXTURES / "enterprise_before/tfplan.json",
        inventory_path=FIXTURES / "enterprise_before/sg_inventory.json",
    )
    tf_after = parse_file(
        FIXTURES / "enterprise_after/tfplan.json",
        inventory_path=FIXTURES / "enterprise_after/sg_inventory.json",
    )
    nacl_before = tf_before.get_group("aws-nacl-acl-prod-app")
    audit = audit_group(nacl_before)

    shadowed_nums = {
        next(r for r in nacl_before.rules if r.id == e.rule_id).priority
        for e in audit.shadowed_rules
    }
    for expected in bugs["nacl_shadowed_rules"]:
        assert expected["rule_number"] in shadowed_nums

    trap_spec = bugs["nacl_unshadow_on_delete_trap"]
    found_trap = False
    for t in audit.unshadow_traps:
        rem = next(r for r in nacl_before.rules if r.id == t.removed_rule_id)
        exp = next(r for r in nacl_before.rules if r.id == t.exposed_rule_id)
        if (
            rem.priority == trap_spec["removed_rule_number"]
            and exp.priority == trap_spec["exposed_rule_number"]
            and exp.action is Action.ALLOW
        ):
            found_trap = True
            assert t.witness.dst_port == trap_spec["dst_port"]
    assert found_trap, "Failed to detect planted unshadow-on-delete trap in NACL"

    asym = check_asymmetry(nacl_before)
    asym_kinds = {f.kind for f in asym.findings}
    assert AsymmetryKind.OUTBOUND_INITIATED in asym_kinds
    assert AsymmetryKind.ICMP_PMTUD in asym_kinds

    # 2. iptables shadowed rule
    ipt_before = parse_file(FIXTURES / "enterprise_before/iptables.rules")
    ipt_audit = audit_group(ipt_before.get_group("iptables-input"))
    assert len(ipt_audit.shadowed_rules) >= 1
    assert any("LOG" in w for w in ipt_before.warnings)

    # 3. Kubernetes invariants before (all pass) vs after (exact planted violations)
    k8s_before = parse_file(
        FIXTURES / "enterprise_before/networkpolicies.yaml",
        inventory_path=FIXTURES / "enterprise_before/k8s_inventory.yaml",
    )
    k8s_after = parse_file(
        FIXTURES / "enterprise_after/networkpolicies.yaml",
        inventory_path=FIXTURES / "enterprise_after/k8s_inventory.yaml",
    )
    inv_set = load_invariants_yaml(FIXTURES / "invariants.yaml")

    # Split invariants by target namespace/set
    tf_invs = inv_set.model_copy(
        update={"invariants": tuple(i for i in inv_set.invariants if i.target_group_id)}
    )
    k8s_invs = inv_set.model_copy(
        update={"invariants": tuple(i for i in inv_set.invariants if i.target_path_id)}
    )

    assert verify_invariants(tf_before, tf_invs).all_passed is True
    assert verify_invariants(k8s_before, k8s_invs).all_passed is True

    tf_after_rep = verify_invariants(tf_after, tf_invs)
    k8s_after_rep = verify_invariants(k8s_after, k8s_invs)
    after_by_id = {r.invariant_id: r.passed for r in (*tf_after_rep.results, *k8s_after_rep.results)}

    for inv_id in bugs["after_invariant_violations"]:
        assert after_by_id[inv_id] is False, f"Expected invariant {inv_id} to fail on after fixture"
    for inv_id in bugs["after_invariant_passes"]:
        assert after_by_id[inv_id] is True, f"Expected invariant {inv_id} to pass on after fixture"

    # 4. NACL diff catches newly allowed DB exposure and newly blocked stale rule
    nacl_after = tf_after.get_group("aws-nacl-acl-prod-app")
    nacl_diff = diff_groups(nacl_before, nacl_after)
    assert any(w.dst_port == 5432 for w in nacl_diff.newly_allowed)
    assert any(w.dst_port == 9999 for w in nacl_diff.newly_blocked)

    # 5. nftables fixture parses cleanly
    nft_ps = parse_file(FIXTURES / "enterprise_before/nftables.json")
    assert len(nft_ps.get_group("nft-inet-filter-input").rules) == 3
    assert any("log" in w.lower() for w in nft_ps.warnings)

    # 6. Traffic fixture files exist and are non-empty
    assert (FIXTURES / "traffic/enterprise.pcap").stat().st_size > 24
    assert (FIXTURES / "traffic/conn.log").stat().st_size > 0
    assert (FIXTURES / "traffic/vpc_flow.log").stat().st_size > 0
    # Sanity check Direction enum import used
    assert Direction.INGRESS.value == "ingress"
