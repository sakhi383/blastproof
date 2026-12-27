"""Deterministic enterprise fixture generator (~200 rules + PCAP + Zeek + VPC Flow + ground_truth).

Generates a realistic multi-tier fintech/SaaS scenario under ``fixtures/``:
- ``fixtures/enterprise_before/``: tfplan.json, sg_inventory.json, networkpolicies.yaml,
  k8s_inventory.yaml, iptables.rules, nftables.json
- ``fixtures/enterprise_after/``: proposed PR change with planted regressions
- ``fixtures/invariants.yaml``: security & connectivity invariants
- ``fixtures/traffic/``: enterprise.pcap (valid libpcap), conn.log (Zeek), vpc_flow.log (AWS v2)
- ``fixtures/ground_truth.json``: machine-readable index of every planted bug for recall tests
"""

from __future__ import annotations

import json
import socket
import struct
from pathlib import Path
from typing import Any

import yaml

BASE_TS = 1735257600  # 2024-12-27T00:00:00Z (deterministic)
ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT / "fixtures"


# ---------------------------------------------------------------------------
# Pure-stdlib libpcap (Ethernet + IPv4 + TCP/UDP/ICMP) writer
# ---------------------------------------------------------------------------

def _eth_ipv4_frame(
    src_ip: str,
    dst_ip: str,
    proto: int,
    *,
    src_port: int = 0,
    dst_port: int = 0,
    icmp_type: int = 8,
    icmp_code: int = 0,
    payload: bytes = b"",
    tcp_flags: int = 0x02,
    dont_fragment: bool = True,
) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 0, 0x50, tcp_flags, 65535, 0, 0) + payload
    elif proto == 17:
        l4 = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    else:
        l4 = struct.pack("!BBHHH", icmp_type, icmp_code, 0, 1, 1) + payload

    total_len = 20 + len(l4)
    flags_frag = 0x4000 if dont_fragment else 0x0000
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        flags_frag,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + l4


def _write_pcap(path: Path, packets: list[tuple[int, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Little-endian libpcap header: magic, major=2, minor=4, tz=0, sigfigs=0, snaplen=65535, linktype=1 (Ethernet)
    buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, frame in packets:
        buf.extend(struct.pack("<IIII", ts, 0, len(frame), len(frame)))
        buf.extend(frame)
    path.write_bytes(bytes(buf))


# ---------------------------------------------------------------------------
# Terraform plan generator (~110 rules across SGs + NACLs)
# ---------------------------------------------------------------------------

def _build_terraform_inventory() -> dict[str, list[str]]:
    return {
        "sg-edge-alb": ["10.10.0.0/24"],
        "sg-api-gateway": ["10.20.0.0/24"],
        "sg-payments": ["10.30.0.0/24"],
        "sg-vault": ["10.40.0.10/32", "10.40.0.11/32"],
        "sg-postgres": ["10.50.0.10/32", "10.50.0.11/32"],
        "sg-redis": ["10.50.1.0/24"],
        "sg-monitoring": ["10.60.0.0/24"],
        "sg-bastion": ["10.70.0.5/32"],
    }


def _build_terraform_plan(*, after: bool) -> dict[str, Any]:
    resources: list[dict[str, Any]] = [
        # Inline SG blocks
        {
            "address": "aws_security_group.edge_alb",
            "type": "aws_security_group",
            "name": "edge_alb",
            "values": {
                "id": "sg-edge-alb",
                "name": "prod-edge-alb",
                "ingress": [
                    {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"], "description": "public https"},
                    {"protocol": "tcp", "from_port": 80, "to_port": 80, "cidr_blocks": ["0.0.0.0/0"], "description": "http redirect"},
                ],
                "egress": [
                    {"protocol": "tcp", "from_port": 8443, "to_port": 8443, "security_groups": ["sg-api-gateway"], "description": "alb to api"},
                ],
            },
        },
        {
            "address": "aws_security_group.postgres",
            "type": "aws_security_group",
            "name": "postgres",
            "values": {
                "id": "sg-postgres",
                "name": "prod-postgres",
                "ingress": [
                    {
                        "protocol": "tcp",
                        "from_port": 5432,
                        "to_port": 5432,
                        "cidr_blocks": ["0.0.0.0/0"] if after else ["10.30.0.0/24"],
                        "description": "payments to postgres" if not after else "PR-regression broad DB",
                    },
                    {
                        "protocol": "icmp",
                        "from_port": 8,
                        "to_port": 0,
                        "cidr_blocks": ["10.60.0.0/24"],
                        "description": "monitoring echo request",
                    },
                ],
                "egress": [
                    {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": ["10.50.0.0/16"], "description": "backup s3 endpoint"},
                ],
            },
        },
        {
            "address": "aws_security_group.payments",
            "type": "aws_security_group",
            "name": "payments",
            "values": {
                "id": "sg-payments",
                "name": "prod-payments",
                "ingress": [
                    {"protocol": "tcp", "from_port": 8080, "to_port": 8080, "security_groups": ["sg-api-gateway"], "description": "api to payments"},
                ],
                "egress": (
                    []
                    if after
                    else [
                        {"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_blocks": ["10.50.0.10/32"], "description": "active payments to db"},
                    ]
                ),
            },
        },
        {
            "address": "aws_security_group.vault",
            "type": "aws_security_group",
            "name": "vault",
            "values": {
                "id": "sg-vault",
                "name": "prod-vault",
                "ingress": [
                    {"protocol": "tcp", "from_port": 8200, "to_port": 8200, "security_groups": ["sg-payments"], "description": "payments to vault"},
                ],
                "egress": [],
            },
        },
    ]

    # Standalone aws_security_group_rule & aws_vpc_security_group_*_rule entries (~50 rules)
    for i in range(34):
        resources.append(
            {
                "address": f"aws_security_group_rule.payments_partner_{i}",
                "type": "aws_security_group_rule",
                "name": f"payments_partner_{i}",
                "values": {
                    "security_group_id": "sg-payments",
                    "type": "egress",
                    "protocol": "tcp",
                    "from_port": 443,
                    "to_port": 443,
                    "cidr_blocks": [f"198.51.{i}.0/24"],
                    "description": f"partner api {i}",
                },
            }
        )
    for i in range(12):
        resources.append(
            {
                "address": f"aws_vpc_security_group_ingress_rule.mon_scrape_{i}",
                "type": "aws_vpc_security_group_ingress_rule",
                "name": f"mon_scrape_{i}",
                "values": {
                    "security_group_id": "sg-payments",
                    "ip_protocol": "tcp",
                    "from_port": 9100 + i,
                    "to_port": 9100 + i,
                    "cidr_ipv4": "10.60.0.0/24",
                    "description": f"prometheus scrape {i}",
                },
            }
        )
    resources.append(
        {
            "address": "aws_vpc_security_group_egress_rule.payments_vault",
            "type": "aws_vpc_security_group_egress_rule",
            "name": "payments_vault",
            "values": {
                "security_group_id": "sg-payments",
                "ip_protocol": "tcp",
                "from_port": 8200,
                "to_port": 8200,
                "referenced_security_group_id": "sg-vault",
                "description": "payments to vault 8200",
            },
        }
    )

    # Stateless NACL with ~70 rules including:
    # - planted shadowed legacy rule
    # - planted unshadow-on-delete trap (rule 100 DENY covers rule 150 ALLOW 0.0.0.0/0 -> 5432!)
    # - planted asymmetric return bug (outbound HTTPS 443 allowed, ephemeral return NOT allowed!)
    # - planted stale zero-hit rule (198.18.99.0/24 -> 9999)
    nacl_ingress: list[dict[str, Any]] = [
        # Unshadow-on-delete trap: removing rule 100 exposes rule 150 (allow broad DB 5432)!
        *(
            []
            if after
            else [
                {"rule_no": 100, "protocol": "tcp", "action": "deny", "cidr_block": "0.0.0.0/0", "from_port": 5432, "to_port": 5432}
            ]
        ),
        {"rule_no": 110, "protocol": "tcp", "action": "allow", "cidr_block": "10.30.0.0/24", "from_port": 5432, "to_port": 5432},
        # Shadowed by rule 100 in BEFORE; EXPOSED in AFTER!
        {"rule_no": 150, "protocol": "tcp", "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 5432, "to_port": 5432},
        # Stale zero-hit legacy rule
        *(
            []
            if after
            else [
                {"rule_no": 180, "protocol": "tcp", "action": "allow", "cidr_block": "198.18.99.0/24", "from_port": 9999, "to_port": 9999}
            ]
        ),
        # Active payment-to-vault
        {"rule_no": 190, "protocol": "tcp", "action": "allow", "cidr_block": "10.30.0.0/24", "from_port": 8200, "to_port": 8200},
        # Broad allow for internal monitoring ICMP echo
        {"rule_no": 200, "protocol": "icmp", "action": "allow", "cidr_block": "10.60.0.0/24", "from_port": 8, "to_port": 0},
    ]
    # Add 50 realistic partner/internal ingress rules (including a shadowed duplicate)
    for i in range(50):
        nacl_ingress.append(
            {
                "rule_no": 220 + i * 10,
                "protocol": "tcp",
                "action": "allow",
                "cidr_block": f"10.{100 + i}.0.0/24",
                "from_port": 8443,
                "to_port": 8443,
            }
        )
    # Shadowed by rule_no 220 (10.100.0.0/24:8443)
    nacl_ingress.append(
        {"rule_no": 900, "protocol": "tcp", "action": "deny", "cidr_block": "10.100.0.128/25", "from_port": 8443, "to_port": 8443}
    )

    # Egress rules (NOTE: intentionally NO ephemeral ingress rule for outbound 443 -> asymmetric return bug!)
    nacl_egress: list[dict[str, Any]] = [
        {"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "203.0.113.0/24", "from_port": 443, "to_port": 443},
        {"rule_no": 110, "protocol": "tcp", "action": "allow", "cidr_block": "10.40.0.0/24", "from_port": 8200, "to_port": 8200},
        {"rule_no": 120, "protocol": "tcp", "action": "allow", "cidr_block": "10.50.0.0/24", "from_port": 5432, "to_port": 5432},
        {"rule_no": 130, "protocol": "udp", "action": "allow", "cidr_block": "10.0.0.2/32", "from_port": 53, "to_port": 53},
    ]
    for i in range(28):
        nacl_egress.append(
            {
                "rule_no": 200 + i * 10,
                "protocol": "tcp",
                "action": "allow",
                "cidr_block": f"10.{150 + i}.0.0/24",
                "from_port": 443,
                "to_port": 443,
            }
        )

    resources.append(
        {
            "address": "aws_network_acl.app_tier",
            "type": "aws_network_acl",
            "name": "app_tier",
            "values": {
                "id": "acl-prod-app",
                "tags": {"Name": "prod-app-nacl"},
                "ingress": nacl_ingress,
                "egress": nacl_egress,
            },
        }
    )

    return {"format_version": "1.2", "planned_values": {"root_module": {"resources": resources}}}


# ---------------------------------------------------------------------------
# Kubernetes NetworkPolicies + inventory (~40 rules)
# ---------------------------------------------------------------------------

def _build_k8s_inventory() -> str:
    inv = {
        "namespaces": {
            "payments": {"env": "prod", "tier": "pci"},
            "data": {"env": "prod", "tier": "stateful"},
            "security": {"env": "prod", "tier": "core"},
            "monitoring": {"env": "prod", "tier": "ops"},
        },
        "pods": [
            {"name": "payments-svc-0", "namespace": "payments", "ip": "10.30.0.10", "labels": {"app": "payments"}, "ports": {"http": 8080}},
            {"name": "payments-svc-1", "namespace": "payments", "ip": "10.30.0.11", "labels": {"app": "payments"}, "ports": {"http": 8080}},
            {"name": "checkout-api-0", "namespace": "payments", "ip": "10.30.0.20", "labels": {"app": "checkout"}, "ports": {"http": 8080}},
            {"name": "postgres-primary", "namespace": "data", "ip": "10.50.0.10", "labels": {"app": "postgres"}, "ports": {"pg": 5432}},
            {"name": "redis-0", "namespace": "data", "ip": "10.50.1.10", "labels": {"app": "redis"}, "ports": {"redis": 6379}},
            {"name": "vault-0", "namespace": "security", "ip": "10.40.0.10", "labels": {"app": "vault"}, "ports": {"api": 8200}},
            {"name": "prometheus-0", "namespace": "monitoring", "ip": "10.60.0.10", "labels": {"app": "prometheus"}, "ports": {"metrics": 9090}},
        ],
    }
    return yaml.safe_dump(inv, sort_keys=False)


def _build_k8s_policies(*, after: bool) -> str:
    docs: list[dict[str, Any]] = [
        # Payments egress policy (omits policyTypes -> infers Ingress + Egress because egress key present!)
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "payments-policy", "namespace": "payments"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "payments"}},
                "ingress": [
                    {
                        "from": [
                            {"podSelector": {"matchLabels": {"app": "checkout"}}},  # omitted namespaceSelector -> own ns (payments)
                        ],
                        "ports": [{"protocol": "TCP", "port": 8080}],
                    }
                ],
                "egress": [
                    {
                        "to": [
                            {
                                "namespaceSelector": {"matchLabels": {"tier": "core"}},
                                "podSelector": {"matchLabels": {"app": "vault"}},
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 8200}],
                    },
                    *(
                        []
                        if after
                        else [
                            {
                                "to": [
                                    {
                                        "namespaceSelector": {"matchLabels": {"tier": "stateful"}},
                                        "podSelector": {"matchLabels": {"app": "postgres"}},
                                    }
                                ],
                                "ports": [{"protocol": "TCP", "port": 5432}],
                            }
                        ]
                    ),
                    {
                        "to": [{"ipBlock": {"cidr": "198.51.100.0/24", "except": ["198.51.100.128/25"]}}],
                        "ports": [{"protocol": "TCP", "port": 443, "endPort": 445}],
                    },
                ],
            },
        },
        # Data namespace Postgres ingress
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "postgres-ingress", "namespace": "data"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "postgres"}},
                "policyTypes": ["Ingress"],
                "ingress": [
                    {
                        "from": [
                            {"ipBlock": {"cidr": "0.0.0.0/0"}}
                            if after
                            else {
                                "namespaceSelector": {"matchLabels": {"tier": "pci"}},
                                "podSelector": {"matchLabels": {"app": "payments"}},
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 5432}],
                    }
                ],
            },
        },
        # Vault ingress
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "vault-ingress", "namespace": "security"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "vault"}},
                "policyTypes": ["Ingress"],
                "ingress": [
                    {
                        "from": [
                            {
                                "namespaceSelector": {"matchLabels": {"tier": "pci"}},
                                "podSelector": {"matchLabels": {"app": "payments"}},
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 8200}],
                    }
                ],
            },
        },
    ]
    # Add 16 additional realistic service policies for enterprise scale
    for i in range(16):
        docs.append(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": f"payments-metrics-{i}", "namespace": "payments"},
                "spec": {
                    "podSelector": {"matchLabels": {"app": "payments"}},
                    "policyTypes": ["Ingress"],
                    "ingress": [
                        {
                            "from": [
                                {
                                    "namespaceSelector": {"matchLabels": {"tier": "ops"}},
                                    "podSelector": {"matchLabels": {"app": "prometheus"}},
                                }
                            ],
                            "ports": [{"protocol": "TCP", "port": 9100 + i}],
                        }
                    ],
                },
            }
        )
    return "\n---\n".join(yaml.safe_dump(d, sort_keys=False) for d in docs)


# ---------------------------------------------------------------------------
# iptables-save (~50 rules) & nftables JSON
# ---------------------------------------------------------------------------

def _build_iptables_save(*, after: bool) -> str:
    lines = [
        "*nat",
        ":PREROUTING ACCEPT [0:0]",
        "-A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8443",
        "COMMIT",
        "*filter",
        ":INPUT DROP [0:0]",
        ":FORWARD DROP [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        ":CORP_SSH - [0:0]",
        ":LOG_AND_DROP - [0:0]",
        "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "-A INPUT -i lo -j ACCEPT",
        "-A INPUT -p tcp --dport 22 -j CORP_SSH",
        "-A INPUT -p tcp --dport 443 -m comment --comment \"https\" -j ACCEPT",
        "-A INPUT -p icmp --icmp-type echo-request -s 10.60.0.0/24 -j ACCEPT",
        "-A INPUT -p tcp -m multiport --dports 8080,8443 -s 10.10.0.0/24 -j ACCEPT",
        "-A INPUT -s 10.99.0.0/16 -p tcp --dport 5432 -j REJECT --reject-with tcp-reset",
        "-A INPUT -s 10.99.1.0/24 -p tcp --dport 5432 -j ACCEPT",  # shadowed by rule above!
        "-A INPUT -p tcp --dport 3306 -m limit --limit 5/min -j LOG_AND_DROP",
    ]
    for i in range(18):
        lines.append(f"-A INPUT -s 10.{200 + i}.0.0/24 -p tcp --dport 9000 -j ACCEPT")
    if after:
        lines.append("-A INPUT -s 0.0.0.0/0 -p tcp --dport 5432 -j ACCEPT")
    lines.extend([
        "-A CORP_SSH -s 10.70.0.5/32 -j ACCEPT",
        "-A CORP_SSH -j LOG --log-prefix \"SSH_DENY \"",
        "-A CORP_SSH -j DROP",
        "-A LOG_AND_DROP -j LOG --log-prefix \"DROP \"",
        "-A LOG_AND_DROP -j DROP",
        "-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
        "-A OUTPUT -d 10.40.0.0/24 -p tcp --dport 8200 -j ACCEPT",
        "-A OUTPUT -d 10.50.0.0/24 -p tcp --dport 5432 -j ACCEPT",
        "-A FORWARD -s 10.30.0.0/24 -d 10.50.0.0/24 -p tcp --dport 5432 -j ACCEPT",
        "-A FORWARD -j DROP",
        "COMMIT",
    ])
    return "\n".join(lines) + "\n"


def _build_nftables_json() -> dict[str, Any]:
    return {
        "nftables": [
            {"table": {"family": "inet", "name": "filter"}},
            {"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "policy": "drop"}},
            {
                "rule": {
                    "family": "inet",
                    "table": "filter",
                    "chain": "input",
                    "handle": 10,
                    "expr": [
                        {"match": {"op": "==", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}},
                        {"accept": None},
                    ],
                }
            },
            {
                "rule": {
                    "family": "inet",
                    "table": "filter",
                    "chain": "input",
                    "handle": 11,
                    "expr": [
                        {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "10.30.0.0", "len": 24}}}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 5432}},
                        {"counter": {"packets": 1420, "bytes": 98210}},
                        {"accept": None},
                    ],
                }
            },
            {
                "rule": {
                    "family": "inet",
                    "table": "filter",
                    "chain": "input",
                    "handle": 12,
                    "expr": [
                        {"match": {"op": "!=", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": {"prefix": {"addr": "10.70.0.0", "len": 24}}}},
                        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}},
                        {"log": {"prefix": "nft-ssh-drop"}},
                        {"drop": None},
                    ],
                }
            },
        ]
    }


# ---------------------------------------------------------------------------
# Matching Traffic: PCAP, Zeek conn.log, AWS VPC Flow Logs
# ---------------------------------------------------------------------------

def _build_traffic(traffic_dir: Path) -> dict[str, Any]:
    traffic_dir.mkdir(parents=True, exist_ok=True)
    flows = [
        # Active payment -> postgres DB (WILL be broken by after change!)
        {"src": "10.30.0.10", "dst": "10.50.0.10", "sport": 51234, "dport": 5432, "proto": 6, "hits": 25, "bytes": 48000, "action": "ACCEPT"},
        # Active payment -> vault:8200
        {"src": "10.30.0.10", "dst": "10.40.0.10", "sport": 51235, "dport": 8200, "proto": 6, "hits": 12, "bytes": 18200, "action": "ACCEPT"},
        # Outbound partner HTTPS (hits asymmetric NACL bug!)
        {"src": "10.30.0.11", "dst": "203.0.113.42", "sport": 49152, "dport": 443, "proto": 6, "hits": 8, "bytes": 9600, "action": "ACCEPT"},
        # DNS lookup
        {"src": "10.30.0.10", "dst": "10.0.0.2", "sport": 55100, "dport": 53, "proto": 17, "hits": 10, "bytes": 1400, "action": "ACCEPT"},
        # Monitoring ping
        {"src": "10.60.0.10", "dst": "10.50.0.10", "sport": 0, "dport": 0, "proto": 1, "hits": 4, "bytes": 336, "action": "ACCEPT"},
        # Blocked SSH attempt from external IP
        {"src": "198.51.100.77", "dst": "10.30.0.10", "sport": 40001, "dport": 22, "proto": 6, "hits": 3, "bytes": 180, "action": "REJECT"},
    ]
    # Note: NO traffic for stale rule 198.18.99.0/24 -> 9999!

    pcap_packets: list[tuple[int, bytes]] = []
    ts = BASE_TS
    for f in flows:
        for _ in range(f["hits"]):
            pcap_packets.append(
                (
                    ts,
                    _eth_ipv4_frame(
                        f["src"],
                        f["dst"],
                        f["proto"],
                        src_port=f["sport"],
                        dst_port=f["dport"],
                        icmp_type=8,
                        icmp_code=0,
                    ),
                )
            )
            ts += 1
    _write_pcap(traffic_dir / "enterprise.pcap", pcap_packets)

    # Zeek conn.log (TSV)
    zeek_lines = [
        "#separator \\x09",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state",
    ]
    proto_map = {6: "tcp", 17: "udp", 1: "icmp"}
    for idx, f in enumerate(flows):
        for h in range(f["hits"]):
            zeek_lines.append(
                f"{BASE_TS + idx * 100 + h}.000000\tCuid{idx}_{h}\t{f['src']}\t{f['sport']}\t"
                f"{f['dst']}\t{f['dport']}\t{proto_map[f['proto']]}\t-\t0.12\t"
                f"{f['bytes'] // f['hits']}\t0\t{'SF' if f['action'] == 'ACCEPT' else 'REJ'}"
            )
    (traffic_dir / "conn.log").write_text("\n".join(zeek_lines) + "\n", encoding="utf-8")

    # AWS VPC Flow Logs v2
    vpc_lines = [
        "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"
    ]
    for idx, f in enumerate(flows):
        start_t = BASE_TS + idx * 60
        end_t = start_t + 30
        vpc_lines.append(
            f"2 123456789012 eni-0abc{idx:04d} {f['src']} {f['dst']} {f['sport']} {f['dport']} "
            f"{f['proto']} {f['hits']} {f['bytes']} {start_t} {end_t} {f['action']} OK"
        )
    (traffic_dir / "vpc_flow.log").write_text("\n".join(vpc_lines) + "\n", encoding="utf-8")
    return {"flows": flows, "pcap_packet_count": len(pcap_packets)}


def generate_all() -> dict[str, Any]:
    before_dir = FIXTURES_DIR / "enterprise_before"
    after_dir = FIXTURES_DIR / "enterprise_after"
    traffic_dir = FIXTURES_DIR / "traffic"
    for d in (before_dir, after_dir, traffic_dir):
        d.mkdir(parents=True, exist_ok=True)

    sg_inv = _build_terraform_inventory()
    tf_before = _build_terraform_plan(after=False)
    tf_after = _build_terraform_plan(after=True)
    k8s_inv = _build_k8s_inventory()
    k8s_before = _build_k8s_policies(after=False)
    k8s_after = _build_k8s_policies(after=True)
    ipt_before = _build_iptables_save(after=False)
    ipt_after = _build_iptables_save(after=True)
    nft = _build_nftables_json()

    (before_dir / "sg_inventory.json").write_text(json.dumps({"security_groups": sg_inv}, indent=2) + "\n", encoding="utf-8")
    (after_dir / "sg_inventory.json").write_text(json.dumps({"security_groups": sg_inv}, indent=2) + "\n", encoding="utf-8")
    (before_dir / "tfplan.json").write_text(json.dumps(tf_before, indent=2) + "\n", encoding="utf-8")
    (after_dir / "tfplan.json").write_text(json.dumps(tf_after, indent=2) + "\n", encoding="utf-8")
    (before_dir / "k8s_inventory.yaml").write_text(k8s_inv, encoding="utf-8")
    (after_dir / "k8s_inventory.yaml").write_text(k8s_inv, encoding="utf-8")
    (before_dir / "networkpolicies.yaml").write_text(k8s_before, encoding="utf-8")
    (after_dir / "networkpolicies.yaml").write_text(k8s_after, encoding="utf-8")
    (before_dir / "iptables.rules").write_text(ipt_before, encoding="utf-8")
    (after_dir / "iptables.rules").write_text(ipt_after, encoding="utf-8")
    (before_dir / "nftables.json").write_text(json.dumps(nft, indent=2) + "\n", encoding="utf-8")
    (after_dir / "nftables.json").write_text(json.dumps(nft, indent=2) + "\n", encoding="utf-8")

    invariants = {
        "version": "1.0",
        "invariants": [
            {
                "id": "no-inet-to-db-nacl",
                "description": "No internet ingress allowed to PostgreSQL 5432 in app NACL",
                "kind": "must_block",
                "src_ip": "203.0.113.0/24",
                "dst_port": 5432,
                "protocol": "tcp",
                "direction": "ingress",
                "target_group_id": "aws-nacl-acl-prod-app",
            },
            {
                "id": "no-inet-to-db-sg",
                "description": "No internet ingress allowed to PostgreSQL 5432 in Postgres SG",
                "kind": "must_block",
                "src_ip": "203.0.113.0/24",
                "dst_port": 5432,
                "protocol": "tcp",
                "direction": "ingress",
                "target_group_id": "aws-sg-sg-postgres",
            },
            {
                "id": "payments-to-vault",
                "description": "Payments pod must reach Vault 8200",
                "kind": "must_allow",
                "src_ip": "10.30.0.10/32",
                "dst_ip": "10.40.0.10/32",
                "dst_port": 8200,
                "protocol": "tcp",
                "target_path_id": "k8s-pod-to-pod",
            },
            {
                "id": "payments-to-postgres",
                "description": "Payments pod must reach Postgres 5432",
                "kind": "must_allow",
                "src_ip": "10.30.0.10/32",
                "dst_ip": "10.50.0.10/32",
                "dst_port": 5432,
                "protocol": "tcp",
                "target_path_id": "k8s-pod-to-pod",
            },
        ],
    }
    (FIXTURES_DIR / "invariants.yaml").write_text(yaml.safe_dump(invariants, sort_keys=False), encoding="utf-8")

    traffic_meta = _build_traffic(traffic_dir)

    ground_truth = {
        "scenario": "enterprise-multi-tier-v1",
        "planted_bugs": {
            "nacl_shadowed_rules": [
                {"group_id": "aws-nacl-acl-prod-app", "rule_number": 150, "reason": "shadowed by DENY rule_number=100"},
                {"group_id": "aws-nacl-acl-prod-app", "rule_number": 900, "reason": "shadowed by ALLOW rule_number=220"},
            ],
            "nacl_unshadow_on_delete_trap": {
                "group_id": "aws-nacl-acl-prod-app",
                "removed_rule_number": 100,
                "exposed_rule_number": 150,
                "exposed_action": "allow",
                "dst_port": 5432,
            },
            "nacl_asymmetric_return_bug": {
                "group_id": "aws-nacl-acl-prod-app",
                "outbound_dst": "203.0.113.0/24",
                "outbound_port": 443,
                "expected_kinds": ["outbound_initiated", "icmp_pmtud"],
            },
            "iptables_shadowed_rule": {
                "group_id": "iptables-input",
                "src_ip": "10.99.1.0/24",
                "dst_port": 5432,
                "shadowed_by_src": "10.99.0.0/16",
            },
            "stale_zero_hit_rule": {
                "group_id": "aws-nacl-acl-prod-app",
                "rule_number": 180,
                "src_cidr": "198.18.99.0/24",
                "dst_port": 9999,
            },
            "active_payment_to_db_flow": {
                "src_ip": "10.30.0.10",
                "dst_ip": "10.50.0.10",
                "dst_port": 5432,
                "protocol": "tcp",
                "hits": 25,
            },
            "after_invariant_violations": [
                "no-inet-to-db-nacl",
                "no-inet-to-db-sg",
                "payments-to-postgres",
            ],
            "after_invariant_passes": [
                "payments-to-vault",
            ],
        },
        "traffic": {
            "pcap_packet_count": traffic_meta["pcap_packet_count"],
            "flow_count": len(traffic_meta["flows"]),
        },
    }
    (FIXTURES_DIR / "ground_truth.json").write_text(json.dumps(ground_truth, indent=2) + "\n", encoding="utf-8")

    # Quick sanity count of raw rules generated
    nacl_cnt = sum(len(r["values"]["ingress"]) + len(r["values"]["egress"]) for r in tf_before["planned_values"]["root_module"]["resources"] if r["type"] == "aws_network_acl")
    sg_inline = sum(len(r["values"]["ingress"]) + len(r["values"]["egress"]) for r in tf_before["planned_values"]["root_module"]["resources"] if r["type"] == "aws_security_group")
    sg_standalone = sum(1 for r in tf_before["planned_values"]["root_module"]["resources"] if r["type"] in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"))
    ipt_cnt = sum(1 for line in ipt_before.splitlines() if line.startswith("-A ") and "PREROUTING" not in line)
    k8s_cnt = k8s_before.count("kind: NetworkPolicy")
    return {
        "nacl_rules": nacl_cnt,
        "sg_rules": sg_inline + sg_standalone,
        "iptables_rules": ipt_cnt,
        "k8s_policies": k8s_cnt,
        "approx_total_rules": nacl_cnt + sg_inline + sg_standalone + ipt_cnt + k8s_cnt,
        "pcap_packets": traffic_meta["pcap_packet_count"],
    }


if __name__ == "__main__":
    summary = generate_all()
    print(json.dumps(summary, indent=2))
