"""End-to-end recall tests for every deterministic wire-level diagnosis category."""

from __future__ import annotations

from pathlib import Path

from blastproof.diagnose import DiagnosisCategory, diagnose_pcap
from blastproof.ir import (
    Action,
    Direction,
    EvaluationMode,
    NormalizedRule,
    PolicyGroup,
    Protocol,
    SourceRef,
    make_ip_selector,
    make_port_selector,
)

DIAG = Path(__file__).resolve().parent.parent / "fixtures" / "diagnose"


def _sample_nacl() -> PolicyGroup:
    return PolicyGroup(
        id="nacl-test",
        name="nacl-test",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        stateful=False,
        rules=(
            NormalizedRule(
                id="deny-ext-db",
                order=0,
                priority=100,
                direction=Direction.INGRESS,
                action=Action.DENY,
                src_ip=make_ip_selector(["198.51.100.0/24"]),
                dst_port=make_port_selector([5432]),
                protocol=Protocol.TCP,
                source_ref=SourceRef(file="nacl.tf", line=42, parser="terraform"),
            ),
            NormalizedRule(
                id="allow-pay-db",
                order=1,
                priority=110,
                direction=Direction.INGRESS,
                action=Action.ALLOW,
                src_ip=make_ip_selector(["10.30.0.0/24"]),
                dst_port=make_port_selector([5432]),
                protocol=Protocol.TCP,
                source_ref=SourceRef(file="nacl.tf", line=50, parser="terraform"),
            ),
            NormalizedRule(
                id="allow-out-443",
                order=2,
                priority=120,
                direction=Direction.EGRESS,
                action=Action.ALLOW,
                dst_ip=make_ip_selector(["203.0.113.0/24"]),
                dst_port=make_port_selector([443]),
                protocol=Protocol.TCP,
                source_ref=SourceRef(file="nacl.tf", line=60, parser="terraform"),
            ),
        ),
    )


def test_diagnose_policy_drop_and_exact_rule_attribution() -> None:
    rep = diagnose_pcap(DIAG / "policy_drop.pcap", policy_group=_sample_nacl(), direction=Direction.INGRESS)
    drops = [f for f in rep.findings if f.category is DiagnosisCategory.POLICY_DROP]
    assert len(drops) == 1
    assert drops[0].evidence["rule_id"] == "deny-ext-db"
    assert drops[0].rule_ref == "nacl.tf:42"


def test_diagnose_asymmetric_return_drop() -> None:
    rep = diagnose_pcap(DIAG / "asymmetric_nacl.pcap", policy_group=_sample_nacl(), direction=Direction.EGRESS)
    asyms = [f for f in rep.findings if f.category is DiagnosisCategory.ASYMMETRIC_RETURN]
    assert len(asyms) == 1
    assert asyms[0].evidence["forward_rule_id"] == "allow-out-443"
    assert asyms[0].evidence["return_direction"] == "ingress"


def test_diagnose_pmtud_black_hole_and_negative_control() -> None:
    bad = diagnose_pcap(DIAG / "pmtud_black_hole.pcap")
    hits = [f for f in bad.findings if f.category is DiagnosisCategory.PMTUD_BLACK_HOLE]
    assert len(hits) == 1
    assert hits[0].evidence["max_segment_bytes"] >= 1200
    assert hits[0].evidence["icmp_frag_needed_seen"] is False

    ok = diagnose_pcap(DIAG / "pmtud_with_icmp_ok.pcap")
    assert not any(f.category is DiagnosisCategory.PMTUD_BLACK_HOLE for f in ok.findings)


def test_diagnose_tls_sni_reset_alert_interception_and_tls13() -> None:
    sni = diagnose_pcap(DIAG / "tls_sni_reset.pcap")
    resets = [f for f in sni.findings if f.category is DiagnosisCategory.TLS_SNI_RESET]
    assert len(resets) == 1
    assert resets[0].evidence["sni"] == "blocked.example.com"

    alert = diagnose_pcap(DIAG / "tls_alert.pcap")
    alerts = [f for f in alert.findings if f.category is DiagnosisCategory.TLS_ALERT]
    assert len(alerts) == 1
    assert alerts[0].evidence["code"] == 40
    assert "handshake_failure" in alerts[0].evidence["label"]

    mitm = diagnose_pcap(DIAG / "tls12_interception.pcap", trusted_ca_path=DIAG / "trusted_ca.pem")
    certs = [f for f in mitm.findings if f.category is DiagnosisCategory.TLS_CERT_UNTRUSTED]
    assert len(certs) == 1
    assert "self_signed" in certs[0].evidence["reasons"]
    assert "untrusted_issuer" in certs[0].evidence["reasons"]

    valid = diagnose_pcap(DIAG / "tls12_valid.pcap", trusted_ca_path=DIAG / "trusted_ca.pem")
    assert not any(f.category is DiagnosisCategory.TLS_CERT_UNTRUSTED for f in valid.findings)

    tls13 = diagnose_pcap(DIAG / "tls13_encrypted.pcap")
    notices = [f for f in tls13.findings if f.category is DiagnosisCategory.TLS_13_ENCRYPTED_CERT]
    assert len(notices) == 1
    assert "encrypted" in notices[0].detail.lower()


def test_diagnose_dns_timeout_nxdomain_servfail_and_split_horizon() -> None:
    rep = diagnose_pcap(DIAG / "dns_anomalies.pcap")
    cats = {f.category for f in rep.findings}
    assert DiagnosisCategory.DNS_TIMEOUT in cats
    assert DiagnosisCategory.DNS_NXDOMAIN in cats
    assert DiagnosisCategory.DNS_SERVFAIL in cats
    assert DiagnosisCategory.DNS_SPLIT_HORIZON in cats

    sh = next(f for f in rep.findings if f.category is DiagnosisCategory.DNS_SPLIT_HORIZON)
    assert sh.evidence["qname"] == "api.corp.example"
    assert set(sh.evidence["resolvers"]) == {"10.0.0.2", "8.8.8.8"}
    assert rep.timeline == tuple(sorted(rep.timeline, key=lambda e: e.timestamp))
