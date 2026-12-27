"""Generate deterministic fault-injection PCAPs under ``fixtures/diagnose/``."""

from __future__ import annotations

import datetime
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

ROOT = Path(__file__).resolve().parent.parent
DIAG_DIR = ROOT / "fixtures" / "diagnose"
BASE_TS = 1735257600.0


def _stamp(pkt: object, ts: float) -> object:
    pkt.time = ts  # type: ignore[attr-defined]
    return pkt


def _build_tls_client_hello(sni: str, *, offer_tls13: bool = False) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    exts = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    if offer_tls13:
        sv = struct.pack("!BH", 2, 0x0304)
        exts += struct.pack("!HH", 0x002B, len(sv)) + sv
    # legacy_version + random + session_id(0) + cipher_suites(2) + compression(1) + extensions
    body = (
        struct.pack("!H", 0x0303)
        + b"\x01" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0xC02F)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _build_tls13_server_hello() -> bytes:
    sv = struct.pack("!H", 0x0304)
    exts = struct.pack("!HH", 0x002B, len(sv)) + sv
    body = (
        struct.pack("!H", 0x0303)
        + b"\x02" * 32
        + b"\x00"
        + struct.pack("!H", 0x1301)
        + b"\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = struct.pack("!B", 0x02) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs


def _build_tls_alert(level: int, code: int) -> bytes:
    return struct.pack("!BHHBB", 0x15, 0x0303, 2, level, code)


def _build_tls12_certificate_record(der_cert: bytes) -> bytes:
    entry = len(der_cert).to_bytes(3, "big") + der_cert
    body = len(entry).to_bytes(3, "big") + entry
    hs = struct.pack("!B", 0x0B) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0303, len(hs)) + hs


def _make_cert(cn: str, *, issuer_key: rsa.RSAPrivateKey | None = None, issuer_name: x509.Name | None = None) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    sign_key = issuer_key or key
    issuer = issuer_name or subject
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(sign_key, hashes.SHA256())
    )
    return key, cert


def generate_diagnose_fixtures() -> dict[str, str]:
    DIAG_DIR.mkdir(parents=True, exist_ok=True)
    generated: dict[str, str] = {}

    # 1. Policy drop & asymmetric return PCAPs
    p_drop = [
        _stamp(Ether() / IP(src="198.51.100.55", dst="10.50.0.10") / TCP(sport=44000, dport=5432, flags="S"), BASE_TS),
        _stamp(Ether() / IP(src="10.30.0.10", dst="10.50.0.10") / TCP(sport=44001, dport=5432, flags="S"), BASE_TS + 1),
    ]
    wrpcap(str(DIAG_DIR / "policy_drop.pcap"), p_drop)
    generated["policy_drop"] = "policy_drop.pcap"

    p_asym = [
        _stamp(Ether() / IP(src="10.30.0.11", dst="203.0.113.42") / TCP(sport=50123, dport=443, flags="S"), BASE_TS),
    ]
    wrpcap(str(DIAG_DIR / "asymmetric_nacl.pcap"), p_asym)
    generated["asymmetric_nacl"] = "asymmetric_nacl.pcap"

    # 2. PMTUD black hole (DF=1, >=1200B repeated retransmits, small ACK succeeds, NO ICMP 3/4)
    big_payload = b"A" * 1400
    p_pmtud = [
        _stamp(Ether() / IP(src="10.30.0.10", dst="203.0.113.10", flags="DF") / TCP(sport=51000, dport=443, seq=1, flags="S"), BASE_TS),
        _stamp(Ether() / IP(src="203.0.113.10", dst="10.30.0.10", flags="DF") / TCP(sport=443, dport=51000, seq=1, ack=2, flags="SA"), BASE_TS + 0.02),
        _stamp(Ether() / IP(src="10.30.0.10", dst="203.0.113.10", flags="DF") / TCP(sport=51000, dport=443, seq=2, ack=2, flags="PA") / Raw(load=big_payload), BASE_TS + 0.05),
        _stamp(Ether() / IP(src="10.30.0.10", dst="203.0.113.10", flags="DF") / TCP(sport=51000, dport=443, seq=2, ack=2, flags="PA") / Raw(load=big_payload), BASE_TS + 0.35),
        _stamp(Ether() / IP(src="10.30.0.10", dst="203.0.113.10", flags="DF") / TCP(sport=51000, dport=443, seq=2, ack=2, flags="PA") / Raw(load=big_payload), BASE_TS + 0.95),
    ]
    wrpcap(str(DIAG_DIR / "pmtud_black_hole.pcap"), p_pmtud)
    generated["pmtud_black_hole"] = "pmtud_black_hole.pcap"

    # Negative control: ICMP Type 3 Code 4 IS present -> NOT a black hole
    p_pmtud_ok = [
        *p_pmtud,
        _stamp(Ether() / IP(src="203.0.113.1", dst="10.30.0.10") / ICMP(type=3, code=4), BASE_TS + 0.06),
    ]
    wrpcap(str(DIAG_DIR / "pmtud_with_icmp_ok.pcap"), p_pmtud_ok)
    generated["pmtud_with_icmp_ok"] = "pmtud_with_icmp_ok.pcap"

    # 3. TLS SNI RST
    ch_blocked = _build_tls_client_hello("blocked.example.com", offer_tls13=True)
    p_sni = [
        _stamp(Ether() / IP(src="10.30.0.10", dst="198.51.100.80") / TCP(sport=52000, dport=443, flags="PA") / Raw(load=ch_blocked), BASE_TS),
        _stamp(Ether() / IP(src="198.51.100.80", dst="10.30.0.10") / TCP(sport=443, dport=52000, flags="R"), BASE_TS + 0.015),
    ]
    wrpcap(str(DIAG_DIR / "tls_sni_reset.pcap"), p_sni)
    generated["tls_sni_reset"] = "tls_sni_reset.pcap"

    # 4. TLS Alert (fatal handshake_failure = 40)
    p_alert = [
        _stamp(Ether() / IP(src="10.30.0.10", dst="198.51.100.81") / TCP(sport=52001, dport=443, flags="PA") / Raw(load=_build_tls_client_hello("api.example.com")), BASE_TS),
        _stamp(Ether() / IP(src="198.51.100.81", dst="10.30.0.10") / TCP(sport=443, dport=52001, flags="PA") / Raw(load=_build_tls_alert(2, 40)), BASE_TS + 0.01),
    ]
    wrpcap(str(DIAG_DIR / "tls_alert.pcap"), p_alert)
    generated["tls_alert"] = "tls_alert.pcap"

    # 5. TLS 1.2 interception (self-signed cert) + trusted CA + valid signed cert negative control
    ca_key, ca_cert = _make_cert("BlastProof Test Root CA")
    (DIAG_DIR / "trusted_ca.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    _, rogue_cert = _make_cert("corp-proxy-mitm.local")
    _, valid_cert = _make_cert("payments.internal", issuer_key=ca_key, issuer_name=ca_cert.subject)

    rogue_der = rogue_cert.public_bytes(serialization.Encoding.DER)
    valid_der = valid_cert.public_bytes(serialization.Encoding.DER)

    p_mitm = [
        _stamp(Ether() / IP(src="10.30.0.10", dst="198.51.100.82") / TCP(sport=52002, dport=443, flags="PA") / Raw(load=_build_tls_client_hello("vault.example.com")), BASE_TS),
        _stamp(Ether() / IP(src="198.51.100.82", dst="10.30.0.10") / TCP(sport=443, dport=52002, flags="PA") / Raw(load=_build_tls12_certificate_record(rogue_der)), BASE_TS + 0.02),
    ]
    wrpcap(str(DIAG_DIR / "tls12_interception.pcap"), p_mitm)
    generated["tls12_interception"] = "tls12_interception.pcap"

    p_valid_tls = [
        _stamp(Ether() / IP(src="10.30.0.10", dst="10.40.0.10") / TCP(sport=52003, dport=8200, flags="PA") / Raw(load=_build_tls_client_hello("payments.internal")), BASE_TS),
        _stamp(Ether() / IP(src="10.40.0.10", dst="10.30.0.10") / TCP(sport=8200, dport=52003, flags="PA") / Raw(load=_build_tls12_certificate_record(valid_der)), BASE_TS + 0.02),
    ]
    wrpcap(str(DIAG_DIR / "tls12_valid.pcap"), p_valid_tls)
    generated["tls12_valid"] = "tls12_valid.pcap"

    # 6. TLS 1.3 encrypted cert notice
    p_tls13 = [
        _stamp(Ether() / IP(src="10.30.0.10", dst="198.51.100.83") / TCP(sport=52004, dport=443, flags="PA") / Raw(load=_build_tls_client_hello("modern.example.com", offer_tls13=True)), BASE_TS),
        _stamp(Ether() / IP(src="198.51.100.83", dst="10.30.0.10") / TCP(sport=443, dport=52004, flags="PA") / Raw(load=_build_tls13_server_hello()), BASE_TS + 0.02),
    ]
    wrpcap(str(DIAG_DIR / "tls13_encrypted.pcap"), p_tls13)
    generated["tls13_encrypted"] = "tls13_encrypted.pcap"

    # 7. DNS anomalies: timeout + NXDOMAIN + SERVFAIL + split-horizon discrepancy
    p_dns = [
        # Timeout (unanswered)
        _stamp(Ether() / IP(src="10.30.0.10", dst="10.0.0.2") / UDP(sport=53001, dport=53) / DNS(id=0x1111, rd=1, qd=DNSQR(qname="timeout.internal")), BASE_TS),
        # NXDOMAIN
        _stamp(Ether() / IP(src="10.30.0.10", dst="10.0.0.2") / UDP(sport=53002, dport=53) / DNS(id=0x2222, rd=1, qd=DNSQR(qname="missing.internal")), BASE_TS + 0.1),
        _stamp(Ether() / IP(src="10.0.0.2", dst="10.30.0.10") / UDP(sport=53, dport=53002) / DNS(id=0x2222, qr=1, rcode=3, qd=DNSQR(qname="missing.internal")), BASE_TS + 0.12),
        # SERVFAIL
        _stamp(Ether() / IP(src="10.30.0.10", dst="10.0.0.2") / UDP(sport=53003, dport=53) / DNS(id=0x3333, rd=1, qd=DNSQR(qname="broken.internal")), BASE_TS + 0.2),
        _stamp(Ether() / IP(src="10.0.0.2", dst="10.30.0.10") / UDP(sport=53, dport=53003) / DNS(id=0x3333, qr=1, rcode=2, qd=DNSQR(qname="broken.internal")), BASE_TS + 0.22),
        # Split-horizon (private vs public across distinct resolvers)
        _stamp(Ether() / IP(src="10.30.0.10", dst="10.0.0.2") / UDP(sport=53004, dport=53) / DNS(id=0x4444, rd=1, qd=DNSQR(qname="api.corp.example")), BASE_TS + 0.3),
        _stamp(Ether() / IP(src="10.0.0.2", dst="10.30.0.10") / UDP(sport=53, dport=53004) / DNS(id=0x4444, qr=1, aa=1, qd=DNSQR(qname="api.corp.example"), an=DNSRR(rrname="api.corp.example", type="A", rdata="10.50.0.10")), BASE_TS + 0.31),
        _stamp(Ether() / IP(src="10.30.0.10", dst="8.8.8.8") / UDP(sport=53005, dport=53) / DNS(id=0x5555, rd=1, qd=DNSQR(qname="api.corp.example")), BASE_TS + 0.32),
        _stamp(Ether() / IP(src="8.8.8.8", dst="10.30.0.10") / UDP(sport=53, dport=53005) / DNS(id=0x5555, qr=1, qd=DNSQR(qname="api.corp.example"), an=DNSRR(rrname="api.corp.example", type="A", rdata="203.0.113.10")), BASE_TS + 0.34),
    ]
    wrpcap(str(DIAG_DIR / "dns_anomalies.pcap"), p_dns)
    generated["dns_anomalies"] = "dns_anomalies.pcap"

    # 8. Mixed IPv4 + IPv6 + ARP PCAP (graceful skip counting)
    p_mixed = [
        _stamp(Ether() / IP(src="10.30.0.10", dst="10.50.0.10") / TCP(sport=54000, dport=5432, flags="S"), BASE_TS),
        _stamp(Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=54001, dport=443, flags="S"), BASE_TS + 0.1),
        _stamp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst="10.30.0.1"), BASE_TS + 0.2),
    ]
    wrpcap(str(DIAG_DIR / "mixed_non_ipv4.pcap"), p_mixed)
    generated["mixed_non_ipv4"] = "mixed_non_ipv4.pcap"

    return generated


if __name__ == "__main__":
    import json

    print(json.dumps(generate_diagnose_fixtures(), indent=2))
