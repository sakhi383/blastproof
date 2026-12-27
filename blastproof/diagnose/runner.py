"""Unified single-pass streaming PCAP root-cause debugger."""

from __future__ import annotations

from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import PcapReader

from blastproof.diagnose.dns import DnsAnalyzer
from blastproof.diagnose.models import DiagnosticReport, TimelineEvent
from blastproof.diagnose.pmtud import PmtudAnalyzer
from blastproof.diagnose.policy_check import PolicyCheckAnalyzer
from blastproof.diagnose.tls import TlsAnalyzer
from blastproof.ir.models import Direction, PolicyGroup, PolicySet
from blastproof.ir.semantics import PROTO_ICMP, PROTO_TCP, PROTO_UDP


def diagnose_pcap(
    pcap_path: str | Path,
    *,
    policy_set: PolicySet | None = None,
    policy_group: PolicyGroup | None = None,
    policy_group_id: str | None = None,
    direction: Direction = Direction.INGRESS,
    trusted_ca_path: str | Path | None = None,
) -> DiagnosticReport:
    """Stream a PCAP once via ``PcapReader`` and run all deterministic root-cause detectors."""
    target_path = Path(pcap_path)
    resolved_group = policy_group
    if resolved_group is None and policy_set is not None:
        if policy_group_id is not None:
            resolved_group = policy_set.get_group(policy_group_id)
        elif policy_set.groups:
            resolved_group = policy_set.groups[0]

    policy_analyzer = (
        PolicyCheckAnalyzer(group=resolved_group, direction=direction)
        if resolved_group is not None
        else None
    )
    pmtud_analyzer = PmtudAnalyzer()
    tls_analyzer = TlsAnalyzer(trusted_ca_path=trusted_ca_path)
    dns_analyzer = DnsAnalyzer()

    packets_analyzed = 0
    skipped_non_ipv4 = 0
    skipped_non_ip = 0
    warnings: list[str] = []

    with PcapReader(str(target_path)) as reader:
        for pkt in reader:
            try:
                if not pkt.haslayer(IP):
                    if pkt.haslayer("IPv6"):
                        skipped_non_ipv4 += 1
                    else:
                        skipped_non_ip += 1
                    continue

                packets_analyzed += 1
                ip = pkt[IP]
                ts = float(pkt.time)
                src_ip = str(ip.src)
                dst_ip = str(ip.dst)
                proto = int(ip.proto)
                ip_len = int(ip.len) if ip.len is not None else len(ip)
                df_set = bool(int(ip.flags) & 0x2)

                sport: int | None = None
                dport: int | None = None

                if proto == PROTO_TCP and pkt.haslayer(TCP):
                    tcp = pkt[TCP]
                    sport = int(tcp.sport)
                    dport = int(tcp.dport)
                    flags = int(tcp.flags)
                    seq = int(tcp.seq)
                    payload = bytes(tcp.payload) if tcp.payload else b""
                    pmtud_analyzer.observe_tcp(
                        ts=ts,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=sport,
                        dst_port=dport,
                        ip_len=ip_len,
                        df_set=df_set,
                        seq=seq,
                        ack_flag=bool(flags & 0x10),
                        payload_len=len(payload),
                    )
                    tls_analyzer.observe_tcp(
                        ts=ts,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=sport,
                        dst_port=dport,
                        flags=flags,
                        payload=payload,
                    )
                elif proto == PROTO_UDP and pkt.haslayer(UDP):
                    udp = pkt[UDP]
                    sport = int(udp.sport)
                    dport = int(udp.dport)
                    if sport == 53 or dport == 53:
                        dns_analyzer.observe(
                            ts=ts,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=sport,
                            dst_port=dport,
                            payload=bytes(udp.payload) if udp.payload else b"",
                        )
                elif proto == PROTO_ICMP and pkt.haslayer(ICMP):
                    icmp = pkt[ICMP]
                    pmtud_analyzer.observe_icmp(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        icmp_type=int(icmp.type),
                        icmp_code=int(icmp.code),
                    )

                if policy_analyzer is not None:
                    policy_analyzer.observe(
                        ts=ts,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=sport,
                        dst_port=dport,
                        proto=proto,
                    )
            except Exception as exc:
                warnings.append(f"{target_path.name}: packet skipped ({exc})")

    all_findings = []
    all_events: list[TimelineEvent] = []

    for analyzer in (policy_analyzer, pmtud_analyzer, tls_analyzer, dns_analyzer):
        if analyzer is None:
            continue
        f_list, e_list = analyzer.finalize()
        all_findings.extend(f_list)
        all_events.extend(e_list)

    all_events.sort(key=lambda e: e.timestamp)

    return DiagnosticReport(
        pcap_path=str(target_path),
        findings=tuple(all_findings),
        timeline=tuple(all_events),
        packets_analyzed=packets_analyzed,
        skipped_non_ipv4=skipped_non_ipv4,
        skipped_non_ip=skipped_non_ip,
        warnings=tuple(warnings),
    )
