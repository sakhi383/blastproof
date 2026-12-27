"""Streaming PCAP flow parser using ``scapy.utils.PcapReader`` (never ``rdpcap``)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import PcapReader

from blastproof.engine.encoder import proto_number_to_name
from blastproof.ir.semantics import PROTO_ICMP, PROTO_TCP, PROTO_UDP
from blastproof.telemetry.models import FlowParseResult, FlowRecord


@dataclass
class _FlowAgg:
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    proto: int
    hits: int = 0
    total_bytes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    initiator_is_src: bool = True
    states: set[str] = field(default_factory=set)


def parse_pcap_flows(path: str | Path) -> FlowParseResult:
    """Stream a PCAP file into aggregated IPv4 5-tuple FlowRecords."""
    pcap_path = Path(path)
    aggs: dict[tuple[str, str, int | None, int | None, int], _FlowAgg] = {}
    total_read = 0
    skipped_non_ipv4 = 0
    skipped_non_ip = 0
    skipped_malformed = 0
    warnings: list[str] = []

    with PcapReader(str(pcap_path)) as reader:
        for pkt in reader:
            total_read += 1
            try:
                if not pkt.haslayer(IP):
                    # Distinguish IPv6 (EtherType 0x86DD / layer name) from non-IP frames (e.g. ARP).
                    if pkt.haslayer("IPv6"):
                        skipped_non_ipv4 += 1
                    else:
                        skipped_non_ip += 1
                    continue

                ip = pkt[IP]
                src_ip = str(ip.src)
                dst_ip = str(ip.dst)
                proto = int(ip.proto)
                ts = float(pkt.time)
                pkt_len = len(pkt)

                src_port: int | None = None
                dst_port: int | None = None
                state_tag: str | None = None

                if proto == PROTO_TCP and pkt.haslayer(TCP):
                    tcp = pkt[TCP]
                    src_port = int(tcp.sport)
                    dst_port = int(tcp.dport)
                    flags = int(tcp.flags)
                    if flags & 0x04:
                        state_tag = "RST"
                    elif (flags & 0x12) == 0x12:
                        state_tag = "SYN_ACK"
                    elif flags & 0x02:
                        state_tag = "SYN"
                elif proto == PROTO_UDP and pkt.haslayer(UDP):
                    udp = pkt[UDP]
                    src_port = int(udp.sport)
                    dst_port = int(udp.dport)
                elif proto == PROTO_ICMP and pkt.haslayer(ICMP):
                    src_port = None
                    dst_port = None

                key = (src_ip, dst_ip, src_port, dst_port, proto)
                agg = aggs.get(key)
                if agg is None:
                    initiator_is_src = state_tag != "SYN_ACK"
                    agg = _FlowAgg(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        proto=proto,
                        hits=1,
                        total_bytes=pkt_len,
                        first_seen=ts,
                        last_seen=ts,
                        initiator_is_src=initiator_is_src,
                    )
                    aggs[key] = agg
                else:
                    agg.hits += 1
                    agg.total_bytes += pkt_len
                    if ts < agg.first_seen:
                        agg.first_seen = ts
                    if ts > agg.last_seen:
                        agg.last_seen = ts

                if state_tag is not None:
                    agg.states.add(state_tag)
            except Exception as exc:
                skipped_malformed += 1
                warnings.append(f"{pcap_path.name}: packet #{total_read} skipped ({exc})")

    flows = tuple(
        FlowRecord(
            src_ip=a.src_ip,
            dst_ip=a.dst_ip,
            src_port=a.src_port,
            dst_port=a.dst_port,
            protocol_number=a.proto,
            protocol=proto_number_to_name(a.proto),
            initiator_is_src=a.initiator_is_src,
            hits=a.hits,
            bytes=a.total_bytes,
            first_seen=a.first_seen,
            last_seen=a.last_seen,
            conn_states=tuple(sorted(a.states)),
            source="pcap",
        )
        for a in aggs.values()
    )

    return FlowParseResult(
        source="pcap",
        flows=flows,
        total_records_read=total_read,
        skipped_non_ipv4=skipped_non_ipv4,
        skipped_non_ip=skipped_non_ip,
        skipped_malformed=skipped_malformed,
        warnings=tuple(warnings),
    )
