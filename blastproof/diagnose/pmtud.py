"""Deterministic MTU / PMTUD black-hole detector.

Requires ALL four conditions:
1. DF=1 bit set on IPv4 header
2. Repeated TCP retransmits on large segments (>=1200 bytes IP length, same seq)
3. Smaller TCP packets (<1200 bytes) succeed on the same flow
4. Missing ICMP Destination Unreachable / Fragmentation Needed (Type 3, Code 4)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from blastproof.diagnose.models import DiagnosisCategory, DiagnosisFinding, Severity, TimelineEvent

LARGE_SEGMENT_BYTES = 1200


@dataclass
class _FlowPmtudState:
    large_df_seq_counts: dict[int, int] = field(default_factory=dict)
    small_packets_seen: int = 0
    small_acked: bool = False
    first_retransmit_ts: float = 0.0
    max_large_len: int = 0


@dataclass
class PmtudAnalyzer:
    """Streaming detector for Path MTU Discovery black holes."""

    flows: dict[tuple[str, str, int, int], _FlowPmtudState] = field(default_factory=dict)
    icmp_frag_needed_pairs: set[tuple[str, str]] = field(default_factory=set)
    icmp_frag_needed_any_dst: set[str] = field(default_factory=set)

    def observe_tcp(
        self,
        *,
        ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        ip_len: int,
        df_set: bool,
        seq: int,
        ack_flag: bool,
        payload_len: int,
    ) -> None:
        key = (src_ip, dst_ip, src_port, dst_port)
        st = self.flows.setdefault(key, _FlowPmtudState())

        if ip_len >= LARGE_SEGMENT_BYTES and df_set and payload_len > 0:
            prev_count = st.large_df_seq_counts.get(seq, 0)
            st.large_df_seq_counts[seq] = prev_count + 1
            st.max_large_len = max(st.max_large_len, ip_len)
            if prev_count == 1 and st.first_retransmit_ts == 0.0:
                st.first_retransmit_ts = ts
        elif ip_len < LARGE_SEGMENT_BYTES:
            st.small_packets_seen += 1
            if ack_flag:
                st.small_acked = True

        # Reverse ACK counts as proof smaller packets succeed on the forward flow.
        rev_key = (dst_ip, src_ip, dst_port, src_port)
        if ack_flag and rev_key in self.flows and ip_len < LARGE_SEGMENT_BYTES:
            self.flows[rev_key].small_acked = True

    def observe_icmp(self, *, src_ip: str, dst_ip: str, icmp_type: int, icmp_code: int) -> None:
        if icmp_type == 3 and icmp_code == 4:
            self.icmp_frag_needed_pairs.add((src_ip, dst_ip))
            self.icmp_frag_needed_any_dst.add(dst_ip)

    def finalize(self) -> tuple[list[DiagnosisFinding], list[TimelineEvent]]:
        findings: list[DiagnosisFinding] = []
        events: list[TimelineEvent] = []

        for (src_ip, dst_ip, sport, dport), st in self.flows.items():
            retransmitted_seqs = {seq: cnt for seq, cnt in st.large_df_seq_counts.items() if cnt >= 2}
            if not retransmitted_seqs:
                continue
            small_ok = st.small_packets_seen > 0 or st.small_acked
            if not small_ok:
                continue
            if (dst_ip, src_ip) in self.icmp_frag_needed_pairs or src_ip in self.icmp_frag_needed_any_dst:
                continue

            total_retransmits = sum(c - 1 for c in retransmitted_seqs.values())
            findings.append(
                DiagnosisFinding(
                    category=DiagnosisCategory.PMTUD_BLACK_HOLE,
                    severity=Severity.HIGH,
                    title="Likely MTU / PMTUD black hole",
                    detail=(
                        f"TCP {src_ip}:{sport} -> {dst_ip}:{dport} had {total_retransmits} repeated "
                        f"retransmit(s) of DF=1 segment(s) up to {st.max_large_len} B while smaller "
                        f"packets succeeded ({st.small_packets_seen} seen, acked={st.small_acked}) "
                        f"and no ICMP Type 3 Code 4 (Frag Needed) arrived."
                    ),
                    evidence={
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": sport,
                        "dst_port": dport,
                        "max_segment_bytes": st.max_large_len,
                        "retransmitted_seqs": {str(k): v for k, v in retransmitted_seqs.items()},
                        "small_packets_seen": st.small_packets_seen,
                        "small_acked": st.small_acked,
                        "icmp_frag_needed_seen": False,
                    },
                    timestamp=st.first_retransmit_ts,
                )
            )
            events.append(
                TimelineEvent(
                    timestamp=st.first_retransmit_ts,
                    src=f"{src_ip}:{sport}",
                    dst=f"{dst_ip}:{dport}",
                    protocol="TCP",
                    summary=f"DF=1 large segment ({st.max_large_len} B) retransmitted x{total_retransmits}; missing ICMP 3/4",
                    category=DiagnosisCategory.PMTUD_BLACK_HOLE.value,
                )
            )

        return findings, events
