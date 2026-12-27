"""Parser for AWS VPC Flow Logs (v2-v5, default and custom headers)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from blastproof.engine.encoder import proto_number_to_name
from blastproof.ir.models import Direction
from blastproof.ir.semantics import PROTO_ICMP
from blastproof.telemetry.models import FlowParseResult, FlowRecord

_DEFAULT_V2_FIELDS = [
    "version",
    "account-id",
    "interface-id",
    "srcaddr",
    "dstaddr",
    "srcport",
    "dstport",
    "protocol",
    "packets",
    "bytes",
    "start",
    "end",
    "action",
    "log-status",
]


@dataclass
class _VpcAgg:
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    proto_num: int
    direction: Direction | None
    hits: int = 0
    total_bytes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    actions: set[str] = field(default_factory=set)


def _is_ipv4(addr: str) -> bool:
    try:
        ipaddress.IPv4Address(addr)
        return True
    except ValueError:
        return False


def parse_vpc_flow_log(path: str | Path) -> FlowParseResult:
    """Parse AWS VPC Flow Logs v2-v5 into aggregated FlowRecords."""
    log_path = Path(path)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    fields = _DEFAULT_V2_FIELDS
    aggs: dict[tuple[str, str, int | None, int | None, int, Direction | None], _VpcAgg] = {}
    total_read = 0
    skipped_non_ipv4 = 0
    skipped_nodata = 0
    skipped_malformed = 0

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if parts[0].lower() == "version":
            fields = [p.strip().lower() for p in parts]
            continue

        total_read += 1
        if len(parts) < len(fields):
            skipped_malformed += 1
            continue
        row = dict(zip(fields, parts, strict=False))

        log_status = row.get("log-status", "OK").upper()
        if log_status in ("NODATA", "SKIPDATA"):
            skipped_nodata += 1
            continue

        src_ip = row.get("pkt-srcaddr") or row.get("srcaddr", "-")
        dst_ip = row.get("pkt-dstaddr") or row.get("dstaddr", "-")
        if src_ip == "-" or dst_ip == "-":
            skipped_nodata += 1
            continue
        if not _is_ipv4(src_ip) or not _is_ipv4(dst_ip):
            skipped_non_ipv4 += 1
            continue

        proto_raw = row.get("protocol", "-")
        if proto_raw == "-" or not proto_raw.isdigit():
            skipped_malformed += 1
            continue
        proto_num = int(proto_raw)

        if proto_num == PROTO_ICMP:
            sport = None
            dport = None
        else:
            sp_raw = row.get("srcport", "-")
            dp_raw = row.get("dstport", "-")
            sport = int(sp_raw) if sp_raw.isdigit() else None
            dport = int(dp_raw) if dp_raw.isdigit() else None

        pkt_raw = row.get("packets", "1")
        bytes_raw = row.get("bytes", "0")
        start_raw = row.get("start", "0")
        end_raw = row.get("end", start_raw)
        action = row.get("action", "").upper()
        flow_dir_raw = row.get("flow-direction", "").lower()
        direction = (
            Direction.INGRESS
            if flow_dir_raw == "ingress"
            else (Direction.EGRESS if flow_dir_raw == "egress" else None)
        )

        hits = int(pkt_raw) if pkt_raw.isdigit() else 1
        nbytes = int(bytes_raw) if bytes_raw.isdigit() else 0
        t_start = float(start_raw) if start_raw.replace(".", "", 1).isdigit() else 0.0
        t_end = float(end_raw) if end_raw.replace(".", "", 1).isdigit() else t_start

        key = (src_ip, dst_ip, sport, dport, proto_num, direction)
        agg = aggs.get(key)
        if agg is None:
            agg = _VpcAgg(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sport,
                dst_port=dport,
                proto_num=proto_num,
                direction=direction,
                hits=hits,
                total_bytes=nbytes,
                first_seen=t_start,
                last_seen=t_end,
            )
            aggs[key] = agg
        else:
            agg.hits += hits
            agg.total_bytes += nbytes
            agg.first_seen = min(agg.first_seen, t_start)
            agg.last_seen = max(agg.last_seen, t_end)

        if action and action != "-":
            agg.actions.add(action)

    flows = tuple(
        FlowRecord(
            src_ip=a.src_ip,
            dst_ip=a.dst_ip,
            src_port=a.src_port,
            dst_port=a.dst_port,
            protocol_number=a.proto_num,
            protocol=proto_number_to_name(a.proto_num),
            direction=a.direction,
            initiator_is_src=True,
            hits=a.hits,
            bytes=a.total_bytes,
            first_seen=a.first_seen,
            last_seen=a.last_seen,
            actions=tuple(sorted(a.actions)),
            source="vpc_flow",
        )
        for a in aggs.values()
    )

    return FlowParseResult(
        source="vpc_flow",
        flows=flows,
        total_records_read=total_read,
        skipped_non_ipv4=skipped_non_ipv4,
        skipped_nodata=skipped_nodata,
        skipped_malformed=skipped_malformed,
    )
