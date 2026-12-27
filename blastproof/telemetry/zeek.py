"""Parser for Zeek ``conn.log`` (both TSV ``#fields`` and JSON-lines formats)."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from blastproof.ir.semantics import PROTO_ICMP, PROTO_TCP, PROTO_UDP
from blastproof.telemetry.models import FlowParseResult, FlowRecord

_PROTO_MAP = {"tcp": PROTO_TCP, "udp": PROTO_UDP, "icmp": PROTO_ICMP}


@dataclass
class _ZeekAgg:
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    proto_num: int
    proto_name: str
    hits: int = 0
    total_bytes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    conn_states: set[str] = field(default_factory=set)


def _is_ipv4(addr: str) -> bool:
    try:
        ipaddress.IPv4Address(addr)
        return True
    except ValueError:
        return False


def _to_int(val: Any) -> int:
    if val is None or val in ("-", "(empty)"):
        return 0
    return int(float(val))


def _to_float(val: Any) -> float:
    if val is None or val in ("-", "(empty)"):
        return 0.0
    return float(val)


def _add_record(
    aggs: dict[tuple[str, str, int | None, int | None, int], _ZeekAgg],
    *,
    src_ip: str,
    dst_ip: str,
    sport_raw: Any,
    dport_raw: Any,
    proto_raw: Any,
    ts_raw: Any,
    orig_bytes_raw: Any,
    resp_bytes_raw: Any,
    conn_state_raw: Any,
) -> str | None:
    if not _is_ipv4(src_ip) or not _is_ipv4(dst_ip):
        return "non_ipv4"

    proto_name = str(proto_raw or "").strip().lower()
    proto_num = _PROTO_MAP.get(proto_name)
    if proto_num is None:
        return "malformed"

    sport = None if proto_num == PROTO_ICMP or sport_raw in (None, "-", "") else _to_int(sport_raw)
    dport = None if proto_num == PROTO_ICMP or dport_raw in (None, "-", "") else _to_int(dport_raw)
    ts = _to_float(ts_raw)
    nbytes = _to_int(orig_bytes_raw) + _to_int(resp_bytes_raw)
    cstate = str(conn_state_raw).strip() if conn_state_raw not in (None, "-", "") else ""

    key = (src_ip, dst_ip, sport, dport, proto_num)
    agg = aggs.get(key)
    if agg is None:
        agg = _ZeekAgg(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=sport,
            dst_port=dport,
            proto_num=proto_num,
            proto_name=proto_name,
            hits=1,
            total_bytes=nbytes,
            first_seen=ts,
            last_seen=ts,
        )
        aggs[key] = agg
    else:
        agg.hits += 1
        agg.total_bytes += nbytes
        agg.first_seen = min(agg.first_seen, ts)
        agg.last_seen = max(agg.last_seen, ts)

    if cstate:
        agg.conn_states.add(cstate)
    return None


def parse_zeek_conn_log(path: str | Path) -> FlowParseResult:
    """Parse a Zeek ``conn.log`` file (auto-detecting TSV vs JSON-lines)."""
    log_path = Path(path)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    aggs: dict[tuple[str, str, int | None, int | None, int], _ZeekAgg] = {}
    fields: list[str] = []
    separator = "\t"
    total_read = 0
    skipped_non_ipv4 = 0
    skipped_malformed = 0
    warnings: list[str] = []

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.startswith("#"):
            if stripped.startswith("#separator"):
                raw_sep = stripped.split(None, 1)[1].strip()
                if raw_sep == "\\x09":
                    separator = "\t"
                elif raw_sep == "\\x20":
                    separator = " "
                else:
                    separator = raw_sep
            elif stripped.startswith("#fields"):
                fields = stripped.split(separator)[1:]
            continue

        total_read += 1
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                skipped_malformed += 1
                continue
            status = _add_record(
                aggs,
                src_ip=str(obj.get("id.orig_h", "")),
                dst_ip=str(obj.get("id.resp_h", "")),
                sport_raw=obj.get("id.orig_p"),
                dport_raw=obj.get("id.resp_p"),
                proto_raw=obj.get("proto"),
                ts_raw=obj.get("ts"),
                orig_bytes_raw=obj.get("orig_bytes"),
                resp_bytes_raw=obj.get("resp_bytes"),
                conn_state_raw=obj.get("conn_state"),
            )
        else:
            if not fields:
                skipped_malformed += 1
                if not warnings:
                    warnings.append(f"{log_path.name}: TSV line encountered before #fields header")
                continue
            parts = line.split(separator)
            if len(parts) != len(fields):
                skipped_malformed += 1
                continue
            row = dict(zip(fields, parts, strict=True))
            status = _add_record(
                aggs,
                src_ip=row.get("id.orig_h", ""),
                dst_ip=row.get("id.resp_h", ""),
                sport_raw=row.get("id.orig_p"),
                dport_raw=row.get("id.resp_p"),
                proto_raw=row.get("proto"),
                ts_raw=row.get("ts"),
                orig_bytes_raw=row.get("orig_bytes"),
                resp_bytes_raw=row.get("resp_bytes"),
                conn_state_raw=row.get("conn_state"),
            )

        if status == "non_ipv4":
            skipped_non_ipv4 += 1
        elif status == "malformed":
            skipped_malformed += 1

    flows = tuple(
        FlowRecord(
            src_ip=a.src_ip,
            dst_ip=a.dst_ip,
            src_port=a.src_port,
            dst_port=a.dst_port,
            protocol_number=a.proto_num,
            protocol=a.proto_name,
            initiator_is_src=True,
            hits=a.hits,
            bytes=a.total_bytes,
            first_seen=a.first_seen,
            last_seen=a.last_seen,
            conn_states=tuple(sorted(a.conn_states)),
            source="zeek",
        )
        for a in aggs.values()
    )

    return FlowParseResult(
        source="zeek",
        flows=flows,
        total_records_read=total_read,
        skipped_non_ipv4=skipped_non_ipv4,
        skipped_malformed=skipped_malformed,
        warnings=tuple(warnings),
    )
