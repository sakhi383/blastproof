"""CIDR, interval, port-range, and IR canonicalization utilities."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Iterable, Sequence

from blastproof.ir.models import (
    IPV4_MAX,
    IPV4_MIN,
    PORT_MAX,
    PORT_MIN,
    IPSelector,
    IPv4Interval,
    PolicyGroup,
    PolicySet,
    PortRange,
    PortSelector,
)


def parse_ipv4_int(addr: str) -> int:
    """Parse an IPv4 address string into an unsigned 32-bit integer."""
    return int(ipaddress.IPv4Address(addr.strip()))


def format_ipv4(value: int) -> str:
    """Format an unsigned 32-bit integer as dotted-quad IPv4."""
    return str(ipaddress.IPv4Address(value))


def cidr_to_interval(cidr: str) -> IPv4Interval:
    """Convert an IPv4 CIDR string (or single IP) to a canonical IPv4Interval."""
    text = cidr.strip()
    if "/" not in text:
        ip_int = parse_ipv4_int(text)
        return IPv4Interval(start=ip_int, end=ip_int)
    return IPv4Interval.from_cidr(text)


def interval_to_cidrs(interval: IPv4Interval) -> list[str]:
    """Decompose an IPv4Interval into the minimal covering list of CIDR strings."""
    return interval.to_cidrs()


def merge_ipv4_intervals(intervals: Iterable[IPv4Interval]) -> tuple[IPv4Interval, ...]:
    """Sort and coalesce overlapping or adjacent IPv4 intervals."""
    sorted_items = sorted(intervals, key=lambda iv: (iv.start, iv.end))
    if not sorted_items:
        return ()
    merged: list[IPv4Interval] = [sorted_items[0]]
    for current in sorted_items[1:]:
        last = merged[-1]
        if current.start <= last.end + 1:
            merged[-1] = IPv4Interval(start=last.start, end=max(last.end, current.end))
        else:
            merged.append(current)
    return tuple(merged)


def subtract_ipv4_intervals(
    base: Iterable[IPv4Interval],
    excludes: Iterable[IPv4Interval],
) -> tuple[IPv4Interval, ...]:
    """Compute exact set difference base \\ excludes over IPv4 intervals."""
    remaining = list(merge_ipv4_intervals(base))
    excl_merged = merge_ipv4_intervals(excludes)
    if not remaining or not excl_merged:
        return tuple(remaining)

    for excl in excl_merged:
        next_remaining: list[IPv4Interval] = []
        for iv in remaining:
            if excl.end < iv.start or excl.start > iv.end:
                next_remaining.append(iv)
                continue
            if excl.start > iv.start:
                next_remaining.append(IPv4Interval(start=iv.start, end=excl.start - 1))
            if excl.end < iv.end:
                next_remaining.append(IPv4Interval(start=excl.end + 1, end=iv.end))
        remaining = next_remaining
        if not remaining:
            break
    return tuple(remaining)


def intersect_ipv4_intervals(
    left: Iterable[IPv4Interval],
    right: Iterable[IPv4Interval],
) -> tuple[IPv4Interval, ...]:
    """Compute exact intersection of two IPv4 interval sets."""
    a = merge_ipv4_intervals(left)
    b = merge_ipv4_intervals(right)
    result: list[IPv4Interval] = []
    i = 0
    j = 0
    while i < len(a) and j < len(b):
        start = max(a[i].start, b[j].start)
        end = min(a[i].end, b[j].end)
        if start <= end:
            result.append(IPv4Interval(start=start, end=end))
        if a[i].end < b[j].end:
            i += 1
        else:
            j += 1
    return tuple(result)


def merge_port_ranges(ranges: Iterable[PortRange]) -> tuple[PortRange, ...]:
    """Sort and coalesce overlapping or adjacent port ranges."""
    sorted_items = sorted(ranges, key=lambda pr: (pr.start, pr.end))
    if not sorted_items:
        return ()
    merged: list[PortRange] = [sorted_items[0]]
    for current in sorted_items[1:]:
        last = merged[-1]
        if current.start <= last.end + 1:
            merged[-1] = PortRange(start=last.start, end=max(last.end, current.end))
        else:
            merged.append(current)
    return tuple(merged)


def subtract_port_ranges(
    base: Iterable[PortRange],
    excludes: Iterable[PortRange],
) -> tuple[PortRange, ...]:
    """Compute exact set difference base \\ excludes over L4 port ranges."""
    remaining = list(merge_port_ranges(base))
    excl_merged = merge_port_ranges(excludes)
    if not remaining or not excl_merged:
        return tuple(remaining)

    for excl in excl_merged:
        next_remaining: list[PortRange] = []
        for pr in remaining:
            if excl.end < pr.start or excl.start > pr.end:
                next_remaining.append(pr)
                continue
            if excl.start > pr.start:
                next_remaining.append(PortRange(start=pr.start, end=excl.start - 1))
            if excl.end < pr.end:
                next_remaining.append(PortRange(start=excl.end + 1, end=pr.end))
        remaining = next_remaining
        if not remaining:
            break
    return tuple(remaining)


def make_ip_selector(
    cidrs: Sequence[str] | None = None,
    *,
    except_cidrs: Sequence[str] | None = None,
    negated: bool = False,
) -> IPSelector:
    """Build a canonical IPSelector from CIDR strings and optional exclusions."""
    if not cidrs:
        if except_cidrs:
            base = (IPv4Interval(start=IPV4_MIN, end=IPV4_MAX),)
            diff = subtract_ipv4_intervals(base, (cidr_to_interval(c) for c in except_cidrs))
            if not diff:
                raise ValueError("IPSelector exclusion leaves an empty IPv4 space")
            return IPSelector(intervals=diff, negated=negated, match_any=False)
        if negated:
            raise ValueError("Cannot construct negated wildcard IPSelector without CIDRs")
        return IPSelector.any()

    intervals = merge_ipv4_intervals(cidr_to_interval(c) for c in cidrs)
    if except_cidrs:
        intervals = subtract_ipv4_intervals(intervals, (cidr_to_interval(c) for c in except_cidrs))
        if not intervals:
            raise ValueError("IPSelector except_cidrs completely cancels base CIDRs")

    is_full = (
        len(intervals) == 1 and intervals[0].start == IPV4_MIN and intervals[0].end == IPV4_MAX
    )
    if is_full and not negated:
        return IPSelector.any()
    return IPSelector(intervals=intervals, negated=negated, match_any=False)


def make_port_selector(
    ports: Sequence[int | tuple[int, int] | str] | None = None,
    *,
    negated: bool = False,
) -> PortSelector:
    """Build a canonical PortSelector from ints, (lo, hi) tuples, or 'lo-hi' strings."""
    if not ports:
        if negated:
            raise ValueError("Cannot construct negated wildcard PortSelector without ports")
        return PortSelector.any()

    parsed: list[PortRange] = []
    for item in ports:
        if isinstance(item, int):
            parsed.append(PortRange(start=item, end=item))
        elif isinstance(item, tuple):
            parsed.append(PortRange(start=item[0], end=item[1]))
        else:
            text = item.strip()
            if "-" in text:
                lo_s, hi_s = text.split("-", 1)
                parsed.append(PortRange(start=int(lo_s), end=int(hi_s)))
            elif ":" in text:
                lo_s, hi_s = text.split(":", 1)
                parsed.append(PortRange(start=int(lo_s), end=int(hi_s)))
            else:
                p = int(text)
                parsed.append(PortRange(start=p, end=p))

    merged = merge_port_ranges(parsed)
    is_full = len(merged) == 1 and merged[0].start == PORT_MIN and merged[0].end == PORT_MAX
    if is_full and not negated:
        return PortSelector.any()
    return PortSelector(ranges=merged, negated=negated, match_any=False)


def make_rule_id(prefix: str, payload: dict[str, object]) -> str:
    """Create a deterministic short rule identifier from canonical content."""
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    digest = hashlib.sha256(blob).hexdigest()[:12]
    return f"{prefix}-{digest}"


def canonicalize_group(group: PolicyGroup) -> PolicyGroup:
    """Return a PolicyGroup with merged intervals/ports and sorted contiguous rule order."""
    ordered = sorted(group.rules, key=lambda r: (r.priority, r.order, r.id))
    new_rules = []
    for idx, rule in enumerate(ordered):
        src_ip = (
            rule.src_ip
            if rule.src_ip.match_any
            else IPSelector(
                intervals=merge_ipv4_intervals(rule.src_ip.intervals),
                negated=rule.src_ip.negated,
                match_any=False,
            )
        )
        dst_ip = (
            rule.dst_ip
            if rule.dst_ip.match_any
            else IPSelector(
                intervals=merge_ipv4_intervals(rule.dst_ip.intervals),
                negated=rule.dst_ip.negated,
                match_any=False,
            )
        )
        src_port = (
            rule.src_port
            if rule.src_port.match_any
            else PortSelector(
                ranges=merge_port_ranges(rule.src_port.ranges),
                negated=rule.src_port.negated,
                match_any=False,
            )
        )
        dst_port = (
            rule.dst_port
            if rule.dst_port.match_any
            else PortSelector(
                ranges=merge_port_ranges(rule.dst_port.ranges),
                negated=rule.dst_port.negated,
                match_any=False,
            )
        )
        new_rules.append(
            rule.model_copy(
                update={
                    "order": idx,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                }
            )
        )

    return group.model_copy(
        update={
            "isolated_cidrs": merge_ipv4_intervals(group.isolated_cidrs),
            "rules": tuple(new_rules),
        }
    )


def canonicalize_policy_set(policy_set: PolicySet) -> PolicySet:
    """Canonicalize every PolicyGroup in a PolicySet."""
    return policy_set.model_copy(
        update={
            "groups": tuple(canonicalize_group(g) for g in policy_set.groups),
        }
    )
