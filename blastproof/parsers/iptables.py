"""Parser for iptables-save (filter table) with chains, -j/-g, RETURN, and conntrack."""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from typing import Any

from blastproof.ir.models import (
    Action,
    ConnectionState,
    Direction,
    EvaluationMode,
    IPSelector,
    NormalizedRule,
    PolicyGroup,
    PolicySet,
    PortSelector,
    Protocol,
    SourceRef,
    ZoneSelector,
)
from blastproof.ir.normalize import (
    intersect_ipv4_intervals,
    make_ip_selector,
    make_port_selector,
    make_rule_id,
    merge_ipv4_intervals,
    subtract_ipv4_intervals,
)
from blastproof.ir.semantics import PROTO_ICMP, PROTO_TCP, PROTO_UDP

_NON_TERMINATING_TARGETS = frozenset({"LOG", "NFLOG", "ULOG", "AUDIT", "TRACE"})
_SUPPORTED_MODULES = frozenset({"tcp", "udp", "icmp", "multiport", "conntrack", "state", "comment"})
_BUILTIN_CHAINS: dict[str, Direction] = {
    "INPUT": Direction.INGRESS,
    "OUTPUT": Direction.EGRESS,
    "FORWARD": Direction.INGRESS,
}
_ICMP_TYPE_NAMES: dict[str, tuple[int, int | None]] = {
    "echo-reply": (0, 0),
    "destination-unreachable": (3, None),
    "fragmentation-needed": (3, 4),
    "echo-request": (8, 0),
    "time-exceeded": (11, None),
    "any": (0, None),
}


@dataclass
class _RawRule:
    chain: str
    line_no: int
    raw: str
    target: str
    is_goto: bool
    src_ip: IPSelector = field(default_factory=IPSelector.any)
    dst_ip: IPSelector = field(default_factory=IPSelector.any)
    src_port: PortSelector = field(default_factory=PortSelector.any)
    dst_port: PortSelector = field(default_factory=PortSelector.any)
    protocol: Protocol = Protocol.ANY
    protocol_number: int | None = None
    protocol_negated: bool = False
    conn_state: ConnectionState = ConnectionState.ANY
    stateful: bool = False
    icmp_type: int | None = None
    icmp_code: int | None = None
    in_iface: str | None = None
    out_iface: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _Guard:
    src_ip: IPSelector
    dst_ip: IPSelector
    src_port: PortSelector
    dst_port: PortSelector
    protocol: Protocol
    protocol_number: int | None
    protocol_negated: bool
    conn_state: ConnectionState
    stateful: bool
    icmp_type: int | None
    icmp_code: int | None
    in_iface: str | None
    out_iface: str | None


def _parse_proto(token: str) -> tuple[Protocol, int | None]:
    low = token.lower()
    if low == "all":
        return Protocol.ANY, None
    if low == "tcp":
        return Protocol.TCP, None
    if low == "udp":
        return Protocol.UDP, None
    if low == "icmp":
        return Protocol.ICMP, None
    if low.isdigit():
        num = int(low)
        if num == PROTO_TCP:
            return Protocol.TCP, None
        if num == PROTO_UDP:
            return Protocol.UDP, None
        if num == PROTO_ICMP:
            return Protocol.ICMP, None
        return Protocol.ANY, num
    return Protocol.ANY, None


def _parse_icmp_type(token: str) -> tuple[int | None, int | None]:
    low = token.lower()
    if low in _ICMP_TYPE_NAMES:
        if low == "any":
            return None, None
        return _ICMP_TYPE_NAMES[low]
    if "/" in low:
        t_s, c_s = low.split("/", 1)
        if t_s.isdigit() and c_s.isdigit():
            return int(t_s), int(c_s)
    if low.isdigit():
        return int(low), None
    return None, None


def _parse_conn_state(raw_states: str) -> tuple[ConnectionState, bool]:
    states = {s.strip().upper() for s in raw_states.split(",") if s.strip()}
    has_new = "NEW" in states
    has_est = bool(states & {"ESTABLISHED", "RELATED"})
    if has_est and not has_new:
        return ConnectionState.ESTABLISHED_RELATED, True
    if has_new and not has_est:
        return ConnectionState.NEW, True
    return ConnectionState.ANY, bool(states)


def _intersect_ip_selectors(a: IPSelector, b: IPSelector) -> IPSelector | None:
    if a.match_any:
        return b
    if b.match_any:
        return a
    if not a.negated and not b.negated:
        inter = intersect_ipv4_intervals(a.intervals, b.intervals)
        return IPSelector(intervals=inter, negated=False, match_any=False) if inter else None
    if a.negated and not b.negated:
        rem = subtract_ipv4_intervals(b.intervals, a.intervals)
        return IPSelector(intervals=rem, negated=False, match_any=False) if rem else None
    if not a.negated and b.negated:
        rem = subtract_ipv4_intervals(a.intervals, b.intervals)
        return IPSelector(intervals=rem, negated=False, match_any=False) if rem else None
    # Both negated: !(A) AND !(B) == !(A U B)
    union = merge_ipv4_intervals((*a.intervals, *b.intervals))
    return IPSelector(intervals=union, negated=True, match_any=False)


def _intersect_port_selectors(a: PortSelector, b: PortSelector) -> PortSelector | None:
    if a.match_any:
        return b
    if b.match_any:
        return a
    # Exact range overlap check for non-negated pairs; otherwise keep callee if compatible.
    if not a.negated and not b.negated:
        overlaps = []
        for ra in a.ranges:
            for rb in b.ranges:
                lo = max(ra.start, rb.start)
                hi = min(ra.end, rb.end)
                if lo <= hi:
                    overlaps.append((lo, hi))
        if not overlaps:
            return None
        return make_port_selector(overlaps)
    if a.negated and b.negated:
        merged = [(r.start, r.end) for r in (*a.ranges, *b.ranges)]
        return make_port_selector(merged, negated=True)
    # One negated, one positive: compute positive \ negated.
    pos = b if a.negated else a
    neg = a if a.negated else b
    from blastproof.ir.normalize import subtract_port_ranges

    rem = subtract_port_ranges(pos.ranges, neg.ranges)
    if not rem:
        return None
    return PortSelector(ranges=rem, negated=False, match_any=False)


def _combine_guards(outer: _Guard, inner: _RawRule) -> _Guard | None:
    src_ip = _intersect_ip_selectors(outer.src_ip, inner.src_ip)
    dst_ip = _intersect_ip_selectors(outer.dst_ip, inner.dst_ip)
    if src_ip is None or dst_ip is None:
        return None

    src_port = _intersect_port_selectors(outer.src_port, inner.src_port)
    dst_port = _intersect_port_selectors(outer.dst_port, inner.dst_port)
    if src_port is None or dst_port is None:
        return None

    # Combine protocol constraints
    outer_p = outer.protocol_number if outer.protocol_number is not None else outer.protocol.number
    inner_p = inner.protocol_number if inner.protocol_number is not None else inner.protocol.number
    if outer_p is None:
        proto, pnum, pneg = inner.protocol, inner.protocol_number, inner.protocol_negated
    elif inner_p is None:
        proto, pnum, pneg = outer.protocol, outer.protocol_number, outer.protocol_negated
    elif not outer.protocol_negated and not inner.protocol_negated:
        if outer_p != inner_p:
            return None
        proto, pnum, pneg = outer.protocol, outer.protocol_number, False
    elif outer.protocol_negated and not inner.protocol_negated:
        if outer_p == inner_p:
            return None
        proto, pnum, pneg = inner.protocol, inner.protocol_number, False
    elif not outer.protocol_negated and inner.protocol_negated:
        if outer_p == inner_p:
            return None
        proto, pnum, pneg = outer.protocol, outer.protocol_number, False
    else:
        proto, pnum, pneg = outer.protocol, outer.protocol_number, True

    # Combine conntrack state
    if outer.conn_state is ConnectionState.ANY:
        conn_state = inner.conn_state
    elif inner.conn_state is ConnectionState.ANY or outer.conn_state is inner.conn_state:
        conn_state = outer.conn_state
    else:
        return None

    # Combine ICMP type/code
    icmp_type = inner.icmp_type if outer.icmp_type is None else outer.icmp_type
    if outer.icmp_type is not None and inner.icmp_type is not None and outer.icmp_type != inner.icmp_type:
        return None
    icmp_code = inner.icmp_code if outer.icmp_code is None else outer.icmp_code
    if outer.icmp_code is not None and inner.icmp_code is not None and outer.icmp_code != inner.icmp_code:
        return None

    return _Guard(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        protocol_number=pnum,
        protocol_negated=pneg,
        conn_state=conn_state,
        stateful=outer.stateful or inner.stateful,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        in_iface=inner.in_iface or outer.in_iface,
        out_iface=inner.out_iface or outer.out_iface,
    )


def _parse_rule_tokens(
    tokens: list[str],
    line_no: int,
    raw: str,
    warnings: list[str],
    source_file: str,
) -> _RawRule | None:
    if len(tokens) < 2 or tokens[0] not in ("-A", "--append"):
        return None
    chain = tokens[1]
    i = 2
    target = ""
    is_goto = False
    src_ip = IPSelector.any()
    dst_ip = IPSelector.any()
    src_port = PortSelector.any()
    dst_port = PortSelector.any()
    protocol = Protocol.ANY
    protocol_number: int | None = None
    protocol_negated = False
    conn_state = ConnectionState.ANY
    stateful = False
    icmp_type: int | None = None
    icmp_code: int | None = None
    in_iface: str | None = None
    out_iface: str | None = None
    metadata: dict[str, Any] = {}
    neg_next = False

    while i < len(tokens):
        tok = tokens[i]
        if tok == "!":
            neg_next = True
            i += 1
            continue

        def _next_val(flag: str = tok) -> tuple[str, bool]:
            nonlocal i, neg_next
            val_neg = neg_next
            neg_next = False
            i += 1
            if i >= len(tokens):
                raise ValueError(f"{source_file}:{line_no}: missing value after {flag}")
            val = tokens[i]
            if val == "!" and i + 1 < len(tokens):
                val_neg = True
                i += 1
                val = tokens[i]
            return val, val_neg

        if tok in ("-s", "--source"):
            val, neg = _next_val()
            src_ip = make_ip_selector([c.strip() for c in val.split(",") if c.strip()], negated=neg)
        elif tok in ("-d", "--destination"):
            val, neg = _next_val()
            dst_ip = make_ip_selector([c.strip() for c in val.split(",") if c.strip()], negated=neg)
        elif tok in ("-p", "--protocol"):
            val, neg = _next_val()
            protocol, protocol_number = _parse_proto(val)
            protocol_negated = neg and (protocol is not Protocol.ANY or protocol_number is not None)
        elif tok in ("--sport", "--source-port", "--sports", "--source-ports"):
            val, neg = _next_val()
            src_port = make_port_selector([p.strip() for p in val.split(",") if p.strip()], negated=neg)
        elif tok in ("--dport", "--destination-port", "--dports", "--destination-ports"):
            val, neg = _next_val()
            dst_port = make_port_selector([p.strip() for p in val.split(",") if p.strip()], negated=neg)
        elif tok == "--ports":
            val, neg = _next_val()
            metadata["multiport_both"] = val
            dst_port = make_port_selector([p.strip() for p in val.split(",") if p.strip()], negated=neg)
        elif tok in ("-m", "--match"):
            mod, _ = _next_val()
            if mod not in _SUPPORTED_MODULES:
                warnings.append(f"{source_file}:{line_no}: unsupported iptables module '-m {mod}'")
                metadata.setdefault("unsupported_modules", []).append(mod)
        elif tok in ("--ctstate", "--state"):
            val, _ = _next_val()
            conn_state, stateful = _parse_conn_state(val)
        elif tok == "--icmp-type":
            val, _ = _next_val()
            icmp_type, icmp_code = _parse_icmp_type(val)
        elif tok in ("-i", "--in-interface"):
            val, _ = _next_val()
            in_iface = val
        elif tok in ("-o", "--out-interface"):
            val, _ = _next_val()
            out_iface = val
        elif tok == "--comment":
            val, _ = _next_val()
            metadata["comment"] = val
        elif tok == "--reject-with":
            val, _ = _next_val()
            metadata["reject_with"] = val
        elif tok in ("-j", "--jump"):
            target, _ = _next_val()
            is_goto = False
        elif tok in ("-g", "--goto"):
            target, _ = _next_val()
            is_goto = True
        elif tok in ("--log-prefix", "--log-level", "--nflog-prefix", "--nflog-group"):
            val, _ = _next_val()
            metadata[tok.lstrip("-")] = val
        else:
            neg_next = False
        i += 1

    if not target:
        warnings.append(f"{source_file}:{line_no}: rule in chain '{chain}' has no target (-j/-g)")
        return None

    return _RawRule(
        chain=chain,
        line_no=line_no,
        raw=raw,
        target=target,
        is_goto=is_goto,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        protocol_number=protocol_number,
        protocol_negated=protocol_negated,
        conn_state=conn_state,
        stateful=stateful,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        in_iface=in_iface,
        out_iface=out_iface,
        metadata=metadata,
    )


def _any_guard() -> _Guard:
    return _Guard(
        src_ip=IPSelector.any(),
        dst_ip=IPSelector.any(),
        src_port=PortSelector.any(),
        dst_port=PortSelector.any(),
        protocol=Protocol.ANY,
        protocol_number=None,
        protocol_negated=False,
        conn_state=ConnectionState.ANY,
        stateful=False,
        icmp_type=None,
        icmp_code=None,
        in_iface=None,
        out_iface=None,
    )


def parse_iptables_save(
    text: str,
    *,
    source_file: str = "iptables.rules",
    name: str = "iptables",
) -> PolicySet:
    """Parse ``iptables-save`` filter table into separate INPUT, OUTPUT, FORWARD PolicyGroups."""
    warnings: list[str] = []
    policies: dict[str, Action] = {}
    chains: dict[str, list[_RawRule]] = {}
    in_filter = False
    has_table_header = False

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            has_table_header = True
            table_name = line[1:].strip()
            in_filter = table_name == "filter"
            if not in_filter:
                warnings.append(f"{source_file}:{line_no}: skipping non-filter table '*{table_name}'")
            continue
        if line == "COMMIT":
            in_filter = False
            continue
        if has_table_header and not in_filter:
            continue

        if line.startswith(":"):
            parts = line[1:].split()
            if len(parts) >= 2:
                cname, pol = parts[0], parts[1].upper()
                chains.setdefault(cname, [])
                if pol == "ACCEPT":
                    policies[cname] = Action.ALLOW
                elif pol == "DROP":
                    policies[cname] = Action.DENY
            continue

        if line.startswith(("-A ", "--append ")):
            try:
                tokens = shlex.split(line)
            except ValueError as exc:
                warnings.append(f"{source_file}:{line_no}: shell parse error: {exc}")
                continue
            parsed = _parse_rule_tokens(tokens, line_no, raw_line.rstrip(), warnings, source_file)
            if parsed is not None:
                chains.setdefault(parsed.chain, []).append(parsed)

    groups: list[PolicyGroup] = []
    for builtin, direction in _BUILTIN_CHAINS.items():
        if builtin not in policies and builtin not in chains:
            continue
        default_action = policies.get(builtin, Action.DENY)
        emitted: list[NormalizedRule] = []
        non_term_meta: list[str] = []

        def _flatten(
            chain_name: str,
            guard: _Guard,
            stack: tuple[str, ...],
            *,
            jump_history: tuple[str, ...],
            is_builtin_root: bool,
            out_rules: list[NormalizedRule],
            log_trail: list[str],
            root_name: str,
            root_dir: Direction,
        ) -> None:
            if chain_name in stack:
                warnings.append(
                    f"{source_file}: cycle detected jumping to chain '{chain_name}' via {' -> '.join(jump_history)}"
                )
                return
            for rule in chains.get(chain_name, ()):
                combined = _combine_guards(guard, rule)
                if combined is None:
                    continue

                tgt = rule.target
                if tgt in _NON_TERMINATING_TARGETS:
                    warnings.append(
                        f"{source_file}:{rule.line_no}: non-terminating target '{tgt}' passes through"
                    )
                    log_trail.append(f"{rule.line_no}:{tgt}")
                    continue

                if tgt == "RETURN":
                    # Inside a user chain called with -j, RETURN stops this chain and resumes caller.
                    # At top-level builtin chain, RETURN jumps to default policy (no more matches).
                    if is_builtin_root:
                        return
                    return

                if tgt in ("ACCEPT", "DROP", "REJECT"):
                    action = Action.ALLOW if tgt == "ACCEPT" else Action.DENY
                    meta = dict(rule.metadata)
                    meta["chain"] = chain_name
                    meta["original_target"] = tgt
                    if jump_history:
                        meta["jump_history"] = list(jump_history)
                    if log_trail:
                        meta["preceded_by_log"] = list(log_trail)
                        log_trail.clear()

                    src_zone = (
                        ZoneSelector(kind="interface", id=combined.in_iface)
                        if combined.in_iface
                        else None
                    )
                    dst_zone = (
                        ZoneSelector(kind="interface", id=combined.out_iface)
                        if combined.out_iface
                        else None
                    )
                    idx = len(out_rules)
                    rid = make_rule_id(
                        f"ipt-{root_name.lower()}",
                        {"idx": idx, "line": rule.line_no, "raw": rule.raw, "chain": chain_name},
                    )
                    out_rules.append(
                        NormalizedRule(
                            id=rid,
                            order=idx,
                            priority=(idx + 1) * 10,
                            direction=root_dir,
                            action=action,
                            stateful=combined.stateful,
                            conn_state=combined.conn_state,
                            src_ip=combined.src_ip,
                            dst_ip=combined.dst_ip,
                            src_port=combined.src_port,
                            dst_port=combined.dst_port,
                            protocol=combined.protocol,
                            protocol_number=combined.protocol_number,
                            protocol_negated=combined.protocol_negated,
                            src_zone=src_zone,
                            dst_zone=dst_zone,
                            icmp_type=combined.icmp_type,
                            icmp_code=combined.icmp_code,
                            source_ref=SourceRef(
                                file=source_file,
                                line=rule.line_no,
                                rule_id=f"{chain_name}:{rule.line_no}",
                                parser="iptables",
                                raw=rule.raw,
                                metadata=meta,
                            ),
                        )
                    )
                    continue

                if tgt in chains:
                    if rule.is_goto:
                        # --goto transfers control without returning to caller on fallthrough/RETURN.
                        _flatten(
                            tgt,
                            combined,
                            (*stack, chain_name),
                            jump_history=(*jump_history, f"-g {tgt}"),
                            is_builtin_root=is_builtin_root,
                            out_rules=out_rules,
                            log_trail=log_trail,
                            root_name=root_name,
                            root_dir=root_dir,
                        )
                        # If the goto rule was unconditional, caller rules after it are unreachable.
                        if (
                            rule.src_ip.match_any
                            and rule.dst_ip.match_any
                            and rule.src_port.match_any
                            and rule.dst_port.match_any
                            and rule.protocol is Protocol.ANY
                            and rule.protocol_number is None
                            and rule.conn_state is ConnectionState.ANY
                            and rule.in_iface is None
                            and rule.out_iface is None
                        ):
                            return
                    else:
                        _flatten(
                            tgt,
                            combined,
                            (*stack, chain_name),
                            jump_history=(*jump_history, f"-j {tgt}"),
                            is_builtin_root=False,
                            out_rules=out_rules,
                            log_trail=log_trail,
                            root_name=root_name,
                            root_dir=root_dir,
                        )
                    continue

                warnings.append(
                    f"{source_file}:{rule.line_no}: unknown jump target '{tgt}' in chain '{chain_name}'"
                )

        _flatten(
            builtin,
            _any_guard(),
            (),
            jump_history=(builtin,),
            is_builtin_root=True,
            out_rules=emitted,
            log_trail=non_term_meta,
            root_name=builtin,
            root_dir=direction,
        )
        groups.append(
            PolicyGroup(
                id=f"iptables-{builtin.lower()}",
                name=f"iptables {builtin}",
                evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
                default_action=default_action,
                stateful=False,
                direction=direction,
                rules=tuple(emitted),
            )
        )

    return PolicySet(name=name, groups=tuple(groups), warnings=tuple(warnings))
