"""Parser for nftables JSON rulesets (``nft -j list ruleset``)."""

from __future__ import annotations

import json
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
)
from blastproof.ir.normalize import make_ip_selector, make_port_selector, make_rule_id

_HOOK_DIRECTIONS: dict[str, Direction] = {
    "input": Direction.INGRESS,
    "output": Direction.EGRESS,
    "forward": Direction.INGRESS,
}


def _extract_ip_selector(right: Any, *, negated: bool) -> IPSelector | None:
    if isinstance(right, str):
        return make_ip_selector([right], negated=negated)
    if isinstance(right, dict):
        if "prefix" in right:
            p = right["prefix"]
            return make_ip_selector([f"{p['addr']}/{p['len']}"], negated=negated)
        if "set" in right and isinstance(right["set"], list):
            cidrs: list[str] = []
            for item in right["set"]:
                if isinstance(item, str):
                    cidrs.append(item)
                elif isinstance(item, dict) and "prefix" in item:
                    cidrs.append(f"{item['prefix']['addr']}/{item['prefix']['len']}")
            if cidrs:
                return make_ip_selector(cidrs, negated=negated)
    return None


def _extract_port_selector(right: Any, *, negated: bool) -> PortSelector | None:
    if isinstance(right, int):
        return make_port_selector([right], negated=negated)
    if isinstance(right, dict):
        if "range" in right and len(right["range"]) == 2:
            return make_port_selector([(int(right["range"][0]), int(right["range"][1]))], negated=negated)
        if "set" in right and isinstance(right["set"], list):
            items: list[int | tuple[int, int] | str] = []
            for elem in right["set"]:
                if isinstance(elem, int):
                    items.append(elem)
                elif isinstance(elem, dict) and "range" in elem:
                    items.append((int(elem["range"][0]), int(elem["range"][1])))
            if items:
                return make_port_selector(items, negated=negated)
    return None


def parse_nftables_json(
    text: str | dict[str, Any],
    *,
    source_file: str = "nftables.json",
    name: str = "nftables",
) -> PolicySet:
    """Parse ``nft -j list ruleset`` JSON into per-hook PolicyGroups."""
    data = json.loads(text) if isinstance(text, str) else text
    items = data.get("nftables", [])
    warnings: list[str] = []

    chains: dict[tuple[str, str, str], dict[str, Any]] = {}
    chain_rules: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    for entry in items:
        if "chain" in entry:
            ch = entry["chain"]
            key = (str(ch.get("family", "inet")), str(ch.get("table", "filter")), str(ch.get("name", "")))
            chains[key] = ch
            chain_rules.setdefault(key, [])
        elif "rule" in entry:
            rl = entry["rule"]
            key = (str(rl.get("family", "inet")), str(rl.get("table", "filter")), str(rl.get("chain", "")))
            chain_rules.setdefault(key, []).append(rl)

    groups: list[PolicyGroup] = []
    for key, ch in chains.items():
        family, table, cname = key
        hook = str(ch.get("hook", "")).lower()
        if hook not in _HOOK_DIRECTIONS:
            continue
        direction = _HOOK_DIRECTIONS[hook]
        default_action = Action.ALLOW if str(ch.get("policy", "accept")).lower() == "accept" else Action.DENY
        rules: list[NormalizedRule] = []

        for r_idx, rl in enumerate(chain_rules.get(key, [])):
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
            action: Action | None = None
            meta: dict[str, Any] = {"family": family, "table": table, "chain": cname}

            for expr in rl.get("expr", []):
                if not isinstance(expr, dict):
                    continue
                if "accept" in expr:
                    action = Action.ALLOW
                elif "drop" in expr or "reject" in expr:
                    action = Action.DENY
                    if "reject" in expr:
                        meta["original_target"] = "reject"
                elif "log" in expr:
                    meta["logged"] = True
                    warnings.append(f"{source_file}: rule handle {rl.get('handle')} uses non-terminating log")
                elif "counter" in expr:
                    continue
                elif "match" in expr:
                    m = expr["match"]
                    op = str(m.get("op", "=="))
                    negated = op == "!="
                    left = m.get("left", {})
                    right = m.get("right")

                    if isinstance(left, dict) and "payload" in left:
                        pl = left["payload"]
                        p_proto = str(pl.get("protocol", "")).lower()
                        p_field = str(pl.get("field", "")).lower()
                        if p_proto in ("ip", "ip6") and p_field == "saddr":
                            if p_proto == "ip6":
                                warnings.append(f"{source_file}: IPv6 match skipped in IPv4 IR")
                            else:
                                sel = _extract_ip_selector(right, negated=negated)
                                if sel is not None:
                                    src_ip = sel
                        elif p_proto in ("ip", "ip6") and p_field == "daddr":
                            if p_proto == "ip6":
                                warnings.append(f"{source_file}: IPv6 match skipped in IPv4 IR")
                            else:
                                sel = _extract_ip_selector(right, negated=negated)
                                if sel is not None:
                                    dst_ip = sel
                        elif p_proto in ("tcp", "udp") and p_field == "sport":
                            protocol = Protocol.TCP if p_proto == "tcp" else Protocol.UDP
                            psel = _extract_port_selector(right, negated=negated)
                            if psel is not None:
                                src_port = psel
                        elif p_proto in ("tcp", "udp") and p_field == "dport":
                            protocol = Protocol.TCP if p_proto == "tcp" else Protocol.UDP
                            psel = _extract_port_selector(right, negated=negated)
                            if psel is not None:
                                dst_port = psel
                        elif p_proto == "icmp" and p_field == "type" and isinstance(right, int):
                            protocol = Protocol.ICMP
                            icmp_type = right
                    elif isinstance(left, dict) and "meta" in left and left["meta"].get("key") == "l4proto":
                        r_str = str(right).lower()
                        if r_str == "tcp":
                            protocol = Protocol.TCP
                            protocol_negated = negated
                        elif r_str == "udp":
                            protocol = Protocol.UDP
                            protocol_negated = negated
                        elif r_str == "icmp":
                            protocol = Protocol.ICMP
                            protocol_negated = negated
                        elif r_str.isdigit():
                            protocol_number = int(r_str)
                            protocol_negated = negated
                    elif isinstance(left, dict) and "ct" in left and left["ct"].get("key") == "state":
                        state_list = right if isinstance(right, list) else [right]
                        st = {str(s).lower() for s in state_list}
                        if st & {"established", "related"} and "new" not in st:
                            conn_state = ConnectionState.ESTABLISHED_RELATED
                            stateful = True
                        elif "new" in st and not (st & {"established", "related"}):
                            conn_state = ConnectionState.NEW
                            stateful = True
                    else:
                        warnings.append(f"{source_file}: unsupported nftables match {left}")
                else:
                    warnings.append(f"{source_file}: unsupported nftables expr keys {list(expr.keys())}")

            if action is None:
                continue

            rid = make_rule_id(
                f"nft-{cname}",
                {"handle": rl.get("handle", r_idx), "idx": r_idx, "table": table},
            )
            rules.append(
                NormalizedRule(
                    id=rid,
                    order=len(rules),
                    priority=(len(rules) + 1) * 10,
                    direction=direction,
                    action=action,
                    stateful=stateful,
                    conn_state=conn_state,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    protocol_number=protocol_number,
                    protocol_negated=protocol_negated,
                    icmp_type=icmp_type,
                    source_ref=SourceRef(
                        file=source_file,
                        rule_id=str(rl.get("handle", r_idx)),
                        parser="nftables",
                        metadata=meta,
                    ),
                )
            )

        groups.append(
            PolicyGroup(
                id=f"nft-{family}-{table}-{cname}",
                name=f"nftables {family} {table} {cname}",
                evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
                default_action=default_action,
                stateful=False,
                direction=direction,
                rules=tuple(rules),
            )
        )

    return PolicySet(name=name, groups=tuple(groups), warnings=tuple(warnings))
