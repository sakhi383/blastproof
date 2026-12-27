"""Parser for Terraform plan JSON (AWS Security Groups, SG Rules, and Network ACLs)."""

from __future__ import annotations

import json
from typing import Any

from blastproof.ir.models import (
    Action,
    Direction,
    EvaluationMode,
    IPSelector,
    NormalizedRule,
    PolicyGroup,
    PolicyPath,
    PolicySet,
    PortSelector,
    Protocol,
    SourceRef,
    ZoneSelector,
)
from blastproof.ir.normalize import (
    cidr_to_interval,
    make_ip_selector,
    make_port_selector,
    make_rule_id,
)
from blastproof.ir.semantics import PROTO_ICMP, PROTO_TCP, PROTO_UDP


def _collect_resources(plan: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect resources from planned_values (recursive modules) or resource_changes."""
    resources: list[dict[str, Any]] = []

    def _walk_module(mod: dict[str, Any]) -> None:
        for res in mod.get("resources", []):
            if isinstance(res, dict):
                resources.append(res)
        for child in mod.get("child_modules", []):
            if isinstance(child, dict):
                _walk_module(child)

    root_mod = plan.get("planned_values", {}).get("root_module")
    if isinstance(root_mod, dict):
        _walk_module(root_mod)

    if not resources and isinstance(plan.get("resource_changes"), list):
        for rc in plan["resource_changes"]:
            change = rc.get("change", {})
            actions = change.get("actions", [])
            if "delete" in actions and "create" not in actions:
                continue
            after = change.get("after")
            if isinstance(after, dict):
                resources.append(
                    {
                        "address": rc.get("address", rc.get("name", "unknown")),
                        "type": rc.get("type", ""),
                        "name": rc.get("name", ""),
                        "values": after,
                    }
                )
    return resources


def _parse_aws_protocol(raw: Any) -> tuple[Protocol, int | None]:
    text = str(raw if raw is not None else "-1").strip().lower()
    if text in ("-1", "all", "any"):
        return Protocol.ANY, None
    if text in ("tcp", str(PROTO_TCP)):
        return Protocol.TCP, None
    if text in ("udp", str(PROTO_UDP)):
        return Protocol.UDP, None
    if text in ("icmp", str(PROTO_ICMP)):
        return Protocol.ICMP, None
    if text.isdigit():
        return Protocol.ANY, int(text)
    return Protocol.ANY, None


def _parse_aws_ports_or_icmp(
    protocol: Protocol,
    from_port: Any,
    to_port: Any,
) -> tuple[PortSelector, int | None, int | None]:
    """Map AWS from_port/to_port accurately: ICMP uses type/code (-1 = any)."""
    fp = int(from_port) if from_port is not None else -1
    tp = int(to_port) if to_port is not None else -1

    if protocol is Protocol.ICMP:
        icmp_type = None if fp == -1 else max(0, min(255, fp))
        icmp_code = None if (icmp_type is None or tp == -1) else max(0, min(255, tp))
        return PortSelector.any(), icmp_type, icmp_code

    if protocol is Protocol.ANY:
        return PortSelector.any(), None, None

    if fp <= 0 and tp <= 0:
        if fp == 0 and tp == 0:
            return PortSelector.any(), None, None
        if fp == -1 or tp == -1:
            return PortSelector.any(), None, None

    lo = max(0, fp if fp >= 0 else 0)
    hi = min(65535, tp if tp >= 0 else 65535)
    if lo > hi:
        lo, hi = hi, lo
    return make_port_selector([(lo, hi)]), None, None


def _resolve_sg_cidrs(
    sg_ref: str,
    sg_inventory: dict[str, list[str]],
    warnings: list[str],
    address: str,
) -> list[str]:
    cidrs = sg_inventory.get(sg_ref)
    if cidrs:
        return cidrs
    warnings.append(
        f"{address}: SG-to-SG reference '{sg_ref}' not found in inventory; rule skipped for IPv4 evaluation"
    )
    return []


def parse_terraform_plan(
    text: str | dict[str, Any],
    *,
    source_file: str = "tfplan.json",
    name: str = "terraform",
    sg_inventory: dict[str, list[str]] | None = None,
) -> PolicySet:
    """Parse Terraform plan JSON into AWS SG and NACL PolicyGroups."""
    plan = json.loads(text) if isinstance(text, str) else text
    resources = _collect_resources(plan)
    warnings: list[str] = []
    inv = sg_inventory or {}

    sg_rules: dict[str, list[NormalizedRule]] = {}
    sg_names: dict[str, str] = {}
    nacl_rules: dict[str, list[NormalizedRule]] = {}
    nacl_names: dict[str, str] = {}

    def _sg_key(res_id: str, fallback: str) -> str:
        return res_id if res_id else fallback

    # First pass: register security groups and network ACLs
    for res in resources:
        rtype = res.get("type", "")
        addr = str(res.get("address", res.get("name", "")))
        vals = res.get("values") or {}
        if rtype == "aws_security_group":
            sg_id = _sg_key(str(vals.get("id") or ""), str(res.get("name") or addr))
            sg_names[sg_id] = str(vals.get("name") or res.get("name") or sg_id)
            sg_rules.setdefault(sg_id, [])

            # Inline ingress/egress blocks
            for dir_key, direction in (("ingress", Direction.INGRESS), ("egress", Direction.EGRESS)):
                for b_idx, block in enumerate(vals.get(dir_key) or []):
                    proto, pnum = _parse_aws_protocol(block.get("protocol"))
                    dport, icmp_type, icmp_code = _parse_aws_ports_or_icmp(
                        proto, block.get("from_port"), block.get("to_port")
                    )
                    cidrs: list[str] = list(block.get("cidr_blocks") or [])
                    for ref_sg in block.get("security_groups") or []:
                        cidrs.extend(_resolve_sg_cidrs(str(ref_sg), inv, warnings, addr))
                    if block.get("ipv6_cidr_blocks") and not cidrs:
                        warnings.append(f"{addr}: skipping IPv6-only inline {dir_key} block")
                        continue
                    if not cidrs:
                        if block.get("self"):
                            cidrs.extend(_resolve_sg_cidrs(sg_id, inv, warnings, addr))
                        if not cidrs:
                            continue
                    ip_sel = make_ip_selector(cidrs)
                    src_ip = ip_sel if direction is Direction.INGRESS else IPSelector.any()
                    dst_ip = ip_sel if direction is Direction.EGRESS else IPSelector.any()
                    rid = make_rule_id(
                        f"sg-{sg_id}-{dir_key[:2]}",
                        {"addr": addr, "idx": b_idx, "cidrs": cidrs, "proto": proto.value, "fp": block.get("from_port"), "tp": block.get("to_port")},
                    )
                    sg_rules[sg_id].append(
                        NormalizedRule(
                            id=rid,
                            order=len(sg_rules[sg_id]),
                            priority=(len(sg_rules[sg_id]) + 1) * 10,
                            direction=direction,
                            action=Action.ALLOW,
                            stateful=True,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dport,
                            protocol=proto,
                            protocol_number=pnum,
                            icmp_type=icmp_type,
                            icmp_code=icmp_code,
                            target_zone=ZoneSelector(
                                kind="security_group",
                                id=sg_id,
                                resolved_cidrs=tuple(cidr_to_interval(c) for c in inv.get(sg_id, [])),
                            ),
                            source_ref=SourceRef(
                                file=source_file,
                                rule_id=f"{addr}.{dir_key}[{b_idx}]",
                                parser="terraform",
                                metadata={"sg_id": sg_id, "description": block.get("description", "")},
                            ),
                        )
                    )

        elif rtype == "aws_network_acl":
            nacl_id = _sg_key(str(vals.get("id") or ""), str(res.get("name") or addr))
            tags = vals.get("tags") or {}
            nacl_names[nacl_id] = str(tags.get("Name") or res.get("name") or nacl_id)
            nacl_rules.setdefault(nacl_id, [])

            for dir_key, direction in (("ingress", Direction.INGRESS), ("egress", Direction.EGRESS)):
                for b_idx, block in enumerate(vals.get(dir_key) or []):
                    cidr = block.get("cidr_block")
                    if not cidr:
                        continue
                    proto, pnum = _parse_aws_protocol(block.get("protocol"))
                    dport, icmp_type, icmp_code = _parse_aws_ports_or_icmp(
                        proto, block.get("from_port"), block.get("to_port")
                    )
                    if proto is Protocol.ICMP and block.get("icmp_type") is not None:
                        icmp_type = int(block["icmp_type"])
                        raw_code = block.get("icmp_code")
                        icmp_code = None if raw_code in (None, -1) else int(raw_code)
                    ip_sel = make_ip_selector([str(cidr)])
                    src_ip = ip_sel if direction is Direction.INGRESS else IPSelector.any()
                    dst_ip = ip_sel if direction is Direction.EGRESS else IPSelector.any()
                    rule_no = int(block.get("rule_no", (b_idx + 1) * 100))
                    action = (
                        Action.ALLOW
                        if str(block.get("action", "deny")).lower() == "allow"
                        else Action.DENY
                    )
                    rid = make_rule_id(
                        f"nacl-{nacl_id}-{dir_key[:2]}",
                        {"addr": addr, "rule_no": rule_no, "cidr": cidr, "dir": dir_key},
                    )
                    nacl_rules[nacl_id].append(
                        NormalizedRule(
                            id=rid,
                            order=len(nacl_rules[nacl_id]),
                            priority=rule_no,
                            direction=direction,
                            action=action,
                            stateful=False,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            dst_port=dport,
                            protocol=proto,
                            protocol_number=pnum,
                            icmp_type=icmp_type,
                            icmp_code=icmp_code,
                            target_zone=ZoneSelector(kind="subnet", id=nacl_id),
                            source_ref=SourceRef(
                                file=source_file,
                                rule_id=f"{addr}.{dir_key}[{rule_no}]",
                                parser="terraform",
                                metadata={"nacl_id": nacl_id, "rule_number": rule_no},
                            ),
                        )
                    )

    # Second pass: standalone rule resources
    for res in resources:
        rtype = res.get("type", "")
        addr = str(res.get("address", res.get("name", "")))
        vals = res.get("values") or {}

        if rtype == "aws_security_group_rule":
            sg_id = str(vals.get("security_group_id") or "")
            if not sg_id:
                warnings.append(f"{addr}: missing security_group_id")
                continue
            sg_rules.setdefault(sg_id, [])
            sg_names.setdefault(sg_id, sg_id)
            direction = (
                Direction.INGRESS
                if str(vals.get("type", "ingress")).lower() == "ingress"
                else Direction.EGRESS
            )
            proto, pnum = _parse_aws_protocol(vals.get("protocol"))
            dport, icmp_type, icmp_code = _parse_aws_ports_or_icmp(
                proto, vals.get("from_port"), vals.get("to_port")
            )
            cidrs = list(vals.get("cidr_blocks") or [])
            if vals.get("source_security_group_id"):
                cidrs.extend(
                    _resolve_sg_cidrs(str(vals["source_security_group_id"]), inv, warnings, addr)
                )
            elif vals.get("self"):
                cidrs.extend(_resolve_sg_cidrs(sg_id, inv, warnings, addr))
            if not cidrs:
                continue
            ip_sel = make_ip_selector(cidrs)
            src_ip = ip_sel if direction is Direction.INGRESS else IPSelector.any()
            dst_ip = ip_sel if direction is Direction.EGRESS else IPSelector.any()
            rid = make_rule_id(f"sgrule-{sg_id}", {"addr": addr, "cidrs": cidrs, "dir": direction.value})
            sg_rules[sg_id].append(
                NormalizedRule(
                    id=rid,
                    order=len(sg_rules[sg_id]),
                    priority=(len(sg_rules[sg_id]) + 1) * 10,
                    direction=direction,
                    action=Action.ALLOW,
                    stateful=True,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dport,
                    protocol=proto,
                    protocol_number=pnum,
                    icmp_type=icmp_type,
                    icmp_code=icmp_code,
                    source_ref=SourceRef(
                        file=source_file,
                        rule_id=addr,
                        parser="terraform",
                        metadata={"sg_id": sg_id, "description": vals.get("description", "")},
                    ),
                )
            )

        elif rtype in ("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"):
            sg_id = str(vals.get("security_group_id") or "")
            if not sg_id:
                warnings.append(f"{addr}: missing security_group_id")
                continue
            sg_rules.setdefault(sg_id, [])
            sg_names.setdefault(sg_id, sg_id)
            direction = (
                Direction.INGRESS
                if rtype == "aws_vpc_security_group_ingress_rule"
                else Direction.EGRESS
            )
            proto, pnum = _parse_aws_protocol(vals.get("ip_protocol"))
            dport, icmp_type, icmp_code = _parse_aws_ports_or_icmp(
                proto, vals.get("from_port"), vals.get("to_port")
            )
            cidrs = []
            if vals.get("cidr_ipv4"):
                cidrs.append(str(vals["cidr_ipv4"]))
            elif vals.get("referenced_security_group_id"):
                cidrs.extend(
                    _resolve_sg_cidrs(
                        str(vals["referenced_security_group_id"]), inv, warnings, addr
                    )
                )
            elif vals.get("cidr_ipv6"):
                warnings.append(f"{addr}: skipping IPv6-only VPC SG rule")
                continue
            if not cidrs:
                continue
            ip_sel = make_ip_selector(cidrs)
            src_ip = ip_sel if direction is Direction.INGRESS else IPSelector.any()
            dst_ip = ip_sel if direction is Direction.EGRESS else IPSelector.any()
            rid = make_rule_id(f"vpcsg-{sg_id}", {"addr": addr, "cidrs": cidrs, "dir": direction.value})
            sg_rules[sg_id].append(
                NormalizedRule(
                    id=rid,
                    order=len(sg_rules[sg_id]),
                    priority=(len(sg_rules[sg_id]) + 1) * 10,
                    direction=direction,
                    action=Action.ALLOW,
                    stateful=True,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dport,
                    protocol=proto,
                    protocol_number=pnum,
                    icmp_type=icmp_type,
                    icmp_code=icmp_code,
                    source_ref=SourceRef(
                        file=source_file,
                        rule_id=addr,
                        parser="terraform",
                        metadata={"sg_id": sg_id, "description": vals.get("description", "")},
                    ),
                )
            )

        elif rtype == "aws_network_acl_rule":
            nacl_id = str(vals.get("network_acl_id") or "")
            if not nacl_id:
                warnings.append(f"{addr}: missing network_acl_id")
                continue
            cidr = vals.get("cidr_block")
            if not cidr:
                if vals.get("ipv6_cidr_block"):
                    warnings.append(f"{addr}: skipping IPv6-only NACL rule")
                continue
            nacl_rules.setdefault(nacl_id, [])
            nacl_names.setdefault(nacl_id, nacl_id)
            direction = Direction.EGRESS if bool(vals.get("egress")) else Direction.INGRESS
            proto, pnum = _parse_aws_protocol(vals.get("protocol"))
            dport, icmp_type, icmp_code = _parse_aws_ports_or_icmp(
                proto, vals.get("from_port"), vals.get("to_port")
            )
            if proto is Protocol.ICMP and vals.get("icmp_type") is not None:
                raw_t = int(vals["icmp_type"])
                icmp_type = None if raw_t == -1 else raw_t
                raw_c_val = vals.get("icmp_code")
                if icmp_type is None or raw_c_val is None or int(raw_c_val) == -1:
                    icmp_code = None
                else:
                    icmp_code = int(raw_c_val)
            ip_sel = make_ip_selector([str(cidr)])
            src_ip = ip_sel if direction is Direction.INGRESS else IPSelector.any()
            dst_ip = ip_sel if direction is Direction.EGRESS else IPSelector.any()
            rule_no = int(vals.get("rule_number", 100))
            action = (
                Action.ALLOW
                if str(vals.get("rule_action", "deny")).lower() == "allow"
                else Action.DENY
            )
            rid = make_rule_id(
                f"nacl-{nacl_id}-{direction.value[:2]}",
                {"addr": addr, "rule_number": rule_no, "cidr": cidr},
            )
            nacl_rules[nacl_id].append(
                NormalizedRule(
                    id=rid,
                    order=len(nacl_rules[nacl_id]),
                    priority=rule_no,
                    direction=direction,
                    action=action,
                    stateful=False,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dport,
                    protocol=proto,
                    protocol_number=pnum,
                    icmp_type=icmp_type,
                    icmp_code=icmp_code,
                    source_ref=SourceRef(
                        file=source_file,
                        rule_id=f"{addr} (#{rule_no})",
                        parser="terraform",
                        metadata={"nacl_id": nacl_id, "rule_number": rule_no},
                    ),
                )
            )

    groups: list[PolicyGroup] = []
    inventory_zones: dict[str, ZoneSelector] = {}

    for sg_id, cidrs in inv.items():
        inventory_zones[sg_id] = ZoneSelector(
            kind="security_group",
            id=sg_id,
            resolved_cidrs=tuple(cidr_to_interval(c) for c in cidrs),
        )

    for sg_id, rules in sorted(sg_rules.items()):
        groups.append(
            PolicyGroup(
                id=f"aws-sg-{sg_id}",
                name=f"SG {sg_names.get(sg_id, sg_id)}",
                evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
                default_action=Action.DENY,
                stateful=True,
                rules=tuple(rules),
            )
        )

    for nacl_id, rules in sorted(nacl_rules.items()):
        sorted_rules = tuple(sorted(rules, key=lambda r: (r.priority, r.order)))
        renumbered = tuple(r.model_copy(update={"order": idx}) for idx, r in enumerate(sorted_rules))
        groups.append(
            PolicyGroup(
                id=f"aws-nacl-{nacl_id}",
                name=f"NACL {nacl_names.get(nacl_id, nacl_id)}",
                evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
                default_action=Action.DENY,
                stateful=False,
                rules=renumbered,
            )
        )

    paths: list[PolicyPath] = []
    nacl_ids = sorted(nacl_rules)
    sg_ids = sorted(sg_rules)
    if nacl_ids and sg_ids:
        paths.append(
            PolicyPath(
                id="aws-nacl-to-sg",
                name="NACL -> SG",
                group_ids=(f"aws-nacl-{nacl_ids[0]}", f"aws-sg-{sg_ids[0]}"),
                description="Combined stateless NACL and stateful Security Group evaluation path",
            )
        )

    return PolicySet(
        name=name,
        groups=tuple(groups),
        paths=tuple(paths),
        inventory=inventory_zones,
        warnings=tuple(warnings),
    )
