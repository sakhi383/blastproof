"""Parser for Kubernetes NetworkPolicy YAML with Pod/Namespace inventory and exact K8s semantics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import yaml

from blastproof.ir.models import (
    Action,
    Direction,
    EvaluationMode,
    IPSelector,
    IPv4Interval,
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
    merge_ipv4_intervals,
)
from blastproof.ir.semantics import infer_k8s_policy_types


@dataclass
class _PodRecord:
    name: str
    namespace: str
    ip: str
    labels: dict[str, str]
    named_ports: dict[str, int] = field(default_factory=dict)


def _matches_label_selector(labels: dict[str, str], selector: dict[str, Any] | None) -> bool:
    """Evaluate Kubernetes LabelSelector (matchLabels + matchExpressions). Empty {} matches all."""
    if selector is None:
        return True
    match_labels = selector.get("matchLabels") or {}
    for k, v in match_labels.items():
        if labels.get(str(k)) != str(v):
            return False
    for expr in selector.get("matchExpressions") or []:
        key = str(expr.get("key", ""))
        op = str(expr.get("operator", ""))
        vals = [str(x) for x in (expr.get("values") or [])]
        if op == "In" and labels.get(key) not in vals:
            return False
        if op == "NotIn" and labels.get(key) in vals:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def _load_inventory(
    docs: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, str]], list[_PodRecord]]:
    namespaces: dict[str, dict[str, str]] = {}
    pods: list[_PodRecord] = []

    for doc in docs:
        kind = str(doc.get("kind", ""))
        if kind == "Namespace":
            meta = doc.get("metadata") or {}
            ns_name = str(meta.get("name", ""))
            labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
            labels.setdefault("kubernetes.io/metadata.name", ns_name)
            namespaces[ns_name] = labels
        elif kind == "Pod":
            meta = doc.get("metadata") or {}
            ns_name = str(meta.get("namespace", "default"))
            ip = str((doc.get("status") or {}).get("podIP", ""))
            if not ip:
                continue
            labels = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()}
            named_ports: dict[str, int] = {}
            for container in (doc.get("spec") or {}).get("containers") or []:
                for p in container.get("ports") or []:
                    if p.get("name") and p.get("containerPort") is not None:
                        named_ports[str(p["name"])] = int(p["containerPort"])
            pods.append(
                _PodRecord(
                    name=str(meta.get("name", "")),
                    namespace=ns_name,
                    ip=ip,
                    labels=labels,
                    named_ports=named_ports,
                )
            )
            namespaces.setdefault(ns_name, {"kubernetes.io/metadata.name": ns_name})
        elif "namespaces" in doc or "pods" in doc:
            for ns_name, ns_labels in (doc.get("namespaces") or {}).items():
                lbls = {str(k): str(v) for k, v in (ns_labels or {}).items()}
                lbls.setdefault("kubernetes.io/metadata.name", str(ns_name))
                namespaces[str(ns_name)] = lbls
            for p in doc.get("pods") or []:
                if not p.get("ip"):
                    continue
                ns_name = str(p.get("namespace", "default"))
                pods.append(
                    _PodRecord(
                        name=str(p.get("name", p["ip"])),
                        namespace=ns_name,
                        ip=str(p["ip"]),
                        labels={str(k): str(v) for k, v in (p.get("labels") or {}).items()},
                        named_ports={str(k): int(v) for k, v in (p.get("ports") or {}).items()},
                    )
                )
                namespaces.setdefault(ns_name, {"kubernetes.io/metadata.name": ns_name})

    return namespaces, pods


def _select_peer_ips(
    peer: dict[str, Any],
    policy_ns: str,
    namespaces: dict[str, dict[str, str]],
    pods: list[_PodRecord],
    warnings: list[str],
    pol_label: str,
) -> IPSelector | None:
    """Resolve a single NetworkPolicyPeer (ipBlock OR (podSelector AND namespaceSelector))."""
    if "ipBlock" in peer:
        ipb = peer["ipBlock"]
        cidr = str(ipb.get("cidr", ""))
        excepts = [str(c) for c in (ipb.get("except") or [])]
        if not cidr:
            return None
        return make_ip_selector([cidr], except_cidrs=excepts or None)

    has_ns = "namespaceSelector" in peer and peer["namespaceSelector"] is not None
    has_pod = "podSelector" in peer and peer["podSelector"] is not None

    # Exact K8s semantics:
    # - omitted namespaceSelector => policy's own namespace
    # - namespaceSelector: {} => all namespaces
    # - podSelector: {} => all pods in selected namespace(s)
    if has_ns:
        ns_sel = peer["namespaceSelector"]
        matched_ns = {
            ns for ns, lbls in namespaces.items() if _matches_label_selector(lbls, ns_sel)
        }
    else:
        matched_ns = {policy_ns}

    pod_sel = peer.get("podSelector") if has_pod else {}
    matched_ips = [
        p.ip
        for p in pods
        if p.namespace in matched_ns and _matches_label_selector(p.labels, pod_sel)
    ]

    if not matched_ips:
        warnings.append(f"{pol_label}: peer selector matched 0 pods in inventory")
        return None
    return make_ip_selector(matched_ips)


def _expand_ports(
    port_items: list[dict[str, Any]] | None,
    target_pods: list[_PodRecord],
    warnings: list[str],
    pol_label: str,
) -> list[tuple[Protocol, PortSelector]]:
    """Expand K8s ports list into (Protocol, PortSelector) pairs (supports endPort)."""
    if not port_items:
        return [(Protocol.ANY, PortSelector.any())]

    expanded: list[tuple[Protocol, PortSelector]] = []
    for item in port_items:
        raw_proto = str(item.get("protocol", "TCP")).upper()
        proto = (
            Protocol.UDP
            if raw_proto == "UDP"
            else (Protocol.ICMP if raw_proto == "ICMP" else Protocol.TCP)
        )
        raw_port = item.get("port")
        raw_end = item.get("endPort")

        if raw_port is None:
            expanded.append((proto, PortSelector.any()))
            continue

        if isinstance(raw_port, int) or (isinstance(raw_port, str) and raw_port.isdigit()):
            start = int(raw_port)
            end = int(raw_end) if raw_end is not None else start
            expanded.append((proto, make_port_selector([(start, end)])))
        else:
            port_name = str(raw_port)
            resolved = sorted(
                {p.named_ports[port_name] for p in target_pods if port_name in p.named_ports}
            )
            if not resolved:
                warnings.append(f"{pol_label}: named port '{port_name}' not found in pod inventory")
                continue
            expanded.append((proto, make_port_selector(resolved)))
    return expanded


def parse_kubernetes_yaml(
    policies_yaml: str,
    *,
    inventory_yaml: str | None = None,
    source_file: str = "networkpolicies.yaml",
    name: str = "kubernetes",
) -> PolicySet:
    """Parse Kubernetes NetworkPolicy YAML (+ optional inventory) into dual-endpoint PolicyGroups."""
    all_docs = [d for d in yaml.safe_load_all(policies_yaml) if isinstance(d, dict)]
    inv_docs = (
        [d for d in yaml.safe_load_all(inventory_yaml) if isinstance(d, dict)]
        if inventory_yaml
        else []
    )
    namespaces, pods = _load_inventory([*all_docs, *inv_docs])
    policies = [d for d in all_docs if d.get("kind") == "NetworkPolicy"]
    warnings: list[str] = []

    # Per-direction groups scoped by namespace for clean dual-endpoint pod-to-pod evaluation.
    in_rules: dict[str, list[NormalizedRule]] = {}
    in_isolated: dict[str, list[IPv4Interval]] = {}
    eg_rules: dict[str, list[NormalizedRule]] = {}
    eg_isolated: dict[str, list[IPv4Interval]] = {}

    for pol in policies:
        meta = pol.get("metadata") or {}
        pol_name = str(meta.get("name", "unnamed"))
        pol_ns = str(meta.get("namespace", "default"))
        pol_label = f"{pol_ns}/{pol_name}"
        namespaces.setdefault(pol_ns, {"kubernetes.io/metadata.name": pol_ns})

        spec = pol.get("spec") or {}
        target_sel = spec.get("podSelector") or {}
        selected_pods = [
            p
            for p in pods
            if p.namespace == pol_ns and _matches_label_selector(p.labels, target_sel)
        ]
        if not selected_pods:
            warnings.append(f"{pol_label}: podSelector matched 0 pods in namespace '{pol_ns}'")
            continue

        selected_intervals = tuple(cidr_to_interval(p.ip) for p in selected_pods)
        selected_ip_sel = make_ip_selector([p.ip for p in selected_pods])
        policy_types = infer_k8s_policy_types(
            spec.get("policyTypes"),
            has_egress_field="egress" in spec,
        )

        # INGRESS
        if Direction.INGRESS in policy_types:
            in_isolated.setdefault(pol_ns, []).extend(selected_intervals)
            in_rules.setdefault(pol_ns, [])
            for r_idx, ing in enumerate(spec.get("ingress") or []):
                ing_dict = ing if isinstance(ing, dict) else {}
                port_pairs = _expand_ports(ing_dict.get("ports"), selected_pods, warnings, pol_label)
                from_peers = ing_dict.get("from")
                peer_selectors: list[IPSelector] = []
                if not from_peers:
                    peer_selectors.append(IPSelector.any())
                else:
                    for peer in from_peers:
                        sel = _select_peer_ips(peer, pol_ns, namespaces, pods, warnings, pol_label)
                        if sel is not None:
                            peer_selectors.append(sel)

                for p_idx, src_sel in enumerate(peer_selectors):
                    for proto, dport in port_pairs:
                        rid = make_rule_id(
                            f"k8s-in-{pol_ns}-{pol_name}",
                            {"r": r_idx, "p": p_idx, "proto": proto.value, "dst": [p.ip for p in selected_pods]},
                        )
                        in_rules[pol_ns].append(
                            NormalizedRule(
                                id=rid,
                                order=len(in_rules[pol_ns]),
                                priority=(len(in_rules[pol_ns]) + 1) * 10,
                                direction=Direction.INGRESS,
                                action=Action.ALLOW,
                                stateful=True,
                                src_ip=src_sel,
                                dst_ip=selected_ip_sel,
                                dst_port=dport,
                                protocol=proto,
                                target_zone=ZoneSelector(
                                    kind="k8s_pod",
                                    id=f"{pol_ns}/{pol_name}",
                                    resolved_cidrs=selected_intervals,
                                    labels={str(k): str(v) for k, v in (target_sel.get("matchLabels") or {}).items()},
                                ),
                                source_ref=SourceRef(
                                    file=source_file,
                                    rule_id=f"{pol_label}:ingress[{r_idx}]",
                                    parser="kubernetes",
                                    metadata={"namespace": pol_ns, "policy": pol_name},
                                ),
                            )
                        )

        # EGRESS
        if Direction.EGRESS in policy_types:
            eg_isolated.setdefault(pol_ns, []).extend(selected_intervals)
            eg_rules.setdefault(pol_ns, [])
            for r_idx, egr in enumerate(spec.get("egress") or []):
                egr_dict = egr if isinstance(egr, dict) else {}
                port_pairs = _expand_ports(egr_dict.get("ports"), selected_pods, warnings, pol_label)
                to_peers = egr_dict.get("to")
                peer_selectors = []
                if not to_peers:
                    peer_selectors.append(IPSelector.any())
                else:
                    for peer in to_peers:
                        sel = _select_peer_ips(peer, pol_ns, namespaces, pods, warnings, pol_label)
                        if sel is not None:
                            peer_selectors.append(sel)

                for p_idx, dst_sel in enumerate(peer_selectors):
                    for proto, dport in port_pairs:
                        rid = make_rule_id(
                            f"k8s-eg-{pol_ns}-{pol_name}",
                            {"r": r_idx, "p": p_idx, "proto": proto.value, "src": [p.ip for p in selected_pods]},
                        )
                        eg_rules[pol_ns].append(
                            NormalizedRule(
                                id=rid,
                                order=len(eg_rules[pol_ns]),
                                priority=(len(eg_rules[pol_ns]) + 1) * 10,
                                direction=Direction.EGRESS,
                                action=Action.ALLOW,
                                stateful=True,
                                src_ip=selected_ip_sel,
                                dst_ip=dst_sel,
                                dst_port=dport,
                                protocol=proto,
                                target_zone=ZoneSelector(
                                    kind="k8s_pod",
                                    id=f"{pol_ns}/{pol_name}",
                                    resolved_cidrs=selected_intervals,
                                    labels={str(k): str(v) for k, v in (target_sel.get("matchLabels") or {}).items()},
                                ),
                                source_ref=SourceRef(
                                    file=source_file,
                                    rule_id=f"{pol_label}:egress[{r_idx}]",
                                    parser="kubernetes",
                                    metadata={"namespace": pol_ns, "policy": pol_name},
                                ),
                            )
                        )

    groups: list[PolicyGroup] = []
    all_namespaces = sorted(set(namespaces) | set(in_isolated) | set(eg_isolated))
    for ns in all_namespaces:
        if ns in eg_isolated:
            groups.append(
                PolicyGroup(
                    id=f"k8s-{ns}-egress",
                    name=f"K8s {ns} Egress",
                    evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
                    default_action=Action.DENY,
                    stateful=True,
                    direction=Direction.EGRESS,
                    isolated_cidrs=merge_ipv4_intervals(eg_isolated[ns]),
                    rules=tuple(eg_rules.get(ns, ())),
                )
            )
        if ns in in_isolated:
            groups.append(
                PolicyGroup(
                    id=f"k8s-{ns}-ingress",
                    name=f"K8s {ns} Ingress",
                    evaluation_mode=EvaluationMode.UNION_OF_ALLOWS,
                    default_action=Action.DENY,
                    stateful=True,
                    direction=Direction.INGRESS,
                    isolated_cidrs=merge_ipv4_intervals(in_isolated[ns]),
                    rules=tuple(in_rules.get(ns, ())),
                )
            )

    # Create dual-endpoint pod-to-pod PolicyPaths across namespaces that have isolated groups.
    paths: list[PolicyPath] = []
    eg_group_ids = [g.id for g in groups if g.direction is Direction.EGRESS]
    in_group_ids = [g.id for g in groups if g.direction is Direction.INGRESS]
    if eg_group_ids and in_group_ids:
        paths.append(
            PolicyPath(
                id="k8s-pod-to-pod",
                name="K8s Pod-to-Pod (dual endpoint)",
                src_group_ids=tuple(eg_group_ids),
                dst_group_ids=tuple(in_group_ids),
                dual_endpoint=True,
                description="Enforces BOTH source pod egress AND destination pod ingress policies",
            )
        )

    inventory: dict[str, ZoneSelector] = {
        f"pod:{p.namespace}/{p.name}": ZoneSelector(
            kind="k8s_pod",
            id=f"{p.namespace}/{p.name}",
            resolved_cidrs=(cidr_to_interval(p.ip),),
            labels=p.labels,
        )
        for p in pods
    }

    return PolicySet(
        name=name,
        groups=tuple(groups),
        paths=tuple(paths),
        inventory=inventory,
        warnings=tuple(warnings),
    )
