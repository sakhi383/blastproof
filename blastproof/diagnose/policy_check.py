"""Deterministic policy drop attribution and asymmetric return-drop diagnosis."""

from __future__ import annotations

from dataclasses import dataclass, field

from blastproof.diagnose.models import DiagnosisCategory, DiagnosisFinding, Severity, TimelineEvent
from blastproof.engine.encoder import proto_number_to_name
from blastproof.ir.models import Action, Direction, PolicyGroup
from blastproof.telemetry.correlator import evaluate_flow_decision
from blastproof.telemetry.models import FlowRecord


@dataclass
class PolicyCheckAnalyzer:
    """Tracks unique IPv4 flows seen on the wire and attributes drops / asymmetries."""

    group: PolicyGroup
    direction: Direction = Direction.INGRESS
    seen_flows: dict[tuple[str, str, int | None, int | None, int], tuple[float, int]] = field(
        default_factory=dict
    )

    def observe(
        self,
        *,
        ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int | None,
        dst_port: int | None,
        proto: int,
    ) -> None:
        key = (src_ip, dst_ip, src_port, dst_port, proto)
        prev = self.seen_flows.get(key)
        if prev is None:
            self.seen_flows[key] = (ts, 1)
        else:
            self.seen_flows[key] = (min(prev[0], ts), prev[1] + 1)

    def finalize(self) -> tuple[list[DiagnosisFinding], list[TimelineEvent]]:
        findings: list[DiagnosisFinding] = []
        events: list[TimelineEvent] = []
        rule_map = {r.id: r for r in self.group.rules}
        rev_dir = Direction.EGRESS if self.direction is Direction.INGRESS else Direction.INGRESS

        for (src_ip, dst_ip, sport, dport, proto), (ts, hits) in self.seen_flows.items():
            flow = FlowRecord(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sport,
                dst_port=dport,
                protocol_number=proto,
                protocol=proto_number_to_name(proto),
                direction=self.direction,
                hits=hits,
                first_seen=ts,
                last_seen=ts,
                source="pcap",
            )
            action, rule_id = evaluate_flow_decision(flow, self.group, direction=self.direction)
            if action is Action.DENY:
                rule_obj = rule_map.get(rule_id or "")
                rule_ref = (
                    f"{rule_obj.source_ref.file}:{rule_obj.source_ref.line or rule_obj.source_ref.rule_id}"
                    if rule_obj is not None
                    else (rule_id or self.group.id)
                )
                findings.append(
                    DiagnosisFinding(
                        category=DiagnosisCategory.POLICY_DROP,
                        severity=Severity.HIGH,
                        title=f"Dropped by policy rule {rule_id}",
                        detail=(
                            f"{flow.protocol.upper()} {src_ip}:{sport} -> {dst_ip}:{dport} "
                            f"({hits} pkt) denied by '{rule_id}' ({rule_ref}) in group '{self.group.id}'"
                        ),
                        evidence={
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "src_port": sport,
                            "dst_port": dport,
                            "protocol": flow.protocol,
                            "hits": hits,
                            "group_id": self.group.id,
                            "rule_id": rule_id,
                            "rule_priority": rule_obj.priority if rule_obj else None,
                        },
                        rule_ref=rule_ref,
                        timestamp=ts,
                    )
                )
                events.append(
                    TimelineEvent(
                        timestamp=ts,
                        src=f"{src_ip}:{sport}" if sport is not None else src_ip,
                        dst=f"{dst_ip}:{dport}" if dport is not None else dst_ip,
                        protocol=flow.protocol.upper(),
                        summary=f"Dropped by {rule_id} ({rule_ref})",
                        category=DiagnosisCategory.POLICY_DROP.value,
                    )
                )
                continue

            # Forward allowed -> check stateless return path asymmetry
            if not self.group.stateful and proto in (6, 17):
                rev_flow = FlowRecord(
                    src_ip=dst_ip,
                    dst_ip=src_ip,
                    src_port=dport,
                    dst_port=sport,
                    protocol_number=proto,
                    protocol=proto_number_to_name(proto),
                    direction=rev_dir,
                    hits=hits,
                    first_seen=ts,
                    last_seen=ts,
                    source="pcap",
                )
                rev_action, rev_rule_id = evaluate_flow_decision(
                    rev_flow, self.group, direction=rev_dir
                )
                if rev_action is Action.DENY:
                    rev_rule = rule_map.get(rev_rule_id or "")
                    rev_ref = (
                        f"{rev_rule.source_ref.file}:{rev_rule.source_ref.line or rev_rule.source_ref.rule_id}"
                        if rev_rule is not None
                        else (rev_rule_id or self.group.id)
                    )
                    findings.append(
                        DiagnosisFinding(
                            category=DiagnosisCategory.ASYMMETRIC_RETURN,
                            severity=Severity.CRITICAL,
                            title=f"Asymmetric return drop ({rev_dir.value})",
                            detail=(
                                f"Forward {flow.protocol.upper()} {src_ip}:{sport} -> {dst_ip}:{dport} "
                                f"allowed by '{rule_id}', but stateless return {dst_ip}:{dport} -> {src_ip}:{sport} "
                                f"is blocked on {rev_dir.value} by '{rev_rule_id}' ({rev_ref})"
                            ),
                            evidence={
                                "forward_rule_id": rule_id,
                                "return_rule_id": rev_rule_id,
                                "return_direction": rev_dir.value,
                                "src_ip": src_ip,
                                "dst_ip": dst_ip,
                                "src_port": sport,
                                "dst_port": dport,
                                "protocol": flow.protocol,
                                "hits": hits,
                            },
                            rule_ref=rev_ref,
                            timestamp=ts,
                        )
                    )
                    events.append(
                        TimelineEvent(
                            timestamp=ts,
                            src=f"{dst_ip}:{dport}",
                            dst=f"{src_ip}:{sport}",
                            protocol=flow.protocol.upper(),
                            summary=f"Stateless return blocked by {rev_rule_id}",
                            category=DiagnosisCategory.ASYMMETRIC_RETURN.value,
                        )
                    )

        return findings, events
