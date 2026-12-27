"""Telemetry parser and strict-precedence Z3 correlator tests."""

from __future__ import annotations

from pathlib import Path

import pytest
import scapy.utils
from blastproof.ir import (
    Action,
    Direction,
    EvaluationMode,
    NormalizedRule,
    PolicyGroup,
    Protocol,
    SourceRef,
    make_ip_selector,
    make_port_selector,
)
from blastproof.parsers import parse_file
from blastproof.telemetry import (
    CorrelationClass,
    FlowRecord,
    correlate_group_change,
    parse_pcap_flows,
    parse_vpc_flow_log,
    parse_zeek_conn_log,
)

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def _rule(
    rid: str,
    order: int,
    *,
    action: Action = Action.ALLOW,
    direction: Direction = Direction.INGRESS,
    src: str | None = None,
    dst: str | None = None,
    dport: int | None = None,
    proto: Protocol = Protocol.TCP,
) -> NormalizedRule:
    return NormalizedRule(
        id=rid,
        order=order,
        priority=(order + 1) * 10,
        direction=direction,
        action=action,
        src_ip=make_ip_selector([src]) if src else make_ip_selector(None),
        dst_ip=make_ip_selector([dst]) if dst else make_ip_selector(None),
        dst_port=make_port_selector([dport]) if dport is not None else make_port_selector(None),
        protocol=proto,
        source_ref=SourceRef(file="test", line=order + 1, parser="synthetic"),
    )


def test_pcap_uses_streaming_reader_and_skips_non_ipv4(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid_rdpcap(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("rdpcap() must never be called; use streaming PcapReader")

    monkeypatch.setattr(scapy.utils, "rdpcap", _forbid_rdpcap)
    res = parse_pcap_flows(FIXTURES / "diagnose/mixed_non_ipv4.pcap")
    assert res.total_records_read == 3
    assert len(res.flows) == 1
    assert res.skipped_non_ipv4 == 1
    assert res.skipped_non_ip == 1

    ent = parse_pcap_flows(FIXTURES / "traffic/enterprise.pcap")
    assert ent.total_records_read == 62
    assert any(f.dst_port == 5432 and f.hits == 25 for f in ent.flows)


def test_zeek_tsv_and_json_preserve_conn_state(tmp_path: Path) -> None:
    # TSV enterprise fixture
    tsv = parse_zeek_conn_log(FIXTURES / "traffic/conn.log")
    assert len(tsv.flows) >= 5
    pay_db = next(f for f in tsv.flows if f.src_ip == "10.30.0.10" and f.dst_port == 5432)
    assert pay_db.hits == 25
    assert "SF" in pay_db.conn_states
    ssh_rej = next(f for f in tsv.flows if f.dst_port == 22)
    assert "REJ" in ssh_rej.conn_states

    # JSON-lines with S0 and IPv6 skip
    json_log = tmp_path / "conn_json.log"
    json_log.write_text(
        "\n".join([
            '{"ts":1735257600.5,"id.orig_h":"10.0.0.5","id.orig_p":50000,"id.resp_h":"10.0.0.9","id.resp_p":443,"proto":"tcp","orig_bytes":120,"resp_bytes":0,"conn_state":"S0"}',
            '{"ts":1735257601.5,"id.orig_h":"2001:db8::1","id.orig_p":50001,"id.resp_h":"2001:db8::2","id.resp_p":443,"proto":"tcp","conn_state":"SF"}',
        ]),
        encoding="utf-8",
    )
    js = parse_zeek_conn_log(json_log)
    assert len(js.flows) == 1
    assert js.skipped_non_ipv4 == 1
    assert js.flows[0].conn_states == ("S0",)


def test_vpc_flow_v2_and_v5_skip_nodata_and_preserve_actions(tmp_path: Path) -> None:
    v2 = parse_vpc_flow_log(FIXTURES / "traffic/vpc_flow.log")
    assert len(v2.flows) == 6
    assert any(f.dst_port == 5432 and "ACCEPT" in f.actions for f in v2.flows)
    assert any(f.dst_port == 22 and "REJECT" in f.actions for f in v2.flows)

    v5_log = tmp_path / "vpc_v5.log"
    v5_log.write_text(
        "\n".join([
            "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status flow-direction pkt-srcaddr pkt-dstaddr",
            "5 123 eni-1 - - - - - - - 100 160 - NODATA - - -",
            "5 123 eni-1 - - - - - - - 160 220 - SKIPDATA - - -",
            "5 123 eni-1 10.1.0.5 10.2.0.5 55000 5432 6 10 2000 100 130 ACCEPT OK ingress 10.1.0.5 10.2.0.5",
            "5 123 eni-1 2001:db8::1 2001:db8::2 55001 443 6 2 100 100 130 REJECT OK egress 2001:db8::1 2001:db8::2",
        ]),
        encoding="utf-8",
    )
    v5 = parse_vpc_flow_log(v5_log)
    assert len(v5.flows) == 1
    assert v5.skipped_nodata == 2
    assert v5.skipped_non_ipv4 == 1
    assert v5.flows[0].direction is Direction.INGRESS
    assert v5.flows[0].actions == ("ACCEPT",)


def test_correlator_strict_precedence_zero_hit_unshadow_never_safe() -> None:
    """A 0-hit DENY rule whose removal unshadows a DB-exposing ALLOW MUST be UNSHADOWS_DANGEROUS_RULE."""
    before = PolicyGroup(
        id="nacl",
        name="nacl",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            _rule("deny-db-guard", 0, action=Action.DENY, dst="10.50.0.10/32", dport=5432),
            _rule("legacy-allow-db", 1, action=Action.ALLOW, src="0.0.0.0/0", dst="10.50.0.10/32", dport=5432),
            _rule("active-app", 2, action=Action.ALLOW, src="10.30.0.10/32", dst="10.40.0.10/32", dport=8200),
            _rule("stale-rule", 3, action=Action.ALLOW, src="198.18.99.0/24", dport=9999),
        ),
    )
    after = PolicyGroup(
        id="nacl",
        name="nacl",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            # Removed deny-db-guard (0 hits!) -> exposes legacy-allow-db!
            _rule("legacy-allow-db", 1, action=Action.ALLOW, src="0.0.0.0/0", dst="10.50.0.10/32", dport=5432),
            # Removed active-app (has active flow!) -> BLOCKS_ACTIVE_TRAFFIC!
            # Removed stale-rule (0 hits, no unshadow!) -> SAFE_ZERO_OBSERVED_IMPACT!
            # Added wide rule -> EXPANDS_EXPOSURE!
            _rule("new-wide-ssh", 4, action=Action.ALLOW, src="0.0.0.0/0", dport=22),
        ),
    )
    flows = (
        FlowRecord(
            src_ip="10.30.0.10",
            dst_ip="10.40.0.10",
            src_port=51000,
            dst_port=8200,
            protocol_number=6,
            protocol="tcp",
            direction=Direction.INGRESS,
            hits=12,
            source="zeek",
        ),
    )

    rep = correlate_group_change(before, after, flows)
    by_id = {a.rule_id: a for a in rep.assessments}

    assert rep.overall_classification is CorrelationClass.UNSHADOWS_DANGEROUS_RULE
    assert by_id["deny-db-guard"].total_hits == 0
    assert by_id["deny-db-guard"].classification is CorrelationClass.UNSHADOWS_DANGEROUS_RULE
    assert "legacy-allow-db" in by_id["deny-db-guard"].unshadowed_rule_ids
    assert by_id["active-app"].classification is CorrelationClass.BLOCKS_ACTIVE_TRAFFIC
    assert by_id["active-app"].total_hits == 12
    assert by_id["stale-rule"].classification is CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT
    assert by_id["new-wide-ssh"].classification is CorrelationClass.EXPANDS_EXPOSURE


def test_enterprise_fixture_correlation_recall() -> None:
    tf_before = parse_file(
        FIXTURES / "enterprise_before/tfplan.json",
        inventory_path=FIXTURES / "enterprise_before/sg_inventory.json",
    )
    tf_after = parse_file(
        FIXTURES / "enterprise_after/tfplan.json",
        inventory_path=FIXTURES / "enterprise_after/sg_inventory.json",
    )
    flows = parse_vpc_flow_log(FIXTURES / "traffic/vpc_flow.log").flows
    nacl_before = tf_before.get_group("aws-nacl-acl-prod-app")
    nacl_after = tf_after.get_group("aws-nacl-acl-prod-app")

    rep = correlate_group_change(nacl_before, nacl_after, flows)
    assert rep.overall_classification is CorrelationClass.UNSHADOWS_DANGEROUS_RULE
    classes = {a.classification for a in rep.assessments}
    assert CorrelationClass.UNSHADOWS_DANGEROUS_RULE in classes
    assert CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT in classes

    # Regression: removed rule with >0 hits covered by broader rule => SAFE_COVERED_EQUIVALENT
    pg_rep = correlate_group_change(
        tf_before.get_group("aws-sg-sg-postgres"),
        tf_after.get_group("aws-sg-sg-postgres"),
        flows,
    )
    removed_pg = next(a for a in pg_rep.assessments if a.change_kind == "removed")
    assert removed_pg.total_hits == 25
    assert removed_pg.classification is CorrelationClass.SAFE_COVERED_EQUIVALENT


def test_safe_covered_equivalent_vs_zero_observed_impact() -> None:
    before = PolicyGroup(
        id="fw",
        name="fw",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(
            _rule("narrow-active", 0, src="10.30.0.10/32", dst="10.50.0.10/32", dport=5432),
            _rule("broader-allow", 1, src="10.30.0.0/24", dst="10.50.0.10/32", dport=5432),
            _rule("zero-hit-stale", 2, src="198.18.99.0/24", dport=9999),
        ),
    )
    after = PolicyGroup(
        id="fw",
        name="fw",
        evaluation_mode=EvaluationMode.FIRST_MATCH_WINS,
        default_action=Action.DENY,
        rules=(_rule("broader-allow", 1, src="10.30.0.0/24", dst="10.50.0.10/32", dport=5432),),
    )
    flows = (
        FlowRecord(
            src_ip="10.30.0.10",
            dst_ip="10.50.0.10",
            src_port=51000,
            dst_port=5432,
            protocol_number=6,
            protocol="tcp",
            direction=Direction.INGRESS,
            hits=17,
            source="vpc_flow",
        ),
    )
    rep = correlate_group_change(before, after, flows)
    by_id = {a.rule_id: a for a in rep.assessments}
    assert by_id["narrow-active"].total_hits == 17
    assert by_id["narrow-active"].classification is CorrelationClass.SAFE_COVERED_EQUIVALENT
    assert by_id["zero-hit-stale"].total_hits == 0
    assert by_id["zero-hit-stale"].classification is CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT
    assert rep.overall_classification is CorrelationClass.SAFE_COVERED_EQUIVALENT
