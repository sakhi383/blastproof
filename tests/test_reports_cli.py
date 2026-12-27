"""Tests for JSON, SARIF 2.1.0, Markdown reports, CLI exit codes, and offline --no-ai."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from blastproof.cli import app
from blastproof.reports import normalize_artifact_uri
from typer.testing import CliRunner

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
runner = CliRunner()


def _assert_valid_sarif(sarif_text: str) -> dict[str, object]:
    assert "\x1b[" not in sarif_text  # zero ANSI escape codes
    doc = json.loads(sarif_text)
    assert doc["version"] == "2.1.0"
    assert "sarif-2.1.0.json" in doc["$schema"]
    run = doc["runs"][0]
    registered = {r["id"] for r in run["tool"]["driver"]["rules"]}
    for res in run["results"]:
        assert res["ruleId"] in registered, f"Unregistered ruleId: {res['ruleId']}"
        assert res["level"] in ("error", "warning", "note")
        for loc in res.get("locations", []):
            uri = loc["physicalLocation"]["artifactLocation"]["uri"]
            assert "\\" not in uri, f"Non-POSIX path in SARIF URI: {uri}"
    return doc  # type: ignore[no-any-return]


def test_normalize_artifact_uri_posix() -> None:
    assert normalize_artifact_uri(r".\fixtures\enterprise_before\tfplan.json") == "fixtures/enterprise_before/tfplan.json"
    assert normalize_artifact_uri(r"C:\repo\nacl.tf") == "C:/repo/nacl.tf"


def test_cli_audit_json_and_sarif_clean_stdout() -> None:
    r_json = runner.invoke(
        app,
        [
            "audit",
            str(FIXTURES / "enterprise_before/tfplan.json"),
            "--inventory",
            str(FIXTURES / "enterprise_before/sg_inventory.json"),
            "--format",
            "json",
        ],
    )
    assert r_json.exit_code == 1  # planted shadowed/trap/asymmetry findings
    assert "\x1b[" not in r_json.stdout
    env = json.loads(r_json.stdout)
    assert env["schema_version"] == "1.0.0"
    assert env["summary"]["shadowed"] >= 2
    assert env["summary"]["unshadow_traps"] >= 1

    r_sarif = runner.invoke(
        app,
        [
            "audit",
            str(FIXTURES / "enterprise_before/tfplan.json"),
            "--inventory",
            str(FIXTURES / "enterprise_before/sg_inventory.json"),
            "--format",
            "sarif",
        ],
    )
    assert r_sarif.exit_code == 1
    _assert_valid_sarif(r_sarif.stdout)


def test_cli_diff_sarif_markdown_and_exit_codes() -> None:
    r_sarif = runner.invoke(
        app,
        [
            "diff",
            "--before",
            str(FIXTURES / "enterprise_before/tfplan.json"),
            "--after",
            str(FIXTURES / "enterprise_after/tfplan.json"),
            "--inventory",
            str(FIXTURES / "enterprise_before/sg_inventory.json"),
            "--invariants",
            str(FIXTURES / "invariants.yaml"),
            "--traffic",
            str(FIXTURES / "traffic/vpc_flow.log"),
            "--format",
            "sarif",
        ],
    )
    assert r_sarif.exit_code == 1
    _assert_valid_sarif(r_sarif.stdout)

    # Identical before/after with passing invariants -> exit code 0
    r_ok = runner.invoke(
        app,
        [
            "diff",
            "--before",
            str(FIXTURES / "enterprise_before/tfplan.json"),
            "--after",
            str(FIXTURES / "enterprise_before/tfplan.json"),
            "--inventory",
            str(FIXTURES / "enterprise_before/sg_inventory.json"),
            "--invariants",
            str(FIXTURES / "invariants.yaml"),
            "--format",
            "json",
        ],
    )
    assert r_ok.exit_code == 0
    data = json.loads(r_ok.stdout)
    assert data["summary"]["invariants_passed"] is True

    # Missing file -> exit code 2
    r_err = runner.invoke(app, ["audit", str(FIXTURES / "does_not_exist.rules")])
    assert r_err.exit_code == 2


def test_cli_diagnose_sarif() -> None:
    res = runner.invoke(
        app,
        ["diagnose", str(FIXTURES / "diagnose/pmtud_black_hole.pcap"), "--format", "sarif"],
    )
    assert res.exit_code == 1
    doc = _assert_valid_sarif(res.stdout)
    assert any(r["ruleId"] == "BP202" for r in doc["runs"][0]["results"])  # type: ignore[index]


def test_cli_fix_no_ai_makes_zero_network_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid_http(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("Network HTTP calls are forbidden in --no-ai offline mode")

    monkeypatch.setattr(httpx.Client, "post", _forbid_http)
    res = runner.invoke(
        app,
        [
            "fix",
            "--before",
            str(FIXTURES / "enterprise_before/tfplan.json"),
            "--after",
            str(FIXTURES / "enterprise_after/tfplan.json"),
            "--inventory",
            str(FIXTURES / "enterprise_before/sg_inventory.json"),
            "--invariants",
            str(FIXTURES / "invariants.yaml"),
            "--no-ai",
            "--format",
            "json",
        ],
    )
    assert res.exit_code == 1  # invariants violated on enterprise_after
    assert "\x1b[" not in res.stdout
    env = json.loads(res.stdout)
    assert env["summary"]["provider"] == "offline-no-ai"
    assert env["summary"]["final_status"] == "OFFLINE_NO_AI"
    assert "fixtures/enterprise_before" not in env["data"]["rollback_snippet"] or str(
        FIXTURES.joinpath("enterprise_before/tfplan.json").as_posix()
    ) in env["data"]["rollback_snippet"]


def test_fail_closed_on_malformed_json_yaml_and_garbage(tmp_path: Path) -> None:
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not valid json!!!", encoding="utf-8")
    r1 = runner.invoke(app, ["audit", str(bad_json)])
    assert r1.exit_code == 2
    assert "Malformed JSON" in r1.output

    bad_yaml = tmp_path / "broken.yaml"
    bad_yaml.write_text("apiVersion: v1\nkind: [unclosed", encoding="utf-8")
    r2 = runner.invoke(app, ["audit", str(bad_yaml)])
    assert r2.exit_code == 2
    assert "Malformed YAML" in r2.output

    garbage = tmp_path / "garbage.rules"
    garbage.write_text("hello world totally not a firewall file\n", encoding="utf-8")
    r3 = runner.invoke(app, ["audit", str(garbage)])
    assert r3.exit_code == 2
    assert "Unrecognized policy format" in r3.output


def test_k8s_audit_without_inventory_exits_2_unless_allow_empty() -> None:
    r = runner.invoke(app, ["audit", str(FIXTURES / "enterprise_before/networkpolicies.yaml")])
    assert r.exit_code == 2
    assert "--inventory" in r.output

    r_override = runner.invoke(
        app,
        ["audit", str(FIXTURES / "enterprise_before/networkpolicies.yaml"), "--allow-empty"],
    )
    assert r_override.exit_code == 0


def test_diff_rich_shows_parent_paths_and_correlation_table() -> None:
    res = runner.invoke(
        app,
        [
            "diff",
            "--before",
            str(FIXTURES / "enterprise_before/tfplan.json"),
            "--after",
            str(FIXTURES / "enterprise_after/tfplan.json"),
            "--inventory",
            str(FIXTURES / "enterprise_before/sg_inventory.json"),
            "--invariants",
            str(FIXTURES / "invariants.yaml"),
            "--traffic",
            str(FIXTURES / "traffic/vpc_flow.log"),
        ],
    )
    assert res.exit_code == 1
    collapsed = " ".join(res.stdout.split())
    assert "enterprise_before/tfplan.json -> enterprise_after/tfplan.json" in collapsed
    assert "Observed-Traffic Correlation" in res.stdout
    # Regression #2: unchanged SG partner rules must NOT be reported as modified!
    assert "sgrule-sg-payments-" not in res.stdout


def test_diagnose_clean_run_prints_message_not_empty_table() -> None:
    res = runner.invoke(app, ["diagnose", str(FIXTURES / "diagnose/pmtud_with_icmp_ok.pcap")])
    assert res.exit_code == 0
    assert "No deterministic faults detected." in res.stdout
    assert "┌" not in res.stdout


def test_fix_no_ai_uses_actual_before_path(tmp_path: Path) -> None:
    b = FIXTURES / "enterprise_before/tfplan.json"
    a = FIXTURES / "enterprise_after/tfplan.json"
    res = runner.invoke(
        app,
        [
            "fix",
            "--before",
            str(b),
            "--after",
            str(a),
            "--inventory",
            str(FIXTURES / "enterprise_before/sg_inventory.json"),
            "--invariants",
            str(FIXTURES / "invariants.yaml"),
            "--no-ai",
        ],
    )
    assert res.exit_code == 1
    assert b.as_posix() in res.stdout


def test_correlator_union_of_allows_ignores_priority_shift() -> None:
    from blastproof.parsers import parse_file
    from blastproof.telemetry import correlate_group_change, parse_vpc_flow_log

    b = parse_file(
        FIXTURES / "enterprise_before/tfplan.json",
        inventory_path=FIXTURES / "enterprise_before/sg_inventory.json",
    )
    a = parse_file(
        FIXTURES / "enterprise_after/tfplan.json",
        inventory_path=FIXTURES / "enterprise_after/sg_inventory.json",
    )
    flows = parse_vpc_flow_log(FIXTURES / "traffic/vpc_flow.log").flows
    rep = correlate_group_change(
        b.get_group("aws-sg-sg-payments"),
        a.get_group("aws-sg-sg-payments"),
        flows,
    )
    modified = [x for x in rep.assessments if x.change_kind == "modified"]
    assert modified == [], f"Expected 0 spurious modified SG rules, got {len(modified)}"
