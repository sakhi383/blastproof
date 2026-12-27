"""Typer + Rich CLI for BlastProof (audit, diff, diagnose, fix, serve)."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import typer
from rich.console import Console
from rich.table import Table

from blastproof.ai import VerificationStatus, resolve_provider, run_copilot_fix
from blastproof.diagnose import diagnose_pcap
from blastproof.engine import (
    EngineConfig,
    InvariantReport,
    InvariantSet,
    audit_policy_set,
    check_asymmetry,
    diff_policy_sets,
    load_invariants_yaml,
    verify_invariants,
)
from blastproof.ir.models import Direction, EvaluationMode, PolicySet
from blastproof.parsers import parse_file
from blastproof.reports import (
    audit_to_sarif,
    build_json_report,
    diagnose_to_sarif,
    diff_to_sarif,
    render_audit_markdown,
    render_diagnose_markdown,
    render_diff_markdown,
    to_json_str,
)
from blastproof.telemetry import (
    CorrelationClass,
    FlowRecord,
    correlate_policy_change,
    parse_pcap_flows,
    parse_vpc_flow_log,
    parse_zeek_conn_log,
)
from blastproof.telemetry.models import RISK_PRECEDENCE

app = typer.Typer(
    name="blastproof",
    help="Pre-flight firewall & network-policy blast-radius verifier backed by Z3.",
    no_args_is_help=True,
)
_err_console = Console(stderr=True)
_out_console = Console(width=140)

OutputFormat = Literal["table", "json", "sarif", "markdown"]


def _short_mode(mode: str) -> str:
    if mode == EvaluationMode.FIRST_MATCH_WINS.value:
        return "first-match"
    if mode == EvaluationMode.UNION_OF_ALLOWS.value:
        return "union-allow"
    return mode


def _display_pair_labels(before: Path, after: Path) -> tuple[str, str]:
    if before.name == after.name:
        b_parent = before.parent.name
        a_parent = after.parent.name
        return (
            f"{b_parent}/{before.name}" if b_parent else str(before),
            f"{a_parent}/{after.name}" if a_parent else str(after),
        )
    return before.name, after.name


def _load_policy(path: Path, inventory: Path | None) -> PolicySet:
    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")
    return parse_file(path, inventory_path=inventory)


def _load_flows(traffic_path: Path | None) -> tuple[FlowRecord, ...]:
    if traffic_path is None:
        return ()
    if not traffic_path.exists():
        raise FileNotFoundError(f"Traffic file not found: {traffic_path}")
    suffix = traffic_path.suffix.lower()
    if suffix in (".pcap", ".pcapng"):
        return parse_pcap_flows(traffic_path).flows
    first_line = traffic_path.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
    if first_line and (first_line[0].startswith("#") or first_line[0].startswith("{")):
        return parse_zeek_conn_log(traffic_path).flows
    return parse_vpc_flow_log(traffic_path).flows


def _emit_output(text: str, *, output_path: Path | None) -> None:
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
    else:
        typer.echo(text)


def _filter_invariants_for_set(inv_set: InvariantSet, pset: PolicySet) -> InvariantSet:
    gids = {g.id for g in pset.groups}
    pids = {p.id for p in pset.paths}
    matched = tuple(
        i
        for i in inv_set.invariants
        if (i.target_group_id in gids if i.target_group_id else i.target_path_id in pids)
    )
    return inv_set.model_copy(update={"invariants": matched})


@app.command()
def audit(
    policy: Path = typer.Argument(..., help="Policy file (iptables, nftables JSON, Terraform plan JSON, or K8s YAML)."),
    inventory: Path | None = typer.Option(None, "--inventory", "-i", help="SG or K8s inventory file."),
    fmt: str = typer.Option("table", "--format", "-f", help="Output format: table | json | sarif | markdown"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to file instead of stdout."),
    timeout_ms: int = typer.Option(5000, "--timeout-ms", help="Per-query Z3 timeout in milliseconds."),
    no_asymmetry: bool = typer.Option(False, "--no-asymmetry", help="Skip stateless return-path asymmetry checks."),
    allow_empty: bool = typer.Option(False, "--allow-empty", help="Allow exit 0 when a manifest yields 0 resolved policy groups."),
) -> None:
    """Audit a policy snapshot for shadowing, redundancy, unshadow traps, and asymmetry."""
    fmt_low = fmt.lower()
    if fmt_low not in ("table", "json", "sarif", "markdown"):
        _err_console.print(f"[red]Unsupported format:[/red] {fmt}")
        raise typer.Exit(code=2)

    try:
        pset = _load_policy(policy, inventory)
        if not pset.groups and not allow_empty:
            has_pod_miss = any("podSelector matched 0 pods" in w for w in pset.warnings)
            hint = (
                " Pass --inventory <k8s_inventory.yaml> to resolve pod/namespace selectors (or --allow-empty to override)."
                if has_pod_miss
                else " Verify the input file format or pass --allow-empty to override."
            )
            _err_console.print(f"Error: Policy '{policy}' resolved to 0 policy groups.{hint}")
            if has_pod_miss:
                _err_console.print(f"Matched 0 pods across {len(pset.warnings)} warning(s).")
            raise typer.Exit(code=2)

        cfg = EngineConfig(timeout_ms=timeout_ms)
        audits = audit_policy_set(pset, config=cfg)
        asyms = [] if no_asymmetry else [check_asymmetry(g, config=cfg) for g in pset.groups]
    except typer.Exit:
        raise
    except Exception as exc:
        _err_console.print(f"Error: {exc}")
        raise typer.Exit(code=2) from exc

    has_findings = any(
        bool(a.shadowed_rules or a.unshadow_traps or a.unknown_queries) for a in audits
    ) or any(bool(x.findings or x.unknown_queries) for x in asyms)

    if fmt_low == "json":
        env = build_json_report(
            "audit",
            {"audits": [a.model_dump(mode="json") for a in audits], "asymmetries": [x.model_dump(mode="json") for x in asyms]},
            summary={
                "groups": len(audits),
                "shadowed": sum(len(a.shadowed_rules) for a in audits),
                "unshadow_traps": sum(len(a.unshadow_traps) for a in audits),
                "asymmetry_findings": sum(len(x.findings) for x in asyms),
            },
            warnings=pset.warnings,
        )
        _emit_output(to_json_str(env), output_path=output)
    elif fmt_low == "sarif":
        sarif = audit_to_sarif(audits, asyms, artifact_path=str(policy))
        _emit_output(to_json_str(sarif), output_path=output)
    elif fmt_low == "markdown":
        _emit_output(render_audit_markdown(audits, asyms), output_path=output)
    else:
        if not audits:
            _out_console.print("No policy groups loaded.")
        elif not has_findings and all(
            not a.partially_shadowed_rules and not a.redundant_rules for a in audits
        ):
            _out_console.print(f"BlastProof Audit: {policy.name} — No audit findings.")
        else:
            table = Table(title=f"BlastProof Audit: {policy.name}", show_edge=True)
            table.add_column("Group", no_wrap=True)
            table.add_column("Mode", no_wrap=True)
            table.add_column("Shad", justify="right", no_wrap=True)
            table.add_column("Part", justify="right", no_wrap=True)
            table.add_column("Redund", justify="right", no_wrap=True)
            table.add_column("Traps", justify="right", no_wrap=True)
            table.add_column("Asym", justify="right", no_wrap=True)
            table.add_column("ms", justify="right", no_wrap=True)
            asym_map = {x.scope: len(x.findings) for x in asyms}
            for a in audits:
                table.add_row(
                    a.group_id,
                    _short_mode(a.evaluation_mode),
                    str(len(a.shadowed_rules)),
                    str(len(a.partially_shadowed_rules)),
                    str(len(a.redundant_rules)),
                    str(len(a.unshadow_traps)),
                    str(asym_map.get(a.group_id, 0)),
                    f"{a.solve_time_ms:.1f}",
                )
            _out_console.print(table)
        for w in pset.warnings:
            _err_console.print(f"warning: {w}")

    raise typer.Exit(code=1 if has_findings else 0)


@app.command()
def diff(
    before: Path = typer.Option(..., "--before", help="Baseline policy file."),
    after: Path = typer.Option(..., "--after", help="Proposed policy file."),
    inventory: Path | None = typer.Option(None, "--inventory", "-i", help="SG or K8s inventory file."),
    invariants: Path | None = typer.Option(None, "--invariants", help="Invariants YAML file."),
    traffic: Path | None = typer.Option(None, "--traffic", "-t", help="PCAP, Zeek conn.log, or VPC Flow Log."),
    fmt: str = typer.Option("table", "--format", "-f", help="Output format: table | json | sarif | markdown"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to file instead of stdout."),
    timeout_ms: int = typer.Option(5000, "--timeout-ms", help="Per-query Z3 timeout in milliseconds."),
) -> None:
    """Prove semantic differences, invariant violations, and traffic-correlated risk."""
    fmt_low = fmt.lower()
    if fmt_low not in ("table", "json", "sarif", "markdown"):
        _err_console.print(f"[red]Unsupported format:[/red] {fmt}")
        raise typer.Exit(code=2)

    try:
        b_set = _load_policy(before, inventory)
        a_set = _load_policy(after, inventory)
        cfg = EngineConfig(timeout_ms=timeout_ms)
        diffs = diff_policy_sets(b_set, a_set, config=cfg)

        inv_report: InvariantReport | None = None
        if invariants is not None:
            inv_all = load_invariants_yaml(invariants)
            inv_scoped = _filter_invariants_for_set(inv_all, a_set)
            inv_report = verify_invariants(a_set, inv_scoped, config=cfg)

        flows = _load_flows(traffic)
        correlations = (
            correlate_policy_change(b_set, a_set, flows, config=cfg) if flows else []
        )
    except Exception as exc:
        _err_console.print(f"Error: {exc}")
        raise typer.Exit(code=2) from exc

    inv_failed = inv_report is not None and not inv_report.all_passed
    high_risk = any(
        c.overall_classification
        in (CorrelationClass.UNSHADOWS_DANGEROUS_RULE, CorrelationClass.BLOCKS_ACTIVE_TRAFFIC)
        for c in correlations
    )
    has_exposure = any(bool(d.newly_allowed or d.unknown_queries) for d in diffs)
    exit_code = 1 if (inv_failed or high_risk or has_exposure) else 0

    b_label, a_label = _display_pair_labels(before, after)

    if fmt_low == "json":
        env = build_json_report(
            "diff",
            {
                "diffs": [d.model_dump(mode="json") for d in diffs],
                "invariants": inv_report.model_dump(mode="json") if inv_report else None,
                "correlations": [c.model_dump(mode="json") for c in correlations],
            },
            summary={
                "groups_diffed": len(diffs),
                "newly_allowed_classes": sum(len(d.newly_allowed) for d in diffs),
                "newly_blocked_classes": sum(len(d.newly_blocked) for d in diffs),
                "invariants_passed": inv_report.all_passed if inv_report else None,
                "highest_risk": (
                    min(
                        (c.overall_classification for c in correlations),
                        key=lambda x: RISK_PRECEDENCE[x],
                    ).value
                    if correlations
                    else None
                ),
            },
            warnings=(*b_set.warnings, *a_set.warnings),
        )
        _emit_output(to_json_str(env), output_path=output)
    elif fmt_low == "sarif":
        sarif = diff_to_sarif(diffs, invariants=inv_report, correlations=correlations, artifact_path=str(after))
        _emit_output(to_json_str(sarif), output_path=output)
    elif fmt_low == "markdown":
        _emit_output(render_diff_markdown(diffs, invariants=inv_report, correlations=correlations), output_path=output)
    else:
        table = Table(title=f"BlastProof Diff: {b_label} -> {a_label}")
        table.add_column("Group", no_wrap=True)
        table.add_column("+Allow", justify="right", no_wrap=True)
        table.add_column("-Block", justify="right", no_wrap=True)
        table.add_column("Trunc", no_wrap=True)
        table.add_column("ms", justify="right", no_wrap=True)
        for d in diffs:
            table.add_row(
                d.scope,
                str(len(d.newly_allowed)),
                str(len(d.newly_blocked)),
                str(d.truncated),
                f"{d.solve_time_ms:.1f}",
            )
        _out_console.print(table)

        if inv_report is not None and inv_report.results:
            inv_table = Table(title="Invariants")
            inv_table.add_column("ID", no_wrap=True)
            inv_table.add_column("Target", no_wrap=True)
            inv_table.add_column("Status", no_wrap=True)
            inv_table.add_column("Witness")
            for r in inv_report.results:
                inv_table.add_row(
                    r.invariant_id,
                    r.target,
                    "PASS" if r.passed else "FAIL",
                    r.violation_witness.format_short() if r.violation_witness else "-",
                )
            _out_console.print(inv_table)

        corr_rows = [(c.scope, a) for c in correlations for a in c.assessments]
        if corr_rows:
            ct = Table(title="Observed-Traffic Correlation")
            ct.add_column("Group", no_wrap=True)
            ct.add_column("Rule", no_wrap=True)
            ct.add_column("Change", no_wrap=True)
            ct.add_column("Hits", justify="right", no_wrap=True)
            ct.add_column("Risk", no_wrap=True)
            for scope, a in corr_rows:
                ct.add_row(scope, a.rule_id, a.change_kind, str(a.total_hits), a.classification.value)
            _out_console.print(ct)

    raise typer.Exit(code=exit_code)


@app.command()
def diagnose(
    pcap: Path = typer.Argument(..., help="PCAP file to inspect."),
    policy: Path | None = typer.Option(None, "--policy", "-p", help="Optional policy snapshot for drop/asymmetry attribution."),
    inventory: Path | None = typer.Option(None, "--inventory", "-i", help="Optional SG or K8s inventory."),
    group_id: str | None = typer.Option(None, "--group-id", help="PolicyGroup ID within the policy snapshot."),
    direction: str = typer.Option("ingress", "--direction", help="Flow direction: ingress | egress"),
    trusted_ca: Path | None = typer.Option(None, "--trusted-ca", help="Optional PEM CA bundle for TLS 1.2 cert verification."),
    fmt: str = typer.Option("table", "--format", "-f", help="Output format: table | json | sarif | markdown"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to file instead of stdout."),
) -> None:
    """Deterministically diagnose packet-level root causes from a PCAP capture."""
    fmt_low = fmt.lower()
    if fmt_low not in ("table", "json", "sarif", "markdown"):
        _err_console.print(f"[red]Unsupported format:[/red] {fmt}")
        raise typer.Exit(code=2)

    try:
        if not pcap.exists():
            raise FileNotFoundError(f"PCAP file not found: {pcap}")
        pset = _load_policy(policy, inventory) if policy is not None else None
        flow_dir = Direction.EGRESS if direction.lower() == "egress" else Direction.INGRESS
        report = diagnose_pcap(
            pcap,
            policy_set=pset,
            policy_group_id=group_id,
            direction=flow_dir,
            trusted_ca_path=trusted_ca,
        )
    except Exception as exc:
        _err_console.print(f"Error: {exc}")
        raise typer.Exit(code=2) from exc

    has_actionable = any(f.severity.value in ("critical", "high", "medium") for f in report.findings)

    if fmt_low == "json":
        env = build_json_report(
            "diagnose",
            report,
            summary={
                "packets_analyzed": report.packets_analyzed,
                "findings": len(report.findings),
                "skipped_non_ipv4": report.skipped_non_ipv4,
                "skipped_non_ip": report.skipped_non_ip,
            },
            warnings=report.warnings,
        )
        _emit_output(to_json_str(env), output_path=output)
    elif fmt_low == "sarif":
        _emit_output(to_json_str(diagnose_to_sarif(report)), output_path=output)
    elif fmt_low == "markdown":
        _emit_output(render_diagnose_markdown(report), output_path=output)
    else:
        if not report.findings:
            _out_console.print(
                f"BlastProof Diagnose: {pcap.name} — No deterministic faults detected."
            )
        else:
            table = Table(title=f"BlastProof Diagnose: {pcap.name}")
            table.add_column("Severity", no_wrap=True)
            table.add_column("Category", no_wrap=True)
            table.add_column("Title")
            table.add_column("Rule Ref", no_wrap=True)
            for f in report.findings:
                table.add_row(f.severity.value.upper(), f.category.value, f.title, f.rule_ref or "-")
            _out_console.print(table)

    raise typer.Exit(code=1 if has_actionable else 0)


@app.command()
def fix(
    before: Path = typer.Option(..., "--before", help="Baseline policy file."),
    after: Path = typer.Option(..., "--after", help="Proposed policy file."),
    invariants: Path = typer.Option(..., "--invariants", help="Immutable invariants YAML."),
    inventory: Path | None = typer.Option(None, "--inventory", "-i", help="SG or K8s inventory file."),
    traffic: Path | None = typer.Option(None, "--traffic", "-t", help="Optional traffic log/PCAP."),
    provider: str = typer.Option("auto", "--provider", help="auto | ollama | openai | none"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Run strictly offline with zero network calls."),
    max_retries: int = typer.Option(2, "--max-retries", help="Max solver-feedback retries."),
    fmt: str = typer.Option("table", "--format", "-f", help="Output format: table | json | markdown"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to file instead of stdout."),
) -> None:
    """Propose a least-privilege fix via grounded AI and re-verify it in Z3."""
    fmt_low = fmt.lower()
    if fmt_low not in ("table", "json", "markdown"):
        _err_console.print(f"[red]Unsupported format:[/red] {fmt}")
        raise typer.Exit(code=2)

    try:
        b_set = _load_policy(before, inventory)
        a_set = _load_policy(after, inventory)
        inv_scoped = _filter_invariants_for_set(load_invariants_yaml(invariants), a_set)
        flows = _load_flows(traffic)
        correlations = correlate_policy_change(b_set, a_set, flows) if flows else []
        ai_provider = resolve_provider(provider, no_ai=no_ai)
        result = run_copilot_fix(
            b_set,
            a_set,
            inv_scoped,
            ai_provider,
            correlations=correlations,
            max_retries=max_retries,
            before_ref=before.as_posix(),
        )
    except Exception as exc:
        _err_console.print(f"Error: {exc}")
        raise typer.Exit(code=2) from exc

    if fmt_low == "json":
        env = build_json_report(
            "fix",
            result,
            summary={
                "provider": result.provider_name,
                "final_status": result.final_status.value,
                "attempts": len(result.attempts),
            },
        )
        _emit_output(to_json_str(env), output_path=output)
    elif fmt_low == "markdown":
        _emit_output(result.pr_summary, output_path=output)
    else:
        _out_console.print(f"Provider: {result.provider_name}")
        _out_console.print(f"Status:   {result.final_status.value}")
        _out_console.print(f"Attempts: {len(result.attempts)}")
        if result.rollback_snippet:
            _out_console.print(f"\nRollback:\n{result.rollback_snippet}")

    if result.final_status is VerificationStatus.Z3_VERIFIED:
        raise typer.Exit(code=0)
    if result.final_status is VerificationStatus.OFFLINE_NO_AI:
        inv_rep = verify_invariants(a_set, inv_scoped)
        raise typer.Exit(code=0 if inv_rep.all_passed else 1)
    raise typer.Exit(code=1)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8000, "--port", help="Bind port."),
) -> None:
    """Start the BlastProof FastAPI server and web UI."""
    try:
        import uvicorn
    except ImportError as exc:
        _err_console.print("uvicorn is required for `blastproof serve`. Install with: pip install uvicorn fastapi")
        raise typer.Exit(code=2) from exc

    try:
        uvicorn.run("blastproof.api.app:app", host=host, port=port, reload=False)
    except Exception as exc:
        _err_console.print(f"Failed to start server: {exc}")
        raise typer.Exit(code=2) from exc


if __name__ == "__main__":
    app()
