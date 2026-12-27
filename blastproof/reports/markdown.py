"""Markdown PR comment formatters with counterexample witnesses and risk badges."""

from __future__ import annotations

from collections.abc import Sequence

from blastproof.diagnose.models import DiagnosticReport
from blastproof.engine.models import AsymmetryResult, AuditResult, DiffResult, InvariantReport
from blastproof.telemetry.models import CorrelationClass, CorrelationReport

_BADGE: dict[CorrelationClass, str] = {
    CorrelationClass.UNSHADOWS_DANGEROUS_RULE: "`[CRITICAL] UNSHADOWS_DANGEROUS_RULE`",
    CorrelationClass.BLOCKS_ACTIVE_TRAFFIC: "`[HIGH] BLOCKS_ACTIVE_TRAFFIC`",
    CorrelationClass.EXPANDS_EXPOSURE: "`[WARN] EXPANDS_EXPOSURE`",
    CorrelationClass.SAFE_COVERED_EQUIVALENT: "`[OK] SAFE_COVERED_EQUIVALENT`",
    CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT: "`[OK] SAFE_ZERO_OBSERVED_IMPACT`",
}


def render_audit_markdown(
    audits: Sequence[AuditResult],
    asymmetries: Sequence[AsymmetryResult] = (),
) -> str:
    """Render audit & asymmetry findings as a crisp Markdown report."""
    lines = ["## BlastProof Policy Audit (Z3-Verified)", ""]
    for audit in audits:
        lines.append(f"### Group `{audit.group_id}` ({audit.evaluation_mode}, {audit.solve_time_ms:.1f} ms)")
        lines.append(
            f"- Shadowed: **{len(audit.shadowed_rules)}** | "
            f"Partially shadowed: **{len(audit.partially_shadowed_rules)}** | "
            f"Redundant: **{len(audit.redundant_rules)}** | "
            f"Unshadow traps: **{len(audit.unshadow_traps)}**"
        )
        if audit.shadowed_rules:
            lines.extend(["", "| Shadowed Rule | Action | Shadowed By |", "| --- | --- | --- |"])
            for e in audit.shadowed_rules[:20]:
                lines.append(f"| `{e.rule_id}` | {e.action.value} | {', '.join(f'`{x}`' for x in e.shadowed_by)} |")
        if audit.unshadow_traps:
            lines.extend(["", "#### Unshadow-on-Delete Traps", "| Removed Rule | Exposed Rule | Flip | Concrete Witness |", "| --- | --- | --- | --- |"])
            for t in audit.unshadow_traps[:20]:
                lines.append(
                    f"| `{t.removed_rule_id}` | `{t.exposed_rule_id}` | "
                    f"{t.removed_action.value} -> {t.exposed_action.value} | `{t.witness.format_short()}` |"
                )
        lines.append("")

    asym_findings = [(a.scope, f) for a in asymmetries for f in a.findings]
    if asym_findings:
        lines.extend(["### Return-Path Asymmetry Findings", "| Scope | Kind | Blocked Return Witness |", "| --- | --- | --- |"])
        for scope, f in asym_findings[:20]:
            lines.append(f"| `{scope}` | `{f.kind.value}` | `{f.blocked_return_witness.format_short()}` |")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_diff_markdown(
    diffs: Sequence[DiffResult],
    invariants: InvariantReport | None = None,
    correlations: Sequence[CorrelationReport] = (),
) -> str:
    """Render a PR comment summarizing Z3 diffs, invariants, and traffic risk badges."""
    inv_ok = invariants.all_passed if invariants is not None else True
    safe_classes = {
        CorrelationClass.SAFE_ZERO_OBSERVED_IMPACT,
        CorrelationClass.SAFE_COVERED_EQUIVALENT,
    }
    status_emoji = (
        "PASS"
        if inv_ok and all(c.overall_classification in safe_classes for c in correlations)
        else "REVIEW REQUIRED"
    )
    lines = [f"## BlastProof Pre-Flight Diff — **{status_emoji}**", ""]

    if invariants is not None and invariants.results:
        lines.extend(["### Security & Connectivity Invariants", "| Invariant | Kind | Target | Status | Witness |", "| --- | --- | --- | --- | --- |"])
        for r in invariants.results:
            st = "PASS" if r.passed else ("UNKNOWN" if r.unknown else "**FAIL**")
            wit = f"`{r.violation_witness.format_short()}`" if r.violation_witness else "-"
            lines.append(f"| `{r.invariant_id}` | `{r.kind.value}` | `{r.target}` | {st} | {wit} |")
        lines.append("")

    if correlations:
        lines.extend(["### Observed-Traffic Correlation", "| Group | Rule | Change | Hits | Risk | Reason |", "| --- | --- | --- | ---: | --- | --- |"])
        for c in correlations:
            for a in c.assessments[:30]:
                badge = _BADGE[a.classification]
                lines.append(
                    f"| `{c.scope}` | `{a.rule_id}` | {a.change_kind} | {a.total_hits} | {badge} | {'; '.join(a.reasons)} |"
                )
        lines.append("")

    for d in diffs:
        if not d.newly_allowed and not d.newly_blocked:
            continue
        lines.append(f"### Scope `{d.scope}` (+{len(d.newly_allowed)} allowed / -{len(d.newly_blocked)} blocked classes, {d.solve_time_ms:.1f} ms)")
        lines.extend(["| Direction | Concrete Counterexample Packet | Rule Transition |", "| --- | --- | --- |"])
        for w in d.newly_allowed[:15]:
            lines.append(f"| **Newly Allowed** | `{w.format_short()}` | `{w.before_rule_id}` -> `{w.after_rule_id}` |")
        for w in d.newly_blocked[:15]:
            lines.append(f"| Newly Blocked | `{w.format_short()}` | `{w.before_rule_id}` -> `{w.after_rule_id}` |")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_diagnose_markdown(report: DiagnosticReport) -> str:
    """Render wire-level PCAP diagnosis report as Markdown."""
    lines = [
        f"## BlastProof PCAP Diagnosis — `{report.pcap_path}`",
        f"Analyzed **{report.packets_analyzed}** IPv4 packets (skipped IPv6: {report.skipped_non_ipv4}, non-IP: {report.skipped_non_ip}).",
        "",
    ]
    if not report.findings:
        lines.append("No deterministic faults detected.")
        return "\n".join(lines) + "\n"

    lines.extend(["| Severity | Category | Title | Rule Ref |", "| --- | --- | --- | --- |"])
    for f in report.findings:
        lines.append(f"| `{f.severity.value.upper()}` | `{f.category.value}` | {f.title} | `{f.rule_ref or '-'}` |")
    return "\n".join(lines) + "\n"
