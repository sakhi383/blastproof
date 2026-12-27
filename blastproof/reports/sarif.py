"""SARIF 2.1.0 report generator compatible with GitHub Code Scanning."""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

from blastproof import __version__
from blastproof.diagnose.models import DiagnosticReport, Severity
from blastproof.engine.models import AsymmetryResult, AuditResult, DiffResult, InvariantReport
from blastproof.telemetry.models import CorrelationClass, CorrelationReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_RULE_CATALOG: dict[str, dict[str, Any]] = {
    "BP001": {
        "id": "BP001",
        "name": "ShadowedRule",
        "shortDescription": {"text": "Firewall rule is completely shadowed by earlier rule(s)"},
        "fullDescription": {
            "text": "Z3 proved that no packet can ever reach this rule because earlier rule(s) match its entire packet space."
        },
        "defaultConfiguration": {"level": "warning"},
    },
    "BP002": {
        "id": "BP002",
        "name": "PartiallyShadowedRule",
        "shortDescription": {"text": "Firewall rule is partially shadowed by earlier rule(s)"},
        "fullDescription": {
            "text": "Z3 proved that a subset of packets matching this rule is intercepted earlier."
        },
        "defaultConfiguration": {"level": "note"},
    },
    "BP003": {
        "id": "BP003",
        "name": "RedundantRule",
        "shortDescription": {"text": "Firewall rule is redundant"},
        "fullDescription": {
            "text": "Removing this rule produces a mathematically equivalent policy decision for every IPv4 packet."
        },
        "defaultConfiguration": {"level": "note"},
    },
    "BP004": {
        "id": "BP004",
        "name": "UnshadowOnDeleteTrap",
        "shortDescription": {"text": "Deleting this rule unshadows a lower rule with opposite action"},
        "fullDescription": {
            "text": "Z3 proved that removing this rule exposes traffic to a lower-priority rule that flips ALLOW/DENY."
        },
        "defaultConfiguration": {"level": "error"},
    },
    "BP005": {
        "id": "BP005",
        "name": "AsymmetricReturnPath",
        "shortDescription": {"text": "Stateless policy blocks valid return traffic"},
        "fullDescription": {
            "text": "Forward traffic is permitted but the corresponding stateless return packet (TCP/UDP/ICMP Echo/PMTUD) is denied."
        },
        "defaultConfiguration": {"level": "error"},
    },
    "BP101": {
        "id": "BP101",
        "name": "InvariantViolation",
        "shortDescription": {"text": "Network policy violates a declared security or connectivity invariant"},
        "fullDescription": {
            "text": "Z3 produced a concrete counterexample packet violating a must_block or must_allow invariant."
        },
        "defaultConfiguration": {"level": "error"},
    },
    "BP102": {
        "id": "BP102",
        "name": "NewlyAllowedExposure",
        "shortDescription": {"text": "Policy change expands allowed reachability"},
        "fullDescription": {
            "text": "Z3 proved that the proposed policy permits packet classes previously denied."
        },
        "defaultConfiguration": {"level": "warning"},
    },
    "BP103": {
        "id": "BP103",
        "name": "BlocksActiveTraffic",
        "shortDescription": {"text": "Policy change blocks actively observed traffic"},
        "fullDescription": {
            "text": "Observed telemetry flows with non-zero hit counts are blocked by the proposed change."
        },
        "defaultConfiguration": {"level": "error"},
    },
    "BP104": {
        "id": "BP104",
        "name": "UnshadowsDangerousRule",
        "shortDescription": {"text": "Rule removal unshadows a lower ALLOW rule"},
        "fullDescription": {
            "text": "Deleting a DENY rule exposes traffic to a lower-priority ALLOW rule, even with zero observed hits."
        },
        "defaultConfiguration": {"level": "error"},
    },
    "BP201": {
        "id": "BP201",
        "name": "PolicyDrop",
        "shortDescription": {"text": "Observed traffic dropped by firewall policy"},
        "fullDescription": {"text": "Packet flow matched a DENY rule or implicit deny default."},
        "defaultConfiguration": {"level": "error"},
    },
    "BP202": {
        "id": "BP202",
        "name": "PmtudBlackHole",
        "shortDescription": {"text": "Likely MTU / PMTUD black hole detected"},
        "fullDescription": {
            "text": "Repeated DF=1 large TCP segment retransmits observed while small packets succeed and ICMP 3/4 is missing."
        },
        "defaultConfiguration": {"level": "error"},
    },
    "BP203": {
        "id": "BP203",
        "name": "TlsAnomaly",
        "shortDescription": {"text": "TLS handshake reset, alert, or untrusted certificate"},
        "fullDescription": {"text": "Wire-level TLS fault or suspicious certificate issuer detected."},
        "defaultConfiguration": {"level": "error"},
    },
    "BP204": {
        "id": "BP204",
        "name": "Tls13EncryptedNotice",
        "shortDescription": {"text": "TLS 1.3 Certificate message is encrypted on the wire"},
        "fullDescription": {"text": "Passive certificate verification is unavailable for TLS 1.3."},
        "defaultConfiguration": {"level": "note"},
    },
    "BP205": {
        "id": "BP205",
        "name": "DnsAnomaly",
        "shortDescription": {"text": "DNS timeout, error response, or split-horizon discrepancy"},
        "fullDescription": {"text": "Wire-level DNS resolution fault detected."},
        "defaultConfiguration": {"level": "warning"},
    },
}


def normalize_artifact_uri(path_str: str) -> str:
    """Normalize Windows or POSIX file paths to a POSIX ``/`` URI string."""
    normalized = path_str.replace("\\", "/").strip()
    if normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized or "policy"


def _make_location(artifact_path: str, line: int | None = None) -> list[dict[str, Any]]:
    phys: dict[str, Any] = {
        "artifactLocation": {"uri": normalize_artifact_uri(artifact_path)},
    }
    if line is not None and line >= 1:
        phys["region"] = {"startLine": line}
    return [{"physicalLocation": phys}]


def _build_sarif_doc(results: list[dict[str, Any]]) -> dict[str, Any]:
    used_ids = sorted({r["ruleId"] for r in results})
    rules = [_RULE_CATALOG[rid] for rid in used_ids]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BlastProof",
                        "version": __version__,
                        "informationUri": os.getenv(
                            "BLASTPROOF_REPO_URL",
                            "https://github.com/sakhi383/blastproof",
                        ),
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def _result(rule_id: str, level: str, message: str, artifact: str, line: int | None = None) -> dict[str, Any]:
    assert rule_id in _RULE_CATALOG, f"Unregistered SARIF ruleId: {rule_id}"
    assert level in ("error", "warning", "note"), f"Invalid SARIF level: {level}"
    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": _make_location(artifact, line),
    }


def audit_to_sarif(
    audits: Sequence[AuditResult],
    asymmetries: Sequence[AsymmetryResult] = (),
    *,
    artifact_path: str = "policy",
) -> dict[str, Any]:
    """Convert Z3 audit and asymmetry findings into valid SARIF 2.1.0."""
    results: list[dict[str, Any]] = []
    for audit in audits:
        for entry in audit.entries:
            if entry.status.value == "shadowed":
                results.append(
                    _result(
                        "BP001",
                        "warning",
                        f"[{audit.group_id}] Rule {entry.rule_id} is shadowed by {list(entry.shadowed_by)}",
                        artifact_path,
                    )
                )
            elif entry.status.value == "partially_shadowed":
                results.append(
                    _result(
                        "BP002",
                        "note",
                        f"[{audit.group_id}] Rule {entry.rule_id} is partially shadowed by {list(entry.shadowed_by)}",
                        artifact_path,
                    )
                )
            elif entry.status.value == "redundant":
                results.append(
                    _result(
                        "BP003",
                        "note",
                        f"[{audit.group_id}] Rule {entry.rule_id} is redundant",
                        artifact_path,
                    )
                )
            for trap in entry.unshadow_traps:
                results.append(
                    _result(
                        "BP004",
                        "error",
                        (
                            f"[{audit.group_id}] Deleting {trap.removed_rule_id} ({trap.removed_action.value}) "
                            f"exposes {trap.exposed_rule_id} ({trap.exposed_action.value}). "
                            f"Witness: {trap.witness.format_short()}"
                        ),
                        artifact_path,
                    )
                )

    for asym in asymmetries:
        for finding in asym.findings:
            results.append(
                _result("BP005", "error", f"[{asym.scope}] {finding.description}", artifact_path)
            )

    return _build_sarif_doc(results)


def diff_to_sarif(
    diffs: Sequence[DiffResult],
    invariants: InvariantReport | None = None,
    correlations: Sequence[CorrelationReport] = (),
    *,
    artifact_path: str = "policy",
) -> dict[str, Any]:
    """Convert Z3 diff, invariant, and correlation findings into valid SARIF 2.1.0."""
    results: list[dict[str, Any]] = []

    if invariants is not None:
        for inv in invariants.results:
            if not inv.passed:
                w_txt = f" Witness: {inv.violation_witness.format_short()}" if inv.violation_witness else ""
                results.append(
                    _result(
                        "BP101",
                        "error",
                        f"Invariant '{inv.invariant_id}' violated on {inv.target}.{w_txt}",
                        artifact_path,
                    )
                )

    for diff in diffs:
        for w in diff.newly_allowed:
            results.append(
                _result(
                    "BP102",
                    "warning",
                    f"[{diff.scope}] Newly allowed flow: {w.format_short()} ({w.before_rule_id} -> {w.after_rule_id})",
                    artifact_path,
                )
            )

    for corr in correlations:
        for assess in corr.assessments:
            if assess.classification is CorrelationClass.UNSHADOWS_DANGEROUS_RULE:
                results.append(
                    _result(
                        "BP104",
                        "error",
                        f"[{corr.scope}] {assess.rule_id}: {'; '.join(assess.reasons)}",
                        artifact_path,
                    )
                )
            elif assess.classification is CorrelationClass.BLOCKS_ACTIVE_TRAFFIC:
                results.append(
                    _result(
                        "BP103",
                        "error",
                        f"[{corr.scope}] {assess.rule_id}: {'; '.join(assess.reasons)}",
                        artifact_path,
                    )
                )

    return _build_sarif_doc(results)


def diagnose_to_sarif(report: DiagnosticReport) -> dict[str, Any]:
    """Convert PCAP root-cause findings into valid SARIF 2.1.0."""
    results: list[dict[str, Any]] = []
    cat_to_rule = {
        "policy_drop": "BP201",
        "asymmetric_return": "BP005",
        "pmtud_black_hole": "BP202",
        "possible_sni_reset": "BP203",
        "tls_alert": "BP203",
        "tls_cert_untrusted": "BP203",
        "tls_13_encrypted_cert_notice": "BP204",
        "dns_timeout": "BP205",
        "dns_nxdomain": "BP205",
        "dns_servfail": "BP205",
        "dns_split_horizon": "BP205",
    }
    sev_to_level = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }
    for f in report.findings:
        rule_id = cat_to_rule[f.category.value]
        level = sev_to_level[f.severity]
        artifact = report.pcap_path
        line: int | None = None
        if f.rule_ref and ":" in f.rule_ref:
            left, right = f.rule_ref.rsplit(":", 1)
            artifact = left
            if right.isdigit():
                line = int(right)
        results.append(_result(rule_id, level, f"{f.title}: {f.detail}", artifact, line))

    return _build_sarif_doc(results)
