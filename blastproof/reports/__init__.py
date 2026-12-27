"""Output report formatters: canonical JSON, SARIF 2.1.0, and Markdown PR comments."""

from blastproof.reports.json_report import build_json_report, to_json_str
from blastproof.reports.markdown import (
    render_audit_markdown,
    render_diagnose_markdown,
    render_diff_markdown,
)
from blastproof.reports.sarif import (
    audit_to_sarif,
    diagnose_to_sarif,
    diff_to_sarif,
    normalize_artifact_uri,
)

__all__ = [
    "audit_to_sarif",
    "build_json_report",
    "diagnose_to_sarif",
    "diff_to_sarif",
    "normalize_artifact_uri",
    "render_audit_markdown",
    "render_diagnose_markdown",
    "render_diff_markdown",
    "to_json_str",
]
