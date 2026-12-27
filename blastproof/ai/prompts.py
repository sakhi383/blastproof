"""Strict JSON-in / JSON-out prompts built solely from Z3-verified proof outputs."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from blastproof.engine.models import AuditResult, DiffResult, InvariantReport, InvariantSet
from blastproof.ir.models import PolicySet
from blastproof.telemetry.models import CorrelationReport

SYSTEM_PROMPT = """You are BlastProof Copilot, a security remediation assistant.
You receive ONLY mathematically verified Z3 proof JSON and observed-traffic correlation JSON.
Rules:
1. Respond with a single JSON object containing keys:
   - "summary": concise explanation referencing only the provided Z3 findings
   - "pr_comment_markdown": markdown PR review comment
   - "rollback_snippet": concrete rollback guidance/command snippet
   - "proposed_policy_set": full modified PolicySet JSON fixing all invariant violations
2. NEVER omit or delete any existing PolicyGroup id or PolicyPath id.
3. NEVER include or modify an "invariants" field. Invariants are immutable and re-checked by Z3.
4. Make the smallest least-privilege change required so every invariant passes in Z3.
"""


def build_proof_bundle(
    before_set: PolicySet,
    after_set: PolicySet,
    *,
    diffs: Sequence[DiffResult],
    audits: Sequence[AuditResult],
    invariants: InvariantSet,
    invariant_report: InvariantReport,
    correlations: Sequence[CorrelationReport] = (),
) -> dict[str, Any]:
    """Assemble the strictly grounded JSON input bundle consumed by the AI Copilot."""
    return {
        "schema_version": "1.0.0",
        "before_policy_set": before_set.model_dump(mode="json"),
        "after_policy_set": after_set.model_dump(mode="json"),
        "invariants": invariants.model_dump(mode="json"),
        "z3_invariant_report": invariant_report.model_dump(mode="json"),
        "z3_diffs": [d.model_dump(mode="json") for d in diffs],
        "z3_audits": [a.model_dump(mode="json") for a in audits],
        "traffic_correlations": [c.model_dump(mode="json") for c in correlations],
    }


def build_user_prompt(proof_bundle: dict[str, Any]) -> str:
    return (
        "Propose a minimal least-privilege PolicySet patch that resolves every failing Z3 invariant.\n"
        "Proof bundle JSON:\n"
        + json.dumps(proof_bundle, separators=(",", ":"))
    )


def build_retry_prompt(
    proof_bundle: dict[str, Any],
    *,
    attempt: int,
    rejection_reasons: Sequence[str],
    counterexamples: Sequence[dict[str, Any]],
) -> str:
    feedback = {
        "previous_attempt": attempt,
        "verdict": "REJECTED_BY_SOLVER",
        "rejection_reasons": list(rejection_reasons),
        "z3_counterexamples": list(counterexamples),
    }
    return (
        "Your previous patch was REJECTED_BY_SOLVER. Fix every rejection reason and counterexample below.\n"
        "Solver feedback JSON:\n"
        + json.dumps(feedback, separators=(",", ":"))
        + "\nOriginal proof bundle JSON:\n"
        + json.dumps(proof_bundle, separators=(",", ":"))
    )
