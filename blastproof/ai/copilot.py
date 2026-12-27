"""Closed-loop AI remediation verifier backed by real Z3 diff + invariant proofs."""

from __future__ import annotations

import json
from collections.abc import Sequence
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from blastproof.ai.prompts import (
    SYSTEM_PROMPT,
    build_proof_bundle,
    build_retry_prompt,
    build_user_prompt,
)
from blastproof.ai.providers import AIProvider, OfflineNoAIProvider
from blastproof.engine.audit import audit_policy_set
from blastproof.engine.diff import diff_policy_sets
from blastproof.engine.invariants import verify_invariants
from blastproof.engine.models import (
    AuditResult,
    DiffResult,
    EngineConfig,
    InvariantReport,
    InvariantSet,
)
from blastproof.ir.models import PolicySet
from blastproof.reports.markdown import render_diff_markdown
from blastproof.telemetry.models import CorrelationReport


class VerificationStatus(StrEnum):
    Z3_VERIFIED = "Z3_VERIFIED"
    REJECTED_BY_SOLVER = "REJECTED_BY_SOLVER"
    OFFLINE_NO_AI = "OFFLINE_NO_AI"
    INVALID_OUTPUT = "INVALID_OUTPUT"


class PatchCandidate(BaseModel):
    """Structured patch output expected from an AI provider."""

    model_config = ConfigDict(frozen=True)

    summary: str
    pr_comment_markdown: str = ""
    rollback_snippet: str = ""
    proposed_policy_set: PolicySet


class AttemptRecord(BaseModel):
    """Audit trail for a single AI patch attempt and its Z3 re-verification."""

    model_config = ConfigDict(frozen=True)

    attempt: int
    status: VerificationStatus
    summary: str = ""
    rejection_reasons: tuple[str, ...] = ()
    counterexamples: tuple[dict[str, Any], ...] = ()
    invariant_report: InvariantReport | None = None
    diffs: tuple[DiffResult, ...] = ()


class CopilotResult(BaseModel):
    """Final closed-loop copilot result returned to CLI/API callers."""

    model_config = ConfigDict(frozen=True)

    provider_name: str
    final_status: VerificationStatus
    max_retries: int
    attempts: tuple[AttemptRecord, ...] = ()
    verified_candidate: PatchCandidate | None = None
    pr_summary: str = ""
    rollback_snippet: str = ""


def _build_offline_summary(
    diffs: Sequence[DiffResult],
    inv_report: InvariantReport,
    correlations: Sequence[CorrelationReport],
    *,
    before_ref: str = "<before>",
) -> tuple[str, str]:
    pr_md = render_diff_markdown(diffs, invariants=inv_report, correlations=correlations)
    failing = [r.invariant_id for r in inv_report.results if not r.passed]
    rollback = (
        "# Revert the proposed policy PR to restore the verified baseline snapshot\n"
        f"git revert <commit-sha> && blastproof diff --before {before_ref} --after <reverted>\n"
        + (f"# Violations to address before re-applying: {', '.join(failing)}" if failing else "# No violations detected")
    )
    return pr_md, rollback


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Provider response must be a JSON object")
    return data


def run_copilot_fix(
    before_set: PolicySet,
    after_set: PolicySet,
    invariants: InvariantSet,
    provider: AIProvider,
    *,
    correlations: Sequence[CorrelationReport] = (),
    diffs: Sequence[DiffResult] | None = None,
    audits: Sequence[AuditResult] | None = None,
    max_retries: int = 2,
    config: EngineConfig | None = None,
    before_ref: str = "<before>",
) -> CopilotResult:
    """Run the closed-loop AI patch generator and re-verify every candidate with Z3.

    Guarantees:
    - Never runs network calls when ``provider`` is ``OfflineNoAIProvider``.
    - Rejects any patch attempting to drop a PolicyGroup or PolicyPath.
    - Rejects any patch attempting to mutate or include an ``invariants`` field.
    - Always runs real Z3 ``diff_policy_sets`` + ``verify_invariants`` against the
      ORIGINAL unmodified ``invariants`` on the FULL proposed ``PolicySet``.
    """
    cfg = config or EngineConfig()
    base_diffs = list(diffs) if diffs is not None else diff_policy_sets(before_set, after_set, config=cfg)
    base_audits = list(audits) if audits is not None else audit_policy_set(before_set, config=cfg)
    base_inv_report = verify_invariants(after_set, invariants, config=cfg)

    if isinstance(provider, OfflineNoAIProvider):
        pr_md, rollback = _build_offline_summary(
            base_diffs, base_inv_report, correlations, before_ref=before_ref
        )
        return CopilotResult(
            provider_name=provider.name,
            final_status=VerificationStatus.OFFLINE_NO_AI,
            max_retries=max_retries,
            attempts=(),
            verified_candidate=None,
            pr_summary=pr_md,
            rollback_snippet=rollback,
        )

    proof_bundle = build_proof_bundle(
        before_set,
        after_set,
        diffs=base_diffs,
        audits=base_audits,
        invariants=invariants,
        invariant_report=base_inv_report,
        correlations=correlations,
    )

    required_group_ids = {g.id for g in before_set.groups} | {g.id for g in after_set.groups}
    required_path_ids = {p.id for p in before_set.paths} | {p.id for p in after_set.paths}

    attempts: list[AttemptRecord] = []
    last_reasons: list[str] = []
    last_cex: list[dict[str, Any]] = []
    total_tries = max(1, max_retries + 1)

    for attempt_idx in range(1, total_tries + 1):
        prompt = (
            build_user_prompt(proof_bundle)
            if attempt_idx == 1
            else build_retry_prompt(
                proof_bundle,
                attempt=attempt_idx - 1,
                rejection_reasons=last_reasons,
                counterexamples=last_cex,
            )
        )
        raw = provider.complete_json(SYSTEM_PROMPT, prompt)
        reasons: list[str] = []
        cex: list[dict[str, Any]] = []

        try:
            obj = _extract_json_object(raw)
        except Exception as exc:
            reasons.append(f"Invalid JSON from provider: {exc}")
            attempts.append(
                AttemptRecord(
                    attempt=attempt_idx,
                    status=VerificationStatus.INVALID_OUTPUT,
                    rejection_reasons=tuple(reasons),
                )
            )
            last_reasons, last_cex = reasons, cex
            continue

        # Hard guardrail: disallow mutating or sneaking an invariants override.
        if "invariants" in obj:
            reasons.append("Rejected: patch attempted to mutate immutable invariants field")
            attempts.append(
                AttemptRecord(
                    attempt=attempt_idx,
                    status=VerificationStatus.REJECTED_BY_SOLVER,
                    summary=str(obj.get("summary", "")),
                    rejection_reasons=tuple(reasons),
                )
            )
            last_reasons, last_cex = reasons, cex
            continue

        try:
            candidate = PatchCandidate.model_validate(obj)
        except ValidationError as exc:
            reasons.append(f"PatchCandidate schema validation failed: {exc}")
            attempts.append(
                AttemptRecord(
                    attempt=attempt_idx,
                    status=VerificationStatus.INVALID_OUTPUT,
                    rejection_reasons=tuple(reasons),
                )
            )
            last_reasons, last_cex = reasons, cex
            continue

        proposed = candidate.proposed_policy_set
        proposed_group_ids = {g.id for g in proposed.groups}
        proposed_path_ids = {p.id for p in proposed.paths}
        missing_groups = sorted(required_group_ids - proposed_group_ids)
        missing_paths = sorted(required_path_ids - proposed_path_ids)
        if missing_groups:
            reasons.append(f"Patch silently dropped PolicyGroup(s): {missing_groups}")
        if missing_paths:
            reasons.append(f"Patch silently dropped PolicyPath(s): {missing_paths}")

        if reasons:
            attempts.append(
                AttemptRecord(
                    attempt=attempt_idx,
                    status=VerificationStatus.REJECTED_BY_SOLVER,
                    summary=candidate.summary,
                    rejection_reasons=tuple(reasons),
                )
            )
            last_reasons, last_cex = reasons, cex
            continue

        # Real Z3 closed-loop verification on FULL proposed PolicySet against ORIGINAL invariants!
        cand_diffs = diff_policy_sets(after_set, proposed, config=cfg)
        cand_inv = verify_invariants(proposed, invariants, config=cfg)

        if cand_inv.unknown_queries > 0 or any(d.unknown_queries > 0 for d in cand_diffs):
            reasons.append("Z3 returned unknown for one or more verification queries")

        for inv_res in cand_inv.results:
            if not inv_res.passed:
                reasons.append(f"Invariant '{inv_res.invariant_id}' still violated on {inv_res.target}")
                if inv_res.violation_witness is not None:
                    cex.append(
                        {
                            "invariant_id": inv_res.invariant_id,
                            "witness": inv_res.violation_witness.model_dump(mode="json"),
                        }
                    )

        if not reasons:
            attempts.append(
                AttemptRecord(
                    attempt=attempt_idx,
                    status=VerificationStatus.Z3_VERIFIED,
                    summary=candidate.summary,
                    invariant_report=cand_inv,
                    diffs=tuple(cand_diffs),
                )
            )
            return CopilotResult(
                provider_name=provider.name,
                final_status=VerificationStatus.Z3_VERIFIED,
                max_retries=max_retries,
                attempts=tuple(attempts),
                verified_candidate=candidate,
                pr_summary=candidate.pr_comment_markdown or candidate.summary,
                rollback_snippet=candidate.rollback_snippet,
            )

        attempts.append(
            AttemptRecord(
                attempt=attempt_idx,
                status=VerificationStatus.REJECTED_BY_SOLVER,
                summary=candidate.summary,
                rejection_reasons=tuple(reasons),
                counterexamples=tuple(cex),
                invariant_report=cand_inv,
                diffs=tuple(cand_diffs),
            )
        )
        last_reasons, last_cex = reasons, cex

    return CopilotResult(
        provider_name=provider.name,
        final_status=VerificationStatus.REJECTED_BY_SOLVER,
        max_retries=max_retries,
        attempts=tuple(attempts),
        verified_candidate=None,
        pr_summary="All AI patch candidates were REJECTED_BY_SOLVER.",
        rollback_snippet="git revert <commit-sha>",
    )
