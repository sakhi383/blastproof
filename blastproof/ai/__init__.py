"""Grounded AI Copilot consuming only Z3-verified JSON with closed-loop re-verification."""

from blastproof.ai.copilot import (
    AttemptRecord,
    CopilotResult,
    PatchCandidate,
    VerificationStatus,
    run_copilot_fix,
)
from blastproof.ai.prompts import (
    SYSTEM_PROMPT,
    build_proof_bundle,
    build_retry_prompt,
    build_user_prompt,
)
from blastproof.ai.providers import (
    AIProvider,
    OfflineNoAIProvider,
    OllamaProvider,
    OpenAICompatProvider,
    resolve_provider,
)

__all__ = [
    "SYSTEM_PROMPT",
    "AIProvider",
    "AttemptRecord",
    "CopilotResult",
    "OfflineNoAIProvider",
    "OllamaProvider",
    "OpenAICompatProvider",
    "PatchCandidate",
    "VerificationStatus",
    "build_proof_bundle",
    "build_retry_prompt",
    "build_user_prompt",
    "resolve_provider",
    "run_copilot_fix",
]
