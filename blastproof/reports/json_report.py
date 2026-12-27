"""Canonical versioned JSON report builder."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from blastproof import __version__

SCHEMA_VERSION = "1.0.0"


def build_json_report(
    command: str,
    data: Any,
    *,
    summary: dict[str, Any] | None = None,
    warnings: Sequence[str] = (),
) -> dict[str, Any]:
    """Wrap command output in BlastProof's canonical versioned JSON envelope."""
    payload: Any = data.model_dump(mode="json") if hasattr(data, "model_dump") else data
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "blastproof",
        "tool_version": __version__,
        "command": command,
        "generated_at": datetime.now(UTC).isoformat(),
        "summary": summary or {},
        "warnings": list(warnings),
        "data": payload,
    }


def to_json_str(obj: Any, *, indent: int = 2) -> str:
    """Serialize any dict/Pydantic model cleanly with zero ANSI escapes."""
    return json.dumps(obj, indent=indent, default=str)
