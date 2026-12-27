"""Security helpers: upload size limits, path-traversal protection, temp cleanup, CORS."""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import HTTPException, UploadFile

MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB hard cap
_CHUNK_SIZE = 256 * 1024
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")


def get_allowed_origins() -> list[str]:
    """Return explicit CORS origins (never wildcard '*' with allow_credentials=True)."""
    raw = os.getenv("BLASTPROOF_CORS_ORIGINS", "")
    if raw.strip():
        origins = [o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*"]
        if origins:
            return origins
    return [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]


def validate_safe_id(value: str, *, label: str = "identifier") -> str:
    """Reject path traversal, slashes, null bytes, and malformed identifiers."""
    if not value or ".." in value or "/" in value or "\\" in value or "\x00" in value:
        raise HTTPException(status_code=400, detail=f"Invalid {label}: path traversal is forbidden")
    if not _SAFE_ID_RE.match(value):
        raise HTTPException(status_code=400, detail=f"Invalid {label}: '{value}'")
    return value


def resolve_under_base(base_dir: Path, filename: str, *, label: str = "file") -> Path:
    """Resolve a single filename strictly inside ``base_dir``."""
    safe_name = validate_safe_id(filename, label=label)
    base_resolved = base_dir.resolve()
    target = (base_resolved / safe_name).resolve()
    if not target.is_relative_to(base_resolved):
        raise HTTPException(status_code=400, detail=f"Invalid {label}: escapes allowed directory")
    if not target.is_file():
        raise HTTPException(status_code=404, detail=f"{label} not found: {safe_name}")
    return target


def _sanitize_suffix(filename: str | None) -> str:
    if not filename:
        return ".tmp"
    clean = Path(filename.replace("\\", "/")).name
    suffix = Path(clean).suffix.lower()
    if re.match(r"^\.[a-z0-9]{1,8}$", suffix):
        return suffix
    return ".tmp"


@asynccontextmanager
async def save_upload_temp(
    upload: UploadFile | None,
    *,
    max_bytes: int = MAX_UPLOAD_BYTES,
) -> AsyncIterator[Path | None]:
    """Stream an UploadFile to a temporary file enforcing max_bytes; always cleans up."""
    if upload is None:
        yield None
        return

    suffix = _sanitize_suffix(upload.filename)
    tmp_path: Path | None = None
    try:
        fd, raw_path = tempfile.mkstemp(prefix="blastproof_", suffix=suffix)
        tmp_path = Path(raw_path)
        total = 0
        with os.fdopen(fd, "wb") as handle:
            while True:
                chunk = await upload.read(_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Upload exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB",
                    )
                handle.write(chunk)
        if total == 0:
            raise HTTPException(status_code=400, detail=f"Uploaded file '{upload.filename or 'file'}' is empty")
        yield tmp_path
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        await upload.close()
