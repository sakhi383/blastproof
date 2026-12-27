"""FastAPI application factory with strict CORS and optional built-UI static serving."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from blastproof import __version__
from blastproof.api.routes import router
from blastproof.api.security import get_allowed_origins


def _resolve_frontend_dist() -> Path:
    env_dist = os.getenv("BLASTPROOF_FRONTEND_DIST")
    if env_dist:
        return Path(env_dist).resolve()
    cwd_dist = Path.cwd() / "frontend" / "dist"
    if cwd_dist.is_dir():
        return cwd_dist.resolve()
    return Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"


_FRONTEND_DIST = _resolve_frontend_dist()


def create_app() -> FastAPI:
    application = FastAPI(
        title="BlastProof API",
        version=__version__,
        description="Pre-flight firewall & network-policy blast-radius verifier backed by Z3.",
    )
    origins = get_allowed_origins()
    application.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )
    application.include_router(router)

    if _FRONTEND_DIST.is_dir():
        assets_dir = _FRONTEND_DIST / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @application.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/"):
                from fastapi import HTTPException

                raise HTTPException(status_code=404, detail="API endpoint not found")
            candidate = (_FRONTEND_DIST / full_path).resolve()
            if full_path and candidate.is_relative_to(_FRONTEND_DIST.resolve()) and candidate.is_file():
                return FileResponse(str(candidate))
            return FileResponse(str(_FRONTEND_DIST / "index.html"))

    return application


app = create_app()
