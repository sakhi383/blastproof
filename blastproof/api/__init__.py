"""FastAPI backend exposing BlastProof's Z3 verification engine and diagnostic pipeline."""

from blastproof.api.app import app, create_app

__all__ = ["app", "create_app"]
