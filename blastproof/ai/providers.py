"""Pluggable LLM providers (Ollama, OpenAI-compatible) plus strict offline --no-ai mode."""

from __future__ import annotations

import os
from typing import Protocol

import httpx


class AIProvider(Protocol):
    """Minimal JSON-oriented LLM provider interface."""

    @property
    def name(self) -> str: ...

    def complete_json(self, system_prompt: str, user_prompt: str) -> str: ...


class OfflineNoAIProvider:
    """Strict offline provider that performs zero network calls."""

    @property
    def name(self) -> str:
        return "offline-no-ai"

    def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        raise RuntimeError("OfflineNoAIProvider must never be invoked for LLM completion")


class OllamaProvider:
    """Local Ollama HTTP provider (default: http://localhost:11434)."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str | None = None,
        timeout_s: float = 60.0,
    ) -> None:
        self.base_url = (base_url or os.getenv("BLASTPROOF_OLLAMA_URL") or "http://localhost:11434").rstrip("/")
        self.model = model or os.getenv("BLASTPROOF_OLLAMA_MODEL") or "qwen2.5-coder:7b"
        self.timeout_s = timeout_s

    @property
    def name(self) -> str:
        return f"ollama:{self.model}"

    def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=self.timeout_s) as client:
            resp = client.post(f"{self.base_url}/api/chat", json=payload)
            resp.raise_for_status()
            data = resp.json()
        return str(data.get("message", {}).get("content", ""))


class OpenAICompatProvider:
    """OpenAI-compatible /chat/completions provider configured via environment variables."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout_s: float = 60.0,
    ) -> None:
        self.base_url = (base_url or os.getenv("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.api_key = api_key or os.getenv("OPENAI_API_KEY") or ""
        self.model = model or os.getenv("OPENAI_MODEL") or "gpt-4o-mini"
        self.timeout_s = timeout_s

    @property
    def name(self) -> str:
        return f"openai:{self.model}"

    def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        with httpx.Client(timeout=self.timeout_s) as client:
            resp = client.post(f"{self.base_url}/chat/completions", headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            return ""
        return str(choices[0].get("message", {}).get("content", ""))


def resolve_provider(provider: str = "auto", *, no_ai: bool = False) -> AIProvider:
    """Resolve an AIProvider respecting strict --no-ai offline mode."""
    if no_ai or provider.lower() == "none":
        return OfflineNoAIProvider()
    choice = provider.lower()
    if choice == "ollama":
        return OllamaProvider()
    if choice == "openai":
        return OpenAICompatProvider()
    # Auto: prefer OpenAI if key configured, otherwise Ollama.
    if os.getenv("OPENAI_API_KEY"):
        return OpenAICompatProvider()
    return OllamaProvider()
