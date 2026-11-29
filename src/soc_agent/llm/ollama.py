"""Local Ollama adapter; plain HTTP is accepted only on loopback."""
from __future__ import annotations

from typing import Any

from .base import LLMProvider, post_json, validate_base_url


class OllamaProvider(LLMProvider):
    def __init__(self, *, model: str, base_url: str = "http://127.0.0.1:11434", **kwargs: Any):
        super().__init__(model=model, **kwargs)
        self.url = validate_base_url(base_url, allow_local_http=True) + "/api/chat"

    def complete(self, system: str, user: str) -> str:
        response = post_json(self.url, {}, {"model": self.model, "stream": False, "format": "json", "options": {"temperature": 0, "num_predict": self.max_tokens}, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}, timeout=self.timeout, retries=self.retries)
        try:
            return response["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise ValueError("Ollama response did not contain message content") from exc
