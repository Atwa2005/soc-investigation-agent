"""OpenAI Chat Completions JSON-mode adapter."""
from __future__ import annotations

from typing import Any

from .base import LLMProvider, post_json, validate_base_url


class OpenAIProvider(LLMProvider):
    def __init__(self, *, api_key: str, model: str, base_url: str = "https://api.openai.com/v1", **kwargs: Any):
        if not api_key:
            raise ValueError("OPENAI_API_KEY is required")
        super().__init__(model=model, **kwargs)
        self.api_key = api_key
        self.url = validate_base_url(base_url) + "/chat/completions"

    def complete(self, system: str, user: str) -> str:
        response = post_json(self.url, {"Authorization": f"Bearer {self.api_key}"}, {"model": self.model, "max_tokens": self.max_tokens, "temperature": 0, "response_format": {"type": "json_object"}, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}, timeout=self.timeout, retries=self.retries)
        try:
            return response["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError("OpenAI response did not contain message content") from exc
