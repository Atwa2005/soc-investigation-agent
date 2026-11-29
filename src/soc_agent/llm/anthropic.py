"""Anthropic Messages JSON-only adapter."""
from __future__ import annotations

from typing import Any

from .base import LLMProvider, post_json, validate_base_url


class AnthropicProvider(LLMProvider):
    def __init__(self, *, api_key: str, model: str, base_url: str = "https://api.anthropic.com/v1", **kwargs: Any):
        if not api_key:
            raise ValueError("ANTHROPIC_API_KEY is required")
        super().__init__(model=model, **kwargs)
        self.api_key = api_key
        self.url = validate_base_url(base_url) + "/messages"

    def complete(self, system: str, user: str) -> str:
        response = post_json(self.url, {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}, {"model": self.model, "max_tokens": self.max_tokens, "temperature": 0, "system": system, "messages": [{"role": "user", "content": user}]}, timeout=self.timeout, retries=self.retries)
        try:
            return "".join(item["text"] for item in response["content"] if item.get("type") == "text")
        except (KeyError, TypeError) as exc:
            raise ValueError("Anthropic response did not contain text content") from exc
