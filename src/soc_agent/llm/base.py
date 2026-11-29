"""Provider abstraction and bounded HTTP/JSON utilities."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import uuid
from abc import ABC, abstractmethod
from typing import Any
from urllib.parse import urlparse


class LLMProviderError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never forward provider credentials or prompts to a redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_base_url(url: str, *, allow_local_http: bool = False) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").casefold()
    loopback = host in {"127.0.0.1", "localhost", "::1"}
    if parsed.scheme != "https" and not (allow_local_http and parsed.scheme == "http" and loopback):
        raise ValueError("provider URL must use HTTPS (HTTP is permitted only for loopback local services)")
    if not host or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("provider URL is invalid")
    return url.rstrip("/")


def post_json(url: str, headers: dict[str, str], payload: dict[str, Any], *, timeout: int, retries: int = 1) -> dict[str, Any]:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request_headers = {**headers, "Content-Type": "application/json", "Accept": "application/json", "Idempotency-Key": str(uuid.uuid4())}
    request = urllib.request.Request(url, data=body, headers=request_headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirect())
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            with opener.open(request, timeout=timeout) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise LLMProviderError("provider response exceeds 2 MiB")
                value = json.loads(raw.decode("utf-8"))
                if not isinstance(value, dict):
                    raise LLMProviderError("provider returned a non-object response")
                return value
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code not in {429, 502, 503, 504} or attempt >= retries:
                raise LLMProviderError(f"provider returned HTTP {exc.code}") from exc
            delay = min(2.0, max(0.0, float(exc.headers.get("Retry-After", "0") or 0)))
            time.sleep(delay)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt >= retries:
                raise LLMProviderError("provider request failed or timed out") from exc
            time.sleep(min(0.5 * (attempt + 1), 1.0))
    raise LLMProviderError("provider request failed") from last_error


def parse_json_response(text: str) -> dict[str, Any]:
    candidate = text.strip()
    try:
        value = json.loads(candidate)
    except json.JSONDecodeError as exc:
        raise LLMProviderError("model output is not valid JSON") from exc
    if not isinstance(value, dict):
        raise LLMProviderError("model output must be a JSON object")
    return value


class LLMProvider(ABC):
    def __init__(self, *, model: str, timeout: int = 20, max_tokens: int = 1500, retries: int = 1):
        if not model or len(model) > 100:
            raise ValueError("model name is required")
        if not 1 <= timeout <= 120 or not 128 <= max_tokens <= 32_000 or not 0 <= retries <= 3:
            raise ValueError("provider limits are outside supported bounds")
        self.model, self.timeout, self.max_tokens, self.retries = model, timeout, max_tokens, retries

    @abstractmethod
    def complete(self, system: str, user: str) -> str:
        """Return a JSON object as text; implementations must not run tools."""

    def analyze(self, system: str, user: str) -> dict[str, Any]:
        return parse_json_response(self.complete(system, user))
