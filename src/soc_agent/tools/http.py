"""Small bounded HTTP helper that refuses redirects and untrusted schemes."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from soc_agent.llm.base import validate_base_url


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def safe_endpoint(url: str, *, allow_local_http: bool = False) -> str:
    parsed = urlparse(url)
    if parsed.query or parsed.fragment or "\r" in url or "\n" in url:
        raise ValueError("endpoint URL must not contain query, fragment, or control characters")
    return validate_base_url(url, allow_local_http=allow_local_http)


def request(url: str, *, method: str, headers: dict[str, str], payload: bytes | None = None, timeout: int = 15, max_bytes: int = 8 * 1024 * 1024) -> bytes:
    if method not in {"GET", "POST"}:
        raise ValueError("HTTP method is not allowed")
    req = urllib.request.Request(url, data=payload, headers={"Accept": "application/json", **headers}, method=method)
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as response:
            content = response.read(max_bytes + 1)
            if len(content) > max_bytes:
                raise RuntimeError("integration response exceeds configured size limit")
            return content
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"integration returned HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError("integration request failed or timed out") from exc


def request_json(url: str, *, method: str = "GET", headers: dict[str, str], payload: dict[str, Any] | None = None, timeout: int = 15) -> dict[str, Any]:
    raw = request(url, method=method, headers=headers, payload=json.dumps(payload).encode() if payload is not None else None, timeout=timeout)
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("integration response must be a JSON object")
    return value
