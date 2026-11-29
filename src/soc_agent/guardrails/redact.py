"""Redact common credentials before untrusted data reaches an LLM or report."""
from __future__ import annotations

import re
from typing import Any

SECRET_KEY_PARTS = ("password", "passwd", "secret", "token", "authorization", "api_key", "apikey", "credential", "private_key")
PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(api[_-]?key|client[_-]?secret|password|passwd|token|access[_-]?token|refresh[_-]?token)\s*[:=]\s*([^\s,;]+)"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
)


def redact_text(value: str) -> str:
    result = value
    result = PATTERNS[0].sub("Bearer [REDACTED]", result)
    result = PATTERNS[1].sub(lambda m: f"{m.group(1)}=[REDACTED]", result)
    result = PATTERNS[2].sub("[REDACTED_JWT]", result)
    result = PATTERNS[3].sub("[REDACTED_CLOUD_KEY]", result)
    return result


def redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        output = {}
        for key, child in value.items():
            key_text = str(key)
            if any(part in key_text.casefold() for part in SECRET_KEY_PARTS):
                output[key] = "[REDACTED]"
            else:
                output[key] = redact_value(child)
        return output
    if isinstance(value, list):
        return [redact_value(child) for child in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
