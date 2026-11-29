"""Time-bounded read-only Wazuh Indexer, Elastic, and Splunk query clients."""
from __future__ import annotations

import json
import re
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlencode
from typing import Any

from .http import request, request_json, safe_endpoint

MAX_RESULT_COUNT = 5_000
MAX_WINDOW_DAYS = 31
ALLOWED_SPL_COMMANDS = {"search", "where", "fields", "table", "stats", "sort", "head", "timechart", "dedup", "eval", "rename", "bin"}


def _parse_time(value: str) -> datetime:
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(candidate)
    if parsed.tzinfo is None:
        raise ValueError("query times must include a UTC offset")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class TimeBoundedQuery:
    query: str
    start: str
    end: str
    limit: int = 500

    def __post_init__(self) -> None:
        if not self.query.strip() or len(self.query) > 8_000 or any(ord(ch) < 32 for ch in self.query):
            raise ValueError("query must be 1-8000 characters without control characters")
        start, end = _parse_time(self.start), _parse_time(self.end)
        if start >= end or (end - start).days >= MAX_WINDOW_DAYS:
            raise ValueError("time range must be increasing and shorter than 31 days")
        if not 1 <= self.limit <= MAX_RESULT_COUNT:
            raise ValueError(f"result limit must be 1-{MAX_RESULT_COUNT}")

    @property
    def start_utc(self) -> str:
        return _parse_time(self.start).isoformat(timespec="seconds").replace("+00:00", "Z")

    @property
    def end_utc(self) -> str:
        return _parse_time(self.end).isoformat(timespec="seconds").replace("+00:00", "Z")


class ElasticClient:
    def __init__(self, base_url: str, api_key: str | None = None, *, username: str | None = None, password: str | None = None, timeout: int = 15):
        if not api_key and not (username and password):
            raise ValueError("Elastic API key or username/password is required")
        self.base = safe_endpoint(base_url)
        self.headers = {"Authorization": f"ApiKey {api_key}"} if api_key else {"Authorization": "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()}
        self.timeout = timeout

    def search(self, index: str, query: TimeBoundedQuery) -> list[dict[str, Any]]:
        if not re.fullmatch(r"[A-Za-z0-9*_.-]{1,200}", index):
            raise ValueError("Elastic index pattern is invalid")
        expression = f"@timestamp:[{query.start_utc} TO {query.end_utc}] AND ({query.query})"
        params = urlencode({"q": expression, "size": query.limit, "sort": "@timestamp:asc", "filter_path": "hits.hits._source,hits.total"})
        result = request_json(f"{self.base}/{index}/_search?{params}", headers=self.headers, timeout=self.timeout)
        hits = result.get("hits", {}).get("hits", [])
        if not isinstance(hits, list):
            raise ValueError("Elastic response did not contain a hits array")
        return [item.get("_source", {}) for item in hits[:query.limit] if isinstance(item, dict) and isinstance(item.get("_source", {}), dict)]


class WazuhIndexerClient(ElasticClient):
    """Read Wazuh alerts from its Elasticsearch-compatible indexer."""

    def search_alerts(self, query: TimeBoundedQuery, index: str = "wazuh-alerts-*") -> list[dict[str, Any]]:
        return self.search(index, query)


def validate_spl(query: str) -> str:
    text = query.strip()
    if not text.casefold().startswith("search ") or ";" in text or "\n" in text or "\r" in text:
        raise ValueError("Splunk query must be one bounded search expression")
    for segment in text.split("|")[1:]:
        command = segment.strip().split(None, 1)[0].casefold() if segment.strip() else ""
        if command not in ALLOWED_SPL_COMMANDS:
            raise ValueError(f"Splunk command is not allowed in read-only queries: {command or 'empty'}")
    return text


class SplunkClient:
    """Splunk's export endpoint uses POST to dispatch a search; SPL writes are rejected."""

    def __init__(self, base_url: str, token: str, *, timeout: int = 30):
        if not token:
            raise ValueError("Splunk token is required")
        self.base = safe_endpoint(base_url)
        self.token, self.timeout = token, timeout

    def search(self, query: TimeBoundedQuery) -> list[dict[str, Any]]:
        spl = validate_spl(query.query)
        form = urlencode({"search": spl, "earliest_time": query.start_utc, "latest_time": query.end_utc, "output_mode": "json", "count": query.limit}).encode()
        raw = request(self.base + "/services/search/v2/jobs/export", method="POST", headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/x-www-form-urlencoded"}, payload=form, timeout=self.timeout)
        # The endpoint streams JSON objects; Splunk may include a result wrapper per line.
        records = []
        for line in raw.decode("utf-8", errors="strict").splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            result = item.get("result", item) if isinstance(item, dict) else None
            if isinstance(result, dict):
                records.append(result)
                if len(records) >= query.limit:
                    break
        return records
