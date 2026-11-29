"""JSON Lines ingestion with record count and line-size bounds."""
from __future__ import annotations

import json
from typing import Any


def parse_jsonl(text: str, *, max_records: int = 50_000, max_record_bytes: int = 1_048_576) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        if len(line.encode("utf-8")) > max_record_bytes:
            raise ValueError(f"JSONL line {line_number} exceeds the record-size limit")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSONL line {line_number} is invalid JSON: {exc.msg}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"JSONL line {line_number} must contain an object")
        records.append(record)
        if len(records) > max_records:
            raise ValueError("input exceeds the record-count limit")
    return records
