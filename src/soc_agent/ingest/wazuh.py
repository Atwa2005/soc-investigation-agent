"""Wazuh alert export ingestion; supports JSONL and common API envelopes."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .jsonl import parse_jsonl


def parse_wazuh(text: str, *, max_records: int = 50_000, max_record_bytes: int = 1_048_576) -> list[dict[str, Any]]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        records = parse_jsonl(text, max_records=max_records, max_record_bytes=max_record_bytes)
    else:
        if isinstance(document, list):
            records = document
        elif isinstance(document, dict):
            records = document.get("alerts", document.get("data", [document]))
            if isinstance(records, dict):
                records = records.get("affected_items", [records])
        else:
            raise ValueError("Wazuh export must be an object, list, or JSONL stream")
        if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
            raise ValueError("Wazuh export contains a non-object alert")
    if len(records) > max_records:
        raise ValueError("input exceeds the record-count limit")
    if any(len(json.dumps(item, ensure_ascii=False).encode("utf-8")) > max_record_bytes for item in records):
        raise ValueError("Wazuh alert exceeds the record-size limit")
    return records


def parse_wazuh_file(path: str | Path, **limits: int) -> list[dict[str, Any]]:
    return parse_wazuh(Path(path).read_text(encoding="utf-8", errors="strict"), **limits)
