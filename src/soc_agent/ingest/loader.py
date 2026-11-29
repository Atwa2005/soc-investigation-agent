"""Bounded file-to-record ingestion dispatcher."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from soc_agent.config import Config
from .csv import parse_csv
from .evtx import parse_evtx
from .jsonl import parse_jsonl
from .wazuh import parse_wazuh


def load_records(path: str | Path, file_format: str, config: Config) -> list[dict[str, Any]]:
    source = Path(path).expanduser()
    if not source.is_file():
        raise FileNotFoundError(f"input file not found: {source}")
    if source.stat().st_size > config.max_input_bytes:
        raise ValueError("input file exceeds configured size limit")
    chosen = file_format
    if chosen == "auto":
        suffix = source.suffix.casefold()
        chosen = {".jsonl": "jsonl", ".ndjson": "jsonl", ".csv": "csv", ".evtx": "evtx", ".json": "wazuh"}.get(suffix, "")
        if not chosen:
            raise ValueError("cannot infer input format; specify --format")
    if chosen == "evtx":
        return parse_evtx(source, max_records=config.max_records)
    text = source.read_text(encoding="utf-8-sig", errors="strict")
    if chosen == "jsonl":
        return parse_jsonl(text, max_records=config.max_records, max_record_bytes=config.max_record_bytes)
    if chosen == "csv":
        return parse_csv(text, max_records=config.max_records)
    if chosen == "wazuh":
        return parse_wazuh(text, max_records=config.max_records, max_record_bytes=config.max_record_bytes)
    if chosen == "json":
        value = json.loads(text)
        records = value if isinstance(value, list) else [value]
        if len(records) > config.max_records or not all(isinstance(item, dict) for item in records):
            raise ValueError("JSON input must contain an object or a bounded list of objects")
        return records
    raise ValueError(f"unsupported input format: {chosen}")
