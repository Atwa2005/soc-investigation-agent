"""CSV ingestion for exported event tables."""
from __future__ import annotations

import csv
import io
from typing import Any


def parse_csv(text: str, *, max_records: int = 50_000) -> list[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames or any(not name for name in reader.fieldnames):
        raise ValueError("CSV requires a header row with named columns")
    if len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("CSV contains duplicate column names")
    records = []
    for row_number, row in enumerate(reader, start=2):
        if None in row:
            raise ValueError(f"CSV row {row_number} has more values than headers")
        records.append({key: value for key, value in row.items() if value not in (None, "")})
        if len(records) > max_records:
            raise ValueError("input exceeds the record-count limit")
    return records
