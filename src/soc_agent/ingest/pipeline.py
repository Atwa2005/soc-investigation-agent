"""Connect parsers, normalization, evidence custody, and the case manager."""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from typing import Any

from soc_agent.case.manager import CaseManager
from soc_agent.case.state import CaseState
from soc_agent.evidence.store import EvidenceStore
from soc_agent.normalize.schema import normalize_event


def ingest_records(manager: CaseManager, case_id: str, records: list[dict[str, Any]], *, source: str) -> dict[str, Any]:
    if not records:
        raise ValueError("input contains no event records")
    case = manager.read(case_id)
    previous_state = CaseState(case["state"])
    if previous_state not in {CaseState.NEW, CaseState.READY}:
        raise ValueError(f"case cannot ingest while in {previous_state.value} state")
    manager.transition(case_id, CaseState.INGESTING.value, reason=f"ingest {source}")
    store = EvidenceStore(manager.paths(case_id))
    evidence_ids: list[str] = []
    normalized: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    try:
        for index, record in enumerate(records, start=1):
            evidence = store.add(record, source=source)
            evidence_ids.append(evidence["evidence_id"])
            try:
                event = normalize_event(record, source=source).to_dict()
                event["evidence_id"] = evidence["evidence_id"]
                normalized.append(event)
            except (ValueError, OverflowError) as exc:
                rejected.append({"record_number": index, "evidence_id": evidence["evidence_id"], "reason": str(exc)[:300]})
        if normalized:
            event_path = manager.paths(case_id).file("events.jsonl")
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(event_path, flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                for event in normalized:
                    handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            existing = []
            if event_path.exists():
                from .jsonl import parse_jsonl
                existing = parse_jsonl(event_path.read_text(encoding="utf-8"))
            ordered = sorted(existing, key=lambda item: (datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00")), str(item.get("evidence_id", ""))))
            timeline_path = manager.paths(case_id).file("timelines/timeline.jsonl")
            fd, temp_name = tempfile.mkstemp(prefix=".timeline-", dir=timeline_path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    for event in ordered:
                        handle.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temp_name, timeline_path)
            finally:
                if os.path.exists(temp_name):
                    os.unlink(temp_name)
        manager.update_ingest(case_id, evidence_ids, len(normalized))
        manager.transition(case_id, CaseState.READY.value, reason=f"ingest complete; {len(rejected)} records need timestamp review")
    except Exception:
        latest = manager.read(case_id)
        if latest["state"] == CaseState.INGESTING.value:
            manager.transition(case_id, previous_state.value, reason="ingestion failed; inspect custody log before retry")
        raise
    return {"case_id": case_id, "source": source, "records": len(records), "normalized": len(normalized), "rejected": rejected, "evidence_ids": evidence_ids}
