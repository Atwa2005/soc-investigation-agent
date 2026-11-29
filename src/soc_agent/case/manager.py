"""Create, read, and transition case metadata inside a confined root."""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .paths import CasePaths, validate_case_id
from .state import CaseState, transition

CASE_DIRS = ("evidence/objects", "alerts", "detections", "timelines", "screenshots", "scripts", "scans", "queries", "logs", "artifacts", "reports")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class CaseManager:
    def __init__(self, cases_root: str | Path):
        self.cases_root = Path(cases_root).expanduser().resolve()
        self.cases_root.mkdir(parents=True, exist_ok=True)

    def paths(self, case_id: str) -> CasePaths:
        return CasePaths(self.cases_root, case_id)

    def create(self, case_id: str, title: str) -> dict[str, Any]:
        normalized_id = validate_case_id(case_id)
        clean_title = " ".join(title.split())
        if not clean_title or len(clean_title) > 200:
            raise ValueError("case title must be 1-200 characters")
        paths = self.paths(normalized_id)
        if paths.root.exists():
            raise FileExistsError(f"case already exists: {normalized_id}")
        root = paths.ensure_root()
        for directory in CASE_DIRS:
            paths.file(directory).mkdir(parents=True, exist_ok=True)
        now = utc_now()
        case = {
            "schema_version": 1,
            "case_id": normalized_id,
            "title": clean_title,
            "state": CaseState.NEW.value,
            "version": 1,
            "created_at": now,
            "updated_at": now,
            "event_count": 0,
            "evidence_ids": [],
            "analysis_path": None,
        }
        self._write_json(paths.file("case.json"), case)
        return case

    def read(self, case_id: str) -> dict[str, Any]:
        path = self.paths(case_id).file("case.json")
        if not path.is_file():
            raise FileNotFoundError(f"case not found: {case_id}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema_version") != 1 or data.get("case_id") != validate_case_id(case_id):
            raise ValueError("case metadata schema or ID is invalid")
        return data

    def transition(self, case_id: str, target: str, *, reason: str = "") -> dict[str, Any]:
        case = self.read(case_id)
        case["state"] = transition(case["state"], target).value
        case["version"] += 1
        case["updated_at"] = utc_now()
        case.setdefault("state_history", []).append({"state": case["state"], "at": case["updated_at"], "reason": reason[:500]})
        self._write_json(self.paths(case_id).file("case.json"), case)
        return case

    def update_ingest(self, case_id: str, evidence_ids: list[str], event_count: int) -> dict[str, Any]:
        case = self.read(case_id)
        existing = set(case.get("evidence_ids", []))
        existing.update(evidence_ids)
        case["evidence_ids"] = sorted(existing)
        case["event_count"] = int(case.get("event_count", 0)) + event_count
        case["updated_at"] = utc_now()
        case["version"] += 1
        self._write_json(self.paths(case_id).file("case.json"), case)
        return case

    def register_evidence(self, case_id: str, evidence_ids: list[str]) -> dict[str, Any]:
        case = self.read(case_id)
        case["evidence_ids"] = sorted(set(case.get("evidence_ids", [])) | set(evidence_ids))
        case["updated_at"] = utc_now()
        case["version"] += 1
        self._write_json(self.paths(case_id).file("case.json"), case)
        return case

    def save_analysis(self, case_id: str, result: dict[str, Any]) -> None:
        path = self.paths(case_id).file("analysis.json")
        self._write_json(path, result)
        case = self.read(case_id)
        case["analysis_path"] = "analysis.json"
        case["updated_at"] = utc_now()
        case["version"] += 1
        self._write_json(self.paths(case_id).file("case.json"), case)

    def read_analysis(self, case_id: str) -> dict[str, Any]:
        path = self.paths(case_id).file("analysis.json")
        if not path.is_file():
            raise FileNotFoundError("case has no analysis")
        return json.loads(path.read_text(encoding="utf-8"))

    @staticmethod
    def _write_json(path: Path, data: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=".case-", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, ensure_ascii=False, sort_keys=True, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
