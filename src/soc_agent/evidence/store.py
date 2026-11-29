"""Content-addressed evidence objects and tamper-evident custody records."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_agent.case.paths import CasePaths

ZERO_HASH = "0" * 64
MAX_EVIDENCE_BYTES = 1_048_576


class EvidenceError(ValueError):
    pass


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class EvidenceStore:
    def __init__(self, case_paths: CasePaths):
        self.paths = case_paths
        self.objects_dir = self.paths.file("evidence/objects")
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.ledger = self.paths.file("evidence/custody.jsonl")

    def add(self, record: dict[str, Any], *, source: str, actor: str = "soc-agent") -> dict[str, Any]:
        if not isinstance(record, dict):
            raise EvidenceError("evidence record must be an object")
        if not isinstance(source, str) or not source.strip() or len(source) > 100:
            raise EvidenceError("evidence source must be 1-100 characters")
        raw = canonical_json(record)
        if len(raw) > MAX_EVIDENCE_BYTES:
            raise EvidenceError("evidence record exceeds the 1 MiB object limit")
        digest = sha256_bytes(raw)
        evidence_id = f"E-{digest[:20]}"
        object_path = self.paths.file(f"evidence/objects/{evidence_id}.json")
        if object_path.exists():
            stored = json.loads(object_path.read_text(encoding="utf-8"))
            if stored.get("sha256") != digest or canonical_json(stored.get("record")) != raw:
                raise EvidenceError("existing evidence object failed its content hash")
            action = "reobserved"
        else:
            payload = {"evidence_id": evidence_id, "sha256": digest, "source": source, "record": record}
            self._write_private(object_path, json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
            action = "ingested"
        custody = self._append_custody(evidence_id, digest, source, actor, action)
        return {"evidence_id": evidence_id, "sha256": digest, "source": source, "custody_hash": custody["entry_hash"]}

    def read(self, evidence_id: str) -> dict[str, Any]:
        if not evidence_id.startswith("E-") or len(evidence_id) != 22 or any(ch not in "0123456789abcdef" for ch in evidence_id[2:]):
            raise EvidenceError("invalid Evidence ID")
        path = self.paths.file(f"evidence/objects/{evidence_id}.json")
        data = json.loads(path.read_text(encoding="utf-8"))
        actual = sha256_bytes(canonical_json(data.get("record")))
        if data.get("evidence_id") != evidence_id or data.get("sha256") != actual or evidence_id != f"E-{actual[:20]}":
            raise EvidenceError(f"evidence integrity check failed: {evidence_id}")
        return data

    def list_ids(self) -> list[str]:
        return sorted(path.stem for path in self.objects_dir.glob("E-*.json"))

    def verify_chain(self) -> dict[str, Any]:
        previous = ZERO_HASH
        entries = 0
        if not self.ledger.exists():
            return {"valid": True, "entries": 0, "head": previous}
        for line_number, line in enumerate(self.ledger.read_text(encoding="utf-8").splitlines(), 1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise EvidenceError(f"custody ledger line {line_number} is invalid JSON") from exc
            expected_previous = previous
            entry_hash = entry.pop("entry_hash", None)
            if entry.get("sequence") != line_number or entry.get("previous_hash") != expected_previous:
                raise EvidenceError(f"custody chain link is invalid at line {line_number}")
            calculated = sha256_bytes(canonical_json(entry))
            if entry_hash != calculated:
                raise EvidenceError(f"custody entry hash is invalid at line {line_number}")
            self.read(entry["evidence_id"])
            previous = calculated
            entries += 1
        return {"valid": True, "entries": entries, "head": previous}

    def _append_custody(self, evidence_id: str, digest: str, source: str, actor: str, action: str) -> dict[str, Any]:
        previous = ZERO_HASH
        sequence = 1
        if self.ledger.exists():
            result = self.verify_chain()
            previous = result["head"]
            sequence = result["entries"] + 1
        entry = {
            "sequence": sequence,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "actor": actor[:100],
            "action": action,
            "source": source,
            "evidence_id": evidence_id,
            "evidence_sha256": digest,
            "previous_hash": previous,
        }
        entry["entry_hash"] = sha256_bytes(canonical_json(entry))
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.ledger, flags, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            raise
        return entry

    @staticmethod
    def _write_private(path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
