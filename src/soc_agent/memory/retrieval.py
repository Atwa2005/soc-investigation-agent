"""SQLite FTS5 knowledge, case-similarity, verdict, and false-positive memory."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_agent.guardrails.redact import redact_text, redact_value

TOKEN_RE = re.compile(r"[A-Za-z0-9_]{2,}")


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _fts_query(text: str) -> str:
    tokens = list(dict.fromkeys(token.casefold() for token in TOKEN_RE.findall(text)))[:24]
    return " OR ".join('"' + token.replace('"', '""') + '"' for token in tokens)


class MemoryStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            try:
                db.executescript(
                    "CREATE TABLE IF NOT EXISTS knowledge (id INTEGER PRIMARY KEY, source TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, indexed_at TEXT NOT NULL);"
                    "CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_fts USING fts5(title, body, content='knowledge', content_rowid='id');"
                    "CREATE TRIGGER IF NOT EXISTS knowledge_ai AFTER INSERT ON knowledge BEGIN INSERT INTO knowledge_fts(rowid,title,body) VALUES(new.id,new.title,new.body); END;"
                    "CREATE TRIGGER IF NOT EXISTS knowledge_ad AFTER DELETE ON knowledge BEGIN INSERT INTO knowledge_fts(knowledge_fts,rowid,title,body) VALUES('delete',old.id,old.title,old.body); END;"
                    "CREATE TABLE IF NOT EXISTS case_memory (case_id TEXT PRIMARY KEY, incident_type TEXT NOT NULL, summary TEXT NOT NULL, verdict TEXT NOT NULL, evidence_ids TEXT NOT NULL, updated_at TEXT NOT NULL);"
                    "CREATE VIRTUAL TABLE IF NOT EXISTS case_memory_fts USING fts5(case_id UNINDEXED, incident_type, summary, content='case_memory', content_rowid='rowid');"
                    "CREATE TABLE IF NOT EXISTS triage_feedback (id INTEGER PRIMARY KEY, case_id TEXT NOT NULL, feedback TEXT NOT NULL, notes TEXT NOT NULL, provenance TEXT NOT NULL, created_at TEXT NOT NULL);"
                    "CREATE TABLE IF NOT EXISTS false_positive_signatures (signature TEXT PRIMARY KEY, incident_type TEXT NOT NULL, description TEXT NOT NULL, hits INTEGER NOT NULL DEFAULT 0, last_seen TEXT NOT NULL);"
                    "CREATE TABLE IF NOT EXISTS legacy_records (source_key TEXT PRIMARY KEY, source_table TEXT NOT NULL, payload_json TEXT NOT NULL, imported_at TEXT NOT NULL);"
                )
            except sqlite3.OperationalError as exc:
                if "fts5" in str(exc).casefold():
                    raise RuntimeError("SQLite FTS5 support is required by the learning store") from exc
                raise

    def _db(self):
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def index_document(self, source: str, title: str, body: str) -> bool:
        content = redact_text(body)[:250_000]
        digest = hashlib.sha256((source + "\0" + title + "\0" + content).encode("utf-8")).hexdigest()
        with self._db() as db:
            cursor = db.execute("INSERT OR IGNORE INTO knowledge(source,title,body,digest,indexed_at) VALUES(?,?,?,?,?)", (source[:300], title[:300], content, digest, _utc()))
        return cursor.rowcount == 1

    def index_project_knowledge(self, project_root: str | Path) -> dict[str, int]:
        root = Path(project_root).resolve()
        bases = (root / "playbooks", root / "memory" / "targets", root / "dashboards" / "queries", root / "memory")
        indexed = skipped = 0
        for base in bases:
            if not base.is_dir():
                continue
            for path in sorted(base.glob("*.md")):
                # The memory root contains only curated, non-target knowledge.
                if base.name == "memory" and path.parent.name != "memory":
                    continue
                body = path.read_text(encoding="utf-8")
                if self.index_document(path.relative_to(root).as_posix(), path.stem, body):
                    indexed += 1
                else:
                    skipped += 1
        return {"indexed": indexed, "skipped": skipped}

    def search(self, query: str, *, limit: int = 8) -> list[dict[str, Any]]:
        match = _fts_query(query)
        if not match:
            return []
        with self._db() as db:
            rows = db.execute("SELECT k.source,k.title,snippet(knowledge_fts,1,'[',']',' … ',18) AS excerpt,bm25(knowledge_fts) AS rank FROM knowledge_fts JOIN knowledge k ON k.id=knowledge_fts.rowid WHERE knowledge_fts MATCH ? ORDER BY rank LIMIT ?", (match, max(1, min(limit, 20)))).fetchall()
        return [dict(row) for row in rows]

    def after_verdict(self, case_id: str, incident_type: str, summary: str, verdict: str, evidence_ids: list[str]) -> None:
        if verdict not in {"observation", "lead", "high_confidence_lead", "confirmed", "validated", "reportable"}:
            raise ValueError("unsupported verdict")
        summary = redact_text(summary)[:5000]
        values = (case_id, incident_type, summary, verdict, json.dumps(sorted(set(evidence_ids))), _utc())
        with self._db() as db:
            previous = db.execute("SELECT rowid,incident_type,summary FROM case_memory WHERE case_id=?", (case_id,)).fetchone()
            if previous:
                db.execute("INSERT INTO case_memory_fts(case_memory_fts,rowid,case_id,incident_type,summary) VALUES('delete',?,?,?,?)", (previous["rowid"], case_id, previous["incident_type"], previous["summary"]))
                db.execute("UPDATE case_memory SET incident_type=?,summary=?,verdict=?,evidence_ids=?,updated_at=? WHERE case_id=?", (*values[1:], case_id))
                rowid = previous["rowid"]
            else:
                cursor = db.execute("INSERT INTO case_memory(case_id,incident_type,summary,verdict,evidence_ids,updated_at) VALUES(?,?,?,?,?,?)", values)
                rowid = cursor.lastrowid
            db.execute("INSERT INTO case_memory_fts(rowid,case_id,incident_type,summary) VALUES(?,?,?,?)", (rowid, incident_type, incident_type, summary[:5000]))

    def similar_cases(self, query: str, *, limit: int = 5, exclude_case_id: str | None = None) -> list[dict[str, Any]]:
        match = _fts_query(query)
        if not match:
            return []
        with self._db() as db:
            sql = "SELECT c.case_id,c.incident_type,c.summary,c.verdict,c.evidence_ids,bm25(case_memory_fts) AS rank FROM case_memory_fts JOIN case_memory c ON c.rowid=case_memory_fts.rowid WHERE case_memory_fts MATCH ?"
            params: tuple[Any, ...] = (match,)
            if exclude_case_id is not None:
                sql += " AND c.case_id != ?"
                params += (exclude_case_id,)
            sql += " ORDER BY rank LIMIT ?"
            rows = db.execute(sql, params + (max(1, min(limit, 20)),)).fetchall()
        return [dict(row) for row in rows]

    def after_triage(self, case_id: str, feedback: str, notes: str, *, provenance: dict[str, Any] | None = None) -> None:
        if feedback not in {"accepted", "duplicate", "informative", "false_positive"}:
            raise ValueError("feedback must be accepted, duplicate, informative, or false_positive")
        with self._db() as db:
            safe_provenance = redact_value(provenance or {})
            db.execute("INSERT INTO triage_feedback(case_id,feedback,notes,provenance,created_at) VALUES(?,?,?,?,?)", (case_id, feedback, redact_text(notes)[:5000], json.dumps(safe_provenance, sort_keys=True), _utc()))

    def on_false_positive(self, signature: str, incident_type: str, description: str) -> None:
        if not re.fullmatch(r"[a-f0-9]{8,64}", signature.casefold()):
            raise ValueError("false-positive signature must be a hex digest")
        now = _utc()
        with self._db() as db:
            db.execute("INSERT INTO false_positive_signatures(signature,incident_type,description,hits,last_seen) VALUES(?,?,?,?,?) ON CONFLICT(signature) DO UPDATE SET hits=hits+1,last_seen=excluded.last_seen,description=excluded.description", (signature.casefold(), incident_type[:80], redact_text(description)[:1000], 1, now))

    def check_false_positive(self, signature: str) -> dict[str, Any] | None:
        with self._db() as db:
            row = db.execute("SELECT signature,incident_type,description,hits,last_seen FROM false_positive_signatures WHERE signature=?", (signature.casefold(),)).fetchone()
        return dict(row) if row else None

    @staticmethod
    def case_signature(incident_type: str, events: list[dict[str, Any]]) -> str:
        shape = {
            "incident_type": incident_type,
            "sources": sorted({str(event.get("source", "unknown")).casefold() for event in events}),
            "event_types": sorted({str(event.get("event_type", "unknown")).casefold() for event in events}),
        }
        return hashlib.sha256(json.dumps(shape, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]

    def import_legacy_database(self, old_path: str | Path) -> dict[str, int]:
        source = Path(old_path)
        if not source.is_file() or source.resolve() == self.db_path.resolve():
            return {"imported": 0, "skipped": 0}
        old = sqlite3.connect(f"file:{source.resolve()}?mode=ro", uri=True)
        old.row_factory = sqlite3.Row
        imported = skipped = 0
        try:
            tables = {row[0] for row in old.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            with self._db() as new:
                for table in sorted(tables & {"findings", "observations"}):
                    for row in old.execute(f'SELECT * FROM "{table}"'):
                        payload = {key: row[key] for key in row.keys()}
                        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
                        source_key = hashlib.sha256((table + "\0" + encoded).encode()).hexdigest()
                        cursor = new.execute("INSERT OR IGNORE INTO legacy_records(source_key,source_table,payload_json,imported_at) VALUES(?,?,?,?)", (source_key, table, encoded, _utc()))
                        imported += cursor.rowcount
                        skipped += 1 - cursor.rowcount
        finally:
            old.close()
        return {"imported": imported, "skipped": skipped}
