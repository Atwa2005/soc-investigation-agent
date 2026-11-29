import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from soc_agent.guardrails.approval import ApprovalStore
from soc_agent.memory.retrieval import MemoryStore


class MemoryApprovalTests(unittest.TestCase):
    def test_fts_knowledge_case_similarity_and_feedback_hooks(self):
        with tempfile.TemporaryDirectory() as temp:
            memory = MemoryStore(Path(temp) / "memory.sqlite3")
            self.assertTrue(memory.index_document("playbooks/suspicious-login.md", "Suspicious login", "Correlate sign-in records with endpoint telemetry and session identifiers."))
            self.assertTrue(memory.search("sign-in session"))
            memory.after_verdict("case-1", "suspicious-login", "An unfamiliar sign-in needs corroboration", "lead", ["E-11111111111111111111"])
            self.assertEqual(memory.similar_cases("unfamiliar sign-in")[0]["case_id"], "case-1")
            self.assertEqual(memory.similar_cases("unfamiliar sign-in", exclude_case_id="case-1"), [])
            memory.after_verdict("case-1", "mailbox-rule-abuse", "Unexpected forwarding rule", "observation", [])
            self.assertEqual(memory.similar_cases("unfamiliar sign-in"), [])
            memory.after_triage("case-1", "false_positive", "Known test VPN", provenance={"actor": "analyst"})
            signature = memory.case_signature("suspicious-login", [{"source": "identity", "event_type": "sign-in"}])
            memory.on_false_positive(signature, "suspicious-login", "Known test VPN")
            self.assertEqual(memory.check_false_positive(signature)["hits"], 1)

    def test_memory_redacts_credentials_before_persistence(self):
        with tempfile.TemporaryDirectory() as temp:
            memory = MemoryStore(Path(temp) / "memory.sqlite3")
            memory.index_document("playbooks/test.md", "Credential example", "password=hunter2")
            memory.after_triage("case-2", "informative", "token=secretvalue", provenance={"api_key": "secret-value"})
            with sqlite3.connect(memory.db_path) as db:
                knowledge = db.execute("SELECT body FROM knowledge").fetchone()[0]
                feedback = db.execute("SELECT notes,provenance FROM triage_feedback").fetchone()
            self.assertNotIn("hunter2", knowledge)
            self.assertNotIn("secretvalue", feedback[0])
            self.assertNotIn("secret-value", feedback[1])

    def test_legacy_database_import_is_repeatable_and_preserves_row(self):
        with tempfile.TemporaryDirectory() as temp:
            old_path = Path(temp) / "old.sqlite3"
            old = sqlite3.connect(old_path)
            old.execute("CREATE TABLE findings (id TEXT PRIMARY KEY, target TEXT, feedback_type TEXT)")
            old.execute("INSERT INTO findings VALUES ('f-1','sample.invalid',NULL)")
            old.commit()
            old.close()
            memory = MemoryStore(Path(temp) / "new.sqlite3")
            self.assertEqual(memory.import_legacy_database(old_path)["imported"], 1)
            self.assertEqual(memory.import_legacy_database(old_path)["imported"], 0)
            with sqlite3.connect(memory.db_path) as db:
                payload = db.execute("SELECT payload_json FROM legacy_records").fetchone()[0]
            self.assertEqual(json.loads(payload)["target"], "sample.invalid")

    def test_approval_is_scoped_expiring_and_one_use(self):
        with tempfile.TemporaryDirectory() as temp:
            store = ApprovalStore(Path(temp) / "approvals.sqlite3")
            request = store.request("external_indicator_lookup", "203.0.113.10", requested_by="analyst")
            store.decide(request["approval_id"], approved=True, actor="lead", reason="Approved enrichment of this public test indicator")
            self.assertFalse(store.consume(request["approval_id"], "external_indicator_lookup", "203.0.113.11"))
            self.assertTrue(store.consume(request["approval_id"], "external_indicator_lookup", "203.0.113.10"))
            self.assertFalse(store.consume(request["approval_id"], "external_indicator_lookup", "203.0.113.10"))

    def test_expired_approval_is_persisted_as_expired(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "approvals.sqlite3"
            store = ApprovalStore(path)
            request = store.request("disable_account", "case-1:user-1", requested_by="analyst")
            with sqlite3.connect(path) as db:
                db.execute("UPDATE approvals SET expires_at='2000-01-01T00:00:00+00:00' WHERE id=?", (request["approval_id"],))
            with self.assertRaisesRegex(ValueError, "expired"):
                store.decide(request["approval_id"], approved=True, actor="lead", reason="reviewed")
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("SELECT status FROM approvals WHERE id=?", (request["approval_id"],)).fetchone()[0], "expired")


if __name__ == "__main__":
    unittest.main()
