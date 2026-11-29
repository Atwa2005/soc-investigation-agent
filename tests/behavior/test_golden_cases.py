import json
import tempfile
import unittest
from pathlib import Path

from soc_agent.agents.orchestrator import Orchestrator
from soc_agent.case.manager import CaseManager
from soc_agent.config import Config
from soc_agent.ingest.jsonl import parse_jsonl
from soc_agent.ingest.pipeline import ingest_records


ROOT = Path(__file__).resolve().parents[2]
GOLDEN = ROOT / "tests" / "evals" / "golden_cases" / "suspicious_login_insufficient.json"


class GoldenCaseTests(unittest.TestCase):
    def test_golden_case_keeps_unverified_signin_as_a_lead(self):
        specification = json.loads(GOLDEN.read_text(encoding="utf-8"))
        source = ROOT / specification["source"]
        records = parse_jsonl(source.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = Config(project_root=ROOT, cases_root=base / "cases", db_path=base / "data" / "memory.sqlite3")
            manager = CaseManager(config.cases_root)
            manager.create("golden-case", "Golden suspicious sign-in")
            ingest_records(manager, "golden-case", records, source="golden-fixture")
            result = Orchestrator(config).analyze("golden-case")

        expected = specification["expected"]
        self.assertEqual(result["incident_type"], expected["incident_type"])
        self.assertEqual(result["verdict"], expected["verdict"])
        self.assertEqual(result["severity"], expected["severity"])
        self.assertNotIn(result["verdict"], expected["not_verdicts"])
        if expected["requires_evidence_citations"]:
            self.assertTrue(result["findings"])
            self.assertTrue(all(finding["evidence_ids"] for finding in result["findings"]))
        if expected["requires_telemetry_gap"]:
            gaps = " ".join(result["telemetry_gaps"]).casefold()
            self.assertTrue(all(term in gaps for term in expected["expected_gap_terms"]))


if __name__ == "__main__":
    unittest.main()
