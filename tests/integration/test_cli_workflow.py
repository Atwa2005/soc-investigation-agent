import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from soc_agent.case.manager import CaseManager
from soc_agent.evidence.store import EvidenceStore
from soc_agent.cli import _parser, run
from soc_agent.config import Config


ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "cases" / "sample-incident" / "evidence" / "events.jsonl"


class CliWorkflowTests(unittest.TestCase):
    def test_init_ingest_analyze_verify_and_report(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            config = Config(project_root=ROOT, cases_root=base / "cases", db_path=base / "data" / "soc.sqlite3")
            parser = _parser()

            def invoke(argv):
                with contextlib.redirect_stdout(io.StringIO()):
                    return run(parser.parse_args(argv), config)

            self.assertEqual(invoke(["init", "--case", "synthetic-001", "--title", "Synthetic sign-in review"]), 0)
            self.assertEqual(invoke(["ingest", "synthetic-001", str(SAMPLE), "--format", "jsonl"]), 0)
            self.assertEqual(invoke(["analyze", "synthetic-001"]), 0)

            manager = CaseManager(config.cases_root)
            case = manager.read("synthetic-001")
            analysis = manager.read_analysis("synthetic-001")
            self.assertEqual(case["state"], "review")
            self.assertEqual(analysis["incident_type"], "suspicious-login")
            self.assertEqual(analysis["verdict"], "lead")
            self.assertTrue(analysis["findings"])
            registered = set(case["evidence_ids"])
            for finding in analysis["findings"]:
                self.assertTrue(finding["evidence_ids"])
                self.assertTrue(set(finding["evidence_ids"]) <= registered)

            store = EvidenceStore(manager.paths("synthetic-001"))
            self.assertTrue(store.verify_chain()["valid"])
            self.assertEqual(invoke(["verify-evidence", "synthetic-001"]), 0)
            self.assertEqual(invoke(["report", "synthetic-001", "--format", "html", "--filename", "review.html"]), 0)
            report = manager.paths("synthetic-001").file("reports/review.html")
            self.assertTrue(report.is_file())
            html = report.read_text(encoding="utf-8")
            self.assertIn("suspicious-login", html)
            self.assertNotIn("<script", html.casefold())


if __name__ == "__main__":
    unittest.main()
