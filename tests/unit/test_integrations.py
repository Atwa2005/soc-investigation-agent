import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from soc_agent.guardrails.approval import ApprovalStore
from soc_agent.tools.enrich import AbuseIPDBClient, MitreCatalog, VirusTotalClient, validate_ioc
from soc_agent.tools.query import ElasticClient, SplunkClient, TimeBoundedQuery, WazuhIndexerClient, validate_spl


class IntegrationTests(unittest.TestCase):
    def test_time_bounded_query_requires_aware_short_window(self):
        query = TimeBoundedQuery("event.action:login", "2026-10-30T00:00:00Z", "2026-10-31T00:00:00Z", 20)
        self.assertEqual(query.limit, 20)
        with self.assertRaises(ValueError):
            TimeBoundedQuery("x", "2026-10-30T00:00:00", "2026-10-31T00:00:00Z")
        with self.assertRaises(ValueError):
            TimeBoundedQuery("x", "2026-09-01T00:00:00Z", "2026-10-31T00:00:00Z")

    def test_elastic_and_wazuh_indexer_are_get_searches(self):
        query = TimeBoundedQuery("event.category:authentication", "2026-10-30T00:00:00Z", "2026-10-31T00:00:00Z")
        with patch("soc_agent.tools.query.request_json", return_value={"hits": {"hits": [{"_source": {"event": "login"}}]}}) as request:
            self.assertEqual(ElasticClient("https://elastic.example", "key").search("logs-*", query), [{"event": "login"}])
            self.assertEqual(request.call_args.kwargs["headers"]["Authorization"], "ApiKey key")
            self.assertEqual(WazuhIndexerClient("https://wazuh.example", username="soc", password="secret").search_alerts(query)[0]["event"], "login")

    def test_splunk_read_only_command_allowlist(self):
        self.assertEqual(validate_spl("search index=security | stats count by user"), "search index=security | stats count by user")
        with self.assertRaisesRegex(ValueError, "not allowed"):
            validate_spl("search index=security | collect index=other")
        with self.assertRaises(ValueError):
            validate_spl("search index=security; delete")

    def test_splunk_client_posts_only_bounded_export_query(self):
        query = TimeBoundedQuery("search index=security | head 10", "2026-10-30T00:00:00Z", "2026-10-31T00:00:00Z", 10)
        with patch("soc_agent.tools.query.request", return_value=b'{"result":{"user":"alice"}}\n') as request:
            self.assertEqual(SplunkClient("https://splunk.example", "token").search(query), [{"user": "alice"}])
            self.assertIn("/services/search/v2/jobs/export", request.call_args.args[0])
            self.assertEqual(request.call_args.kwargs["method"], "POST")

    def test_approved_virustotal_lookup_and_private_ip_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            approvals = ApprovalStore(Path(temp) / "db.sqlite3")
            approval = approvals.request("external_indicator_lookup", "8.8.8.8", requested_by="analyst")
            approvals.decide(approval["approval_id"], approved=True, actor="lead", reason="approved")
            with patch("soc_agent.tools.enrich.request_json", return_value={"data": {"id": "203.0.113.10", "attributes": {"reputation": 0}}}) as request:
                result = VirusTotalClient("secret-key").lookup("8.8.8.8", "ip", approval_id=approval["approval_id"], approvals=approvals)
                self.assertEqual(result["source"], "VirusTotal")
                self.assertIn("ip_addresses/8.8.8.8", request.call_args.args[0])
            with self.assertRaises(ValueError):
                validate_ioc("10.0.0.1", "ip")
            with self.assertRaises(PermissionError):
                VirusTotalClient("secret-key").lookup("8.8.8.8", "ip", approval_id=approval["approval_id"], approvals=approvals)

    def test_abuseipdb_ip_only_and_mitre_stix_bundle(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "attack.json"
            path.write_text(json.dumps({"objects": [{"type": "attack-pattern", "name": "Valid Accounts", "external_references": [{"source_name": "mitre-attack", "external_id": "T1078"}], "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]}]}))
            catalog = MitreCatalog(path)
            self.assertEqual(catalog.lookup("T1078")["name"], "Valid Accounts")
            self.assertIsNone(catalog.lookup("T0000"))
            approvals = ApprovalStore(Path(temp) / "approve.sqlite3")
            approval = approvals.request("external_indicator_lookup", "1.1.1.1", requested_by="analyst")
            approvals.decide(approval["approval_id"], approved=True, actor="lead", reason="approved")
            with patch("soc_agent.tools.enrich.request_json", return_value={"data": {"abuseConfidenceScore": 0, "totalReports": 0}}):
                result = AbuseIPDBClient("key").lookup_ip("1.1.1.1", approval_id=approval["approval_id"], approvals=approvals)
                self.assertEqual(result["abuse_confidence_score"], 0)
            with self.assertRaises(ValueError):
                AbuseIPDBClient("key").lookup_ip("example.com", approval_id="id", approvals=approvals)


if __name__ == "__main__":
    unittest.main()
