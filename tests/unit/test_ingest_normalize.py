import unittest

from soc_agent.ingest.csv import parse_csv
from soc_agent.ingest.evtx import _event_xml_to_dict
from soc_agent.ingest.jsonl import parse_jsonl
from soc_agent.ingest.wazuh import parse_wazuh
from soc_agent.normalize.schema import normalize_event, normalize_timestamp


class IngestNormalizeTests(unittest.TestCase):
    def test_jsonl_limits_and_object_validation(self):
        self.assertEqual(parse_jsonl('{"timestamp":"2026-10-31T00:00:00Z"}')[0]["timestamp"], "2026-10-31T00:00:00Z")
        with self.assertRaises(ValueError):
            parse_jsonl('[1]')
        with self.assertRaises(ValueError):
            parse_jsonl('{"x":"long"}', max_record_bytes=4)

    def test_csv_duplicate_headers_rejected(self):
        self.assertEqual(parse_csv("timestamp,user\n2026-10-31T00:00:00Z,alice\n")[0]["user"], "alice")
        with self.assertRaises(ValueError):
            parse_csv("timestamp,timestamp\n1,2\n")

    def test_wazuh_envelope_and_nested_fields(self):
        events = parse_wazuh('{"data":{"affected_items":[{"timestamp":"2026-10-31T00:00:00Z","rule":{"id":"5710","description":"SSH authentication failed","level":5},"agent":{"name":"srv-01"},"data":{"srcuser":"alice","srcip":"198.51.100.1"}}]}}')
        event = normalize_event(events[0], "wazuh")
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.host, "srv-01")
        self.assertEqual(event.source_ip, "198.51.100.1")
        self.assertEqual(event.severity, "low")

    def test_timestamp_offsets_epoch_and_naive_assumption(self):
        value, assumption = normalize_timestamp("2026-10-31T03:00:00+03:00")
        self.assertEqual(value, "2026-10-31T00:00:00Z")
        self.assertIsNone(assumption)
        value, assumption = normalize_timestamp("2026-10-31T00:00:00")
        self.assertEqual(assumption, "naive_timestamp_assumed_utc")
        with self.assertRaises((ValueError, OverflowError)):
            normalize_timestamp("not-a-time")

    def test_normalization_preserves_record_source_risk_and_note(self):
        event = normalize_event({"timestamp": "2026-10-31T00:00:00Z", "source": "identity", "risk": "medium", "note": "location anomaly"}, "events.jsonl")
        self.assertEqual(event.source, "identity")
        self.assertEqual(event.severity, "medium")
        self.assertEqual(event.message, "location anomaly")
        self.assertEqual(event.event_type, "security-event")

    def test_evtx_xml_extracts_event_fields(self):
        xml = '''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4624</EventID><TimeCreated SystemTime="2026-10-31T00:00:00Z"/><Computer>host-01</Computer><Channel>Security</Channel></System><EventData><Data Name="TargetUserName">alice</Data></EventData></Event>'''
        item = _event_xml_to_dict(xml)
        self.assertEqual(item["event_id"], "4624")
        self.assertEqual(item["host"], "host-01")
        self.assertEqual(item["TargetUserName"], "alice")


if __name__ == "__main__":
    unittest.main()
