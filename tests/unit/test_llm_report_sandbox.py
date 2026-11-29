import tempfile
import unittest
import os
from pathlib import Path
from unittest.mock import patch

from soc_agent.agents.schemas import validate_analysis
from soc_agent.llm.base import LLMProviderError, parse_json_response, validate_base_url
from soc_agent.report.render import render_html, render_markdown
from soc_agent.tools.sandbox import SandboxRunner, SandboxUnavailable


VALID_ID = "E-11111111111111111111"


def sample_analysis():
    return {"summary": "Possible sign-in anomaly <script>alert(1)</script>.", "incident_type": "suspicious-login", "verdict": "lead", "severity": "medium", "confidence": 0.4, "findings": [{"title": "Sign-in", "description": "Review source event.", "severity": "medium", "evidence_ids": [VALID_ID], "mitre_techniques": []}], "recommendations": ["Correlate a second source."], "telemetry_gaps": ["Endpoint data is absent."]}


class LLMReportSandboxTests(unittest.TestCase):
    def test_model_json_must_be_an_object_without_fences(self):
        self.assertEqual(parse_json_response('{"ok":true}'), {"ok": True})
        with self.assertRaises(LLMProviderError):
            parse_json_response("```json\n{}\n```")
        with self.assertRaises(ValueError):
            validate_base_url("http://example.com")
        self.assertEqual(validate_base_url("http://127.0.0.1:11434", allow_local_http=True), "http://127.0.0.1:11434")
        with self.assertRaises(ValueError):
            validate_base_url("http://192.168.1.5:11434", allow_local_http=True)

    def test_model_output_is_redacted_and_malformed_enum_types_are_rejected(self):
        data = sample_analysis()
        data["summary"] = "token=abc123456789"
        result = validate_analysis(data, {VALID_ID})
        self.assertNotIn("abc123456789", result["summary"])
        data["verdict"] = []
        with self.assertRaises(ValueError):
            validate_analysis(data, {VALID_ID})

    def test_html_report_escapes_untrusted_content_and_requires_valid_evidence(self):
        html = render_html("case-1", "Training <case>", sample_analysis(), {VALID_ID})
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;", html)
        with self.assertRaises(ValueError):
            render_markdown("case-1", "Test", sample_analysis(), set())

    def test_sandbox_fails_closed_without_bubblewrap(self):
        runner = SandboxRunner({"/usr/bin/printf"})
        with tempfile.TemporaryDirectory() as temp, patch("soc_agent.tools.sandbox.shutil.which", return_value=None):
            with self.assertRaises(SandboxUnavailable):
                runner.run("/usr/bin/printf", ["safe"], case_root=temp)

    def test_sandbox_hides_host_root_and_binds_only_approved_case_files(self):
        class FakeProcess:
            def __init__(self, command, **kwargs):
                self.command = command
                self.returncode = 0
                out_read, out_write = os.pipe()
                err_read, err_write = os.pipe()
                os.write(out_write, b"ok")
                os.close(out_write)
                os.close(err_write)
                self.stdout = os.fdopen(out_read, "rb", buffering=0)
                self.stderr = os.fdopen(err_read, "rb", buffering=0)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.stdout.close()
                self.stderr.close()

            def wait(self):
                return self.returncode

            def kill(self):
                self.returncode = -9

        runner = SandboxRunner({"/usr/bin/printf"})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            evidence = root / "evidence.json"
            evidence.write_text("{}", encoding="utf-8")
            with patch("soc_agent.tools.sandbox.shutil.which", return_value="/usr/bin/bwrap"), patch("soc_agent.tools.sandbox.subprocess.Popen", side_effect=FakeProcess) as launch:
                result = runner.run("/usr/bin/printf", ["safe"], case_root=root, readable_paths=[evidence])
            command = launch.call_args.args[0]
            ro_bind_pairs = [tuple(command[index:index + 3]) for index, item in enumerate(command) if item == "--ro-bind"]
            self.assertNotIn(("--ro-bind", "/", "/"), ro_bind_pairs)
            self.assertIn("--unshare-all", command)
            self.assertIn(str(evidence), command)
            self.assertEqual(result.stdout, "ok")


if __name__ == "__main__":
    unittest.main()
