"""Unit tests for the application-service layer (Increment 1).

Coverage targets
----------------
1. CaseService creates a case and returns valid metadata.
2. CaseService reads an existing case with correct field values.
3. A case created through the CLI is readable through CaseService.
4. A case created through CaseService is readable through the CLI.
5. Path-validation (PathViolation / ValueError) is still enforced by the service.
6. Creating a duplicate case still raises FileExistsError.
7. Reading a missing case still raises FileNotFoundError.

Testing conventions follow the existing test suite:
- ``unittest.TestCase`` with ``tempfile.TemporaryDirectory`` for isolation.
- ``asyncio.run`` to drive async service methods from synchronous test methods.
- ``Config`` constructed directly (no environment); ``Config.from_env`` is not
  called so tests remain hermetic.
- No mocking of CaseManager internals; we test real shared-storage behaviour.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from soc_agent.case.manager import CaseManager
from soc_agent.application.composition import build_case_service
from soc_agent.case.paths import PathViolation
from soc_agent.cli import _parser, run
from soc_agent.config import Config

ROOT = Path(__file__).resolve().parents[2]


def _config(tmp: str | Path) -> Config:
    """Return a test-isolated Config using *tmp* as its project root."""
    base = Path(tmp)
    return Config(
        project_root=ROOT,
        cases_root=base / "cases",
        db_path=base / "data" / "soc.sqlite3",
    )


def _run_cli(config: Config, argv: list[str]) -> tuple[int, str]:
    """Invoke the CLI's ``run`` function and capture stdout."""
    parser = _parser()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = run(parser.parse_args(argv), config)
    return code, buf.getvalue()


class CaseServiceCreateTests(unittest.TestCase):
    """CaseService.create returns correctly structured case metadata."""

    def test_create_returns_valid_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = build_case_service(_config(tmp))
            case = asyncio.run(service.create("ir-2026-001", "Suspicious Login"))

            self.assertEqual(case["case_id"], "ir-2026-001")
            self.assertEqual(case["title"], "Suspicious Login")
            self.assertEqual(case["state"], "new")
            self.assertEqual(case["schema_version"], 1)
            self.assertEqual(case["version"], 1)
            self.assertEqual(case["event_count"], 0)
            self.assertEqual(case["evidence_ids"], [])
            self.assertIsNone(case["analysis_path"])
            self.assertIn("created_at", case)
            self.assertIn("updated_at", case)

    def test_create_normalises_case_id_to_lowercase(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = build_case_service(_config(tmp))
            case = asyncio.run(service.create("UPPER-001", "Upper Case ID"))
            self.assertEqual(case["case_id"], "upper-001")


class CaseServiceReadTests(unittest.TestCase):
    """CaseService.read returns the persisted metadata unchanged."""

    def test_read_returns_created_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = build_case_service(_config(tmp))
            created = asyncio.run(service.create("read-test-001", "Read Test"))
            read_back = asyncio.run(service.read("read-test-001"))
            self.assertEqual(read_back, created)
            config = _config(tmp)
            existing = CaseManager(config.cases_root).create(
                "existing-case", "Existing case"
            )
            self.assertEqual(
                asyncio.run(service.read("existing-case")), existing
            )

            self.assertEqual(read_back["case_id"], created["case_id"])
            self.assertEqual(read_back["title"], created["title"])
            self.assertEqual(read_back["state"], created["state"])
            self.assertEqual(read_back["version"], created["version"])
            self.assertEqual(read_back["schema_version"], created["schema_version"])


class CrossAdapterTests(unittest.TestCase):
    """Cases created by one adapter must be readable by the other.

    These tests verify the shared-storage contract: CLI and CaseService
    operate on the same filesystem root and produce / consume the same
    ``case.json`` format.
    """

    def test_cli_created_case_readable_through_service(self):
        """Case created with ``soc-agent init`` is readable via CaseService."""
        with tempfile.TemporaryDirectory() as tmp:
            config = _config(tmp)
            code, output = _run_cli(config, ["init", "--case", "cli-to-svc", "--title", "CLI to Service"])
            self.assertEqual(code, 0)

            service = build_case_service(config)
            case = asyncio.run(service.read("cli-to-svc"))
            self.assertEqual(case, json.loads(output))
            self.assertEqual(case["case_id"], "cli-to-svc")
            self.assertEqual(case["title"], "CLI to Service")
            self.assertEqual(case["state"], "new")

    def test_service_created_case_readable_through_cli(self):
        """Case created via CaseService is readable via ``soc-agent show``."""
        with tempfile.TemporaryDirectory() as tmp:
            config = _config(tmp)
            service = build_case_service(config)
            created = asyncio.run(service.create("svc-to-cli", "Service to CLI"))

            code, output = _run_cli(config, ["show", "svc-to-cli"])
            self.assertEqual(code, 0)
            data = json.loads(output)
            self.assertEqual(data, created)
            self.assertEqual(data["case_id"], "svc-to-cli")
            self.assertEqual(data["title"], "Service to CLI")
            self.assertEqual(data["state"], "new")


class PathValidationEnforcementTests(unittest.TestCase):
    """Path-validation rules continue to apply through the service layer."""

    def test_invalid_case_id_raises_path_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = build_case_service(_config(tmp))
            with self.assertRaises(PathViolation):
                asyncio.run(service.create("../escape", "Bad ID"))
            with self.assertRaises(PathViolation):
                asyncio.run(service.read("../escape"))
            with self.assertRaises(ValueError):
                asyncio.run(service.create("blank-title", "   "))

    def test_empty_case_id_raises_path_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = build_case_service(_config(tmp))
            with self.assertRaises(PathViolation):
                asyncio.run(service.create("", "Empty ID"))

    def test_absolute_path_as_case_id_raises_path_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = build_case_service(_config(tmp))
            with self.assertRaises(PathViolation):
                asyncio.run(service.create("/etc/passwd", "Absolute"))


class DuplicateCaseBehaviourTests(unittest.TestCase):
    """Creating the same case twice raises FileExistsError (unchanged behaviour)."""

    def test_duplicate_create_raises_file_exists_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = build_case_service(_config(tmp))
            original_case = asyncio.run(service.create("dup-001", "Original"))
            with self.assertRaises(FileExistsError):
                asyncio.run(service.create("dup-001", "Duplicate"))
            self.assertEqual(
                asyncio.run(service.read("dup-001")), original_case
            )


class MissingCaseBehaviourTests(unittest.TestCase):
    """Reading a non-existent case raises FileNotFoundError (unchanged behaviour)."""

    def test_read_missing_case_raises_file_not_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = build_case_service(_config(tmp))
            with self.assertRaises(FileNotFoundError):
                asyncio.run(service.read("does-not-exist"))


if __name__ == "__main__":
    unittest.main()
