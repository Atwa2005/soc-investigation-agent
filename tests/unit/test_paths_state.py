import tempfile
import unittest
from pathlib import Path

from soc_agent.case.manager import CaseManager
from soc_agent.case.paths import PathViolation, confined_path, validate_case_id
from soc_agent.case.state import CaseState, transition
from soc_agent.router import PLAYBOOKS
from soc_agent.skills.loader import KnowledgeLoader


class PathAndStateTests(unittest.TestCase):
    def test_every_registered_route_has_loadable_knowledge(self):
        root = Path(__file__).resolve().parents[2]
        loader = KnowledgeLoader(root)
        for slug in PLAYBOOKS:
            with self.subTest(playbook=slug):
                self.assertTrue(loader.load_playbook(slug).strip())

    def test_case_id_and_traversal_rejected(self):
        self.assertEqual(validate_case_id("Training-001"), "training-001")
        for value in ("../outside", "/tmp/outside", "a/../../b", "", "."):
            with self.subTest(value=value), self.assertRaises(PathViolation):
                validate_case_id(value)
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(PathViolation):
                confined_path(temp, "../outside")

    def test_symlink_escape_rejected(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            (root / "link").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(PathViolation):
                confined_path(root, "link/secret.txt")

    def test_state_machine_allows_only_declared_transitions(self):
        self.assertEqual(transition(CaseState.NEW, CaseState.INGESTING), CaseState.INGESTING)
        with self.assertRaises(ValueError):
            transition(CaseState.NEW, CaseState.REVIEW)

    def test_case_metadata_transitions_and_rejects_duplicate(self):
        with tempfile.TemporaryDirectory() as temp:
            manager = CaseManager(Path(temp) / "cases")
            case = manager.create("case-01", "Training case")
            self.assertEqual(case["state"], "new")
            with self.assertRaises(FileExistsError):
                manager.create("case-01", "Duplicate")
            manager.transition("case-01", "ingesting")
            ready = manager.transition("case-01", "ready")
            self.assertEqual(ready["version"], 3)


if __name__ == "__main__":
    unittest.main()
