"""Load bounded Markdown knowledge selected by the deterministic router."""
from __future__ import annotations

import re
from pathlib import Path

from soc_agent.router import PLAYBOOKS

SLUG = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
MAX_KNOWLEDGE_BYTES = 64 * 1024


class KnowledgeUnavailable(FileNotFoundError):
    pass


class KnowledgeLoader:
    def __init__(self, project_root: str | Path):
        self.project_root = Path(project_root).resolve()

    def load_playbook(self, slug: str) -> str:
        if slug not in PLAYBOOKS or not SLUG.fullmatch(slug):
            raise KnowledgeUnavailable("playbook is not registered")
        path = (self.project_root / "playbooks" / f"{slug}.md").resolve()
        if path.parent != (self.project_root / "playbooks").resolve():
            raise KnowledgeUnavailable("playbook path escaped knowledge root")
        if not path.is_file() or path.stat().st_size > MAX_KNOWLEDGE_BYTES:
            raise KnowledgeUnavailable(f"playbook is unavailable or exceeds {MAX_KNOWLEDGE_BYTES} bytes")
        return path.read_text(encoding="utf-8")
