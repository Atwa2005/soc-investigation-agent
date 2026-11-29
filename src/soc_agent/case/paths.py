"""Case identifiers and path confinement helpers."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

CASE_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,62})$")


class PathViolation(ValueError):
    """Raised when a requested path escapes its configured root."""


def validate_case_id(case_id: str) -> str:
    candidate = case_id.strip().lower()
    if not CASE_ID_RE.fullmatch(candidate) or candidate in {".", ".."}:
        raise PathViolation("case ID must use 1-63 lowercase letters, digits, hyphens, or underscores")
    return candidate


def confined_path(root: str | Path, relative: str | Path, *, reject_symlinks: bool = True) -> Path:
    base = Path(root).expanduser().resolve()
    rel = Path(relative)
    if rel.is_absolute() or not rel.parts or any(part in {".", ".."} for part in rel.parts):
        raise PathViolation("path must be a non-empty relative path without traversal")
    candidate = base.joinpath(rel)
    if reject_symlinks:
        current = base
        for part in rel.parts:
            current = current / part
            if current.is_symlink():
                raise PathViolation("symlink paths are not allowed inside case workspaces")
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise PathViolation("path escapes the configured root") from exc
    return resolved


@dataclass(frozen=True)
class CasePaths:
    cases_root: Path
    case_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "case_id", validate_case_id(self.case_id))
        object.__setattr__(self, "cases_root", Path(self.cases_root).expanduser().resolve())

    @property
    def root(self) -> Path:
        return confined_path(self.cases_root, self.case_id)

    def file(self, relative: str | Path) -> Path:
        return confined_path(self.root, relative)

    def ensure_root(self) -> Path:
        self.cases_root.mkdir(parents=True, exist_ok=True)
        root = self.root
        root.mkdir(exist_ok=True)
        return root
