"""Validated runtime configuration; secrets are read from the environment only."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    project_root: Path
    cases_root: Path
    db_path: Path
    mitre_bundle_path: Path | None = None
    llm_provider: str = "none"
    llm_model: str = ""
    request_timeout: int = 20
    max_retries: int = 2
    max_input_bytes: int = 25 * 1024 * 1024
    max_record_bytes: int = 1024 * 1024
    max_records: int = 50_000
    token_budget: int = 6_000

    @classmethod
    def from_env(cls, project_root: str | Path | None = None) -> "Config":
        root_value = project_root or os.environ.get("SOC_AGENT_PROJECT_ROOT")
        if root_value:
            root = Path(root_value).expanduser().resolve()
        else:
            root = next((parent for parent in (Path.cwd(), *Path.cwd().parents) if (parent / "pyproject.toml").is_file()), Path(__file__).resolve().parents[2])
        case_value = Path(os.environ.get("SOC_AGENT_CASES_ROOT", "cases")).expanduser()
        db_value = Path(os.environ.get("SOC_AGENT_DB_PATH", "data/soc_agent.sqlite3")).expanduser()
        mitre_value = os.environ.get("SOC_AGENT_MITRE_BUNDLE", "").strip()
        cases_root = (root / case_value).resolve() if not case_value.is_absolute() else case_value.resolve()
        db_path = (root / db_value).resolve() if not db_value.is_absolute() else db_value.resolve()
        provider = os.environ.get("SOC_AGENT_LLM_PROVIDER", "none").strip().lower()
        if provider not in {"none", "openai", "anthropic", "ollama"}:
            raise ValueError("SOC_AGENT_LLM_PROVIDER must be none, openai, anthropic, or ollama")
        timeout = _bounded_int("SOC_AGENT_REQUEST_TIMEOUT", 20, 1, 120)
        retries = _bounded_int("SOC_AGENT_MAX_RETRIES", 2, 0, 3)
        token_budget = _bounded_int("SOC_AGENT_TOKEN_BUDGET", 6_000, 1_024, 32_000)
        return cls(
            project_root=root,
            cases_root=cases_root,
            db_path=db_path,
            mitre_bundle_path=((root / Path(mitre_value)).resolve() if mitre_value and not Path(mitre_value).is_absolute() else Path(mitre_value).resolve()) if mitre_value else None,
            llm_provider=provider,
            llm_model=os.environ.get("SOC_AGENT_LLM_MODEL", "").strip(),
            request_timeout=timeout,
            max_retries=retries,
            token_budget=token_budget,
        )

    def secret(self, name: str) -> str | None:
        """Read one secret without logging it or loading dotenv files."""
        value = os.environ.get(name, "").strip()
        return value or None


def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value
