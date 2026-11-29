"""Explicit dependency composition shared by adapters."""

from __future__ import annotations

from soc_agent.application.cases import CaseService
from soc_agent.case.manager import CaseManager
from soc_agent.config import Config


def build_case_service(config: Config) -> CaseService:
    """Build a service using existing case storage configuration.

    Config may be constructed directly or through from_env. CaseManager
    resolves the case root and initializes it synchronously. Future async
    adapters must account for this construction lifecycle.

    Args:
        config: Existing runtime configuration.

    Returns:
        A service backed by the configured CaseManager.
    """
    manager = CaseManager(config.cases_root)
    return CaseService(manager)
