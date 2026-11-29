"""Shared async case operations over existing persistence."""

from __future__ import annotations

import asyncio
from typing import Any

from soc_agent.case.manager import CaseManager


class CaseService:
    """Expose case operations without presentation dependencies.

    Blocking method calls run in worker threads. This does not provide
    locking, transactions, or concurrent-write coordination. Cancellation
    does not guarantee termination of an already-running worker operation.

    Args:
        manager: Existing case persistence backend.
    """

    def __init__(self, manager: CaseManager) -> None:
        self._manager = manager

    async def create(self, case_id: str, title: str) -> dict[str, Any]:
        """Create a case using existing validation and persistence.

        Args:
            case_id: Requested case identifier.
            title: Requested case title.

        Returns:
            Metadata returned unchanged by CaseManager.

        Raises:
            ValueError: Identifier or title validation fails.
            FileExistsError: The case already exists.
            OSError: Filesystem persistence fails.
        """
        return await asyncio.to_thread(self._manager.create, case_id, title)

    async def read(self, case_id: str) -> dict[str, Any]:
        """Read metadata using existing confinement and validation.

        Args:
            case_id: Case identifier to retrieve.

        Returns:
            Metadata returned unchanged by CaseManager.

        Raises:
            ValueError: Identifier or stored metadata is invalid.
            FileNotFoundError: The case does not exist.
            OSError: Filesystem access fails.
        """
        return await asyncio.to_thread(self._manager.read, case_id)
